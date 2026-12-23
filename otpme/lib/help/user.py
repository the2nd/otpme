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
    register_cmd_help(command="user", help_dict=cmd_help)

cmd_help = {
    '_need_command'             : True,
    '_include_global_opts'      : True,
    '_usage_help'               : _("Usage: otpme-user {command} [user]"),
    # The commands of the REST API (restd, see otpme/lib/rest). Not the
    # keys of a user, nothing that shows a secret, no admin access.
    '_rest_commands'            : [
                                    'show', 'list', 'add', 'del', 'enable',
                                    'disable', 'rename', 'move', 'touch',
                                    'description', 'info', 'show_info',
                                    'get_config', 'show_config', 'show_oid',
                                    'show_uuid', 'changelog', 'auto_disable',
                                    'auto_delete', 'remove_orphans',
                                    'add_acl', 'del_acl', 'list_acls',
                                    'enable_acl_inheritance',
                                    'disable_acl_inheritance',
                                    'add_policy', 'remove_policy',
                                    'list_policies', 'language', 'unblock',
                                    'show_sso_terms', 'reset_sso_terms',
                                    'enable_auto_mount', 'disable_auto_mount',
                                    'enable_disabled_login',
                                    'disable_disabled_login',
                                    'auth_script', 'enable_auth_script',
                                    'disable_auth_script', 'key_script',
                                    'agent_script', 'login_script',
                                    'enable_login_script',
                                    'disable_login_script', 'list_tokens',
                                    'find_groups', 'find_roles',
                                    'find_signatures', 'photo', 'dump_photo',
                                    'del_photo',
                                ],
    # The REST commands that answer with a list in "data" too. show: a
    # dict a row, without an object only (with one it is the details).
    '_rest_data'                : [
                                    'show', 'list',
                                    'list_acls', 'list_policies',
                                    'list_tokens', 'find_groups',
                                    'find_roles', 'find_signatures',
                                ],

    'show'      : {
                    '_cmd_usage_help' : _('Usage: otpme-user show [--fields <field1,field2,field3>] [--policy-limit <limit>] [-z <size_limit>] [-a] [-t] [--limit <limit>] [--sort-by <attribute>] [--reverse] [--raw] [--csv] [--csv-sep <separator>] [user] [token]'),
                    'cmd'   :   '--policy-limit :max_policies: --limit :limit: --fields :"output_fields": --raw :header=False: --csv :csv=True: --csv-sep :"csv_sep": -z :max_len: --sort-by :"sort_by": --reverse :reverse=True: -a :show_all=True: -t :show_templates=True: [|object|] ["token_name"]',
                    '_help' :   {
                                    'cmd'                   : _('Show user(s)'),
                                    '-a'                    : _('Show all users.'),
                                    '-t'                    : _('Show user templates.'),
                                    '-z <limit>'            : _('Limit output size'),
                                    '--fields f1,f2,f3'     : _('Output only given fields'),
                                    '--policy-limit <limit>': _('Output max policies'),
                                    '--limit <limit>'       : _('Limit number of items shown per object.'),
                                    '--reverse'             : _('Reverse the output order.'),
                                    '--sort-by <attribute>' : _('Sort output by <attribute>.'),
                                    '--raw'                 : _('Output table without any headers/borders.'),
                                    '--csv'                 : _('Output table as CSV.'),
                                    '--csv-sep <separator>' : _('Separator between the CSV columns.'),
                                },
                },

    'list'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user list [--attribute attribute] [-a] [-t] [pattern]'),
                    'cmd'   :   '--attribute :"attribute": -a :show_all=True: -t :show_templates=True: ["search_regex"]',
                    '_help' :   {
                                    'cmd'                       : _('List users.'),
                                    '-a'                        : _('List all users.'),
                                    '-t'                        : _('List the user templates instead of the users.'),
                                    '--attribute <attribute>'   : _('Match the pattern against this attribute instead of the name.')
                                },
                },

    'add'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user add [--no-default-token] [--default-token <default_token>] [--default-token-type <token_type>] [--password <password>] [--weak-password] [--group <group>] [--groups <group1,group2>] [--role <default_role>] [--roles <role1,role2>] [--attributes <attr1=val1,attr2=val2...>] [-t] [--template <template_name>] [--no-template] [--no-qrcode] [--mode <mode>] {user}'),
                    'cmd'   :   '--group :"group": --groups :[groups]: --role :"default_role": --roles :[default_roles]: --no-default-token :add_default_token=False: --default-token :"default_token": --default-token-type :"default_token_type": --password :"password": --weak-password :weak_password=True: --attributes :[ldif_attributes]: -t :template_object=True: --template :"template_name": --no-template :no_template=True: --no-qrcode :gen_qrcode=False: --mode :"mode": <|object|>',
                    '_help' :   {
                                    'cmd'                                   : _('Add new user.'),
                                    '--group <group>'                       : _('Users default group.'),
                                    '--groups <group1,group2>'              : _('Groups to add user to.'),
                                    '--role <default_role>'                 : _('Default role to add user\'s default token to.'),
                                    '--roles <role1,role2>'                 : _('Roles to add user to.'),
                                    '--no-default-token'                    : _('Do not create default token.'),
                                    '--no-qrcode'                           : _('Do not generate default token qrcode (TOTP/HOTP only).'),
                                    '--mode <mode>'                         : _('Add token in mode <mode> (TOTP/HOTP only).'),
                                    '--default-token <token_name>'          : _('Get default token from TOKENSTORE.'),
                                    '--default-token-type <token_type>'     : _('Add default token of type <token_type>.'),
                                    '--password <password>'                 : _('Set password for default token (must be password token).'),
                                    '--weak-password'                       : _('Allow a password the password policy rejects (needs force_password ACL).'),
                                    '--attributes <attr1=val1,attr2=val2>'  : _('Add LDIF attributes to user.'),
                                    '--template'                            : _('Add user from template.'),
                                    '--no-template'                         : _('Do not use the template the unit sets (objecttemplates policy).'),
                                    '-t'                                    : _('Add user template.'),
                                },
                },

    'del'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user del [--no-trash] {user}'),
                    'cmd'   :   '--no-trash :add_to_trash=False: <|objects|>',
                    '_help' :   {
                                    'cmd'                   : _('Delete user'),
                                    '--no-trash'            : _('Delete the user and their tokens without moving anything to the trash.'),
                                },
                },

    'language'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user language {user} {language}'),
                    'cmd'   :   '<|object|> <"language">',
                    '_help' :   {
                                    'cmd'                   : _('Set user\'s localization language.'),
                                },
                },

    'key_mode'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user key_mode {user} {key_mode}'),
                    'cmd'   :   '<|object|> <"key_mode">',
                    '_help' :   {
                                    'cmd'                   : _('Set user key mode (client or server)'),
                                },
                },

    'get_key_mode'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user get_key_mode {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Get user key mode (client or server)'),
                                },
                },

    'key_cache_time'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user key_cache_time {user} {time}'),
                    'cmd'   :   '<|object|> <"key_cache_time">',
                    '_help' :   {
                                    'cmd'                   : _('Set time otpme-agent may cache the users private key (0 for unlimited)'),
                                },
                },

    'enable_key_caching'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user enable_key_caching {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Send the users private keys to the hosts the user logs in on.'),
                                },
                },

    'disable_key_caching'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user disable_key_caching {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Stop sending the users private keys to the hosts.'),
                                },
                },

    'get_sign_key_type'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user get_sign_key_type {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Get user sign key type'),
                                },
                },

    'get_enc_key_type'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user get_enc_key_type {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Get user encryption key type'),
                                },
                },

    'gen_keys'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user gen_keys [--server] [-b <bits>] [--sign-algo <algo>] [--encrypt-algo <algo>] [-n] [--stdin-pass] {user}'),
                    'cmd'   :   '-b :key_len: --server :key_mode=server: --sign-algo :"sign_algo": --encrypt-algo :"encrypt_algo": -n :encrypt_key=False: --stdin-pass :stdin_pass=True: <|object|>',
                    '_help' :   {
                                    'cmd'                               : _('Generate user\'s sign + encrypt key pairs'),
                                    '-b <bits>'                         : _('Key length in bits (e.g. 2048; only relevant for rsa)'),
                                    '--server'                          : _('Generate key pairs on server'),
                                    '-n'                                : _('Do not encrypt server side private keys'),
                                    '--sign-algo <algo>'                : _('Algorithm for the signing key (rsa|ed25519, default rsa)'),
                                    '--encrypt-algo <algo>'             : _('Algorithm for the encryption key (rsa|x25519, default rsa)'),
                                    '--stdin-pass'                      : _('Read passphrase for RSA private key from stdin'),
                                },
                },


    'del_keys'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user del_keys {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                               : _('Delete user\'s RSA key pair'),
                                },
                },


    'key_pass'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user key_pass [--stdin-pass] {user}'),
                    'cmd'   :   '--stdin-pass :stdin_pass=True: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Change password of user\'s private key.'),
                                    '--stdin-pass'          : _('Read passphrase from stdin'),
                                },
                },

    'sign_private_key'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user sign_private_key {user} {private_key}'),
                    'cmd'   :   '<|object|> <"private_key">',
                    '_help' :   {
                                    'cmd'                   : _('Set user\'s sign private key'),
                                },
                },

    'encrypt_private_key'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user encrypt_private_key {user} {private_key}'),
                    'cmd'   :   '<|object|> <"private_key">',
                    '_help' :   {
                                    'cmd'                   : _('Set user\'s encrypt private key'),
                                },
                },

    'sign_public_key'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user sign_public_key {user} {public_key}'),
                    'cmd'   :   '<|object|> <"public_key">',
                    '_help' :   {
                                    'cmd'                   : _('Set user\'s sign public key'),
                                },
                },

    'encrypt_public_key'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user encrypt_public_key {user} {public_key}'),
                    'cmd'   :   '<|object|> <"public_key">',
                    '_help' :   {
                                    'cmd'                   : _('Set user\'s encrypt public key'),
                                },
                },

    'import_sign_key'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user import_sign_key [--server] [-n] [--stdin-key] {user} [private_key_file]'),
                    'cmd'   :   '--server :key_mode=server: -n :encrypt_key=False: --stdin-key :stdin_key=True: <|object|> [file:private_key]',
                    '_help' :   {
                                    'cmd'                   : _('Import user\'s sign RSA key'),
                                    '-n'                    : _('Don\'t encrypt private key'),
                                    '--server'              : _('Save key on server.'),
                                    '--stdin-key'           : _('Read RSA private key from stdin'),
                                },
                },

    'import_encrypt_key'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user import_encrypt_key [--server] [-n] [--stdin-key] {user} [private_key_file]'),
                    'cmd'   :   '--server :key_mode=server: -n :encrypt_key=False: --stdin-key :stdin_key=True: <|object|> [file:private_key]',
                    '_help' :   {
                                    'cmd'                   : _('Import user\'s encrypt RSA key'),
                                    '-n'                    : _('Don\'t encrypt private key'),
                                    '--server'              : _('Save key on server.'),
                                    '--stdin-key'           : _('Read RSA private key from stdin'),
                                },
                },

    'dump_sign_key'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user dump_sign_key [-p] [-n] [--stdin-pass] {user}'),
                    'cmd'   :   '-p :private=True: -n :decrypt=True: --stdin-pass :stdin_pass=True: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Dump user\'s sign key to stdout'),
                                    '-p'                    : _('Dump private key (or pointer)'),
                                    '-n'                    : _('Dump private key unencrypted (if possible)'),
                                    '--stdin-pass'          : _('Read passphrase for RSA private key from stdin'),
                                },
                },

    'dump_encrypt_key'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user dump_encrypt_key [-p] [-n] [--stdin-pass] {user}'),
                    'cmd'   :   '-p :private=True: -n :decrypt=True: --stdin-pass :stdin_pass=True: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Dump user\'s encrypt key to stdout'),
                                    '-p'                    : _('Dump private key (or pointer)'),
                                    '-n'                    : _('Dump private key unencrypted (if possible)'),
                                    '--stdin-pass'          : _('Read passphrase for RSA private key from stdin'),
                                },
                },

    'gen_csr'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user gen_csr [--cn common_name] [--country country] [--state state] [--locality locality] [--organization organization] [--ou ou] [--email email] [--san-email addresses] [--key-usage usages] [--ext-key-usage usages] [--slot slot] [--stdin-pass] {user}'),
                    'cmd'   :   '--cn :"common_name": --country :"country": --state :"state": --locality :"locality": --organization :"organization": --ou :"ou": --email :"email": --san-email :"san_email": --key-usage :"key_usage": --ext-key-usage :"ext_key_usage": --slot :slot: --stdin-pass :stdin_pass=True: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Generate certificate signing request for user'),
                                    '--cn'                  : _('Common name of the request (default: the user)'),
                                    '--country'             : _('Country of the request (e.g. DE)'),
                                    '--state'               : _('State or province of the request'),
                                    '--locality'            : _('Locality of the request'),
                                    '--organization'        : _('Organization of the request'),
                                    '--ou'                  : _('Organizational unit of the request'),
                                    '--email'               : _('E-mail address of the request'),
                                    '--san-email'           : _('E-mail address(es) for the subject alternative name, comma separated'),
                                    '--key-usage'           : _('Key usage of the request, comma separated (e.g. digital_signature,key_encipherment)'),
                                    '--ext-key-usage'       : _('Extended key usage of the request, comma separated (e.g. email_protection)'),
                                    '--slot'                : _('YubiKey PIV slot to request a certificate for'),
                                    '--stdin-pass'          : _('Read passphrase for RSA private key from stdin'),
                                },
                },


    'sign_data'    : {
                    # This command is not intended to be used by the user directly.
                    # It is called internally when running otpme-tool sign command.
                    'internal'  : True,
                    'cmd'   :   '--data :"data": --stdin-data :stdin_data=True: --digest :"digest": --stdin-pass :stdin_pass=True: <|object|>',
                },


    'encrypt'    : {
                    # This command is not intended to be used by the user directly.
                    # It is called internally when running otpme-tool encrypt command.
                    'internal'  : True,
                    'cmd'   :   '--data :"data": --stdin-data :stdin_data=True: --stdin-pass :stdin_pass=True: <|object|>',
                },


    'decrypt'    : {
                    # This command is not intended to be used by the user directly.
                    # It is called internally when running otpme-tool decrypt command.
                    'internal'  : True,
                    'cmd'   :   '--data :"data": --stdin-data :stdin_data=True: --stdin-pass :stdin_pass=True: <|object|>',
                },


    'deploy_token'    : {
                    # This command is not intended to be used by the user directly.
                    # It is called internally when running otpme-token deploy command.
                    'internal'  : True,
                    'cmd'   :   '<|object|> <"token_name"> <"token_type">',
                },

    'add_token'    : {
                    # This command is not intended to be used by the user directly.
                    # It is called internally when running otpme-token deploy command.
                    'internal'  : True,
                    '_cmd_usage_help' : _('Usage: otpme-user add_token [-r] [--no-qrcode] [--enable-mschap] [--token-type <token_type>] [--name <token_name>] [--destination <dst_token>] [--password <password>] [--weak-password] {user}'),
                    'cmd'   :   '-r :replace=True: --no-qrcode :gen_qrcode=False: --enable-mschap :enable_mschap=True: --name :"token_name": --token-type :"token_type": --destination :"destination_token": --password :"password": --weak-password :weak_password=True: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Add new token.'),
                                    '--name'                : _('Token name.'),
                                    '--token-type'          : _('Token type.'),
                                    '--password <password>' : _('Set token password (for password tokens).'),
                                    '--weak-password'       : _('Allow a password the password policy rejects (needs force_password ACL).'),
                                    '-r'                    : _('Replace existing token and keep its UUID.'),
                                },
                },

    'del_token'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user del_token [--no-trash] {user} {token}'),
                    'cmd'   :   '--no-trash :add_to_trash=False: <|object|> <"token_name">',
                    '_help' :   {
                                    'cmd'                   : _('Delete token'),
                                    '--no-trash'            : _('Delete without moving the object to the trash.'),
                                },
                },

    'get_config'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user get_config {user} {parameter}'),
                    'cmd'   :   '<|object|> <"parameter">',
                    '_help' :   {
                                    'cmd'                   : _('Get config parameter.'),
                                },
                },
    'show_oid'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user show_oid [--full] {user}'),
                    'cmd'   :   '--full :full=True: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show the OID of the object.'),
                                    '--full'                : _('Show the full OID.'),
                                },
                },
    'show_uuid'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user show_uuid {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show the UUID of the object.'),
                                },
                },
    'changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user changelog {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show object changelog.'),
                                },
                },
    'edit_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user edit_changelog {user} {entry_id} {comment}'),
                    'cmd'   :   '<|object|> <entry_id> <"comment">',
                    '_help' :   {
                                    'cmd'                   : _('Edit changelog entry comment.'),
                                },
                },
    'del_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user del_changelog {user} {entry_id}'),
                    'cmd'   :   '<|object|> <entry_id>',
                    '_help' :   {
                                    'cmd'                   : _('Remove changelog entry comment.'),
                                },
                },
    'clear_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user clear_changelog {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Clear object changelog.'),
                                },
                },

    'touch'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user touch {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Touch user (e.g. migrate).'),
                                },
                },

    'enable_auto_mount'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user auto_mount {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable user to login even if e.g. accessgroup is disabled.'),
                                },
                },

    'disable_auto_mount'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user auto_mount {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable user to login even if e.g. accessgroup is disabled.'),
                                },
                },

    'enable_admin_access'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user enable_admin_access {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable admin access (temporary-password self-service) for the user via the SSO portal.'),
                                },
                },

    'disable_admin_access'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user disable_admin_access {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable admin access for the user and purge any active temporary passwords.'),
                                },
                },

    'enable_disabled_login'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user enable_disabled_login {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable user to login even if e.g. accessgroup is disabled.'),
                                },
                },

    'disable_disabled_login'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user disable_disabled_login {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable user to login even if e.g. accessgroup is disabled.'),
                                },
                },

    'enable'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user enable [--share-notify] [--no-share-notify] [--no-persist-mount] {user}'),
                    'cmd'   :   '--share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --no-persist-mount :persist_mount=False: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable user'),
                                    '--share-notify'        : _('Send notification to all online hosts on new share permissions.'),
                                    '--no-share-notify'     : _('Dont send notification to all online hosts on new share permissions.'),
                                    '--no-persist-mount'    : _('Do not persist new share mount on hosts.'),
                                },
                },

    'disable'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user disable [--share-notify] [--no-share-notify] [--no-persist-mount] {user}'),
                    'cmd'   :   '--share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --no-persist-mount :persist_mount=False: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable user'),
                                    '--share-notify'        : _('Send notification to all online hosts on revoked share permissions.'),
                                    '--no-share-notify'     : _('Dont send notification to all online hosts on revoked share permissions.'),
                                    '--no-persist-mount'    : _('Keep persisted share mount on hosts (transient unmount only).'),
                                },
                },

    'auto_disable'          : {
                    '_cmd_usage_help' : _('Usage: otpme-user auto_disable [-u] {user} {time}'),
                    'cmd'   :   '-u :unused=True: <|object|> <auto_disable>',
                    '_help' :   {
                                    'cmd'                   : _('Change auto disable value (e.g "+30D" or "09:53 13.06.2023", 0 removes it).'),
                                    '-u'                    : _('Disable object if it was unused for the given time.'),
                                },
                },

    'auto_delete'           : {
                    '_cmd_usage_help' : _('Usage: otpme-user auto_delete [-u] {user} {time}'),
                    'cmd'   :   '-u :unused=True: <|object|> <auto_delete>',
                    '_help' :   {
                                    'cmd'                   : _('Change auto delete value (e.g "+30D" or "09:53 13.06.2023", 0 removes it).'),
                                    '-u'                    : _('Delete object if it was unused for the given time.'),
                                },
                },

    'rename'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user rename {user} {new_name}'),
                    'cmd'   :   '<|object|> <"new_name">',
                    '_help' :   {
                                    'cmd'                   : _('Rename user'),
                                },
                },

     'config'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user config [-d] [-a] {user} {param} [value]'),
                    'cmd'   :   '-d :delete=True: -a :append=True: <|object|> <"parameter"> [value]',
                    '_help' :   {
                                    'cmd'                   : _('Add config parameter to user.'),
                                    '-a'                    : _('Append value to config parameter.'),
                                    '-d'                    : _('Delete config parameter.'),
                                },
                },

    'show_config'      : {
                    '_cmd_usage_help' : _('Usage: otpme-user show_config {user} [parameter]'),
                    'cmd'   :   '<|object|> ["parameter"]',
                    '_help' :   {
                                    'cmd'                   : _('Show user config parameters'),
                                },
                },

     'add_extension'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user add_extension {user} {extension}'),
                    'cmd'   :   '<|object|> <"extension">',
                    '_help' :   {
                                    'cmd'                   : _('Add extension to user'),
                                },
                },

     'remove_extension'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user remove_extension {user} {extension}'),
                    'cmd'   :   '<|object|> <"extension">',
                    '_help' :   {
                                    'cmd'                   : _('Remove extension from user'),
                                },
                },

     'add_attribute'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user add_attribute [-i <position>] {user} {attribute}=[value]'),
                    'cmd'   :   '-i :position: <|object|> <attribute>=[value]',
                    '_help' :   {
                                    'cmd'                   : _('Add (ldap) attribute to user'),
                                    '-i <position>'         : _('Insert multi-value attribute at position.'),
                                },
                },

     'modify_attribute'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user modify_attribute {user} {attribute} {old_value} {new_value}'),
                    'cmd'   :   '<|object|> <"attribute"> <old_value> <new_value>',
                    '_help' :   {
                                    'cmd'                   : _('Modify (ldap) attribute of user'),
                                },
                },

     'del_attribute'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user del_attribute {user} {attribute}=[value]'),
                    'cmd'   :   '<|object|> <attribute>=[value]',
                    '_help' :   {
                                    'cmd'                   : _('Delete (ldap) attribute from user'),
                                },
                },

     'add_object_class'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user add_object_class {user} {object_class}'),
                    'cmd'   :   '<|object|> <"object_class">',
                    '_help' :   {
                                    'cmd'                   : _('Add (ldap) object class to user'),
                                },
                },

     'del_object_class'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user del_object_class {user} {object_class}'),
                    'cmd'   :   '<|object|> <"object_class">',
                    '_help' :   {
                                    'cmd'                   : _('Delete (ldap) object class from user'),
                                },
                },

     'show_ldif'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user show_ldif {user} [-a attribute1,attribute2]'),
                    'cmd'   :   '<|object|> -a :[attributes]:',
                    '_help' :   {
                                    'cmd'                   : _('Show LDIF representation of user'),
                                    '-a'                    : _('Show only given LDIF attributes'),
                                },
                },

    'add_acl'   : {
                    '_cmd_usage_help' : _('Usage: otpme-user add_acl [-r -a] {user} {role|token} {role_path|token_path} {acl[:value][,acl[:value]]}'),
                    'cmd'   :   '-r :recursive_acls=True: -a :apply_default_acls=True: <|object|> <"owner_type"> <"owner_name"> <[acls]>',
                    '_help' :   {
                                    'cmd'                   : _('Add ACL to user'),
                                    '-r'                    : _('Set ACL recursive (to user tokens)'),
                                    '-a'                    : _('Apply default ACLs to existing tokens'),
                                },
                },

    'del_acl'   : {
                    '_cmd_usage_help' : _('Usage: otpme-user del_acl  [-r -a] {user} {acl[,acl]}'),
                    'cmd'   :   '-r :recursive_acls=True: -a :apply_default_acls=True: <|object|> <[acls]>',
                    '_help' :   {
                                    'cmd'                   : _('Delete ACL from user'),
                                    '-r'                    : _('Delete ACL recursive (from user tokens)'),
                                    '-a'                    : _('Delete default ACLs from existing tokens'),
                                },
                },

    'list_acls'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user list_acls {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List ACLs set on this user.'),
                                },
                },


    'enable_acl_inheritance'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user enable_acl_inheritance {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable ACL inheritance for user'),
                                },
                },


    'disable_acl_inheritance'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user disable_acl_inheritance {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable ACL inheritance for user'),
                                },
                },

    'move'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user move [--keep-acls] {user} {unit}'),
                    'cmd'   :   '--keep-acls :keep_acls=True: <|object|> <"new_unit">',
                    '_help' :   {
                                    'cmd'                   : _('Change user\'s unit'),
                                    '--keep-acls'           : _('Keep object ACLs.'),
                                },
                },


    'remove_orphans'   : {
                    '_cmd_usage_help' : _('Usage: otpme-user remove_orphans [-r] {user}'),
                    'cmd'   :   '-r :recursive=True: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Remove orphan UUIDs'),
                                    '-r'                    : _('Remove orphan UUIDs recursive'),
                                },
                },


    'description'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user description {user} [description]'),
                    'cmd'   :   '<|object|> ["description"]',
                    '_help' :   {
                                    'cmd'                   : _('Set user description'),
                                },
                },

    'info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user info [--purpose <purpose>] [--language <language>] {user} [info]'),
                    'cmd'   :   '--purpose :"purpose": --language :"language": <|object|> ["info"]',
                    '_help' :   {
                                    'cmd'                   : _('Set user info'),
                                    '--purpose <purpose>'   : _('Change info for purpose.'),
                                    '--language <lang>'     : _('Change info for language.'),
                                },
                },

    'dump_info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user dump_info [--purpose <purpose>] [--language <language>] {user}'),
                    'cmd'   :   '--purpose :"purpose": --language :"language": <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Dump user info'),
                                    '--purpose <purpose>'   : _('Dump info for purpose.'),
                                    '--language <lang>'     : _('Dump info for language.'),
                                },
                },

    'show_info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user show_info {user}'),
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
                    '_cmd_usage_help' : _('Usage: otpme-user export [--password <password>] {user}'),
                    'cmd'   :   '--password :"password": <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Export user config to stdout.'),
                                    '--password <password>' : _('Encrypt object config with password.'),
                                },
                },

    'add_policy'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user add_policy {user} {policy}'),
                    'cmd'   :   '<|object|> <"policy_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add policy to user'),
                                },
                },

    'remove_policy'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user remove_policy {user} {policy}'),
                    'cmd'   :   '<|object|> <"policy_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove policy from user'),
                                },
                },

    'list_policies'   : {
                    '_cmd_usage_help' : _('Usage: otpme-user list_policies [--return-type <type>] [--policy-types <type1,type2>] {user}'),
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
    'group'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user group {user} {group}'),
                    'cmd'   :   '<|object|> <"new_group">',
                    '_help' :   {
                                    'cmd'                   : _('Change user\'s default group'),
                                },
                },


    'unblock'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user unblock {user} [accessgroup]'),
                    'cmd'   :   '<|object|> ["access_group"]',
                    '_help' :   {
                                    'cmd'                   : _('Unblock user for an given accessgroup or for all'),
                                },
                },

    'show_sso_terms'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user show_sso_terms {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show the terms of use the user accepted at the SSO portals.'),
                                },
                },

    'reset_sso_terms'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user reset_sso_terms {user} [site]'),
                    'cmd'   :   '<|object|> ["site"]',
                    '_help' :   {
                                    'cmd'                   : _('Forget the accepted terms of use of one site or of all, so the portal asks again.'),
                                },
                },


    'auth_script'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user auth_script {user} {auth_script} -- [script_options]'),
                    'cmd'   :   '<|object|> <"auth_script"> ["script_options"]',
                    '_help' :   {
                                    'cmd'                   : _('Change user\'s authorization script'),
                                },
                },


    'enable_auth_script'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user enable_auth_script {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable user\'s authorization script'),
                                },
                },


    'disable_auth_script'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user disable_auth_script {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable user\'s authorization script'),
                                },
                },


    'get_key_script'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user get_key_script {user} [name|uuid]'),
                    'cmd'   :   '<|object|> ["return_type"]',
                    '_help' :   {
                                    'cmd'                   : _('Get user\'s key script name or UUID'),
                                },
                },

    'key_script'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user key_script {user} [key_script] -- [script_options]'),
                    'cmd'   :   '<|object|> ["key_script"] ["script_options"]',
                    '_help' :   {
                                    'cmd'                   : _('Change user\'s key script'),
                                },
                },

    'agent_script'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user agent_script {user} [agent_script] -- [script_options]'),
                    'cmd'   :   '<|object|> ["agent_script"] ["script_options"]',
                    '_help' :   {
                                    'cmd'                   : _('Change user\'s agent script'),
                                },
                },

    'login_script'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user login_script {user} [login_script] -- [script_options]'),
                    'cmd'   :   '<|object|> ["login_script"] ["script_options"]',
                    '_help' :   {
                                    'cmd'                   : _('Change user\'s login script'),
                                },
                },

    'enable_login_script'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user enable_login_script {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable user\'s login script'),
                                },
                },


    'disable_login_script'    : {
                    '_cmd_usage_help' : _('Usage: otpme-user disable_login_script {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable user\'s login script'),
                                },
                },

    'find_groups'   : {
                    '_cmd_usage_help' : _('Usage: otpme-user find_groups [--return-type <type>] {user}'),
                    'cmd'   :   '--return-type :"return_type": [|object|]',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                       : _('Find groups this user is assigned to.'),
                                    '--return-type'             : _('Attribute to return.'),
                                },
                },
    'list_tokens'   : {
                    'internal'  : True,
                    '_cmd_usage_help' : _('Usage: otpme-user list_tokens [--return-type <type>] [--token-types <hotp,totp>] {user}'),
                    'cmd'   :   '--return-type :"return_type": --token-types :[token_types]: [|object|]',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                       : _('List user\'s tokens.'),
                                    '--return-type'             : _('Attribute to return.'),
                                    '--token-types <hotp,totp>' : _('Token types to list.'),
                                },
                },
    'find_roles'   : {
                    '_cmd_usage_help' : _('Usage: otpme-user find_roles [--return-type <type>] {user}'),
                    'cmd'   :   '--return-type :"return_type": [|object|]',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('Find roles this user is assigned to.'),
                                    '--return-type'         : _('Attribute to return.'),
                                },
                },
    'find_signatures'   : {
                    '_cmd_usage_help' : _('Usage: otpme-user find_signatures [--return-type <type>] [--object-types <script,token>] {user}'),
                    'cmd'   :   '--return-type :"return_type": --object-types :[object_types]: [|object|]',
                    'ovals' :   {
                                'return_type'   : ['name', 'rel_path', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                           : _('Find objects this user has signed.'),
                                    '--return-type'                 : _('Attribute to return.'),
                                    '--object-types <token,script>' : _('Object types to search.'),
                                },
                },
    'photo'      : {
                    '_cmd_usage_help' : _('Usage: otpme-user photo {user} {image_path}'),
                    'cmd'   :   '<|object|> <file:image_data>',
                    '_help' :   {
                                    'cmd'                   : _('Add user photo (jpeg).'),
                                },
                },

    'dump_photo'      : {
                    '_cmd_usage_help' : _('Usage: otpme-user dump_photo {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Dump user photo as base64.'),
                                },
                },

    'del_photo'      : {
                    '_cmd_usage_help' : _('Usage: otpme-user del_photo {user}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Delete user photo.'),
                                },
                },
    }

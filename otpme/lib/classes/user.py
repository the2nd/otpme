# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import time
import magic
import base64
import datetime
from typing import List
from typing import Union

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {__name__}")
        msg = msg.format(__name__=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import re
from otpme.lib import oid
from otpme.lib import jwt
from otpme.lib import cli
from otpme.lib import json
from otpme.lib import trash
from otpme.lib import stuff
from otpme.lib import config
from otpme.lib import backend
from otpme.lib import otpme_acl
from otpme.lib.idle import notify
from otpme.lib import encryption
from otpme.lib.humanize import units
from otpme.lib.encryption import aes
from otpme.lib import sign_key_cache
from otpme.lib.audit import audit_log
from otpme.lib.audit import emit_audit
from otpme.lib.changelog import object_changelog
from otpme.lib import multiprocessing
from otpme.lib.locking import object_lock
from otpme.lib.otpme_acl import check_acls
from otpme.lib.otpme_acl import denied_msg
from otpme.lib.encoding.base import encode
from otpme.lib.encoding.base import decode
from otpme.lib.encryption.rsa import RSAKey
from otpme.lib.job.callback import JobCallback
from otpme.lib.register import register_module
from otpme.lib.encryption import hash_password
from otpme.lib.typing import match_class_typing
from otpme.lib.policy import one_time_policy_run
from otpme.lib.otpme_acl import check_special_user
from otpme.lib.classes.realm import ADMIN_USER
from otpme.lib.classes.otpme_object import OTPmeObject
from otpme.lib.classes.auth_handler import AuthHandler
from otpme.lib.protocols.utils import register_commands
from otpme.lib.classes.data_objects.used_sotp import UsedSOTP
from otpme.lib.classes.data_objects.failed_pass import FailedPass
from otpme.lib.classes.data_objects.otpme_job import OTPmeTreeJob
from otpme.lib.classes.otpme_object import run_pre_post_add_policies
from otpme.lib.classes.otpme_object import name_len_setter
from otpme.lib.classes.otpme_object import uuid_orphans

from otpme.lib.classes.otpme_object import \
    get_acls as _get_acls
from otpme.lib.classes.otpme_object import \
    get_value_acls as _get_value_acls
from otpme.lib.classes.otpme_object import \
    get_default_acls as _get_default_acls
from otpme.lib.classes.otpme_object import \
    get_recursive_default_acls as _get_recursive_default_acls

from otpme.lib.exceptions import *

default_callback = config.get_callback()

logger = config.logger

read_acls = [
            "sign",
            "verify",
            "encrypt",
            "decrypt",
        ]

write_acls = [
            #"deploy",
            "gen_keys",
            "del_keys",
            # import_sign_key() and import_encrypt_key() ask for these
            # and they were in no list, so nobody but an admin could
            # import a key. otpme-user(1) named them all along.
            "import_sign_key",
            "import_encrypt_key",
            "unblock",
            "set_temp_password",
            # On a template: add a user with --template from it, and
            # set it in an objecttemplates policy.
            "use",
        ]

read_value_acls = {
            "view"      : [
                        # Which script a user has is no secret: "view"
                        # shows them, as a plain "view" does.
                        "key_script",
                        "auth_script",
                        "agent_script",
                        "login_script",
                        # "tokens" and not "token": list_tokens() asks
                        # for "view:tokens", nothing asks for the
                        # singular, and a view ACL that shows a list
                        # is named in the plural.
                        "tokens",
                        "group",
                        "session",
                        "auto_mount",
                        "key_cache_time",
                        "key_caching",
                        "sso_terms",
                        ],
            # A public key is for everybody, get_sign_key() and
            # get_encrypt_key() ask only for the private one.
            "dump"      : [
                        "photo",
                        "sign_private_key",
                        "encrypt_private_key",
                        ],
            # The other direction: not what this user holds, but who
            # holds the tokens of this user.
            "find"      : [
                        "roles",
                        "groups",
                        "signatures",
                        ],
        }

write_value_acls = {
                    "add"       : [
                                "token",
                                "photo",
                                ],
                    "delete"    : [
                                "token",
                                "photo",
                                "session",
                                "sso_terms",
                                ],
                    "deploy"    : [
                                "token",
                                ],
                    "set"      : [
                                "config",
                                ],
                    "edit"      : [
                                "group",
                                "key_mode",
                                "key_cache_time",
                                "private_key_pass",
                                "sign_public_key",
                                "encrypt_public_key",
                                "sign_private_key",
                                "encrypt_private_key",
                                "key_script",
                                "auth_script",
                                "agent_script",
                                "login_script",
                                "language",
                                ],
                    # A token is enabled, disabled and renamed by the
                    # ACLs on the token, not on its user.
                    "enable"    : [
                                "disabled_login",
                                "auth_script",
                                "login_script",
                                "auto_mount",
                                "admin_access",
                                "key_caching",
                                ],
                    "disable"   : [
                                "disabled_login",
                                "auth_script",
                                "login_script",
                                "auto_mount",
                                "admin_access",
                                "key_caching",
                                ],
        }

default_acls = []

recursive_default_acls = []

commands = {
    'add'   : {
            'default'    : {
                'missing'    : {
                    'method'            : 'add',
                    'args'              : [],
                    'oargs'             : ['add_default_token', 'default_token', 'default_token_type', 'default_role', 'default_roles', 'groups', 'unit', 'group', 'template_object', 'template_name', 'no_template', 'gen_qrcode', 'no_token_infos', 'password', 'weak_password', 'ldif_attributes'],
                    'job_type'          : 'process',
                    },
                'exists'    : {
                    'method'            : 'add',
                    'job_type'          : 'process',
                    },
                },
            },
    'get_config'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_config_parameter',
                    'args'              : ['parameter'],
                    'dargs'             : {'verify_acls':True},
                    'job_type'          : 'process',
                    },
                },
            },
    'changelog'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'show_changelog',
                    'job_type'          : 'process',
                    },
                },
            },
    'show_oid'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'show_oid',
                    'oargs'             : ['full'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'show_uuid'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'show_uuid',
                    'job_type'          : 'thread',
                    },
                },
            },
    'edit_changelog'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'edit_changelog',
                    'args'              : ['entry_id', 'comment'],
                    'job_type'          : 'process',
                    },
                },
            },
    'del_changelog'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'del_changelog',
                    'args'              : ['entry_id'],
                    'job_type'          : 'process',
                    },
                },
            },
    'clear_changelog'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'clear_changelog',
                    'job_type'          : 'process',
                    },
                },
            },
    'touch'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'touch',
                    'job_type'          : 'process',
                    },
                },
            },
    'list'   : {
            'default'    : {
                'missing'    : {
                    'method'            : cli.list_getter("user"),
                    'oargs'              : [
                                        'reverse',
                                        'show_all',
                                        'attribute',
                                        'search_regex',
                                        'sort_by',
                                        'show_templates',
                                        ],
                    'job_type'          : None,
                    },
                'exists'    : {
                    'method'            : cli.list_getter("user"),
                    'oargs'              : [
                                        'reverse',
                                        'show_all',
                                        'attribute',
                                        'search_regex',
                                        'sort_by',
                                        'show_templates',
                                        ],
                    'job_type'          : None,
                    },
                },
            },
    'show'   : {
            'default'    : {
                'missing'    : {
                    'method'            : cli.show_getter("user"),
                    'oargs'              : [
                                        'max_len',
                                        'show_all',
                                        'output_fields',
                                        'max_policies',
                                        'limit',
                                        'search_regex',
                                        'sort_by',
                                        'reverse',
                                        'header',
                                        'csv',
                                        'csv_sep',
                                        'realm',
                                        'site',
                                        'show_templates',
                                        ],
                    'job_type'          : 'thread',
                    },
                'exists'    : {
                    'method'            : 'show',
                    'args'              : ['realm'],
                    'oargs'             : ['token_name'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'del'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'delete',
                    'oargs'             : ['add_to_trash'],
                    'job_type'          : 'process',
                    },
                },
            },
    'show_config'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'show_config_parameters',
                    'oargs'              : ['parameter'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'enable'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable',
                    'oargs'             : ['share_notifications', 'persist_mount'],
                    'job_type'          : 'process',
                    },
                },
            },
    'disable'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable',
                    'oargs'             : ['share_notifications', 'persist_mount'],
                    'job_type'          : 'process',
                    },
                },
            },
    'auto_disable'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_auto_disable',
                    'args'              : ['auto_disable'],
                    'oargs'             : ['unused'],
                    'job_type'          : 'process',
                    },
                },
            },
    'auto_delete'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_auto_delete',
                    'args'              : ['auto_delete'],
                    'oargs'             : ['unused'],
                    'job_type'          : 'process',
                    },
                },
            },
    'rename'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'rename',
                    'args'              : ['new_name'],
                    'job_type'          : 'process',
                    },
                },
            },
    'move'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'move',
                    'args'              : ['new_unit'],
                    'oargs'             : ['default_group', 'keep_acls'],
                    'job_type'          : 'process',
                    },
                },
            },
    'enable_acl_inheritance'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_acl_inheritance',
                    'job_type'          : 'process',
                    },
                },
            },
    'disable_acl_inheritance'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_acl_inheritance',
                    'job_type'          : 'process',
                    },
                },
            },
    'group'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_group',
                    'args'              : ['new_group'],
                    'job_type'          : 'process',
                    },
                },
            },
    'enable_auto_mount'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_auto_mount',
                    'job_type'          : 'thread',
                    },
                },
            },
    'disable_auto_mount'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_auto_mount',
                    'job_type'          : 'thread',
                    },
                },
            },
    'enable_admin_access'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_admin_access',
                    'job_type'          : 'thread',
                    },
                },
            },
    'disable_admin_access'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_admin_access',
                    'job_type'          : 'thread',
                    },
                },
            },
    'enable_disabled_login'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_disabled_login',
                    'job_type'          : 'thread',
                    },
                },
            },
    'disable_disabled_login'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_disabled_login',
                    'job_type'          : 'thread',
                    },
                },
            },
    'unblock'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'unblock',
                    'oargs'             : ['access_group'],
                    'job_type'          : 'process',
                    },
                },
            },
    'show_sso_terms'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'show_sso_terms',
                    'job_type'          : 'thread',
                    },
                },
            },
    'reset_sso_terms'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'reset_sso_terms',
                    'oargs'             : ['site'],
                    'job_type'          : 'process',
                    },
                },
            },
    'disable_sessions'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_sessions',
                    'job_type'          : 'process',
                    },
                },
            },
    'key_script'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_key_script',
                    'oargs'             : ['key_script', 'script_options'],
                    'job_type'          : 'process',
                    },
                },
            },
    'get_key_script'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_key_script',
                    'oargs'             : ['return_type'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'get_ssh_script'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_ssh_script',
                    'oargs'             : ['return_type'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'agent_script'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_agent_script',
                    'oargs'             : ['agent_script', 'script_options'],
                    'job_type'          : 'process',
                    },
                },
            },
    'login_script'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_login_script',
                    'oargs'             : ['login_script', 'script_options'],
                    'job_type'          : 'process',
                    },
                },
            },
    'enable_login_script'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_login_script',
                    'job_type'          : 'process',
                    },
                },
            },
    'disable_login_script'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_login_script',
                    'job_type'          : 'process',
                    },
                },
            },
    'auth_script'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_auth_script',
                    'oargs'             : ['auth_script', 'script_options'],
                    'job_type'          : 'process',
                    },
                },
            },
    'enable_auth_script'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_auth_script',
                    'job_type'          : 'process',
                    },
                },
            },
    'disable_auth_script'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_auth_script',
                    'job_type'          : 'process',
                    },
                },
            },
    'deploy_token'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'deploy_token',
                    'oargs'             : ['token_name', 'token_type', 'smartcard_type', 'deploy_data', 'pre_deploy', 'pre_deploy_args', 'replace'],
                    # Cannot run in process because we need object from cache on the second run.
                    'job_type'          : 'thread',
                    },
                },
            },
    'add_token'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_token',
                    'args'              : ['token_name'],
                    'oargs'             : ['token_type', 'destination_token', 'replace', 'gen_qrcode', 'mode', 'enable_mschap', 'password', 'weak_password', 'public_key'],
                    'job_type'          : 'process',
                    },
                },
            },
    'del_token'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'del_token',
                    'args'              : ['token_name'],
                    # otpme-token del is sent as this command (see
                    # CommandHandler.handle_token_add_del_command), with
                    # what token del takes. Not listed here it never
                    # reached the token: --no-trash put it in the trash.
                    'oargs'             : ['add_to_trash'],
                    'job_type'          : 'process',
                    },
                },
            },
    'key_mode'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_key_mode',
                    'args'              : ['key_mode'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'get_key_mode'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_key_mode',
                    'job_type'          : 'thread',
                    },
                },
            },
    'key_cache_time'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_key_cache_time',
                    'args'              : ['key_cache_time'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'enable_key_caching'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_key_caching',
                    'job_type'          : 'thread',
                    },
                },
            },
    'disable_key_caching'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_key_caching',
                    'job_type'          : 'thread',
                    },
                },
            },
    'get_sign_key_type'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_sign_key_type',
                    'job_type'          : 'thread',
                    },
                },
            },
    'get_enc_key_type'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_enc_key_type',
                    'job_type'          : 'thread',
                    },
                },
            },
    'gen_keys'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'gen_keys',
                    'oargs'         : [
                                        'key_mode',
                                        'encrypt_key',
                                        'key_len',
                                        'sign_algo',
                                        'encrypt_algo',
                                        'aes_key',
                                        'aes_key_enc',
                                        'stdin_pass',
                                    ],
                    'job_type'          : 'process',
                    },
                },
            },
    'del_keys'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'del_keys',
                    'job_type'          : 'thread',
                    },
                },
            },
    'key_pass'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_key_pass',
                    'job_type'          : 'process',
                    },
                },
            },
    'sign_private_key'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_sign_private_key',
                    'oargs'             : ['private_key'],
                    'job_type'          : 'process',
                    },
                },
            },
    'encrypt_private_key'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_encrypt_private_key',
                    'oargs'             : ['private_key'],
                    'job_type'          : 'process',
                    },
                },
            },
    'sign_public_key'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_sign_public_key',
                    'oargs'             : ['public_key'],
                    'job_type'          : 'process',
                    },
                },
            },
    'encrypt_public_key'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_encrypt_public_key',
                    'oargs'             : ['public_key'],
                    'job_type'          : 'process',
                    },
                },
            },
    'import_sign_key'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'import_sign_key',
                    'args'              : ['private_key'],
                    'oargs'             : ['encrypt_key', 'aes_key'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'import_encrypt_key'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'import_encrypt_key',
                    'args'              : ['private_key'],
                    'oargs'             : ['encrypt_key', 'aes_key'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'dump_sign_key'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_sign_key',
                    'oargs'             : ['private', 'decrypt', 'aes_key'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'dump_encrypt_key'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_encrypt_key',
                    'oargs'             : ['private', 'decrypt', 'aes_key'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'sign_data'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'sign_data',
                    'oargs'             : ['data', 'digest', 'aes_key'],
                    'job_type'          : 'process',
                    },
                },
            },
    'verify'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'verify',
                    'oargs'             : ['data', 'digest'],
                    'job_type'          : 'process',
                    },
                },
            },
    'encrypt'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'encrypt',
                    'oargs'             : ['data'],
                    'job_type'          : 'process',
                    },
                },
            },
    'decrypt'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'decrypt',
                    'oargs'             : ['data', 'aes_key'],
                    'job_type'          : 'process',
                    },
                },
            },
    'list_policies'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_policies',
                    'job_type'          : 'thread',
                    'oargs'             : ['return_type', 'policy_types'],
                    'dargs'             : {'return_type':'name', 'ignore_hooks':True},
                    },
                },
            },
    'find_groups'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'find_groups',
                    'job_type'          : 'thread',
                    'oargs'             : ['return_type'],
                    'dargs'             : {'return_type':'name'},
                    },
                },
            },
    'list_tokens'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_tokens',
                    'job_type'          : 'thread',
                    'oargs'             : ['return_type', 'token_types'],
                    'dargs'             : {'return_type':'name'},
                    },
                },
            },
    'find_roles'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'find_roles',
                    'job_type'          : 'thread',
                    'oargs'             : ['return_type'],
                    'dargs'             : {'return_type':'name'},
                    },
                },
            },
    'find_signatures'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'find_signatures',
                    'job_type'          : 'thread',
                    'oargs'             : ['return_type', 'object_types'],
                    'dargs'             : {'return_type':'full_oid'},
                    },
                },
            },
    'add_extension'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_extension',
                    'args'              : ['extension'],
                    'job_type'          : 'process',
                    },
                },
            },
    'remove_extension'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_extension',
                    'args'              : ['extension'],
                    'job_type'          : 'process',
                    },
                },
            },
    'add_attribute'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_attribute',
                    'args'              : ['attribute'],
                    'oargs'             : ['position', 'value'],
                    'job_type'          : 'process',
                    },
                },
            },
    'modify_attribute'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'modify_attribute',
                    'args'              : ['attribute', 'old_value', 'new_value'],
                    'job_type'          : 'process',
                    },
                },
            },
    'del_attribute'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'del_attribute',
                    'args'              : ['attribute'],
                    'oargs'             : ['value'],
                    'job_type'          : 'process',
                    },
                },
            },
    'add_object_class'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_object_class',
                    'args'              : ['object_class'],
                    'job_type'          : 'process',
                    },
                },
            },
    'del_object_class'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'del_object_class',
                    'args'              : ['object_class'],
                    'job_type'          : 'process',
                    },
                },
            },
    'add_acl'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_acl',
                    'cache_update_interval' : 30,
                    'args'              : ['owner_type', 'owner_name', 'acls', 'recursive_acls', 'apply_default_acls',],
                    'dargs'             : {'recursive_acls':False, 'apply_default_acls':False},
                    'job_type'          : 'process',
                    },
                },
            },
    'del_acl'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'del_acl',
                    'cache_update_interval' : 30,
                    'args'              : ['acls'],
                    'oargs'             : ['recursive_acls', 'apply_default_acls'],
                    'dargs'             : {'recursive_acls':False, 'apply_default_acls':False},
                    'job_type'          : 'process',
                    },
                },
            },
    'add_policy'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_policy',
                    'args'              : ['policy_name'],
                    'job_type'          : 'process',
                    },
                },
            },
    'remove_policy'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_policy',
                    'args'              : ['policy_name'],
                    'job_type'          : 'process',
                    },
                },
            },
    'language'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_language',
                    'oargs'             : ['language'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'description'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_description',
                    'oargs'             : ['description'],
                    'job_type'          : 'process',
                    },
                },
            },
    'info'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_info',
                    'oargs'             : ['info', 'purpose', 'language'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'dump_info'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'dump_info',
                    'oargs'             : ['purpose', 'language'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'show_info'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'show_info',
                    'job_type'          : 'thread',
                    },
                },
            },
    'photo'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_photo',
                    'args'              : ['image_data'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'dump_photo'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'dump_photo',
                    'job_type'          : 'thread',
                    },
                },
            },
    'del_photo'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'del_photo',
                    'job_type'          : 'thread',
                    },
                },
            },
    'export'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'export_config',
                    'oargs'             : ['password'],
                    'job_type'          : 'process',
                    },
                },
            },
    'remove_orphans'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_orphans',
                    'oargs'             : ['recursive'],
                    'job_type'          : 'process',
                    },
                },
            },
    '_show_config'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'show_config',
                    'job_type'          : 'thread',
                    },
                },
            },
    '_list_valid_object_classes'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_valid_object_classes',
                    'job_type'          : 'thread',
                    },
                },
            },
    '_list_valid_attributes'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_valid_attributes',
                    'job_type'          : 'thread',
                    },
                },
            },
    '_show_object_classes'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_object_classes',
                    'job_type'          : 'thread',
                    },
                },
            },
    'show_ldif'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_ldif',
                    'oargs'             : ['attributes'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'list_acls'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_acls',
                    'job_type'          : 'thread',
                    },
                },
            },
    'config'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'set_config_param',
                    'args'              : ['parameter'],
                    'oargs'             : ['value', 'append', 'delete'],
                    'job_type'          : 'thread',
                    },
                },
            },
    }

def get_acls(**kwargs):
    acls = _get_acls(read_acls, write_acls, **kwargs)
    return acls

def get_value_acls(split=False, **kwargs):
    from otpme.lib.extensions import utils
    result = _get_value_acls(read_value_acls, write_value_acls, split=split, **kwargs)
    if split:
        read_acls = result[0]['view']
        add_acls = result[1]['add']
        edit_acls = result[1]['edit']
        set_acls = result[1]['set']
        del_acls = result[1]['delete']
    else:
        add_acls = result['add']
        read_acls = result['view']
        edit_acls = result['edit']
        set_acls = result['set']
        del_acls = result['delete']
    config_params = config.get_config_parameters("user")
    for x in config_params:
        acl = f"config:{x}"
        read_acls.append(acl)
        set_acls.append(acl)
    # Get extension value ACLs.
    value_acls = utils.get_value_acls("user")
    for a in value_acls:
        for acl in value_acls[a]:
            add_acls.append(acl)
            read_acls.append(acl)
            edit_acls.append(acl)
            del_acls.append(acl)
    return result

def get_default_acls(**kwargs):
    acls = _get_default_acls(default_acls, **kwargs)
    acls += config.get_default_acls("user")
    return acls

def get_recursive_default_acls(**kwargs):
    acls = _get_recursive_default_acls(recursive_default_acls, **kwargs)
    acls += config.get_recursive_default_acls("user")
    return acls

VALID_USER_KEY_LENS = [
                        2048,
                        3072,
                        4096,
                        8192,
                    ]

DEFAULT_UNIT = "users"
USER_TEMPLATE = "user_template"
KEY_SCRIPT_NAME = "key_script.sh"
AUTH_SCRIPT_NAME = "auth_script.sh"
AGENT_SCRIPT_NAME = "agent_script.sh"
LOGIN_SCRIPT_NAME = "login_script.sh"

REGISTER_BEFORE = ['otpme.lib.policy']
REGISTER_AFTER = [
                "otpme.lib.classes.unit",
                "otpme.lib.classes.group",
                "otpme.lib.classes.script",
                "otpme.lib.classes.policy",
                ]

def local_admin_user_getter(self):
    from otpme.lib.multiprocessing import local_admin_user
    try:
        _local_admin_user = local_admin_user['value']
    except Exception:
        _local_admin_user = None
    if _local_admin_user is True:
        return True
    return False

def local_admin_user_setter(self, new_status):
    from otpme.lib.multiprocessing import local_admin_user
    local_admin_user['value'] = new_status

def register():
    register_dn()
    register_oid()
    config.register_config_parameter(name="max_user_name_len",
                                    ctype=int,
                                    default_value=64,
                                    setter=name_len_setter,
                                    object_types=['site', 'unit'])
    register_hooks()
    register_backend()
    register_template()
    register_object_unit()
    register_ldap_object()
    register_user_scripts()
    register_sync_settings()
    register_shared_objects()
    register_config_properties()
    register_config_parameters()
    register_commands("user", commands)
    # Read by the sync of a host, which writes down the key otpme-pass
    # holds a user to (user_key_pins.py), for all users in one search.
    # Public, so every view gets it.
    config.register_index_attribute("encrypt_public_key", sync=True,
                                    object_types=["user"])
    # The default token is looked up when a node builds the sync
    # parameters for a host it serves (OTPmeHost.get_sync_parameters()),
    # so a node holding users of another site needs it. Admin access is
    # asked for by the management interface and by nothing else.
    user_types = ["user"]
    # The primary group of the user. A host builds its nsscache out of
    # it. The scope and the share name groups as well, see there.
    config.register_index_attribute("group", sync=True,
                                    object_types=user_types)
    config.register_index_attribute("default_token", sync=["node:untrusted"],
                                    object_types=user_types)
    config.register_index_attribute("admin_access_enabled", sync=[],
                                    object_types=user_types)
    # Which script runs on login, for the agent, and to make keys. What
    # runs them reads the uuid off the user; nothing searches by it.
    # A token carries an authorization script as well, see token.py.
    user_script_sync = ["node:untrusted"]
    config.register_index_attribute("auth_script", sync=user_script_sync,
                                    object_types=user_types)
    config.register_index_attribute("auth_script_enabled", sync=[],
                                    object_types=user_types)
    config.register_index_attribute("key_script", sync=user_script_sync,
                                    object_types=user_types)
    config.register_index_attribute("agent_script", sync=user_script_sync,
                                    object_types=user_types)
    config.register_index_attribute("login_script", sync=user_script_sync,
                                    object_types=user_types)
    register_module("otpme.lib.classes.session")
    register_module("otpme.lib.classes.data_objects.used_sotp")
    register_module("otpme.lib.classes.data_objects.failed_pass")
    register_module("otpme.lib.classes.data_objects.photo")
    register_module("otpme.lib.classes.data_objects.revoked_signature")
    multiprocessing.register_shared_dict("otp_hashes")
    config.register_default_acl("unit", "+user")
    config.register_recursive_default_acl("unit", "+user")
    config.register_recursive_default_acl("site", "+user")

def register_template():
    config.register_object_template("user", USER_TEMPLATE)

def register_config_properties():
    config.register_property(name="local_admin_user",
                            getx=local_admin_user_getter,
                            setx=local_admin_user_setter)

def register_shared_objects():
    from otpme.lib.multiprocessing import register_shared_dict
    register_shared_dict("local_admin_user")

def register_dn():
    """ Register DN attribute. """
    config.register_dn_attribute("user", "uid")

def register_hooks():
    config.register_auth_on_action_hook("user", "unblock")
    config.register_auth_on_action_hook("user", "show_sso_terms")
    config.register_auth_on_action_hook("user", "reset_sso_terms")
    config.register_auth_on_action_hook("user", "gen_keys")
    config.register_auth_on_action_hook("user", "del_keys")
    config.register_auth_on_action_hook("user", "sign")
    config.register_auth_on_action_hook("user", "verify")
    config.register_auth_on_action_hook("user", "encrypt")
    config.register_auth_on_action_hook("user", "decrypt")
    config.register_auth_on_action_hook("user", "del_token")
    config.register_auth_on_action_hook("user", "pre_add_token")
    config.register_auth_on_action_hook("user", "deploy_token")
    config.register_auth_on_action_hook("user", "change_group")
    config.register_auth_on_action_hook("user", "change_key_pass")
    config.register_auth_on_action_hook("user", "change_key_cache_time")
    config.register_auth_on_action_hook("user", "enable_key_caching")
    config.register_auth_on_action_hook("user", "disable_key_caching")
    config.register_auth_on_action_hook("user", "enable_admin_access")
    config.register_auth_on_action_hook("user", "disable_admin_access")
    config.register_auth_on_action_hook("user", "enable_disabled_login")
    config.register_auth_on_action_hook("user", "disable_disabled_login")
    config.register_auth_on_action_hook("user", "enable_auto_mount")
    config.register_auth_on_action_hook("user", "disable_auto_mount")
    config.register_auth_on_action_hook("user", "change_sign_private_key")
    config.register_auth_on_action_hook("user", "change_encrypt_private_key")
    config.register_auth_on_action_hook("user", "change_sign_public_key")
    config.register_auth_on_action_hook("user", "change_encrypt_public_key")
    config.register_auth_on_action_hook("user", "enable_auth_script")
    config.register_auth_on_action_hook("user", "disable_auth_script")
    config.register_auth_on_action_hook("user", "enable_login_script")
    config.register_auth_on_action_hook("user", "disable_login_script")
    config.register_auth_on_action_hook("user", "change_key_script")
    config.register_auth_on_action_hook("user", "change_agent_script")
    config.register_auth_on_action_hook("user", "change_login_script")
    config.register_auth_on_action_hook("user", "change_auth_script")
    config.register_auth_on_action_hook("user", "move")
    config.register_auth_on_action_hook("user", "add_photo")
    config.register_auth_on_action_hook("user", "del_photo")
    config.register_auth_on_action_hook("user", "dump_photo")
    config.register_auth_on_action_hook("user", "set_config_parameter")

def register_user_scripts():
    """ Registger user scripts. """
    config.register_base_object("script", AGENT_SCRIPT_NAME)
    config.register_base_object("script", AUTH_SCRIPT_NAME)
    config.register_base_object("script", KEY_SCRIPT_NAME)
    config.register_base_object("script", LOGIN_SCRIPT_NAME)

def register_object_unit():
    """ Register default unit for this object type. """
    config.register_base_object("unit", DEFAULT_UNIT)
    config.register_default_unit("user", DEFAULT_UNIT)

def register_config_parameters():
    """ Registger config parameters. """
    # Object types our config parameters are valid for.
    object_types = [
                        'site',
                        'unit',
                    ]
    def script_setter(script_path, **kwargs):
        result = backend.search(object_type="script",
                                attribute="rel_path",
                                value=script_path,
                                return_type="uuid")
        if not result:
            msg = _("Unknown script: {script_path}")
            msg = msg.format(script_path=script_path)
            raise UnknownObject(msg)
        script_uuid = result[0]
        return script_uuid
    def script_getter(script_uuid):
        result = backend.search(object_type="script",
                                attribute="uuid",
                                value=script_uuid,
                                return_type="rel_path")
        if not result:
            msg = _("Unknown script: {script_uuid}")
            msg = msg.format(script_uuid=script_uuid)
            raise UnknownObject(msg)
        script_path = result[0]
        return script_path
    # Default scripts unit.
    scripts_unit = config.get_default_unit("script")
    # Default key script to add to new users.
    KEY_SCRIPT_PATH = f"{scripts_unit}/{KEY_SCRIPT_NAME}"
    config.register_config_parameter(name="default_key_script",
                                    ctype=str,
                                    getter=script_getter,
                                    setter=script_setter,
                                    default_value=KEY_SCRIPT_PATH,
                                    orphans=uuid_orphans,
                                    object_types=object_types)
    # Default auth script to add to new users.
    AUTH_SCRIPT_PATH = f"{scripts_unit}/{AUTH_SCRIPT_NAME}"
    config.register_config_parameter(name="default_auth_script",
                                    ctype=str,
                                    getter=script_getter,
                                    setter=script_setter,
                                    default_value=AUTH_SCRIPT_PATH,
                                    orphans=uuid_orphans,
                                    object_types=object_types)
    # Default agent script to add to new users.
    AGENT_SCRIPT_PATH = f"{scripts_unit}/{AGENT_SCRIPT_NAME}"
    config.register_config_parameter(name="default_agent_script",
                                    ctype=str,
                                    getter=script_getter,
                                    setter=script_setter,
                                    default_value=AGENT_SCRIPT_PATH,
                                    orphans=uuid_orphans,
                                    object_types=object_types)
    # Default login script to add to new users.
    LOGIN_SCRIPT_PATH = f"{scripts_unit}/{LOGIN_SCRIPT_NAME}"
    config.register_config_parameter(name="default_login_script",
                                    ctype=str,
                                    getter=script_getter,
                                    setter=script_setter,
                                    default_value=LOGIN_SCRIPT_PATH,
                                    orphans=uuid_orphans,
                                    object_types=object_types)
    # Max failed pass history length
    object_types = [
                        'site',
                        'unit',
                        'user',
                    ]
    config.register_config_parameter(name="failed_pass_history",
                                    ctype=int,
                                    default_value=16,
                                    object_types=object_types)
    # Add default realm login token on user creation?
    object_types = [
                        'site',
                        'unit',
                    ]
    config.register_config_parameter(name="add_default_token",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=object_types)
    ## FIXME: Automatically start token deployment on user creation?
    #config.register_config_parameter(name="deploy_default_token",
    #                                ctype=bool,
    #                                default_value=True,
    #                                object_types=object_types)
    # The two default token names name two different roles, and both
    # roles are decided by the name alone: <default_token_name> is the
    # token used when talking to mgmtd over the socket and the one the
    # auth handler tries first, <default_sso_token_name> is the token
    # the SSO portal deploys and recovers. Letting them collide makes
    # one token both, and then the guards on the mgmt default (rename
    # and deletion, see allow_default_token_rename) fire in the middle
    # of an SSO portal flow with a message that explains nothing there.
    def _check_token_name_collision(value, other_parameter, **kwargs):
        # Runs on removal too, where it must not make an existing value
        # unremovable, and there is no object to compare against.
        if kwargs.get('delete'):
            return value
        config_object = kwargs.get('config_object')
        if config_object is None:
            return value
        try:
            other_value = config_object.get_config_parameter(other_parameter)
        except Exception:
            return value
        if value == other_value:
            msg = ("Cannot use the same name for 'default_token_name' and "
                    "'default_sso_token_name': {value}")
            msg = msg.format(value=value)
            raise ValueError(msg)
        return value
    def default_token_name_setter(value, **kwargs):
        return _check_token_name_collision(value,
                                        "default_sso_token_name",
                                        **kwargs)
    def default_sso_token_name_setter(value, **kwargs):
        return _check_token_name_collision(value,
                                        "default_token_name",
                                        **kwargs)
    # Name of default token to add.
    config.register_config_parameter(name="default_token_name",
                                    ctype=str,
                                    default_value="login",
                                    setter=default_token_name_setter,
                                    object_types=object_types)
    # Default token type to add.
    def default_token_setter(token_type, **kwargs):
        token_types = config.get_sub_object_types("token")
        if token_type not in token_types:
            msg = "Invalid token type: {token_type}"
            msg = msg.format(token_type=token_type)
            raise ValueError(msg)
        return token_type
    config.register_config_parameter(name="default_token_type",
                                    ctype=str,
                                    default_value="hotp",
                                    setter=default_token_setter,
                                    object_types=object_types)
    # Name of default SSO token to add.
    #
    # Site scope only, unlike <default_token_name>. It names the token
    # of the portal the user is standing in front of, and that portal
    # is not necessarily on the user's own site: a user of site A
    # signing in at site B's portal gets B's answer. Read through
    # OTPmeSsoP1._sso_token_name(), never off the user -- resolving it
    # there would walk the user's parents and always land on the user's
    # home site.
    #
    # That is also why there is no user or unit level: those hang below
    # one site, and the value belongs to whichever site is asking. Two
    # portals with two names is what lets the same hardware key be
    # registered on both -- one WebAuthn credential per RP ID, one
    # OTPme token per site.
    def sso_token_name_genner(config_object=None, **kwargs):
        # The site is the object we are setting this on, so its name is
        # right here. Not looked up through the backend on purpose: at
        # site creation this runs inside Site.add(), where whether the
        # object is already findable depends on when _write() ran. A
        # site object also carries no site_uuid -- otpme_object.py
        # blanks it for its own type, because a site is not in a site.
        realm = backend.get_object(object_type="realm",
                                    uuid=config_object.realm_uuid)
        if not realm:
            msg = _("Cannot load own realm.")
            raise OTPmeException(msg)
        token_name = f"sso-{realm.name}-{config_object.name}"
        return token_name
    config.register_config_parameter(name="default_sso_token_name",
                                    ctype=str,
                                    default_genner=sso_token_name_genner,
                                    gen_default_on_create=True,
                                    setter=default_sso_token_name_setter,
                                    object_types=['site'])
    # Top-level on/off gate for the SSO-token recovery flow. When
    # False (default) the recovery UI is hidden on the login page and
    # every ssod-side recovery command silently no-ops (generic OK).
    # Independent of ``allow_sso_token_recovery`` on purpose: admin
    # first flips this bool to expose the feature at all, then picks
    # which token types are eligible via the list parameter.
    object_types = [
                        'site',
                        'unit',
                        'user',
                    ]
    config.register_config_parameter(name="allow_sso_account_recovery",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=object_types)
    # SSO token recovery: token types eligible for the out-of-band
    # SSO-token re-deploy flow triggered from the SSO portal's recovery
    # link. Empty (default) disables recovery entirely. Resolved via the
    # user's own site/unit/user cascade, on the user's home site.
    def allow_sso_token_recovery_setter(token_types, **kwargs):
        if isinstance(token_types, str):
            token_types = [x.strip() for x in token_types.split(",") if x.strip()]
        if not isinstance(token_types, list):
            msg = _("allow_sso_token_recovery must be a list of token types.")
            raise ValueError(msg)
        valid_types = config.get_sub_object_types("token")
        for token_type in token_types:
            if token_type not in valid_types:
                msg = _("Invalid token type: {token_type}")
                msg = msg.format(token_type=token_type)
                raise ValueError(msg)
        return token_types
    config.register_config_parameter(name="allow_sso_token_recovery",
                                    ctype=list,
                                    warn_if_exists=True,
                                    default_value=[],
                                    allow_empty=True,
                                    setter=allow_sso_token_recovery_setter,
                                    object_types=object_types)
    # How long an emitted SSO-token recovery link remains valid.
    # Accepted as a human duration ("15m", "2h", "1d", "900s") on the
    # CLI/config layer; stored as an integer number of seconds so
    # ssod-side comparisons stay cheap. Resolved via the user's
    # home-site cascade. Bounds picked so a typo like "1" (which
    # units.time2int interprets as 1 second) fails fast, and nobody
    # can accidentally set a 30-day recovery window.
    def sso_recovery_link_ttl_setter(ttl, **kwargs):
        from otpme.lib.humanize import units
        try:
            ttl = units.time2int(ttl, time_unit="s")
        except Exception as err:
            msg = _("Invalid sso_recovery_link_ttl: {ttl}")
            msg = msg.format(ttl=ttl)
            raise ValueError(msg) from err
        if ttl < 60 or ttl > 86400:
            msg = _("sso_recovery_link_ttl out of range (1m..24h): {ttl}s")
            msg = msg.format(ttl=ttl)
            raise ValueError(msg)
        return ttl
    def sso_recovery_link_ttl_getter(ttl, **kwargs):
        from otpme.lib.humanize import units
        try:
            return units.int2time(ttl, time_unit="s")[0]
        except Exception as err:
            msg = _("Invalid sso_recovery_link_ttl: {ttl}")
            msg = msg.format(ttl=ttl)
            raise ValueError(msg) from err
    config.register_config_parameter(name="sso_recovery_link_ttl",
                                    ctype=int,
                                    default_value=900,
                                    setter=sso_recovery_link_ttl_setter,
                                    getter=sso_recovery_link_ttl_getter,
                                    object_types=object_types)
    # Length for user RSA keys.
    object_types = [
                        'site',
                        'unit',
                        'user',
                    ]
    def user_key_len_setter(key_len, **kwargs):
        # The same list the key generation checks against (see
        # User.gen_keys()), so a value that is accepted here also works
        # when the keys are made.
        valid_key_lens = VALID_USER_KEY_LENS
        if key_len not in valid_key_lens:
            msg = "Invalid key len: {key_len}"
            msg = msg.format(key_len=key_len)
            raise ValueError(msg)
        return key_len
    config.register_config_parameter(name="user_key_len",
                                    ctype=int,
                                    default_value=3072,
                                    setter=user_key_len_setter,
                                    valid_values=VALID_USER_KEY_LENS,
                                    object_types=object_types)

def register_oid():
    full_oid_schema = [ 'realm', 'site', 'unit', 'name' ]
    read_oid_schema = [ 'realm', 'name' ]
    # OID regex stuff.
    # allow "@" in usernames
    unit_path_re = oid.object_regex['unit']['path']
    realm_name_re = oid.object_regex['realm']['name']
    site_name_re = oid.object_regex['site']['name']
    unit_name_re = oid.object_regex['unit']['name']
    user_name_re = '([0-9a-z]([0-9a-z_.@-]*[0-9a-z]){0,})'
    user_path_re = f'{unit_path_re}[/]{user_name_re}'
    # Upper case on purpose, unlike user_name_re above: the name checker
    # below lets the base objects past the regex and one of them is
    # TOKENSTORE, while is_oid() has no such exception. Which name may
    # be used stays the name checkers business, this one only says what
    # an OID looks like.
    user_oid_name_re = '([0-9A-Za-z]([0-9A-Za-z_.@-]*[0-9A-Za-z]){0,})'
    # An OID is not a path, see accessgroup.py. Our read OID is realm
    # and name alone -- no site either -- so site and unit go into one
    # optional part: "user|<realm>/<name>" or
    # "user|<realm>/<site>/<unit>.../<name>".
    #user_oid_re = f'user|{user_path_re}'
    user_oid_re = (f'user[|]{realm_name_re}[/]'
                f'({site_name_re}[/]({unit_name_re}[/])+)?{user_oid_name_re}')
    oid.register_oid_schema(object_type="user",
                            full_schema=full_oid_schema,
                            read_schema=read_oid_schema,
                            name_regex=user_name_re,
                            oid_name_regex=user_oid_name_re,
                            path_regex=user_path_re,
                            oid_regex=user_oid_re)
    rel_path_getter = lambda x: x[2:]
    oid.register_rel_path_getter(object_type="user",
                                getter=rel_path_getter)
    def name_checker(object_type, object_name):
        """ Make sure object name is in correct format. """
        base_users = config.get_base_objects("user")
        if object_name in base_users:
            return True
        regex_string = oid.object_regex[object_type]['name']
        regex = re.compile(f"^{regex_string}$")
        if regex.match(object_name):
            return True
    oid.register_name_checker(object_type="user",
                            getter=name_checker)
    return False

def register_backend():
    """ Register object for the file backend. """
    # Extension for user config dirs.
    user_dir_extension = "user"
    # Base data dir for used (OTP) objects.
    used_base_dir = backend.get_data_dir("used")
    # Path getter for users "used" dir.
    def upath_getter(user_oid, user_uuid):
        user_used_dir = os.path.join(used_base_dir, user_uuid)
        return user_used_dir
    # Register users "used" dir.
    backend.register_object_dir(object_type="user",
                                name="used_dir",
                                getter=upath_getter,
                                drop=True)
    # Path getter for user paths.
    def opath_getter(user_oid, user_uuid):
        unit_fs_path = backend.get_unit_fs_path(user_oid)
        site_dir = backend.get_site_dir(user_oid.realm, user_oid.site)
        config_dir_name = f"{user_oid.name}.{user_dir_extension}"
        config_dir = os.path.join(site_dir, unit_fs_path, config_dir_name)

        config_paths = {}
        config_paths['config_dir'] = config_dir
        config_paths['rmtree_on_delete'] = [config_dir]

        if not user_uuid:
            return config_paths

        user_dirs = backend.get_object_dir(user_oid, user_uuid)
        for x in user_dirs:
            x_path = user_dirs[x]['path']
            if not x_path:
                continue
            config_paths[x] = x_path
            x_drop = user_dirs[x]['drop']
            if not x_drop:
                continue
            config_paths['rmtree_on_delete'].append(x_path)
        return config_paths
    def index_rebuild(objects):
        after = [
                'realm',
                'site',
                'unit',
                'group',
                'ca',
                'node',
                'host',
                ]
        return backend.rebuild_object_index("user", objects, after)
    # Register object to config.
    # Version 2: the encrypt public key is in the index, see
    # User.upgrade_to_2().
    config.register_object_type(object_type="user",
                            version=3,
                            tree_object=True,
                            uniq_name=True,
                            add_after=["group"],
                            sync_before=["token"],
                            object_cache=10240,
                            cache_region="tree_object",
                            backup_attributes=['realm', 'name'])
    # Register object to backend.
    class_getter = lambda: User
    backend.register_object_type(object_type="user",
                                dir_name_extension=user_dir_extension,
                                class_getter=class_getter,
                                index_rebuild_func=index_rebuild,
                                path_getter=opath_getter)

def register_sync_settings():
    """ Register sync settings. """
    config.register_object_sync(host_type="host", object_type="user")
    config.register_object_sync(host_type="node", object_type="user")

def register_ldap_object():
    """ Register LDAP object settings. """
    config.register_ldap_object(object_type="user",
                                default_scope="one",
                                scopes=['one'])

def user_failcount(user_uuid, access_group, realm=None, site=None):
    """ Failed logins of a user in an accessgroup of <site> (ours by
    default): they are counted where the login ran, and only the nodes
    of that site have them. """
    if realm is None:
        realm = config.realm
    if site is None:
        site = config.site
    group_oid = oid.get(object_type="accessgroup",
                        realm=realm,
                        site=site,
                        name=access_group)
    group_uuid = backend.get_uuid(group_oid)
    if not group_uuid:
        return 0

    return_attrs = ['accessgroup_uuid']
    result = backend.search(object_type="failed_pass",
                            attribute="user_uuid",
                            value=user_uuid,
                            return_attributes=return_attrs)
    failed_list = []
    for ag_uuid in result:
        if ag_uuid != group_uuid:
            continue
        failed_list.append(ag_uuid)

    failed_count = len(failed_list)

    return failed_count

def user_is_blocked(user_uuid, access_group, realm, site):
    if not access_group or not realm or not site:
        raise Exception("Need realm and site and access_group.")

    # Re-read failcount.
    user_fail_count = user_failcount(user_uuid, access_group,
                                    realm=realm, site=site)

    # Get max fail from group.
    result = backend.search(object_type="accessgroup",
                            realm=realm,
                            site=site,
                            attribute="name",
                            value=access_group,
                            return_attributes=['max_fail', 'max_fail_reset'])
    if not result:
        log_msg = _("Unable to get 'max_fail' for accessgroup '{access_group}'", log=True)[1]
        log_msg = log_msg.format(access_group=access_group)
        logger.critical(log_msg)
        return False

    for uuid in result:
        max_fail = result[uuid]['max_fail'][0]
        max_fail_reset = result[uuid]['max_fail_reset'][0]

    # If max_fail is set to 0 the user will never be blocked.
    is_blocked = False
    if max_fail > 0 and user_fail_count >= max_fail:
        is_blocked = True

    # Check if max fail reset is reached.
    if is_blocked and max_fail_reset > 0:
        # The failed logins of this access group only, as the fail count
        # above: the time of the last try and what the reset removes.
        # With all of them a try in another group made this block last
        # longer, and a reset here cleared the counts of the others.
        group_uuid = backend.get_uuid(oid.get(object_type="accessgroup",
                                            realm=realm,
                                            site=site,
                                            name=access_group))
        failed = backend.search(object_type="failed_pass",
                                attribute="user_uuid",
                                value=user_uuid,
                                return_attributes=['uuid', 'accessgroup_uuid'])
        result = []
        for uuid in failed:
            ag_uuids = failed[uuid].get('accessgroup_uuid') or []
            if not isinstance(ag_uuids, list):
                ag_uuids = [ag_uuids]
            if group_uuid not in ag_uuids:
                continue
            result.append(uuid)
        # Get last used timestamps.
        last_used_list = []
        for uuid in result:
            last_used = backend.get_last_used(uuid=uuid,
                                            object_type="failed_pass")
            if last_used == 0:
                continue
            last_used_list.append(int(last_used))
        # Check if reset time is reached.
        if last_used_list:
            now = time.time()
            last_login_try = sorted(last_used_list)[-1]
            last_try_age = now - last_login_try
            if last_try_age > max_fail_reset:
                is_blocked = False
                for uuid in result:
                    x_oid = backend.get_oid(uuid, instance=True)
                    backend.delete_object(x_oid)
    return is_blocked

@match_class_typing
class User(OTPmeObject):
    """ Class that implements OTPmeUser. """
    commands = commands

    @classmethod
    def get_backup_data(cls, object_id, object_uuid, object_config, file_content):
        # The photo is an object of its own and is deleted with the user,
        # so it has to travel in the user's backup.
        from otpme.lib.classes.data_objects.photo import read_photo
        photo = read_photo(object_uuid)
        if photo:
            file_content['photo'] = photo
        result = backend.search(object_type="group",
                                attribute="user",
                                value=object_uuid,
                                realm=config.realm,
                                site=config.site)
        if not result:
            return file_content
        file_content['user_group'] = result[0]
        return file_content

    @classmethod
    def restore_object_data(cls, object_id, object_uuid, object_data, callback):
        photo_data = object_data.get('photo')
        if photo_data:
            from otpme.lib.classes.data_objects.photo import Photo
            from otpme.lib.classes.data_objects.photo import get_photo_object
            user = backend.get_object(object_type="user", uuid=object_uuid)
            if user:
                photo = get_photo_object(user)
                if photo:
                    photo.photo = photo_data
                    photo._write(callback=callback)
                else:
                    photo = Photo(realm=user.realm,
                                site=user.site,
                                user_uuid=user.uuid,
                                photo=photo_data)
                    photo.add(callback=callback)
        try:
            user_group_uuid = object_data['user_group']
        except KeyError:
            msg = _("Backup data of user does not contain users default group.")
            return callback.error(msg)

        user_group = backend.get_object(uuid=user_group_uuid)
        if not user_group:
            msg = _("Unknown group: {user_group_uuid}")
            msg = msg.format(user_group_uuid=user_group_uuid)
            return callback.error(msg)
        # A restore over a user that is still there finds it in its
        # group already. Asked anyway, that came back as an error, in
        # red, after a restore that worked.
        if object_uuid in user_group.default_group_users:
            return
        user_group.add_default_group_user(user_uuid=object_uuid,
                                        callback=callback,
                                        changelog=False,
                                        verify_acls=False)

    def __init__(
        self,
        object_id: Union[oid.OTPmeOid,None]=None,
        path: Union[str,None]=None,
        name: Union[str,None]=None,
        unit: Union[str,None]=None,
        site: Union[str,None]=None,
        realm: Union[str,None]=None,
        **kwargs,
        ):
        # Set our type (used in parent class).
        self.type = "user"

        # Call parent class init.
        super().__init__(object_id=object_id,
                                    realm=realm,
                                    site=site,
                                    unit=unit,
                                    name=name,
                                    path=path,
                                    **kwargs)
        self._acls = get_acls()
        self._value_acls = get_value_acls()
        self._default_acls = get_default_acls()
        self._recursive_default_acls = get_recursive_default_acls()

        # Localization for mgmtd stuff.
        self.language = "en"
        self.language_set = False
        # Users primary group cache.
        self._group_uuid = None
        # Indicates that the user is allowed to login even if realm/site/accessgroup/unit is disabled.
        self.allow_disabled_login = False
        # Indicates that the users shares should be mounted on login.
        self.auto_mount = True
        # Users keys can be handled by the key script on client side or by this
        # class.
        self.key_mode = "client"
        # Time in seconds otpme-agent may cache the users private key
        # (e.g. keep the yubikey PIV handler open). 0 means no timeout,
        # so the key stays cached for the lifetime of the agent.
        self.key_cache_time = 0
        # Whether the users private keys travel to the host they log in
        # on (key_mode "client" only). They go as they are stored here,
        # which is encrypted with the users key password, and the host
        # keeps them in its offline tokens and hands them to the agent.
        # Off by default: which hosts hold a copy of a private key is
        # not something to decide by accident.
        self.cache_private_key = False
        # User holds two asymmetric key pairs: a sign key (verify
        # signatures + derive_password slot) and an encrypt key (wrap
        # secrets for the user). Today both are RSA; later the sign
        # side becomes Ed25519 and the encrypt side X25519.
        # The {sign,encrypt}_key_type tags let callers (e.g.
        # key_script.sh) dispatch to the right openssl primitive
        # without parsing the PEM.
        self.sign_public_key = None
        self.encrypt_public_key = None
        self.sign_key_type = "rsa"
        self.encrypt_key_type = "rsa"
        # Token that owns the users keys.
        self.keys_token = None
        # The OTPmeScript used to handle users private key.
        self.key_script = None
        # The OTPmeScript used to start/stop users gpg/ssh-agent.
        self.agent_script = None
        # The OTPmeScript used as users login script.
        self.login_script = None
        self.login_script_enabled = False
        self.used_pass_salt = None
        self.auth_script = None
        self.auth_script_enabled = False
        # SSO-token recovery: single-slot per user. recovery_token is
        # the SHA256 hash of the raw token that was mailed out (raw
        # token never touches persistent storage). recovery_token_created
        # is the unix timestamp used to enforce sso_recovery_link_ttl.
        # A successful complete clears both back to None.
        self.recovery_token = None
        self.recovery_token_created = None
        self.acl_inheritance_enabled = False
        self.track_last_used = True

        # Users default token.
        self.default_token = None

        self._sync_fields = {
                    'host'  : {
                        'trusted'  : [
                            "TOKENS",
                            "SIGN_PUBLIC_KEY",
                            "ENCRYPT_PUBLIC_KEY",
                            "SIGN_KEY_TYPE",
                            "ENCRYPT_KEY_TYPE",
                            "DEFAULT_TOKEN",
                            "EXTENSIONS",
                            # Only the LDIF is built from them, and a
                            # host has no LDIF, see _base_sync_fields.
                            # What nsscache builds a passwd entry from
                            # it reads off the index.
                            #"EXTENSION_ATTRIBUTES",
                            "ALLOW_DISABLED_LOGIN",
                            "AUTO_MOUNT",
                            "KEY_CACHE_TIME",
                            "OBJECT_CLASSES",
                            ]
                        },

                    'node'  : {
                        'untrusted'  : [
                            "TOKENS",
                            # Whether the user accepted the terms of a
                            # portal of another site: that portal asks
                            # its copy of the user, see sso_terms.py.
                            "SSO_TERMS",
                            "SIGN_PUBLIC_KEY",
                            "ENCRYPT_PUBLIC_KEY",
                            "SIGN_KEY_TYPE",
                            "ENCRYPT_KEY_TYPE",
                            "DEFAULT_TOKEN",
                            "EXTENSIONS",
                            "EXTENSION_ATTRIBUTES",
                            "ALLOW_DISABLED_LOGIN",
                            "AUTO_MOUNT",
                            "KEY_CACHE_TIME",
                            "OBJECT_CLASSES",
                            "USED_PASS_SALT",
                            "ACLS",
                            "ACL_INHERITANCE_ENABLED",
                            "CONFIG_PARAMS:allow_temp_passwords",
                            # A user can change objects of another site,
                            # and that site reads this of its copy.
                            "CONFIG_PARAMS:sign_changes",
                            # Which device token roles this user may
                            # carry. Roles of any site may be named, so
                            # the sites those roles live on need the
                            # answer as well -- their portal is where
                            # the user gets them. Stored as role UUIDs,
                            # which mean the same thing everywhere.
                            "CONFIG_PARAMS:device_token_roles",
                            # Whether this user has to prove themselves
                            # again before enrolling something. Asked on
                            # the portal, because that is where the SSO
                            # session is -- so the portal needs the
                            # user's answer, not just the home site.
                            "CONFIG_PARAMS:deploy_login_token_reauth",
                            "CONFIG_PARAMS:deploy_fido2_token_reauth",
                            "CONFIG_PARAMS:deploy_passkey_reauth",
                            "CONFIG_PARAMS:deploy_tiqr_token_reauth",
                            "CONFIG_PARAMS:deploy_totp_token_reauth",
                            "CONFIG_PARAMS:deploy_otp_push_token_reauth",
                            # Whether a tiqr login asks for the PIN of
                            # the token: the portal of another site asks
                            # it of its copy (TiqrToken.pin_required()).
                            "CONFIG_PARAMS:tiqr_require_pin",
                            "CONFIG_PARAMS:sso_allow_passkey_mgmt",
                            "CONFIG_PARAMS:sso_allow_tiqr_mgmt",
                            "CONFIG_PARAMS:sso_allow_totp_mgmt",
                            "CONFIG_PARAMS:sso_allow_otp_push_mgmt",
                            "CONFIG_PARAMS:sso_allow_login_token_redeploy",
                            "CONFIG_PARAMS:deploy_device_token_reauth",
                            "CONFIG_PARAMS:sso_profile_edit_reauth",
                            "CONFIG_PARAMS:sso_reauth_timeout",
                            ]
                        },
                    }

    def _get_object_config(self):
        """ Get object config dict. """
        object_config = {
                        'LANGUAGE'                  : {
                                                        'var_name'  : 'language',
                                                        'type'      : str,
                                                        'required'  : False,
                                                    },

                        'LANGUAGE_SET'              : {
                                                        'var_name'  : 'language_set',
                                                        'type'      : bool,
                                                        'required'  : False,
                                                    },

                        'TOKENS'                    : {
                                                        'var_name'  : 'tokens',
                                                        'type'      : list,
                                                        'required'  : False,
                                                    },

                        'DEFAULT_TOKEN'             : {
                                                        'var_name'  : 'default_token',
                                                        'type'      : 'uuid',
                                                        'required'  : False,
                                                    },

                        'AUTO_MOUNT'                : {
                                                        'var_name'  : 'auto_mount',
                                                        'type'      : bool,
                                                        'required'  : False,
                                                    },


                        'ALLOW_DISABLED_LOGIN'      : {
                                                        'var_name'  : 'allow_disabled_login',
                                                        'type'      : bool,
                                                        'required'  : False,
                                                    },

                        'KEY_MODE'                  : {
                                                        'var_name'  : 'key_mode',
                                                        'type'      : str,
                                                        'required'  : False,
                                                    },

                        'KEY_CACHE_TIME'            : {
                                                        'var_name'  : 'key_cache_time',
                                                        'type'      : int,
                                                        'default'   : 0,
                                                        'required'  : False,
                                                    },

                        'CACHE_PRIVATE_KEY'         : {
                                                        'var_name'  : 'cache_private_key',
                                                        'type'      : bool,
                                                        'default'   : False,
                                                        'required'  : False,
                                                    },

                        'SIGN_PRIVATE_KEY'          : {
                                                        'var_name'  : 'sign_private_key',
                                                        'type'      : dict,
                                                        'required'  : False,
                                                        'encoding'  : 'BASE64',
                                                        'encryption': config.disk_encryption,
                                                    },

                        'ENCRYPT_PRIVATE_KEY'       : {
                                                        'var_name'  : 'encrypt_private_key',
                                                        'type'      : dict,
                                                        'required'  : False,
                                                        'encoding'  : 'BASE64',
                                                        'encryption': config.disk_encryption,
                                                    },

                        'SIGN_PUBLIC_KEY'           : {
                                                        'var_name'  : 'sign_public_key',
                                                        'type'      : str,
                                                        'required'  : False,
                                                        'encoding'  : 'BASE64',
                                                    },

                        'ENCRYPT_PUBLIC_KEY'        : {
                                                        'var_name'  : 'encrypt_public_key',
                                                        'type'      : str,
                                                        'required'  : False,
                                                        'encoding'  : 'BASE64',
                                                    },

                        'SIGN_KEY_TYPE'             : {
                                                        'var_name'  : 'sign_key_type',
                                                        'type'      : str,
                                                        'required'  : False,
                                                    },

                        'ENCRYPT_KEY_TYPE'          : {
                                                        'var_name'  : 'encrypt_key_type',
                                                        'type'      : str,
                                                        'required'  : False,
                                                    },

                        'KEYS_TOKEN'                : {
                                                        'var_name'  : 'keys_token',
                                                        'type'      : str,
                                                        'required'  : False,
                                                    },

                        'KEY_SCRIPT'                : {
                                                        'var_name'  : 'key_script',
                                                        'type'      : 'uuid',
                                                        'required'  : False,
                                                    },

                        'KEY_SCRIPT_OPTIONS'        : {
                                                        'var_name'  : 'key_script_options',
                                                        'type'      : list,
                                                        'required'  : False,
                                                    },

                        'AGENT_SCRIPT'                : {
                                                        'var_name'  : 'agent_script',
                                                        'type'      : 'uuid',
                                                        'required'  : False,
                                                    },

                        'AGENT_SCRIPT_OPTIONS'        : {
                                                        'var_name'  : 'agent_script_options',
                                                        'type'      : list,
                                                        'required'  : False,
                                                    },

                        'LOGIN_SCRIPT'                : {
                                                        'var_name'  : 'login_script',
                                                        'type'      : 'uuid',
                                                        'required'  : False,
                                                    },

                        'LOGIN_SCRIPT_OPTIONS'        : {
                                                        'var_name'  : 'login_script_options',
                                                        'type'      : list,
                                                        'required'  : False,
                                                    },

                        'LOGIN_SCRIPT_ENABLED'       : {
                                                        'var_name'  : 'login_script_enabled',
                                                        'type'      : bool,
                                                        'required'  : False,
                                                    },

                        'AUTH_SCRIPT'               : {
                                                        'var_name'  : 'auth_script',
                                                        'type'      : 'uuid',
                                                        'required'  : False,
                                                    },

                        'AUTH_SCRIPT_OPTIONS'       : {
                                                        'var_name'  : 'auth_script_options',
                                                        'type'      : list,
                                                        'required'  : False,
                                                    },

                        'AUTH_SCRIPT_ENABLED'       : {
                                                        'var_name'  : 'auth_script_enabled',
                                                        'type'      : bool,
                                                        'required'  : False,
                                                    },

                        'USED_PASS_SALT'            : {
                                                        'var_name'  : 'used_pass_salt',
                                                        'type'      : str,
                                                        'required'  : False,
                                                        'encryption': config.disk_encryption,
                                                    },
                        'OIDC_CONSENTS'             : {
                                                        'var_name'  : 'oidc_consents',
                                                        'type'      : dict,
                                                        'required'  : False,
                                                    },
                        # The terms of use accepted at the SSO portals,
                        # see set_sso_terms().
                        'SSO_TERMS'                 : {
                                                        'var_name'  : 'sso_terms',
                                                        'type'      : dict,
                                                        'required'  : False,
                                                    },
                        'RECOVERY_TOKEN'            : {
                                                        'var_name'  : 'recovery_token',
                                                        'type'      : str,
                                                        'required'  : False,
                                                    },
                        'RECOVERY_TOKEN_CREATED'    : {
                                                        'var_name'  : 'recovery_token_created',
                                                        'type'      : int,
                                                        'required'  : False,
                                                    },
                        }

        return object_config

    def set_variables(self):
        """ Set instance variables. """
        # Try to get site name.
        if self.site_uuid:
            site_oid = backend.get_oid(object_type="site",
                                    uuid=self.site_uuid,
                                    instance=True)
            self.site = site_oid.name
        # Set OID.
        self.set_oid()

    def _set_name(self, name: str):
        """ Set object name. """
        name_upper = name.upper()
        internal_users = config.get_internal_objects("user")
        if name_upper in internal_users:
            name = name_upper
        else:
            if name != name.lower():
                msg = _("Username must be lowercase.")
                raise OTPmeException(msg)
        self.name = name

    def get_id(self):
        return self.uuid

    @property
    def is_active(self):
        return self.enabled

    @property
    def is_authenticated(self):
        if config.auth_token:
            return True
        return False

    @property
    def group(self):
        if not self.group_uuid:
            return
        group_oid = backend.get_oid(self.group_uuid, instance=True)
        if not group_oid:
            return
        return group_oid.name

    @group.setter
    def group(self, new_group: str):
        result = backend.search(object_type="group",
                                attribute="name",
                                value=new_group,
                                return_type="uuid")
        if not result:
            msg = _("Unknown group: {new_group}")
            msg = msg.format(new_group=new_group)
            raise UnknownObject(msg)
        self.group_uuid = result[0]

    @property
    def group_uuid(self):
        if self._group_uuid:
            return self._group_uuid
        result = backend.search(object_type="group",
                                attribute="user",
                                value=self.uuid,
                                return_type="uuid")
        if not result:
            return
        self._group_uuid = result[0]
        return self._group_uuid

    @group_uuid.setter
    def group_uuid(self, group_uuid):
        return self._change_group(group_uuid)

    def _change_group(
        self,
        group_uuid: Union[str,None],
        verify_acls: bool=True,
        new_user: bool=False,
        callback: JobCallback=default_callback,
        ):
        """ Change users group. None takes it away (templates only, see
        change_group()). """
        current_group_uuid = None
        # Get new group.
        new_group = None
        if group_uuid is not None:
            result = backend.search(object_type="group",
                                    attribute="uuid",
                                    value=group_uuid,
                                    return_type="instance")
            if not result:
                msg = _("Unknown group: {group_uuid}")
                msg = msg.format(group_uuid=group_uuid)
                raise UnknownObject(msg)
            new_group = result[0]
        # Check current group.
        if self._group_uuid:
            current_group_uuid = self._group_uuid
        else:
            result = backend.search(object_type="group",
                                    attribute="user",
                                    value=self.uuid,
                                    return_type="uuid")
            if result:
                current_group_uuid = result[0]

        old_group = None
        if current_group_uuid:
            if current_group_uuid == group_uuid:
                msg = _("User already in group: {new_group_name}")
                msg = msg.format(new_group_name=new_group.name)
                return callback.error(msg)
            result = backend.search(object_type="group",
                                    attribute="uuid",
                                    value=current_group_uuid,
                                    return_type="instance")
            if result:
                old_group = result[0]

        # Add user to new group.
        local_add = None
        local_remove = None
        cross_site_add = None
        cross_site_remove = None
        cross_site_change = None
        if new_group is None:
            # Only out of the old one.
            if old_group:
                if old_group.site == config.site:
                    local_remove = True
                else:
                    cross_site_remove = True
        elif new_group.site == config.site:
            local_add = True
            if old_group:
                if old_group.site == config.site:
                    local_remove = True
                else:
                    cross_site_remove = True
        else:
            if old_group:
                if old_group.site == config.site:
                    local_remove = True
                    cross_site_add = True
                else:
                    cross_site_change = True
            else:
                cross_site_add = True

        if cross_site_add or cross_site_remove or cross_site_change:
            if callback == default_callback:
                msg = "Cannot change user default group without valid callback."
                return callback.error(msg)

        transaction_started = False
        if local_add or local_remove:
            try:
                backend.begin_transaction(name="change_user_default_group",
                                        callback=callback)
            except AlreadyExists:
                transaction_started = False
            else:
                transaction_started = True
        if local_add:
            msg = _("Setting group: {new_group_name}")
            msg = msg.format(new_group_name=new_group.name)
            callback.send(msg)
            result = new_group.add_default_group_user(self.uuid,
                                                verify_acls=verify_acls,
                                                callback=callback)
            if not result:
                msg = _("Failed to change user default group.")
                raise OTPmeException(msg)
        if cross_site_add:
            msg = _("Setting group: {new_group_name}")
            msg = msg.format(new_group_name=new_group.name)
            callback.send(msg)
            result = self.cross_site_user_default_group_change(action="add",
                                                            user=self,
                                                            new_group=new_group,
                                                            callback=callback)
            if not result:
                msg = _("Failed to change user default group.")
                raise OTPmeException(msg)

        if local_remove:
            old_group.remove_default_group_user(self.uuid,
                                        verify_acls=verify_acls,
                                        ignore_missing=True,
                                        callback=callback)

        if cross_site_remove:
            result = self.cross_site_user_default_group_change(action="remove",
                                                                user=self,
                                                                old_group=old_group,
                                                                callback=callback)
            if not result:
                # Clear callback modified objects.
                callback.forget_modified_objects()
                # Abort global transaction.
                backend.abort_transaction()
                msg = _("Failed to change user default group.")
                raise OTPmeException(msg)

        if transaction_started:
            backend.end_transaction()

        if cross_site_change:
            result = self.cross_site_user_default_group_change(action="change",
                                                                user=self,
                                                                old_group=old_group,
                                                                new_group=new_group,
                                                                callback=callback)
            if not result:
                msg = _("Failed to change user default group.")
                raise OTPmeException(msg)

        # Set new group UUID and update index and extensions.
        if new_group is None:
            self._group_uuid = None
            self.del_index('group')
        else:
            self._group_uuid = new_group.uuid
            self.update_index('group', self._group_uuid)
        self.update_extensions("change_group", callback=callback)

        return self._cache(callback=callback)

    def cross_site_user_default_group_change(self,
        action: str,
        user: OTPmeObject,
        old_group: Union[OTPmeObject,None]=None,
        new_group: Union[OTPmeObject,None]=None,
        callback: JobCallback=default_callback,
        ):
        # Load JWT signing key.
        our_site = backend.get_object(uuid=config.site_uuid)
        sign_key = our_site._key

        # Set source site.
        src_realm = config.realm
        src_site = config.site
        # Set destination site.
        old_group_name = None
        old_group_uuid = None
        new_group_name = None
        new_group_uuid = None
        if action == "add":
            dst_realm = new_group.realm
            dst_site = new_group.site
            new_group_name = new_group.name
            new_group_uuid = new_group.uuid
        elif action == "remove":
            dst_realm = old_group.realm
            dst_site = old_group.site
            old_group_name = old_group.name
            old_group_uuid = old_group.uuid
        elif action == "change":
            dst_realm = new_group.realm
            dst_site = new_group.site
            new_group_name = new_group.name
            new_group_uuid = new_group.uuid
            old_group_name = old_group.name
            old_group_uuid = old_group.uuid

        # Build JWT.
        jwt_data = {
                'src_realm'         : src_realm,
                'src_site'          : src_site,
                'dst_realm'         : dst_realm,
                'dst_site'          : dst_site,
                'action'            : action,
                'old_group_name'    : old_group_name,
                'old_group_uuid'    : old_group_uuid,
                'new_group_name'    : new_group_name,
                'new_group_uuid'    : new_group_uuid,
                'user_name'         : user.name,
                'user_uuid'         : user.uuid,
                'reason'            : "USER_DEFAULT_GROUP_CHANGE",
                }
        # Sign object move data.
        _jwt = jwt.encode(payload=jwt_data, key=sign_key, algorithm='RS256')

        object_data = {
                    'src_realm'     : src_realm,
                    'src_site'      : src_site,
                    'dst_realm'     : dst_realm,
                    'dst_site'      : dst_site,
                    'action'        : action,
                    'jwt'           : _jwt,
                    }

        # Actually move objects to other site.
        response = callback.change_user_default_group(object_data)

        try:
            status = response['status']
        except KeyError:
            msg = "Response missing status."
            return callback.error(msg)

        try:
            response_data = response['response']
        except KeyError:
            msg = "Response missing response data."
            return callback.error(msg)

        if not status:
            if action == "add":
                msg = _("Set user default group failed: {response_data}")
                msg = msg.format(response_data=response_data)
            elif action == "remove":
                msg = _("Unset user default group failed: {response_data}")
                msg = msg.format(response_data=response_data)
            elif action == "change":
                msg = _("Change user default group failed: {response_data}")
                msg = msg.format(response_data=response_data)
            return callback.error(msg)

        # Get destination site cert to encrypt objects and
        # verify response JWT.
        _dst_site = backend.get_object(object_type="site",
                                        realm=dst_realm,
                                        name=dst_site)
        # Encrypt encryption key with destination site public key.
        try:
            dst_site_public_key = RSAKey(key=_dst_site._cert.public_key())
        except Exception as e:
            msg, log_msg = _("Unable to get public key of site certificate: {dst_site}: {e}", log=True)
            msg = msg.format(dst_site=dst_site, e=e)
            log_msg = log_msg.format(dst_site=dst_site, e=e)
            logger.warning(log_msg)
            return callback.error(msg)

        # Decode response JWT.
        try:
            response_jwt_data = jwt.decode(jwt=response_data,
                                    key=dst_site_public_key,
                                    algorithm='RS256')
        except Exception as e:
            msg, log_msg = _("JWT verification failed: {e}", log=True)
            msg = msg.format(e=e)
            log_msg = log_msg.format(e=e)
            logger.warning(log_msg)
            return callback.error(msg)

        if response_jwt_data != jwt_data:
            msg = _("Got wrong JWT data from peer:\n\t{jwt_data}\n\t{response_jwt_data}")
            msg = msg.format(jwt_data=jwt_data, response_jwt_data=response_jwt_data)
            return callback.error(msg)

        return callback.ok()

    def cross_site_move(
        self,
        path: str,
        force: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Do cross site move of user. """
        if config.use_api:
            msg = "Cannot do cross-site move in API mode."
            return callback.error(msg)

        msg = _("Move {object_type} '{object_name}' to unit '{new_unit}'?: ")
        msg = msg.format(object_type=self.type,
                        object_name=self.name,
                        new_unit=path)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        path_data = oid.resolve_path(object_path=path,
                                    object_type="unit")
        dst_realm = path_data['realm']
        dst_site = path_data['site']

        object_ids = [(self.oid.full_oid, self.uuid)]
        user_policies = self.get_policies(ignore_hooks=True,
                                        include_disabled=True,
                                        return_type="name")
        for policy_name in user_policies:
            self.remove_policy(policy_name=policy_name,
                                force=True,
                                verify_acls=False)
        self.update_object_config()
        object_config = self.object_config.copy()
        objects = {
                    self.oid.full_oid   : {
                                            'path'          : path,
                                            'object_config' : object_config,
                                            'policies'      : user_policies,
                                        },
                }

        token_list = self.get_tokens(return_type="instance")
        for token in token_list:
            objects[token.oid.full_oid] = {}
            token_policies = token.get_policies(ignore_hooks=True,
                                                include_disabled=True,
                                                return_type="name")
            for policy_name in token_policies:
                token.remove_policy(policy_name=policy_name,
                                    force=True,
                                    verify_acls=False)
                token.update_object_config()
            objects[token.oid.full_oid]['policies'] = token_policies
            token_oc = token.object_config.copy()
            objects[token.oid.full_oid]['object_config'] = token_oc
            object_ids.append((token.oid.full_oid, token.uuid))

        # Get destination site cert to encrypt objects and
        # verify response JWT.
        _dst_site = backend.get_object(object_type="site",
                                        realm=dst_realm,
                                        name=dst_site)
        # Generate encryption key.
        enc_mod = config.get_encryption_module("FERNET")
        enc_key = enc_mod.gen_key()
        # Encrypt objects.
        objects_encrypted = json.encode(objects,
                                    encoding="base64",
                                    encryption=enc_mod,
                                    enc_key=enc_key)

        # Encrypt encryption key with destination site public key.
        try:
            dst_site_public_key = RSAKey(key=_dst_site._cert.public_key())
        except Exception as e:
            msg, log_msg = _("Unable to get public key of site certificate: {dst_site}: {e}", log=True)
            msg = msg.format(dst_site=dst_site, e=e)
            log_msg = log_msg.format(dst_site=dst_site, e=e)
            logger.warning(log_msg)
            return callback.error(msg)
        enc_key_encrypted = dst_site_public_key.encrypt(enc_key, encoding="hex")

        # Load JWT signing key.
        our_site = backend.get_object(uuid=config.site_uuid)
        sign_key = our_site._key
        # Build JWT.
        jwt_data = {
                'src_realm'     : config.realm,
                'src_site'      : config.site,
                'dst_path'      : path,
                'dst_realm'     : dst_realm,
                'dst_site'      : dst_site,
                'object_ids'    : object_ids,
                'enc_key'       : enc_key_encrypted,
                'reason'        : "OBJECT_MOVE",
                }
        # Sign object move data.
        _jwt = jwt.encode(payload=jwt_data, key=sign_key, algorithm='RS256')

        object_data = {
                    'path'          : path,
                    'src_realm'     : config.realm,
                    'src_site'      : config.site,
                    'dst_realm'     : dst_realm,
                    'dst_site'      : dst_site,
                    'objects'       : objects_encrypted,
                    'jwt'           : _jwt,
                    }

        # Actually move objects to other site.
        response = callback.move_objects(object_data)

        status = response['status']
        response_data = response['response']

        if not status:
            msg = _("Object move failed: {response_data}")
            msg = msg.format(response_data=response_data)
            return callback.error(msg)

        # Decode response JWT.
        try:
            jwt_data = jwt.decode(jwt=response_data,
                                key=dst_site_public_key,
                                algorithm='RS256')
        except Exception as e:
            msg, log_msg = _("JWT verification failed: {e}", log=True)
            msg = msg.format(e=e)
            log_msg = log_msg.format(e=e)
            logger.warning(log_msg)
            return callback.error(msg)

        # Make sure we only delete objects if all were written on
        # destination site.
        for x_oid in objects:
            x_oc = objects[x_oid]['object_config']
            x_uuid = x_oc['UUID']
            try:
                y_uuid = jwt_data[x_oid]['uuid']
            except KeyError:
                msg = _("Failed to find object in response: {x_oid}")
                msg = msg.format(x_oid=x_oid)
                return callback.error(msg)
            if x_uuid != y_uuid:
                msg = _("UUID missmatch in response: {x_oid}: {x_uuid} <> {y_uuid}")
                msg = msg.format(x_oid=x_oid, x_uuid=x_uuid, y_uuid=y_uuid)
                return callback.error(msg)

        # Actually delete objects from backend.
        for object_type in reversed(config.object_add_order):
            for x_oid in objects:
                x_oid = oid.get(x_oid)
                if x_oid.object_type != object_type:
                    continue
                try:
                    backend.delete_object(x_oid, update_nsscache=False, cluster=True)
                except UnknownObject:
                    pass
                except Exception as e:
                    msg = _("Failed to delete object on source site: {x_oid}")
                    msg = msg.format(x_oid=x_oid)
                    callback.error(msg)

        return callback.ok()

    # The move ACL is checked here: a move to another site does not get to
    # OTPmeObject.move(), which checks it too, and the other site checks
    # only add:user on its unit.
    @check_acls(acls=['move'])
    @audit_log()
    @object_changelog("move to {kwargs[new_unit]}")
    def move(self,
        *args,
        _caller: str="API",
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Move user to other unit. """
        if self.name == config.admin_user_name:
            msg = "Moving admin user is not allowed."
            return callback.error(msg)
        internal_users = config.get_internal_objects("user")
        if self.name in internal_users:
            msg = "Moving internal user is not allowed."
            return callback.error(msg)

        new_unit = kwargs['new_unit']
        cross_site = False
        if new_unit.startswith("/"):
            path_data = oid.resolve_path(new_unit, object_type="user")
            cross_site = path_data['site'] != self.site
        if cross_site:
            if config.auth_user.uuid == self.uuid:
                msg = "Cannot move own user while logged in."
                return callback.error(msg)

        if run_policies:
            # Within the site _move() runs "modify" itself.
            hooks = ["move"]
            if cross_site:
                hooks = ["modify", "move"]
            try:
                for hook in hooks:
                    self.run_policies(hook,
                                    callback=callback,
                                    _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        if cross_site:
            return self.cross_site_move(*args, path=new_unit,
                                        callback=callback,
                                        **kwargs)
        move_result = super().move(*args,
                                run_policies=run_policies,
                                _caller=_caller,
                                callback=callback,
                                **kwargs)
        token_list = self.get_tokens(return_type="instance")
        for token in token_list:
            token._write(callback=callback)
        return move_result

    @check_acls(['add:photo'])
    @object_lock()
    @audit_log()
    @object_changelog("add photo")
    def add_photo(
        self,
        image_data: str,
        force: bool=False,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        msg = _("Add photo to user '{user_name}'?: ")
        msg = msg.format(user_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("add_photo",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        # Check if data is base64 and decode.
        if stuff.is_base64(image_data):
            image_data = base64.b64decode(image_data)

        magic_handler = magic.Magic(mime=True, uncompress=True)
        image_type = magic_handler.from_buffer(image_data)

        if image_type != "image/jpeg":
            msg = "Photo must be in jpeg format."
            return callback.error(msg)

        if isinstance(image_data, str):
            image_data = image_data.encode()

        # A photo of another size than user_photo_dimensions is resized
        # to it, if the user agrees -- or without asking when forced.
        from otpme.lib.classes.data_objects.photo import get_dimensions
        from otpme.lib.classes.data_objects.photo import resize_image
        from otpme.lib.classes.data_objects.photo import get_image_dimensions
        dimensions = get_dimensions("user_photo_dimensions", self)
        if dimensions:
            try:
                photo_dimensions = get_image_dimensions(image_data)
            except Exception as e:
                msg = _("Unable to read photo: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)
            if tuple(photo_dimensions) != dimensions:
                width, height = dimensions
                if not force:
                    msg = _("Photo is {photo_width}x{photo_height}, expected {width}x{height}. Resize it?: ")
                    msg = msg.format(photo_width=photo_dimensions[0],
                                    photo_height=photo_dimensions[1],
                                    width=width,
                                    height=height)
                    answer = callback.ask(msg)
                    if str(answer).lower() != "y":
                        msg = _("Photo must be {width}x{height}.")
                        msg = msg.format(width=width, height=height)
                        return callback.error(msg)
                try:
                    image_data = resize_image(image_data, width, height)
                except Exception as e:
                    msg = _("Unable to resize photo: {e}")
                    msg = msg.format(e=e)
                    return callback.error(msg)

        image_base64 = base64.b64encode(image_data)
        image_base64 = image_base64.decode()

        # The photo is an object of its own, see data_objects/photo.py.
        from otpme.lib.classes.data_objects.photo import Photo
        from otpme.lib.classes.data_objects.photo import get_photo_object
        photo = get_photo_object(self)
        if photo:
            photo.photo = image_base64
            return photo._write(callback=callback)
        photo = Photo(realm=self.realm,
                    site=self.site,
                    user_uuid=self.uuid,
                    photo=image_base64)
        return photo.add(callback=callback)

    # "delete" and not "del", see Client.del_sso_logo().
    @check_acls(['delete:photo'])
    @object_lock()
    @audit_log()
    @object_changelog("remove photo")
    def del_photo(
        self,
        force: bool=False,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        msg = _("Remove photo of user '{user_name}'?: ")
        msg = msg.format(user_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("del_photo",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        from otpme.lib.classes.data_objects.photo import get_photo_object
        photo = get_photo_object(self)
        if not photo:
            msg = _("No photo set.")
            return callback.error(msg)
        return photo.delete(callback=callback)

    @check_acls(['dump:photo'])
    @object_lock()
    @audit_log()
    def dump_photo(
        self,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        from otpme.lib.classes.data_objects.photo import read_photo
        photo = read_photo(self.uuid)
        if not photo:
            msg = _("No photo set.")
            return callback.error(msg)

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("dump_photo",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        return callback.ok(photo)

    def get_members(self, return_type: str="full_oid", **kwargs):
        """ Get all user tokens. """
        token_list = self.get_tokens(return_type=return_type)
        members = {}
        members['token'] = token_list
        return members

    def _write(self, **kwargs):
        """ Wrapper to make sure users signing public key added to cache. """
        if self.sign_public_key:
            try:
                sign_key_cache.add_cache(self.oid, self.sign_public_key)
            except Exception as e:
                config.raise_exception()
                log_msg = _("Unable to add signer cache: {self_oid}: {e}", log=True)[1]
                log_msg = log_msg.format(self_oid=self.oid, e=e)
                logger.critical(log_msg)
        return super()._write(**kwargs)

    @check_acls(['edit:language'])
    @object_lock()
    @audit_log()
    @object_changelog("change language to {language}")
    def change_language(self, language, force: bool=False,
        callback: JobCallback=default_callback, **kwargs):
        """ Change users localization. """
        if self.language_set:
            if language == self.language:
                msg = _("Users language already set to {language}")
                msg = msg.format(language=self.language)
                return callback.error(msg)

        msg = _("Change language of user '{user_name}' to '{language}'?: ")
        msg = msg.format(user_name=self.name, language=language)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if language == "default":
            self.language = "en"
            self.language_set = False
        else:
            if language not in config.supported_languages:
                msg = _("Unsupported language: {lang}")
                msg = msg.format(lang=language)
                return callback.error(msg)
            self.language = language
            self.language_set = True
        return self._cache(callback=callback)

    @check_acls(['edit:key_mode'])
    @object_lock()
    @audit_log()
    @object_changelog("change key mode to {key_mode}")
    def change_key_mode(self, key_mode, force: bool=False,
        callback: JobCallback=default_callback, **kwargs):
        """ Change users key mode. """
        if key_mode == self.key_mode:
            msg = _("Users key mode already set to {key_mode}")
            msg = msg.format(key_mode=self.key_mode)
            return callback.error(msg)

        msg = _("Change key mode of user '{user_name}' to '{key_mode}'?: ")
        msg = msg.format(user_name=self.name, key_mode=key_mode)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        self.key_mode = key_mode
        return self._cache(callback=callback)

    def get_key_mode(self, callback: JobCallback=default_callback, **kwargs):
        """ Get users key mode. """
        key_mode = self.key_mode
        if key_mode is None:
            key_mode = "client"
        return callback.ok(key_mode)

    @check_acls(['edit:key_cache_time'])
    @object_lock()
    @audit_log()
    @object_changelog("change key cache time to {key_cache_time}")
    def change_key_cache_time(
        self,
        key_cache_time: str,
        force: bool=False,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Change how long otpme-agent may cache the users private key.

        A value of 0 means no timeout, the key stays cached as long as
        the agent runs. The agent gets the value with the login
        session, so a change only takes effect on the next login.
        """
        try:
            new_cache_time = units.time2int(key_cache_time, time_unit="s")
        except Exception as e:
            msg = _("Invalid value for key cache time: {error}")
            msg = msg.format(error=e)
            return callback.error(msg)

        if new_cache_time < 0:
            msg = _("Key cache time cannot be negative.")
            return callback.error(msg)

        if new_cache_time == self.key_cache_time:
            msg = _("Users key cache time already set to {key_cache_time}")
            msg = msg.format(key_cache_time=self.key_cache_time)
            return callback.error(msg)

        msg = _("Change key cache time of user '{user_name}' to '{key_cache_time}'?: ")
        msg = msg.format(user_name=self.name, key_cache_time=key_cache_time)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_key_cache_time",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        self.key_cache_time = new_cache_time

        return self._cache(callback=callback)

    @check_acls(['enable:key_caching'])
    @object_lock()
    @audit_log()
    @object_changelog("enable key caching")
    def enable_key_caching(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Let the users private keys travel to the hosts. """
        if self.key_mode != "client":
            msg = _("Key caching needs key mode 'client'.")
            return callback.error(msg)
        msg = _("The private keys are then sent to every host the user logs in on. Enable key caching for user '{user_name}'?: ")
        msg = msg.format(user_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_key_caching",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        self.cache_private_key = True

        return self._cache(callback=callback)

    @check_acls(['disable:key_caching'])
    @object_lock()
    @audit_log()
    @object_changelog("disable key caching")
    def disable_key_caching(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Stop sending the users private keys to the hosts.

        What a host has already got stays there until the user logs out
        of it: this is about the next login, not about the copies that
        are out.
        """
        msg = _("Disable key caching for user '{user_name}'?: ")
        msg = msg.format(user_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable_key_caching",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        self.cache_private_key = False

        return self._cache(callback=callback)

    def get_sign_key_type(self, callback: JobCallback=default_callback, **kwargs):
        """ Get users sign key type. """
        return callback.ok(self.sign_key_type)

    def get_enc_key_type(self, callback: JobCallback=default_callback, **kwargs):
        """ Get users encryption key type. """
        return callback.ok(self.encrypt_key_type)

    def _key_attr(self, key_role: str, private: bool=True):
        """ Map ("sign"/"encrypt", private=True/False) → the attribute name. """
        if key_role not in ("sign", "encrypt"):
            raise OTPmeException(f"Unknown key_role: {key_role}")
        suffix = "private_key" if private else "public_key"
        return f"{key_role}_{suffix}"

    def _set_key(
        self,
        key_role: str,
        aes_key: Union[str,None]=None,
        rsa_key: Union[str,None]=None,
        encrypted: bool=False,
        ):
        """
        Encode (create one line string with AES+RSA key) private key string.
        key_role is "sign" or "encrypt" -- selects which key slot to write.
        """
        setattr(self, self._key_attr(key_role),
                {'aes_key':aes_key, 'rsa_key':rsa_key, 'encrypted':encrypted})

    def _get_key(self, key_role: str):
        """ Decode the sign or encrypt private-key dict into
        (aes_key, rsa_key, encrypted). """
        priv = getattr(self, self._key_attr(key_role))
        if self.key_mode == "server":
            try:
                aes_key = priv['aes_key']
                rsa_key = priv['rsa_key']
                encrypted = priv['encrypted']
            except KeyError as err:
                msg = "Failed to load private key: Wrong key mode set?"
                raise OTPmeException(msg) from err
        else:
            aes_key = None
            rsa_key = priv['key_blob']
            encrypted = False
        return aes_key, rsa_key, encrypted

    def get_cacheable_keys(self):
        """ The private keys as a host may hold them.

        Empty unless the user asked for it (enable_key_caching) and the
        keys are the clients own (key mode "client"). What comes back
        is what is stored here: the blob the key script wrapped with
        the users key password. Without that password it is of no use
        to whoever holds it, which is what makes handing it out an
        option at all.

        Never in key mode "server". There the AES key that wraps the
        private key is on this side too, and a host that got both would
        have the key itself.
        """
        cacheable_keys = {}
        if not self.cache_private_key:
            return cacheable_keys
        if self.key_mode != "client":
            return cacheable_keys
        for key_role in ("sign", "encrypt"):
            key_attr = self._key_attr(key_role, private=True)
            if not getattr(self, key_attr):
                continue
            try:
                key_blob = self._get_key(key_role)[1]
            except Exception as e:
                log_msg = _("Failed to read {key_role} key of user '{user_name}': {e}", log=True)[1]
                log_msg = log_msg.format(key_role=key_role, user_name=self.name, e=e)
                logger.warning(log_msg)
                continue
            if not key_blob:
                continue
            cacheable_keys[key_role] = key_blob
        return cacheable_keys

    @check_acls(['edit:group'])
    @object_lock()
    @audit_log()
    @object_changelog("change group to {new_group}")
    def change_group(
        self,
        new_group: str,
        force: bool=False,
        verify_acls: bool=True,
        verbose_level: int=0,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change object group. "" takes a template's group away. """
        if new_group in (None, ""):
            # Only a template may be without a group: a user made from
            # it then gets the group a policy or the site gives.
            if not self.is_template():
                msg = _("Missing group.")
                return callback.error(msg)
            if not self.group_uuid:
                msg = _("Template '{template_name}' has no group.")
                msg = msg.format(template_name=self.name)
                return callback.error(msg)
            group_uuid = None
            msg = _("Remove the group of template '{template_name}'?: ")
            msg = msg.format(template_name=self.name)
        else:
            result = backend.search(object_type="group",
                                    attribute="name",
                                    value=new_group,
                                    return_type="uuid")
            if not result:
                msg = _("Unknown group: {new_group}")
                msg = msg.format(new_group=new_group)
                return callback.error(msg)
            group_uuid = result[0]
            msg = _("Change group of user '{user_name}' to '{new_group}'?: ")
            msg = msg.format(user_name=self.name, new_group=new_group)

        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_group",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        try:
            change_result = self._change_group(group_uuid,
                                            verify_acls=verify_acls,
                                            callback=callback)
        except UnknownObject as e:
            msg = str(e)
            return callback.error(msg, exception=UnknownObject)
        except PermissionDenied as e:
           msg = "Permission denied while setting group."
           return callback.error(msg, exception=PermissionDenied)

        if not change_result:
            msg = _("Failed to change default group.")
            raise OTPmeException(msg)

        return self._cache(callback=callback)

    def _change_private_key(
        self,
        key_role: str,
        private_key: str,
        force: bool,
        run_policies: bool,
        callback: JobCallback,
        _caller: str,
        ):
        attr = self._key_attr(key_role)
        hook = f"change_{key_role}_private_key"
        if run_policies:
            try:
                self.run_policies("modify", callback=callback, _caller=_caller)
                self.run_policies(hook, callback=callback, _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)
        if getattr(self, attr) is not None:
            msg = _("Replace existing {role} private key of user '{user_name}'?: ")
        else:
            msg = _("Set {role} private key of user '{user_name}'?: ")
        msg = msg.format(role=key_role, user_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()
        if private_key == "":
            setattr(self, attr, {})
        else:
            setattr(self, attr, {'key_blob': private_key})
        return self._cache(callback=callback)

    @object_lock(full_lock=True)
    @audit_log()
    @object_changelog("change sign private key")
    def change_sign_private_key(
        self,
        private_key: str,
        force: bool=False,
        verbose_level=0,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Set users sign private key (used for signing data). """
        # Only the user themselves, and told apart by the owner of the
        # auth token, the way the public key methods below do it.
        if not config.auth_token or config.auth_token.owner_uuid != self.uuid:
            msg = _("Permission denied.")
            return callback.error(msg)
        return self._change_private_key("sign", private_key, force,
                                        run_policies, callback, _caller)

    @object_lock(full_lock=True)
    @audit_log()
    @object_changelog("change encrypt private key")
    def change_encrypt_private_key(
        self,
        private_key: str,
        force: bool=False,
        verbose_level=0,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Set users encrypt private key (used for decrypting secrets). """
        # Only the user themselves, see change_sign_private_key().
        if not config.auth_token or config.auth_token.owner_uuid != self.uuid:
            msg = _("Permission denied.")
            return callback.error(msg)
        return self._change_private_key("encrypt", private_key, force,
                                        run_policies, callback, _caller)

    def _change_public_key(
        self,
        key_role: str,
        public_key: str,
        force: bool,
        run_policies: bool,
        callback: JobCallback,
        _caller: str,
        ):
        attr = self._key_attr(key_role, private=False)
        hook = f"change_{key_role}_public_key"
        if run_policies:
            try:
                self.run_policies("modify", callback=callback, _caller=_caller)
                self.run_policies(hook, callback=callback, _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)
        if getattr(self, attr) is not None:
            msg = _("Replace existing {role} public key of user '{user_name}'?: ")
        else:
            msg = _("Set {role} public key of user '{user_name}'?: ")
        msg = msg.format(role=key_role, user_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()
        if public_key == "":
            public_key = None
        self.set_public_key(key_role, public_key)
        return self._cache(callback=callback)

    @object_lock(full_lock=True)
    @audit_log()
    @object_changelog("change sign public key")
    def change_sign_public_key(
        self,
        public_key: str,
        force: bool=False,
        verbose_level: int=0,
        verify_acls: bool=True,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Set users signing public key. """
        check_acl = True
        if not verify_acls:
            check_acl = False
        if config.auth_token:
            if config.auth_token.owner_uuid == self.uuid:
                check_acl = False
        if check_acl:
            acl = "edit:sign_public_key"
            if not self.verify_acl(acl):
                msg = denied_msg(self, acl)
                return callback.error(msg)
        return self._change_public_key("sign", public_key, force,
                                        run_policies, callback, _caller)

    def set_public_key(self, key_role: str, public_key: Union[str,None]):
        """ Set the sign or encrypt public key.

        The encrypt public key goes into the index as well, see
        user_key_pins.py. Every place that sets a public key does it
        here, or the index says another key than the user has.
        """
        setattr(self, self._key_attr(key_role, private=False), public_key)
        if key_role != "encrypt":
            return
        self.del_index("encrypt_public_key")
        if public_key:
            self.add_index("encrypt_public_key", public_key)

    def upgrade_to_2(self, object_config):
        """ Version 2: the encrypt public key is in the index.

        Into the INDEX of the config, and not by a write: the sync
        writes the config it brought up as it is. The version is what
        makes "otpme-site upgrade" write every user once.
        """
        self.set_config_index(object_config, "encrypt_public_key",
                            "ENCRYPT_PUBLIC_KEY")

    def downgrade_to_1(self, object_config):
        """ A peer of version 1 does not know the index attribute. """
        try:
            index = object_config['INDEX']
        except KeyError:
            return
        if not index or "encrypt_public_key" not in index:
            return
        index = dict(index)
        index.pop("encrypt_public_key")
        object_config['INDEX'] = index

    def upgrade_to_3(self, object_config):
        """ Version 3: the info has purposes, see upgrade_info_config(). """
        self.upgrade_info_config(object_config)

    def downgrade_to_2(self, object_config):
        """ A peer of version 2 knows no purposes of the info. """
        self.downgrade_info_config(object_config)

    @object_lock(full_lock=True)
    @audit_log()
    @object_changelog("change encrypt public key")
    def change_encrypt_public_key(
        self,
        public_key: str,
        force: bool=False,
        verify_acls: bool=True,
        verbose_level: int=0,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Set users encryption public key. """
        check_acl = True
        if not verify_acls:
            check_acl = False
        if config.auth_token:
            if config.auth_token.owner_uuid == self.uuid:
                check_acl = False
        if check_acl:
            acl = "edit:encrypt_public_key"
            if not self.verify_acl(acl):
                msg = denied_msg(self, acl)
                return callback.error(msg)
        return self._change_public_key("encrypt", public_key, force,
                                        run_policies, callback, _caller)

    def get_key_script(
        self,
        return_type: str="path",
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Get user key script name or UUID + options. """
        opts = None
        script = None
        if _caller == "CLIENT":
            script = ""

        if self.key_script:
            if return_type == "uuid":
                script = self.key_script
            else:
                ks = backend.get_object(object_type="script",
                                        uuid=self.key_script)
                if not ks:
                    msg = _("Script does not exist: {key_script}")
                    msg = msg.format(key_script=self.key_script)
                    return callback.error(msg)
                if return_type == "path":
                    script = ks.rel_path
                elif return_type == "data":
                    script = ks.dump(run_policies=False)
                elif return_type == "instance":
                    if _caller != "API":
                        return callback.error("Invalid return type: instance")
                    script = ks
                else:
                    msg = _("Invalid <return_type>: {return_type}")
                    msg = msg.format(return_type=return_type)
                    raise OTPmeException(msg)
        if self.key_script_options:
            opts = self.key_script_options
        if _caller != "CLIENT":
            result = (script, opts)
        else:
            if opts:
                result = f"{script} {opts}"
            else:
                result = script
        return callback.ok(result)

    def get_ssh_script(
        self,
        return_type: str="name",
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Get user SSH agent script name or UUID + options. """
        script = None
        opts = None
        if self.agent_script:
            if return_type == "uuid":
                script = self.agent_script
            else:
                ks = backend.get_object(object_type="script",
                                        uuid=self.agent_script)
                if not ks:
                    msg = _("Script does not exist: {agent_script}")
                    msg = msg.format(agent_script=self.agent_script)
                    return callback.error(msg)
                if return_type == "name":
                    script = ks.name
                if return_type == "instance":
                    if _caller != "API":
                        return callback.error("Invalid return type: instance")
                    script = ks
        if self.agent_script_options:
            opts = self.agent_script_options
        if _caller == "API":
            result = script, opts
        else:
            if opts:
                result = f"{script} {opts}"
            else:
                result = script
        return callback.ok(result)

    def _get_key_dispatch(
        self,
        key_role: str,
        private: bool,
        decrypt: bool,
        aes_key: Union[str,None],
        callback: JobCallback,
        _caller: str,
        ):
        """ Implementation shared by get_sign_key / get_encrypt_key.

        Our caller decides if ACLs have to be checked (e.g. no check if
        the auth token belongs to the key owner).
        """
        priv_attr = self._key_attr(key_role, private=True)
        pub_attr = self._key_attr(key_role, private=False)
        if private and getattr(self, priv_attr):
            try:
                private_key = self.get_private_key(key_role=key_role,
                                                decrypt=decrypt,
                                                aes_key=aes_key,
                                                callback=callback,
                                                _caller=_caller)
                return callback.ok(private_key)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)
        elif not private and getattr(self, pub_attr):
            pub = getattr(self, pub_attr)
            if decrypt:
                pub = decode(pub, "base64")
            return callback.ok(pub)
        if private:
            msg = f"No {key_role} private key set."
        else:
            msg = f"No {key_role} public key set."
        return callback.error(msg)

    def get_sign_key(
        self,
        private: bool=False,
        decrypt: bool=False,
        aes_key: Union[str,None]=None,
        verify_acls: bool=True,
        force: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Return user sign key as string. """
        check_acl = True
        if not verify_acls:
            check_acl = False
        if config.auth_token:
            if config.auth_token.owner_uuid == self.uuid:
                check_acl = False
        if not private:
            check_acl = False
        if private and self.key_mode == "server":
            check_acl = True
        # Only the private key is checked: check_acl is set for it alone.
        if check_acl:
            if not self.verify_acl("dump:sign_private_key"):
                msg = denied_msg(self, "dump:sign_private_key")
                return callback.error(msg)
        return self._get_key_dispatch("sign", private, decrypt, aes_key,
                                        callback, _caller)

    def get_encrypt_key(
        self,
        private: bool=False,
        decrypt: bool=False,
        aes_key: Union[str,None]=None,
        force: bool=False,
        verify_acls: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Return user encrypt key as string. """
        check_acl = True
        if not verify_acls:
            check_acl = False
        if config.auth_token:
            if config.auth_token.owner_uuid == self.uuid:
                check_acl = False
        if not private:
            check_acl = False
        if private and self.key_mode == "server":
            check_acl = True
        # Only the private key is checked: check_acl is set for it alone.
        if check_acl:
            if not self.verify_acl("dump:encrypt_private_key"):
                msg = denied_msg(self, "dump:encrypt_private_key")
                return callback.error(msg)
        return self._get_key_dispatch("encrypt", private, decrypt, aes_key,
                                        callback, _caller)

    @check_acls(['gen_keys'])
    @check_special_user()
    @cli.check_rapi_opts()
    #@object_lock(full_lock=True)
    @audit_log()
    @object_changelog("generate {key_mode} keys")
    def gen_keys(
        self,
        key_mode: str="client",
        encrypt_key: bool=True,
        aes_key: Union[str,None]=None,
        aes_key_enc: Union[str,None]=None,
        key_len: Union[int,None]=None,
        sign_algo: str="rsa",
        encrypt_algo: str="rsa",
        force: bool=False,
        run_policies: bool=True,
        stdin_pass: bool=False,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Create users RSA private/public key pair. """
        if key_mode not in [ 'client', 'server' ]:
            msg = _("Unknown key mode: {key_mode}")
            msg = msg.format(key_mode=key_mode)
            return callback.error(msg)

        if key_len is None:
            key_len = self.get_config_parameter("user_key_len")

        if key_len not in VALID_USER_KEY_LENS:
            key_lens = []
            for i in VALID_USER_KEY_LENS:
                key_lens.append(str(i))
            valid_key_lens = ", ".join(key_lens)
            msg = _("Key bits must be one of: {valid_key_lens}")
            msg = msg.format(valid_key_lens=valid_key_lens)
            return callback.error(msg)

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("gen_keys",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        if (self.sign_private_key or self.sign_public_key
                or self.encrypt_private_key or self.encrypt_public_key):
            msg = _("Replace existing user keys?: ")
            if not self.ask_change_confirmation(msg, force=force, callback=callback):
                return callback.abort()

        self.key_mode = key_mode

        if key_mode == "client":
            # Ask client to create both user keys (sign + encrypt).
            response = callback.gen_user_keys(username=self.name,
                                            key_len=key_len,
                                            sign_algo=sign_algo,
                                            encrypt_algo=encrypt_algo,
                                            stdin_pass=stdin_pass)
            if response is None:
                return callback.abort()

            try:
                status = response['status']
            except Exception:
                status = False
            try:
                message = response['message']
            except Exception:
                message = "Unknown error."

            if not status:
                msg = _("Key generation failed: {message}")
                msg = msg.format(message=message)
                return callback.error(msg)

            # Client must return two key pairs in the new format.
            for field in ('sign_private_key', 'sign_public_key',
                          'encrypt_private_key', 'encrypt_public_key'):
                if field not in response:
                    msg = _("Client did not return {field}.")
                    msg = msg.format(field=field)
                    return callback.error(msg)

            self.sign_private_key = {'key_blob': response['sign_private_key']}
            self.set_public_key("sign", response['sign_public_key'])
            self.encrypt_private_key = {'key_blob': response['encrypt_private_key']}
            self.set_public_key("encrypt", response['encrypt_public_key'])
            self.sign_key_type = response.get('sign_key_type', 'rsa')
            self.encrypt_key_type = response.get('encrypt_key_type', 'rsa')

            return self._cache(callback=callback)

        if aes_key and not aes_key_enc:
            msg = "Need 'aes_key_enc' when 'aes_key' is set."
            return callback.error(msg)

        # sign_algo must be a signing-capable algo, encrypt_algo an
        # encryption-capable algo. Wrong combinations get rejected up
        # front -- the encryption.gen_keypair factory would also raise,
        # but a structured error here is more user-friendly.
        valid_sign = {"rsa", "ed25519"}
        valid_encrypt = {"rsa", "x25519"}
        if sign_algo not in valid_sign:
            msg = _("Invalid sign_algo: {algo} (expected one of {valid})")
            msg = msg.format(algo=sign_algo,
                             valid=", ".join(sorted(valid_sign)))
            return callback.error(msg)
        if encrypt_algo not in valid_encrypt:
            msg = _("Invalid encrypt_algo: {algo} (expected one of {valid})")
            msg = msg.format(algo=encrypt_algo,
                             valid=", ".join(sorted(valid_encrypt)))
            return callback.error(msg)

        # One AES wrap key shared by both private keys -- they belong to the
        # same user so the threat model is identical and the storage layout
        # stays simple.
        if encrypt_key and not aes_key:
            aes_key = aes.gen_key()
            aes_key_enc = callback.encrypt(aes_key, use_rsa_key=False)
            if aes_key_enc is None or len(aes_key_enc) == 0:
                msg = ("Got no encrypted AES key from client.")
                return callback.error(msg)

        msg = _("Generating keys (sign={sign_algo}, encrypt={encrypt_algo})...")
        msg = msg.format(sign_algo=sign_algo, encrypt_algo=encrypt_algo)
        callback.send(msg)

        try:
            # key_len only meaningful for RSA; 25519 curves are fixed-size.
            sign_kwargs = {"bits": key_len} if sign_algo == "rsa" else {}
            enc_kwargs = {"bits": key_len} if encrypt_algo == "rsa" else {}
            sign_key = encryption.gen_keypair(sign_algo, **sign_kwargs)
            enc_key_obj = encryption.gen_keypair(encrypt_algo, **enc_kwargs)
        except Exception as e:
            msg = _("Error creating user keys: {e}")
            msg = msg.format(e=e)
            return callback.error(msg)

        try:
            if aes_key:
                sign_encrypted = sign_key.encrypt_key(aes_key=aes_key)
                enc_encrypted = enc_key_obj.encrypt_key(aes_key=aes_key)
                self._set_key("sign", aes_key_enc, sign_encrypted, encrypted=True)
                self._set_key("encrypt", aes_key_enc, enc_encrypted, encrypted=True)
            else:
                self._set_key("sign", rsa_key=sign_key.private_key_base64)
                self._set_key("encrypt", rsa_key=enc_key_obj.private_key_base64)
        except Exception as e:
            msg = _("Error encrypting private keys: {e}")
            msg = msg.format(e=e)
            return callback.error(msg)

        self.set_public_key("sign", encode(sign_key.public_key_base64, "base64"))
        self.set_public_key("encrypt", encode(enc_key_obj.public_key_base64, "base64"))
        self.sign_key_type = sign_algo
        self.encrypt_key_type = encrypt_algo

        # Add ACLs to allow default token to do encrypt stuff.
        if self.default_token:
            acls = []
            acl = f"token:{self.default_token}:encrypt"
            acls.append(acl)
            acl = f"token:{self.default_token}:decrypt"
            acls.append(acl)
            acl = f"token:{self.default_token}:sign"
            acls.append(acl)
            acl = f"token:{self.default_token}:verify"
            acls.append(acl)
            if acls:
                self.add_acl(acls=acls,
                            force=True,
                            recursive_acls=False,
                            apply_default_acls=False,
                            verify_acls=False,
                            verbose_level=1,
                            callback=callback)

        return self._cache(callback=callback)

    @check_acls(['del_keys'])
    @check_special_user()
    @cli.check_rapi_opts()
    #@object_lock(full_lock=True)
    @audit_log()
    @object_changelog("remove keys")
    def del_keys(
        self,
        force: bool=False,
        run_policies: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Create users RSA private/public key pair. """
        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("del_keys",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        if not (self.sign_private_key or self.sign_public_key
                or self.encrypt_private_key or self.encrypt_public_key):
            msg = "No user keys present."
            return callback.error(msg)

        msg = _("Remove user keys?: ")
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        self.sign_private_key = {}
        self.set_public_key("sign", None)
        self.encrypt_private_key = {}
        self.set_public_key("encrypt", None)

        return self._cache(callback=callback)

    def _import_key(
        self,
        key_role: str,
        private_key: str,
        encrypt_key: bool,
        aes_key: Union[str,None],
        aes_key_enc: Union[str,None],
        force: bool,
        run_policies: bool,
        callback: JobCallback,
        _caller: str,
        ):
        if self.key_mode == "client":
            msg = "Cannot import key in client mode."
            return callback.error(msg)

        try:
            key = encryption.load_private_key(private_key)
        except Exception as e:
            config.raise_exception()
            msg = _("Error loading private key: {e}")
            msg = msg.format(e=e)
            return callback.error(msg)

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies(f"import_{key_role}_key",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        priv_attr = self._key_attr(key_role, private=True)
        pub_attr = self._key_attr(key_role, private=False)
        if getattr(self, priv_attr) or getattr(self, pub_attr):
            msg = _("Replace existing {role} key of user '{user_name}'?: ")
        else:
            msg = _("Import {role} key for user '{user_name}'?: ")
        msg = msg.format(role=key_role, user_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if aes_key and not aes_key_enc:
            msg = "Need 'aes_key_enc' when 'aes_key' is set."
            return callback.error(msg)

        if encrypt_key and not aes_key:
            aes_key = aes.gen_key()
            aes_key_enc = callback.encrypt(aes_key, use_rsa_key=False)
            if len(aes_key_enc) == 0:
                msg = ("Got no encrypted AES key from client.")
                return callback.error(msg)

        if aes_key:
            try:
                key_encrypted = key.encrypt_key(aes_key=aes_key)
                self._set_key(key_role, aes_key_enc, key_encrypted, encrypted=True)
            except Exception as e:
                msg = _("Error encrypting private key: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)
        else:
            self._set_key(key_role, rsa_key=key.private_key_base64)

        self.set_public_key(key_role, encode(key.public_key_base64, "base64"))

        return self._cache(callback=callback)

    @check_acls(['import_sign_key'])
    @check_special_user()
    @cli.check_rapi_opts()
    @audit_log()
    @object_changelog("import sign key")
    def import_sign_key(
        self,
        private_key: str,
        encrypt_key: bool=True,
        aes_key: Union[str,None]=None,
        aes_key_enc: Union[str,None]=None,
        force: bool=False,
        verify_acls: bool=True,
        run_policies: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Import users sign private/public key pair. """
        check_acl = True
        if not verify_acls:
            check_acl = False
        if config.auth_token:
            if config.auth_token.owner_uuid == self.uuid:
                check_acl = False
        if check_acl:
            if not self.verify_acl("edit:sign_private_key"):
                msg = denied_msg(self, "edit:sign_private_key")
                return callback.error(msg)
        return self._import_key("sign", private_key, encrypt_key, aes_key,
                                aes_key_enc, force,
                                run_policies, callback, _caller)

    @check_acls(['import_encrypt_key'])
    @check_special_user()
    @cli.check_rapi_opts()
    @audit_log()
    @object_changelog("import encrypt key")
    def import_encrypt_key(
        self,
        private_key: str,
        encrypt_key: bool=True,
        aes_key: Union[str,None]=None,
        aes_key_enc: Union[str,None]=None,
        force: bool=False,
        verify_acls: bool=True,
        run_policies: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Import users encrypt private/public key pair. """
        check_acl = True
        if not verify_acls:
            check_acl = False
        if config.auth_token:
            if config.auth_token.owner_uuid == self.uuid:
                check_acl = False
        if check_acl:
            if not self.verify_acl("edit:encrypt_private_key"):
                msg = denied_msg(self, "edit:encrypt_private_key")
                return callback.error(msg)
        return self._import_key("encrypt", private_key, encrypt_key, aes_key,
                                aes_key_enc, force,
                                run_policies, callback, _caller)

    def get_private_key(
        self,
        key_role: str,
        decrypt: bool=True,
        aes_key: Union[str,None]=None,
        callback: JobCallback=default_callback,
        _caller="API",
        ):
        """ Get sign or encrypt private key (e.g. decrypt it). """
        priv_attr = self._key_attr(key_role, private=True)
        if not getattr(self, priv_attr):
            msg = f"No {key_role} private key set."
            return callback.error(msg)
        aes_key, rsa_key, encrypted = self._get_key(key_role)
        if encrypted:
            if decrypt:
                if not aes_key:
                    if _caller == "API":
                        msg = ("Need 'aes_key' to decrypt private key.")
                        raise OTPmeException(msg)
                # Try to decrypt AES key.
                aes_key = callback.decrypt(aes_key)
                if not isinstance(aes_key, str):
                    msg = ("Unable to decrypt private key.")
                    return callback.error(msg)
                # Try to unwrap and load the private key (factory dispatches
                # on the actual algo so Ed25519/X25519 keys export through
                # the right PEM format).
                try:
                    key = encryption.load_private_key(rsa_key, aes_key=aes_key)
                    private_key = key.private_key_base64
                except Exception as e:
                    config.raise_exception()
                    msg = _("Error decrypting private key: {e}")
                    msg = msg.format(e=e)
                    return callback.error(msg)
            else:
                private_key = rsa_key
        else:
            #private_key = decode(rsa_key, "base64")
            private_key = rsa_key

        # We must not use callback here to prevent sending private key to the
        # client by accident!
        return private_key

    @check_acls(['edit:private_key_pass'])
    @object_lock(full_lock=True)
    @audit_log()
    @object_changelog("change key password")
    def change_key_pass(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Re-wrap both private keys with a fresh AES key. """
        if not (self.sign_private_key or self.encrypt_private_key):
            return callback.error("No private keys set.")
        if self.key_mode != "server":
            msg = ("Private key is not handled by server.")
            return callback.error(msg)

        msg = _("Change key password of user '{user_name}'?: ")
        msg = msg.format(user_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_key_pass",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        # New wrap key, shared by both private keys.
        new_aes_key = aes.gen_key()
        new_aes_key_enc = callback.encrypt(new_aes_key, use_rsa_key=False)
        if not new_aes_key_enc:
            return callback.error("Got no encrypted AES key from client.")

        for key_role in ("sign", "encrypt"):
            priv_attr = self._key_attr(key_role, private=True)
            if not getattr(self, priv_attr):
                continue
            try:
                old_aes_enc, rsa_key, encrypted = self._get_key(key_role)
            except Exception as e:
                msg = _("Error decoding {role} private key: {e}")
                msg = msg.format(role=key_role, e=e)
                return callback.error(msg)
            if encrypted:
                old_aes_key = callback.decrypt(old_aes_enc)
                if not isinstance(old_aes_key, str):
                    msg = _("Unable to decrypt current {role} private key.")
                    msg = msg.format(role=key_role)
                    return callback.error(msg)
            else:
                old_aes_key = None
            try:
                user_key = encryption.load_private_key(rsa_key, aes_key=old_aes_key)
                key_encrypted = user_key.encrypt_key(aes_key=new_aes_key)
            except Exception as e:
                msg = _("Error re-encrypting {role} private key: {e}")
                msg = msg.format(role=key_role, e=e)
                return callback.error(msg)
            self._set_key(key_role, new_aes_key_enc, key_encrypted, encrypted=True)

        return self._cache(callback=callback)

    @check_acls(['sign'])
    @object_lock()
    @audit_log()
    @object_changelog("sign data")
    def sign_data(
        self,
        data: Union[str,None]=None,
        digest: Union[str,None]=None,
        aes_key: Union[str,None]=None,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Sign given data with users sign private key. """
        if not data and not digest:
            msg = ("Need at least 'data' or 'digest'.")
            raise OTPmeException(msg)
        if self.key_mode != "server":
            msg = ("Private key is not handled by server.")
            return callback.error(msg)
        if not self.sign_private_key:
            msg = ("User does not have a sign private key.")
            return callback.error(msg)
        if run_policies:
            try:
                self.run_policies("sign",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)
        try:
            private_key = self.get_private_key(key_role="sign",
                                            decrypt=True,
                                            aes_key=aes_key,
                                            _caller=_caller,
                                            callback=callback)
        except Exception as e:
            return callback.error(str(e))

        try:
            key = encryption.load_private_key(private_key)
        except Exception as e:
            msg = _("Error loading private key: {e}")
            msg = msg.format(e=e)
            return callback.error(msg)
        try:
            signature = key.sign(message=data, digest=digest)
            signature = encode(signature, "base64")
        except Exception as e:
            msg = _("Error siging data: {e}")
            msg = msg.format(e=e)
            return callback.error(msg)
        return callback.ok(signature)

    @check_acls(['verify'])
    @audit_log()
    def verify(
        self,
        signature: str,
        data: Union[str,None]=None,
        digest: Union[str,None]=None,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Verify signature against users sign public key. """
        if not data and not digest:
            msg = ("Need at least 'data' or 'digest'.")
            raise OTPmeException(msg)
        if self.key_mode != "server":
            msg = ("Private key is not handled by server.")
            return callback.error(msg)
        if not self.sign_public_key:
            msg = ("User does not have a sign public key.")
            return callback.error(msg)
        if run_policies:
            try:
                self.run_policies("verify",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)
        try:
            key = encryption.load_public_key(decode(self.sign_public_key, "base64"))
        except Exception as e:
            msg = _("Error loading public key: {e}")
            msg = msg.format(e=e)
            return callback.error(msg)
        try:
            key.verify(signature=signature,
                        message=data,
                        digest=digest)
        except Exception as e:
            msg = _("Error verifying signature: {e}")
            msg = msg.format(e=e)
            return callback.error(msg)
        return callback.ok()

    @check_acls(['encrypt'])
    @audit_log()
    def encrypt(
        self,
        data: str,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Encrypt given data with users encrypt public key. """
        if self.key_mode != "server":
            return callback.error("Key is not handled by server.")
        if not self.encrypt_public_key:
            return callback.error("User does not have an encrypt public key.")
        if run_policies:
            try:
                self.run_policies("encrypt",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)
        try:
            public_key = decode(self.encrypt_public_key, "base64")
        except Exception as e:
            return callback.error("Unable to decode public key.")
        try:
            key = encryption.load_public_key(public_key)
        except Exception as e:
            msg = _("Error loading public key: {e}")
            msg = msg.format(e=e)
            return callback.error(msg)
        try:
            cipher = encode(key.encrypt(cleartext=data), "base64")
        except Exception as e:
            msg = _("Error encrypting data: {e}")
            msg = msg.format(e=e)
            return callback.error(msg)
        return callback.ok(cipher)

    @check_acls(['decrypt'])
    @audit_log()
    def decrypt(
        self,
        data: str,
        aes_key: Union[str,None]=None,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Decrypt given data with users encrypt private key. """
        if self.key_mode != "server":
            return callback.error("Key is not handled by server.")
        if not self.encrypt_private_key:
            return callback.error("User does not have an encrypt private key.")
        if run_policies:
            try:
                self.run_policies("decrypt",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)
        try:
            private_key = self.get_private_key(key_role="encrypt",
                                            decrypt=True,
                                            aes_key=aes_key,
                                            _caller=_caller,
                                            callback=callback)
        except Exception as e:
            return callback.error(str(e))

        try:
            key = encryption.load_private_key(private_key)
        except Exception as e:
            msg = _("Error loading private key: {e}")
            msg = msg.format(e=e)
            return callback.error(msg)
        data = decode(data, "base64")
        try:
            decrypted_data = key.decrypt(ciphertext=data)
        except Exception as e:
            #config.raise_exception()
            msg = _("Error decrypting data: {e}")
            msg = msg.format(e=e)
            return callback.error(msg)
        decrypted_data = encode(decrypted_data, "base64")
        return callback.ok(decrypted_data)

    @object_lock()
    def _handle_acl(
        self,
        action: str,
        acls: List,
        recursive_acls: bool=False,
        apply_default_acls: bool=False,
        object_types: Union[List,None]=None,
        verify_acls: bool=True,
        force: bool=False,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Method to call inherit_default_acl() for all site units. """
        if object_types is None:
            object_types = []
        exception = None

        if action == "add":
            inherit_method = "inherit_default_acl"
        else:
            inherit_method = "disinherit_default_acl"

        if not recursive_acls and not apply_default_acls:
            return callback.ok()

        if object_types and "token" not in object_types:
            return callback.ok()

        # Counted first, so every message can say where in them it is,
        # see Unit._handle_acl().
        token_count = len(self.tokens)
        token_pos = 0

        for t in self.tokens:
            token_pos += 1
            token_progress = {
                            'pos'   : token_pos,
                            'total' : token_count,
                            }
            # Get token.
            token = backend.get_object(object_type="token", uuid=t)
            # Skip orphan tokens.
            if not token:
                continue

            # ACL inheritance is not asked here. It says whether the
            # token takes the default ACLs of its new user when it is
            # moved, and nothing else: -r and -a were asked for and
            # reach every token. It used to keep a token out of -r
            # without -a, unless -f was given, which is "do not ask"
            # and nothing more.

            if recursive_acls:
                # All apply IDs at once, as raw ACLs, see
                # Unit._handle_acl().
                token_acls = []
                for x_acl in acls:
                    apply_id = token.get_acl_apply_ids(acl=x_acl)[0]
                    if not apply_id:
                        continue
                    token_acl = f"{x_acl.owner_type}:{x_acl.owner_uuid}:{apply_id}"
                    token_acls.append(token_acl)

                if token_acls:
                    token_kwargs = dict(kwargs)
                    token_kwargs['ignore_unknown_owner'] = True
                    add_status = token.handle_acl(action=action,
                                        raw_acls=token_acls,
                                        recursive_acls=recursive_acls,
                                        apply_default_acls=apply_default_acls,
                                        _acl_progress=token_progress,
                                        verify_acls=verify_acls,
                                        verbose_level=verbose_level,
                                        callback=callback,
                                        **token_kwargs)
                    if not add_status:
                        exception = True

            if apply_default_acls:
                token_inherit_method = getattr(token, inherit_method)
                for x_acl in acls:
                    # force, see Unit._handle_acl().
                    add_status = token_inherit_method(acl=x_acl,
                                    force=True,
                                    _acl_progress=token_progress,
                                    _acl_owners=kwargs.get("_acl_owners"),
                                    verify_acls=verify_acls,
                                    verbose_level=verbose_level,
                                    callback=callback)
                    if not add_status:
                        exception = True

            # Done with this token, see Unit._handle_acl().
            if not token.write_acl_changes(callback=callback):
                exception = True

        if exception:
            return callback.error()
        else:
            return callback.ok()

    def is_admin(
        self,
        check_admin_user: bool=True,
        check_admin_role: bool=True,
        ):
        """ Check if the user has admin priviledges. """
        if check_admin_user:
            for token_uuid in self.tokens:
                if token_uuid == config.admin_token_uuid:
                    return True
        if check_admin_role:
            for uuid in self.tokens:
                token = backend.get_object(object_type="token", uuid=uuid)
                if not token:
                    continue
                if token.is_admin():
                    return True
        return False
        # This point should never be reached.
        msg = ("WARNING: You may have hit a BUG of User().is_admin().")
        raise OTPmeException(msg)

    def authenticate(self, **kwargs):
        """ Wrapper to call auth handler. """
        auth_handler = AuthHandler()
        start_time = time.time()
        auth_status = auth_handler.authenticate(user=self, **kwargs)
        end_time = time.time()
        duration = end_time - start_time
        log_msg = _("Authentication took {duration} seconds.", log=True)[1]
        log_msg = log_msg.format(duration=duration)
        logger.debug(log_msg)
        return auth_status

    def get_default_token(self):
        if not self.default_token:
            msg = _("No default token set.")
            raise OTPmeException(msg)
        default_token = backend.get_object(uuid=self.default_token)
        if not default_token:
            msg = _("Unknown default token: {token_uuid}")
            msg = msg.format(token_uuid=self.default_token)
            raise OTPmeException(msg)
        return default_token

    def token(self, token_name: str):
        """ Return token instance. """
        token = backend.get_object(object_type="token",
                                    realm=self.realm,
                                    site=self.site,
                                    user=self.name,
                                    name=token_name)
        return token

    @cli.check_rapi_opts()
    @check_acls(acls=['view:tokens'])
    def list_tokens(
        self,
        **kwargs,
        ):
        """ Return list with all tokens assigned to this user. """
        return self.get_tokens(**kwargs)

    def get_tokens(
        self,
        return_type: str="uuid",
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """
        Return a list with tokens of this user, selected by access_group or all.
        """
        _return_type = return_type
        if return_type == "instance":
            _return_type = "uuid"
        result = self._get_tokens(return_type=_return_type, **kwargs)
        if return_type == "instance":
            _result = []
            for token_uuid in result:
                token = backend.get_object(uuid=token_uuid)
                if not token:
                    continue
                _result.append(token)
            return _result
        # The answer goes out here and not in _get_tokens(). That one is
        # cached, and callback.ok() sends the answer to a client instead
        # of returning it, so the cache would hold what the sending
        # returned and every later call would answer with nothing.
        if _caller == "RAPI":
            result = ",".join(result)
        if _caller == "CLIENT":
            result = "\n".join(result)
        return callback.ok(result)

    def _get_tokens(
        self,
        client: Union[OTPmeObject,None]=None,
        host: Union[OTPmeObject,None]=None,
        access_group: Union[OTPmeObject,None]=None,
        token_type: Union[str,None]=None,
        pass_type: Union[str,None]=None,
        token_types: Union[List,None]=None,
        pass_types: Union[List,None]=None,
        support_dot1x: bool=False,
        skip_disabled: bool=True,
        resolve_destination_token: bool=True,
        quiet: bool=True,
        return_type: str="uuid",
        **kwargs,
        ):
        """
        Return a list with tokens of this user, selected by access_group or all.

        The list and nothing else: whoever asked for it is answered by
        get_tokens().

        Not cached. The list decides which tokens a login may use, and
        a cached list outlived the assignment like the answers of
        OTPmeObject.is_assigned_token() did: a worker of authd with an
        old access group or role put the old list back into the shared
        cache after the clear, and a token just added to the group was
        refused on and off for minutes (measured on 2026-12-02, still
        after 119 s). Every refused and every accepted login writes the
        fail count, which clears the caches, and the next worker with
        an old object put the old list back again. An empty list was
        never cached, so it only showed with a second token.

        Without the cache login_benchmark (16 processes, two tokens per
        user) did 16.6 logins/s against 16.9 with it, inside what the
        runs spread.
        """
        # List to hold tokens.
        tokens = []
        # If we got no token types list but a token type add it to list.
        if token_types is None:
            if token_type is not None:
                token_types = [token_type]

        # If we got no pass types list but a pass type add it to list.
        if pass_types is None:
            if pass_type is not None:
                pass_types = [pass_type]

        token_data = {}
        if self.tokens:
            # Type and dot1x are properties of the credential, and for a
            # link that is its destination, not the link itself -- whose
            # own type is "link" and which supports no dot1x. Asking the
            # backend for them here would drop every linked token before
            # there is anything to resolve, so they are checked below,
            # once it is clear which token actually holds the secret.
            search_attrs = {'uuid': {'values': self.tokens}}
            return_attrs = [
                            'name',
                            'read_oid',
                            'full_oid',
                            'rel_path',
                            'enabled',
                            'token_type',
                            'pass_type',
                            'support_dot1x',
                            'destination_token',
                            'second_factor_token',
                            'second_factor_token_enabled',
                            ]
            token_data = backend.search(object_type="token",
                                        attributes=search_attrs,
                                        return_attributes=return_attrs)

        # Walk through all tokens of the user.
        for uuid in dict(token_data):
            token_name = token_data[uuid]['name']
            token_rel_path = token_data[uuid]['rel_path']
            token_enabled = token_data[uuid]['enabled'][0]

            if skip_disabled:
                if not token_enabled:
                    continue

            # A link is what gets assigned to an accessgroup, a host or
            # a client, while its destination is what says which kind of
            # credential this is. So the two are asked separately below:
            # the link about assignments, the destination about type,
            # dot1x and whether it is enabled.
            try:
                destination_token = token_data[uuid]['destination_token'][0]
            except KeyError:
                destination_token = None
            credential_uuid = uuid
            if destination_token and resolve_destination_token:
                dst_token_result = backend.search(object_type="token",
                                        attribute="uuid",
                                        value=destination_token,
                                        return_attributes=return_attrs)
                if not dst_token_result:
                    continue
                token_data[destination_token] = dst_token_result[destination_token]
                credential_uuid = destination_token
                if skip_disabled:
                    try:
                        destination_token_enabled = token_data[destination_token]['enabled'][0]
                    except KeyError:
                        continue
                    if not destination_token_enabled:
                        continue

            # The credential side.
            if token_types:
                try:
                    x_token_type = token_data[credential_uuid]['token_type'][0]
                except KeyError:
                    continue
                if x_token_type not in token_types:
                    continue

            if pass_types:
                try:
                    x_pass_type = token_data[credential_uuid]['pass_type'][0]
                except KeyError:
                    continue
                if x_pass_type not in pass_types:
                    continue

            if support_dot1x:
                try:
                    dot1x_token = token_data[credential_uuid]['support_dot1x'][0]
                except KeyError:
                    dot1x_token = False
                if not dot1x_token:
                    continue

            # The assignment side. Always the token we were walking
            # over, never its destination.
            token_valid = False
            match_uuid = None
            if access_group:
                match_uuid = access_group.is_assigned_token(uuid)
                if match_uuid:
                    token_valid = True
            elif host:
                match_uuid = host.is_assigned_token(uuid)
                if match_uuid:
                    token_valid = True
            elif client:
                match_uuid = client.is_assigned_token(uuid)
                if match_uuid:
                    token_valid = True
            else:
                token_valid = True

            if not token_valid:
                continue

            if uuid in tokens:
                continue

            # Append token to list if not already added.
            if not quiet:
                if match_uuid:
                    match_oid = backend.get_oid(uuid=match_uuid, instance=True)
                    log_msg = _("Selecting token '{token_path}' based on {match_type} '{match_name}'.", log=True)[1]
                    log_msg = log_msg.format(token_path=token_rel_path,
                                            match_type=match_oid.object_type,
                                            match_name=match_oid.name)
                    logger.debug(log_msg)
            tokens.append(uuid)

        result = []
        for token_uuid in tokens:
            if return_type == "uuid":
                result.append(token_uuid)
            elif return_type == "read_oid":
                read_oid = token_data[token_uuid]['read_oid']
                result.append(read_oid)
            elif return_type == "full_oid":
                full_oid = token_data[token_uuid]['full_oid']
                result.append(full_oid)
            elif return_type == "name":
                token_name = token_data[token_uuid]['name']
                result.append(token_name)
            elif return_type == "rel_path":
                rel_path = token_data[token_uuid]['rel_path']
                result.append(rel_path)

        return result

    @cli.check_rapi_opts()
    @check_acls(acls=['find:roles'])
    def find_roles(
        self,
        **kwargs,
        ):
        """ Return list with all roles this user is in. """
        return self.get_roles(**kwargs)

    def get_roles(self, return_type="name", _caller="API",
        callback=default_callback, **kwargs):
        """ Return list with all roles this user is in. """
        # Get all user tokens.
        token_list = self.get_tokens(return_type="instance")
        # Get roles from tokens.
        result = []
        for x in token_list:
            token_roles = x.get_roles(return_type=return_type)
            # FIXME: how to handle roles from other sites?
            for x in token_roles:
                if x in result:
                    continue
                result.append(x)

        if _caller == "RAPI":
            result = ",".join(result)
        if _caller == "CLIENT":
            result = "\n".join(result)

        return callback.ok(result)

    @cli.check_rapi_opts()
    @check_acls(acls=['find:groups'])
    def find_groups(
        self,
        **kwargs,
        ):
        """ Return list with all groups this user is in. """
        return self.get_groups(**kwargs)

    def get_groups(
        self,
        return_type: str="uuid",
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Return list with all groups this user is in. """
        # Get all user tokens.
        token_list = self.get_tokens(return_type="instance")
        # Get groups from tokens.
        result = []
        for x in token_list:
            token_groups = x.get_groups(return_type=return_type)
            # FIXME: how to handle groups from other sites?
            for g in token_groups:
                if g in result:
                    continue
                result.append(g)

        if _caller == "RAPI":
            result = ",".join(result)
        if _caller == "CLIENT":
            result = "\n".join(result)

        return callback.ok(result)

    @cli.check_rapi_opts()
    @check_acls(acls=['find:signatures'])
    def find_signatures(
        self,
        object_types: Union[List,None]=None,
        return_type: str="full_oid",
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Return list with all objects this user has signed.

        add_sign() indexes the signer UUID under "signature", so the
        objects a user signed can be found without reading them. A
        signature is made by a user, never by a role, so this is the
        only place that asks the question.
        """
        # A signature can sit on any object type, so a name alone would
        # not say what was found. The default names the type.
        search_attributes = {
                        'signature' : {'value':self.uuid},
                        }
        return_attributes = ['uuid', return_type]
        # The ACL above says who may ask about this user, not which
        # objects the asker may see. Those are of any type: we ask for
        # the signatures, which a plain "view" or "all" covers. Not for
        # "view", which otpme_acl.get_raw_acls() widens to
        # view:attribute -- and realm_user gives every user that on the
        # users, groups, units and the site.
        verify_acls = ['view:signatures']
        # The types are what an ACL group grants by, see get_raw_acls():
        # without them a group would grant nothing here. Signatures are
        # on objects of the tree.
        if not object_types:
            object_types = list(config.tree_object_types)
        if config.auth_token and config.auth_token.is_admin():
            verify_acls = None
        if config.use_api and not config.auth_token:
            verify_acls = None
        search_result = backend.search(object_types=object_types,
                                    attributes=search_attributes,
                                    verify_acls=verify_acls,
                                    return_attributes=return_attributes)
        result = []
        for uuid in search_result:
            x_result = search_result[uuid][return_type]
            if x_result in result:
                continue
            result.append(x_result)

        result.sort()

        if _caller == "RAPI":
            result = ",".join(result)
        if _caller == "CLIENT":
            result = "\n".join(result)

        return callback.ok(result)

    def get_access_groups(
        self,
        return_type: str="name",
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Return list with all accessgroups this user is in. """
        # Get all user tokens.
        token_list = self.get_tokens(return_type="instance")
        # Get groups from tokens.
        result = []
        for x in token_list:
            token_groups = x.get_access_groups(return_type=return_type)
            # FIXME: how to handle groups from other sites?
            for g in token_groups:
                if g in result:
                    continue
                result.append(g)

        if _caller == "RAPI":
            result = ",".join(result)
        if _caller == "CLIENT":
            result = "\n".join(result)

        return callback.ok(result)

    def is_blocked(self, access_group: str, realm: str, site: str):
        """ Check if user is blocked. """
        return user_is_blocked(self.uuid, access_group, realm, site)

    def _gen_used_hash(self, string: str):
        """ Generate SHA-256 hash of used SLP/SOTP/OTP/pass hash to be
        saved to backend. Salted with the (encrypted-at-rest) per-user
        used_pass_salt. The hash is used to detect replay of already-
        consumed OTPs and to count failed auth attempts. """
        if not isinstance(string, str):
            raise OTPmeException("Need string")

        x_hash = stuff.gen_sha256(string + self.used_pass_salt)

        return x_hash

    def _get_used_sotp(self):
        """ Get users used SOTP/SLP hashes. """
        used_objects = backend.search(object_type="used_sotp",
                                    attribute="user_uuid",
                                    value=self.uuid,
                                    return_attributes=['uuid', 'expiry'])
        return used_objects

    def is_used_sotp(
        self,
        hash: str,
        challenge: Union[str,None]=None,
        response: Union[str,None]=None,
        ):
        """
        Check if given SOTP hash is already used and remove outdated hashes
        from cache.
        """
        from otpme.lib import mschap_util
        # Indicates if SOTP/SLP was already used.
        was_used = False

        # Generate hash.
        _hash = self._gen_used_hash(hash)

        _used = self._get_used_sotp()
        for uuid in _used:
            used_expiry = _used[uuid]['expiry'][0]
            # Check if object has expired.
            if time.time() > used_expiry:
                log_msg = _("Removing expired used SOTP from backend: {self_name}", log=True)[1]
                log_msg = log_msg.format(self_name=self.name)
                logger.debug(log_msg)
                used_oid = backend.get_oid(uuid=uuid, instance=True)
                if not used_oid:
                    continue
                try:
                    backend.delete_object(used_oid, cluster=True)
                except UnknownObject:
                    pass
                try:
                    multiprocessing.otp_hashes.pop(uuid)
                except KeyError:
                    pass
                continue

            # If we got a challenge/response pair verify it with the used_hash.
            try:
                otp_hash = multiprocessing.otp_hashes[uuid]
            except KeyError:
                used_object = backend.get_object(uuid=uuid)
                if not used_object:
                    return False
                otp_hash = used_object.object_hash
                multiprocessing.otp_hashes[uuid] = otp_hash
            if challenge and response:
                # Verify used_hash with given challenge/response.
                status, nt_key = mschap_util.verify(otp_hash,
                                                    challenge,
                                                    response)
                if status:
                    was_used = True
                    break
            else:
                # Stop processing if we found an already used hash.
                if _hash == otp_hash:
                    was_used = True
                    break
        return was_used

    def add_used_sotp(self, hash: str):
        """ Add SOTP hash to list of already used hashes for this user. """
        # Generate hash
        _hash = self._gen_used_hash(hash)

        # We want to cache used hashes 1h. We cache SLPs to prevent server
        # load when doing authentication and SOTPs to prevent re-usage of them.
        # For both 1h should be enough.
        # FIXME: make this a config file option???
        cache_time = 3600
        # Get epoch time.
        expiry_timestamp = time.time() + cache_time

        used_object = UsedSOTP(user_uuid=self.uuid,
                                object_hash=_hash,
                                expiry=expiry_timestamp,
                                realm=config.realm,
                                site=config.site,
                                no_transaction=True)
        try:
            used_object.add()
        except AlreadyExists:
            pass
        except LockWaitAbort:
            pass
        except OTPmeException as e:
            log_msg = _("Failed to add used SOTP.", log=True)[1]
            logger.warning(log_msg)

    def remove_outdated_failed_pass_hashes(self, access_group: str):
        """ Remove outdated failed pass hashes of this user. """
        # Get max fail for accessgroup.
        result = backend.search(object_type="accessgroup",
                                    realm=config.realm,
                                    site=config.site,
                                    attribute="name",
                                    value=access_group,
                                    return_attributes=['max_fail', 'max_fail_reset'])
        if not result:
            msg = _("Unable to get max fail: Unknown accessgroup: {access_group}")
            msg = msg.format(access_group=access_group)
            raise OTPmeException(msg)

        for uuid in result:
            max_fail = result[uuid]['max_fail'][0]
            max_fail_reset = result[uuid]['max_fail_reset'][0]

        # Get max failed pass config parameter.
        max_failed_pass = self.get_config_parameter("failed_pass_history")
        if max_failed_pass is None:
            max_failed_pass = 32

        if max_fail > max_failed_pass:
            log_msg = _("Config parameter <failed_pass_history> overruled by <max_fail> of accessgroup {access_group}.", log=True)[1]
            log_msg = log_msg.format(access_group=access_group)
            logger.warning(log_msg)
            max_failed_pass = max_fail
        # Get failed pass hashes.
        failed_pass_list = backend.search(object_type="failed_pass",
                                            attribute="user_uuid",
                                            value=self.uuid,
                                            return_type="instance")

        if max_fail_reset:
            now = time.time()
            for x in list(failed_pass_list):
                last_try_age = now - x.last_used
                if last_try_age <= max_fail_reset:
                    continue
                x.delete()
                failed_pass_list.remove(x)

        failed_pass_count = len(failed_pass_list)
        if failed_pass_count >= max_failed_pass:
            x_sort = lambda x: x.last_used
            result = sorted(failed_pass_list, key=x_sort)
            del_failed_pass = failed_pass_count - max_failed_pass
            for x in list(result[0:del_failed_pass]):
                x.delete()

    def count_fail(self, pass_hash: str, access_group: str):
        """ Increase login failures for user or user/group. """
        # FIXME: NOFIX: One could think count_fail() should be method of
        #               Token() to count failed login tries per token.
        #               But that is not possible because a request does not
        #               contain a token name or UUID. The token is identified
        #               by the given password/OTP and thats not possible if
        #               the password is wrong. :)
        # Get accessgroup UUID.
        result = backend.search(object_type="accessgroup",
                                    realm=config.realm,
                                    site=config.site,
                                    attribute="name",
                                    value=access_group,
                                    return_type="uuid")
        if not result:
            msg = _("Failed login count failed: Unknown accessgroup: {access_group}")
            msg = msg.format(access_group=access_group)
            raise OTPmeException(msg)

        ag_uuid = result[0]

        # Generate hash
        _hash = hash_password(password=pass_hash,
                            salt=self.used_pass_salt,
                            hash_type="Argon2_d",
                            iterations=3,
                            encoding="hex",
                            key_len=16,
                            quiet=True)
        _hash = _hash['hash']

        failed_pass = FailedPass(user_uuid=self.uuid,
                                object_hash=_hash,
                                realm=config.realm,
                                site=config.site,
                                accessgroup_uuid=ag_uuid,
                                no_transaction=True)
        # If object already exists there is no need to re-add it.
        # We do not load the object
        if failed_pass.exists(load_object=False):
            # Load object.
            failed_pass._load()
            # Update last used timestamp.
            failed_pass.update_last_used_time()
            return True

        log_msg = _("Counting failed login for this request.", log=True)[1]
        logger.debug(log_msg)

        # Write used pass hash config to backend.
        try:
            failed_pass.add()
            failed_pass.update_last_used_time()
            self.remove_outdated_failed_pass_hashes(access_group)
            return True
        except Exception as e:
            log_msg = _("Error counting failed login attempt: {self_oid}: {e}", log=True)[1]
            log_msg = log_msg.format(self_oid=self.oid, e=e)
            logger.critical(log_msg)
            return False

    def failcount(self, access_group: str):
        """ Return user or user/group failed login count. """
        return user_failcount(self.uuid, access_group)

    @check_acls(['unblock'])
    @backend.transaction
    @audit_log()
    @object_changelog("unblock {access_group}")
    def unblock(
        self,
        access_group: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Unblock user. """
        msg = _("Unblock user '{user_name}'?: ")
        msg = msg.format(user_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("unblock",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        if access_group:
            group_oid = oid.get(object_type="accessgroup",
                                        realm=config.realm,
                                        site=config.site,
                                        name=access_group)
            group_uuid = backend.get_uuid(group_oid)
            if not group_uuid:
                msg = _("Unknown accessgroup: {access_group}")
                msg = msg.format(access_group=access_group)
                return callback.error(msg)
            group_list = [group_uuid]
        else:
            group_list = backend.search(object_type="accessgroup",
                                        attribute="uuid",
                                        value="*",
                                        return_type="uuid",
                                        realm=config.realm,
                                        site=config.site)

        # Get all failed login objects for this user.
        failed_list = backend.search(object_type="failed_pass",
                                    attribute="user_uuid",
                                    value=self.uuid,
                                    return_type="instance")
        for x in failed_list:
            if x.accessgroup_uuid not in group_list:
                continue
            x.delete()

        return callback.ok()

    @check_acls(['deploy:token'])
    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log(ignore_args=['deploy_data'])
    @object_changelog("deploy token {token_name}")
    def deploy_token(
        self,
        token_name: str,
        token_type: str,
        smartcard_type: str,
        replace: bool=False,
        deploy_data: Union[str,None]=None,
        pre_deploy: bool=False,
        pre_deploy_args: Union[dict,None]=None,
        force: bool=False,
        run_policies: bool=True,
        verbose_level: int=0,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Deploy existing or new token. """
        if pre_deploy_args is None:
            pre_deploy_args = {}
        if not deploy_data and not pre_deploy:
            msg = ("Need at least 'pre_deploy' or 'deploy_data'!")
            raise OTPmeException(msg)

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("deploy_token",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        cur_token = backend.get_object(object_type="token",
                                    realm=self.realm,
                                    site=self.site,
                                    user=self.name,
                                    name=token_name)
        if cur_token and cur_token.token_type != token_type:
            if not replace:
                msg = _("Cannot deploy existing token of type: {token_type}")
                msg = msg.format(token_type=cur_token.token_type)
                return callback.error(msg)
            cur_token = None

        if cur_token:
            if replace:
                msg = _("WARNING. Replacing the token will permanently delete all token data, including private key backups. Replace token?: ")
                if not self.ask_change_confirmation(msg, force=force, callback=callback):
                    return callback.abort()
                if not self.add_token(new_token=cur_token,
                                    replace=replace,
                                    force=True,
                                    verify_acls=False,
                                    _caller=_caller,
                                    callback=callback):
                    return callback.error("Error replacing token.")
            else:
                if smartcard_type not in cur_token.supported_hardware_tokens:
                    msg = _("Existing token '{token_rel_path} ({token_token_type})' does not support hardware token type: {smartcard_type}")
                    msg = msg.format(token_rel_path=cur_token.rel_path, token_token_type=cur_token.token_type, smartcard_type=smartcard_type)
                    return callback.error(msg)
                msg = _("Re-deploy existing token?: ")
                if not self.ask_change_confirmation(msg, force=force, callback=callback):
                    return callback.abort()
        else:
            if pre_deploy:
                if not self.verify_acl("deploy:token"):
                    msg = denied_msg(self, "deploy:token")
                    return callback.error(msg, exception=PermissionDenied)
            if _caller == "CLIENT" and verbose_level > 0:
                msg = _("Creating new token of type '{token_type}' to deploy token: {token_type_second}")
                msg = msg.format(token_type=token_type, token_type_second=token_type)
                callback.send(msg)
            if not self.add_token(token_name=token_name,
                                token_type=token_type,
                                replace=replace,
                                verify_acls=False,
                                force=True,
                                _caller=_caller,
                                callback=callback):
                return callback.error("Error creating deploy token object.")

        # Get new added token.
        token = self.token(token_name)

        deploy_args = {}
        if deploy_data:
            try:
                deploy_args = json.decode(deploy_data, encoding="hex")
            except Exception:
                config.raise_exception()
                return callback.error("Error decoding token data.")
            # The deploy args are handed to the deploy method of the
            # token as keyword arguments, so anything that is not a
            # mapping has to be refused here. JSON null decodes to None,
            # and a client that calls a deploy off used to send it.
            if not isinstance(deploy_args, dict):
                return callback.error("Invalid token data.")

        if pre_deploy:
            result = token.pre_deploy(pre_deploy_args=pre_deploy_args,
                                    verbose_level=verbose_level,
                                    callback=callback,
                                    _caller=_caller,
                                    **deploy_args)
            return result

        if not token.deploy(verbose_level=verbose_level,
                            callback=callback,
                            _caller=_caller,
                            **deploy_args):
            return callback.error("Error deploying token.")
        return self._cache(callback=callback)

    # ------------------------------------------------------------------
    # OIDC consent storage. Worker methods (no ACL/persist) intended
    # for direct use by the protocol handler. The CLI is exposed via
    # the wrapper methods in the OIDC consent block further below.
    # ------------------------------------------------------------------

    def get_oidc_consent(self, client_uuid):
        """ Return the stored consent dict for ``client_uuid`` or
        ``None`` if no consent was ever granted. Read-only worker
        used by ssod's authorize path.
        """
        if not self.oidc_consents:
            return None
        record = self.oidc_consents.get(str(client_uuid), None)
        if not record:
            return None
        # IncrementalDict -> plain dict so callers (jwt/json paths)
        # don't trip over the wrapper.
        try:
            return dict(record)
        except Exception:
            return record

    def set_oidc_consent(self, client_uuid, scopes):
        """ Persist a consent record for (user, client). ``scopes`` is
        the list of scope names the user has approved. Returns the
        stored record. Caller must write_config() afterwards.

        Trust-on-first-use: a later authorize request with the same
        or a narrower set of scopes is auto-approved. A wider scope
        set triggers a fresh consent prompt and overwrites.
        """
        import time as _time
        record = {
            'scopes':     sorted(set(scopes or [])),
            'granted_at': int(_time.time()),
        }
        self.oidc_consents[str(client_uuid)] = record
        return record

    def revoke_oidc_consent(self, client_uuid):
        """ Drop the consent record for ``client_uuid``. Returns True
        if a record was present (caller should write_config), False
        if there was nothing to revoke. Does not by itself terminate
        active OIDC sessions; that's the caller's responsibility.
        """
        key = str(client_uuid)
        if key in self.oidc_consents:
            del self.oidc_consents[key]
            return True
        return False

    def list_oidc_consents(self):
        """ Return all granted consents as ``{client_uuid: record}``.
        Snapshot (plain dicts); mutations don't propagate back.
        """
        out = {}
        for cid, rec in (self.oidc_consents or {}).items():
            try:
                out[str(cid)] = dict(rec)
            except Exception:
                out[str(cid)] = rec
        return out

    # ------------------------------------------------------------------
    # The terms of use the user accepted at an SSO portal, per site of
    # the portal: {site_uuid: {'version', 'time', 'language'}}. Written
    # by ssod on the home site of the user, see sso_terms.py.
    # ------------------------------------------------------------------

    def get_sso_terms_version(self, site_uuid):
        """ The version of the terms of the site the user accepted, or
        None. """
        if not self.sso_terms:
            return None
        record = self.sso_terms.get(str(site_uuid), None)
        if not record:
            return None
        try:
            return record.get('version')
        except Exception:
            return None

    def set_sso_terms(self, site_uuid, version, language):
        """ Keep that the user accepted the terms of the site in that
        version. The caller writes the user. """
        record = {
                'version'   : str(version),
                'time'      : int(time.time()),
                'language'  : str(language or ""),
                }
        self.sso_terms[str(site_uuid)] = record
        return record

    @check_acls(['view:sso_terms'])
    @object_lock()
    @audit_log()
    def show_sso_terms(
        self,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ The terms of use the user accepted: site, version, when and
        in which language. """
        if run_policies:
            try:
                self.run_policies("show_sso_terms",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error(str(e))
        lines = []
        for site_uuid in sorted(self.sso_terms or {}):
            record = self.sso_terms[site_uuid]
            site_name = backend.get_object(object_type="site",
                                            uuid=site_uuid)
            if site_name:
                site_name = site_name.name
            else:
                site_name = site_uuid
            accepted = record.get('time')
            try:
                accepted = datetime.datetime.fromtimestamp(accepted)
                accepted = accepted.strftime("%Y-%m-%d %H:%M:%S")
            except Exception:
                accepted = "-"
            line = (f"{site_name}\t{record.get('version')}\t"
                    f"{accepted}\t{record.get('language') or '-'}")
            lines.append(line)
        if not lines:
            msg = _("User '{user_name}' has accepted no terms of use.")
            msg = msg.format(user_name=self.name)
            return callback.ok(msg)
        return callback.ok("\n".join(lines))

    @check_acls(['delete:sso_terms'])
    @object_lock()
    @audit_log()
    @object_changelog("reset SSO terms")
    def reset_sso_terms(
        self,
        site: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Forget that the user accepted the terms of use, of one site
        or of all. The portal asks again at the next deploy. """
        if site:
            result = backend.search(object_type="site",
                                    attribute="name",
                                    value=site,
                                    realm=config.realm,
                                    return_type="uuid")
            if not result:
                msg = _("Unknown site: {site}")
                msg = msg.format(site=site)
                return callback.error(msg)
            site_uuids = [result[0]]
            if site_uuids[0] not in (self.sso_terms or {}):
                msg = _("User '{user_name}' has not accepted the terms of use of site '{site}'.")
                msg = msg.format(user_name=self.name, site=site)
                return callback.error(msg)
            msg = _("Reset the terms of use of site '{site}' for user '{user_name}'?: ")
            msg = msg.format(site=site, user_name=self.name)
        else:
            site_uuids = list(self.sso_terms or {})
            if not site_uuids:
                msg = _("User '{user_name}' has accepted no terms of use.")
                msg = msg.format(user_name=self.name)
                return callback.error(msg)
            msg = _("Reset all terms of use of user '{user_name}'?: ")
            msg = msg.format(user_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("reset_sso_terms",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        for site_uuid in site_uuids:
            self.sso_terms.pop(site_uuid)
        return self._cache(callback=callback)

    @check_acls(['add:token'])
    @object_lock()
    @backend.transaction
    @audit_log(ignore_args=['password'])
    @object_changelog("add token {token_name}")
    def add_token(
        self,
        token_name: Union[str,None]=None,
        token_type: Union[str,None]=None,
        token_uuid: Union[str,None]=None,
        new_token: Union[OTPmeObject,None]=None,
        destination_token: Union[str,None]=None,
        password: Union[str,None]=None,
        replace: bool=False,
        gen_qrcode: bool=True,
        mode: Union[str,None]=None,
        no_token_infos: bool=False,
        enable_mschap: bool=False,
        force: bool=False,
        weak_password: bool=False,
        run_policies: bool=True,
        verify_acls: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Adds token to user. """
        if self.template_object:
            msg = "Cannot add token to template user."
            return callback.error(msg)

        if mode is None:
            mode = "mode2"

        if new_token:
            token_name = new_token.name
            token_type = new_token.type

        destination_token_uuid = None
        send_new_token_message = False
        if self.name == config.token_store_user:
            if token_name is None:
                # Find free token name.
                while True:
                    # Generate token name (lowercase letters and numbers).
                    token_name = stuff.gen_password(length=8,
                                                    require_uppercase=False)
                    token_path = f"{self.name}/{token_name}"
                    result = backend.search(object_type="token",
                                            attribute="rel_path",
                                            value=token_path,
                                            return_type="uuid")
                    if not result:
                        break
                send_new_token_message = True

        if token_name is None:
            msg = "Need <token_name>."
            return callback.error(msg)

        if not new_token:
            if not token_type:
                token_type = self.get_config_parameter("default_token_type")

            if token_type == "link" and not destination_token:
                msg = _("Please give link destination.")
                return callback.error(msg)

            if token_type == "link":
                result = backend.search(object_type="token",
                                        attribute="rel_path",
                                        value=destination_token,
                                        return_type="uuid")

                if not result:
                    msg = _("Token does not exist: {destination_token}")
                    msg = msg.format(destination_token=destination_token)
                    return callback.error(msg)

                destination_token_uuid = result[0]

                dst_token = backend.get_object(object_type="token",
                                        uuid=destination_token_uuid)

                if not dst_token:
                    msg = _("Destination token does not exist.")
                    return callback.error(msg)

                # Not every token can answer for somebody else. A
                # linked type would only chain, and a credential bound
                # to its owner at registration time cannot verify for
                # another user at all -- see Token.support_links. Said
                # here rather than at the first login, which is where
                # it would surface otherwise.
                if not dst_token.support_links:
                    msg = _("Token type cannot be used as link destination: {token_type}")
                    msg = msg.format(token_type=dst_token.token_type)
                    return callback.error(msg)

        # Check if given token exists.
        cur_token = self.token(token_name)

        if replace:
            if not cur_token:
                return callback.error("Token does not exist.")
            msg = _("Replace existing token?: ")
            if not self.ask_change_confirmation(msg, force=force, callback=callback):
                return callback.abort()
            # Add replaced token to trash.
            if config.auth_token:
                deleted_by = f"token:{config.auth_token.rel_path}"
            else:
                deleted_by = "API"
            trash.add(cur_token.oid, deleted_by)
            # On replace we have to use the token UUID from the replaced token
            # to create the new one.
            token_uuid = cur_token.uuid
            # Delete used OTPs and counters of the old token.
            cur_token.delete_used_data_objects()
            # Remove token object from backend WITHOUT removing its UUID from
            # any role etc.
            if not config.no_backend_writes:
                try:
                    backend.delete_object(cur_token.oid, cluster=True)
                except Exception as e:
                    config.raise_exception()
                    msg = _("Error removing token '{cur_token_name}': {e}")
                    msg = msg.format(cur_token_name=cur_token.name, e=e)
                    return callback.error(msg)
        else:
            if cur_token and not new_token:
                msg = _("Token already exists: {cur_token_rel_path}")
                msg = msg.format(cur_token_rel_path=cur_token.rel_path)
                return callback.error(msg)

        token_add_status = None
        if new_token:
            if password is not None:
                if not new_token.change_password(password=password,
                                        force=True,
                                        weak_password=weak_password,
                                        verify_acls=False,
                                        callback=callback):
                    return callback.error()
        else:
            # Try to create new token instance.
            try:
                from otpme.lib.token import get_class
                token_class = get_class(token_type)
                new_token = token_class(name=token_name,
                                    user=self.name,
                                    realm=self.realm,
                                    site=self.site)
            except ImportError:
                msg = _("Unknown token type: {token_type}")
                msg = msg.format(token_type=token_type)
                return callback.error(msg)
            except Exception as e:
                msg = _("Problem loading token type '{token_type}': {e}")
                msg = msg.format(token_type=token_type, e=e)
                return callback.error(msg)

            if replace:
                force = replace

            # Add the new token.
            token_add_status = new_token.add(uuid=token_uuid,
                                    owner_uuid=self.uuid,
                                    mode=mode,
                                    gen_qrcode=gen_qrcode,
                                    password=password,
                                    enable_mschap=enable_mschap,
                                    run_policies=run_policies,
                                    verify_acls=verify_acls,
                                    no_token_infos=no_token_infos,
                                    destination_token_uuid=destination_token_uuid,
                                    verbose_level=verbose_level,
                                    force=force,
                                    weak_password=weak_password,
                                    callback=callback,
                                    _caller=_caller,
                                    **kwargs)
            if not token_add_status:
                return callback.error("Error creating token object.")

        # When replacing a token we just need to copy some token settings.
        if replace:
            if config.no_backend_writes:
                return callback.ok()
            msg = "Trying to preserve token ACLs..."
            callback.send(msg)
            # An ACL of the old token type the new one does not have
            # (e.g. generate:otp of a HOTP token for a password token)
            # would grant nothing there. Say so, it is not an error.
            keep_acls = []
            for x in cur_token.acls:
                try:
                    x_acl = otpme_acl.decode(x)
                except Exception:
                    # As before: add_acl() decides.
                    keep_acls.append(x)
                    continue
                if new_token.check_supported_acl(acl=x_acl):
                    keep_acls.append(x)
                    continue
                msg = _("ACL not kept, the new token does not support it: {acl_id}")
                msg = msg.format(acl_id=x_acl.id)
                callback.send(msg)
            new_token.add_acl(raw_acls=keep_acls,
                            force=True,
                            verify_acls=False,
                            ignore_unknown_owner=True,
                            callback=callback)
            # Remove orphan ACLs.
            orphan_acls = []
            for x in list(new_token.acls):
                try:
                    _acl = otpme_acl.decode(x)
                except Exception as e:
                    msg, log_msg = _("Error decoding raw ACL: {raw_acl}: {exception}", log=True)
                    msg = msg.format(raw_acl=x, exception=e)
                    log_msg = log_msg.format(raw_acl=x, exception=e)
                    logger.critical(log_msg)
                    callback.error(msg)
                    continue
                owner_oid = backend.get_oid(uuid=_acl.owner_uuid)
                if owner_oid:
                    continue
                msg = _("Removing orphan ACL: {acl}")
                msg = msg.format(acl=x)
                callback.send(msg)
                orphan_acls.append(x)
            if orphan_acls:
                new_token.del_acl(raw_acls=orphan_acls,
                                force=True,
                                verify_acls=False,
                                callback=callback)

            msg = "Trying to preserve token config parameters..."
            callback.send(msg)
            for para_name in cur_token.config_params:
                para_val = cur_token.get_config_parameter(para_name)
                new_token.set_config_param(parameter=para_name,
                                            value=para_val,
                                            force=True,
                                            verify_acls=False,
                                            callback=callback)

            new_token.acl_inheritance_enabled = cur_token.acl_inheritance_enabled
            if new_token.allow_offline is not None:
                new_token.allow_offline = cur_token.allow_offline
            if new_token.offline_expiry is not None:
                new_token.offline_expiry = cur_token.offline_expiry
            if new_token.offline_unused_expiry is not None:
                new_token.offline_unused_expiry = cur_token.offline_unused_expiry
            if new_token.keep_session is not None:
                new_token.keep_session = cur_token.keep_session
            if new_token.auth_script is not None:
                new_token.auth_script = cur_token.auth_script
            if new_token.auth_script_enabled is not None:
                new_token.auth_script_enabled = cur_token.auth_script_enabled
            add_result = new_token._cache(callback=callback)
            return add_result

        # Append new token UUID to tokens variable of the user. A token
        # moved onto one it replaces has that one's UUID, which is in
        # the list already (Token.move()).
        if new_token.uuid not in self.tokens:
            self.tokens.append(new_token.uuid)
            # Update index.
            self.add_index('token', new_token.uuid)

        # Set default token.
        if self.name != config.token_store_user:
            default_token_name = self.get_config_parameter('default_token_name')
            if new_token.name == default_token_name:
                self.default_token = new_token.uuid
                self.update_index('default_token', self.default_token)
                ## Allow realm logins via default token.
                #result = backend.search(object_type="role",
                #                        attribute="name",
                #                        value=config.realm_user_role,
                #                        realm=self.realm,
                #                        site=self.site,
                #                        return_type="instance")
                #realm_user_role = result[0]
                #realm_user_role.add_token(token_path=new_token.rel_path,
                #                        verify_acls=False, callback=callback)

        if send_new_token_message:
            msg = _("Added token: {self_name}/{new_token_name}")
            msg = msg.format(self_name=self.name, new_token_name=new_token.name)
            callback.send(msg)

        self._cache(callback=callback)
        if _caller == "API":
            return token_add_status
        return callback.ok()

    @object_lock()
    @backend.transaction
    @object_changelog("remove token {token_name}")
    def del_token(
        self,
        token_name: str,
        force: bool=False,
        keep_token: bool=False,
        run_policies: bool=True,
        verify_acls: bool=True,
        remove_default_token: bool=False,
        add_to_trash: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Delete user token. """
        token = self.token(token_name)
        if not token:
            return callback.error("Token does not exist.")

        # A user may delete their own tokens; the tokens of others need
        # delete:token on the user or delete:object on the token. This
        # was never asked: check_acls was set to False in both branches,
        # so everybody could delete the tokens of everybody.
        check_acls = verify_acls
        if config.auth_token:
            if config.auth_token.owner_uuid == self.uuid:
                check_acls = False

        if check_acls:
            if not self.verify_acl("delete:token"):
                if not token.verify_acl("delete:object"):
                    msg = denied_msg(self, "delete:token",
                                    others=[(token, "delete:object")])
                    return callback.error(msg, exception=PermissionDenied)

        # The hook "del_token" was registered for authonaction policies
        # but never run. Before anything changes, e.g. the default token.
        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("del_token",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        # Check for default token
        if self.default_token is not None:
            result = backend.search(object_type="token",
                                    attribute="uuid",
                                    value=self.default_token,
                                    return_attributes=['name'])
            if result:
                default_token_name = result[0]
                if token_name == default_token_name:
                    if not remove_default_token:
                        msg = ("Cannot remove default token. Please set a new default "
                                "token first.")
                        return callback.error(msg)
                    self.del_index('default_token', self.default_token)
                    self.default_token = None

        check_login_token = False
        if config.auth_token:
            check_login_token = True
            if force and config.auth_token.is_admin():
                check_login_token = False

        if check_login_token:
            msg = _("Cannot delete token used at login.")
            if token.uuid == config.auth_token.uuid:
                return callback.error(msg)
            if config.auth_token.destination_token:
                dst_token = config.auth_token.dst_token
                if dst_token:
                    if dst_token.uuid == config.auth_token.uuid:
                        return callback.error(msg)

        if keep_token:
            # Deleting the token asks for confirmation by itself, keeping
            # it does not.
            msg = _("Remove token '{token_name}' from user '{user_name}'?: ")
            msg = msg.format(token_name=token_name, user_name=self.name)
            if not self.ask_change_confirmation(msg, force=force, callback=callback):
                return callback.abort()
        else:
            # Delete token.
            del_status = token.delete(callback=callback,
                                    run_policies=run_policies,
                                    verify_acls=verify_acls,
                                    add_to_trash=add_to_trash,
                                    force=force,
                                    **kwargs)
            # Check if user aborted token deletion.
            if del_status is None:
                return callback.abort()
            if not del_status:
                return callback.error()

        # Del ACL with view access to the token owner for the deleted token.
        kwargs['verify_acls'] = False
        acl = f"token:{token.uuid}:view"
        self.del_acl(acls=[acl], force=True, callback=callback, **kwargs)

        # Remove token UUID from tokens variable of this user.
        try:
            self.tokens.remove(token.uuid)
        except ValueError:
            pass
        # Update index.
        self.del_index('token', token.uuid)

        return self._cache(callback=callback)

    @check_acls(['enable:auto_mount'])
    @object_lock()
    @audit_log()
    @object_changelog("enable auto mount")
    def enable_auto_mount(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Enable user disabled login. """
        msg = _("Enable auto mount for user '{user_name}'?: ")
        msg = msg.format(user_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_auto_mount",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        self.auto_mount = True

        return self._cache(callback=callback)

    @check_acls(['disable:auto_mount'])
    @object_lock()
    @audit_log()
    @object_changelog("disable auto mount")
    def disable_auto_mount(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Disable user disabled login. """
        msg = _("Disable auto mount for user '{user_name}'?: ")
        msg = msg.format(user_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable_auto_mount",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        self.auto_mount = False

        return self._cache(callback=callback)

    def admin_access_available(self):
        """ Is admin access (temporary-password self-service) available
        for this user? True iff ``admin_access_role`` is resolvable via
        the user's config cascade (user → unit → site) AND the target
        role exists. Callers use this to decide whether the SSO-portal
        toggle should be surfaced or the CLI ``enable_admin_access``
        would succeed. """
        role, _err = self._resolve_admin_access_role()
        return role is not None

    def admin_access_enabled(self):
        """ Is admin access currently turned on for this user? Reads
        ``allow_temp_passwords`` non-recursively so unit/site defaults
        don't leak into the per-user answer -- the toggle only reflects
        an explicit write via ``enable_admin_access``. """
        try:
            return bool(self.get_config_parameter("allow_temp_passwords",
                                                    recursive=False))
        except Exception:
            return False

    def _resolve_admin_access_role(self):
        """ Resolve ``admin_access_role`` (user config cascade: user
        → unit → site) to a role instance. Returns
        ``(role, error_msg)`` -- ``role`` is ``None`` if unset or not
        found, and ``error_msg`` is a translated message the caller
        can surface via ``callback.error``. """
        try:
            role_path = self.get_config_parameter("admin_access_role")
        except Exception:
            role_path = None
        if not role_path:
            msg = _("Admin access is not available: admin_access_role is not configured.")
            return None, msg
        if "/" in role_path:
            role_site, role_name = role_path.split("/", 1)
        else:
            role_site = config.site
            role_name = role_path
        result = backend.search(object_type="role",
                                attribute="name",
                                value=role_name,
                                realm=config.realm,
                                site=role_site,
                                return_type="instance")
        if not result:
            msg = _("Admin-access role not found: {role_path}")
            msg = msg.format(role_path=role_path)
            return None, msg
        return result[0], None

    def _admin_access_tokens(self):
        """ The tokens admin access is granted on.

        The default token, which is the one the auth handler tries
        first, and the SSO token of every site that has one for this
        user. Those are the tokens somebody locked out signs in with,
        and the rest of their tokens are no part of the bargain: a
        temporary password set on a hardware key or on a linked token
        would hand out more than was asked for.

        The SSO names are read off each site rather than off the user,
        because get_config_parameter() walks the user's parents and
        would always end at the user's home site, while every portal
        deploys a token of its own -- see OTPmeSsoP1._sso_token_name().
        """
        token_names = []
        try:
            default_token_name = self.get_config_parameter("default_token_name")
        except Exception:
            default_token_name = None
        if default_token_name:
            token_names.append(default_token_name)
        all_sites = backend.search(object_type="site",
                                attribute="uuid",
                                value="*",
                                realm=config.realm,
                                return_type="instance")
        for x_site in all_sites:
            try:
                sso_token_name = x_site.get_config_parameter("default_sso_token_name")
            except Exception:
                sso_token_name = None
            if not sso_token_name:
                continue
            if sso_token_name in token_names:
                continue
            token_names.append(sso_token_name)
        tokens = []
        for token_name in token_names:
            token = self.token(token_name)
            if not token:
                continue
            tokens.append(token)
        return tokens

    # Granting admin access hands the admin-access role the
    # set_temp_password ACL on this user, which is enough to log in as
    # them. Doing it on someone's behalf is fine, but it has to be meant:
    # need_exact_acl keeps a value-less "enable" ACL (may enable/disable
    # accounts) from reaching it.
    @check_acls(['enable:admin_access'], need_exact_acl=True)
    @object_lock()
    @audit_log()
    @object_changelog("enable admin access")
    def enable_admin_access(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Enable admin access (temporary-password self-service) for
        this user: set ``allow_temp_passwords`` and grant the
        ``set_temp_password`` ACL on the user for the role resolved
        from the user's ``admin_access_role`` config cascade. Errors
        if the parameter is unset or the role cannot be found --
        admin access has no meaningful default target. """
        if self.admin_access_enabled():
            msg = _("Admin access already enabled for this user.")
            return callback.error(msg)

        msg = _("The admin access role may then set temporary passwords for the user. Enable admin access for user '{user_name}'?: ")
        msg = msg.format(user_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_admin_access",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        role, err = self._resolve_admin_access_role()
        if role is None:
            return callback.error(err)

        tokens = self._admin_access_tokens()
        if not tokens:
            msg = _("User has none of the tokens admin access is granted on.")
            return callback.error(msg)

        self.set_config_param("allow_temp_passwords", True,
                              force=True,
                              verify_acls=False,
                              run_policies=False,
                              callback=callback)
        # On the tokens, and not on the user: Token.set_temp_password()
        # falls back to the ACL of the parent object, so one on the user
        # would cover every token they have and make naming the tokens
        # here mean nothing.
        acl = f"role:{role.uuid}:set_temp_password"
        for token in tokens:
            token.add_acl(acls=[acl],
                        force=True,
                        recursive_acls=False,
                        apply_default_acls=False,
                        verify_acls=False,
                        run_policies=False,
                        callback=callback)
        # Mirror to the object index so ``otpme-user show`` can pull
        # the flag via one indexed backend.search instead of loading
        # every user to walk CONFIG_PARAMS. ``allow_temp_passwords``
        # stays the source of truth; the index is a cached hint that
        # can drift if the config param is edited directly (documented
        # trade-off for list-view speed).
        self.update_index('admin_access_enabled', True)
        # The user is the subject, not necessarily the one acting: this
        # can be done on their behalf.
        actor = self.name
        try:
            if config.auth_token:
                actor = config.auth_token.rel_path
        except Exception:
            pass
        emit_audit("Auth", "admin_access_enabled",
                   user=self.name,
                   actor=actor,
                   role=f"{role.site}/{role.name}")

        return self._cache(callback=callback)

    @check_acls(['disable:admin_access'])
    @object_lock()
    @audit_log()
    @object_changelog("disable admin access")
    def disable_admin_access(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Disable admin access: clear ``allow_temp_passwords``,
        revoke the ``set_temp_password`` ACL for the
        ``admin_access_role`` role, and remove any active temporary
        password from every token that still has one. Errors if
        ``admin_access_role`` is unset or the role cannot be
        resolved -- otherwise the ACL revocation half of the
        operation would silently no-op. """
        if not self.admin_access_enabled():
            msg = _("Admin access is not enabled for this user.")
            return callback.error(msg)

        msg = _("This also removes any active temporary password. Disable admin access for user '{user_name}'?: ")
        msg = msg.format(user_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable_admin_access",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        role, err = self._resolve_admin_access_role()
        if role is None:
            return callback.error(err)

        self.set_config_param("allow_temp_passwords",
                              delete=True,
                              force=True,
                              verify_acls=False,
                              run_policies=False,
                              callback=callback)

        tokens = self._admin_access_tokens()
        acl = f"role:{role.uuid}:set_temp_password"
        for token in tokens:
            token.del_acl(acls=[acl],
                        force=True,
                        recursive_acls=False,
                        apply_default_acls=False,
                        verify_acls=False,
                        run_policies=False,
                        callback=callback)

        for token in self.get_tokens(return_type="instance"):
            if not token._temp_password_hash:
                continue
            token.set_temp_password(force=True,
                                    verify_acls=False,
                                    remove=True,
                                    run_policies=False,
                                    callback=callback)
        self.del_index('admin_access_enabled')
        actor = self.name
        try:
            if config.auth_token:
                actor = config.auth_token.rel_path
        except Exception:
            pass
        emit_audit("Auth", "admin_access_disabled",
                   user=self.name,
                   actor=actor,
                   role=f"{role.site}/{role.name}")

        return self._cache(callback=callback)

    @check_acls(['enable:disabled_login'])
    @object_lock()
    @audit_log()
    @object_changelog("enable disabled login")
    def enable_disabled_login(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Enable user disabled login. """
        if self.allow_disabled_login:
            msg = _("Disabled login already enabled for this user.")
            return callback.error(msg)

        msg = _("The user can then log in even if the account, its unit, the access group, the client, the site or the realm is disabled. Enable disabled login for user '{user_name}'?: ")
        msg = msg.format(user_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_disabled_login",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        self.allow_disabled_login = True

        return self._cache(callback=callback)

    @check_acls(['disable:disabled_login'])
    @object_lock()
    @audit_log()
    @object_changelog("disable disabled login")
    def disable_disabled_login(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Disable user disabled login. """
        if not self.allow_disabled_login:
            msg = _("Disabled login already disabled for this user.")
            return callback.error(msg)

        msg = _("Disable disabled login for user '{user_name}'?: ")
        msg = msg.format(user_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable_disabled_login",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        self.allow_disabled_login = False

        return self._cache(callback=callback)

    @check_acls(['enable:auth_script'])
    @object_lock()
    @audit_log()
    @object_changelog("enable auth script")
    def enable_auth_script(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Enable user auth script. """
        if not self.auth_script:
            msg = "Auth script not configured."
            return callback.error(msg)

        x = backend.get_object(object_type="script",
                            uuid=self.auth_script)
        if not x:
            msg = _("Script does not exist: {auth_script}")
            msg = msg.format(auth_script=self.auth_script)
            return callback.error(msg)

        msg = _("Enable authorization script '{script_name}' for user '{user_name}'?: ")
        msg = msg.format(script_name=x.name, user_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_auth_script",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        # Check if auth_script is already enabled.
        if self.auth_script_enabled:
            msg = _("Authorization script already enabled for this user.")
            return callback.error(msg)

        self.auth_script_enabled = True
        self.update_index('auth_script_enabled', self.auth_script_enabled)

        return self._cache(callback=callback)

    @check_acls(['disable:auth_script'])
    @object_lock()
    @audit_log()
    @object_changelog("disable auth script")
    def disable_auth_script(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Disable user auth script. """
        # Check if auth_script is already disabled.
        if not self.auth_script_enabled:
            msg = _("Authorization script already disabled for this user.")
            return callback.error(msg)

        msg = _("Disable authorization script for user '{user_name}'?: ")
        msg = msg.format(user_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable_auth_script",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        self.auth_script_enabled = False
        self.update_index('auth_script_enabled', self.auth_script_enabled)

        return self._cache(callback=callback)

    @check_acls(['enable:login_script'])
    @object_lock()
    @audit_log()
    @object_changelog("enable login script")
    def enable_login_script(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Enable user login script. """
        if not self.login_script:
            msg = "Login script not configured."
            return callback.error(msg)

        x = backend.get_object(object_type="script", uuid=self.login_script)
        if not x:
            msg = _("Script does not exist: {login_script}")
            msg = msg.format(login_script=self.login_script)
            return callback.error(msg)

        # Check if login_script is already enabled.
        if self.login_script_enabled:
            msg = _("Login script already enabled for this user.")
            return callback.error(msg)

        msg = _("Enable login script '{script_name}' for user '{user_name}'?: ")
        msg = msg.format(script_name=x.name, user_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_login_script",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        self.login_script_enabled = True

        return self._cache(callback=callback)

    @check_acls(['disable:login_script'])
    @object_lock()
    @audit_log()
    @object_changelog("disable login script")
    def disable_login_script(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Disable user login script. """
        # Check if login_script is already disabled.
        if not self.login_script_enabled:
            msg = _("Login script already disabled for this user.")
            return callback.error(msg)

        msg = _("Disable login script for user '{user_name}'?: ")
        msg = msg.format(user_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable_login_script",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        self.login_script_enabled = False

        return self._cache(callback=callback)

    @check_acls(['edit:key_script'])
    @check_special_user()
    @object_lock(full_lock=True)
    @audit_log()
    @object_changelog("change key script {key_script}")
    def change_key_script(
        self,
        key_script: Union[str,None]=None,
        script_options: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change user key script. """
        if script_options:
            script_options = script_options.split(" ")

        msg = _("Change key script of user '{user_name}' to '{script}'?: ")
        msg = msg.format(user_name=self.name, script=key_script)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_key_script",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        return self.change_script(script_var='key_script',
                        script_options_var='key_script_options',
                        script_options=script_options,
                        script=key_script, callback=callback,
                        **kwargs)

    @check_acls(['edit:agent_script'])
    @check_special_user()
    @object_lock(full_lock=True)
    @audit_log()
    @object_changelog("change agent script {agent_script}")
    def change_agent_script(
        self,
        agent_script: Union[str,None]=None,
        script_options: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change user agent script. """
        if script_options:
            script_options = script_options.split(" ")

        msg = _("Change agent script of user '{user_name}' to '{script}'?: ")
        msg = msg.format(user_name=self.name, script=agent_script)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_agent_script",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        return self.change_script(script_var='agent_script',
                        script_options_var='agent_script_options',
                        script_options=script_options,
                        script=agent_script, callback=callback,
                        **kwargs)

    @check_acls(['edit:login_script'])
    @check_special_user()
    @object_lock(full_lock=True)
    @audit_log()
    @object_changelog("change login script {login_script}")
    def change_login_script(
        self,
        login_script: Union[str,None]=None,
        script_options: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change user login script. """
        if script_options:
            script_options = script_options.split(" ")

        msg = _("Change login script of user '{user_name}' to '{script}'?: ")
        msg = msg.format(user_name=self.name, script=login_script)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_login_script",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        return self.change_script(script_var='login_script',
                        script_options_var='login_script_options',
                        script_options=script_options,
                        script=login_script, callback=callback,
                        **kwargs)

    @check_acls(['edit:auth_script'])
    @check_special_user()
    @object_lock(full_lock=True)
    @audit_log()
    @object_changelog("change auth script {auth_script}")
    def change_auth_script(
        self,
        auth_script: Union[str,None]=None,
        script_options: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change user auth script. """
        if script_options:
            script_options = script_options.split(" ")

        msg = _("Change authorization script of user '{user_name}' to '{script}'?: ")
        msg = msg.format(user_name=self.name, script=auth_script)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_auth_script",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        return self.change_script(script_var='auth_script',
                        script_options_var='auth_script_options',
                        script_options=script_options,
                        script=auth_script, callback=callback,
                        **kwargs)

    def _shares_data_for_notify(self, persist_mount: bool=True,
        skip_disabled: bool=False, skip_no_mount: bool=False):
        """ Build the per-share notify dict covering every share this
        user's tokens reach (directly or via roles). Returns {} if the
        user has no reachable share. Shape matches the dict produced
        by role.add_role / share helpers.

        skip_disabled: leave out disabled shares. Set it for mount
        notifications only. An unmount has to reach them: a share may
        have been disabled WHILE the user was still logged in and the
        agent already had it mounted, and this notify is our chance to
        push a cleanup even if the upstream token.disable /
        share.disable handlers missed it (or weren't there yet). The
        user's own disabled tokens are walked either way, for the same
        reason.

        skip_no_mount: leave out the shares a token does not get
        mounted by itself (see Share.add_no_mount_token()). Set it for
        mount notifications only: an unmount has to reach them too,
        they may have been mounted by hand. """
        tokens_per_share = {}
        for token_uuid in self.tokens:
            token = backend.get_object(uuid=token_uuid)
            if not token:
                continue
            for share in token.get_shares(skip_disabled=skip_disabled,
                                          return_type="instance"):
                if skip_no_mount:
                    if share.is_no_mount_token(token.uuid):
                        continue
                tokens_per_share.setdefault(share, []).append(token.rel_path)
        shares_data = {}
        for share, token_paths in tokens_per_share.items():
            share_nodes = share.get_nodes(include_pools=True,
                                          return_type="instance")
            # No enabled node, nothing to mount from. An unmount is
            # sent anyway; skip_no_mount is set for a mount only.
            if not share_nodes and skip_no_mount:
                continue
            node_fqdns = [node.fqdn for node in share_nodes]
            share_hosts = []
            if share.limit_by_hosts:
                share_hosts = share.get_hosts(include_groups=True,
                                              include_roles=True,
                                              return_type="uuid")
            share_id = share.share_id
            shares_data[share_id] = {
                'name': share.name,
                'realm': share.realm,
                'site': share.site,
                'nodes': node_fqdns,
                'limit_hosts': share.limit_by_hosts,
                'hosts': share_hosts,
                'encrypted': share.encrypted,
                'sotp_signing': share.sotp_signing,
                'mount_timeout': share.mount_timeout,
                'tokens': sorted(token_paths),
                'persist': persist_mount,
            }
        return shares_data

    @check_acls(['enable:object'])
    @object_lock()
    def enable(
        self,
        *args,
        persist_mount: Union[bool,None]=None,
        share_notifications: Union[bool,None]=None,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Send share_mount notifications on enable.

        The data model (share.get_tokens / token.enabled) doesn't track
        the owning user's enabled state, so toggling user.enabled
        doesn't change which tokens shares reach. We still notify the
        user's agent so it (re)mounts everything the user is entitled
        to once their account is active again. """
        if self.name == ADMIN_USER:
            return super().enable(*args, callback=callback, **kwargs)
        if persist_mount is None:
            persist_mount = True
        shares_data = self._shares_data_for_notify(persist_mount=persist_mount,
                                                skip_disabled=True,
                                                skip_no_mount=True)
        result = super().enable(*args, callback=callback, **kwargs)
        if not result:
            return result
        if shares_data:
            def post_method():
                notify(username=self.name,
                       event_type="share_mount",
                       data=shares_data)
            if share_notifications is None:
                share_notifications = self.get_share_notifications()
            if share_notifications:
                callback.post_methods.append(post_method)
        return result

    @check_acls(['disable:object'])
    @object_lock()
    def disable(
        self,
        *args,
        persist_mount: Union[bool,None]=None,
        share_notifications: Union[bool,None]=None,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Send share_unmount notifications on disable.

        The user can no longer authenticate, so any share mounts on
        the agent's side are effectively dead. Tell the agent to
        unmount everything the user had access to (including via
        already-disabled tokens or shares -- see
        _shares_data_for_notify for the rationale). """
        if self.name == ADMIN_USER:
            return super().disable(*args, callback=callback, **kwargs)
        if persist_mount is None:
            persist_mount = True
        shares_data = self._shares_data_for_notify(persist_mount=persist_mount)
        result = super().disable(*args, callback=callback, **kwargs)
        if not result:
            return result
        if shares_data:
            def post_method():
                notify(username=self.name,
                       event_type="share_unmount",
                       data=shares_data)
            if share_notifications is None:
                share_notifications = self.get_share_notifications()
            if share_notifications:
                callback.post_methods.append(post_method)
        return result

    @check_special_user()
    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log()
    @object_changelog("rename from {self.name} to {new_name}")
    def rename(
        self,
        new_name: str,
        force: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Rename user. """
        if config.auth_token:
            if config.auth_token.owner_uuid == self.uuid:
                return callback.error("You cannot rename yourself. :)")

        if self.name == config.admin_user_name:
            return callback.error("Cannot rename admin user.")

        if new_name == config.user:
            msg = _("Name is reserved for the system user of OTPme: {name}")
            msg = msg.format(name=new_name)
            return callback.error(msg)

        result = backend.search(object_type="user",
                                attribute="name",
                                value=new_name)
        if result:
            user_uuid = result[0]
            user_oid = backend.get_oid(user_uuid)
            msg = _("User already exists: {user_oid}")
            msg = msg.format(user_oid=user_oid)
            return callback.error(msg)

        # Get user sessions.
        sessions = backend.get_sessions(user=self.uuid)
        if len(sessions) > 0:
            return callback.error("Cannot rename user with active sessions.")

        msg = _("Rename user '{user_name}' to '{new_name}'?: ")
        msg = msg.format(user_name=self.name, new_name=new_name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        # Build new OID.
        new_oid = oid.get(object_type="user",
                        realm=self.realm,
                        site=self.site,
                        unit=self.unit,
                        name=new_name)

        rename_result = self._rename(new_oid=new_oid,
                                    callback=callback,
                                    _caller=_caller,
                                    **kwargs)
        if rename_result:
            # The new name may be that of a user of the system, see add().
            self.warn_system_user(name=new_name, callback=callback)
        # Update user tokens.
        for token_uuid in self.tokens:
            token = backend.get_object(object_type="token", uuid=token_uuid)
            token.user = self.name
            token.path = f"{self.name}/{token.name}"
            token.set_path()
            token.set_oid()
            token._write(callback=callback)

        return rename_result

    def warn_system_user(self, name: Union[str,None]=None,
        callback: JobCallback=default_callback):
        """ Say so when a user of the system has the name of this user.

        On a host the nsscache export leaves the OTPme user out then (see
        nsscache.update()): the user of the system wins, with its own
        uid, home and shell. This node is the one asked, a host with
        other system users can differ. Not for the admin user: it is
        root on purpose, and every system has a root. """
        from otpme.lib import nsswitch
        if name is None:
            name = self.name
        if name == config.admin_user_name:
            return False
        try:
            nss_source = nsswitch.user_exists(name, skip_sources=['cache'])
        except Exception as e:
            log_msg = _("Cannot check system users: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            logger.debug(log_msg)
            return False
        if not nss_source:
            return False
        msg = _("WARNING: A system user '{name}' exists (NSS source '{source}'): hosts that have it keep their own, and this user is not exported there.")
        msg = msg.format(name=name, source=nss_source)
        callback.send(msg)
        return True

    @object_lock(full_lock=True)
    @backend.transaction
    @one_time_policy_run
    @run_pre_post_add_policies()
    @audit_log(ignore_args=['password'])
    @object_changelog("add")
    def add(
        self,
        group: Union[str,None]=None,
        default_role: Union[str,None]=None,
        add_default_token: Union[bool,None]=None,
        default_token: Union[str,None]=None,
        default_token_type: Union[str,None]=None,
        template_name: Union[str,None]=None,
        no_template: bool=False,
        template_object: Union[str,None]=None,
        gen_qrcode: bool=True,
        no_token_infos: bool=False,
        password: Union[str,None]=None,
        run_policies: bool=True,
        force: bool=False,
        weak_password: bool=False,
        verify_acls: bool=True,
        groups: Union[List,None]=None,
        default_roles: Union[List,None]=None,
        ldif_attributes: Union[str,None]=None,
        default_attributes: Union[dict,None]=None,
        _caller: str="API",
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Add user. """
        # The name of the system user of OTPme resolves to it, so scriptd
        # would run scripts of such a user with its rights.
        if self.name == config.user:
            msg = _("Name is reserved for the system user of OTPme: {name}")
            msg = msg.format(name=self.name)
            return callback.error(msg)
        # Check if user exist on any site.
        if default_attributes is None:
            default_attributes = {}
        result = backend.search(object_type="user",
                                attribute="name",
                                value=self.name,
                                return_type="oid")
        if result:
            user_oid = result[0]
            msg = _("User already exists: {user_oid}")
            msg = msg.format(user_oid=user_oid)
            return callback.error(msg)

        # LDIF attributes to ignore.
        ignore_missing_attributes = []

        # A template the caller names needs "use" on it. The one of the
        # objecttemplates policy does not: who set it there had to have
        # it, see ObjecttemplatesPolicy.check_permissions().
        check_template_use = template_name is not None

        # Get template name set by policy. With no_template there is
        # none: run_pre_post_add_policies() kept the policy from
        # setting one.
        if no_template:
            if template_name:
                msg = _("Use either --template or --no-template.")
                return callback.error(msg)
        elif template_name is None:
            template_name = self.template_name

        if self.template_object and template_name:
            msg = "Cannot create template from template."
            return callback.error(msg)

        # Get default token settings.
        if add_default_token is None:
            # No need to add default token for base users.
            base_users = config.get_base_objects("user")
            if self.name in base_users:
                add_default_token = False
            else:
                add_default_token = self.get_config_parameter('add_default_token')

        default_token_name = self.get_config_parameter('default_token_name')
        if default_token_type is None:
            default_token_type = self.get_config_parameter('default_token_type')
        if default_token is not None:
            add_default_token = True

        # If user gave us a default role we will not run defaultroles policy.
        if default_role:
            self.ignore_policy_types.append("defaultroles")
            if default_roles:
                default_roles.append(default_role)
                default_roles = list(set(default_roles))
            else:
                default_roles = [default_role]

        # Set template status.
        if template_object is not None:
            self.template_object = template_object

        if self.template_object:
            add_default_token = False

        if add_default_token:
            try:
                from otpme.lib.token import get_class
                get_class(default_token_type)
            except ImportError:
                msg = _("Unknown token type: {default_token_type}")
                msg = msg.format(default_token_type=default_token_type)
                return callback.error(msg)

        _groups = []
        if groups is not None:
            for group_name in groups:
                result = backend.search(object_type="group",
                                        attribute="name",
                                        value=group_name,
                                        return_type="instance")
                if not result:
                    msg = _("Unknown group: {group_name}")
                    msg = msg.format(group_name=group_name)
                    return callback.error(msg)
                _group = result[0]
                if verify_acls:
                    if not _group.verify_acl("add:token"):
                        msg = denied_msg(_group, "add:token")
                        return callback.error(msg)
                # Acquire lock.
                #_group._cache(callback=callback)
                _groups.append(_group)

        _default_roles = []
        if default_roles is not None:
            for role_name in default_roles:
                realm = config.realm
                site = config.site
                if "/" in role_name:
                    site, role_name = role_name.split("/")
                result = backend.search(object_type="role",
                                        attribute="name",
                                        value=role_name,
                                        realm=realm,
                                        site=site,
                                        return_type="instance")
                if not result:
                    msg = _("Unknown role: {role_name}")
                    msg = msg.format(role_name=role_name)
                    return callback.error(msg)
                _role = result[0]
                if verify_acls:
                    if not _role.verify_acl("add:token"):
                        msg = denied_msg(_role, "add:token")
                        return callback.error(msg)
                _default_roles.append(_role)

        # Handle default token from TOKENSTORE.
        _default_token = None
        if add_default_token:
            if default_token:
                default_token_path = f"{config.token_store_user}/{default_token}"
                result = backend.search(object_type="token",
                                        attribute="rel_path",
                                        value=default_token_path,
                                        return_type="instance",
                                        realm=self.realm,
                                        site=self.site)
                if not result:
                    msg = _("Unknown token: {default_token_path}")
                    msg = msg.format(default_token_path=default_token_path)
                    return callback.error(msg)
                _default_token = result[0]
                if password is not None:
                    if _default_token.token_type != "password":
                        msg = _("Unable to set password for token type: {default_token_token_type}")
                        msg = msg.format(default_token_token_type=_default_token.token_type)
                        return callback.error(msg)

            if default_token_type != "password":
                if password is not None:
                    msg = _("Unable to set password for token type: {default_token_type}")
                    msg = msg.format(default_token_type=default_token_type)
                    return callback.error(msg)

        # Get template.
        template = None
        if template_name:
            template = backend.get_object(object_type="user",
                                        realm=self.realm,
                                        site=self.site,
                                        name=template_name)
            if not template:
                msg = _("Unknown template: {template_name}")
                msg = msg.format(template_name=template_name)
                return callback.error(msg)
            if verify_acls and check_template_use:
                if not template.verify_acl("use"):
                    msg = denied_msg(template, "use")
                    return callback.error(msg, exception=PermissionDenied)

        # If no group is given but a template, prever templates group
        # over any defaultgroups policy. It comes with the template, so
        # "use" on the template is all it takes, not "add:default_group_user"
        # on the group.
        group_from_template = False
        if group is None:
            if template:
                group = template.group
                if group is not None:
                    group_from_template = True

        run_group_policies = False
        if group is None:
            run_group_policies = True
            if self.name == config.admin_user_name:
                group = config.admin_group
            else:
                group = config.users_group

        # Check for given group.
        default_group = None
        if group is not None:
            result = backend.search(object_type="group",
                                    attribute="name",
                                    value=group,
                                    return_type="instance")
            if not result:
                msg = _("Unknown group: {group}")
                msg = msg.format(group=group)
                return callback.error(msg)
            default_group = result[0]

        check_exists = True
        if force:
            check_exists = False
        if template is not None:
            check_exists = False

        if not config.realm_init:
            if self.name == config.admin_user_name:
                check_exists = False
            if self.name == config.token_store_user:
                check_exists = False

        if not check_exists and not force:
            if backend.object_exists(self.oid, realm=config.realm, site=config.site):
                msg = _("{self_type_title} already exists.")
                msg = msg.format(self_type_title=self.type.title())
                return callback.error(msg)

        # Run parent class stuff e.g. verify ACLs.
        result = self._prepare_add(template=template,
                                callback=callback,
                                verify_acls=verify_acls,
                                verbose_level=verbose_level,
                                run_policies=run_policies,
                                check_exists=check_exists,
                                **kwargs)
        if result is False:
            return callback.error()

        # Generate salt for used OTP/pass hashes.
        self.used_pass_salt = stuff.gen_secret(32)

        try:
            inherit_status = self.inherit_acls(force=True,
                                            verify_acls=False,
                                            verbose_level=verbose_level,
                                            callback=callback)
            inherit_error = ""
        except Exception as e:
            config.raise_exception()
            inherit_status = False
            inherit_error = _("WARNING: Unable to inherit ACLs from parent object: {e}")
            inherit_error = inherit_error.format(e=e)
        if not inherit_status:
            return callback.error(inherit_error)

        # If no group and not template group is given run policies (e.g. defaultgroups).
        if run_group_policies:
            policy_hook = "set_default_group"
            parent_object = self.get_parent_object()
            try:
                self._run_parent_object_policies(policy_hook,
                                                parent_object=parent_object,
                                                child_object=self,
                                                callback=callback,
                                                _caller=_caller)
            except PolicyException as e:
                msg = str(e)
                return callback.error(msg)
            except Exception as e:
                config.raise_exception()
                msg = str(e)
                return callback.error(msg)

        # If no group was set by policies set default users group.
        if self.group is None:
            if default_group.realm == config.realm and default_group.site == config.site:
                try:
                    change_verify_acls = verify_acls
                    if group_from_template:
                        change_verify_acls = False
                    # No group was given, so this is the default group
                    # of the installation. It takes the place of the
                    # defaultgroups policy, which sets its group
                    # without ACL check too.
                    if run_group_policies:
                        change_verify_acls = False
                    self._change_group(default_group.uuid,
                                        new_user=True,
                                        verify_acls=change_verify_acls,
                                        callback=callback)
                except UnknownObject as e:
                    msg = str(e)
                    return callback.error(msg, exception=UnknownObject)
                except OTPmeException as e:
                   msg = _("Failed to set group.")
                   return callback.error(msg, exception=PermissionDenied)
            else:
                ignore_missing_attributes.append("gidNumber")
                job_name = f"add_default_group_user:{default_group.name}:{self.name}"
                job_data = {
                            'job_name'      : job_name,
                            'group_uuid'    : default_group.uuid,
                            'action'        : "add_default_group_user",
                            'user_uuid'     : self.uuid,
                            }
                job_status = self.create_remote_job(realm=default_group.realm,
                                                    site=default_group.site,
                                                    job_data=job_data,
                                                    callback=callback)
                if not job_status:
                    return callback.error()
                # Add local job to add gidNumber to object on sync.
                job_name = f"add_gidnumber:user:{self.name}"
                job_data = {
                            'job_name'      : job_name,
                            'user_uuid'     : self.uuid,
                            'action'        : "add_gidnumber",
                            }
                try:
                    tree_job = OTPmeTreeJob(realm=config.realm,
                                            site=config.site,
                                            src_realm=default_group.realm,
                                            src_site=default_group.site,
                                            job_name=job_name,
                                            job_data=job_data)
                except Exception as e:
                    msg, log_msg = _("Failed to add tree job: {error}", log=True)
                    log_msg = log_msg.format(error=e)
                    logger.warning(log_msg)
                    msg = msg.format(error=e)
                    return callback.error(msg)
                # Add tree job.
                try:
                    tree_job.add()
                except Exception as e:
                    msg, log_msg = _("Failed to add tree job: {error}", log=True)
                    log_msg = log_msg.format(error=e)
                    logger.warning(log_msg)
                    msg = msg.format(error=e)
                    return callback.error(msg)

        # Handle given LDIF attributes.
        if ldif_attributes:
            try:
                default_extensions = config.default_extensions[self.type]
            except Exception:
                default_extensions = []
            for ext in default_extensions:
                ext_attrs = config.get_ldif_attributes(ext, self.type)
                for x in ldif_attributes:
                    try:
                        attr = x.split("=")[0]
                        value = x.split("=")[1]
                        value = value.replace("'", "")
                        value = value.replace('"', '')
                    except Exception:
                        msg = _("Invalid attribute: {x}")
                        msg = msg.format(x=x)
                        return callback.error(msg)
                    if attr not in ext_attrs:
                        continue
                    if ext not in default_attributes:
                        default_attributes[ext] = {}
                    if attr == "uidNumber":
                        value = int(value)
                    default_attributes[ext][attr] = value

        # Add object using parent class BEFORE adding any token etc.
        add_result = super().add(template=template,
                                run_policies=False,
                                inherit_acls=False,
                                verify_acls=verify_acls,
                                default_attributes=default_attributes,
                                ignore_missing_attributes=ignore_missing_attributes,
                                verbose_level=verbose_level,
                                callback=callback, **kwargs)
        if not add_result:
            return add_result

        # Internal users (e.g. TOKENSTORE) do not need any scripts etc.
        internal_users = config.get_internal_objects("user")
        if self.name in internal_users:
            return callback.ok()

        # Make sure user has displayName attribute.
        if not self.add_attribute(attribute="displayName",
                                    force=True,
                                    verify_acls=False,
                                    callback=callback):
            return callback.error()

        # Set default key script.
        default_key_script = None
        if template:
            if template.key_script:
                result = backend.search(object_type="script",
                                        attribute="uuid",
                                        value=template.key_script,
                                        return_type="rel_path",
                                        realm=config.realm,
                                        site=config.site)
                if not result:
                    msg = _("Unable to find template key script: {template_key_script}")
                    msg = msg.format(template_key_script=template.key_script)
                    return callback.error(msg)
                default_key_script = result[0]
        else:
            default_key_script = self.get_config_parameter("default_key_script")
        if default_key_script:
            if verbose_level > 0:
                msg = _("Setting default key script: {default_key_script}")
                msg = msg.format(default_key_script=default_key_script)
                callback.send(msg)
            self.change_key_script(default_key_script,
                                    force=True,
                                    verify_acls=False,
                                    callback=callback)

        # Set default agent script.
        default_agent_script = None
        if template:
            if template.agent_script:
                result = backend.search(object_type="script",
                                        attribute="uuid",
                                        value=template.agent_script,
                                        return_type="rel_path",
                                        realm=config.realm,
                                        site=config.site)
                if not result:
                    msg = _("Unable to find template agent script: {template_agent_script}")
                    msg = msg.format(template_agent_script=template.agent_script)
                    return callback.error(msg)
                default_agent_script = result[0]
        else:
            default_agent_script = self.get_config_parameter("default_agent_script")
        if default_agent_script:
            if verbose_level > 0:
                msg = _("Setting default agent script: {default_agent_script}")
                msg = msg.format(default_agent_script=default_agent_script)
                callback.send(msg)
            self.change_agent_script(default_agent_script,
                                    force=True,
                                    verify_acls=False,
                                    callback=callback)

        # Set default login script.
        default_login_script = None
        if template:
            if template.login_script:
                result = backend.search(object_type="script",
                                        attribute="uuid",
                                        value=template.login_script,
                                        return_type="rel_path",
                                        realm=config.realm,
                                        site=config.site)
                if not result:
                    msg = _("Unable to find template login script: {template_login_script}")
                    msg = msg.format(template_login_script=template.login_script)
                    return callback.error(msg)
                default_login_script = result[0]
        else:
            default_login_script = self.get_config_parameter("default_login_script")
        if default_login_script:
            if verbose_level > 0:
                msg = _("Setting default login script: {default_login_script}")
                msg = msg.format(default_login_script=default_login_script)
                callback.send(msg)
            self.change_login_script(default_login_script,
                                    force=True,
                                    verify_acls=False,
                                    callback=callback)
            # Set login script enabled status.
            if template and template.login_script_enabled != self.login_script_enabled:
                if template.login_script_enabled:
                    self.enable_login_script(force=True,
                                            verify_acls=False)
                else:
                    self.disable_login_script(force=True,
                                            verify_acls=False)

        # Set default auth script.
        default_auth_script = None
        if template:
            if template.auth_script:
                result = backend.search(object_type="script",
                                        attribute="uuid",
                                        value=template.auth_script,
                                        return_type="rel_path",
                                        realm=config.realm,
                                        site=config.site)
                if not result:
                    msg = _("Unable to find template auth script: {template_auth_script}")
                    msg = msg.format(template_auth_script=template.auth_script)
                    return callback.error(msg)
                default_auth_script = result[0]
        else:
            default_auth_script = self.get_config_parameter("default_auth_script")
        if default_auth_script:
            if verbose_level > 0:
                msg = _("Setting default auth script: {default_auth_script}")
                msg = msg.format(default_auth_script=default_auth_script)
                callback.send(msg)
            self.change_auth_script(default_auth_script,
                                    force=True,
                                    verify_acls=False,
                                    callback=callback)
            if template and template.auth_script_enabled != self.auth_script_enabled:
                if template.auth_script_enabled:
                    self.enable_auth_script(force=True,
                                            verify_acls=False)
                else:
                    self.disable_auth_script(force=True,
                                            verify_acls=False)

        # Signs what it changes as the template does, if that says.
        if template:
            sign_changes = template.get_config_parameter("sign_changes",
                                                        recursive=False)
            if sign_changes is not None:
                self.set_config_param("sign_changes",
                                    sign_changes,
                                    force=True,
                                    verify_acls=False,
                                    callback=callback)

        self._cache(callback=callback)

        # Add default token.
        if add_default_token:
            if default_token:
                new_token_path = f"{self.name}/{default_token_name}"
                _default_token.move(new_token_path,
                                    force=True,
                                    verify_acls=verify_acls,
                                    callback=callback)
                # Set default token password
                if password is not None:
                    _default_token.change_password(password=password,
                                                force=True,
                                                weak_password=weak_password,
                                                verify_acls=False,
                                                callback=callback)
            else:
                # With the caller of the user add: a password token gives
                # the password it made back to an API caller, and shows it
                # to a client. Called as from the API the password was
                # made and shown to nobody.
                self.add_token(token_name=default_token_name,
                                token_type=default_token_type,
                                no_token_infos=no_token_infos,
                                gen_qrcode=gen_qrcode,
                                password=password,
                                verify_acls=False,
                                force=True,
                                weak_password=weak_password,
                                callback=callback,
                                _caller=_caller)
                _default_token = self.token(default_token_name)
            # Add default token to default roles.
            for role in _default_roles:
                if role.realm == config.realm and role.site == config.site:
                    role.add_token(token_path=_default_token.rel_path,
                                    force=True,
                                    verify_acls=verify_acls,
                                    callback=callback)
                else:
                    job_name = f"add_token_to_role:{role.name}:{_default_token.rel_path}"
                    job_data = {
                                'job_name'      : job_name,
                                'role_uuid'     : role.uuid,
                                'action'        : "add_token_to_role",
                                'token_uuid'    : _default_token.uuid,
                                }
                    job_status = self.create_remote_job(realm=role.realm,
                                                        site=role.site,
                                                        job_data=job_data,
                                                        callback=callback)
                    if not job_status:
                        return callback.error()

            if _groups:
                # Add token to given groups.
                for _group in _groups:
                    if _group.realm == config.realm and _group.site == config.site:
                        _group.add_token(token_path=_default_token.rel_path,
                                        force=True,
                                        verify_acls=verify_acls,
                                        callback=callback)
                    else:
                        job_name = f"add_token_to_group:{_group.name}:{_default_token.rel_path}"
                        job_data = {
                                    'job_name'      : job_name,
                                    'group_uuid'    : _group.uuid,
                                    'action'        : "add_token_to_group",
                                    'token_uuid'    : _default_token.uuid,
                                    }
                        job_status = self.create_remote_job(realm=_group.realm,
                                                            site=_group.site,
                                                            job_data=job_data,
                                                            callback=callback)
                        if not job_status:
                            return callback.error()
            else:
                # If no groups are given run policies (e.g. defaultgroups).
                policy_hook = "set_groups"
                parent_object = self.get_parent_object()
                try:
                    self._run_parent_object_policies(policy_hook,
                                                    parent_object=parent_object,
                                                    child_object=self,
                                                    callback=callback,
                                                    _caller=_caller)
                except PolicyException as e:
                    msg = str(e)
                    return callback.error(msg)
                except Exception as e:
                    config.raise_exception()
                    msg = str(e)
                    return callback.error(msg)

        # The software bundles of new users (user_sw_bundles of the unit or
        # the site). A template is no user that gets software.
        if not self.template_object:
            from otpme.lib.classes.swbundle import add_to_default_bundles
            add_to_default_bundles(self, "user", callback=callback)
            # A user of the system (e.g. "www-data") wins on a host. Said
            # here, where the name is chosen.
            self.warn_system_user(callback=callback)

        # Run post policies ALSO BEFORE adding token (e.g. tokenacls).
        if run_policies:
            super()._run_post_add_policies(verify_acls=verify_acls,
                                        verbose_level=verbose_level,
                                        callback=callback, **kwargs)

        # Non-admin users are done here.
        if self.name != config.admin_user_name:
            return self._write(callback=callback)

        # Get admin token.
        admin_token = self.token(token_name=default_token_name)

        # Add token to SITE_ADMIN role.
        result = backend.search(object_type="role",
                                attribute="name",
                                value=config.site_admin_role,
                                return_type="instance",
                                realm=config.realm,
                                site=config.site)
        if not result:
            msg = _("Unable to find {site_admin_role} role.")
            msg = msg.format(site_admin_role=config.site_admin_role)
            return callback.error(msg)

        site_admin_role = result[0]

        site_admin_role.add_token(token_path=admin_token.rel_path,
                                    force=True,
                                    verify_acls=verify_acls,
                                    callback=callback)

        # Add allow all ACL for admin token to own site.
        mysite = backend.get_object(object_type="site", uuid=config.site_uuid)
        acl = f"token:{admin_token.uuid}:all"
        mysite.add_acl(acls=[acl],
                    force=True,
                    recursive_acls=False,
                    apply_default_acls=False,
                    verify_acls=False,
                    verbose_level=1,
                    callback=callback)

        return self._write(callback=callback)

    @check_special_user()
    @object_lock(recursive=True, full_lock=True)
    @backend.transaction
    @audit_log()
    @object_changelog("delete")
    def delete(
        self,
        force: bool=False,
        verify_acls: bool=True,
        run_policies: bool=True,
        add_to_trash: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Delete user. """
        internal_users = config.get_internal_objects("user")
        if self.name in internal_users:
            msg = _("Cannot delete internal user: {self_name}")
            msg = msg.format(self_name=self.name)
            return callback.error(msg)

        if self.name == config.admin_user_name:
            return callback.error("Cannot delete admin user.")
        else:
            if config.auth_token:
                if config.auth_token.owner_uuid == self.uuid:
                    return callback.error("You cannot delete yourself. :)")

        # Get parent object to check ACLs.
        parent_object = self.get_parent_object()
        if verify_acls:
            if not self.verify_acl("delete:object"):
                del_acl = f"delete:{self.type}"
                if not parent_object.verify_acl(del_acl):
                    msg = denied_msg(self, "delete:object",
                                    others=[(parent_object, del_acl)])
                    return callback.error(msg, exception=PermissionDenied)
                # No delete:token on top: who may delete the user may
                # delete their tokens with them, as with delete:object.

        if not self.exists():
            return callback.error("User does not exist.")

        if run_policies:
            try:
                self.run_policies("delete", callback=callback, _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        token_list = self.get_tokens(return_type="instance",
                                    skip_disabled=False,
                                    resolve_destination_token=False)
        token_list_names = [i.name for i in token_list]

        exception = None
        if token_list:
            exception = _("User has tokens: {token_list}")
            exception = exception.format(token_list=', '.join(token_list_names))
        if not self.ask_delete_confirmation(force=force, exception=exception, callback=callback):
            return callback.abort()

        # Remove user from group.
        if self.group_uuid:
            default_group = backend.get_object(uuid=self.group_uuid)
            if default_group and default_group.site == config.site:
                default_group.remove_default_group_user(self.uuid,
                                                verify_acls=False,
                                                ignore_missing=True,
                                                callback=callback)

        # Remove user from its software bundles.
        from otpme.lib.classes.swbundle import remove_from_bundles
        remove_from_bundles(self, "user", callback=callback)

        # Delete user sessions.
        session_list = backend.get_sessions(user=self.uuid,
                                        return_type="instance")
        for session in session_list:
            session.delete(force=True, recursive=True, verify_acls=False)

        # Delete user tokens.
        for token in token_list:
            token_del_status = token.delete(force=True,
                                        verify_acls=False,
                                        remove_default_token=True,
                                        add_to_trash=add_to_trash,
                                        callback=callback,
                                        **kwargs)
            if not token_del_status:
                msg = _("Unable to remove token: {token_name}")
                msg = msg.format(token_name=token.name)
                return callback.error(msg)
            self.tokens.remove(token.uuid)

        # Remove used SOTPs.
        _used = self._get_used_sotp()
        for uuid in _used:
            used_oid = backend.get_oid(uuid)
            used_oid = oid.get(used_oid)
            try:
                backend.delete_object(used_oid, cluster=True)
            except Exception as e:
                log_msg = _("Error removing used SOTP '{used_object}' from backend: {e}", log=True)[1]
                log_msg = log_msg.format(used_object=used_oid, e=e)
                logger.critical(log_msg)

        # Remove failed pass hashes.
        failed_pass_list = backend.search(object_type="failed_pass",
                                            attribute="user_uuid",
                                            value=self.uuid,
                                            return_type="instance")
        for failed_pass in failed_pass_list:
            failed_pass.delete()

        # Remove photo. It goes to the trash with the user object, see
        # get_backup_data().
        from otpme.lib.classes.data_objects.photo import get_photo_object
        photo = get_photo_object(self)
        if photo:
            photo.delete()

        # Make sure to remove user from signers cache.
        sign_key_cache.del_cache(self.oid)

        # Delete object using parent class.
        del_status = super().delete(verbose_level=verbose_level,
                                            force=force,
                                            add_to_trash=add_to_trash,
                                            callback=callback)
        return del_status

    def remove_orphans(
        self,
        force: bool=False,
        run_policies: bool=True,
        verbose_level: int=0,
        recursive: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Remove orphan UUIDs. """
        extra_ref_lists = [
                ('tokens', 'token', None),
                ]
        return super().remove_orphans(force=force,
                                    run_policies=run_policies,
                                    verbose_level=verbose_level,
                                    recursive=recursive,
                                    extra_ref_lists=extra_ref_lists,
                                    recursive_func=self._remove_orphans_recursive,
                                    callback=callback,
                                    _caller=_caller,
                                    **kwargs)

    def _remove_orphans_recursive(self, force=False, verbose_level=0,
        recursive=False, callback=default_callback, **kwargs):
        """ Recurse into the user's (non-orphan) tokens. """
        for x_uuid in list(self.tokens):
            token = backend.get_object(object_type="token", uuid=x_uuid)
            if not token:
                continue
            token.remove_orphans(force=force, verbose_level=verbose_level,
                                report_nothing=False, callback=callback)

    def show(
        self,
        callback: JobCallback=default_callback,
        token_name: Union[str,None]=None,
        **kwargs,
        ):
        """ Show user info. """
        view_public_acl = False
        if self.verify_acl("view_public"):
            view_public_acl = True
        view_acl = False
        if self.verify_acl("view"):
            view_acl = True
        edit_acl = False
        if self.verify_acl("edit"):
            edit_acl = True
        if not view_public_acl:
           if not view_acl:
                if not edit_acl:
                    msg = denied_msg(self, ["view_public", "view", "edit"])
                    return callback.error(msg, exception=PermissionDenied)

        if token_name:
            token = self.token(token_name)
            if not token:
                msg = _("Unknown token: {token_name}")
                msg = msg.format(token_name=token_name)
                return callback.error(msg)
            token_lines = token.show()
            return callback.ok(token_lines)

        from otpme.lib import cli

        lines = []
        lines.append("User info:\n")
        oid_string = f"\tOID:\t\t\t{self.oid.full_oid}\n"
        lines.append(oid_string)
        uuid_string = f"\tUUID:\t\t\t{self.uuid}\n"
        lines.append(uuid_string)
        if not self.enabled:
            lines.append("\tstatus:\t\t\tDisabled\n")
        else:
            lines.append("\tstatus:\t\t\tActive\n")

        if self.verify_acl("view:auto_disable") \
        or self.verify_acl("edit:auto_disable"):
            if self.auto_disable_time == 0:
                auto_disable = "\tauto-disable:\t\tdisabled\n"
            else:
                auto_disable = f"\tauto-disable:\t\t{self.auto_disable_time}\n"
            lines.append(auto_disable)
            unused_disable = f"\tunused-disable:\t\t{self.unused_disable}\n"
            lines.append(unused_disable)
        else:
            auto_disable = "\tauto-disable:\t\t-\n"
            lines.append(auto_disable)
            unused_disable = "\tunused-disable:\t\t-\n"
            lines.append(unused_disable)

        lines.append(f"\trealm:\t\t\t{self.realm}\n")
        lines.append(f"\tsite:\t\t\t{self.site}\n")
        if self.unit:
            lines.append(f"\tunit:\t\t\t{self.unit}\n")
        else:
            lines.append("\tunit:\t\t\t\n")

        if self.group:
            lines.append(f"\tgroup:\t\t\t{self.group}\n")
        else:
            lines.append("\tgroup:\t\t\t\n")

        # The software bundles that name the user, see swbundle.py.
        if view_acl or edit_acl:
            from otpme.lib.classes.swbundle import get_member_bundle_names
            sw_bundles = ", ".join(get_member_bundle_names("user", self.uuid))
            lines.append(f"\tsw-bundles:\t\t{sw_bundles}\n")
        else:
            lines.append("\tsw-bundles:\t\t-\n")

        if self.verify_acl("view:auto_mount") or edit_acl:
            auto_mount = "Disabled"
            if self.auto_mount:
                auto_mount = "Enabled"
            lines.append(f"\tauto-mount:\t\t{auto_mount}\n")
        else:
            lines.append("\tauto-mount:\t\t-\n")

        if view_acl or edit_acl:
            sign_changes = "Disabled"
            if self.get_config_parameter("sign_changes", recursive=False):
                sign_changes = "Enabled"
            lines.append(f"\tsign-changes:\t\t{sign_changes}\n")
        else:
            lines.append("\tsign-changes:\t\t-\n")

        if view_acl or edit_acl:
            lines.append(f"\tkey-mode:\t\t{self.key_mode}\n")
        else:
            lines.append("\tkey-mode:\t\t-\n")

        if self.verify_acl("view:key_cache_time") or edit_acl:
            if self.key_cache_time == 0:
                key_cache_time = "unlimited"
            else:
                key_cache_time = units.int2time(self.key_cache_time,
                                                time_unit="s")[0]
            lines.append(f"\tkey-cache-time:\t\t{key_cache_time}\n")
        else:
            lines.append("\tkey-cache-time:\t\t-\n")

        if self.verify_acl("view:key_caching") or edit_acl:
            # Where the key mode says nothing, key caching cannot do
            # anything either (see enable_key_caching()), so it says
            # that instead of "Disabled".
            if self.key_mode != "client":
                key_caching = "N/A"
            elif self.cache_private_key:
                key_caching = "Enabled"
            else:
                key_caching = "Disabled"
            lines.append(f"\tkey-caching:\t\t{key_caching}\n")
        else:
            lines.append("\tkey-caching:\t\t-\n")

        if view_acl or edit_acl:
            sign_key = "N/A"
            if self.sign_public_key:
                sign_key = self.sign_key_type
            lines.append(f"\tsign-key:\t\t{sign_key}\n")
        else:
            lines.append("\tsign-key:\t\t-\n")

        if view_acl or edit_acl:
            encryption_key = "N/A"
            if self.encrypt_public_key:
                encryption_key = self.encrypt_key_type
            lines.append(f"\tencryption-key:\t\t{encryption_key}\n")
        else:
            lines.append("\tencryption-key:\t\t-\n")

        if view_acl or edit_acl:
            allow_disabled_login = "Disabled"
            if self.allow_disabled_login:
                allow_disabled_login = "Enabled"
            lines.append(f"\tallow-disabled-login:\t{allow_disabled_login}\n")
        else:
            lines.append("\tallow-disabled-login:\t-\n")

        if view_acl or edit_acl:
            if self.admin_access_available():
                if self.admin_access_enabled():
                    admin_access = "Enabled"
                else:
                    admin_access = "Disabled"
            else:
                admin_access = "N/A"
            lines.append(f"\tadmin-access:\t\t{admin_access}\n")
        else:
            lines.append("\tadmin-access:\t\t-\n")

        # The scripts are no secret: "view" shows them, not only
        # "view_all".
        if self.verify_acl("view:auth_script") \
        or self.verify_acl("enable:auth_script") \
        or self.verify_acl("disable:auth_script"):
            auth_script = "N/A"
            auth_script_status = "N/A"
            if self.auth_script:
                if self.auth_script_enabled:
                    auth_script_status = "Enabled"
                else:
                    auth_script_status = "Disabled"
                x = backend.get_object(object_type="script", uuid=self.auth_script)
                if x:
                    auth_script = x.rel_path
                    if self.auth_script_options:
                        auth_script_options = " ".join(self.auth_script_options)
                        auth_script = f"{auth_script} {auth_script_options}"
            lines.append(f"\tauth_script:\t\t{auth_script} ({auth_script_status})\n")
        else:
            lines.append("\tauth_script:\t\t-\n")

        if self.verify_acl("view:key_script"):
            key_script = "N/A"
            if self.key_script:
                x = backend.get_object(object_type="script", uuid=self.key_script)
                if x:
                    key_script = x.rel_path
                    if self.key_script_options:
                        key_script_options = " ".join(self.key_script_options)
                        key_script = f"{key_script} {key_script_options}"
            lines.append(f"\tkey_script:\t\t{key_script}\n")
        else:
            lines.append("\tkey_script:\t\t-\n")

        if self.verify_acl("view:agent_script"):
            agent_script = "N/A"
            if self.agent_script:
                x = backend.get_object(object_type="script", uuid=self.agent_script)
                if x:
                    agent_script = x.rel_path
                    if self.agent_script_options:
                        agent_script_options = " ".join(self.agent_script_options)
                        agent_script = f"{agent_script} {agent_script_options}"
            lines.append(f"\tagent_script:\t\t{agent_script}\n")
        else:
            lines.append("\tagent_script:\t\t-\n")

        if self.verify_acl("view:login_script") \
        or self.verify_acl("enable:login_script") \
        or self.verify_acl("disable:login_script"):
            login_script = "N/A"
            login_script_status = "N/A"
            if self.login_script:
                if self.login_script_enabled:
                    login_script_status = "Enabled"
                else:
                    login_script_status = "Disabled"
                x = backend.get_object(object_type="script", uuid=self.login_script)
                if x:
                    login_script = x.rel_path
                    if self.login_script_options:
                        login_script_options = " ".join(self.login_script_options)
                        login_script = f"{login_script} {login_script_options}"
            lines.append(f"\tlogin_script:\t\t{login_script} ({login_script_status})\n")
        else:
            lines.append("\tlogin_script:\t\t-\n")

        if self.acl_inheritance_enabled:
            lines.append("\tinherit_acls:\t\tEnabled\n")
        else:
            lines.append("\tinherit_acls:\t\tDisabled\n")

        language = "en"
        if self.language:
            language = self.language
        lines.append(f"\tlanguage:\t\t{language}\n")
        lines.append(f"\tlanguage_set:\t\t{self.language_set}\n")

        description = ""
        if self.description:
            description = self.description
        lines.append(f"\tdescription:\t\t{description}\n")

        create_time = self.create_time
        create_time = datetime.datetime.fromtimestamp(create_time)
        create_time = create_time.strftime('%d.%m.%Y %H:%M:%S')
        lines.append(f"\tcreated:\t\t{create_time}\n")

        last_modified = self.last_modified
        last_modified = datetime.datetime.fromtimestamp(last_modified)
        last_modified = last_modified.strftime('%d.%m.%Y %H:%M:%S')
        lines.append(f"\tmodified:\t\t{last_modified}\n")

        modifier = None
        if self.last_modified_by:
            if stuff.is_uuid(self.last_modified_by):
                modifier = backend.get_object(uuid=self.last_modified_by)
                if not modifier:
                    modifier = self.last_modified_by_cache
        if not modifier:
            modifier = self.last_modified_by
        lines.append(f"\tmodified_by:\t\t{modifier}\n")

        if self.last_used == 0:
            last_used = "Never"
        else:
            last_used = self.get_last_used_time(return_type="date")
            last_used = last_used.strftime('%d.%m.%Y %H:%M:%S')
        lines.append(f"\tlast_used:\t\t{last_used}\n")

        lines.append(f"\tchecksum:\t\t{self.checksum}\n")
        lines.append(f"\tsync_checksum:\t\t{self.sync_checksum}\n")
        origin = backend.get_object(uuid=self.origin)
        if not origin:
            origin = self.origin_cache
        lines.append(f"\torigin:\t\t\t{origin}\n")
        creator = None
        if self.creator:
            creator = backend.get_object(uuid=self.creator)
        if not creator:
            creator = self.creator_cache
        lines.append(f"\tcreator:\t\t{creator}\n")

        lines.append("\n")
        lines.append("User tokens:\n")

        # As "otpme-token show <user>/*": the ACLs of each token decide
        # what is shown of it. verify_acls=False fetched none, and showed
        # everybody but an admin "-" in every column.
        token_lines = []
        search_regex = f"{self.name}/*"
        show_tokens = cli.show_getter("token")
        token_list = show_tokens(realm=self.realm,
                                site=self.site,
                                show_all=True,
                                search_regex=search_regex,
                                id_attr="name")
        for l in token_list.split("\n"):
            token_lines.append(" " * 8 + l)

        output = ""
        for line in lines:
            output += str(line)

        output += "\n".join(token_lines)

        return callback.ok(output, return_value=True)

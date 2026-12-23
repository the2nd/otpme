# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import time
import magic
import base64
from datetime import datetime
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from typing import List
from typing import Union

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

import otpme
from otpme.lib import oid
from otpme.lib import cli
from otpme.lib import net
from otpme.lib import stuff
from otpme.lib import cache
from otpme.lib import trash
from otpme.lib import config
from otpme.lib import backend
from otpme.lib import sso_terms
from otpme.lib import maintenance
from otpme.lib import info_purposes
from otpme.lib import worker_pool
from otpme.lib import multiprocessing
from otpme.lib.audit import audit_log
from otpme.lib.audit import emit_audit
from otpme.lib.classes.node import Node
from otpme.lib.classes.user import User
from otpme.lib.classes.group import Group
from otpme.lib.locking import object_lock
from otpme.lib.otpme_acl import check_acls
from otpme.lib.otpme_acl import denied_msg
from otpme.lib.encoding.base import encode
from otpme.lib.register import register_module
from otpme.lib.job.callback import JobCallback
from otpme.lib.typing import match_class_typing
from otpme.lib.changelog import object_changelog
from otpme.lib.pki.utils import check_ssl_cert_key
from otpme.lib.classes.otpme_object import OTPmeObject
from otpme.lib.protocols.utils import register_commands
from otpme.lib.policy.idrange.idrange import IdrangePolicy
from otpme.lib.daemon.clusterd import cluster_radius_reload
from otpme.lib.compression.base import get_uncompressed_size
from otpme.lib.policy.idrange.idrange  import BASE_POLICY_NAME
from otpme.lib.classes.otpme_object import DEFAULT_PURPOSE
from otpme.lib.classes.otpme_object import DEFAULT_INFO_LANGUAGE
from otpme.lib.classes.otpme_object import run_pre_post_add_policies
from otpme.lib.classes.otpme_object import name_len_setter
from otpme.lib.classes.otpme_object import uuid_orphans
from otpme.lib.classes.otpme_object import trust_orphans
from otpme.lib.classes.otpme_object import write_acl_types
from otpme.lib.classes.otpme_object import sync_safe_acls
from otpme.lib.classes.otpme_object import \
    get_acls as _get_acls
from otpme.lib.classes.otpme_object import \
    get_value_acls as _get_value_acls
from otpme.lib.classes.otpme_object import \
    get_default_acls as _get_default_acls
from otpme.lib.classes.otpme_object import \
    get_recursive_default_acls as _get_recursive_default_acls

from otpme.lib.exceptions import *

logger = config.logger

default_callback = config.get_callback()

DUMP_SCRIPTS = ['key_script.sh', 'agent_script.sh', 'login_script.sh']

# The migrations of "otpme-site upgrade": what has to happen once to a
# site an older version set up. As (number, the OTPme version that
# brought it, the Site method that does it), in order; a new one goes
# at the end, with the next number. The site keeps the number of the
# last one that ran (upgrade_level), and a new site starts at the last
# one: it is set up as the code says already. See run_site_upgrades().
SITE_UPGRADES = [
                (1, "0.3.0a287", "upgrade_realm_user_acls"),
                (2, "0.3.0a287", "upgrade_dead_acls"),
                (3, "0.3.0a288", "upgrade_device_read_oids"),
                (4, "0.3.0a288", "upgrade_realm_index"),
                (5, "0.3.0a288", "upgrade_realm_view_acls"),
                (6, "0.3.0a288", "upgrade_passuser_aclgroup"),
                (7, "0.3.0a288", "upgrade_base_aclgroup_names"),
                (8, "0.3.0a288", "upgrade_aclgroup_inherits"),
                (9, "0.3.0a289", "upgrade_sso_terms"),
                (10, "0.3.0a293", "upgrade_swbundle_unit"),
                (11, "0.3.0a293", "upgrade_ldap_timestamps"),
                (12, "0.3.0a293", "upgrade_modify_timestamp_index"),
                (13, "0.3.0a295", "upgrade_script_dump_acls"),
                (14, "0.3.0a295", "upgrade_base_aclgroup_entries"),
                (15, "0.3.0a295", "upgrade_disabled_role_members"),
                (16, "0.3.0a295", "upgrade_ldif_whitelist"),
                (17, "0.3.0a295", "upgrade_ldif_attribute_acls"),
                (18, "0.3.0a296", "upgrade_token_test_acl"),
                (19, "0.3.0a296", "upgrade_push_token_change_text"),
                (20, "0.3.0a299", "upgrade_sync_users_acls"),
                (21, "0.3.0a299", "upgrade_rest_cert"),
                ]

def get_upgrade_level_string(upgrade_level):
    """ The upgrade level of a site with the version that brought it,
    e.g. "2 (0.3.0a287)". """
    if not upgrade_level:
        return "0"
    for number, version, _method in SITE_UPGRADES:
        if number == upgrade_level:
            return f"{number} ({version})"
    return str(upgrade_level)

class UpgradeProgress(object):
    """ Signs of life of an upgrade that walks all objects of a site.

    A job that sends nothing for job_timeout seconds (60) is taken for
    hung and stopped. Upgrade 11 wrote every object one by one without a
    word and was stopped half way on a big site ("Job 'site upgrade
    koblenz' timed out."). tick() after each object sends a keepalive
    every KEEPALIVE seconds, and says how far it got every SAY seconds.
    """
    KEEPALIVE = 5
    SAY = 30

    def __init__(self, total, callback):
        self.total = total
        self.callback = callback
        self.done = 0
        now = time.time()
        self.last_keepalive = now
        self.last_said = now

    def tick(self):
        self.done += 1
        now = time.time()
        if now - self.last_said >= self.SAY:
            msg = _("Objects done: {done} of {total}")
            msg = msg.format(done=self.done, total=self.total)
            self.callback.send(msg)
            self.last_said = now
            self.last_keepalive = now
            return
        if now - self.last_keepalive >= self.KEEPALIVE:
            self.callback.keepalive()
            self.last_keepalive = now

# The logo of the SSO portal: what it may be, and how big. It is part of
# the site object, which every node and host of the realm syncs, so it
# has to stay small.
SSO_LOGO_TYPES = ['image/png', 'image/jpeg']
SSO_LOGO_MAX_SIZE = 512 * 1024

# The shortest cluster key "otpme-site cluster_key" takes. An OTP of
# the key goes over the wire, and a short key could be guessed from it
# offline. The key we make has 64.
MIN_CLUSTER_KEY_LEN = 32

# How long a retired OIDC signing key stays published, in seconds. The
# default of the config parameter oidc_retired_max_age, and what a site
# that does not have the parameter yet falls back to.
OIDC_RETIRED_MAX_AGE = 7200

# The algorithm an OIDC signing key signs with when none is named.
OIDC_DEFAULT_ALGS = {
                    'RSA'       : "RS256",
                    'P-256'     : "ES256",
                    'P-384'     : "ES384",
                    'P-521'     : "ES512",
                    'OKP'       : "EdDSA",
                    }

# What the profile page of the portal shows by default, in this order:
# name first, then how to reach the user, then where and since when.
SSO_PROFILE_ATTRIBUTES = [
                        'uid',
                        'givenName',
                        'sn',
                        'mail',
                        'telephoneNumber',
                        'mobile',
                        'title',
                        'o',
                        'ou',
                        'departmentNumber',
                        'l',
                        'createTimestamp',
                        'modifyTimestamp',
                        ]

read_acls = []
write_acls = []

read_value_acls = {
                    "view"      : [
                                # Plural, because what they show is a
                                # list. The one that names a single
                                # thing keeps the singular, so it is
                                # "view:trusts" but "add:trust".
                                "trusts",
                                "address",
                                "auth_fqdn",
                                "mgmt_fqdn",
                                "mgmt_cert",
                                "mgmt_key",
                                "rest_fqdn",
                                "rest_cert",
                                "rest_key",
                                "sso_fqdn",
                                "sso_cert",
                                "sso_key",
                                "sso_hosts",
                                # No "site_cert": the site certificate
                                # is the certificate of the site,
                                # shown with view:cert.
                                "radius_cert",
                                "radius_key",
                                "radius_ca_cert",
                                "oidc",
                                "oidc_keys",
                                "oidc_pairwise_secret",
                                "tiqr_secret",
                                "auth",
                                "sync",
                                "ca",
                                "cert",
                                # The private key: get_cert_key()
                                # (dump_key) and show ask for
                                # view_all:key.
                                "key",
                                "admin_role",
                                "user_role",
                                "admin_token",
                                "sso_secret",
                                "sso_csrf_secret",
                                "cluster_key",
                                "fido2_ca_cert",
                                "maintenance",
                                ],
            "dump"      : [
                                "sso_logo",
                                ],
        }

write_value_acls = {
                    "add"       : [
                                "unit",
                                "trust",
                                "sso_host",
                                "fido2_ca_cert",
                                "sso_logo",
                                ],
                    "delete"    : [
                                "unit",
                                "trust",
                                "fido2_ca_cert",
                                "sso_logo",
                                ],
                    # An SSO host is taken off the site again, the host
                    # itself stays, so "remove" and not "delete".
                    "remove"    : [
                                "sso_host",
                                ],
                    # No syslog and audit_log: they are set in the config
                    # file since e94f4d7d, nothing asks for these ACLs.
                    "enable"    : [
                                "auth",
                                "sync",
                                "oidc",
                                "maintenance",
                                ],
                    "disable"   : [
                                "auth",
                                "sync",
                                "oidc",
                                "maintenance",
                                ],
                    "set"       : [
                                "config",
                                ],
                    "edit"      : [
                                "address",
                                "auth_fqdn",
                                "mgmt_fqdn",
                                "rest_fqdn",
                                "rest_cert",
                                "rest_key",
                                "sso_fqdn",
                                "site_cert",
                                "radius_cert",
                                "radius_key",
                                "radius_ca_cert",
                                "sso_cert",
                                "sso_key",
                                "sso_secret",
                                "sso_csrf_secret",
                                "oidc_pairwise_secret",
                                "tiqr_secret",
                                "cluster_key",
                                ],
                    "renew"     : [
                                "cert",
                                "oidc_key",
                                ],
                    "revoke"    : [
                                "cert",
                                "oidc_key",
                                ],
}

default_acls = [
                    "all",
                    "rename",
                    "edit",
                    "add",
                    "remove",
                    "delete",
                    "enable",
                    "disable",
                    "view_all",
                    "view",
                    "export",
                ]

recursive_default_acls = [
                    "all",
                    "rename",
                    "edit",
                    "add",
                    "remove",
                    "delete",
                    "enable",
                    "disable",
                    "view_all",
                    "view_public",
                    "view",
                    "export",
                ]

commands = {
    'add'   : {
            'default'    : {
                'missing'    : {
                    'method'            : 'add',
                    'args'              : ['node_name', 'site_fqdn'],
                    'oargs'             : [
                                            'site_address',
                                            'dictionaries',
                                            'id_ranges',
                                            'ca_country',
                                            'ca_state',
                                            'ca_locality',
                                            'ca_organization',
                                            'ca_ou',
                                            'ca_email',
                                            'ca_key_len',
                                            'ca_valid',
                                            'site_key_len',
                                            'site_valid',
                                            'trusted_sites',
                                            ],
                    'job_type'          : 'process',
                    },
                'exists'    : {
                    'method'            : 'add',
                    'args'              : ['node_name', 'site_fqdn'],
                    'oargs'             : [
                                            'site_address',
                                            'dictionaries',
                                            'id_ranges',
                                            'ca_country',
                                            'ca_state',
                                            'ca_locality',
                                            'ca_organization',
                                            'ca_ou',
                                            'ca_email',
                                            'ca_key_len',
                                            'ca_valid',
                                            'site_key_len',
                                            'site_valid',
                                            'trusted_sites',
                                        ],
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
    'auto_disable'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_auto_disable',
                    'args'              : ['auto_disable'],
                    'job_type'          : 'process',
                    },
                },
            },
    'show'   : {
            'default'    : {
                'missing'    : {
                    'method'            : cli.show_getter("site"),
                    'args'              : ['realm'],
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
                                        ],
                    'job_type'          : 'thread',
                    },
                'exists'    : {
                    'method'            : 'show',
                    'job_type'          : 'thread',
                    },
                },
            },
    'list'   : {
            'default'    : {
                'missing'    : {
                    'method'            : cli.list_getter("site"),
                    'oargs'              : [
                                        'reverse',
                                        'show_all',
                                        'attribute',
                                        'search_regex',
                                        'sort_by',
                                        ],
                    'job_type'          : None,
                    },
                'exists'    : {
                    'method'            : cli.list_getter("site"),
                    'oargs'              : [
                                        'reverse',
                                        'show_all',
                                        'attribute',
                                        'search_regex',
                                        'sort_by',
                                        ],
                    'job_type'          : None,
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
    'del'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'delete',
                    'oargs'             : ['add_to_trash'],
                    'job_type'          : 'process',
                    },
                },
            },
    'enable'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable',
                    'job_type'          : 'process',
                    },
                },
            },
    'disable'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable',
                    'job_type'          : 'process',
                    },
                },
            },
    'list_policies'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_policies',
                    'job_type'          : 'process',
                    'oargs'             : ['return_type', 'policy_types'],
                    'dargs'             : {'return_type':'name', 'ignore_hooks':True},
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
                    'oargs'             : ['value'],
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
                    'oargs'             : ['owner_type', 'owner_name', 'acls', 'recursive_acls', 'apply_default_acls', 'object_types', 'procs'],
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
                    # "oargs", not "pargs": nothing reads the latter, it
                    # was the only one in the tree, so "otpme-site
                    # del_acl -r" quietly deleted the ACL off the site
                    # and walked nothing.
                    'oargs'              : ['recursive_acls', 'apply_default_acls', 'object_types', 'procs'],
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
    'address'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_address',
                    'args'              : ['address'],
                    'job_type'          : 'process',
                    },
                },
            },
    'auth_fqdn'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_auth_fqdn',
                    'args'              : ['fqdn'],
                    'job_type'          : 'process',
                    },
                },
            },
    'mgmt_fqdn'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_mgmt_fqdn',
                    'args'              : ['fqdn'],
                    'job_type'          : 'process',
                    },
                },
            },
    'sso_fqdn'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_sso_fqdn',
                    'args'              : ['fqdn'],
                    'job_type'          : 'process',
                    },
                },
            },
    'rest_fqdn'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_rest_fqdn',
                    'args'              : ['fqdn'],
                    'job_type'          : 'process',
                    },
                },
            },
    'rest_cert'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_rest_cert',
                    'oargs'              : ['rest_cert', 'rest_key'],
                    'job_type'          : 'process',
                    },
                },
            },
    'rest_key'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_rest_key',
                    'oargs'              : ['rest_key'],
                    'job_type'          : 'process',
                    },
                },
            },
    'dump_cert'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_cert',
                    'job_type'          : 'process',
                    },
                },
            },
    'dump_key'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_cert_key',
                    'oargs'              : ['passphrase'],
                    'job_type'          : 'process',
                    },
                },
            },
    'description'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_description',
                    'oargs'             : ['description'],
                    'job_type'          : 'thread',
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
    'export'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'export_config',
                    'oargs'             : ['password'],
                    'job_type'          : 'process',
                    },
                },
            },
    'dump_ca_chain'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_ca_chain',
                    'job_type'          : 'process',
                    },
                },
            },
    'dump_ca_data'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_ca_data',
                    'job_type'          : 'process',
                    },
                },
            },
    'update_ca_data'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'update_ca_data',
                    'job_type'          : 'process',
                    },
                },
            },
    'renew_cert'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'renew_cert',
                    'oargs'             : ['valid', 'key_len', 'new_key'],
                    'job_type'          : 'process',
                    },
                },
            },
    'site_cert'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_site_cert',
                    'args'              : ['site_cert'],
                    'job_type'          : 'process',
                    },
                },
            },
    'radius_cert'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_radius_cert',
                    'oargs'              : ['radius_cert', 'radius_key', 'radius_ca_cert'],
                    'job_type'          : 'process',
                    },
                },
            },
    'radius_key'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_radius_key',
                    'oargs'              : ['radius_key'],
                    'job_type'          : 'process',
                    },
                },
            },
    'radius_ca_cert'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_radius_ca_cert',
                    'oargs'              : ['radius_ca_cert'],
                    'job_type'          : 'process',
                    },
                },
            },
    'sso_cert'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_sso_cert',
                    'oargs'              : ['sso_cert', 'sso_key'],
                    'job_type'          : 'process',
                    },
                },
            },
    'sso_key'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_sso_key',
                    'oargs'              : ['sso_key'],
                    'job_type'          : 'process',
                    },
                },
            },
    'sso_secret'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_sso_secret',
                    'args'              : ['secret'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'sso_csrf_secret'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_sso_csrf_secret',
                    'args'              : ['secret'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'oidc_pairwise_secret'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_oidc_pairwise_secret',
                    # No 'force' here: mgmt1.get_method_args() passes it
                    # to every method as a global arg and skips it in the
                    # oargs loop, so listing it does nothing.
                    'oargs'             : ['secret'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'tiqr_secret'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_tiqr_secret',
                    'oargs'             : ['secret'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'cluster_key'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_cluster_key',
                    'args'              : ['cluster_key'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'add_fido2_ca_cert'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_fido2_ca_cert',
                    'args'              : ['ca_cert'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'del_fido2_ca_cert'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'del_fido2_ca_cert',
                    'args'              : ['subject'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'list_fido2_ca_certs'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_fido2_ca_certs',
                    'job_type'          : 'thread',
                    },
                },
            },
    'add_trust'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_trust',
                    'args'              : ['site_name'],
                    'job_type'          : 'process',
                    },
                },
            },
    'del_trust'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'del_trust',
                    'args'              : ['site_name'],
                    'job_type'          : 'process',
                    },
                },
            },
    'sso_logo'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_sso_logo',
                    'args'              : ['image_data'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'dump_sso_logo'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'dump_sso_logo',
                    'job_type'          : 'thread',
                    },
                },
            },
    'del_sso_logo'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'del_sso_logo',
                    'job_type'          : 'thread',
                    },
                },
            },
    'add_sso_host'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_sso_host',
                    'args'              : ['host_name'],
                    'job_type'          : 'process',
                    },
                },
            },
    'remove_sso_host'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_sso_host',
                    'args'              : ['host_name'],
                    'job_type'          : 'process',
                    },
                },
            },
    'enable_auth'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_auth',
                    'job_type'          : 'process',
                    },
                },
            },
    'disable_auth'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_auth',
                    'job_type'          : 'process',
                    },
                },
            },
    'enable_sync'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_sync',
                    'job_type'          : 'process',
                    },
                },
            },
    'disable_sync'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_sync',
                    'job_type'          : 'process',
                    },
                },
            },
    'enable_oidc'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_oidc',
                    'job_type'          : 'process',
                    },
                },
            },
    'disable_oidc'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_oidc',
                    'job_type'          : 'process',
                    },
                },
            },
    'renew_oidc_key'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'gen_oidc_key',
                    'oargs'             : ['key_type', 'kty', 'size', 'alg'],
                    'job_type'          : 'process',
                    },
                },
            },
    'revoke_oidc_key'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'revoke_oidc_key',
                    'args'              : ['kid'],
                    'job_type'          : 'process',
                    },
                },
            },
    'show_oidc_keys'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'show_oidc_keys',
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
    'sign_password_members'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'sign_password_members',
                    'job_type'          : 'process',
                    },
                },
            },
    'unsign_password_members'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'unsign_password_members',
                    'oargs'             : ['signer'],
                    'job_type'          : 'process',
                    },
                },
            },
    'show_password_members'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'show_password_members',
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
    'upgrade'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'upgrade',
                    'oargs'             : ['all_objects', 'procs'],
                    'job_type'          : 'process',
                    },
                },
            },
    'maintenance'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'set_maintenance',
                    'oargs'             : ['state'],
                    'job_type'          : 'process',
                    },
                },
            },
    }

def get_site_admin_blacklist():
    """ UUIDs of the objects our site keeps out of reach of its admins.

    Read from the site handling the request, not from the one owning the
    object: whom a foreign site trusts with its own objects is its
    business, and asking it here would let it widen our rules as easily
    as narrow them.
    """
    if not config.site_uuid:
        return []
    site = backend.get_object(uuid=config.site_uuid)
    if not site:
        return []
    # Unresolved: what is stored are the UUIDs, and those are what the
    # caller compares against. The getter would hand out OIDs.
    blacklist = site.get_config_parameter("site_admin_blacklist",
                                        apply_getter=False)
    if not blacklist:
        return []
    return blacklist

def get_acls(**kwargs):
    return _get_acls(read_acls, write_acls, **kwargs)

def get_value_acls(split=False, **kwargs):
    from otpme.lib.extensions import utils
    result = _get_value_acls(read_value_acls, write_value_acls, split=split, **kwargs)
    config_params = config.get_config_parameters("site")
    if split:
        read_acls = result[0]['view']
        add_acls = result[1]['add']
        edit_acls = result[1]['edit']
        set_acls = result[1]['set']
        del_acls = result[1]['delete']
    else:
        read_acls = result['view']
        add_acls = result['add']
        edit_acls = result['edit']
        set_acls = result['set']
        del_acls = result['delete']
    # A site holds everything of it and never deletes itself, see
    # Site.auto_delete_supported.
    read_acls.remove("auto_delete")
    edit_acls.remove("auto_delete")
    for x in config_params:
        acl = f"config:{x}"
        read_acls.append(acl)
        set_acls.append(acl)
    # Get extension value ACLs.
    value_acls = utils.get_value_acls("site")
    for a in value_acls:
        for acl in value_acls[a]:
            add_acls.append(acl)
            read_acls.append(acl)
            edit_acls.append(acl)
            del_acls.append(acl)
    return result

def get_default_acls(**kwargs):
    acls = _get_default_acls(default_acls, **kwargs)
    acls += config.get_default_acls("site")
    return acls

def get_recursive_default_acls(**kwargs):
    acls = _get_recursive_default_acls(recursive_default_acls, **kwargs)
    acls += config.get_recursive_default_acls("site")
    return acls

REGISTER_BEFORE = []
REGISTER_AFTER = [
                "otpme.lib.classes.realm",
                ]

SSO_CLIENT_NAME = "SSO"
SSO_ACCESSGROUP = "SSO"
SSO_USER_ROLE = "SSO_USER"

TEMPLATES_UNIT = "templates"

def register_ldap_object():
    """ Register LDAP object settings.

    A site carries an "ou=" entry of its own, so it shows up in LDAP
    like any other object. Registering it is also what makes
    backend.outdate_object() tell ldapd that one changed.
    """
    config.register_ldap_object(object_type="site",
                                scopes=['one', 'base', 'sub'])

def register():
    register_dn()
    register_oid()
    register_hooks()
    register_config()
    register_backend()
    register_sync_settings()
    register_ldap_object()
    register_templates_unit()
    register_commands("site", commands)
    register_module("otpme.lib.classes.data_objects.rsa_key")
    register_module("otpme.lib.classes.data_objects.cert")

def register_sync_settings():
    #config.register_cluster_sync(object_type="site")
    #config.register_object_sync(host_type="node", object_type="site")
    pass

def register_templates_unit():
    config.register_base_object("unit", TEMPLATES_UNIT, early=True)
    config.register_default_unit("template", TEMPLATES_UNIT)

def register_dn():
    """ Register DN attribute. """
    config.register_dn_attribute("site", "ou")

def register_config():
    """ Register config stuff. """
    site_types = ["site"]
    # Whether this site backs itself up, which only it acts on.
    config.register_index_attribute("backup_enabled", sync=[],
                                    object_types=site_types)
    # Searched by the management interface only. What a host needs of a
    # site -- the FQDN it connects to -- it reads off the object, not
    # out of the index (connections.get(), OTPmeHost.join()).
    site_sync = ["node:untrusted"]
    # A realm carries both as well and registers them for itself, see
    # realm.py.
    config.register_index_attribute("auth_enabled", sync=site_sync,
                                    object_types=site_types)
    config.register_index_attribute("sync_enabled", sync=site_sync,
                                    object_types=site_types)
    # The OTPme version the site was brought up to, for the table of
    # "otpme-site show" (see maintenance.py).
    config.register_index_attribute("otpme_version", sync=site_sync,
                                    object_types=site_types)
    config.register_index_attribute("auth_fqdn", sync=site_sync,
                                    object_types=site_types)
    config.register_index_attribute("mgmt_fqdn", sync=site_sync,
                                    object_types=site_types)
    config.register_index_attribute("sso_fqdn", sync=site_sync,
                                    object_types=site_types)
    config.register_index_attribute("rest_fqdn", sync=site_sync,
                                    object_types=site_types)
    config.register_index_attribute("sso_host", sync=site_sync,
                                    object_types=site_types)
    config.register_index_attribute("sub", sync=site_sync,
                                    object_types=site_types)
    config.register_index_attribute("trusted_site", sync=site_sync,
                                    object_types=site_types)
    config.register_index_attribute("oidc_enabled", sync=site_sync,
                                    object_types=site_types)
    # Where the site is reached. Everyone that talks to it needs it, so
    # it is part of every view. client.py registers the attribute for a
    # client of its own, which is read on the site that owns the client
    # and nowhere else.
    config.register_index_attribute("address", sync=True,
                                    object_types=site_types)
    config.register_config_var("default_site_validity", int, 5475)
    config.register_config_var("default_site_key_len", int, 3072)
    # Register SSO base client and accessgroup.
    config.register_config_var("sso_client_name", str, SSO_CLIENT_NAME)
    config.register_config_var("sso_access_group", str, SSO_ACCESSGROUP)
    config.register_base_object("accessgroup",  SSO_ACCESSGROUP)
    client_attrs = {'access_group':SSO_ACCESSGROUP}
    config.register_base_object(object_type="client",
                            name=config.sso_client_name,
                            attributes=client_attrs)
    config.register_config_var("sso_user_role", str, SSO_USER_ROLE)
    config.register_base_object("role", SSO_USER_ROLE)

    # Register max site name length.
    config.register_config_parameter(name="max_site_name_len",
                                    ctype=int,
                                    default_value=32,
                                    setter=name_len_setter,
                                    object_types=['site', 'unit'])
    # Object types our config parameter is valid for.
    object_types = [
                    'site',
                    'unit',
                    ]
    def private_key_genner(config_object=None, callback=JobCallback, **kwargs):
        from otpme.lib.encoding.base import encode
        key_len = config_object.get_config_parameter("private_key_backup_key_len")
        if key_len is None:
            key_len = 4096
        key_name = f"{config_object.type}-{config_object.name}-{config_object.uuid}"
        public_key = callback.gen_backup_rsa_key(key_name=key_name,
                                                key_len=key_len)
        public_key = encode(public_key, "base64")
        return public_key
    def public_key_setter(public_key=None, callback=JobCallback, **kwargs):
        from otpme.lib.encoding.base import decode
        from otpme.lib.encryption.rsa import RSAKey
        public_key = decode(public_key, "base64")
        try:
            RSAKey(key=public_key)
        except Exception as e:
            msg = _("Invalid public key.")
            raise ValueError(msg) from e
        return public_key
    # Public key used for encryption of user private keys.
    # PIV private keys are escrowed to this public key, so whoever picks it
    # can decrypt the backups of every token deployed below that object.
    config.register_config_parameter(name="private_key_backup_key",
                                    ctype=str,
                                    warn_if_exists=True,
                                    setter=public_key_setter,
                                    default_genner=private_key_genner,
                                    admin_only=True,
                                    object_types=object_types)

    def key_len_setter(key_len, callback=JobCallback, **kwargs):
        if key_len not in [2048, 3072, 4096]:
            msg = _("Invalid key length")
            raise ValueError(msg)
        return key_len
    # Private key backup key len.
    config.register_config_parameter(name="private_key_backup_key_len",
                                    ctype=int,
                                    setter=key_len_setter,
                                    default_value=4096,
                                    object_types=object_types)
    # Object types our config parameter is valid for.
    object_types = [
                    'site',
                    'unit',
                    'node',
                    'share',
                    ]
    config.register_config_parameter(name="backup_enabled",
                                    ctype=bool,
                                    object_types=object_types)
    # Exclude special files?
    config.register_config_parameter(name="backup_exclude_special",
                                    ctype=bool,
                                    object_types=object_types)
    # Backup server to use.
    def backup_server_setter(backup_server, callback=JobCallback, **kwargs):
        result = backend.search(object_types=['node', 'host'],
                                attribute="name",
                                value=backup_server,
                                return_type="instance")
        if not result:
            msg = _("Unknown backup server: {backup_server}")
            msg = msg.format(backup_server=backup_server)
            raise ValueError(msg)
        backup_server = result[0]
        return backup_server.uuid
    def backup_server_getter(uuid, callback=JobCallback, **kwargs):
        result = backend.search(object_types=['node', 'host'],
                                attribute="uuid",
                                value=uuid,
                                return_type="instance")
        if not result:
            msg = _("Unknown backup server: {uuid}")
            msg = msg.format(uuid=uuid)
            raise ValueError(msg)
        backup_server = result[0]
        return backup_server.fqdn
    config.register_config_parameter(name="backup_server",
                                    ctype=str,
                                    setter=backup_server_setter,
                                    getter=backup_server_getter,
                                    orphans=uuid_orphans,
                                    object_types=object_types)
    # The certificate the backup server has to show, see
    # otpme-backup get_server_fp. Without it no backup of a node or
    # share runs.
    def backup_host_fp_setter(backup_host_fp, callback=JobCallback, **kwargs):
        from otpme.lib.classes.backup import normalize_server_fp
        try:
            return normalize_server_fp(backup_host_fp)
        except OTPmeException as e:
            raise ValueError(str(e)) from e
    config.register_config_parameter(name="backup_host_fp",
                                    ctype=str,
                                    setter=backup_host_fp_setter,
                                    object_types=object_types)
    # Backup time.
    def backup_time_setter(backup_time, **kwargs):
        try:
            start_time = backup_time.split("-")[0]
            end_time = backup_time.split("-")[1]
        except Exception as err:
            msg = _("Invalid backup time.")
            raise ValueError(msg) from err
        try:
            datetime.strptime(start_time, "%H:%M")
        except ValueError as err:
            msg = _("Invalid time.")
            raise ValueError(msg) from err
        try:
            datetime.strptime(end_time, "%H:%M")
        except ValueError as err:
            msg = _("Invalid time.")
            raise ValueError(msg) from err
        return backup_time
    config.register_config_parameter(name="backup_time",
                                    ctype=str,
                                    setter=backup_time_setter,
                                    object_types=object_types)
    # Backup interval.
    def backup_interval_setter(backup_interval, **kwargs):
        from otpme.lib.humanize import units
        try:
            backup_interval = units.time2int(backup_interval, time_unit="s")
        except Exception as err:
            msg = _("Invalid backup interval.")
            raise ValueError(msg) from err
        return backup_interval
    def backup_interval_getter(backup_interval, **kwargs):
        from otpme.lib.humanize import units
        try:
            backup_interval = units.int2time(backup_interval, time_unit="s")[0]
        except Exception as err:
            msg = _("Invalid backup interval.")
            raise ValueError(msg) from err
        return backup_interval
    config.register_config_parameter(name="backup_interval",
                                    ctype=int,
                                    setter=backup_interval_setter,
                                    getter=backup_interval_getter,
                                    object_types=object_types)
    # How long to wait before trying a backup again that found the
    # repository in somebody else's hands (another backup, a restore, a
    # repack). Such a backup has not failed: the same attempt works once
    # the other one is done, see BackupDaemon.start_backup().
    def backup_retry_interval_setter(backup_retry_interval, **kwargs):
        from otpme.lib.humanize import units
        try:
            backup_retry_interval = units.time2int(backup_retry_interval,
                                                    time_unit="s")
        except Exception as err:
            msg = _("Invalid backup retry interval.")
            raise ValueError(msg) from err
        if backup_retry_interval < 1:
            msg = _("Backup retry interval must be at least one second.")
            raise ValueError(msg)
        return backup_retry_interval
    def backup_retry_interval_getter(backup_retry_interval, **kwargs):
        from otpme.lib.humanize import units
        try:
            backup_retry_interval = units.int2time(backup_retry_interval,
                                                    time_unit="s")[0]
        except Exception as err:
            msg = _("Invalid backup retry interval.")
            raise ValueError(msg) from err
        return backup_retry_interval
    config.register_config_parameter(name="backup_retry_interval",
                                    ctype=int,
                                    setter=backup_retry_interval_setter,
                                    getter=backup_retry_interval_getter,
                                    default_value=300,
                                    object_types=object_types)
    # How many times to try. The attempts end with the backup window in
    # any case, so this only bounds a window that stands wide open. Zero
    # turns the waiting off: a repository somebody else holds is then a
    # failed backup, which is what it used to be.
    def backup_retry_count_setter(backup_retry_count, **kwargs):
        if backup_retry_count < 0:
            msg = _("Backup retry count cannot be negative.")
            raise ValueError(msg)
        return backup_retry_count
    config.register_config_parameter(name="backup_retry_count",
                                    ctype=int,
                                    setter=backup_retry_count_setter,
                                    default_value=12,
                                    object_types=object_types)
    # Backup key used for encrypting backups.
    def backup_key_setter(backup_key, callback=default_callback, **kwargs):
        KEY_LEN = 64
        key_len = len(str(backup_key))
        if key_len != KEY_LEN:
            msg = _("Invalid AES key len: required {KEY_LEN}, got {key_len}")
            msg = msg.format(KEY_LEN=KEY_LEN, key_len=key_len)
            raise ValueError(msg)
        my_site = backend.get_object(object_type="site",
                                    uuid=config.site_uuid)
        try:
            backup_key = my_site._key.encrypt(cleartext=backup_key,
                                            algorithm="SHA256",
                                            cipher='PKCS1_OAEP')
        except Exception as e:
            msg = _("Failed to encrypt backup key: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from e
        backup_key = backup_key.hex()
        return backup_key
    def backup_key_getter(backup_key, callback=default_callback, **kwargs):
        backup_key = bytes.fromhex(backup_key)
        my_site = backend.get_object(object_type="site",
                                    uuid=config.site_uuid)
        if not my_site._key:
            return "<hidden>"
        try:
            backup_key = my_site._key.decrypt(ciphertext=backup_key,
                                            algorithm="SHA256",
                                            cipher='PKCS1_OAEP')
        except Exception as e:
            msg = _("Failed to decrypt backup key: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from e
        backup_key = backup_key.decode()
        return backup_key
    def backup_key_default_genner(**kwargs):
        key = os.urandom(32)
        key = key.hex()
        return key
    config.register_config_parameter(name="backup_key",
                                    ctype=str,
                                    warn_if_exists=True,
                                    setter=backup_key_setter,
                                    getter=backup_key_getter,
                                    default_genner=backup_key_default_genner,
                                    sensitive=True,
                                    object_types=object_types)
    # Backup repo password used for authentication to backup server.
    def backup_pass_setter(backup_pass, callback=default_callback, **kwargs):
        my_site = backend.get_object(object_type="site",
                                    uuid=config.site_uuid)
        try:
            backup_pass = my_site._key.encrypt(cleartext=backup_pass,
                                            algorithm="SHA256",
                                            cipher='PKCS1_OAEP')
        except Exception as e:
            msg = _("Failed to encrypt backup repo password: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from e
        backup_pass = backup_pass.hex()
        return backup_pass
    def backup_pass_getter(backup_pass, callback=default_callback, **kwargs):
        backup_pass = bytes.fromhex(backup_pass)
        my_site = backend.get_object(object_type="site",
                                    uuid=config.site_uuid)
        if not my_site._key:
            return "<hidden>"
        try:
            backup_pass = my_site._key.decrypt(ciphertext=backup_pass,
                                            algorithm="SHA256",
                                            cipher='PKCS1_OAEP')
        except Exception as e:
            msg = _("Failed to decrypt backup repo password: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from e
        backup_pass = backup_pass.decode()
        return backup_pass
    config.register_config_parameter(name="backup_repo_password",
                                    ctype=str,
                                    setter=backup_pass_setter,
                                    getter=backup_pass_getter,
                                    warn_if_exists=True,
                                    sensitive=True,
                                    object_types=object_types)
    # Backup report settings.
    config.register_config_parameter(name="backup_report_enabled",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=object_types)
    def backup_report_mode_setter(mode, callback=JobCallback, **kwargs):
        # summary: one report for all backups of this host instead of one
        # report per backup object.
        valid_backup_report_modes = ['all', 'error', 'success', 'summary']
        if mode not in valid_backup_report_modes:
            msg = _("Invalid backup report mode: {mode}: Must be {modes}")
            msg = msg.format(mode=mode, modes=valid_backup_report_modes)
            raise TypeError(msg)
        return mode
    config.register_config_parameter(name="backup_report_mode",
                                    ctype=str,
                                    default_value="all",
                                    setter=backup_report_mode_setter,
                                    object_types=object_types)
    # Feature-scoped envelope addresses. Server/port/auth live on the
    # shared smtp_relay_* parameters below and are used by every
    # notification path (backup reports, password reset, ...).
    config.register_config_parameter(name="backup_report_mail_from",
                                    ctype=str,
                                    object_types=object_types)
    config.register_config_parameter(name="backup_report_mail_to",
                                    ctype=str,
                                    object_types=object_types)
    # From: address for SSO-token recovery mails. Read from the user
    # (user -> unit -> site), so it gets its own object types instead of
    # the ones of the backup parameters above -- on a node or a share
    # nothing would ever read it.
    # No default -- mails are only sent when the admin has explicitly
    # configured a sender, otherwise recovery is silently disabled.
    config.register_config_parameter(name="sso_recovery_mail_from",
                                    ctype=str,
                                    object_types=[
                                                'site',
                                                'unit',
                                                'user',
                                                ])

    # Shared outbound SMTP relay used by every OTPme notification feature
    # (backup reports, password reset, future alerts). Feature-specific
    # envelope addresses live next to the feature (e.g. backup_report_mail_from).
    #
    # admin_only, all of them: who can set the server on a unit gets the
    # mails of its users, with recovery links and OTPs in them, and the
    # password of the relay, which comes from the site.
    config.register_config_parameter(name="smtp_relay_server",
                                    ctype=str,
                                    default_value="127.0.0.1",
                                    admin_only=True,
                                    object_types=object_types)
    config.register_config_parameter(name="smtp_relay_port",
                                    ctype=int,
                                    default_value=25,
                                    admin_only=True,
                                    object_types=object_types)
    config.register_config_parameter(name="smtp_relay_starttls",
                                    ctype=bool,
                                    default_value=False,
                                    admin_only=True,
                                    object_types=object_types)
    config.register_config_parameter(name="smtp_relay_auth",
                                    ctype=bool,
                                    default_value=False,
                                    admin_only=True,
                                    object_types=object_types)
    config.register_config_parameter(name="smtp_relay_username",
                                    ctype=str,
                                    admin_only=True,
                                    object_types=object_types)
    def smtp_relay_pass_setter(smtp_pass, callback=default_callback, **kwargs):
        my_site = backend.get_object(object_type="site",
                                    uuid=config.site_uuid)
        try:
            smtp_pass = my_site._key.encrypt(cleartext=smtp_pass,
                                            algorithm="SHA256",
                                            cipher='PKCS1_OAEP')
        except Exception as e:
            msg = _("Failed to encrypt SMTP relay password: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from e
        smtp_pass = smtp_pass.hex()
        return smtp_pass
    def smtp_relay_pass_getter(smtp_pass, callback=default_callback, **kwargs):
        smtp_pass = bytes.fromhex(smtp_pass)
        my_site = backend.get_object(object_type="site",
                                    uuid=config.site_uuid)
        if not my_site._key:
            return "<hidden>"
        try:
            smtp_pass = my_site._key.decrypt(ciphertext=smtp_pass,
                                            algorithm="SHA256",
                                            cipher='PKCS1_OAEP')
        except Exception as e:
            msg = _("Failed to decrypt SMTP relay password: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from e
        smtp_pass = smtp_pass.decode()
        return smtp_pass
    config.register_config_parameter(name="smtp_relay_password",
                                    ctype=str,
                                    getter=smtp_relay_pass_getter,
                                    setter=smtp_relay_pass_setter,
                                    sensitive=True,
                                    admin_only=True,
                                    object_types=object_types)
    # Object types our config parameter is valid for.
    object_types = [
                    'node',
                    'share',
                    ]
    def backup_mode_setter(mode, **kwargs):
        if mode not in ['pack', 'tree']:
            msg = _("Invalid backup mode.")
            raise OTPmeException(msg)
        return mode
    # Backup mode.
    config.register_config_parameter(name="backup_mode",
                                    ctype=str,
                                    warn_if_exists=True,
                                    setter=backup_mode_setter,
                                    object_types=object_types)
    # Backup excludes.
    def excludes_setter(excludes, **kwargs):
        if isinstance(excludes, str):
            excludes = excludes.split(",")
        return excludes
    config.register_config_parameter(name="backup_excludes",
                                    ctype=list,
                                    warn_if_exists=True,
                                    setter=excludes_setter,
                                    object_types=object_types)
    def includes_setter(includes, **kwargs):
        if isinstance(includes, str):
            includes = includes.split(",")
        return includes
    # Backup includes.
    config.register_config_parameter(name="backup_includes",
                                    ctype=list,
                                    warn_if_exists=True,
                                    setter=includes_setter,
                                    object_types=object_types)
    # Object types our config parameters are valid for.
    object_types = [
                    'site',
                    'unit',
                    'user',
                    'token',
                    ]
    def hash_type_setter(hash_type, **kwargs):
        if hash_type not in config.get_hash_types():
            msg = "Invalid hash type: {hash_type}"
            msg = msg.format(hash_type=hash_type)
            raise ValueError(msg)
        return hash_type
    # Default password hash algo.
    config.register_config_parameter(name="default_pw_hash_type",
                                    ctype=str,
                                    setter=hash_type_setter,
                                    default_value="Argon2_i",
                                    object_types=object_types)
    # Session password hash algo.
    config.register_config_parameter(name="session_hash_type",
                                    ctype=str,
                                    setter=hash_type_setter,
                                    default_value="Argon2_i",
                                    object_types=object_types)
    # Session config parameters.
    object_types = [
                    'site',
                    'unit',
                    'host',
                    'node',
                    ]
    # Auth JWT validity (default 1m).
    def auth_jwt_valid_setter(auth_jwt_valid, **kwargs):
        from otpme.lib.humanize import units
        try:
            auth_jwt_valid = units.time2int(auth_jwt_valid, time_unit="s")
        except Exception as err:
            msg = _("Invalid auth JWT validity.")
            raise ValueError(msg) from err
        return auth_jwt_valid
    def auth_jwt_valid_getter(auth_jwt_valid, **kwargs):
        from otpme.lib.humanize import units
        try:
            auth_jwt_valid = units.int2time(auth_jwt_valid, time_unit="s")[0]
        except Exception as err:
            msg = _("Invalid auth JWT validity.")
            raise ValueError(msg) from err
        return auth_jwt_valid
    config.register_config_parameter(name="auth_jwt_valid",
                                    ctype=int,
                                    setter=auth_jwt_valid_setter,
                                    getter=auth_jwt_valid_getter,
                                    default_value=60,
                                    object_types=['site'])
    # SSO JWT validity (default 24h).
    def sso_jwt_valid_setter(sso_jwt_valid, **kwargs):
        from otpme.lib.humanize import units
        try:
            sso_jwt_valid = units.time2int(sso_jwt_valid, time_unit="s")
        except Exception as err:
            msg = _("Invalid SSO JWT validity.")
            raise ValueError(msg) from err
        return sso_jwt_valid
    def sso_jwt_valid_getter(sso_jwt_valid, **kwargs):
        from otpme.lib.humanize import units
        try:
            sso_jwt_valid = units.int2time(sso_jwt_valid, time_unit="s")[0]
        except Exception as err:
            msg = _("Invalid sso JWT validity.")
            raise ValueError(msg) from err
        return sso_jwt_valid
    config.register_config_parameter(name="sso_jwt_valid",
                                    ctype=int,
                                    setter=sso_jwt_valid_setter,
                                    getter=sso_jwt_valid_getter,
                                    default_value=86400,
                                    object_types=['site'])
    # SSO web rate-limits (Flask-Limiter format: "<N>/<unit>", e.g.
    # "10/minute"; semicolon-chained limits also supported, e.g.
    # "3/minute; 1000/hour"). Applied per-route in
    # otpme/web/app/views.py.
    def sso_rate_limit_setter(value, **kwargs):
        """ Validate the Flask-Limiter rate-limit string via the limits
        library's parser (the same parser Flask-Limiter calls at
        request time). Accepts any expression the parser understands. """
        if not value:
            return value
        try:
            from limits import parse_many
            parsed = list(parse_many(value))
            if not parsed:
                raise ValueError("empty limit expression")
        except Exception as err:
            msg = _("Invalid rate-limit '{value}': {err} (expected e.g. '10/minute').")
            msg = msg.format(value=value, err=err)
            raise ValueError(msg) from err
        return value
    # Per-IP cap on /login POST. Coarse DoS guard against high-volume
    # attacks from a single source; deliberately generous so NAT pools
    # don't trip it under normal load.
    config.register_config_parameter(name="sso_rate_limit_login",
                                    ctype=str,
                                    setter=sso_rate_limit_setter,
                                    default_value="100/minute",
                                    object_types=['site'])
    # Per-username cap on /login POST. Targets account brute-force
    # regardless of source IP; works alongside authd's auto_disable
    # policy. NAT-safe because the key is the submitted username.
    config.register_config_parameter(name="sso_rate_limit_login_user",
                                    ctype=str,
                                    setter=sso_rate_limit_setter,
                                    default_value="10/minute",
                                    object_types=['site'])
    # Per-username cap on the authenticated /settings/* and credential-
    # change endpoints (change_password, change_pin, ...). Post-auth
    # guardrail against a valid-session client hammering the settings
    # backend (buggy loop, malicious tab). Default is comfortable for
    # interactive UI use; admins can raise/lower it per site.
    config.register_config_parameter(name="sso_rate_limit_settings",
                                    ctype=str,
                                    setter=sso_rate_limit_setter,
                                    default_value="60/minute",
                                    object_types=['site'])
    # Per-username cap on the unauth SSO-token recovery endpoints
    # (/recover, /recover/complete/*). Bounds mail-flood + brute-
    # force-of-recovery-token attempts without impacting legit users
    # (a real recovery is a handful of requests total). Keyed on the
    # submitted username, so shared NAT pools don't collide.
    config.register_config_parameter(name="sso_rate_limit_recover",
                                    ctype=str,
                                    setter=sso_rate_limit_setter,
                                    default_value="20/minute",
                                    object_types=['site'])
    # Per-IP cap on the routes the tiqr apps call (/tiqr/metadata,
    # /tiqr/enroll, /tiqr/auth). The auth route takes a six digit
    # response and there is no per-challenge attempt counter -- one
    # would mean unauthenticated writes of cluster-visible state -- so
    # this limit and tiqr_challenge_expiry are what bound guessing.
    # See the note at _RATE_LIMIT_TIQR in otpme/web/app/tiqr/views.py.
    config.register_config_parameter(name="sso_rate_limit_tiqr",
                                    ctype=str,
                                    setter=sso_rate_limit_setter,
                                    default_value="30/minute",
                                    object_types=['site'])
    # Default accessgroups for new hosts/devices.
    def get_accessgroup_object(ag):
        """ Resolve an accessgroup name to the accessgroup object.

        Only an accessgroup of our own site, as with the roles below
        (get_role_object()): the host or device is added to the
        accessgroup object itself, and that of another site is only
        synced in here.
        """
        result = backend.search(object_type='accessgroup',
                                attribute="name",
                                value=ag,
                                realm=config.realm,
                                site=config.site,
                                return_type="instance")
        if not result:
            msg = _("Unknown accessgroup: {ag}")
            msg = msg.format(ag=ag)
            raise ValueError(msg)
        return result[0]
    def ag_getter(uuid, callback=JobCallback, **kwargs):
        result = backend.search(object_type='accessgroup',
                                attribute="uuid",
                                value=uuid,
                                return_type="instance")
        if not result:
            # Show the unresolvable accessgroup instead of hiding it. A
            # getter that raises makes the value None, and the parameter
            # would be taken from the unit or site above instead.
            return uuid
        ag = result[0]
        return ag.name
    # Hosts accessgroup.
    def hosts_ag_setter(ag, callback=JobCallback, **kwargs):
        """ Resolve the hosts accessgroup to its UUID.

        Every host added below us is added to this accessgroup, and that
        happens without an ACL check (Host.add()). So the permission to
        add hosts to it must be checked here, or setting this parameter
        would be a way to add hosts to any accessgroup.
        """
        ag = get_accessgroup_object(ag)
        if not ag.verify_acl("add:host"):
            msg = denied_msg(ag, "add:host")
            raise PermissionDenied(msg)
        return ag.uuid
    config.register_config_parameter(name="hosts_accessgroup",
                                    ctype=str,
                                    setter=hosts_ag_setter,
                                    getter=ag_getter,
                                    orphans=uuid_orphans,
                                    allow_empty=True,
                                    object_types=['site', 'unit'])
    # Devices accessgroup.
    def device_ag_setter(ag, callback=JobCallback, **kwargs):
        """ Resolve the devices accessgroup to its UUID.

        Every device added below us is added to this accessgroup, and
        that happens without an ACL check (Device.add()). So the
        permission to add devices to it must be checked here, or setting
        this parameter would be a way to add devices to any accessgroup.
        """
        ag = get_accessgroup_object(ag)
        if not ag.verify_acl("add:device"):
            msg = denied_msg(ag, "add:device")
            raise PermissionDenied(msg)
        return ag.uuid
    config.register_config_parameter(name="devices_accessgroup",
                                    ctype=str,
                                    setter=device_ag_setter,
                                    getter=ag_getter,
                                    orphans=uuid_orphans,
                                    allow_empty=True,
                                    object_types=['site', 'unit'])
    # Default roles for new hosts/devices.
    def get_role_object(role):
        """ Resolve a role path to the role object.

        Only a role of our own site. The host or device is added to the
        role object itself, and an object of another site is only synced
        in here -- the change would be gone with the next sync. The site
        may still be written ("<site>/<name>"), because that is how a
        role is shown, but it has to be ours.
        """
        if "/" in role:
            role_site = role.split("/")[0]
            role_name = role.split("/")[1]
            if role_site != config.site:
                msg = _("Role must be a role of this site: {role}")
                msg = msg.format(role=role)
                raise ValueError(msg)
        else:
            role_site = config.site
            role_name = role
        result = backend.search(object_type='role',
                                attribute="name",
                                value=role_name,
                                realm=config.realm,
                                site=role_site,
                                return_type="instance")
        if not result:
            msg = _("Unknown role: {role}")
            msg = msg.format(role=role)
            raise ValueError(msg)
        return result[0]
    def role_getter(uuid, callback=JobCallback, **kwargs):
        result = backend.search(object_type='role',
                                attribute="uuid",
                                value=uuid,
                                return_type="instance")
        if not result:
            # Show the unresolvable role instead of hiding it.
            return uuid
        role = result[0]
        return f"{role.site}/{role.name}"
    # Hosts role.
    def hosts_role_setter(role, callback=JobCallback, **kwargs):
        """ Resolve the hosts role to its UUID.

        Every host added below us is added to this role, and that happens
        without an ACL check (Host.add()). So the permission to add hosts
        to it must be checked here, or setting this parameter would be a
        way to add hosts to any role.
        """
        role = get_role_object(role)
        if not role.verify_acl("add:host"):
            msg = denied_msg(role, "add:host")
            raise PermissionDenied(msg)
        return role.uuid
    config.register_config_parameter(name="hosts_role",
                                    ctype=str,
                                    setter=hosts_role_setter,
                                    getter=role_getter,
                                    orphans=uuid_orphans,
                                    allow_empty=True,
                                    object_types=['site', 'unit'])
    # Devices role.
    def devices_role_setter(role, callback=JobCallback, **kwargs):
        """ Resolve the devices role to its UUID.

        Every device added below us is added to this role, and that
        happens without an ACL check (Device.add()). So the permission to
        add devices to it must be checked here, or setting this parameter
        would be a way to add devices to any role.
        """
        role = get_role_object(role)
        if not role.verify_acl("add:device"):
            msg = denied_msg(role, "add:device")
            raise PermissionDenied(msg)
        return role.uuid
    config.register_config_parameter(name="devices_role",
                                    ctype=str,
                                    setter=devices_role_setter,
                                    getter=role_getter,
                                    orphans=uuid_orphans,
                                    allow_empty=True,
                                    object_types=['site', 'unit'])
    # VLAN.
    object_types = [
                    'site',
                    'unit',
                    'host',
                    'device',
                    'user',
                    'token',
                    ]
    # VLAN trusts. Which VLANs we hand out for objects of which site.
    def get_site_uuid(site_name):
        """ Resolve a site name to its UUID. """
        result = backend.search(object_type='site',
                                attribute="name",
                                value=site_name,
                                realm=config.realm,
                                return_type="uuid")
        if not result:
            msg = _("Unknown site: {site}")
            msg = msg.format(site=site_name)
            raise ValueError(msg)
        return result[0]
    def vlan_trusts_setter(sites, callback=JobCallback, **kwargs):
        """ Resolve VLAN trusts to UUIDs.

        The VLAN we hand out ends up on a switch port of our own network,
        no matter which site owns the VLAN object. So we are the site that
        decides, and this is the only place where it is decided (see
        site_allows_vlan()).

        An entry is "<site>[:<vlan_site>[/<vlan>]]", where <site> is the
        site of the object the VLAN is assigned to, and the rest limits
        the VLANs it may get. What is left out means "all":

            munich                      all VLANs, whoever owns them
            munich:berlin               all VLANs of site berlin
            munich:berlin/clients       the VLAN "clients" of site berlin
            munich:munich/printers      the VLAN "printers" of site munich
        """
        if isinstance(sites, str):
            sites = sites.split(",")
        sites_uuids = []
        for entry in sites:
            vlan_site = None
            if ":" in entry:
                site_name, vlan_site = entry.split(":", 1)
            else:
                site_name = entry
            site_uuid = get_site_uuid(site_name)
            if vlan_site is None:
                sites_uuids.append(site_uuid)
                continue
            if "/" not in vlan_site:
                vlan_trust = f"{site_uuid}:{get_site_uuid(vlan_site)}"
                sites_uuids.append(vlan_trust)
                continue
            vlan_object = get_vlan_object(vlan_site)
            # The VLANs site is stored too: it keeps the entry readable
            # when the VLAN itself is gone.
            vlan_trust = f"{site_uuid}:{vlan_object.site_uuid}/{vlan_object.uuid}"
            sites_uuids.append(vlan_trust)
        return sites_uuids
    def get_site_name(site_uuid):
        """ Resolve a site UUID to its name. """
        result = backend.search(object_type='site',
                                attribute="uuid",
                                value=site_uuid,
                                return_type="name")
        if not result:
            return None
        return result[0]
    def vlan_trusts_getter(sites, callback=JobCallback, **kwargs):
        if isinstance(sites, str):
            sites = sites.split(",")
        _sites = []
        for entry in sites:
            vlan_site_uuid = None
            vlan_uuid = None
            if ":" in entry:
                site_uuid, vlan_site_uuid = entry.split(":", 1)
                if "/" in vlan_site_uuid:
                    vlan_site_uuid, vlan_uuid = vlan_site_uuid.split("/", 1)
            else:
                site_uuid = entry
            site_name = get_site_name(site_uuid)
            if site_name is None:
                # Show the unresolvable trust instead of hiding it.
                _sites.append(entry)
                continue
            if vlan_site_uuid is None:
                _sites.append(site_name)
                continue
            vlan_site_name = get_site_name(vlan_site_uuid)
            if vlan_site_name is None:
                _sites.append(entry)
                continue
            if vlan_uuid is None:
                _sites.append(f"{site_name}:{vlan_site_name}")
                continue
            result = backend.search(object_type='vlan',
                                    attribute="uuid",
                                    value=vlan_uuid,
                                    return_type="instance")
            if not result:
                _sites.append(entry)
                continue
            vlan_object = result[0]
            _sites.append(f"{site_name}:{vlan_site_name}/{vlan_object.name}")
        return _sites
    config.register_config_parameter(name="vlan_trusts",
                                    ctype=list,
                                    warn_if_exists=True,
                                    setter=vlan_trusts_setter,
                                    getter=vlan_trusts_getter,
                                    orphans=trust_orphans,
                                    object_types=['site'])
    def get_vlan_object(vlan):
        """ Resolve a VLAN path to the VLAN object. """
        if "/" in vlan:
            vlan_site = vlan.split("/")[0]
            vlan_name = vlan.split("/")[1]
        else:
            vlan_site = config.site
            vlan_name = vlan
        result = backend.search(object_type='vlan',
                                attribute="name",
                                value=vlan_name,
                                realm=config.realm,
                                site=vlan_site,
                                return_type="instance")
        if not result:
            msg = _("Unknown VLAN: {vlan}")
            msg = msg.format(vlan=vlan)
            raise ValueError(msg)
        return result[0]
    def vlans_setter(vlans, config_object=None, append=False,
        callback=JobCallback, **kwargs):
        """ Resolve VLAN names to the VLAN objects UUIDs.

        Storing the UUID keeps assignments intact when a VLAN is renamed.
        More importantly it moves the authorization to the VLAN itself:
        assigning a VLAN requires the "assign" ACL on that VLAN, not just
        permission to set config parameters on the object the VLAN is
        assigned to. Otherwise anyone allowed to set config parameters
        could put themselves into any VLAN of the network.

        VLANs of other sites can be assigned (e.g. users created on the
        master site only, while each site runs its own VLANs), so a VLAN
        may be given as "<site>/<name>". VLAN names are uniq per site only.

        Whether an assignment is honoured is decided by the site serving
        the RADIUS request, via its "vlan_trusts" (see site_allows_vlan()).
        We cannot check that here: we do not know which site will answer,
        and the ACL we do check is one our own site controls.

        One VLAN per site: which VLAN is used depends on the site serving
        the RADIUS request (see AuthHandler.get_vlan()), so a second VLAN
        of the same site would just make the assignment ambiguous.
        """
        if isinstance(vlans, str):
            vlans = vlans.split(",")
        # On append the VLANs we already have count for the one per site
        # rule too (without append they are replaced).
        assigned_sites = {}
        if append and config_object is not None:
            try:
                current_vlans = config_object.config_params['vlans']
            except KeyError:
                current_vlans = []
            for vlan_uuid in current_vlans:
                vlan_object = backend.get_object(object_type="vlan",
                                                uuid=vlan_uuid)
                if not vlan_object:
                    continue
                assigned_sites[vlan_object.site_uuid] = vlan_object.oid
        vlan_uuids = []
        for vlan in vlans:
            vlan_object = get_vlan_object(vlan)
            if not vlan_object.verify_acl("assign"):
                msg = denied_msg(vlan_object, "assign")
                raise PermissionDenied(msg)
            try:
                assigned_vlan = assigned_sites[vlan_object.site_uuid]
            except KeyError:
                pass
            else:
                msg = _("Site already has a VLAN assigned: {vlan}")
                msg = msg.format(vlan=assigned_vlan)
                raise OTPmeException(msg)
            assigned_sites[vlan_object.site_uuid] = vlan_object.oid
            vlan_uuids.append(vlan_object.uuid)
        return vlan_uuids
    def vlans_getter(vlan_uuids, callback=JobCallback, **kwargs):
        if isinstance(vlan_uuids, str):
            vlan_uuids = vlan_uuids.split(",")
        vlan_paths = []
        for vlan_uuid in vlan_uuids:
            result = backend.search(object_type='vlan',
                                    attribute="uuid",
                                    value=vlan_uuid,
                                    return_type="instance")
            if not result:
                # Show the unresolvable assignment instead of hiding it.
                vlan_paths.append(vlan_uuid)
                continue
            vlan_object = result[0]
            vlan_path = f"{vlan_object.site}/{vlan_object.name}"
            vlan_paths.append(vlan_path)
        return vlan_paths
    config.register_config_parameter(name="vlans",
                                    ctype=list,
                                    warn_if_exists=True,
                                    setter=vlans_setter,
                                    getter=vlans_getter,
                                    orphans=uuid_orphans,
                                    allow_empty=True,
                                    object_types=object_types)
    # Role devices tokens added by the SSO portal added to.
    object_types = [
                    'site',
                    'unit',
                    'user',
                    ]
    def device_token_roles_setter(roles, callback=JobCallback, **kwargs):
        if isinstance(roles, str):
            roles = roles.split(",")
        roles_uuids = []
        for role in roles:
            if "/" in role:
                role_site = role.split("/")[0]
                role_name = role.split("/")[1]
            else:
                role_site = config.site
                role_name = role
            result = backend.search(object_type='role',
                                    attribute="name",
                                    value=role_name,
                                    realm=config.realm,
                                    site=role_site,
                                    return_type="instance")
            if not result:
                msg = _("Unknown role: {role}")
                msg = msg.format(role=role)
                raise ValueError(msg)
            role = result[0]
            if not role.verify_acl("add:token"):
                msg = denied_msg(role, "add:token")
                raise PermissionDenied(msg)
            roles_uuids.append(role.uuid)
        return roles_uuids
    def device_token_roles_getter(roles, callback=JobCallback, **kwargs):
        if isinstance(roles, str):
            roles = roles.split(",")
        roles_paths = []
        for role_uuid in roles:
            result = backend.search(object_type='role',
                                    attribute="uuid",
                                    value=role_uuid,
                                    return_type="instance")
            if not result:
                msg = _("Unknown role: {uuid}")
                msg = msg.format(uuid=role_uuid)
                raise ValueError(msg)
            role = result[0]
            role_path = f"{role.site}/{role.name}"
            roles_paths.append(role_path)
        return roles_paths
    config.register_config_parameter(name="device_token_roles",
                                    ctype=list,
                                    warn_if_exists=True,
                                    setter=device_token_roles_setter,
                                    getter=device_token_roles_getter,
                                    orphans=uuid_orphans,
                                    allow_empty=True,
                                    object_types=object_types)
    # Whose users may carry our device token roles, and which of them.
    #
    # Two levels, both needed. A bare site name says that users of that
    # site may carry device token roles here at all; "<site>:<role>"
    # says which of our own roles they actually get. The roles are ours
    # because a portal only ever offers the roles of its own site --
    # a user's device_token_roles may name roles anywhere in the realm,
    # and each portal shows its own slice of them. So a user of site
    # berlin whose config names munich/wlan-users gets that role at
    # munich's portal only if munich lists "berlin" and
    # "berlin:wlan-users".
    def trust_device_tokens_roles_setter(sites, config_object=None,
        callback=JobCallback, **kwargs):
        if isinstance(sites, str):
            sites = sites.split(",")
        own_site = config.site
        if config_object is not None:
            own_site = config_object.name
        trusts = []
        for entry in sites:
            site_name = entry
            role_name = None
            if ":" in entry:
                site_name, role_name = entry.split(":", 1)
            result = backend.search(object_type='site',
                                    attribute="name",
                                    value=site_name,
                                    realm=config.realm,
                                    return_type="uuid")
            if not result:
                msg = _("Unknown site: {site}")
                msg = msg.format(site=site_name)
                raise ValueError(msg)
            # The list is read for users of other sites only.
            if site_name == own_site:
                msg = _("Users of site '{site}' need no entry: {entry}")
                msg = msg.format(site=own_site, entry=entry)
                raise ValueError(msg)
            site_uuid = result[0]
            if not role_name:
                trusts.append(site_uuid)
                continue
            # Our own role. Which site that is comes from the object
            # the parameter is being set on, not from config.site: an
            # admin may well be sitting on another site while doing it.
            result = backend.search(object_type='role',
                                    attribute="name",
                                    value=role_name,
                                    realm=config.realm,
                                    site=own_site,
                                    return_type="uuid")
            if not result:
                msg = _("Unknown role: {site}/{role}")
                msg = msg.format(site=own_site, role=role_name)
                raise ValueError(msg)
            trusts.append(f"{site_uuid}:{result[0]}")
        return trusts
    def trust_device_tokens_roles_getter(sites, callback=JobCallback, **kwargs):
        if isinstance(sites, str):
            sites = sites.split(",")
        _sites = []
        for entry in sites:
            site_uuid = entry
            role_uuid = None
            if ":" in entry:
                site_uuid, role_uuid = entry.split(":", 1)
            result = backend.search(object_type='site',
                                    attribute="uuid",
                                    value=site_uuid,
                                    return_type="name")
            if not result:
                msg = _("Unknown site: {uuid}")
                msg = msg.format(uuid=site_uuid)
                raise ValueError(msg)
            site_name = result[0]
            if not role_uuid:
                _sites.append(site_name)
                continue
            result = backend.search(object_type='role',
                                    attribute="uuid",
                                    value=role_uuid,
                                    return_type="name")
            if not result:
                msg = _("Unknown role: {uuid}")
                msg = msg.format(uuid=role_uuid)
                raise ValueError(msg)
            _sites.append(f"{site_name}:{result[0]}")
        return _sites
    config.register_config_parameter(name="device_token_roles_trusts",
                                    ctype=list,
                                    warn_if_exists=True,
                                    setter=trust_device_tokens_roles_setter,
                                    getter=trust_device_tokens_roles_getter,
                                    orphans=trust_orphans,
                                    object_types=['site'])
    # Roles and access groups an SSO token goes into when the account
    # recovery of the SSO portal creates it, because the user had none
    # for that portal yet. Setting one of them is what allows the
    # recovery to create a token at all.
    #
    # Read on the user's home site, which creates the token. Which of
    # them the token gets is decided by the site each one lives on: its
    # portal adds the token to its own roles and access groups only,
    # and for a user of another site only to those it lists in
    # sso_token_deploy_trusts. The add:token check below is a help for
    # the administrator, nothing the other site relies on.
    def sso_token_deploy_setter(object_type):
        def setter(object_ids, callback=JobCallback, **kwargs):
            if isinstance(object_ids, str):
                object_ids = object_ids.split(",")
            object_uuids = []
            for object_id in object_ids:
                object_id = object_id.strip()
                if not object_id:
                    continue
                if "/" in object_id:
                    object_site, object_name = object_id.split("/", 1)
                else:
                    object_site = config.site
                    object_name = object_id
                result = backend.search(object_type=object_type,
                                        attribute="name",
                                        value=object_name,
                                        realm=config.realm,
                                        site=object_site,
                                        return_type="instance")
                if not result:
                    msg = _("Unknown {object_type}: {object_id}")
                    msg = msg.format(object_type=object_type,
                                    object_id=object_id)
                    raise ValueError(msg)
                x_object = result[0]
                if not x_object.verify_acl("add:token"):
                    msg = denied_msg(x_object, "add:token")
                    raise PermissionDenied(msg)
                if x_object.uuid in object_uuids:
                    continue
                object_uuids.append(x_object.uuid)
            return object_uuids
        return setter
    def sso_token_deploy_getter(object_uuids, callback=JobCallback, **kwargs):
        if isinstance(object_uuids, str):
            object_uuids = object_uuids.split(",")
        object_paths = []
        for object_uuid in object_uuids:
            x_object = backend.get_object(uuid=object_uuid)
            if x_object is None:
                # Show the unresolvable entry instead of hiding it.
                object_paths.append(object_uuid)
                continue
            object_paths.append(f"{x_object.site}/{x_object.name}")
        return object_paths
    config.register_config_parameter(name="sso_token_deploy_roles",
                                    ctype=list,
                                    warn_if_exists=True,
                                    setter=sso_token_deploy_setter('role'),
                                    getter=sso_token_deploy_getter,
                                    orphans=uuid_orphans,
                                    allow_empty=True,
                                    object_types=['site', 'unit', 'user'])
    config.register_config_parameter(name="sso_token_deploy_accessgroups",
                                    ctype=list,
                                    warn_if_exists=True,
                                    setter=sso_token_deploy_setter('accessgroup'),
                                    getter=sso_token_deploy_getter,
                                    orphans=uuid_orphans,
                                    allow_empty=True,
                                    object_types=['site', 'unit', 'user'])
    # Whose users get a token the account recovery created into which of
    # our roles and access groups.
    #
    # Same two levels as device_token_roles_trusts. A bare site name
    # says that we add tokens of that site's users at all;
    # "<site>:role/<name>" and "<site>:accessgroup/<name>" say into
    # which of our own roles and access groups. Our own users need no
    # entry. Stored as "<site uuid>" and "<site uuid>:<object uuid>".
    def sso_token_deploy_trusts_setter(trusts, config_object=None,
        callback=JobCallback, **kwargs):
        if isinstance(trusts, str):
            trusts = trusts.split(",")
        # Our own objects. Which site that is comes from the object the
        # parameter is being set on, see device_token_roles_trusts.
        own_site = config.site
        if config_object is not None:
            own_site = config_object.name
        trust_uuids = []
        for entry in trusts:
            entry = entry.strip()
            if not entry:
                continue
            site_name = entry
            object_path = None
            if ":" in entry:
                site_name, object_path = entry.split(":", 1)
            result = backend.search(object_type='site',
                                    attribute="name",
                                    value=site_name,
                                    realm=config.realm,
                                    return_type="uuid")
            if not result:
                msg = _("Unknown site: {site}")
                msg = msg.format(site=site_name)
                raise ValueError(msg)
            # The list is read for users of other sites only.
            if site_name == own_site:
                msg = _("Users of site '{site}' need no entry: {entry}")
                msg = msg.format(site=own_site, entry=entry)
                raise ValueError(msg)
            site_uuid = result[0]
            if not object_path:
                trust_uuids.append(site_uuid)
                continue
            object_type = None
            object_name = None
            if "/" in object_path:
                object_type, object_name = object_path.split("/", 1)
            if object_type not in ('role', 'accessgroup') or not object_name:
                msg = _("Invalid entry, want <site>:role/<name> or <site>:accessgroup/<name>: {entry}")
                msg = msg.format(entry=entry)
                raise ValueError(msg)
            result = backend.search(object_type=object_type,
                                    attribute="name",
                                    value=object_name,
                                    realm=config.realm,
                                    site=own_site,
                                    return_type="uuid")
            if not result:
                msg = _("Unknown {object_type}: {site}/{name}")
                msg = msg.format(object_type=object_type,
                                site=own_site,
                                name=object_name)
                raise ValueError(msg)
            trust_uuids.append(f"{site_uuid}:{result[0]}")
        return trust_uuids
    def sso_token_deploy_trusts_getter(trusts, callback=JobCallback, **kwargs):
        if isinstance(trusts, str):
            trusts = trusts.split(",")
        entries = []
        for entry in trusts:
            site_uuid = entry
            object_uuid = None
            if ":" in entry:
                site_uuid, object_uuid = entry.split(":", 1)
            x_site = backend.get_object(object_type="site", uuid=site_uuid)
            if x_site is None:
                # Show the unresolvable entry instead of hiding it.
                entries.append(entry)
                continue
            if not object_uuid:
                entries.append(x_site.name)
                continue
            x_object = backend.get_object(uuid=object_uuid)
            if x_object is None:
                entries.append(f"{x_site.name}:{object_uuid}")
                continue
            entries.append(f"{x_site.name}:{x_object.type}/{x_object.name}")
        return entries
    config.register_config_parameter(name="sso_token_deploy_trusts",
                                    ctype=list,
                                    warn_if_exists=True,
                                    setter=sso_token_deploy_trusts_setter,
                                    getter=sso_token_deploy_trusts_getter,
                                    orphans=trust_orphans,
                                    object_types=['site'])
    # Admin-access trusts.
    def admin_access_trusts_setter(sites, config_object=None,
        callback=JobCallback, **kwargs):
        if isinstance(sites, str):
            sites = sites.split(",")
        # The site the parameter is set on, see device_token_roles_trusts.
        own_site = config.site
        if config_object is not None:
            own_site = config_object.name
        sites_uuids = []
        for site_name in sites:
            result = backend.search(object_type='site',
                                    attribute="name",
                                    value=site_name,
                                    realm=config.realm,
                                    return_type="uuid")
            if not result:
                msg = _("Unknown site: {site}")
                msg = msg.format(site=site_name)
                raise ValueError(msg)
            # Asked of a node of another site only (see
            # _from_other_site_node() in sso1.py).
            if site_name == own_site:
                msg = _("Users of site '{site}' need no entry: {entry}")
                msg = msg.format(site=own_site, entry=site_name)
                raise ValueError(msg)
            site_uuid = result[0]
            sites_uuids.append(site_uuid)
        return sites_uuids
    def admin_access_trusts_getter(sites, callback=JobCallback, **kwargs):
        if isinstance(sites, str):
            sites = sites.split(",")
        _sites = []
        for site_uuid in sites:
            result = backend.search(object_type='site',
                                    attribute="uuid",
                                    value=site_uuid,
                                    return_type="name")
            if not result:
                msg = _("Unknown site: {uuid}")
                msg = msg.format(uuid=site_uuid)
                raise ValueError(msg)
            site_name = result[0]
            _sites.append(site_name)
        return _sites
    config.register_config_parameter(name="admin_access_trusts",
                                    ctype=list,
                                    warn_if_exists=True,
                                    setter=admin_access_trusts_setter,
                                    getter=admin_access_trusts_getter,
                                    orphans=uuid_orphans,
                                    object_types=['site'])
    # Run auth scripts of users from other sites?
    #
    # A user from another site brings their auth scripts with them: script
    # objects of that site, written by its administrators. Running one means
    # running that code on our node, as one of our users, on every login.
    # A site that wants it says so; off by default.
    config.register_config_parameter(name="run_foreign_user_auth_scripts",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=['site'])
    # Passkeys allowed trusts.
    def sso_allow_passkeys_trusts_setter(sites, config_object=None,
        callback=JobCallback, **kwargs):
        if isinstance(sites, str):
            sites = sites.split(",")
        # The site the parameter is set on, see device_token_roles_trusts.
        own_site = config.site
        if config_object is not None:
            own_site = config_object.name
        sites_uuids = []
        for site_name in sites:
            result = backend.search(object_type='site',
                                    attribute="name",
                                    value=site_name,
                                    realm=config.realm,
                                    return_type="uuid")
            if not result:
                msg = _("Unknown site: {site}")
                msg = msg.format(site=site_name)
                raise ValueError(msg)
            # Own users are trusted without an entry, and a request of
            # a node of our own site is never asked about (see
            # _from_other_site_node() in sso1.py).
            if site_name == own_site:
                msg = _("Users of site '{site}' need no entry: {entry}")
                msg = msg.format(site=own_site, entry=site_name)
                raise ValueError(msg)
            site_uuid = result[0]
            sites_uuids.append(site_uuid)
        return sites_uuids
    def sso_allow_passkeys_trusts_getter(sites, callback=JobCallback, **kwargs):
        if isinstance(sites, str):
            sites = sites.split(",")
        _sites = []
        for site_uuid in sites:
            result = backend.search(object_type='site',
                                    attribute="uuid",
                                    value=site_uuid,
                                    return_type="name")
            if not result:
                msg = _("Unknown site: {uuid}")
                msg = msg.format(uuid=site_uuid)
                raise ValueError(msg)
            site_name = result[0]
            _sites.append(site_name)
        return _sites
    config.register_config_parameter(name="sso_allow_passkeys_trusts",
                                    ctype=list,
                                    warn_if_exists=True,
                                    setter=sso_allow_passkeys_trusts_setter,
                                    getter=sso_allow_passkeys_trusts_getter,
                                    orphans=uuid_orphans,
                                    object_types=['site'])
    # The same for tiqr. Only for token types whose secret passes through
    # the portal: a phone delivers its tiqr secret to the site whose QR
    # code it scanned, which forwards it to the user's home site. A FIDO2
    # key keeps its secret, so it needs no trusts. The same list of sites,
    # so the same setter/getter.
    config.register_config_parameter(name="sso_allow_tiqr_trusts",
                                    ctype=list,
                                    warn_if_exists=True,
                                    setter=sso_allow_passkeys_trusts_setter,
                                    getter=sso_allow_passkeys_trusts_getter,
                                    orphans=uuid_orphans,
                                    object_types=['site'])
    # And for TOTP: the portal site shows the secret (and the PIN) of a
    # new TOTP token to the browser, so it sees both.
    config.register_config_parameter(name="sso_allow_totp_trusts",
                                    ctype=list,
                                    warn_if_exists=True,
                                    setter=sso_allow_passkeys_trusts_setter,
                                    getter=sso_allow_passkeys_trusts_getter,
                                    orphans=uuid_orphans,
                                    object_types=['site'])
    # And for push tokens: the portal site sees the push password and
    # hands on the address the OTP goes to.
    config.register_config_parameter(name="sso_allow_otp_push_trusts",
                                    ctype=list,
                                    warn_if_exists=True,
                                    setter=sso_allow_passkeys_trusts_setter,
                                    getter=sso_allow_passkeys_trusts_getter,
                                    orphans=uuid_orphans,
                                    object_types=['site'])
    # Allow passkeys in SSO portal.
    config.register_config_parameter(name="sso_allow_passkeys",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=object_types)
    # Allow FIDO2 security keys in the SSO portal -- signing in with one
    # and managing them on the settings page, the same span
    # sso_allow_passkeys covers for passkeys.
    #
    # Resolves fail-open like that one: FIDO2 login has always worked
    # and is not something an upgrade may switch off. Turning it off is
    # a deliberate act, and it takes the deploy page with it --
    # sso_allow_fido2_deploy only narrows what this allows.
    config.register_config_parameter(name="sso_allow_fido2",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=object_types)
    # Allow tiqr in the SSO portal -- signing in with a phone and
    # managing phones on the settings page, including enrolling one.
    #
    # Default on, like the other two: a tiqr login needs a phone that
    # somebody enrolled deliberately, so this being on costs nothing
    # where no phone exists. What keeps tiqr off an install that has
    # not set it up is sso_allow_tiqr_deploy, which is off by default
    # and only narrows what this allows.
    config.register_config_parameter(name="sso_allow_tiqr",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=object_types)
    # Allow TOTP in the SSO portal -- signing in with PIN+OTP and managing
    # authenticator app tokens on the settings page, including adding
    # one. Fail-open like the other two: TOTP login has always worked
    # and an upgrade must not switch it off.
    config.register_config_parameter(name="sso_allow_totp",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=object_types)
    # Allow signing in to the SSO portal with a push token. Fail-open
    # like the others.
    config.register_config_parameter(name="sso_allow_otp_push",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=object_types)
    # Let a user manage their own tokens of a type on the settings page.
    # The sso_allow_* parameters above still have to allow the type; these
    # add the settings card on top. Off by default: which credentials a
    # user may add, switch off or remove on their own is something an
    # install should hand out deliberately. sso_allow_totp_mgmt also
    # governs changing the PIN of the login token.
    config.register_config_parameter(name="sso_allow_passkey_mgmt",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=object_types)
    config.register_config_parameter(name="sso_allow_fido2_mgmt",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=object_types)
    config.register_config_parameter(name="sso_allow_tiqr_mgmt",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=object_types)
    config.register_config_parameter(name="sso_allow_totp_mgmt",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=object_types)
    config.register_config_parameter(name="sso_allow_otp_push_mgmt",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=object_types)
    # How many tokens of a type one user may hold in the settings card of
    # a portal. Unset means no limit. Read on the user's home site, where
    # the token is created, so none of these needs syncing.
    def sso_max_token_setter(max_tokens, **kwargs):
        try:
            max_tokens = int(max_tokens)
        except (TypeError, ValueError) as err:
            msg = _("Invalid maximum number of tokens.")
            raise ValueError(msg) from err
        if max_tokens < 1 or max_tokens > 128:
            msg = _("Maximum number of tokens must be between 1 and 128.")
            raise ValueError(msg)
        return max_tokens
    config.register_config_parameter(name="sso_max_fido2_token",
                                    ctype=int,
                                    setter=sso_max_token_setter,
                                    object_types=object_types)
    config.register_config_parameter(name="sso_max_passkey_token",
                                    ctype=int,
                                    setter=sso_max_token_setter,
                                    object_types=object_types)
    config.register_config_parameter(name="sso_max_tiqr_token",
                                    ctype=int,
                                    setter=sso_max_token_setter,
                                    object_types=object_types)
    config.register_config_parameter(name="sso_max_totp_token",
                                    ctype=int,
                                    setter=sso_max_token_setter,
                                    object_types=object_types)
    config.register_config_parameter(name="sso_max_otp_push_token",
                                    ctype=int,
                                    setter=sso_max_token_setter,
                                    object_types=object_types)
    # Let a user see and end their own sessions on the settings page.
    #
    # Off by default, unlike the sso_allow_* parameters above: those
    # cover credentials the user owns anyway, while this shows where an
    # account is logged in (client, address, token) -- something an
    # install should hand out deliberately. Only the sessions of the
    # portal site are listed, that is where a login of this portal
    # lives.
    config.register_config_parameter(name="sso_allow_session_mgmt",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=object_types)
    # Whether a user accepts the terms of use of the portal before an
    # SSO token is set up for them: at the deploy of the first login,
    # and at an account recovery that creates their SSO token. The
    # terms are the info of the portal's site, see sso_terms.py.
    #
    # For a user of the portal's site the value is looked up at the
    # user, the unit, the site. For a user of another site only the
    # portal's site counts: it is that site's terms, and the home site
    # of the user cannot switch them off for its users.
    config.register_config_parameter(name="sso_confirm_terms",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=object_types)
    # The LDAP attributes the profile page of the portal shows, in this
    # order. What is only there for the machines -- numeric IDs, home
    # directory, shell, the names built from others -- is left out by
    # default. Read on the user's home site, which answers the page, so
    # neither this nor the next one needs syncing.
    def profile_attributes_setter(attributes, **kwargs):
        if isinstance(attributes, str):
            attributes = attributes.split(",")
        _attributes = []
        for x_attr in attributes:
            x_attr = x_attr.strip()
            if not x_attr:
                continue
            if x_attr in _attributes:
                continue
            _attributes.append(x_attr)
        return _attributes
    config.register_config_parameter(name="sso_profile_attributes",
                                    ctype=list,
                                    warn_if_exists=True,
                                    setter=profile_attributes_setter,
                                    default_value=SSO_PROFILE_ATTRIBUTES,
                                    allow_empty=True,
                                    object_types=object_types)
    # The ones a user may change there; jpegPhoto stands for the photo.
    # Unset means none. Shown even when sso_profile_attributes leaves
    # them out -- something to change has to be seen first.
    config.register_config_parameter(name="sso_allow_profile_edit",
                                    ctype=list,
                                    warn_if_exists=True,
                                    setter=profile_attributes_setter,
                                    allow_empty=True,
                                    object_types=object_types)
    # Let a user re-deploy their login token from the settings page, i.e.
    # replace it with a new one of a type they choose. The forced deploy
    # of a token flagged sso_deploy is not affected. Default on; an
    # install whose administrator manages the login tokens turns it off.
    config.register_config_parameter(name="sso_allow_login_token_redeploy",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=object_types)
    # Ask the user to prove themselves again before they hand out a new
    # credential. Same gate the recovery mail change sits behind: a
    # browser somebody left unlocked must not be enough to enroll a
    # second way in, which is what every one of these does -- and the
    # new credential would outlive the session it was created from.
    #
    # One per flow because the cost differs: a security key is a device
    # the user has to be holding anyway, while a device token is a
    # password on a screen. Default on; an install that finds it in the
    # way turns the ones it does not want off.
    config.register_config_parameter(name="deploy_login_token_reauth",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=object_types)
    config.register_config_parameter(name="deploy_fido2_token_reauth",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=object_types)
    config.register_config_parameter(name="deploy_passkey_reauth",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=object_types)
    config.register_config_parameter(name="deploy_tiqr_token_reauth",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=object_types)
    config.register_config_parameter(name="deploy_totp_token_reauth",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=object_types)
    config.register_config_parameter(name="deploy_otp_push_token_reauth",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=object_types)
    config.register_config_parameter(name="deploy_device_token_reauth",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=object_types)
    # The same before a change on the profile page. Not a credential,
    # but mail and phone number are where a password reset or a second
    # factor may end up being sent.
    config.register_config_parameter(name="sso_profile_edit_reauth",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=object_types)
    # How long a reauth stays fresh for every one of the gates above
    # and for the recovery mail change. Short on purpose -- the point
    # is a window the user is actively using, not a second session.
    #
    # No getter: get_config_parameter() applies one by default, and
    # everything that reads this wants seconds, not "2m".
    def sso_reauth_timeout_setter(timeout, **kwargs):
        from otpme.lib.humanize import units
        try:
            timeout = units.time2int(timeout, time_unit="s")
        except Exception as err:
            msg = _("Invalid reauth timeout.")
            raise ValueError(msg) from err
        # The settings page wants 30 seconds of the window left before
        # it opens an add form, so anything much shorter would leave
        # the user nothing to work with.
        if timeout < 60:
            msg = _("Reauth timeout must be at least 60 seconds.")
            raise ValueError(msg)
        return timeout
    config.register_config_parameter(name="sso_reauth_timeout",
                                    ctype=int,
                                    setter=sso_reauth_timeout_setter,
                                    default_value=120,
                                    object_types=object_types)
    # Put SSO device tokens to trash
    config.register_config_parameter(name="add_device_token_to_trash",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=object_types)
    # And the same question for every other type the portal lets a user
    # delete themselves. One parameter each rather than one for all of
    # them: what a device token holds is a password somebody typed into
    # a mail client, while a security key, a passkey or a phone holds a
    # credential that only exists on that device -- so an install may
    # well want to keep the one and not the others.
    config.register_config_parameter(name="add_fido2_token_to_trash",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=object_types)
    config.register_config_parameter(name="add_passkey_to_trash",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=object_types)
    config.register_config_parameter(name="add_tiqr_token_to_trash",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=object_types)
    config.register_config_parameter(name="add_totp_token_to_trash",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=object_types)
    config.register_config_parameter(name="add_otp_push_token_to_trash",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=object_types)
    # Objects the site keeps out of reach of its own admins.
    def site_admin_blacklist_setter(object_ids, callback=JobCallback, **kwargs):
        """ Resolve the given OIDs to the objects UUIDs.

        Set as OIDs because that is what an admin reads and writes, but
        stored as UUIDs: a blacklisted object that gets renamed has to
        stay blacklisted, and a new object must not inherit the entry
        by taking over the name.
        """
        if isinstance(object_ids, str):
            object_ids = object_ids.split(",")
        object_uuids = []
        for x_object_id in object_ids:
            x_object_id = x_object_id.strip()
            if not x_object_id:
                continue
            # Verifies the OID itself and raises on a malformed one.
            x_oid = oid.get(x_object_id)
            x_uuid = backend.get_uuid(x_oid)
            if not x_uuid:
                msg = _("Unknown object: {object_id}")
                msg = msg.format(object_id=x_object_id)
                raise ValueError(msg)
            if x_uuid in object_uuids:
                continue
            object_uuids.append(x_uuid)
        return object_uuids
    def site_admin_blacklist_getter(object_uuids, callback=JobCallback, **kwargs):
        if isinstance(object_uuids, str):
            object_uuids = object_uuids.split(",")
        object_ids = []
        for x_uuid in object_uuids:
            x_object_id = backend.get_oid(uuid=x_uuid, full=False)
            if not x_object_id:
                # Show the unresolvable entry instead of hiding it.
                object_ids.append(x_uuid)
                continue
            object_ids.append(x_object_id)
        return object_ids
    config.register_config_parameter(name="site_admin_blacklist",
                                    ctype=list,
                                    warn_if_exists=True,
                                    setter=site_admin_blacklist_setter,
                                    getter=site_admin_blacklist_getter,
                                    orphans=uuid_orphans,
                                    object_types=['site'])
    # Reverse proxy IPs.
    def reverse_proxy_ips_setter(proxy_ips, **kwargs):
        if isinstance(proxy_ips, str):
            proxy_ips = proxy_ips.split(",")
        return proxy_ips
    config.register_config_parameter(name="reverse_proxy_ips",
                                    ctype=list,
                                    warn_if_exists=True,
                                    setter=reverse_proxy_ips_setter,
                                    object_types=['site'])
    def socket_uri_setter(socket_uri, **kwargs):
        try:
            protocol, address, port = net.parse_socket_uri(socket_uri)
        except Exception as err:
            msg = _("Invalid socket URI.")
            raise ValueError(msg) from err
        return socket_uri
    config.register_config_parameter(name="httpd_ssl_socket_uri",
                                    ctype=str,
                                    setter=socket_uri_setter,
                                    default_value="tcp://[::]:443",
                                    object_types=['site', 'unit', 'node', 'host'])
    # httpd http socket URI.
    config.register_config_parameter(name="httpd_socket_uri",
                                    ctype=str,
                                    setter=socket_uri_setter,
                                    default_value="tcp://[::]:80",
                                    object_types=['site', 'unit', 'node', 'host'])
    # OIDC default scopes.
    def scopes_setter(scopes, callback=default_callback, **kwargs):
        if isinstance(scopes, str):
            scopes = scopes.split(",")
        return_attrs = ['uuid', 'name']
        result = backend.search(object_type="scope",
                                attribute="name",
                                values=scopes,
                                return_attributes=return_attrs)
        scope_uuids = []
        for x_uuid in result:
            x_name = result[x_uuid]['name']
            scope_uuids.append(x_uuid)
            scopes.remove(x_name)
        if scopes:
            msg = _("Unknown scopes: {scope_list}")
            msg = msg.format(scope_list=scopes)
            return callback.error(msg)
        return scope_uuids
    def scopes_getter(scopes, **kwargs):
        scope_names = backend.search(object_type="scope",
                                    attribute="uuid",
                                    values=scopes,
                                    return_type="name")
        return scope_names
    config.register_config_parameter(name="oidc_default_scopes",
                                    ctype=list,
                                    warn_if_exists=True,
                                    setter=scopes_setter,
                                    getter=scopes_getter,
                                    orphans=uuid_orphans,
                                    allow_empty=True,
                                    object_types=['site', 'unit'])
    # LDIF attribute name to source the OIDC ``email`` claim from.
    # Default is the standard inetOrgPerson ``mail`` attribute.
    # Sites that virtualise mail aliases via ``mailLocalAddress``
    # (postfix-virtual / qmail-style) can override here.
    config.register_config_parameter(name="oidc_email_attribute",
                                    ctype=str,
                                    default_value="mail",
                                    object_types=['site', 'unit'])
    # Behavior of the OIDC /end_session endpoint:
    #   "sso" (default): full single-sign-out -- the web layer
    #     redirects to /logout, which terminates the SSO session
    #     and cascades into all child OIDCSessions (firing
    #     backchannel logout to each RP that registered one).
    #   "rp": local logout -- only the OIDCSession of the calling
    #     RP is terminated; SSO session and other RPs stay logged
    #     in. Useful when high-security RPs want their own,
    #     shorter session lifetime independent of SSO.
    # Site/Unit set the deployment default, individual Clients can
    # override (the per-Client value wins via the standard config-
    # parameter parent walk).
    config.register_config_parameter(name="oidc_logout_scope",
                                    ctype=str,
                                    default_value="sso",
                                    valid_values=['sso', 'rp'],
                                    object_types=['site', 'unit', 'client'])
    # Whether PKCE (RFC 7636) is mandatory for the OIDC authorize
    # flow. OAuth 2.1 makes PKCE required for all clients, so the
    # default is True. Disable per-client only for legacy RPs that
    # cannot generate code_verifier/code_challenge (e.g. some old
    # libraries or test tools that don't expose PKCE controls).
    config.register_config_parameter(name="oidc_pkce_required",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=['site', 'unit', 'client'])
    # Whether the PKCE method ``plain`` is acceptable for the authorize
    # flow. With plain the challenge is the verifier, so whoever sees
    # the authorization request has both. OAuth 2.1 §4.1.1 lets a
    # client use plain only where it cannot do S256, and refusing it
    # altogether is this implementation's own decision. Default False;
    # the only use case for True is interop with a legacy RP that
    # hardcodes plain and cannot be upgraded.
    config.register_config_parameter(name="oidc_allow_plain_pkce",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=['site', 'unit', 'client'])
    # Maximum age of an id_token_hint at /end_session. We deliberately
    # don't enforce ``exp`` -- a user logging out an hour after the AT
    # expired is a legit case -- but unbounded acceptance would let a
    # years-old leaked ID Token from a backup still drive a logout.
    # 90 days is a reasonable default; reduce for higher-assurance
    # deployments. Accepts human units (e.g. ``7D``, ``12h``, ``2W``);
    # stored as int seconds on disk.
    def oidc_id_token_hint_max_age_setter(value, **kwargs):
        from otpme.lib.humanize import units
        try:
            return units.time2int(value, time_unit="s")
        except Exception as err:
            msg = _("Invalid OIDC id_token_hint max age.")
            raise ValueError(msg) from err
    def oidc_id_token_hint_max_age_getter(value, **kwargs):
        from otpme.lib.humanize import units
        try:
            return units.int2time(value, time_unit="s")[0]
        except Exception as err:
            msg = _("Invalid OIDC id_token_hint max age.")
            raise ValueError(msg) from err
    config.register_config_parameter(name="oidc_id_token_hint_max_age",
                                    ctype=int,
                                    setter=oidc_id_token_hint_max_age_setter,
                                    getter=oidc_id_token_hint_max_age_getter,
                                    default_value=90 * 86400,
                                    object_types=['site', 'unit', 'client'])
    # Lifetime of the OIDC access token (and the ID Token issued
    # alongside it). Default 1h matches OAuth 2.1 guidance for
    # bearer tokens. High-value RPs (banking, admin tooling) may
    # set 5m; low-value internal tools may set 8h. Refresh tokens
    # are bounded by the parent SSO session, not by this TTL.
    # Accepts human units (e.g. ``5m``, ``1h``, ``8h``); stored as
    # int seconds on disk.
    def oidc_access_token_ttl_setter(value, **kwargs):
        from otpme.lib.humanize import units
        try:
            return units.time2int(value, time_unit="s")
        except Exception as err:
            msg = _("Invalid OIDC access token TTL.")
            raise ValueError(msg) from err
    def oidc_access_token_ttl_getter(value, **kwargs):
        from otpme.lib.humanize import units
        try:
            return units.int2time(value, time_unit="s")[0]
        except Exception as err:
            msg = _("Invalid OIDC access token TTL.")
            raise ValueError(msg) from err
    config.register_config_parameter(name="oidc_access_token_ttl",
                                    ctype=int,
                                    setter=oidc_access_token_ttl_setter,
                                    getter=oidc_access_token_ttl_getter,
                                    default_value=3600,
                                    object_types=['site', 'unit', 'client'])
    # How long a retired signing key stays published after a renewal,
    # so what it signed can still be checked. Past that it is left out
    # of /jwks and of the discovery document, and the next renewal
    # removes it for good. It should not be shorter than the longest
    # oidc_access_token_ttl in use: an ID Token lives that long, and an
    # RP checks it against /jwks. Of the site alone, because the keys
    # are. Accepts human units (e.g. ``2h``, ``1D``); stored as int
    # seconds on disk.
    def oidc_retired_max_age_setter(value, **kwargs):
        from otpme.lib.humanize import units
        try:
            return units.time2int(value, time_unit="s")
        except Exception as err:
            msg = _("Invalid OIDC retired key max age.")
            raise ValueError(msg) from err
    def oidc_retired_max_age_getter(value, **kwargs):
        from otpme.lib.humanize import units
        try:
            return units.int2time(value, time_unit="s")[0]
        except Exception as err:
            msg = _("Invalid OIDC retired key max age.")
            raise ValueError(msg) from err
    config.register_config_parameter(name="oidc_retired_max_age",
                                    ctype=int,
                                    setter=oidc_retired_max_age_setter,
                                    getter=oidc_retired_max_age_getter,
                                    default_value=OIDC_RETIRED_MAX_AGE,
                                    object_types=['site'])
    # Authentication Context Class Reference (acr) scheme used in
    # ID Tokens. Heuristic: hardware-backed (hwk/fido/sc) or explicit
    # mfa marker => "2", any single non-empty factor => "1", nothing
    # => "0". OIDC Core 1.0 §2 defines "0" normatively ("did not meet
    # ISO/IEC 29115 LoA 1"); "1"/"2" are the widely understood
    # ISO/IEC 29115 / NIST 800-63 conventions.
    #   numeric: "0" / "1" / "2"   (default; broadest RP support)
    #   none:    don't emit acr    (only amr is included)
    # AMR (Authentication Methods References, RFC 8176) is always
    # emitted when an auth_token is known -- there is no off-switch
    # for it because RPs that don't care simply ignore unknown claims.
    # NOTE: REFEDS MFA (https://refeds.org/profile/mfa) is intentionally
    # NOT offered: its profile requires that MFA happened for *this*
    # authentication event, but we only do real MFA at portal-login
    # and /authorize reuses the SSO session. Adding it would require
    # honoring max_age/prompt=login first.
    config.register_config_parameter(name="oidc_acr_scheme",
                                    ctype=str,
                                    default_value="numeric",
                                    valid_values=['numeric', 'none'],
                                    object_types=['site', 'unit', 'client'])
    # Put the user claims the granted scopes ask for (profile, email,
    # ...) into the ID Token as well. Off by default: in the code flow
    # OIDC Core §5.4 has them in /userinfo only. For RPs that never call
    # /userinfo and read the ID Token alone.
    config.register_config_parameter(name="oidc_id_token_user_claims",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=['site', 'unit', 'client'])
    # Whether the OP shows an end-user consent screen at /authorize.
    # Default False matches the enterprise-SSO sweet spot: the admin
    # has already gated per-Scope-allowlist who-can-grant-what; an
    # additional per-user click is friction for trusted internal RPs.
    # Set True per-client for public-facing or multi-tenant RPs where
    # the user must explicitly approve data sharing. Once granted, the
    # consent is remembered per (user, client) on the user object
    # (trust-on-first-use); a wider scope request re-prompts. The
    # OIDC spec prompt=consent parameter overrides the stored value
    # and always re-shows the consent screen.
    config.register_config_parameter(name="oidc_require_consent",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=['site', 'unit', 'client'])
    # Allow fido2 token deploy in SSO portal.
    config.register_config_parameter(name="sso_allow_fido2_deploy",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=['site', 'unit', 'user', 'token'])
    # Allow tiqr token deploy in SSO portal. Off by default: it needs a
    # tiqr secret on the site and the app installed on a phone, so it
    # should be a deliberate choice rather than an option that appears
    # on the deploy page of every install.
    config.register_config_parameter(name="sso_allow_tiqr_deploy",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=['site', 'unit', 'user', 'token'])
    # Allow push token deploy in SSO portal. Off by default like tiqr: it
    # needs a script, a sender and addresses, and an SMS costs money.
    config.register_config_parameter(name="sso_allow_otp_push_deploy",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=['site', 'unit', 'user', 'token'])
    # Allow totp token deploy in SSO portal.
    config.register_config_parameter(name="sso_allow_totp_deploy",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=['site', 'unit', 'user', 'token'])
    # Allow password token deploy in SSO portal. Covers both the
    # regular /deploy flow and the /recover/complete flow. Default
    # False -- a password token is a weaker credential than TOTP or
    # FIDO2, so admins have to opt in explicitly.
    config.register_config_parameter(name="sso_allow_password_deploy",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=['site', 'unit', 'user', 'token'])
    # Site-level UI toggle for the "Can't sign in?" link on the SSO
    # portal's /login page. Independent of the
    # per-user ``allow_sso_account_recovery`` cascade: this one hides
    # the entry point (link + /recover route) entirely at site scope,
    # so admins on a site that opts out of recovery altogether do not
    # expose the flow at all. When False (default) the link is not
    # rendered and /recover redirects back to /login.
    config.register_config_parameter(name="sso_show_recover_link",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=['site'])
    # Whether the login mask offers "Security Key" and "Sign in with
    # tiqr" at all. Purely what the page shows -- what may actually be
    # used is sso_allow_fido2 / sso_allow_tiqr, and those still decide.
    # Site scope because the login page has no user yet: the mask is
    # rendered before anybody has typed a name, so a per-user cascade
    # could not be resolved without leaking who exists.
    #
    # Worth having separately: on a site where only a handful of people
    # use a security key, everyone else is looking at a button that
    # does nothing for them. Note that hiding it does take the method
    # away in practice -- the button is the only way into the assertion
    # flow from the login mask -- so this is about a site that has made
    # that choice, not about tidying up a mask people still need.
    config.register_config_parameter(name="sso_show_fido2_button",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=['site'])
    config.register_config_parameter(name="sso_show_tiqr_button",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=['site'])
    # Start this number of authd workers. These stay for good, which is
    # what keeps their caches warm, so this should carry the normal day.
    config.register_config_parameter(name="authd_workers",
                                    ctype=int,
                                    default_value=16,
                                    object_types=['site', 'unit', 'node'])
    # How far the authd pool may grow while every worker is busy. A
    # worker is busy for as long as its login takes, and a login waits
    # for the user to type, so a whole department arriving at eight in
    # the morning needs more workers than the day does. Those extra ones
    # are forked on demand and given back once the rush is over, instead
    # of being kept (and diluting the caches) all day. Set to the same
    # value as authd_workers to keep the pool fixed.
    config.register_config_parameter(name="authd_max_workers",
                                    ctype=int,
                                    default_value=64,
                                    object_types=['site', 'unit', 'node'])
    # How many connections one authd worker may take on top of the one
    # it handles itself, each in a thread. 0 (the default) keeps a
    # worker on the connection it accepted.
    #
    # This is the last resort, not the second: two connections in one
    # worker share one GIL, so as long as the pool can still grow, or
    # anyone in it is free, another worker is the better answer. A
    # worker only reaches for a thread once the pool sits at
    # authd_max_workers and every worker in it is busy -- the point
    # where the alternative is not a slower login but none at all,
    # because the connection waits in the backlog with nobody to pick
    # it up. What makes it work at all is that a login spends most of
    # its time waiting for the user to type or to touch their token,
    # and a thread parked in a read holds no GIL.
    #
    # What it buys is room: how many connections may sit in a login at
    # once goes from authd_max_workers to that times this. And the room
    # is cheap, which is the point -- one more waiting connection costs
    # a thread stack instead of a process with caches of its own, so
    # this can be set far higher than the number of workers ever could.
    #
    # It is not a defence. Someone occupying connections on purpose
    # pays the same either way, one of them per place taken, so raising
    # the ceiling raises what it costs him and nothing else. Note that
    # nothing else limits him: max_conn is not enforced in the worker
    # pool, and there is no limit per source. The occupancy problem is
    # solved by not holding anything while waiting for the user (see
    # daemon_idle_timeout in otpme_config.py), not here.
    #
    # Note that with this set every connection is served in a thread,
    # not only the ones past the first. It has to be that way: handing
    # a connection to a thread is a decision only a worker inside its
    # accept loop can take, and serving one itself leaves that loop for
    # the length of the connection. A worker that served its first
    # connection itself would be gone from the loop before the
    # supervisor ever published that the pool is saturated -- and then
    # no thread would ever be started, which is exactly the load this
    # exists for.
    config.register_config_parameter(name="authd_worker_threads",
                                    ctype=int,
                                    default_value=0,
                                    object_types=['site', 'unit', 'node'])
    # How long an authd connection may sit there without asking anything
    # before we hang up. A worker serves one connection at a time, so a
    # client that connects and then says nothing holds one for good --
    # <authd_workers> of those and nobody authenticates anywhere in the
    # realm any more. Only the wait for the next request is counted,
    # never the work on one, so a token that takes its time (a push
    # token waiting for the user) is not affected. A login does wait
    # here while the user is typing, so this cannot go below what a
    # person at a prompt needs: 120s matches what sshd gives a login
    # (LoginGraceTime). 0 turns it off.
    config.register_config_parameter(name="authd_idle_timeout",
                                    ctype=int,
                                    default_value=120,
                                    object_types=['site', 'unit', 'node'])
    # Processes ldapd answers LDAP requests with. One process cannot use
    # more than one core, so this is what lets a node put more of them to
    # work. They share the port via SO_REUSEPORT, but each of them holds
    # its own LDIF caches, so raising this costs memory and makes every
    # single process see fewer requests to keep its caches warm with.
    config.register_config_parameter(name="ldapd_processes",
                                    ctype=int,
                                    default_value=4,
                                    object_types=['site', 'unit', 'node'])
    # Whether ldapd caches are enabled.
    config.register_config_parameter(name="ldap_cache",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=['site', 'unit', 'node'])
    # Whether the ldapd processes hand what they looked up to each
    # other: the results of their searches and the search bases they
    # resolved. Turning it off leaves every process with its own caches,
    # which is what to compare against when the shared ones are under
    # suspicion.
    config.register_config_parameter(name="ldap_shared_cache",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=['site', 'unit', 'node'])
    # Seconds a cached search result and a resolved search base stay
    # good for. It is not what keeps them correct -- a changed object
    # drops its entries right away -- so this only bounds how long an
    # entry nobody touched sits around, and it is the expiry of the
    # redis keys, so nobody has to clean up after a process that went
    # away.
    config.register_config_parameter(name="ldap_shared_cache_time",
                                    ctype=int,
                                    default_value=3600,
                                    object_types=['site', 'unit', 'node'])
    # Start this number of httpd workers.
    config.register_config_parameter(name="httpd_ssl_workers",
                                    ctype=int,
                                    default_value=8,
                                    object_types=['site', 'unit', 'node', 'host'])
    # Worker count for the plain-HTTP CA-publish listener. Set to 0
    # to disable that extra gunicorn instance.
    config.register_config_parameter(name="httpd_workers",
                                    ctype=int,
                                    default_value=2,
                                    object_types=['site', 'unit', 'node', 'host'])
    # One line per request of both httpd listeners in the httpd log:
    # the peer address, X-Forwarded-For, request, status, user agent.
    # Off by default: it logs the IP of every visitor.
    config.register_config_parameter(name="httpd_access_log",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=['site', 'unit', 'node', 'host'])
    # Max connections settings.
    config.register_config_parameter(name="mgmtd_max_conn",
                                    ctype=int,
                                    default_value=128,
                                    object_types=['site', 'unit', 'node'])
    config.register_config_parameter(name="joind_max_conn",
                                    ctype=int,
                                    default_value=128,
                                    object_types=['site', 'unit', 'node'])
    config.register_config_parameter(name="syncd_max_conn",
                                    ctype=int,
                                    default_value=1024,
                                    object_types=['site', 'unit', 'node'])
    # syncd serves its connections from a pool of workers, each of them
    # in threads. A process for each connection costs the whole heap of
    # the daemon again (about 150 MB): Python writes to the reference
    # counts of what it touches, and the pages that were shared after
    # the fork are not any more. One for each host that syncs is what a
    # few hundred hosts after an update cannot pay. A sync connection
    # mostly waits for its peer, which works through what it got before
    # it asks for more, and a thread parked in a read holds no GIL.
    #
    # The workers syncd starts with. They stay for good.
    config.register_config_parameter(name="syncd_workers",
                                    ctype=int,
                                    default_value=2,
                                    object_types=['site', 'unit', 'node'])
    # How far the pool may grow while every worker is busy. The extra
    # ones are given back once the load is gone. Each one is a process,
    # so this is what bounds the memory of syncd: this times the heap of
    # the daemon, whatever the number of hosts.
    config.register_config_parameter(name="syncd_max_workers",
                                    ctype=int,
                                    default_value=8,
                                    object_types=['site', 'unit', 'node'])
    # Connections one syncd worker serves at once, in threads. Every
    # connection is served in a thread with this set; more than one in a
    # worker only once the pool is at syncd_max_workers and every worker
    # in it is busy (see authd_worker_threads). So at most
    # syncd_max_workers times this sync at once, and the rest waits in
    # the listen backlog. 0 serves one connection per worker.
    config.register_config_parameter(name="syncd_worker_threads",
                                    ctype=int,
                                    default_value=64,
                                    object_types=['site', 'unit', 'node'])
    config.register_config_parameter(name="ssod_max_conn",
                                    ctype=int,
                                    default_value=1024,
                                    object_types=['site', 'unit', 'node'])
    config.register_config_parameter(name="clusterd_max_conn",
                                    ctype=int,
                                    default_value=512,
                                    object_types=['site', 'unit', 'node'])
    config.register_config_parameter(name="fsd_max_conn",
                                    ctype=int,
                                    default_value=1024,
                                    object_types=['site', 'unit', 'node'])
    # One per host and node (hostd waits here for news of a job) plus
    # one per logged in session. A few thousand hosts fit, and the
    # connections are cheap because idled is in daemon_socket_buffer.
    config.register_config_parameter(name="idled_max_conn",
                                    ctype=int,
                                    default_value=4096,
                                    object_types=['site', 'unit', 'node'])
    # Two per remote access session, and a session stands as long as
    # somebody works in it.
    config.register_config_parameter(name="racd_max_conn",
                                    ctype=int,
                                    default_value=256,
                                    object_types=['site', 'unit', 'node'])
    config.register_config_parameter(name="backupd_max_conn",
                                    ctype=int,
                                    default_value=256,
                                    object_types=['site', 'unit', 'node', 'host'])
    # Hard cap on a single request's size AFTER decompression (zip-bomb
    # guard). Accepts human sizes (e.g. "256M", "1G"); stored as bytes.
    # Each daemon reads this from its own node or host object at startup
    # (inherited from unit/site) into config.max_decompressed_size, which
    # the decompress path enforces. Synced to the hosts with the site,
    # unit and host objects -- without that a host never sees a value
    # and the built-in default stays.
    def max_decompressed_size_setter(value, **kwargs):
        from otpme.lib.humanize import units
        value = units.size2int(value)
        if value < 1:
            msg = _("max_decompressed_size must be positive")
            raise ValueError(msg)
        return value
    def max_decompressed_size_getter(value, **kwargs):
        from otpme.lib.humanize import units
        if value is not None:
            value = units.int2size(value)
        return value
    config.register_config_parameter(name="max_decompressed_size",
                                    ctype=int,
                                    default_value=268435456,
                                    setter=max_decompressed_size_setter,
                                    getter=max_decompressed_size_getter,
                                    object_types=['site', 'unit', 'node', 'host'])
    # Connections the kernel finishes on its own and queues until a
    # daemon worker accepts them. This is what carries a login storm
    # while every worker is busy: a client whose connection waits in
    # there notices nothing but the delay. Read by each daemon from its
    # own node or host object at startup, before it starts listening.
    #
    # Settable on a host because a backup host listens (backupd), and
    # so does hostd on its unix socket. It is synced to the hosts with
    # the site, unit and host objects -- without that the cascade ends
    # at the host and the built-in default stays.
    def socket_backlog_setter(value, **kwargs):
        value = int(value)
        if value < 1:
            msg = _("socket_backlog must be positive")
            raise ValueError(msg)
        return value
    config.register_config_parameter(name="socket_backlog",
                                    ctype=int,
                                    default_value=1024,
                                    setter=socket_backlog_setter,
                                    object_types=['site', 'unit', 'node', 'host'])
    # Allow otpme-tool who and host_who from hosts. Both answer the
    # same kind of question -- who is connected to idled right now --
    # so they are allowed or refused together. This lets every host of
    # the site ask; allow_who below names single hosts.
    config.register_config_parameter(name="allow_who_from_hosts",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=['site'])
    # Setter and getter of the parameters that list hosts which may do
    # something only nodes may do otherwise (allow_user_messages,
    # allow_who).
    def host_names_to_uuids(hosts, **kwargs):
        """ Resolve the hosts to their UUIDs.

        Given by name, because that is what somebody types, and kept by
        uuid, because that is the thing that is one host and no other:
        a name belongs to a host within its site and can be given to
        another one after this host is gone. idled asks the certificate
        of a sender for its uuid, so the uuid is also what it compares.
        """
        if isinstance(hosts, str):
            hosts = hosts.split(",")
        host_uuids = []
        for host_name in hosts:
            host_name = host_name.strip()
            if not host_name:
                continue
            result = backend.search(object_types=['host', 'node'],
                                    attribute="name",
                                    value=host_name,
                                    realm=config.realm,
                                    site=config.site,
                                    return_type="uuid")
            if not result:
                msg = _("Unknown host: {host_name}")
                msg = msg.format(host_name=host_name)
                raise ValueError(msg)
            host_uuid = result[0]
            if host_uuid in host_uuids:
                continue
            host_uuids.append(host_uuid)
        return host_uuids
    def host_uuids_to_names(host_uuids, **kwargs):
        """ And back to names, for whoever reads it.

        A uuid that resolves to nothing is handed back as it is rather
        than refused: the host it named is gone, and the one thing left
        to do with the entry is to remove it.
        """
        host_names = []
        for host_uuid in host_uuids:
            result = backend.search(object_types=['host', 'node'],
                                    attribute="uuid",
                                    value=host_uuid,
                                    return_type="name")
            if not result:
                host_names.append(host_uuid)
                continue
            host_names.append(result[0])
        return host_names
    # The hosts that may send messages to the users of this site
    # ("otpme-tool message"). Nodes may do it anyway, and this says
    # which hosts may as well -- one host at a time and not a switch
    # for all of them, because a host that may send one can put a
    # window in front of somebody.
    #
    # admin_only: what it allows happens on other people's desktops,
    # and an ACL on the site object says nothing about that.
    config.register_config_parameter(name="allow_user_messages",
                                    ctype=list,
                                    setter=host_names_to_uuids,
                                    getter=host_uuids_to_names,
                                    orphans=uuid_orphans,
                                    admin_only=True,
                                    object_types=['site'])
    # The hosts that may ask idled who is here ("otpme-tool who" and
    # host_who), while allow_who_from_hosts is off. What comes back is
    # every user logged in on the site, with login token, client IP and
    # session, and every host waiting to be told something -- so one
    # host at a time, like allow_user_messages.
    #
    # admin_only for the same reason: what it shows is not the site
    # object, and an ACL on that says nothing about it.
    config.register_config_parameter(name="allow_who",
                                    ctype=list,
                                    setter=host_names_to_uuids,
                                    getter=host_uuids_to_names,
                                    orphans=uuid_orphans,
                                    admin_only=True,
                                    object_types=['site'])
    # Send share notifications.
    config.register_config_parameter(name="send_share_notifications",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=['site', 'unit', 'share', 'user', 'token'])
    # Fido2 RP forcing.
    def force_fido2_rp_setter(rp, **kwargs):
        if rp not in ['sso_fqdn', 'realm']:
            msg = _("RP must be 'sso_fqdn' or 'realm'.")
            raise ValueError(msg)
        return rp
    config.register_config_parameter(name="force_fido2_rp",
                                    ctype=str,
                                    setter=force_fido2_rp_setter,
                                    default_value="realm",
                                    object_types=['site', 'unit', 'user'])
    # What the decoy credentials handed to an unknown user have to look
    # like. The only two things a credential descriptor puts on the
    # wire are the id and how many of them there are, so those two are
    # what a decoy has to get right -- everything else about it
    # (AAGUID, public key) stays server side.
    #
    # Site scope only: it describes the hardware this realm hands out,
    # which is an operator's answer and not a per-user one.
    def fido2_decoy_cred_id_len_setter(cred_id_len, **kwargs):
        # 16 is the shortest a credential id may be, 1023 the longest
        # a descriptor is allowed to carry (WebAuthn L2, 6.3.2).
        if cred_id_len < 16 or cred_id_len > 1023:
            msg = _("Credential ID length must be between 16 and 1023.")
            raise ValueError(msg)
        return cred_id_len
    config.register_config_parameter(name="fido2_decoy_cred_id_len",
                                    ctype=int,
                                    setter=fido2_decoy_cred_id_len_setter,
                                    default_value=64,
                                    object_types=['site'])
    def fido2_decoy_max_creds_setter(max_creds, **kwargs):
        if max_creds < 1:
            msg = _("At least one decoy credential is required.")
            raise ValueError(msg)
        return max_creds
    config.register_config_parameter(name="fido2_decoy_max_creds",
                                    ctype=int,
                                    setter=fido2_decoy_max_creds_setter,
                                    default_value=2,
                                    object_types=['site'])
    # Allow trash empty for non-admins?
    object_types = [
                    'site',
                    'unit',
                    'user',
                    'token',
                    ]
    config.register_config_parameter(name="allow_non_admin_trash_empty",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=object_types)
    # Preferred master node.
    def perferred_node_setter(node, callback=JobCallback, **kwargs):
        result = backend.search(object_type='node',
                                attribute="name",
                                value=node,
                                realm=config.realm,
                                site=config.site,
                                return_type="instance")
        if not result:
            msg = _("Unknown node: {node}")
            msg = msg.format(node=node)
            raise ValueError(msg)
        node = result[0]
        return node.uuid
    def preferred_node_getter(uuid, callback=JobCallback, **kwargs):
        result = backend.search(object_type='node',
                                attribute="uuid",
                                value=uuid,
                                realm=config.realm,
                                site=config.site,
                                return_type="instance")
        if not result:
            msg = _("Unknown node: {uuid}")
            msg = msg.format(uuid=uuid)
            raise ValueError(msg)
        node = result[0]
        return node.name
    config.register_config_parameter(name="preferred_master_node",
                                    ctype=str,
                                    setter=perferred_node_setter,
                                    getter=preferred_node_getter,
                                    orphans=uuid_orphans,
                                    object_types=['site'])

def register_hooks():
    config.register_auth_on_action_hook("site", "add_unit")
    config.register_auth_on_action_hook("site", "change_address")
    config.register_auth_on_action_hook("site", "change_auth_fqdn")
    config.register_auth_on_action_hook("site", "change_mgmt_fqdn")
    config.register_auth_on_action_hook("site", "enable_auth")
    config.register_auth_on_action_hook("site", "disable_auth")
    config.register_auth_on_action_hook("site", "enable_sync")
    config.register_auth_on_action_hook("site", "disable_sync")
    config.register_auth_on_action_hook("site", "renew_cert")
    config.register_auth_on_action_hook("site", "add_trust")
    config.register_auth_on_action_hook("site", "del_trust")
    config.register_auth_on_action_hook("site", "add_sso_host")
    config.register_auth_on_action_hook("site", "remove_sso_host")
    config.register_auth_on_action_hook("site", "add_sso_logo")
    config.register_auth_on_action_hook("site", "del_sso_logo")
    config.register_auth_on_action_hook("site", "dump_sso_logo")
    config.register_auth_on_action_hook("site", "enable_oidc")
    config.register_auth_on_action_hook("site", "disable_oidc")
    config.register_auth_on_action_hook("site", "change_site_cert")
    config.register_auth_on_action_hook("site", "change_cluster_key")
    config.register_auth_on_action_hook("site", "change_radius_cert")
    config.register_auth_on_action_hook("site", "change_radius_key")
    config.register_auth_on_action_hook("site", "change_sso_fqdn")
    config.register_auth_on_action_hook("site", "change_rest_fqdn")
    config.register_auth_on_action_hook("site", "change_rest_cert")
    config.register_auth_on_action_hook("site", "change_rest_key")
    config.register_auth_on_action_hook("site", "change_sso_cert")
    config.register_auth_on_action_hook("site", "change_sso_key")
    config.register_auth_on_action_hook("site", "change_sso_secret")
    config.register_auth_on_action_hook("site", "change_sso_csrf_secret")
    config.register_auth_on_action_hook("site", "show_config_parameters")
    config.register_auth_on_action_hook("site", "set_config_parameter")

def register_oid():
    full_oid_schema = [ 'realm', 'name' ]
    read_oid_schema = None
    # OID regex stuff.
    realm_name_re = oid.object_regex['realm']['name']
    site_name_re = '([0-9a-z]([0-9a-z_.-]*[0-9a-z]){0,})'
    site_path_re = f'/{realm_name_re}[/]{site_name_re}'
    # An OID is not a path, see accessgroup.py: no leading slash. We
    # have no read schema, so realm and name are all there is.
    #site_oid_re = f'site|{site_path_re}'
    site_oid_re = f'site[|]{realm_name_re}[/]{site_name_re}'
    oid.register_oid_schema(object_type="site",
                            full_schema=full_oid_schema,
                            read_schema=read_oid_schema,
                            name_regex=site_name_re,
                            path_regex=site_path_re,
                            oid_regex=site_oid_re)
    def get_object_site(object_id):
        """ Get object site from ID. """
        return oid.get_object_name(object_id)
    oid.register_site_getter(object_type="site",
                        getter=get_object_site)

def register_backend():
    """ Register object for the file backend. """
    site_dir_extension = "site"
    objects_dir = backend.get_data_dir("objects")
    def path_getter(object_id, object_uuid):
        config_paths = {}
        realm_dir_extension = backend.get_object_path_settings("realm")
        realm_dir_extension = realm_dir_extension['dir_name_extension']
        realm_dir_name = f"{object_id.realm}.{realm_dir_extension}"
        site_dir_name = f"{object_id.name}.{site_dir_extension}"
        config_dir = os.path.join(objects_dir, realm_dir_name, site_dir_name)
        config_paths['config_dir'] = config_dir
        config_paths['rmtree_on_delete'] = [config_dir]
        return config_paths
    def index_rebuild(objects):
        after = [
                'realm',
                ]
        return backend.rebuild_object_index("site", objects, after)
    class_getter = lambda: Site
    # Register object to config.
    config.register_object_type(object_type="site",
                            version=2,
                            tree_object=True,
                            add_before=["unit"],
                            add_after=["realm"],
                            sync_after=["realm"],
                            uniq_name=True,
                            object_cache=1024,
                            cache_region="tree_object",
                            backup_attributes=['realm', 'site'])
    # Register object to backend.
    backend.register_object_type(object_type="site",
                                dir_name_extension=site_dir_extension,
                                class_getter=class_getter,
                                index_rebuild_func=index_rebuild,
                                path_getter=path_getter)

@match_class_typing
class Site(OTPmeObject):
    """ OTPme site object. """
    commands = commands
    # It holds everything of the site.
    auto_delete_supported = False

    def __init__(
        self,
        object_id: Union[oid.OTPmeOid,None]=None,
        path: Union[str,None]=None,
        name: Union[str,None]=None,
        realm: Union[str,None]=None,
        **kwargs,
        ):
        # Set our type (used in parent class).
        self.type = "site"

        # Call parent class init.
        super().__init__(object_id=object_id,
                                    realm=realm,
                                    name=name,
                                    path=path,
                                    **kwargs)
        self.ca = None
        self.sub = None
        self.admin_role_uuid = None
        self.user_role_uuid = None
        self.sso_user_role_uuid = None
        self.realm_users_group_uuid = None

        self.auth_fqdn = None
        self.mgmt_fqdn = None
        self.mgmt_cert = None
        self.mgmt_key = None
        self.sso_fqdn = None
        # The name, certificate and key of the REST API (restd).
        self.rest_fqdn = None
        self.rest_cert = None
        self.rest_key = None
        self.address = None
        self.auth_enabled = True
        self.sync_enabled = True
        # The version each object config of this site is written with,
        # by object type ("token") and by sub type ("token:hotp"). A
        # type that is not named is written with version 1. Nodes may
        # run newer code than this; they bring a config up when they
        # load it, and "otpme-site upgrade" stores the objects in the
        # versions of the code and raises these (see
        # upgrade_object_configs()).
        self.config_versions = {}
        # The OTPme version the site was last brought up to, and who
        # switched maintenance on (see maintenance.py).
        self.otpme_version = None
        self.maintenance = None
        # The number of the last migration of SITE_UPGRADES that ran on
        # the site. None for a site from before them, which is at 0.
        self.upgrade_level = None
        # The workers of a running "otpme-site upgrade", and how many
        # the command asked for. See write_objects_to_upgrade().
        self._config_upgrade_pool = None
        self._config_upgrade_procs = None
        self.oidc_enabled = False
        self.admin_token_uuid = None
        self._base_policies_post_methods = {}
        self.handle_cert_loading = True
        self.handle_key_loading = True
        #self.handle_public_key_loading = True
        #self.handle_private_key_loading = True
        self.radius_cert = None
        self.radius_key = None
        self.radius_ca_cert = None
        self.radius_reload = False
        self.sso_cert = None
        self.sso_key = None
        self.sso_secret = None
        self.sso_csrf_secret = None
        # Pairwise sub HMAC key. MUST be present when an OIDC client
        # uses subject_type=pairwise — without it, the per-RP sub
        # collapses to a deterministic value across all sites with the
        # same sector_id, defeating the privacy guarantee. Filled in
        # by enable_oidc() on activation; Site sync replicates it to
        # every sso_host so multi-host OPs compute identical subs.
        self.oidc_pairwise_secret = None
        self.tiqr_secret = None
        self.required_votes = 0
        self.cluster_key = None
        self.fido2_ca_certs = {}
        # The logo the SSO portal of this site shows, base64 with its
        # media type. Without one the portal shows the OTPme logo it
        # ships with.
        self.sso_logo = None
        self.sso_logo_type = None

        self._acls = get_acls()
        self._value_acls = get_value_acls()
        self._default_acls = get_default_acls()
        self._recursive_default_acls = get_recursive_default_acls()

        self._sync_fields = {
                    'host'  : {
                        'trusted'  : [
                            "FQDN",
                            "ADDRESS",
                            "ADMIN_ROLE",
                            "CA",
                            "CERT",
                            "MASTER",
                            "USER_ROLE",
                            "TRUSTED_SITES",
                            "EXTENSIONS",
                            "BASE_ATTRIBUTES",
                            "OBJECT_CLASSES",
                            "INITIALIZED",
                            "SYNC_ENABLED",
                            "AUTH_ENABLED",
                            "ADMIN_TOKEN",
                            "ADMIN_ROLE",
                            "USER_ROLE",
                            "AUTH_FQDN",
                            "MGMT_FQDN",
                            "SSO_FQDN",
                            "ou",
                            "CONFIG_PARAMS:backupd_max_conn",
                            "CONFIG_PARAMS:socket_backlog",
                            "CONFIG_PARAMS:max_decompressed_size",
                            # Read by confd on the host, see
                            # get_inventory_site().
                            "CONFIG_PARAMS:inventory_site",
                            ],
                        'sso_host'  : [
                                "SSO_KEY",
                                "SSO_CERT",
                                "SSO_SECRET",
                                "SSO_CSRF_SECRET",
                                "CONFIG_PARAMS:httpd_ssl_workers",
                                "CONFIG_PARAMS:httpd_socket_uri",
                                "CONFIG_PARAMS:httpd_workers",
                                "CONFIG_PARAMS:httpd_ssl_socket_uri",
                                "CONFIG_PARAMS:httpd_access_log",
                                "CONFIG_PARAMS:reverse_proxy_ips",
                                "CONFIG_PARAMS:sso_rate_limit_login",
                                "CONFIG_PARAMS:sso_rate_limit_login_user",
                                "CONFIG_PARAMS:sso_rate_limit_settings",
                                "CONFIG_PARAMS:sso_rate_limit_recover",
                                "CONFIG_PARAMS:sso_rate_limit_tiqr",
                                "CONFIG_PARAMS:sso_show_recover_link",
                                # Read locally when the login mask is
                                # rendered, like sso_show_recover_link
                                # above -- an SSO host that never got
                                # them would show the buttons whatever
                                # the site says.
                                "CONFIG_PARAMS:sso_show_fido2_button",
                                "CONFIG_PARAMS:sso_show_tiqr_button",
                                ],
                        },

                    'node'  : {
                        'untrusted'  : [
                            "FQDN",
                            "ADDRESS",
                            "ADMIN_ROLE",
                            "CA",
                            "CERT",
                            "ACLS",
                            "MASTER",
                            # The parent of a sub site. Without it the
                            # master site did not know a sub site for
                            # one, and kept it when its parent site was
                            # deleted.
                            "SUB",
                            "USER_ROLE",
                            "TRUSTED_SITES",
                            "EXTENSIONS",
                            "BASE_ATTRIBUTES",
                            "OBJECT_CLASSES",
                            "INITIALIZED",
                            "SYNC_ENABLED",
                            "AUTH_ENABLED",
                            "ADMIN_TOKEN",
                            "ADMIN_ROLE",
                            "USER_ROLE",
                            "AUTH_FQDN",
                            "MGMT_FQDN",
                            "SSO_FQDN",
                            "FIDO2_CA_CERTS",
                            # The versions the site stores its objects
                            # in. A node of another site fetches again
                            # only what it was handed below them, see
                            # taken_down_versions() in the sync client.
                            "CONFIG_VERSIONS",
                            "ou",
                            "CONFIG_PARAMS:allow_temp_passwords",
                            "CONFIG_PARAMS:default_sso_token_name",
                            # The bottom of the device_token_roles
                            # cascade, and the portal's half of the
                            # decision that goes with it. Both are read
                            # off another site's copy of this object:
                            # a foreign user is answered by their home
                            # site, and it is still the portal's trust
                            # list that says which of the portal's
                            # roles that user gets.
                            "CONFIG_PARAMS:device_token_roles",
                            "CONFIG_PARAMS:device_token_roles_trusts",
                            # The bottom of the reauth cascade. Asked on
                            # the portal, which for a user of ours is
                            # another site -- without this it would only
                            # ever see the default.
                            "CONFIG_PARAMS:deploy_login_token_reauth",
                            "CONFIG_PARAMS:deploy_fido2_token_reauth",
                            "CONFIG_PARAMS:deploy_passkey_reauth",
                            "CONFIG_PARAMS:deploy_tiqr_token_reauth",
                            "CONFIG_PARAMS:deploy_totp_token_reauth",
                            "CONFIG_PARAMS:deploy_otp_push_token_reauth",
                            # Whether a tiqr login asks for the PIN of
                            # the token, asked by the portal of another
                            # site (TiqrToken.pin_required()).
                            "CONFIG_PARAMS:tiqr_require_pin",
                            # Off by default, so a portal that cannot
                            # see them would refuse every user of ours.
                            "CONFIG_PARAMS:sso_allow_passkey_mgmt",
                            "CONFIG_PARAMS:sso_allow_tiqr_mgmt",
                            "CONFIG_PARAMS:sso_allow_totp_mgmt",
                            "CONFIG_PARAMS:sso_allow_otp_push_mgmt",
                            "CONFIG_PARAMS:sso_allow_login_token_redeploy",
                            "CONFIG_PARAMS:deploy_device_token_reauth",
                            "CONFIG_PARAMS:sso_profile_edit_reauth",
                            "CONFIG_PARAMS:sso_reauth_timeout",
                            # A host that reports its inventory to
                            # another site (inventory_site) brings who
                            # may read it, see inventory_read_allowed().
                            "CONFIG_PARAMS:allow_inventory",
                            ],
                        },
                    }
        # Register site users group.
        try:
            config.register_internal_object("group", self.name)
        except AlreadyRegistered:
            pass

    def _get_object_config(self):
        """ Get object config dict. """
        object_config = {
            'REALM'                     : {
                                            'var_name'      : 'realm_uuid',
                                            'type'          : 'uuid',
                                            'required'      : False,
                                        },

            'SITE'                      : {
                                            'var_name'      : 'site_uuid',
                                            'type'          : 'uuid',
                                            'required'      : False,
                                        },

            'SUB'                       : {
                                            'var_name'  : 'sub',
                                            'type'      : 'uuid',
                                            'required'  : False,
                                        },

            'TRUSTED_SITES'             : {
                                            'var_name'      : 'trusted_sites',
                                            'type'          : list,
                                            'required'      : False,
                                        },

            'CA'                        : {
                                            'var_name'  : 'ca',
                                            'type'      : 'uuid',
                                            'required'  : False,
                                        },

            'ADMIN_ROLE'                : {
                                            'var_name'  : 'admin_role_uuid',
                                            'type'      : 'uuid',
                                            'required'  : False,
                                        },

            'USER_ROLE'                 : {
                                            'var_name'  : 'user_role_uuid',
                                            'type'      : 'uuid',
                                            'required'  : False,
                                        },

            'REALM_USERS_GROUP'         : {
                                            'var_name'  : 'realm_users_group_uuid',
                                            'type'      : 'uuid',
                                            'required'  : False,
                                        },

            'CONFIG_VERSIONS'           : {
                                            'var_name'  : 'config_versions',
                                            'type'      : dict,
                                            'required'  : False,
                                        },

            'OTPME_VERSION'             : {
                                            'var_name'  : 'otpme_version',
                                            'type'      : str,
                                            'required'  : False,
                                        },

            'UPGRADE_LEVEL'             : {
                                            'var_name'  : 'upgrade_level',
                                            'type'      : int,
                                            'required'  : False,
                                        },

            'MAINTENANCE'               : {
                                            'var_name'  : 'maintenance',
                                            'type'      : str,
                                            'required'  : False,
                                        },

            'SSO_USER_ROLE'             : {
                                            'var_name'  : 'sso_user_role_uuid',
                                            'type'      : 'uuid',
                                            'required'  : False,
                                        },

            'ADDRESS'                   : {
                                            'var_name'  : 'address',
                                            'type'      : str,
                                            'required'  : False,
                                        },

            'MGMT_FQDN'                 : {
                                            'var_name'  : 'mgmt_fqdn',
                                            'type'      : str,
                                            'required'  : False,
                                        },

            'MGMT_CERT'                 : {
                                            'var_name'  : 'mgmt_cert',
                                            'type'      : str,
                                            'required'  : False,
                                        },

            'MGMT_KEY'                 : {
                                            'var_name'  : 'mgmt_key',
                                            'type'      : str,
                                            'required'  : False,
                                            'encryption': config.disk_encryption,
                                        },

            'SSO_FQDN'                 : {
                                            'var_name'  : 'sso_fqdn',
                                            'type'      : str,
                                            'required'  : False,
                                        },

            'REST_FQDN'                 : {
                                            'var_name'  : 'rest_fqdn',
                                            'type'      : str,
                                            'required'  : False,
                                        },

            'REST_CERT'                 : {
                                            'var_name'  : 'rest_cert',
                                            'type'      : str,
                                            'required'  : False,
                                            'encoding'  : 'BASE64',
                                        },

            'REST_KEY'                  : {
                                            'var_name'  : 'rest_key',
                                            'type'      : str,
                                            'required'  : False,
                                            'encryption': config.disk_encryption,
                                        },

            'AUTH_FQDN'                 : {
                                            'var_name'  : 'auth_fqdn',
                                            'type'      : str,
                                            'required'  : False,
                                        },

            'AUTH_ENABLED'              : {
                                            'var_name'  : 'auth_enabled',
                                            'type'      : bool,
                                            'required'  : False,
                                        },

            'SYNC_ENABLED'              : {
                                            'var_name'  : 'sync_enabled',
                                            'type'      : bool,
                                            'required'  : False,
                                        },

            'OIDC_ENABLED'              : {
                                            'var_name'  : 'oidc_enabled',
                                            'type'      : bool,
                                            'required'  : False,
                                        },

            'OIDC_KEYS'                 : {
                                            'var_name'      : 'oidc_keys',
                                            'type'          : dict,
                                            'required'      : False,
                                            'encryption'    : config.disk_encryption,
                                        },

            'OIDC_PAIRWISE_SECRET'      : {
                                            'var_name'      : 'oidc_pairwise_secret',
                                            'type'          : str,
                                            'required'      : False,
                                            'encryption'    : config.disk_encryption,
                                        },

            'TIQR_SECRET'               : {
                                            'var_name'      : 'tiqr_secret',
                                            'type'          : str,
                                            'required'      : False,
                                            'encryption'    : config.disk_encryption,
                                        },

            'ADMIN_TOKEN'                : {
                                            'var_name'  : 'admin_token_uuid',
                                            'type'      : 'uuid',
                                            'required'  : False,
                                        },

            'RADIUS_CERT'                : {
                                            'var_name'  : 'radius_cert',
                                            'type'      : str,
                                            'required'  : False,
                                            'encoding'  : 'BASE64',
                                        },

            'RADIUS_KEY'                : {
                                            'var_name'  : 'radius_key',
                                            'type'      : str,
                                            'required'  : False,
                                            'encryption'    : config.disk_encryption,
                                        },

            'RADIUS_CA_CERT'            : {
                                            'var_name'  : 'radius_ca_cert',
                                            'type'      : str,
                                            'required'  : False,
                                            'encoding'  : 'BASE64',
                                        },

            'SSO_CERT'                  : {
                                            'var_name'  : 'sso_cert',
                                            'type'      : str,
                                            'required'  : False,
                                            'encoding'  : 'BASE64',
                                        },

            'SSO_KEY'                   : {
                                            'var_name'  : 'sso_key',
                                            'type'      : str,
                                            'required'  : False,
                                            'encryption': config.disk_encryption,
                                        },

            'SSO_SECRET'                : {
                                            'var_name'  : 'sso_secret',
                                            'type'      : str,
                                            'required'  : False,
                                            'encryption': config.disk_encryption,
                                        },
            'SSO_CSRF_SECRET'           : {
                                            'var_name'  : 'sso_csrf_secret',
                                            'type'      : str,
                                            'required'  : False,
                                            'encryption': config.disk_encryption,
                                        },
            'REQUIRED_VOTES'            : {
                                            'var_name'  : 'required_votes',
                                            'type'      : int,
                                            'required'  : False,
                                        },
            'SSO_HOSTS'                 : {
                                            'var_name'      : 'sso_hosts',
                                            'type'          : list,
                                            'required'      : False,
                                        },

            'CLUSTER_KEY'               : {
                                            'var_name'  : 'cluster_key',
                                            'type'      : str,
                                            'required'  : False,
                                            'encryption': config.disk_encryption,
                                        },
            'FIDO2_CA_CERTS'            : {
                                            'var_name'  : 'fido2_ca_certs',
                                            'type'      : dict,
                                            'required'  : False,
                                        },
            'SSO_LOGO'                  : {
                                            'var_name'  : 'sso_logo',
                                            'type'      : str,
                                            'required'  : False,
                                        },
            'SSO_LOGO_TYPE'             : {
                                            'var_name'  : 'sso_logo_type',
                                            'type'      : str,
                                            'required'  : False,
                                        },
            }

        return object_config

    def _set_name(self, name: str):
        """ Set object name. """
        # Make sure name is lowercase.
        self.name = name.lower()

    def set_variables(self):
        """ Set instance variables. """
        return True

    def verify_acl(self, acl: str, **kwargs):
        """ Verify ACLs required to allow <acl>.

        The parameter is named as in OTPmeObject.verify_acl(), because
        callers pass it by keyword.
        """
        # A site is managed on the site itself: the realms/sites sync
        # overwrites our copy with the data we get from it and keeps only
        # the settings of sync_safe_acls (see otpme/lib/daemon/hostd.py).
        # So changing anything else here would be lost with the next
        # sync. A site object has no site attribute (it is its own site,
        # see OTPmeObject.__init__()), so its name is what we compare.
        # While a site is added it is not our site either, but the ACLs
        # of the add were checked on the realm (_prepare_add()).
        if not config.site_init:
            if self.realm != config.realm or self.name != config.site:
                # Removing the site is not a change the sync could
                # overwrite. Where a site may be removed is handled by
                # mgmt1.
                if acl != "delete:object" and acl not in sync_safe_acls:
                    acl_type = acl.split(":")[0]
                    if acl_type in write_acl_types:
                        return False
        # Finally try to verify ACL via parent class method.
        return self._verify_acl(acl, **kwargs)

    def _write(self, **kwargs):
        """ Wrapper to make sure radius gets reloaded. """
        result = super()._write(**kwargs)
        if not self.radius_reload:
            return result
        self.radius_reload = False
        if self.check_radius_cert_key():
            cluster_radius_reload()
        return result

    def check_radius_cert_key(self):
        """ Check if the certificate and the key RADIUS gets fit together.

        What it gets is what create_cert_files() writes: the RADIUS
        certificate and key where they are set, those of the site where
        they are not. So a certificate set without its key is checked
        against the key of the site, which is what RADIUS would be
        started with.
        """
        radius_cert = self.radius_cert or self.cert
        radius_key = self.radius_key or self.key
        if not radius_cert or not radius_key:
            return True
        try:
            check_ssl_cert_key(radius_cert, radius_key)
        except Exception:
            return False
        return True

    def warn_radius_cert_key(self, callback: JobCallback=default_callback):
        """ Tell the user about a certificate and a key that do not fit. """
        if self.check_radius_cert_key():
            return
        msg = _("WARNING: RADIUS certificate and key do not match. RADIUS is not reloaded and keeps what it has until they do.")
        callback.send(msg)

    def get_master_site(self):
        own_realm = backend.get_object(uuid=config.realm_uuid)
        master_site = backend.get_object(uuid=own_realm.master)
        return master_site

    @object_lock()
    def _handle_acl(
        self,
        action: str,
        acls: List,
        recursive_acls: bool=False,
        apply_default_acls: bool=False,
        object_types: Union[List,None]=None,
        verify_acls: bool=True,
        # Named, and not left to **kwargs: handle_acl() hands it to us,
        # and the call below passes both force=True and **kwargs. With
        # force sitting in kwargs that is the same argument twice, and
        # python refuses it -- which broke "realm init", the one command
        # that reaches this with apply_default_acls set.
        force: bool=False,
        # Handed on to the units, which is where the members are and
        # therefore where workers are started.
        procs: Union[int,None]=None,
        # Top level units this walk leaves alone, see add_acls(). Named
        # so that it stays here and does not ride along to the units.
        skip_units: Union[List,None]=None,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Method to call inherit_default_acl() for all site units. """
        if object_types is None:
            object_types = []
        if skip_units is None:
            skip_units = []
        exception = None

        if action == "add":
            inherit_method = "inherit_default_acl"
        else:
            inherit_method = "disinherit_default_acl"

        if not recursive_acls and not apply_default_acls:
            return callback.ok()

        all_units = backend.search(attribute="uuid",
                                    value="*",
                                    object_type="unit",
                                    return_type="instance",
                                    realm=config.realm,
                                    site=self.name)
        # The top level units, which is what we walk. Counted first so
        # every message can say where in them it is, see
        # Unit._handle_acl().
        top_units = [x for x in all_units if x and not x.unit
                    and x.name not in skip_units]
        unit_count = len(top_units)
        unit_pos = 0

        for unit in top_units:
            unit_pos += 1
            unit_progress = {
                            'pos'   : unit_pos,
                            'total' : unit_count,
                            }

            if recursive_acls:
                # All apply IDs at once, as raw ACLs, see
                # Unit._handle_acl().
                unit_acls = []
                for x_acl in acls:
                    apply_id = unit.get_acl_apply_ids(acl=x_acl)[0]
                    if not apply_id:
                        continue
                    unit_acl = f"{x_acl.owner_type}:{x_acl.owner_uuid}:{apply_id}"
                    unit_acls.append(unit_acl)

                if unit_acls:
                    unit_kwargs = dict(kwargs)
                    unit_kwargs['ignore_unknown_owner'] = True
                    add_status = unit.handle_acl(action=action,
                                        raw_acls=unit_acls,
                                        object_types=object_types,
                                        recursive_acls=recursive_acls,
                                        apply_default_acls=apply_default_acls,
                                        _acl_progress=unit_progress,
                                        verify_acls=verify_acls,
                                        # Named now that _handle_acl()
                                        # names it and it no longer rides
                                        # along in kwargs. It used to
                                        # reach a unit that way and still
                                        # should.
                                        force=force,
                                        procs=procs,
                                        verbose_level=verbose_level,
                                        callback=callback,
                                        **unit_kwargs)
                    if not add_status:
                        exception = True

            if apply_default_acls:
                inherit_acl = True
                if object_types and "unit" not in object_types:
                    inherit_acl = False
                if inherit_acl:
                    unit_inherit_method = getattr(unit, inherit_method)
                    for x_acl in acls:
                        # force, see Unit._handle_acl().
                        add_status = unit_inherit_method(acl=x_acl,
                                        force=True,
                                        procs=procs,
                                        recursive_acls=recursive_acls,
                                        apply_default_acls=apply_default_acls,
                                        object_types=object_types,
                                        _acl_progress=unit_progress,
                                        verify_acls=verify_acls,
                                        verbose_level=verbose_level,
                                        callback=callback,
                                        **kwargs)
                        if not add_status:
                            exception = True

            # Done with this unit, see Unit._handle_acl().
            if not unit.write_acl_changes(callback=callback):
                exception = True
        if exception:
            return callback.error()

        return callback.ok()

    @check_acls(['edit:site_cert'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("change site certificate")
    def change_site_cert(
        self,
        site_cert: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change site cert. """
        msg = _("Change certificate of site '{site_name}'?: ")
        msg = msg.format(site_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_site_cert",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.cert = site_cert
        return self._cache(callback=callback)

    @check_acls(['edit:address'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("change address to {address}")
    def change_address(
        self,
        address: str,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change site IP address. """
        if not force:
            if address == self.address:
                msg = _("Address already set to: {address}")
                msg = msg.format(address=address)
                return callback.error(msg)

        msg = _("Change address of site '{site_name}' to '{address}'?: ")
        msg = msg.format(site_name=self.name, address=address)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_address",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        # FIXME: Check if we got a valid address
        self.address = address
        # Update index.
        self.update_index("address", self.address)
        return self._write(callback=callback)

    @check_acls(['edit:auth_fqdn'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("change auth FQDN to {fqdn}")
    def change_auth_fqdn(
        self,
        fqdn: str,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change site auth FQDN. """
        if not force:
            if fqdn == self.auth_fqdn:
                msg = _("Fqdn already set to: {fqdn}")
                msg = msg.format(fqdn=fqdn)
                return callback.error(msg)

        msg = _("Change auth FQDN of site '{site_name}' to '{fqdn}'?: ")
        msg = msg.format(site_name=self.name, fqdn=fqdn)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_auth_fqdn",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        # FIXME: Check if we got a valid FQDN.
        self.auth_fqdn = fqdn
        # Update index.
        self.update_index("auth_fqdn", self.auth_fqdn)
        return self._write(callback=callback)

    def gen_mgmt_cert(
        self,
        force: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        # Load site CA.
        site = backend.get_object(object_type="site", uuid=config.site_uuid)
        site_ca = backend.get_object(object_type="ca", uuid=site.ca)
        if not site_ca:
            msg = _("Problem loading site CA '{site_ca_path}'.")
            msg = msg.format(site_ca_path=config.site_ca_path)
            return callback.error(msg)

        msg, log_msg = _("Generating new certificate...", log=True)
        logger.debug(log_msg)
        callback.send(msg)
        # Wait a moment before starting CPU intensive job to prevent delay
        # when transmitting above message to user.
        time.sleep(0.01)

        # Try to create cert.
        cert_valid = config.default_node_validity
        try:
            result = site_ca.create_host_cert(cn=self.mgmt_fqdn,
                                        host_type="node",
                                        valid=cert_valid,
                                        verify_acls=False,
                                        callback=callback,
                                        _caller=_caller)
        except Exception as e:
            config.raise_exception()
            msg = _("Unable to create new certificate: {error}")
            msg = msg.format(error=e)
            return callback.error(msg)
        # On an error the CA gives False and has said why already, e.g.
        # a site CA without its key.
        if not result:
            return callback.error()
        cert, key = result

        self.mgmt_cert = cert
        self.mgmt_key = key

        return self._cache(callback=callback)

    def gen_sso_cert(
        self,
        force: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        # Load site CA.
        site = backend.get_object(object_type="site", uuid=config.site_uuid)
        site_ca = backend.get_object(object_type="ca", uuid=site.ca)
        if not site_ca:
            msg = _("Problem loading site CA '{site_ca_path}'.")
            msg = msg.format(site_ca_path=config.site_ca_path)
            return callback.error(msg)

        msg, log_msg = _("Generating new certificate...", log=True)
        logger.debug(log_msg)
        callback.send(msg)
        # Wait a moment before starting CPU intensive job to prevent delay
        # when transmitting above message to user.
        time.sleep(0.01)

        # Try to create cert.
        cert_valid = config.default_node_validity
        try:
            result = site_ca.create_host_cert(cn=self.sso_fqdn,
                                        host_type="node",
                                        valid=cert_valid,
                                        verify_acls=False,
                                        callback=callback,
                                        _caller=_caller)
        except Exception as e:
            config.raise_exception()
            msg = _("Unable to create new certificate: {error}")
            msg = msg.format(error=e)
            return callback.error(msg)
        # On an error the CA gives False and has said why already, see
        # gen_mgmt_cert().
        if not result:
            return callback.error()
        cert, key = result

        self.sso_cert = cert
        self.sso_key = key

        return self._cache(callback=callback)

    def gen_rest_cert(
        self,
        force: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ A certificate of the site CA for rest_fqdn, for restd. """
        site = backend.get_object(object_type="site", uuid=config.site_uuid)
        site_ca = backend.get_object(object_type="ca", uuid=site.ca)
        if not site_ca:
            msg = _("Problem loading site CA '{site_ca_path}'.")
            msg = msg.format(site_ca_path=config.site_ca_path)
            return callback.error(msg)

        msg, log_msg = _("Generating new certificate...", log=True)
        logger.debug(log_msg)
        callback.send(msg)
        # Wait a moment before starting CPU intensive job to prevent delay
        # when transmitting above message to user.
        time.sleep(0.01)

        cert_valid = config.default_node_validity
        try:
            result = site_ca.create_host_cert(cn=self.rest_fqdn,
                                        host_type="node",
                                        valid=cert_valid,
                                        verify_acls=False,
                                        callback=callback,
                                        _caller=_caller)
        except Exception as e:
            config.raise_exception()
            msg = _("Unable to create new certificate: {error}")
            msg = msg.format(error=e)
            return callback.error(msg)
        # On an error the CA gives False and has said why already, see
        # gen_mgmt_cert().
        if not result:
            return callback.error()
        cert, key = result

        self.rest_cert = cert
        self.rest_key = key

        return self._cache(callback=callback)

    @check_acls(['edit:mgmt_fqdn'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("change mgmt FQDN to {fqdn}")
    def change_mgmt_fqdn(
        self,
        fqdn: str,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change site mgmt FQDN. """
        if not force:
            if fqdn == self.mgmt_fqdn:
                msg = _("Fqdn already set to: {fqdn}")
                msg = msg.format(fqdn=fqdn)
                return callback.error(msg)

        msg = _("This also creates a new mgmt certificate. Change mgmt FQDN of site '{site_name}' to '{fqdn}'?: ")
        msg = msg.format(site_name=self.name, fqdn=fqdn)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_mgmt_fqdn",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        # FIXME: Check if we got a valid FQDN.
        self.mgmt_fqdn = fqdn
        # Update index.
        self.update_index("mgmt_fqdn", self.mgmt_fqdn)
        # Gen mgmt fqdn cert/key. Without it the FQDN is not changed:
        # the old cert is not for the new name.
        if not self.gen_mgmt_cert(callback=callback):
            return callback.error()
        return self._write(callback=callback)

    @check_acls(['edit:sso_fqdn'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("change SSO FQDN to {fqdn}")
    def change_sso_fqdn(
        self,
        fqdn: str,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change site sso FQDN. """
        if not force:
            if fqdn == self.sso_fqdn:
                msg = _("Fqdn already set to: {fqdn}")
                msg = msg.format(fqdn=fqdn)
                return callback.error(msg)

        msg = _("This also creates a new SSO certificate. Change SSO FQDN of site '{site_name}' to '{fqdn}'?: ")
        msg = msg.format(site_name=self.name, fqdn=fqdn)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_sso_fqdn",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        # FIXME: Check if we got a valid FQDN.
        self.sso_fqdn = fqdn
        # Update index.
        self.update_index("sso_fqdn", self.sso_fqdn)
        # Gen SSO fqdn cert/key. Without it the FQDN is not changed,
        # see change_mgmt_fqdn().
        if not self.gen_sso_cert(callback=callback):
            return callback.error()
        return self._write(callback=callback)

    @check_acls(['edit:rest_fqdn'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("change REST FQDN to {fqdn}")
    def change_rest_fqdn(
        self,
        fqdn: str,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change the name of the REST API. """
        if not force:
            if fqdn == self.rest_fqdn:
                msg = _("Fqdn already set to: {fqdn}")
                msg = msg.format(fqdn=fqdn)
                return callback.error(msg)

        msg = _("This also creates a new REST certificate. Change REST FQDN of site '{site_name}' to '{fqdn}'?: ")
        msg = msg.format(site_name=self.name, fqdn=fqdn)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_rest_fqdn",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.rest_fqdn = fqdn
        self.update_index("rest_fqdn", self.rest_fqdn)
        if not self.gen_rest_cert(callback=callback):
            return callback.error()
        return self._write(callback=callback)

    @check_acls(['edit:radius_cert'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("change RADIUS certificate")
    def change_radius_cert(
        self,
        radius_cert: Union[str,None]=None,
        radius_key: Union[str,None]=None,
        radius_ca_cert: Union[str,None]=None,
        force: bool=False,
        verify_acls: bool=True,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change radius cert. """
        # The key and the CA certificate have commands and ACLs of their
        # own. Giving them with the certificate must not be a way around
        # those.
        if verify_acls:
            if radius_key and not self.verify_acl("edit:radius_key"):
                msg = denied_msg(self, "edit:radius_key")
                return callback.error(msg, exception=PermissionDenied)
            if radius_ca_cert and not self.verify_acl("edit:radius_ca_cert"):
                msg = denied_msg(self, "edit:radius_ca_cert")
                return callback.error(msg, exception=PermissionDenied)

        msg = _("Change RADIUS certificate of site '{site_name}'?: ")
        msg = msg.format(site_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_radius_cert",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.radius_cert = radius_cert
        if radius_key:
            self.radius_key = radius_key
        if radius_ca_cert:
            self.radius_ca_cert = radius_ca_cert
        self.warn_radius_cert_key(callback=callback)
        # Make sure radius gets reloaded.
        self.radius_reload = True
        return self._cache(callback=callback)

    @check_acls(['edit:radius_key'])
    @object_lock()
    @backend.transaction
    @audit_log(ignore_args=['radius_key'])
    @object_changelog("change RADIUS key")
    def change_radius_key(
        self,
        radius_key: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change radius cert. """
        msg = _("Change RADIUS key of site '{site_name}'?: ")
        msg = msg.format(site_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_radius_key",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.radius_key = radius_key
        self.warn_radius_cert_key(callback=callback)
        # Make sure radius gets reloaded.
        self.radius_reload = True
        return self._cache(callback=callback)

    @check_acls(['edit:radius_ca_cert'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("change RADIUS CA certificate")
    def change_radius_ca_cert(
        self,
        radius_ca_cert: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change radius cert. """
        msg = _("Change RADIUS CA certificate of site '{site_name}'?: ")
        msg = msg.format(site_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_radius_cert",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.radius_ca_cert = radius_ca_cert
        # Make sure radius gets reloaded.
        self.radius_reload = True
        return self._cache(callback=callback)

    @check_acls(['edit:sso_cert'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("change SSO certificate")
    def change_sso_cert(
        self,
        sso_cert: Union[str,None]=None,
        sso_key: Union[str,None]=None,
        force: bool=False,
        verify_acls: bool=True,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change sso cert. """
        # The key has a command and an ACL of its own, as with the
        # RADIUS certificate above.
        if verify_acls:
            if sso_key and not self.verify_acl("edit:sso_key"):
                msg = denied_msg(self, "edit:sso_key")
                return callback.error(msg, exception=PermissionDenied)

        msg = _("Change SSO certificate of site '{site_name}'?: ")
        msg = msg.format(site_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_sso_cert",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.sso_cert = sso_cert
        if sso_key:
            self.sso_key = sso_key
        self.warn_sso_cert_key(callback=callback)
        return self._cache(callback=callback)

    @check_acls(['edit:sso_key'])
    @object_lock()
    @backend.transaction
    @audit_log(ignore_args=['sso_key'])
    @object_changelog("change SSO key")
    def change_sso_key(
        self,
        sso_key: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change sso cert. """
        msg = _("Change SSO key of site '{site_name}'?: ")
        msg = msg.format(site_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_sso_key",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.sso_key = sso_key
        self.warn_sso_cert_key(callback=callback)
        return self._cache(callback=callback)

    def warn_sso_cert_key(self, callback: JobCallback=default_callback):
        """ Tell the user about an SSO certificate and key that do not fit.

        httpd checks the pair itself: it keeps the old one on a reload
        and refuses to start with it (see otpme/lib/daemon/httpd.py).
        Both only say so in the log of the host the portal runs on.
        """
        if not self.sso_cert or not self.sso_key:
            return
        try:
            check_ssl_cert_key(self.sso_cert, self.sso_key)
        except Exception:
            msg = _("WARNING: SSO certificate and key do not match. The portal keeps the old pair on a reload and does not start with this one.")
            callback.send(msg)

    @check_acls(['edit:rest_cert'])
    @object_lock()
    @backend.transaction
    @audit_log(ignore_args=['rest_key'])
    @object_changelog("change REST certificate")
    def change_rest_cert(
        self,
        rest_cert: Union[str,None]=None,
        rest_key: Union[str,None]=None,
        force: bool=False,
        verify_acls: bool=True,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change the certificate of the REST API. """
        # The key has a command and an ACL of its own, as with the SSO
        # certificate above.
        if verify_acls:
            if rest_key and not self.verify_acl("edit:rest_key"):
                msg = denied_msg(self, "edit:rest_key")
                return callback.error(msg, exception=PermissionDenied)

        msg = _("Change REST certificate of site '{site_name}'?: ")
        msg = msg.format(site_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_rest_cert",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.rest_cert = rest_cert
        if rest_key:
            self.rest_key = rest_key
        self.warn_rest_cert_key(callback=callback)
        return self._cache(callback=callback)

    @check_acls(['edit:rest_key'])
    @object_lock()
    @backend.transaction
    @audit_log(ignore_args=['rest_key'])
    @object_changelog("change REST key")
    def change_rest_key(
        self,
        rest_key: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change the key of the REST certificate. """
        msg = _("Change REST key of site '{site_name}'?: ")
        msg = msg.format(site_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_rest_key",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.rest_key = rest_key
        self.warn_rest_cert_key(callback=callback)
        return self._cache(callback=callback)

    def warn_rest_cert_key(self, callback: JobCallback=default_callback):
        """ Tell the user about a REST certificate and key that do not
        fit. restd keeps the old pair on a reload and does not start
        with it (see otpme/lib/daemon/restd.py). """
        if not self.rest_cert or not self.rest_key:
            return
        try:
            check_ssl_cert_key(self.rest_cert, self.rest_key)
        except Exception:
            msg = _("WARNING: REST certificate and key do not match. restd keeps the old pair on a reload and does not start with this one.")
            callback.send(msg)

    @check_acls(['edit:sso_secret'])
    @object_lock()
    @backend.transaction
    @audit_log(ignore_args=['secret'])
    @object_changelog("change SSO secret")
    def change_sso_secret(
        self,
        secret: str,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change sso secret. """
        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_sso_secret",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        msg = _("All existing SSO sessions become invalid. Change SSO secret of site '{name}'?: ")
        msg = msg.format(name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()
        self.sso_secret = secret
        return self._cache(callback=callback)

    @check_acls(['edit:oidc_pairwise_secret'])
    @object_lock()
    @backend.transaction
    @audit_log(ignore_args=['secret'])
    @object_changelog("change OIDC pairwise secret")
    def change_oidc_pairwise_secret(
        self,
        secret: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Rotate the per-Site OIDC pairwise sub HMAC key.

        Without ``secret`` a fresh 64-hex-char key is autogenerated.
        Pass ``secret`` only when re-importing a known value during a
        site clone / DR drill -- otherwise omit so the OP never sees
        a human-chosen key.

        WARNING: rotating invalidates every existing pairwise sub on
        every RP -- the next ID Token presents a new sub for the same
        user, and RPs that key their account model on sub will see a
        "fresh" user (account split / lockout). Only rotate after a
        suspected key leak, then coordinate re-linking with each RP.
        """
        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()
        if not force:
            msg = _("All existing pairwise 'sub' values on RPs will change. Rotate OIDC pairwise secret for site '{name}'?: ")
            msg = msg.format(name=self.name)
            if not self.ask_change_confirmation(msg, force=force,
                                                callback=callback):
                return callback.abort()
        if secret:
            self.oidc_pairwise_secret = secret
            audit_reason = "rotate_explicit"
        else:
            self.oidc_pairwise_secret = stuff.gen_secret(len=64, encoding="hex")
            audit_reason = "rotate_autogen"
        actor = None
        try:
            if config.auth_token:
                actor = config.auth_token.rel_path
        except Exception:
            pass
        emit_audit("Crypto", "oidc_pairwise_secret_generated",
                   level='warning',
                   actor=actor,
                   site=self.name,
                   reason=audit_reason)
        return self._cache(callback=callback)

    @check_acls(['edit:tiqr_secret'])
    @object_lock()
    @backend.transaction
    @audit_log(ignore_args=['secret'])
    @object_changelog("change tiqr secret")
    def change_tiqr_secret(
        self,
        secret: Union[str,None]=None,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Rotate the per-Site tiqr HMAC key.

        Without ``secret`` a fresh 64 byte key is autogenerated. Pass
        ``secret`` only when re-importing a known value during a site
        clone -- otherwise omit it so nobody ever picks this by hand.

        Rotating is cheap and needs no confirmation: the key only
        derives the challenge and the poll id of a login attempt, both
        of which live for tiqr_challenge_expiry seconds. Logins that are
        in flight at that moment fail and can be retried. Enrolled
        phones, token secrets and sessions are untouched.
        """
        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()
        if secret:
            self.tiqr_secret = secret
            audit_reason = "rotate_explicit"
        else:
            self.tiqr_secret = stuff.gen_secret(len=64, encoding="hex")
            audit_reason = "rotate_autogen"
        actor = None
        try:
            if config.auth_token:
                actor = config.auth_token.rel_path
        except Exception:
            pass
        emit_audit("Crypto", "tiqr_secret_generated",
                   actor=actor,
                   site=self.name,
                   reason=audit_reason)
        return self._cache(callback=callback)

    @check_acls(['edit:sso_csrf_secret'])
    @object_lock()
    @backend.transaction
    @audit_log(ignore_args=['secret'])
    @object_changelog("change SSO CSRF secret")
    def change_sso_csrf_secret(
        self,
        secret: str,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change sso CSRF secret. """
        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_sso_csrf_secret",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        msg = _("Forms opened in the SSO portal have to be reloaded. Change SSO CSRF secret of site '{name}'?: ")
        msg = msg.format(name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()
        self.sso_csrf_secret = secret
        return self._cache(callback=callback)

    @check_acls(['edit:cluster_key'])
    @object_lock()
    @backend.transaction
    @audit_log(ignore_args=['cluster_key'])
    @object_changelog("change cluster key")
    def change_cluster_key(
        self,
        cluster_key: str,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change cluster key. """
        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_cluster_key",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        # Nodes send an OTP of the key, and the OTP is md5 of the time
        # and the key: who records one can try keys offline, fast. The
        # key we make ourselves has 64 characters.
        if not isinstance(cluster_key, str) \
        or len(cluster_key) < MIN_CLUSTER_KEY_LEN:
            msg = _("The cluster key needs at least {min_len} characters.")
            msg = msg.format(min_len=MIN_CLUSTER_KEY_LEN)
            return callback.error(msg)
        msg = _("Nodes that do not get the new key drop out of the cluster. Change cluster key of site '{name}'?: ")
        msg = msg.format(name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()
        self.cluster_key = cluster_key
        return self._cache(callback=callback)

    @check_acls(['enable:auth'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("enable authentication")
    def enable_auth(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Enable authentication with the site. """
        if self.auth_enabled:
            msg = _("Authentication with site '{name}' is already enabled.")
            msg = msg.format(name=self.name)
            return callback.error(msg)

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_auth",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        if not force and self.uuid == config.site_uuid:
            msg = _("Enable authentication for own site? ")
            answer = callback.ask(msg)
            if answer.lower() != "y":
                return callback.abort()
        elif self.uuid != config.site_uuid:
            msg = _("Enable authentication with site '{name}'?: ")
            msg = msg.format(name=self.name)
            if not self.ask_change_confirmation(msg, force=force, callback=callback):
                return callback.abort()

        self.auth_enabled = True
        self.update_index("auth_enabled", self.auth_enabled)
        return self._write(callback=callback)

    @check_acls(['disable:auth'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("disable authentication")
    def disable_auth(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Disable authentication with the site. """
        if not self.auth_enabled:
            msg = _("Authentication with site '{name}' is already disabled.")
            msg = msg.format(name=self.name)
            return callback.error(msg)

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable_auth",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        if not force and self.uuid == config.site_uuid:
            msg = _("Disable authentication for own site? This will disable ALL logins!: ")
            answer = callback.ask(msg)
            if answer.lower() != "y":
                return callback.abort()
        elif self.uuid != config.site_uuid:
            msg = _("Disable authentication with site '{name}'?: ")
            msg = msg.format(name=self.name)
            if not self.ask_change_confirmation(msg, force=force, callback=callback):
                return callback.abort()

        self.auth_enabled = False
        self.update_index("auth_enabled", self.auth_enabled)
        return self._write(callback=callback)

    @check_acls(['enable:sync'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("enable synchronization")
    def enable_sync(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Enable synchronization with the site. """
        if self.sync_enabled:
            msg = _("Synchronization with site '{name}' is already enabled.")
            msg = msg.format(name=self.name)
            return callback.error(msg)

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_sync",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        if not force and self.uuid == config.site_uuid:
            msg = _("Enable synchronization of own site '{name}'?: ")
            msg = msg.format(name=self.name)
            answer = callback.ask(msg)
            if answer.lower() != "y":
                return callback.abort()
        elif self.uuid != config.site_uuid:
            msg = _("Enable synchronization with site '{name}'?: ")
            msg = msg.format(name=self.name)
            if not self.ask_change_confirmation(msg, force=force, callback=callback):
                return callback.abort()

        self.sync_enabled = True
        self.update_index("sync_enabled", self.sync_enabled)
        return self._write(callback=callback)

    @check_acls(['disable:sync'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("disable synchronization")
    def disable_sync(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Disable synchronization with the site. """
        if self.uuid == config.site_uuid:
            msg = _("Cannot disable synchronization of own site.")
            return callback.error(msg)

        if not self.sync_enabled:
            msg = _("Synchronization with site '{name}' is already disabled.")
            msg = msg.format(name=self.name)
            return callback.error(msg)

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable_sync",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        msg = _("Disable synchronization with site '{name}'?: ")
        msg = msg.format(name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        self.sync_enabled = False
        self.update_index("sync_enabled", self.sync_enabled)
        return self._write(callback=callback)

    def set_maintenance(
        self,
        state: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Switch maintenance of the site on or off, or say why it is on.

        The switch is written with maintenance.override(): the site is
        an object of the tree as well, and could not be switched off
        again otherwise.
        """
        if state is None or state == "status":
            return self.show_maintenance(callback=callback, _caller=_caller)
        if state not in ("on", "off"):
            msg = _("Unknown maintenance state: {state}")
            msg = msg.format(state=state)
            return callback.error(msg)
        if self.uuid != config.site_uuid:
            msg = _("Maintenance of a site is switched on one of its nodes: {name}")
            msg = msg.format(name=self.name)
            return callback.error(msg)
        with maintenance.override():
            if state == "on":
                return self.enable_maintenance(force=force,
                                            run_policies=run_policies,
                                            callback=callback,
                                            _caller=_caller)
            return self.disable_maintenance(force=force,
                                        run_policies=run_policies,
                                        callback=callback,
                                        _caller=_caller)

    @check_acls(['view:maintenance'])
    def show_maintenance(
        self,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Say whether the site is in maintenance on this node, and why. """
        reasons = maintenance.get_reasons(self)
        if not reasons:
            msg = _("Site '{name}' is not in maintenance.")
            msg = msg.format(name=self.name)
            return callback.ok(msg)
        msg = _("Site '{name}' is in maintenance:")
        msg = msg.format(name=self.name)
        callback.send(msg)
        for reason in reasons:
            callback.send(reason)
        return callback.ok()

    @check_acls(['enable:maintenance'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("enable maintenance")
    def enable_maintenance(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Switch maintenance on: no object of the tree is written. """
        if self.maintenance == maintenance.MANUAL:
            msg = _("Maintenance of site '{name}' is already switched on.")
            msg = msg.format(name=self.name)
            return callback.error(msg)

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        msg = _("Switch maintenance of site '{name}' on?: ")
        msg = msg.format(name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        # By hand wins over an upgrade: the upgrade leaves it on.
        self.maintenance = maintenance.MANUAL
        return self._write(callback=callback)

    @check_acls(['disable:maintenance'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("disable maintenance")
    def disable_maintenance(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Switch maintenance off, whoever switched it on.

        The site stays in maintenance while its code and its objects
        are of other versions. That is said, not refused: it is what
        "otpme-site upgrade" is for.
        """
        if not self.maintenance:
            msg = _("Maintenance of site '{name}' is not switched on.")
            msg = msg.format(name=self.name)
            return callback.error(msg)

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        msg = _("Switch maintenance of site '{name}' off?: ")
        msg = msg.format(name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        self.maintenance = None
        reasons = maintenance.get_reasons(self)
        if reasons:
            msg = _("Site '{name}' stays in maintenance:")
            msg = msg.format(name=self.name)
            callback.send(msg)
            for reason in reasons:
                callback.send(reason)
        return self._write(callback=callback)

    @check_acls(['enable:oidc'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("enable OIDC")
    def enable_oidc(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Enable OIDC for the site. """
        if self.oidc_enabled:
            msg = _("OIDC for site '{name}' is already enabled.")
            msg = msg.format(name=self.name)
            return callback.error(msg)

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_oidc",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        if not force:
            msg = _("Enable OIDC for site '{name}'?: ")
            msg = msg.format(name=self.name)
            if not self.ask_change_confirmation(msg, force=force, callback=callback):
                return callback.abort()

        self.oidc_enabled = True
        self.update_index("oidc_enabled", self.oidc_enabled)

        found_active_key = False
        for key_id in self.oidc_keys:
            k = self.oidc_keys[key_id]
            if k["otpme_status"] != "active":
                continue
            found_active_key = True
        if not found_active_key:
            self.gen_oidc_key(force=True)

        # Auto-generate the per-Site pairwise HMAC key. Without it,
        # subject_type=pairwise collapses to a deterministic value
        # across sites that share a sector_id, defeating the privacy
        # guarantee announced in /.well-known discovery.
        if not self.oidc_pairwise_secret:
            self.oidc_pairwise_secret = stuff.gen_secret(len=64, encoding="hex")
            actor = None
            try:
                if config.auth_token:
                    actor = config.auth_token.rel_path
            except Exception:
                pass
            emit_audit("Crypto", "oidc_pairwise_secret_generated",
                       actor=actor,
                       site=self.name,
                       reason="enable_oidc")

        return self._write(callback=callback)

    @check_acls(['disable:oidc'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("disable OIDC")
    def disable_oidc(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Disable OIDC for the site. """
        if not self.oidc_enabled:
            msg = _("OIDC for site '{name}' is already disabled.")
            msg = msg.format(name=self.name)
            return callback.error(msg)

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable_oidc",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        if not force:
            msg = _("Disable OIDC for site '{name}'?: ")
            msg = msg.format(name=self.name)
            if not self.ask_change_confirmation(msg, force=force, callback=callback):
                return callback.abort()

        self.oidc_enabled = False
        self.update_index("oidc_enabled", self.oidc_enabled)

        return self._write(callback=callback)

    # High-level shortcuts for the kty/size/alg trio. Admins use one
    # of these via --key_type; advanced users can pass --kty/--size/
    # --alg directly.
    OIDC_KEY_TYPE_PRESETS = {
        "rsa":      {"kty": "RSA", "size": 2048,      "alg": "RS256"},
        "rsa-3072": {"kty": "RSA", "size": 3072,      "alg": "RS256"},
        "rsa-4096": {"kty": "RSA", "size": 4096,      "alg": "RS256"},
        "ec":       {"kty": "EC",  "size": "P-256",   "alg": "ES256"},
        "ec-p256":  {"kty": "EC",  "size": "P-256",   "alg": "ES256"},
        "ec-p384":  {"kty": "EC",  "size": "P-384",   "alg": "ES384"},
        "ec-p521":  {"kty": "EC",  "size": "P-521",   "alg": "ES512"},
        "ed25519":  {"kty": "OKP", "size": "Ed25519", "alg": "EdDSA"},
    }

    @check_acls(['renew:oidc_key'])
    @audit_log()
    @object_changelog("generate OIDC key {key_type}")
    def gen_oidc_key(
        self,
        key_type: Union[str,None]=None,
        kty: Union[str,None]=None,
        size=None,
        alg: Union[str,None]=None,
        retired_max_age: Union[int,None]=None,
        force: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        from otpme.lib.encryption.jwk import generate_signing_key
        msg, log_msg = _("Generating OIDC key...", log=True)
        logger.debug(log_msg)
        callback.send(msg)

        if retired_max_age is None:
            retired_max_age = self.get_oidc_retired_max_age()

        # Resolve key_type preset, or fall back to explicit kty/size/alg.
        if key_type is not None:
            if any(x is not None for x in (kty, size, alg)):
                msg = _("--key-type cannot be combined with --kty/--size/--alg.")
                return callback.error(msg)
            preset = self.OIDC_KEY_TYPE_PRESETS.get(key_type)
            if preset is None:
                msg = _("Unknown key_type '{key_type}'. Allowed: {allowed}")
                msg = msg.format(key_type=key_type,
                                 allowed=", ".join(sorted(self.OIDC_KEY_TYPE_PRESETS)))
                return callback.error(msg)
            kty = preset["kty"]
            size = preset["size"]
            alg = preset["alg"]
        else:
            if kty is None:
                kty = "RSA"
            if size is None:
                size = 2048 if kty == "RSA" else ("P-256" if kty == "EC" else "Ed25519")
            # The algorithm that goes with the key. It used to be RS256
            # whatever the key type, which only an RSA key can sign with.
            if alg is None:
                if kty == "EC":
                    alg = OIDC_DEFAULT_ALGS.get(str(size))
                else:
                    alg = OIDC_DEFAULT_ALGS.get(kty)
                if alg is None:
                    msg = _("No default algorithm for a {kty} key of size {size}. Please give --alg.")
                    msg = msg.format(kty=kty, size=size)
                    return callback.error(msg)
            # A key is made whatever algorithm it is labelled with, and
            # one that cannot sign with its own label only fails when
            # the first token is issued.
            if kty == "RSA":
                alg_fits = alg in ("RS256", "RS384", "RS512")
            elif kty == "EC":
                alg_fits = alg == OIDC_DEFAULT_ALGS.get(str(size))
            else:
                alg_fits = alg == OIDC_DEFAULT_ALGS.get(kty)
            if not alg_fits:
                msg = _("Algorithm {alg} does not fit a {kty} key of size {size}.")
                msg = msg.format(alg=alg, kty=kty, size=size)
                return callback.error(msg)
            # CLI passes everything as string; RSA needs int bits.
            if kty == "RSA" and isinstance(size, str):
                try:
                    size = int(size)
                except ValueError:
                    msg = _("RSA size must be an integer (e.g. 2048): {size}")
                    msg = msg.format(size=size)
                    return callback.error(msg)

        msg = _("The current key gets retired. Generate new OIDC signing key for site '{site_name}'?: ")
        msg = msg.format(site_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        now = int(time.time())
        try:
            new_key = generate_signing_key(kty=kty, size=size, alg=alg)
        except (ValueError, TypeError) as e:
            msg = _("Key generation failed: {err}")
            msg = msg.format(err=e)
            return callback.error(msg)

        # Remove outdated keys.
        purged_kids = []
        for key_id in dict(self.oidc_keys):
            k = self.oidc_keys[key_id]
            if k.get("otpme_status") != "retired":
                continue
            if (now - k.get("retired_at", 0)) < retired_max_age:
                continue
            self.oidc_keys.pop(key_id)
            purged_kids.append(key_id)

        # Flip active key.
        retired_kid = None
        for key_id in dict(self.oidc_keys):
            k = self.oidc_keys[key_id]
            if k["otpme_status"] != "active":
                continue
            k["otpme_status"] = "retired"
            k["retired_at"] = now
            retired_kid = key_id

        self.oidc_keys[new_key["kid"]] = new_key

        actor = None
        try:
            if config.auth_token:
                actor = config.auth_token.rel_path
        except Exception:
            pass
        emit_audit("Crypto", "oidc_key_rotated",
                   actor=actor,
                   site=self.name,
                   new_kid=new_key["kid"],
                   alg=new_key.get("alg"),
                   kty=new_key.get("kty"),
                   retired_kid=retired_kid,
                   purged_kids=','.join(purged_kids) if purged_kids else None,
                   force=force)

        return self._cache(callback=callback)

    @check_acls(['revoke:oidc_key'])
    @audit_log()
    @object_changelog("revoke OIDC key {kid}")
    def revoke_oidc_key(
        self,
        kid: str,
        force: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Revoke an OIDC signing key (compromise scenario).

        Unlike rotation, the key is removed from oidc_keys outright so
        it disappears from JWKS and any token signed by it stops
        verifying. If the revoked key was the active one, a fresh
        active key is generated immediately.
        """
        if str(kid) not in self.oidc_keys:
            msg = _("No such OIDC key: {kid}")
            msg = msg.format(kid=kid)
            return callback.error(msg)

        k = self.oidc_keys[kid]
        was_active = k.get("otpme_status") == "active"

        if not force:
            msg = _("All tokens signed by the key will be invalidated. Revoke OIDC key '{kid}'?: ")
            msg = msg.format(kid=kid)
            if not self.ask_change_confirmation(msg, force=force, callback=callback):
                return callback.abort()

        self.oidc_keys.pop(kid)

        msg, log_msg = _("OIDC key revoked: {kid}", log=True)
        msg = msg.format(kid=kid)
        log_msg = log_msg.format(kid=kid)
        logger.warning(log_msg)
        callback.send(msg)

        actor = None
        try:
            if config.auth_token:
                actor = config.auth_token.rel_path
        except Exception:
            pass
        emit_audit("Crypto", "oidc_key_revoked",
                   level='warning',
                   actor=actor,
                   site=self.name,
                   kid=kid,
                   was_active=was_active,
                   force=force)

        if was_active:
            msg, log_msg = _("Revoked active OIDC key, generating replacement.",
                             log=True)
            logger.warning(log_msg)
            callback.send(msg)
            return self.gen_oidc_key(force=True, callback=callback, _caller=_caller)

        return self._cache(callback=callback)

    # view_all, because what is shown are the keys whole, the private
    # parts included. A plain "view" does not cover it.
    @check_acls(['view_all:oidc_keys'])
    @audit_log()
    def show_oidc_keys(
        self,
        force: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        oidc_keys = self.get_oidc_keys()
        return callback.ok(oidc_keys)

    def get_oidc_retired_max_age(self):
        """ How long a retired signing key stays published, in seconds. """
        try:
            max_age = self.get_config_parameter("oidc_retired_max_age",
                                                apply_getter=False)
        except Exception:
            max_age = None
        if max_age is None:
            return OIDC_RETIRED_MAX_AGE
        try:
            return int(max_age)
        except (TypeError, ValueError):
            return OIDC_RETIRED_MAX_AGE

    def get_published_oidc_keys(self):
        """ The signing keys an RP is told about: /jwks and discovery.

        The active key, and the retired ones for as long as
        oidc_retired_max_age says. A retired key past that stays in
        oidc_keys until the next renewal removes it, and the OP itself
        goes on checking with it (an id_token_hint may be far older,
        see oidc_id_token_hint_max_age) -- it is only no longer handed
        out.
        """
        max_age = self.get_oidc_retired_max_age()
        now = int(time.time())
        published = {}
        oidc_keys = self.get_oidc_keys()
        for key_id in oidc_keys:
            k = oidc_keys[key_id]
            if k.get("otpme_status") == "retired":
                if (now - k.get("retired_at", 0)) >= max_age:
                    continue
            published[key_id] = k
        return published

    def get_oidc_keys(self):
        """ Return a plain ``dict`` snapshot of OIDC signing keys.

        Site attributes that are dicts are wrapped in
        ``IncrementalDict`` for cluster-sync change tracking.
        ``IncrementalDict`` is not a ``dict`` subclass, which breaks
        joserfc's ``isinstance(value, dict)`` discrimination in
        ``Key.import_key`` -- it'd then take the PEM/bytes path and
        raise ``TypeError`` on a non-bytes input. ``.copy()`` on
        ``IncrementalDict`` recursively unwraps to plain dicts (see
        ``IncrementalDict.copy``), so callers handing JWKs to
        joserfc must go through this getter rather than reading
        ``self.oidc_keys`` directly.

        Read-only snapshot: mutations on the returned dict do NOT
        propagate back. Internal Site code that mutates keys (rotate,
        revoke) still works on ``self.oidc_keys`` directly to keep
        the cluster-sync incremental machinery alive.
        """
        return self.oidc_keys.copy() if self.oidc_keys else {}

    def create_site_cert(
        self,
        valid: Union[int,None]=None,
        key_len: Union[int,None]=None,
        key: Union[str,None]=None,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Create site certificate, with <key> for that key. """
        from otpme.lib.classes.ca import Ca
        if key_len is None:
            key_len = config.default_site_key_len
        if valid is None:
            valid = config.default_site_validity
        site_ca = Ca(path=config.site_ca_path)
        site_ca.exists()

        if key:
            msg = _("Generating site certificate for the key of the site.")
        else:
            msg = _("Generating site certificate ({key_len} bits).")
            msg = msg.format(key_len=key_len)
        callback.send(msg)

        cn = f"{self.name}.{self.realm}"
        try:
            cert, \
            key = site_ca.create_server_cert(cn=cn,
                                            key=key,
                                            key_len=key_len,
                                            valid=valid,
                                            self_signed=False,
                                            verify_acls=False)
        except Exception as e:
            msg = _("Unable to create site certificate: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

        return cert, key

    @check_acls(['renew:cert'])
    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log()
    @object_changelog("renew certificate")
    def renew_cert(
        self,
        valid: Union[int,None]=None,
        key_len: Union[int,None]=None,
        new_key: bool=False,
        force: bool=False,
        run_policies: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Renew the site certificate, for the key the site has.

        With <new_key> the key as well: the old certificate is revoked,
        and what is encrypted with the old key is encrypted with the new
        one (site_key.py). A site without a key yet (init, join) gets
        one in any case. What else follows, see otpme-site(1).
        """
        # The first certificate of a site (init, join).
        first_cert = not self.key or not self.cert
        if first_cert:
            new_key = True
        if key_len is not None and not new_key:
            msg = _("--key-len needs --key.")
            return callback.error(msg)

        if new_key and not first_cert:
            msg = _("Renew the certificate and the key of site '{site_name}'? Every node and host, of this site and of the other sites, must then run 'otpme-tool sync --request-site-cert sites', else its logins to this site fail. See otpme-site(1), renew_cert: ")
        else:
            msg = _("Renew the certificate of site '{site_name}'? The key stays: ")
        msg = msg.format(site_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("renew_cert",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        # The RADIUS server shows the certificate of the site, unless
        # it has one of its own (_write()).
        self.radius_reload = True

        if not new_key:
            # Nodes and hosts use only the public key of the certificate
            # they have pinned, so the old one goes on working: it is
            # not revoked.
            try:
                cert = self.create_site_cert(valid=valid,
                                            key=self.key,
                                            callback=callback)[0]
            except Exception as e:
                msg = str(e)
                return callback.error(msg)
            self.cert = cert
            result = self._write(callback=callback)
            if result is False:
                return result
            msg = _("Site certificate renewed. The key stays, nothing else has to be done.")
            callback.send(msg)
            return result

        # Create new site certificate.
        try:
            cert, \
            key = self.create_site_cert(key_len=key_len,
                                        valid=valid,
                                        callback=callback)
        except Exception as e:
            msg = str(e)
            return callback.error(msg)

        # Encrypted again before anything is changed: a value the old
        # key does not open stops it here.
        reencrypted = {}
        if not first_cert:
            try:
                reencrypted = self.reencrypt_site_key_params(new_key=key,
                                                        callback=callback)
            except OTPmeException as e:
                msg = str(e)
                return callback.error(msg)

        # Try to revoke old certificate.
        if self.cert:
            from otpme.lib.classes.ca import Ca
            site_ca = Ca(path=config.site_ca_path)
            site_ca.exists()
            try:
                site_ca.revoke_cert(cert=self.cert,
                                force=True,
                                verify_acls=False,
                                callback=callback)
            except Exception as e:
                self.release_reencrypt_locks(reencrypted)
                msg = _("Unable to revoke certificate: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        # Write the other objects, then the site with its new key.
        try:
            written = self.write_reencrypted(reencrypted, callback=callback)
        finally:
            self.release_reencrypt_locks(reencrypted)
        if written is False:
            return callback.error()

        # Set new key/cert.
        self.cert = cert
        self.key = key
        result = self._write(callback=callback)
        if result is False or first_cert:
            return result

        if written:
            counts = ", ".join(f"{x} ({written[x]})" for x in sorted(written))
            msg = _("Encrypted again with the new key: {params}")
            msg = msg.format(params=counts)
            callback.send(msg)
        msg = _("Site certificate and key renewed. Now run on every node and host, of this site and of the other sites: otpme-tool sync --request-site-cert sites. See otpme-site(1), renew_cert.")
        callback.send(msg)
        return result

    def reencrypt_site_key_params(
        self,
        new_key: str,
        callback: JobCallback=default_callback,
        ):
        """ The config parameters of this site and its objects that are
        encrypted with the key of the site, encrypted for <new_key>.

        Returns {object: new values}, the site itself as self. Every
        object but the site is locked until release_reencrypt_locks().
        Raises OTPmeException, with the locks given back, when a value
        cannot be decrypted: nothing is changed then.
        """
        from otpme.lib.classes.data_objects.rsa_key import OTPmeRSAKey
        from otpme.lib.site_key import SITE_KEY_PARAMETERS
        from otpme.lib.site_key import SITE_KEY_OBJECT_TYPES
        from otpme.lib.site_key import ReencryptError
        from otpme.lib.site_key import reencrypt_params
        old_key = self._key
        new_key = OTPmeRSAKey(realm=self.realm, site=self.name, key=new_key)

        # The index knows which objects have a parameter set (the
        # index attribute "config"), so only those are loaded.
        candidates = []
        for x_type in SITE_KEY_OBJECT_TYPES:
            if x_type == "site":
                continue
            for x_param in SITE_KEY_PARAMETERS:
                x_uuids = backend.search(object_type=x_type,
                                        attribute="config",
                                        value=x_param,
                                        realm=self.realm,
                                        site=self.name,
                                        return_type="uuid")
                for x_uuid in x_uuids:
                    if x_uuid in candidates:
                        continue
                    candidates.append(x_uuid)

        reencrypted = {}
        try:
            for x_uuid in [None] + candidates:
                if x_uuid is None:
                    x_object = self
                else:
                    # Loaded again and locked right away, the way
                    # walk_for_upgrade() does: the values are the ones
                    # that get written.
                    x_object = backend.get_object(uuid=x_uuid,
                                                add_to_cache=False)
                    if not x_object:
                        continue
                    x_object.acquire_lock(lock_caller="renew_cert")
                    reencrypted[x_object] = {}
                try:
                    new_values = reencrypt_params(x_object.config_params,
                                                old_key, new_key)
                except ReencryptError as e:
                    msg = _("Cannot decrypt {param} of {object} with the key of the site: {error}. Nothing was changed.")
                    msg = msg.format(param=e.name, object=x_object.oid,
                                    error=e.error)
                    raise OTPmeException(msg) from None
                if new_values:
                    reencrypted[x_object] = new_values
        except Exception:
            self.release_reencrypt_locks(reencrypted)
            raise
        return reencrypted

    def release_reencrypt_locks(self, reencrypted):
        """ Give back the locks of reencrypt_site_key_params(). """
        for x_object in list(reencrypted):
            if x_object is self:
                continue
            try:
                x_object.release_lock(lock_caller="renew_cert")
            except Exception as e:
                log_msg = _("Failed to release lock: {object}: {error}", log=True)[1]
                log_msg = log_msg.format(object=x_object.oid, error=e)
                logger.warning(log_msg)
            reencrypted.pop(x_object)

    def write_reencrypted(
        self,
        reencrypted: dict,
        callback: JobCallback=default_callback,
        ):
        """ Put the new values of reencrypt_site_key_params() in place
        and write the objects; the site is written by its caller.
        Returns {parameter: number of objects}, or False. """
        counts = {}
        for x_object, new_values in reencrypted.items():
            for name, value in new_values.items():
                x_object.config_params[name] = value
                counts[name] = counts.get(name, 0) + 1
            if x_object is self or not new_values:
                continue
            if x_object._write(callback=callback) is False:
                msg = _("Failed to write object: {object}")
                msg = msg.format(object=x_object.oid)
                callback.send(msg, error=True)
                return False
        return counts

    @object_lock(full_lock=True)
    def create_site_ca(
        self,
        ca_country: Union[str,None]=None,
        ca_state: Union[str,None]=None,
        ca_locality: Union[str,None]=None,
        ca_organization: Union[str,None]=None,
        ca_ou: Union[str,None]=None,
        ca_email: Union[str,None]=None,
        cert: Union[str,None]=None,
        key: Union[str,None]=None,
        no_cert: bool=False,
        ca_key_len: Union[int,None]=None,
        ca_valid: Union[int,None]=None,
        site_key_len: Union[int,None]=None,
        site_valid: Union[int,None]=None,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Create site CA """
        from otpme.lib.classes.ca import Ca
        if site_valid is None:
            site_valid = config.default_site_validity
        if ca_valid is None:
            ca_valid = config.default_ca_validity
        if ca_key_len is None:
            ca_key_len = config.default_ca_key_len
        # Create site CA cert using the realm CA.
        if not no_cert and not cert and not key:
            if self.sub:
                # Get parent site.
                parent_site = backend.get_object(uuid=config.site_uuid)
                if not parent_site:
                    msg = _("Problem loading parent site.")
                    return callback.error(msg)
                # Get site CA.
                msg = _("Loading site CA.")
                callback.send(msg)
                ca = backend.get_object(uuid=parent_site.ca)
                if not ca:
                    msg = _("Problem loading site CA.")
                    return callback.error(msg)
            else:
                # Get realm CA.
                msg = _("Loading realm CA '{realm_ca_path}'.")
                msg = msg.format(realm_ca_path=config.realm_ca_path)
                callback.send(msg)
                ca = Ca(path=config.realm_ca_path)
                if not ca.exists():
                    msg = _("Problem loading realm CA '{realm_ca_path}'.")
                    msg = msg.format(realm_ca_path=config.realm_ca_path)
                    return callback.error(msg)

            # Create site CA cert.
            try:
                cert, key = ca.create_ca_cert(cn=config.site_ca_path,
                                            country=ca_country,
                                            state=ca_state,
                                            locality=ca_locality,
                                            organization=ca_organization,
                                            ou=ca_ou, email=ca_email,
                                            key_len=ca_key_len,
                                            valid=ca_valid,
                                            verify_acls=False)
            except Exception as e:
                msg = _("Error creating site CA cert: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        # Create site CA.
        msg = _("Adding site CA '{site_ca_path}'.")
        msg = msg.format(site_ca_path=config.site_ca_path)
        callback.send(msg)
        site_ca = Ca(path=config.site_ca_path)
        if not site_ca.exists():
            if not site_ca.add(cn=config.site_ca_path,
                                country=ca_country,
                                state=ca_state,
                                locality=ca_locality,
                                organization=ca_organization,
                                ou=ca_ou, email=ca_email,
                                no_cert=no_cert,
                                cert=cert,
                                key=key,
                                key_len=ca_key_len,
                                valid=ca_valid,
                                callback=callback):
                msg = _("Problem adding site CA '{site_ca_path}'")
                msg = msg.format(site_ca_path=config.site_ca_path)
                return callback.error(msg)

        # Set site CA.
        self.ca = site_ca.uuid

        if not no_cert:
            try:
                self.renew_cert(key_len=site_key_len,
                                    valid=site_valid,
                                    force=True,
                                    callback=callback)
            except Exception as e:
                config.raise_exception()
                msg = str(e)
                return callback.error(msg)

        # Write config.
        self._write(callback=callback)

        # Update realm CA data.
        if not no_cert:
            try:
                site_ca.update_realm_ca_data(callback=callback)
            except Exception as e:
                config.raise_exception()
                msg = str(e)
                return callback.error(msg)

        return callback.ok()

    @object_lock(full_lock=True)
    def create_master_node(
        self,
        node_name: str,
        cert_req: Union[str,None]=None,
        gen_jotp: bool=True,
        cert_valid: Union[int,None]=None,
        uuid: Union[str,None]=None,
        public_key: Union[str,None]=None,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Creating master node object for this site. """
        if cert_valid is None:
            cert_valid = config.default_node_validity
        # Create node instance.
        node = Node(name=node_name,
                    realm=config.realm,
                    site=self.name,
                    uuid=uuid)
        if node.exists():
            msg = _("Error: node '{node_name}' already exists.")
            msg = msg.format(node_name=node_name)
            return callback.error(msg)

        # Add node.
        try:
            node.add(cert_req=cert_req,
                    cert_valid=cert_valid,
                    public_key=public_key,
                    enabled=True,
                    gen_jotp=gen_jotp,
                    callback=callback)
        except Exception as e:
            config.raise_exception()
            msg = _("Error adding node: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

        # Write UUID file only on realm init.
        if config.realm_init:
            msg = _("Writing node UUID to file: {uuid_file}")
            msg = msg.format(uuid_file=config.uuid_file)
            callback.send(msg)
            try:
                fd = open(config.uuid_file, "w")
                fd.write(node.uuid)
                fd.close()
            except Exception as e:
                msg = _("Error writing UUID file: {e}")
                msg = msg.format(e=e)
                raise OTPmeException(msg) from e

        return self._write(callback=callback)

    @check_acls(['add:sso_host'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("add SSO host {host_name}")
    def add_sso_host(
        self,
        host_name: str,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Add site sso_host relationship. """
        if self.uuid != config.site_uuid:
            msg = _("Permission denied.")
            return callback.error(msg, exception=PermissionDenied)

        # Of this site and no other. A host syncs with a node of its own
        # site, so one from elsewhere would never get what being an SSO
        # host is about -- see get_sync_audience(), which has no view
        # for a host of another site at all.
        result = backend.search(object_type="host",
                                attribute="name",
                                value=host_name,
                                realm=self.realm,
                                site=self.name,
                                return_type="uuid")
        if not result:
            msg = _("Unknown host: {host_name}")
            msg = msg.format(host_name=host_name)
            return callback.error(msg)

        host_uuid = result[0]

        if host_uuid in self.sso_hosts:
            msg = _("Host already added to site: {host_name}")
            msg = msg.format(host_name=host_name)
            return callback.error(msg)

        msg = _("Add SSO host '{host_name}' to site '{site_name}'?: ")
        msg = msg.format(host_name=host_name, site_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("add_sso_host",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        self.sso_hosts.append(host_uuid)
        # Update index.
        self.add_index("sso_host", host_uuid)

        return self._write(callback=callback)

    @check_acls(['remove:sso_host'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("remove SSO host {host_name}")
    def remove_sso_host(
        self,
        host_name: str,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Remove site sso_host relationship. """
        if self.uuid != config.site_uuid:
            msg = _("Permission denied.")
            return callback.error(msg, exception=PermissionDenied)

        # By UUID as well, so a host that was deleted while it was an
        # SSO host can be taken off the site (see del_trust()).
        if stuff.is_uuid(host_name):
            host_uuid = host_name
        else:
            result = backend.search(object_type="host",
                                    attribute="name",
                                    value=host_name,
                                    realm=self.realm,
                                    site=self.name,
                                    return_type="uuid")
            if not result:
                msg = _("Unknown host: {host_name}")
                msg = msg.format(host_name=host_name)
                return callback.error(msg)
            host_uuid = result[0]

        if host_uuid not in self.sso_hosts:
            msg = _("Host is not an SSO host of this site: {host_name}")
            msg = msg.format(host_name=host_name)
            return callback.error(msg)

        msg = _("Remove SSO host '{host_name}' from site '{site_name}'?: ")
        msg = msg.format(host_name=host_name, site_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("remove_sso_host",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        self.sso_hosts.remove(host_uuid)
        # Update index.
        self.del_index("sso_host", host_uuid)

        return self._write(callback=callback)

    @check_acls(['add:trust'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("add trusted site {site_name}")
    def add_trust(
        self,
        site_name: str,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Add site trust relationship. """
        if self.uuid != config.site_uuid:
            msg = _("Permission denied.")
            return callback.error(msg, exception=PermissionDenied)

        result = backend.search(object_type="site",
                                attribute="name",
                                value=site_name,
                                return_type="uuid")
        if not result:
            msg = _("Unknown site: {site_name}")
            msg = msg.format(site_name=site_name)
            return callback.error(msg)

        site_uuid = result[0]

        if site_uuid == self.uuid:
            msg = _("Cannot add trust relationship with site itself.")
            return callback.error(msg)

        if site_uuid in self.trusted_sites:
            msg = _("Relationship with site already exists: {site_name}")
            msg = msg.format(site_name=site_name)
            return callback.error(msg)

        msg = _("The token secrets of {site_name} are then synced to {trusted_site}. Trust site '{trusted_site}'?: ")
        msg = msg.format(trusted_site=site_name, site_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("add_trust",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        self.trusted_sites.append(site_uuid)
        # Update index.
        self.add_index("trusted_site", site_uuid)

        return self._write(callback=callback)

    @check_acls(['delete:trust'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("remove trusted site {site_name}")
    def del_trust(
        self,
        site_name: str,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Delete site trust relationship. """
        if self.uuid != config.site_uuid:
            msg = _("Permission denied.")
            return callback.error(msg, exception=PermissionDenied)

        # Allow removal of orphan site UUIDs.
        if stuff.is_uuid(site_name):
            site_uuid = site_name
        else:
            result = backend.search(object_type="site",
                                    attribute="name",
                                    value=site_name,
                                    return_type="uuid")
            if not result:
                msg = _("Unknown site: {site_name}")
                msg = msg.format(site_name=site_name)
                return callback.error(msg)
            site_uuid = result[0]

        if not site_uuid in self.trusted_sites:
            msg = _("Relationship with site does not exist: {site_name}")
            msg = msg.format(site_name=site_name)
            return callback.error(msg)

        msg = _("Remove trust relationship of site '{site_name}' with site '{trusted_site}'?: ")
        msg = msg.format(site_name=self.name, trusted_site=site_name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("del_trust",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        self.trusted_sites.remove(site_uuid)
        # Update index.
        self.del_index("trusted_site", site_uuid)

        return self._write(callback=callback)

    @check_acls(['set:config'])
    @object_lock(full_lock=True)
    @audit_log()
    def upgrade(
        self,
        all_objects: bool=False,
        procs: Union[int,None]=None,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Bring this site up to the code that runs it.

        Four things an update leaves behind: config parameters the
        site does not have yet, base ACL groups that are missing or lack
        what a newer version brings, the migrations of SITE_UPGRADES the
        site has not had, and object configs stored in an older version
        than the code writes. See upgrade_config_params(),
        aclgroup.add_base_aclgroups(), run_site_upgrades() and
        upgrade_object_configs().

        <procs> is how many workers write the objects, where there
        are enough of them to start any (see worker_pool).

        It writes while the site is in maintenance, which is what it
        ends (see maintenance.py). Its workers are forked within and
        write as well.

        Nothing is written before every enabled node of the site is
        online and can take it (check_upgrade_blockers()). The check
        was in upgrade_object_configs() alone, after the config
        parameters, the base ACL groups and the migrations had been
        written, and it let an offline node pass when no version was
        raised.
        """
        if self.uuid != config.site_uuid:
            msg = _("A site is upgraded on one of its nodes: {name}")
            msg = msg.format(name=self.name)
            return callback.error(msg)
        result = self.check_upgrade_blockers(callback=callback)
        if result is not True:
            return result
        # A disabled node does not hold the upgrade up, but it misses
        # it. Asked once here, before anything is written, and not in
        # check_upgrade_blockers(), which upgrade_object_configs() asks
        # again.
        result = self.confirm_disabled_nodes(force=force, callback=callback)
        if result is not True:
            return result
        with maintenance.override():
            result = self.upgrade_config_params(run_policies=run_policies,
                                                callback=callback,
                                                _caller=_caller)
            if result is False:
                return result
            # The base ACL groups get what this code says and an admin
            # did not remove, and a site from before them gets them.
            from otpme.lib.classes.aclgroup import add_base_aclgroups
            result = add_base_aclgroups(self, callback=callback)
            if result is False:
                return result
            # What has to happen once to a site an older version set
            # up, the ones it has not had yet.
            result = self.run_site_upgrades(procs=procs, callback=callback)
            if result is False:
                return result
            self._config_upgrade_procs = procs
            try:
                return self.upgrade_object_configs(all_objects=all_objects,
                                                    callback=callback)
            finally:
                self.stop_config_upgrade_pool()

    def get_config_upgrade_blockers(self, config_versions, check_release=False):
        """ The nodes of this site that cannot read the given versions.

        As {node name: [what it is behind in]}. What a node can read
        it said itself when it set itself online, see
        node_config_versions in clusterd. A node that said nothing
        runs code from before versions were counted, and reads version
        1 of everything -- so nothing is in the way of a site that
        stays at version 1.

        A node that is offline is always named, as "offline": it would
        miss what the upgrade writes, and its versions are not known.
        It was taken for a node that reads version 1 before, so it held
        up nothing when no version was raised, and the upgrade ran
        without it. A node that is connected but has not caught up with
        the master yet (not in member_nodes) is named as "not synced".

        A disabled node is left out: it serves nothing, and it is
        brought up to date before it is enabled again.

        <check_release> also names every node that runs another major
        or minor OTPme version than this one (node_otpme_versions), as
        "OTPme <version>". A node that said none runs code from before
        it was said, or is not there.
        """
        node_names = backend.search(object_type="node",
                                    attributes={
                                        'uuid'      : {'value':"*"},
                                        'enabled'   : {'value':True},
                                        },
                                    realm=self.realm,
                                    site=self.name,
                                    return_type="name")
        online_nodes = multiprocessing.get_dict("online_nodes")
        member_nodes = multiprocessing.get_dict("member_nodes")
        node_config_versions = multiprocessing.get_dict("node_config_versions")
        node_otpme_versions = multiprocessing.get_dict("node_otpme_versions")
        blockers = {}
        for node_name in node_names:
            # Ours are the versions we are asked about.
            if node_name == config.host_data['name']:
                continue
            if node_name not in online_nodes:
                blockers[node_name] = ["offline"]
                continue
            # Connected is not synced: a node is a member once it has
            # caught up with the master (clusterd). The quorum and
            # cluster_status count members, two of three are enough
            # for them, so each node is asked here.
            if node_name not in member_nodes:
                blockers[node_name] = ["not synced"]
                continue
            node_versions = {}
            node_otpme_version = None
            try:
                node_versions = node_config_versions[node_name]
            except KeyError:
                pass
            try:
                node_otpme_version = node_otpme_versions[node_name]
            except KeyError:
                pass
            behind = []
            if check_release:
                node_release = None
                if node_otpme_version:
                    node_release = maintenance.get_release(node_otpme_version)
                if node_release != maintenance.get_release():
                    behind.append(f"OTPme {node_otpme_version or '?'}")
            for key in sorted(config_versions):
                if node_versions.get(key, 1) < config_versions[key]:
                    behind.append(key)
            if behind:
                blockers[node_name] = behind
        return blockers

    def get_objects_to_upgrade(self, object_type, sub_type, version,
        all_objects=False):
        """ The UUIDs of the objects stored below the given version.

        Asked of the index, where every write says the versions an
        object is stored with (see OTPmeObject.update_version_index()).

        An object that was never written since versions are counted
        has no such entry, and a search for "less than" does not find
        it. <all_objects> finds those as well: every object of the
        type that is not in the index with exactly this version. That
        is the first run on a site, and the run after objects came in
        by a way that does not write the index, as a restore of an old
        backup does.
        """
        index_attribute = "version"
        type_filter = {}
        if sub_type is not None:
            index_attribute = "sub_version"
            type_filter[f"{object_type}_type"] = {'value': sub_type}
        search_site = self.name
        if object_type == "realm":
            search_site = None
        if object_type == "site":
            # A search for sites is not narrowed by a site, it finds
            # all of the realm. Only this one is ours to write.
            type_filter['uuid'] = {'value': self.uuid}
        if not all_objects:
            search_attributes = dict(type_filter)
            search_attributes[index_attribute] = {'less_than': version}
            return backend.search(object_type=object_type,
                                attributes=search_attributes,
                                realm=self.realm,
                                site=search_site,
                                return_type="uuid")
        all_attributes = dict(type_filter)
        if 'uuid' not in all_attributes:
            all_attributes['uuid'] = {'value': "*"}
        all_uuids = backend.search(object_type=object_type,
                                attributes=all_attributes,
                                realm=self.realm,
                                site=search_site,
                                return_type="uuid")
        # The number and not the string: the index holds the version
        # as it was written, an int, and "1" does not find it.
        done_attributes = dict(type_filter)
        done_attributes[index_attribute] = {'value': version}
        done_uuids = backend.search(object_type=object_type,
                                attributes=done_attributes,
                                realm=self.realm,
                                site=search_site,
                                return_type="uuid")
        done_uuids = set(done_uuids)
        return [x for x in all_uuids if x not in done_uuids]

    def get_disabled_nodes(self):
        """ The names of the disabled nodes of this site. """
        return backend.search(object_type="node",
                            attributes={
                                'uuid'      : {'value':"*"},
                                'enabled'   : {'value':False},
                                },
                            realm=self.realm,
                            site=self.name,
                            return_type="name")

    def confirm_disabled_nodes(self, force: bool=False,
        callback: JobCallback=default_callback):
        """ Ask whether to go on without the disabled nodes of this site.

        The upgrade leaves them out (see get_config_upgrade_blockers()).
        Each of them still runs the code and holds the objects it had,
        and has to be updated before it is enabled again. They are named
        with <force> as well, only the question is left out.

        True to go on, or the result of callback.abort(). """
        disabled_nodes = self.get_disabled_nodes()
        if not disabled_nodes:
            return True
        for node_name in sorted(disabled_nodes):
            msg = _("WARNING: Node is disabled and misses the upgrade: {node_name}")
            msg = msg.format(node_name=node_name)
            callback.send(msg)
        msg = _("Update OTPme on a disabled node before you enable it again.")
        callback.send(msg)
        if force:
            return True
        msg = _("Upgrade site '{name}' without the disabled nodes? (y/n): ")
        msg = msg.format(name=self.name)
        answer = callback.ask(msg)
        if str(answer).lower() != "y":
            return callback.abort()
        return True

    def check_upgrade_blockers(self, callback: JobCallback=default_callback):
        """ Refuse the upgrade while a node of the site cannot take it.

        Every enabled node has to be online: one that is offline would
        miss what the upgrade writes, and would come back with old code
        to a site that is past it. And every node has to read the
        versions the objects are raised to, and to run the release this
        node runs when the site changes to it.

        And the cluster has to be ready on this node, as mgmtd asks for
        a request (check_cluster_status()): quorum, this node synced, no
        master failover or service shutdown going on. Ready says that
        enough nodes are there for the quorum, not all of them, so the
        nodes are asked one by one as well.

        True, or the error for the callback. """
        from otpme.lib.daemon.clusterd import check_cluster_status
        try:
            check_cluster_status()
        except Exception as e:
            msg = _("Cannot upgrade site '{name}': {error}")
            msg = msg.format(name=self.name, error=e)
            return callback.error(msg)
        code_versions = config.get_config_versions()
        # What would be raised, and whether every node can read it.
        site_versions = self.config_versions or {}
        raised_versions = {}
        for key in code_versions:
            if code_versions[key] > site_versions.get(key, 1):
                raised_versions[key] = code_versions[key]
        # The release is checked only when it changes: then the site
        # leaves maintenance on this node, and a node that runs another
        # one would be in it from then on.
        check_release = False
        if maintenance.get_release(self.otpme_version or "") != maintenance.get_release():
            check_release = True
        blockers = self.get_config_upgrade_blockers(raised_versions,
                                                check_release=check_release)
        if not blockers:
            return True
        for node_name in sorted(blockers):
            msg = _("Node is offline, not synced or runs other code: {node_name}: {behind}")
            msg = msg.format(node_name=node_name,
                            behind=", ".join(blockers[node_name]))
            callback.send(msg)
        msg = _("Cannot upgrade site '{name}': bring all nodes online and update them first.")
        msg = msg.format(name=self.name)
        return callback.error(msg)

    def upgrade_object_configs(
        self,
        all_objects: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Store the object configs of this site in the versions of the code.

        The site says in config_versions which versions its objects
        are stored in. This raises those to the ones of the code and
        writes every object that is still stored below them: loading
        an object brings its config up, writing it stores that.

        Not before every enabled node of the site runs code that reads
        the new versions. A node that does not could no longer load an
        object afterwards.

        It can be run again after it was cut short: the index says
        which objects are still behind.

        Objects that are not in the tree, as sessions and used OTPs,
        are not written here. There are too many, and they do not
        live long: the site version is raised for them, and each of
        them is stored anew when it is written the next time.
        """
        if self.uuid != config.site_uuid:
            msg = _("Object configs of a site are upgraded on one of its nodes: {name}")
            msg = msg.format(name=self.name)
            return callback.error(msg)

        code_versions = config.get_config_versions()

        # Asked by upgrade() before anything is written already. Again
        # here, for a node that went offline meanwhile.
        result = self.check_upgrade_blockers(callback=callback)
        if result is not True:
            return result

        # Nobody else writes while the objects are brought up. Left on
        # if this fails, until a run goes through. One switched on by
        # hand stays as it is.
        if not self.maintenance:
            self.maintenance = maintenance.UPGRADE
            if self._write(callback=callback) is False:
                return callback.error()

        # A site that never ran this has objects without a version in
        # the index.
        if not self.config_versions:
            all_objects = True
            self.config_versions = {}
        # A type the code no longer has would keep the site in
        # maintenance.
        gone_keys = [x for x in self.config_versions if x not in code_versions]
        if gone_keys:
            for key in gone_keys:
                self.config_versions.pop(key)
            if self._write(callback=callback) is False:
                return callback.error()

        realm = backend.get_object(object_type="realm", uuid=self.realm_uuid)
        realm_master = False
        if realm and realm.master == self.uuid:
            realm_master = True

        # The versions the site had not said yet, as "key (version)".
        raised_versions = []
        # What was stored, as (key, version, count), for the end.
        summary = []
        for key in code_versions:
            object_type = key.split(":")[0]
            sub_type = None
            if ":" in key:
                sub_type = key.split(":")[1]
            code_version = code_versions[key]
            try:
                site_version = self.config_versions[key]
            except KeyError:
                site_version = None
            # An object is written in the version of the code, so it
            # is raised to it in one step. Said and stored before any
            # object is written: loading an object asks the site
            # whether what it brought up is to be stored (see
            # OTPmeBaseObject._load()).
            if site_version != code_version:
                self.config_versions[key] = code_version
                if self._write(callback=callback) is False:
                    return callback.error()
                raised_versions.append(f"{key} ({code_version})")
            if object_type not in config.tree_object_types:
                continue
            # The realm is of no site; it follows its master site. The
            # version is said all the same, or the site would stay in
            # maintenance.
            if object_type == "realm" and not realm_master:
                continue
            # Asked every time, not only when the site was behind: the
            # objects a run that was cut short left are still below.
            object_uuids = self.get_objects_to_upgrade(object_type,
                                                    sub_type,
                                                    code_version,
                                                    all_objects=all_objects)
            if not object_uuids:
                continue
            written, failed = self.write_objects_to_upgrade(object_uuids,
                                                        code_version,
                                                        callback=callback)
            if written:
                summary.append((key, code_version, written))
            if failed:
                self.send_config_upgrade_summary(summary, callback)
                msg = _("Failed to upgrade {count} objects of site '{name}': {key}")
                msg = msg.format(count=failed, name=self.name, key=key)
                return callback.error(msg)

        # Done: the site is at this code now, and maintenance ends
        # unless it was switched on by hand.
        if self.otpme_version != otpme.__version__ \
        or self.get_index("otpme_version") != [otpme.__version__] \
        or self.maintenance == maintenance.UPGRADE:
            self.otpme_version = otpme.__version__
            self.update_index("otpme_version", self.otpme_version)
            if self.maintenance == maintenance.UPGRADE:
                self.maintenance = None
            if self._write(callback=callback) is False:
                return callback.error()
        reasons = maintenance.get_reasons(self)
        if reasons:
            msg = _("Site '{name}' stays in maintenance:")
            msg = msg.format(name=self.name)
            callback.send(msg)
            for reason in reasons:
                callback.send(reason)
        elif realm_master and realm:
            # The sync leaves it alone in maintenance (it writes the
            # realm), so a CA that changed meanwhile is taken in here.
            # It writes nothing if nothing changed.
            realm.update_ca_data(force=True,
                                verify_acls=False,
                                callback=callback)

        # A version the site had not said yet, for a type it has no
        # object of to store (a new one, as swbundle), is told on its
        # own. It came as "Stored 0 objects", as if something had been
        # written (2026-11-27).
        if raised_versions:
            msg = _("Versions noted for site '{name}': {versions}")
            msg = msg.format(name=self.name,
                            versions=", ".join(raised_versions))
            callback.send(msg)
        if not summary:
            msg = _("Object configs of site '{name}' are up to date.")
            msg = msg.format(name=self.name)
            return callback.ok(msg)
        self.send_config_upgrade_summary(summary, callback)
        return callback.ok()

    def send_config_upgrade_summary(self, summary, callback=default_callback):
        """ Say how many objects were stored, by type and in all. """
        total = 0
        for key, x_version, written in summary:
            total += written
            msg = _("{key}: {count} objects stored in version {version}")
            msg = msg.format(key=key, count=written, version=x_version)
            callback.send(msg)
        msg = _("Stored {count} objects of site '{name}'.")
        msg = msg.format(count=total, name=self.name)
        callback.send(msg)

    def write_objects_to_upgrade(self, object_uuids, version,
        callback=default_callback):
        """ Load and write each object, with workers where there are many.

        Returns how many were written and how many failed. Each one
        that was written is said through the callback: that is what
        tells an administrator the command is alive, and what keeps
        the job from timing out, which it does when it says nothing
        for config.job_timeout seconds.

        An object that needs no write is neither. That is one the
        index named but that was written in between, as a token is by
        the pass for its type before the pass for its sub type.

        last_modified is left alone: the object did not change, the
        way it is stored did.
        """
        counts = {'written': 0, 'failed': 0, 'skipped': 0}

        def count(status):
            if status is False:
                counts['failed'] += 1
            else:
                counts[status] += 1

        # We are locked by the caller, and written by it: a worker
        # would be waiting for that lock.
        object_uuids = list(object_uuids)
        if self.uuid in object_uuids:
            object_uuids.remove(self.uuid)
            count(self.write_object_to_upgrade(self.uuid, version, callback))

        # Many objects are worth sharing out, see worker_pool. Once the
        # workers are there they take the short lists as well.
        use_pool = self._config_upgrade_pool is not None
        if len(object_uuids) >= worker_pool.WORKER_MIN_ITEMS:
            use_pool = True
        if not use_pool:
            for object_uuid in object_uuids:
                count(self.write_object_to_upgrade(object_uuid, version,
                                                    callback))
            return counts['written'], counts['failed']

        if self._config_upgrade_pool is None:
            pool = worker_pool.WorkerPool(name="upgrade",
                                    handler=self._write_object_to_upgrade,
                                    callback=callback,
                                    procs=self._config_upgrade_procs)
            pool.start()
            self._config_upgrade_pool = pool
        items = [{'uuid': x, 'version': version} for x in object_uuids]
        self._config_upgrade_pool.run(items, on_result=count)
        # An object that went with a worker that died was not stored.
        lost = len(object_uuids) - sum(counts.values())
        return counts['written'], counts['failed'] + lost

    def _write_object_to_upgrade(self, item, callback):
        """ write_object_to_upgrade() for an item of the worker pool. """
        return self.write_object_to_upgrade(item['uuid'], item['version'],
                                            callback)

    def stop_config_upgrade_pool(self):
        """ End the workers of an upgrade, if there are any. """
        if self._config_upgrade_pool is None:
            return
        try:
            self._config_upgrade_pool.stop()
        finally:
            self._config_upgrade_pool = None

    def write_object_to_upgrade(self, object_uuid, version,
        callback=default_callback):
        """ Load one object and write it. In a worker, or in the job.

        Returns "written", "skipped" for an object that needs no
        write, and False for one that could not be written.
        """
        if object_uuid == self.uuid:
            x_object = self
        else:
            # Not into the cache: every object is touched once, so what
            # it would keep is of no use to anybody, and a worker would
            # end up holding an instance of every object it was given.
            x_object = backend.get_object(uuid=object_uuid,
                                        add_to_cache=False)
        if not x_object:
            return "skipped"
        # Loading brought the config up if it was behind. An instance
        # loaded before this run raised the site did not, it is asked
        # again (as upgrade 19 left the SSO accessgroup). If it is not
        # behind, and the index says so already, there is nothing to
        # store.
        if not x_object.check_config_upgraded():
            if not x_object.get_stale_version_index():
                return "skipped"
        if x_object is not self:
            x_object.acquire_lock(lock_caller="upgrade")
        try:
            result = x_object._write(update_last_modified=False,
                                    update_last_modified_by=False,
                                    callback=callback)
        except Exception as e:
            result = False
            log_msg = _("Failed to upgrade object config: {oid}: {error}", log=True)[1]
            log_msg = log_msg.format(oid=x_object.oid, error=e)
            logger.warning(log_msg)
        finally:
            if x_object is not self:
                x_object.release_lock(lock_caller="upgrade")
        if result is False:
            msg = _("Failed to store in version {version}: {oid}")
            msg = msg.format(version=version, oid=x_object.oid)
            callback.send(msg, error=True)
            return False
        msg = _("Stored in version {version}: {oid}")
        msg = msg.format(version=version, oid=x_object.oid)
        callback.send(msg)
        return "written"

    @backend.transaction
    def upgrade_config_params(
        self,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Add the config parameters this site is missing.

        set_default_config_params() writes the defaults when a site is
        created, so a parameter registered in a later release is not on
        an older site, and the cascade finds nothing there. This writes
        exactly those: parameters valid for a site that are not set yet,
        with the same defaults (and the same rule for genners). Nothing
        an administrator configured is touched. """
        added = []
        failed = []
        for parameter in sorted(config.get_config_parameters("site")):
            if parameter in self.config_params:
                continue
            para_data = config.get_config_parameter(parameter)
            if para_data['default'] is None:
                if not para_data['default_genner']:
                    continue
                if not para_data['gen_default_on_create']:
                    continue
            result = self.set_config_param(parameter,
                                        force=True,
                                        run_policies=run_policies,
                                        callback=callback,
                                        _caller=_caller)
            if result is False:
                failed.append(parameter)
                continue
            added.append(parameter)
            msg = _("Added config parameter: {parameter}")
            msg = msg.format(parameter=parameter)
            callback.send(msg)
        if failed:
            msg = _("Failed to add config parameters: {parameters}")
            msg = msg.format(parameters=", ".join(failed))
            return callback.error(msg)
        if not added:
            msg = _("Site '{name}' has all config parameters.")
            msg = msg.format(name=self.name)
            return callback.ok(msg)
        return self._cache(callback=callback)

    def set_default_config_params(self, **kwargs):
        """ Write every config parameter that has a default to this site.

        Runs twice while a site comes up -- once in add() and once in
        add_base_objects(), because some defaults can only be produced
        after the objects they refer to exist (scripts, for one).

        Two kinds of default. A fixed value is passed straight through.
        A computed one has a genner instead and no ``default``, and
        set_config_param() runs it when no value is given -- that is how
        default_sso_token_name gets a name of its own per site.

        A genner only runs here when it says so, via
        gen_default_on_create. Having one is not reason enough:
        private_key_backup_key generates its key by asking the client
        for an RSA key pair through the callback, and it is the escrow
        key for every PIV token deployed below this site. Nothing
        should set that except an administrator who meant to.

        ``kwargs`` go to set_config_param() unchanged; the two callers
        need different ones.
        """
        for parameter in config.valid_config_params:
            para_data = config.valid_config_params[parameter]
            # Only what a site can hold. device_token_mschap is for roles
            # alone, and set_config_param() refused it with "Config
            # parameter not valid for object type: site" on every site
            # add. Its default counts where nothing is set anyway.
            if self.type not in (para_data['object_types'] or []):
                continue
            default_value = para_data['default']
            if default_value is not None:
                self.set_config_param(parameter, default_value, **kwargs)
                continue
            if not para_data['default_genner']:
                continue
            if not para_data['gen_default_on_create']:
                continue
            self.set_config_param(parameter, **kwargs)

    @object_lock(full_lock=True)
    @run_pre_post_add_policies()
    @backend.transaction
    @audit_log()
    @object_changelog("add")
    def add(
        self,
        node_name: str,
        site_address: Union[str,None]=None,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Add site. """
        from otpme.lib.register import register_modules
        # Register all modules.
        register_modules()
        kwargs['site_address'] = site_address
        kwargs['node_name'] = node_name
        kwargs['callback'] = callback

        if config.site_init:
            msg = _("There is already a site add job running.")
            return callback.error(msg)

        if not config.realm_init:
            #if verify_acls:
            #    own_realm = backend.get_object(object_type="realm", uuid=config.realm_uuid)
            #    if not own_realm.verify_acl(acl="add:site", check_admin_role=False):
            #        msg = _("Permission denied: {own_realm_name}")
            #        msg = msg.format(own_realm_name=own_realm.name)
            #        return callback.error(msg, exception=PermissionDenied)

            # A sub site belongs to its parent site, which is ours, and
            # its admins decide about it (see otpme(7)): add:site is
            # checked there. The realm is kept by the master site, and
            # an admin of the parent site has nothing to say on it.
            if self.name.startswith(f"{config.site}."):
                if kwargs.get('verify_acls', True):
                    parent_site = backend.get_object(uuid=config.site_uuid)
                    if not parent_site.verify_acl("add:site"):
                        msg = denied_msg(parent_site, "add:site")
                        return callback.error(msg, exception=PermissionDenied)
                result = self._prepare_add(verify_acls=False,
                                            callback=callback)
            else:
                # Run parent class stuff e.g. verify ACLs.
                result = self._prepare_add(callback=callback)
            if result is False:
                return callback.error()

        if config.realm_init:
            self.uuid = stuff.gen_uuid()
            kwargs['uuid'] = self.uuid
        else:
            config.site_init = True

        # A new site is at the code that adds it, and not in
        # maintenance (see maintenance.py). It needs none of the
        # migrations: it is set up as the code says.
        self.otpme_version = otpme.__version__
        self.config_versions = config.get_config_versions()
        self.upgrade_level = SITE_UPGRADES[-1][0]
        # The terms of use of the SSO portal, see sso_terms.py. Upgrade 9
        # writes them into a site from before.
        self.add_default_sso_terms()

        # Start site add.
        add_result = self._add(**kwargs)
        if not add_result:
            config.site_init = False
            return add_result

        # Add default config parameters.
        self.set_default_config_params()

        config.site_init = False

        # Realm.init() does it for the first site.
        if not config.realm_init:
            if not self.add_realm_view_acls(callback=callback):
                return callback.error()

        # Update index.
        self.update_index("address", self.address)
        self.update_index("auth_fqdn", self.auth_fqdn)
        self.update_index("mgmt_fqdn", self.mgmt_fqdn)
        self.update_index("sso_fqdn", self.sso_fqdn)
        self.update_index("rest_fqdn", self.rest_fqdn)
        self.update_index("auth_enabled", self.auth_enabled)
        self.update_index("sync_enabled", self.sync_enabled)
        self.update_index("otpme_version", self.otpme_version)
        callback.send(_("Site added successful."))
        return self._write(callback=callback)

    def gen_site_secrets(self):
        """ Generate the secrets of the site that are still missing.

        Run where the site lives: on its first node, when the realm is
        made, or when that node joins (join.py). The site that adds
        another one never has them, so neither it nor its backups hold
        the secrets of a site that is not theirs.

        Made now rather than on first use: a tiqr login must never have
        to write to the site object, least of all from an
        unauthenticated request that could hit any node.
        """
        # Flask secrets of the SSO portal.
        if not self.sso_secret:
            self.sso_secret = stuff.gen_secret(len=64, encoding="hex")
        if not self.sso_csrf_secret:
            self.sso_csrf_secret = stuff.gen_secret(len=64, encoding="hex")
        # Derives the challenge and the poll id of a tiqr login.
        if not self.tiqr_secret:
            self.tiqr_secret = stuff.gen_secret(len=64, encoding="hex")
        # Authenticates the nodes of the site to each other.
        if not self.cluster_key:
            self.cluster_key = stuff.gen_secret(len=64, encoding="hex")

    def add_per_site_objects(self, callback: JobCallback=default_callback):
        """ Add per site objects. """
        self.add_per_site_users(callback=callback)

    def add_per_site_users(self, callback: JobCallback=default_callback):
        """ Add users that exists on all sites (e.g. TOKENSTORE). """
        per_site_users = config.get_per_site_objects("user")
        for user_name in per_site_users:
            # Create user.
            x_user = User(name=user_name,
                        realm=self.realm,
                        site=self.name)
            if x_user.exists():
                continue
            try:
                x_user.add(verify_acls=False, callback=callback)
            except Exception as e:
                msg = _("Problem adding user: {e}")
                msg = msg.format(e=e)
                config.raise_exception()
                raise OTPmeException(msg) from e

            if x_user.name != config.token_store_user:
                continue

            # Add token ACLs policy to TOKENSTORE.
            x_user.add_policy("token_acls",
                            force=True,
                            verify_acls=False,
                            callback=callback)

    def add_object_templates(self, callback: JobCallback=default_callback):
        """ Add object templates. """
        for object_type in config.tree_object_types:
            object_name = config.get_object_template(object_type)
            if object_name is None:
                continue
            msg = _("Adding {object_type} template: {object_name}")
            msg = msg.format(object_type=object_type, object_name=object_name)
            callback.send(msg)
            class_getter, \
            getter_args = backend.get_class_getter(object_type)
            object_unit = config.get_default_unit("template")
            object_class = class_getter()
            try:
                x_object = object_class(name=object_name,
                                        unit=object_unit,
                                        realm=self.realm,
                                        site=self.name,
                                        template=True)
            except Exception as e:
                config.raise_exception()
                msg = _("Error loading object class: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

            if x_object.exists():
                continue
            try:
                x_object.add(verify_acls=False, callback=callback)
            except Exception as e:
                msg = _("Problem adding user: {e}")
                msg = msg.format(e=e)
                raise OTPmeException(msg) from e

    @object_lock(full_lock=True)
    def _add(
        self,
        node_name: str,
        site_address: Union[str,None]=None,
        site_fqdn: Union[str,None]=None,
        no_ca: bool=False,
        no_node: bool=False,
        ca_country: Union[str,None]=None,
        ca_state: Union[str,None]=None,
        ca_locality: Union[str,None]=None,
        ca_organization: Union[str,None]=None,
        ca_ou: Union[str,None]=None,
        ca_email: Union[str,None]=None,
        ca_key_len: Union[int,None]=None,
        ca_valid: Union[int,None]=None,
        site_key_len: Union[int,None]=None,
        site_valid: Union[int,None]=None,
        dictionaries: Union[List,None]=None,
        id_ranges: Union[str,None]=None,
        trusted_sites: Union[List,None]=None,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Add a site. """
        from otpme.lib.classes.dictionary import Dictionary
        if site_key_len is None:
            site_key_len = config.default_site_key_len
        if site_valid is None:
            site_valid = config.default_site_validity
        if ca_valid is None:
            ca_valid = config.default_ca_validity
        if ca_key_len is None:
            ca_key_len = config.default_ca_key_len

        # Disable interactive policies (e.g. reauth).
        if "interactive" not in config.ignore_policy_tags:
            config.ignore_policy_tags.append("interactive")

        if not config.realm_init:
            if self.name.startswith(f"{config.site}."):
                self.sub = config.site_uuid
            else:
                master_site = self.get_master_site()
                if config.site != master_site.name:
                    msg = _("Only master site can add new sites: {master_site}")
                    msg = msg.format(master_site=master_site.name)
                    return callback.error(msg)

        # The sites the new one trusts. add_trust() does the adding, but
        # only once the site object exists -- the names are checked here
        # so a misspelled one does not leave half a site behind.
        trusted_sites_checked = []
        if trusted_sites:
            for x_site in trusted_sites:
                x_site = x_site.strip()
                if not x_site:
                    continue
                if x_site in trusted_sites_checked:
                    continue
                if x_site == self.name:
                    msg = _("Cannot add trust relationship with site itself.")
                    return callback.error(msg)
                result = backend.search(object_type="site",
                                        attribute="name",
                                        value=x_site,
                                        return_type="uuid")
                if not result:
                    msg = _("Unknown site: {site_name}")
                    msg = msg.format(site_name=x_site)
                    return callback.error(msg)
                trusted_sites_checked.append(x_site)

        if not site_address:
            # Try to get site address from DNS. A name that does not
            # resolve is answered with an exception, not an empty list.
            try:
                result = net.query_dns(site_fqdn)
            except Exception as e:
                msg = _("Unable to resolve {site_fqdn}: {error}")
                msg = msg.format(site_fqdn=site_fqdn, error=e)
                return callback.error(msg)
            if len(result) > 1:
                msg = _("Found round-robin DNS. Please give floating IP.")
                return callback.error(msg)
            if result:
                site_address = result[0]

        # We always need a site address as floating cluster IP.
        if not site_address:
            msg = _("Unable to resolve: {site_fqdn}")
            msg = msg.format(site_fqdn=site_fqdn)
            return callback.error(msg)

        if not config.realm_init:
            result = backend.search(object_type="host",
                                    attribute="name",
                                    value=node_name,
                                    realm=self.realm,
                                    site=self.name)
            if result:
                msg = _("Host already exists: {node_name}")
                msg = msg.format(node_name=node_name)
                return callback.error(msg)
            result = backend.search(object_type="node",
                                    attribute="name",
                                    value=node_name,
                                    realm=self.realm,
                                    site=self.name)
            if result:
                msg = _("Node already exists: {node_name}")
                msg = msg.format(node_name=node_name)
                return callback.error(msg)

        # Set site FQDN.
        self.auth_fqdn = site_fqdn
        self.mgmt_fqdn = site_fqdn
        self.sso_fqdn = site_fqdn
        self.rest_fqdn = site_fqdn

        # Set site address.
        self.address = site_address

        # The secrets of the site are made on the site itself. The first
        # site of a realm is added on its own node; every other one on
        # the master site (or its parent), and gets them when its first
        # node joins (see gen_site_secrets()).
        if config.realm_init:
            self.gen_site_secrets()

        # Set REALM_USERS_GROUP UUID.
        self.user_role_uuid = stuff.gen_uuid()
        # The site admin role is added with the base objects, when the
        # first node joins. The realm wants its UUID now, see
        # add_realm_view_acls().
        self.admin_role_uuid = stuff.gen_uuid()
        # Add site REALM_USER role to REALM_USERS_GROUP.
        if not config.realm_init:
            if not self.sub:
                if self.uuid != master_site.uuid:
                    realm_users_group = backend.get_object(uuid=master_site.realm_users_group_uuid)
                    realm_users_group.add_role(role_uuid=self.user_role_uuid,
                                                force=True,
                                                callback=callback)
                    # Write role object.
                    callback.write_modified_objects()
                    cache.flush()

        # Set config site.
        config.set_site(name=self.name,
                        uuid=self.uuid,
                        address=self.address,
                        auth_fqdn=self.auth_fqdn,
                        mgmt_fqdn=self.mgmt_fqdn)

        # Add site object BEFORE creating base objects (e.g. site gets default
        # policies).
        OTPmeObject.add(self, enabled=False,
                        verbose_level=verbose_level,
                        callback=callback,
                        **kwargs)

        # Trust the sites we were given, now that the object exists.
        # config.set_site() above made this site the one we are running
        # as, which is what add_trust() insists on.
        for x_site in trusted_sites_checked:
            if not self.add_trust(site_name=x_site,
                                force=True,
                                verify_acls=False,
                                callback=callback):
                msg = _("Unable to add trust relationship: {site_name}")
                msg = msg.format(site_name=x_site)
                return callback.error(msg)

        no_cert = True
        if config.realm_init:
            no_cert = False
        try:
            add_status = self.add_early_objects(id_ranges=id_ranges,
                                                callback=callback)
        except Exception as e:
            config.raise_exception()
            msg = _("Error adding base objects: {e}")
            msg = msg.format(e=e)
            callback.send(msg)
            add_status = False

        if not add_status:
            return callback.error(_("Unable to add base objects."))

        # Create base dicts. None without --dicts, and the loops below
        # want a list.
        dictionaries_sorted = dictionaries or []

        # Get base dictionaries.
        base_dictionaries = config.get_base_objects("dictionary")

        for d in dictionaries_sorted:
            if d not in base_dictionaries:
                msg = _("Unknown dictionary: {d}")
                msg = msg.format(d=d)
                return callback.error(msg)

        for d in dictionaries_sorted:
            # Get dict type.
            dict_type = base_dictionaries[d]['type']

            dictionary = Dictionary(name=d, realm=self.realm, site=self.name)
            if dictionary.exists():
                dictionary.add_default_policies()
                continue
            if not dictionary.add(verify_acls=False, dict_type=dict_type, callback=callback):
                msg = _("Problem adding base dictionary '{dictionary_path}'.")
                msg = msg.format(dictionary_path=dictionary.path)
                return callback.error(msg)
            # Get path to dictionary file. A path, not a text: no _().
            dict_file = os.path.join(config.dictionary_dir, f"{d}.gz")

            if not os.path.exists(dict_file):
                msg = _("No such file or directory: {dict_file}")
                msg = msg.format(dict_file=dict_file)
                return callback.error(msg)

            pbar = None
            title = _("Processing file: {basename} ")
            title = title.format(basename=os.path.basename(dict_file))
            if config.use_api:
                try:
                    file_size = get_uncompressed_size(dict_file)
                except UnsupportedCompressionType:
                    file_size = os.path.getsize(dict_file)
                pbar = stuff.get_progressbar(maxval=file_size, title=title)
            else:
                callback.send(title)

            from otpme.lib.spsc import SPSC
            spsc = SPSC()
            spsc.import_from_file(filename=dict_file,
                                    dict_name=d,
                                    min_word_len=3,
                                    progressbar=pbar)

            word_list = spsc.dump(d)
            dictionary.add_words(word_list, force=True)

        # If we got some dicts add them to the password_strength policy.
        if dictionaries_sorted:
            call_methods = []
            policy_name = "password_strength"
            strength_checker = "spsc"
            strength_checker_dicts = ",".join(dictionaries_sorted)
            strength_checker_opts = f'min_score=2;dict_order={strength_checker_dicts}'
            x = {'change_strength_checker': {'strength_checker': strength_checker}},
            call_methods.append(x)
            x = {'change_strength_checker_opts': {'options': strength_checker_opts}},
            call_methods.append(x)

            # Get policy.
            result = backend.search(attribute="name",
                                    value=policy_name,
                                    object_type="policy",
                                    return_type="instance",
                                    realm=config.realm,
                                    site=config.site)
            policy = result[0]

            # Set policy properties.
            for x in call_methods:
                method_name = list(x[0])[0]
                policy_method = getattr(policy, method_name)
                policy_method_args = dict(x[0][method_name])
                policy_method_args['callback'] = callback
                # We create base objects. So no user questions.
                policy_method_args['force'] = True
                # And no ACLs to check. Into the dict as force is: a post
                # method may name it itself, and a keyword next to the
                # dict would then be given twice.
                policy_method_args['verify_acls'] = False
                method_status = policy_method(**policy_method_args)
                # A base policy that is not configured completely must not
                # pass silently.
                if not method_status:
                    msg = _("Failed to configure base policy '{policy_name}': {method_name}: {method_args}")
                    msg = msg.format(policy_name=policy.name,
                                    method_name=method_name,
                                    method_args=x[0][method_name])
                    return callback.error(msg)

        # Write objects.
        callback.write_modified_objects()
        cache.flush()

        # Create site CA if not disabled.
        if not no_ca:
            self.create_site_ca(ca_country=ca_country,
                                ca_state=ca_state,
                                ca_locality=ca_locality,
                                ca_organization=ca_organization,
                                ca_ou=ca_ou, ca_email=ca_email,
                                no_cert=no_cert,
                                ca_key_len=ca_key_len,
                                ca_valid=ca_valid,
                                site_key_len=site_key_len,
                                site_valid=site_valid,
                                callback=callback)

        # Create master node if not disabled.
        if not no_node:
            self.create_master_node(node_name=node_name,
                                    callback=callback)
        if self.sub:
            self.add_index("sub", True)

        # Add site using parent class.
        return self._write(callback=callback)

    @object_lock(full_lock=True)
    def add_acls(
        self,
        callback: JobCallback=default_callback
        ):
        """ Add default ACLs. """
        callback.send(_("Adding default ACLs..."))

        # What every realm user may see.
        realm_user_role = backend.get_object(uuid=self.user_role_uuid)
        self.add_realm_user_acls(realm_user_role, callback=callback)

        # Nothing for the site admins: a token of their role is an
        # admin, and otpme_acl.verify() lets an admin pass without an
        # ACL. They got view_public here, see upgrade_dead_acls().

        # Add "dump" ACLs for default scripts. One by one: realm_user
        # goes on the whole tree, and every user could dump every
        # script then. Only those that run on the client, as the user:
        # the key and the agent script are fetched with it, and the
        # login script comes with the login anyway.
        acl = f"role:{realm_user_role.uuid}:dump"
        for script_name in os.listdir(config.script_dir):
            if script_name not in DUMP_SCRIPTS:
                continue
            _script = backend.search(object_type="script",
                                    attribute="name",
                                    value=script_name,
                                    return_type="instance",
                                    realm=self.realm,
                                    site=self.name)[0]
            _script.add_acl(acls=[acl],
                        force=True,
                        recursive_acls=False,
                        apply_default_acls=False,
                        verify_acls=False,
                        verbose_level=1,
                        callback=callback)
        # Write objects.
        callback.write_modified_objects()
        cache.flush()

    def get_no_acl_units(self):
        """ Base units whose ACLs are set by hand only (e.g. the one of
        the password objects). A walk over the site leaves them out. """
        no_acl_units = []
        for early in (True, False):
            base_units = config.get_base_objects("unit", early=early)
            for x_unit in base_units:
                if base_units[x_unit]['no_acls']:
                    no_acl_units.append(x_unit)
        return no_acl_units

    def get_realm_user_acls(self, realm_user_role):
        """ What every realm user may see: the base ACL group REALM_USERS,
        on the site itself and on the tree below it. """
        from otpme.lib.classes.aclgroup import REALM_USER_ACLGROUP
        result = backend.search(object_type="aclgroup",
                                attribute="name",
                                value=REALM_USER_ACLGROUP,
                                realm=self.realm,
                                site=self.name,
                                return_type="uuid")
        if not result:
            msg = _("Unknown ACL group: {aclgroup}")
            msg = msg.format(aclgroup=REALM_USER_ACLGROUP)
            raise OTPmeException(msg)
        aclgroup_uuid = result[0]
        return [
                f"role:{realm_user_role.uuid}:@{aclgroup_uuid}",
                f"role:{realm_user_role.uuid}:++@{aclgroup_uuid}",
                ]

    def get_old_realm_user_acls(self, realm_user_role):
        """ What realm users got before the base ACL group REALM_USERS:
        view_public on every object type of the site, view:attribute on
        sites, units, users and groups, one by one. """
        view_objects = ['site']
        for acl in self._recursive_default_acls:
            if not acl.startswith("+"):
                continue
            object_type = acl.replace("+", "")
            view_objects.append(object_type)
        acls = [f"role:{realm_user_role.uuid}:view_public"]
        for o in view_objects:
            acls.append(f"role:{realm_user_role.uuid}:++{o}:view_public")
        for o in ["site", "unit", "user", "group"]:
            acls.append(f"role:{realm_user_role.uuid}:++{o}:view:attribute")
        return acls

    def add_realm_user_acls(self, realm_user_role,
        procs: Union[int,None]=None,
        callback: JobCallback=default_callback):
        """ Give the realm users the base ACL group REALM_USERS on the site
        and on the tree below it. Only the object types it has entries
        for get it, and the units, which hand it on. In one call: it
        walks the whole site, and the walk is what this costs. """
        from otpme.lib.classes.aclgroup import get_realm_user_object_types
        return self.add_acl(acls=self.get_realm_user_acls(realm_user_role),
                            force=True,
                            recursive_acls=True,
                            apply_default_acls=True,
                            object_types=get_realm_user_object_types(),
                            skip_units=self.get_no_acl_units(),
                            procs=procs,
                            verify_acls=False,
                            verbose_level=1,
                            callback=callback)

    def get_pending_upgrades(self):
        """ The entries of SITE_UPGRADES after upgrade_level, in order.
        While there are any the site is in maintenance, see
        maintenance.get_reasons(). """
        upgrade_level = self.upgrade_level or 0
        return [x for x in SITE_UPGRADES if x[0] > upgrade_level]

    def change_info(self, info: Union[str,None]=None,
        purpose: str=DEFAULT_PURPOSE,
        language: str=DEFAULT_INFO_LANGUAGE,
        callback=default_callback, **kwargs):
        """ Change object info.

        The info of a site of purpose sso_terms in a language is the
        terms of use its SSO portal shows in that language (see
        sso_terms.py). A text counts only with "Version: <value>" in its
        first line, and one without is ignored as if there was none. It
        is not refused: the administrator may want to set it in two
        steps. But they are told, because at the portal they would only
        see the default. """
        result = super().change_info(info=info,
                                    purpose=purpose,
                                    language=language,
                                    callback=callback,
                                    **kwargs)
        if not result or purpose != sso_terms.PURPOSE:
            return result
        info_key = info_purposes.get_key(purpose, language)
        text = self.info.get(info_key)
        if text and sso_terms.parse_terms(text) is None:
            msg = _("Warning: Without \"Version: <version>\" in its first line the text is not used as the terms of use of the SSO portal.")
            callback.send(msg)
        return result

    def add_default_sso_terms(self):
        """ Write the default terms of use into the info of the site,
        in each language of sso_terms.DEFAULT_LANGUAGES -- English --
        whose text does not count (none, empty or without a version
        line). Every other language falls back to the English text.

        A text that counts is never replaced: it is the administrator's.
        So this can run again and again. Returns the languages written.
        The caller writes the site. """
        languages = sso_terms.missing_languages(self.info)
        for language in languages:
            info_key = info_purposes.get_key(sso_terms.PURPOSE, language)
            self.info[info_key] = sso_terms.default_terms(language)
        if languages:
            self.update_info_index()
        return languages

    def upgrade_to_2(self, object_config):
        """ Version 2: the info has purposes, see upgrade_info_config().
        The texts of the site were its terms of use. """
        self.upgrade_info_config(object_config)

    def downgrade_to_1(self, object_config):
        """ A peer of version 1 reads the terms of use from the
        languages. """
        self.downgrade_info_config(object_config)

    def upgrade_sso_terms(self, procs: Union[int,None]=None,
        callback: JobCallback=default_callback):
        """ Write the default terms of use of the SSO portal into the
        info of the site, see add_default_sso_terms(). A language whose
        text is empty, or has no version line, gets the default as well.

        <procs> is not used, see run_site_upgrades(), which writes the
        site afterwards. """
        msg = _("Adding the default terms of use of the SSO portal...")
        callback.send(msg)
        languages = self.add_default_sso_terms()
        if languages:
            msg = _("Terms of use written for: {languages}")
            msg = msg.format(languages=", ".join(languages))
            callback.send(msg)
        return callback.ok()

    def upgrade_swbundle_unit(self, procs: Union[int,None]=None,
        callback: JobCallback=default_callback):
        """ Add the base unit of the software bundles, see swbundle.py,
        and make it their default unit in the default units policy.

        A new site gets both from add_base_objects() and the base policy.
        A site from before them has neither, and its default units policy
        was written before the type was there.

        <procs> is not used, see run_site_upgrades(). """
        from otpme.lib.classes.unit import Unit
        from otpme.lib.classes.swbundle import DEFAULT_UNIT
        unit_path = f"/{self.realm}/{self.name}/{DEFAULT_UNIT}"
        unit = Unit(path=unit_path)
        if not unit.exists():
            msg = _("Adding the base unit {unit}...")
            msg = msg.format(unit=DEFAULT_UNIT)
            callback.send(msg)
            base_units = config.get_base_objects("unit")
            inherit_acls = not base_units[DEFAULT_UNIT]['no_acls']
            if not unit.add(verify_acls=False,
                            inherit_acls=inherit_acls,
                            callback=callback):
                msg = _("Problem adding base unit '{unit_path}'.")
                msg = msg.format(unit_path=unit_path)
                return callback.error(msg)
        from otpme.lib.policy.defaultunits.defaultunits import BASE_POLICY_NAME
        result = backend.search(object_type="policy",
                                attribute="name",
                                value=BASE_POLICY_NAME,
                                realm=self.realm,
                                site=self.name,
                                return_type="instance")
        if not result:
            return callback.ok()
        policy = result[0]
        if "swbundle" in policy.default_units:
            return callback.ok()
        return policy.set_default_unit("swbundle",
                                    unit_path=DEFAULT_UNIT,
                                    force=True,
                                    run_policies=False,
                                    verify_acls=False,
                                    callback=callback)

    def upgrade_script_dump_acls(self, procs: Union[int,None]=None,
        callback: JobCallback=default_callback):
        """ Take the dump ACL of the realm users from the base scripts
        that do not run on the client. A site from before DUMP_SCRIPTS
        gave it on all of them: every user could read e.g. the push
        script, and what access data somebody put into it.

        Only this ACL of this role, and only on our base scripts: what
        somebody gave to others, or on a script of their own, stays.

        <procs> is not used, see run_site_upgrades(). """
        acl = f"role:{self.user_role_uuid}:dump"
        for script_name in config.get_base_objects("script"):
            if script_name in DUMP_SCRIPTS:
                continue
            result = backend.search(object_type="script",
                                    attribute="name",
                                    value=script_name,
                                    return_type="instance",
                                    realm=self.realm,
                                    site=self.name)
            for script in result:
                # One of the same name in another unit is not ours.
                if not script.check_base_script():
                    continue
                if acl not in script.acls:
                    continue
                msg = _("Removing dump ACL of the realm users: {script}")
                msg = msg.format(script=script.rel_path)
                callback.send(msg)
                del_result = script.del_acl(raw_acls=[acl],
                                            force=True,
                                            verify_acls=False,
                                            verbose_level=1,
                                            callback=callback)
                if not del_result:
                    return del_result
        callback.write_modified_objects()
        cache.flush()
        return callback.ok()

    def upgrade_disabled_role_members(self, procs: Union[int,None]=None,
        callback: JobCallback=default_callback):
        """ Write the members (memberUid) of the groups that hold a
        disabled role, or a role that has one in it. The tokens of the
        roles in a disabled role were members all the same, see
        OTPmeObject.get_tokens(). What is stored changes only when
        somebody changes the group or one of its roles.

        The roles of all sites: a group may hold one of another site.

        <procs> is not used, see run_site_upgrades(). """
        from otpme.lib.classes.role import get_roles
        search_attrs = {
                        'uuid'      : {'value':"*"},
                        'enabled'   : {'value':False},
                    }
        disabled_roles = backend.search(object_type="role",
                                        attributes=search_attrs,
                                        return_type="uuid")
        roles = set(disabled_roles)
        for role_uuid in disabled_roles:
            roles.update(get_roles(role_uuid=role_uuid,
                                    parent=True,
                                    recursive=True,
                                    return_type="uuid"))
        if not roles:
            return callback.ok()
        groups = backend.search(object_type="group",
                                attribute="role",
                                values=list(roles),
                                realm=self.realm,
                                site=self.name,
                                return_type="instance")
        for group in groups:
            msg = _("Updating the members of group: {group}")
            msg = msg.format(group=group.name)
            callback.send(msg)
            result = group.update_extensions("update_members",
                                            callback=callback)
            # The status of the hook and the children, or False.
            if result is False or result[0] is False:
                return callback.error()
        callback.write_modified_objects()
        cache.flush()
        return callback.ok()

    def upgrade_ldif_whitelist(self, procs: Union[int,None]=None,
        callback: JobCallback=default_callback):
        """ Take user:view:attribute out of REALM_USERS: every user of the
        realm could read all attributes of all others. What they may
        still read are entries of their own in REALM_USERS, which
        add_base_aclgroups() has added before.

        <procs> is not used, see run_site_upgrades(). """
        from otpme.lib.classes.aclgroup import REALM_USER_ACLGROUP
        result = backend.search(object_type="aclgroup",
                                attribute="name",
                                value=REALM_USER_ACLGROUP,
                                realm=self.realm,
                                site=self.name,
                                return_type="instance")
        for aclgroup in result:
            if not aclgroup.drop_base_entry("user:view:attribute",
                                            callback=callback):
                return callback.error()
        callback.write_modified_objects()
        cache.flush()
        return callback.ok()

    def upgrade_ldif_attribute_acls(self, procs: Union[int,None]=None,
        callback: JobCallback=default_callback):
        """ Upgrade 16 put the public LDIF attributes into the whitelist
        of the site. They are entries of REALM_USERS now, which
        add_base_aclgroups() has added before, so nothing is missing in
        between. The whitelist has to lose them: what is in it needs no
        ACL. And the blacklist there was with it is gone.

        Only where the whitelist has all of them. Where it has some, an
        admin put them there. And only of the site: a token with a list
        of its own keeps it.

        Says which objects have ldap_verify_acls switched off: what they
        get is the whitelist and nothing else now.

        <procs> is not used, see run_site_upgrades(). """
        from otpme.lib.classes.otpme_object import LDIF_PUBLIC_ATTRIBUTES
        from otpme.lib.classes.otpme_object import LDIF_SECRET_ATTRIBUTES
        parameter = "ldif_whitelist_attributes"
        # Without a value the default applies, which does not have them.
        whitelist = self.config_params.get(parameter)
        if whitelist is not None \
        and not [x for x in LDIF_PUBLIC_ATTRIBUTES if x not in whitelist]:
            msg = _("Removing from {parameter}: {attributes}")
            msg = msg.format(parameter=parameter,
                            attributes=", ".join(LDIF_PUBLIC_ATTRIBUTES))
            callback.send(msg)
            # A secret is refused today, and shown to nobody anyway.
            left = [x for x in whitelist if x not in LDIF_PUBLIC_ATTRIBUTES
                    and x.lower() not in LDIF_SECRET_ATTRIBUTES]
            result = self.set_config_param(parameter,
                                        value=left,
                                        force=True,
                                        run_policies=False,
                                        verify_acls=False,
                                        callback=callback)
            if result is False:
                return callback.error()
        parameter = "ldif_blacklist_attributes"
        if parameter in self.config_params:
            msg = _("Removing parameter: {parameter}")
            msg = msg.format(parameter=parameter)
            callback.send(msg)
            result = self.set_config_param(parameter,
                                        delete=True,
                                        run_policies=False,
                                        verify_acls=False,
                                        callback=callback)
            if result is False:
                return callback.error()
        for object_type in ["site", "unit", "user", "token"]:
            result = backend.search(object_type=object_type,
                                    attribute="config",
                                    value="ldap_verify_acls",
                                    realm=self.realm,
                                    site=self.name,
                                    return_type="instance")
            for x in result:
                if x.config_params.get("ldap_verify_acls") is not False:
                    continue
                msg = _("LDAP shows only ldif_whitelist_attributes, set what it needs: {object_id}")
                msg = msg.format(object_id=x.oid)
                callback.send(msg)
        callback.write_modified_objects()
        cache.flush()
        return callback.ok()

    def upgrade_push_token_change_text(self, procs: Union[int,None]=None,
        callback: JobCallback=default_callback):
        """ Write the English notice about a new push address into the
        info of the SSO accessgroup, purpose push_token_change, as a new
        site gets it. So it can be read and changed with dump_info and
        info. A text there already, of an administrator, stays.

        <procs> is not used, see run_site_upgrades(). """
        from otpme.lib import mail_templates
        from otpme.lib import info_purposes
        purpose = "push_token_change"
        language = "en"
        result = backend.search(object_type="accessgroup",
                                attribute="name",
                                value=config.sso_access_group,
                                realm=self.realm,
                                site=self.name,
                                return_type="instance")
        if not result:
            return callback.ok()
        group = result[0]
        info_key = info_purposes.get_key(purpose, language)
        if group.info.get(info_key):
            return callback.ok()
        msg = _("Adding the notice about a new push address to accessgroup: {group}")
        msg = msg.format(group=group.name)
        callback.send(msg)
        change_result = group.change_info(info=mail_templates.default_push_token_change(),
                                        purpose=purpose,
                                        language=language,
                                        force=True,
                                        run_policies=False,
                                        verify_acls=False,
                                        callback=callback)
        if not change_result:
            return callback.error()
        callback.write_modified_objects()
        return callback.ok()

    def upgrade_token_test_acl(self, procs: Union[int,None]=None,
        callback: JobCallback=default_callback):
        """ Give the ACL test to the tokens of the users, see Token.test().

        test() asked no ACL: every user of the realm could try passwords
        of others through mgmtd, and no failure was counted. It needs
        test now. The base token_acls policy gives it, like edit:password,
        to the token itself and to the default token of its user. A new
        token gets it when it is added. Those already there get it here,
        where the user has that policy.

        A policy of its own an admin made is left as it is. """
        from otpme.lib.policy.tokenacls.tokenacls import BASE_POLICY_NAME
        result = backend.search(object_type="policy",
                                attribute="name",
                                value=BASE_POLICY_NAME,
                                realm=self.realm,
                                site=self.name,
                                return_type="instance")
        if not result:
            return callback.ok()
        policy = result[0]
        if "test" not in policy.token_acls:
            msg = _("Adding token ACL test to policy: {policy}")
            msg = msg.format(policy=policy.name)
            callback.send(msg)
            add_result = policy.add_token_acl("test",
                                            force=True,
                                            run_policies=False,
                                            verify_acls=False,
                                            callback=callback)
            if not add_result:
                return callback.error()
            callback.write_modified_objects()
        policy_uuid = policy.uuid

        def give_test_acl(token, callback):
            owner = backend.get_object(uuid=token.owner_uuid)
            if owner is None or owner.type != "user":
                return False
            # No token ACLs for the TOKENSTORE, see TokenaclsPolicy.
            if owner.name == config.token_store_user:
                return False
            if policy_uuid not in owner.policies:
                return False
            owners = [token.uuid]
            if owner.default_token and owner.default_token != token.uuid:
                owners.append(owner.default_token)
            modified = False
            for owner_uuid in owners:
                raw_acl = f"token:{owner_uuid}:test"
                if raw_acl in token.acls:
                    continue
                status = token.handle_one_acl("add",
                                            raw_acl=raw_acl,
                                            ignore_unknown_owner=True,
                                            raise_exception=True,
                                            callback=callback)[0]
                if status:
                    modified = True
            return modified

        token_uuids = backend.search(object_type="token",
                                    attribute="uuid",
                                    value="*",
                                    realm=self.realm,
                                    site=self.name,
                                    return_type="uuid")
        return self.walk_for_upgrade("token_test_acl", token_uuids,
                                    give_test_acl, procs=procs,
                                    callback=callback)

    def upgrade_sync_users_acls(self, procs: Union[int,None]=None,
        callback: JobCallback=default_callback):
        """ enable_sync_groups and disable_sync_groups of a host are
        enable_sync_users and disable_sync_users now, see
        Host.get_sync_parameters(). Give every ACL and every entry of an
        ACL group with the old name the new one. The old one would grant
        nothing any more.

        <procs> is not used, see run_site_upgrades(). """
        renamed = {
                "enable:sync_groups"    : "enable:sync_users",
                "disable:sync_groups"   : "disable:sync_users",
                }
        for old_id, new_id in renamed.items():
            old_suffix = f":{old_id}"
            objects = backend.search(attribute="acl",
                                    value=f"*{old_suffix}",
                                    realm=self.realm,
                                    site=self.name,
                                    return_type="instance")
            for x_object in objects:
                old_acls = [x for x in x_object.acls
                            if x.endswith(old_suffix)]
                if not old_acls:
                    continue
                new_acls = [x[:-len(old_id)] + new_id for x in old_acls]
                msg = _("Renaming ACLs of {object}: {old} -> {new}")
                msg = msg.format(object=x_object.oid,
                                old=old_id,
                                new=new_id)
                callback.send(msg)
                add_result = x_object.add_acl(raw_acls=new_acls,
                                            force=True,
                                            verify_acls=False,
                                            callback=callback)
                if not add_result:
                    return callback.error()
                del_result = x_object.del_acl(raw_acls=old_acls,
                                            force=True,
                                            verify_acls=False,
                                            callback=callback)
                if not del_result:
                    return callback.error()
            old_entry = f"host:{old_id}"
            new_entry = f"host:{new_id}"
            aclgroups = backend.search(object_type="aclgroup",
                                    attribute="entry",
                                    value=old_entry,
                                    realm=self.realm,
                                    site=self.name,
                                    return_type="instance")
            for aclgroup in aclgroups:
                msg = _("Renaming entry of ACL group {aclgroup}: {old} -> {new}")
                msg = msg.format(aclgroup=aclgroup.name,
                                old=old_entry,
                                new=new_entry)
                callback.send(msg)
                add_result = aclgroup.add_entry(new_entry,
                                            force=True,
                                            run_policies=False,
                                            verify_acls=False,
                                            callback=callback)
                if not add_result:
                    return callback.error()
                remove_result = aclgroup.remove_entry(old_entry,
                                            force=True,
                                            run_policies=False,
                                            verify_acls=False,
                                            callback=callback)
                if not remove_result:
                    return callback.error()
        callback.write_modified_objects()
        cache.flush()
        return callback.ok()

    def upgrade_rest_cert(self, procs: Union[int,None]=None,
        callback: JobCallback=default_callback):
        """ The name, certificate and key of the REST API (restd). A new
        site gets the site FQDN and a certificate for it, like the SSO
        portal; one from before gets mgmt_fqdn, which is the site FQDN
        unless it was changed. A name or a certificate set already is
        kept. run_site_upgrades() writes the site.

        <procs> is not used, see run_site_upgrades(). """
        if not self.rest_fqdn:
            self.rest_fqdn = self.mgmt_fqdn
            self.update_index("rest_fqdn", self.rest_fqdn)
            msg = _("REST FQDN of site {site}: {fqdn}")
            msg = msg.format(site=self.name, fqdn=self.rest_fqdn)
            callback.send(msg)
        if self.rest_cert and self.rest_key:
            return callback.ok()
        if not self.gen_rest_cert(callback=callback):
            return callback.error()
        return callback.ok()

    def upgrade_ldap_timestamps(self, procs: Union[int,None]=None,
        callback: JobCallback=default_callback):
        """ createTimestamp and modifyTimestamp were unix times, LDAP
        wants GeneralizedTime (see extensions/base/base.py). Write every
        object of the site with an old createTimestamp again. Nobody
        changed them, so last_modified stays: the checks of auth_user
        and auth_token read it. The realm only on its master site, it
        is written there.

        <procs> is how many workers write the objects, see
        walk_for_upgrade(). The site itself is written here, and again
        by run_site_upgrades() afterwards. """
        from otpme.lib.extensions import utils
        base = utils.get_extension("base")
        object_types = ["unit", "user", "group", "role"]
        msg = _("Writing the LDAP timestamps as GeneralizedTime...")
        callback.send(msg)
        old_uuids = []
        for x_type in object_types:
            result = backend.search(object_type=x_type,
                                    attribute="uuid",
                                    value="*",
                                    realm=self.realm,
                                    site=self.name,
                                    return_attributes=['uuid', 'ldif:createTimestamp'])
            # modifyTimestamp is not in the index. An object with a
            # new createTimestamp was written by this version, and
            # that wrote modifyTimestamp new as well. One without
            # createTimestamp is loaded to look.
            for x_uuid, x_data in result.items():
                x_value = x_data.get('ldif:createTimestamp')
                if isinstance(x_value, list):
                    x_value = x_value[0] if x_value else None
                if x_value is not None and not str(x_value).isdigit():
                    continue
                old_uuids.append(x_uuid)
        base.upgrade_timestamps(self, callback=callback)
        realm = backend.get_object(object_type="realm", uuid=config.realm_uuid)
        if realm and realm.master == self.uuid:
            old_uuids.insert(0, realm.uuid)

        def upgrade_one(x_object, callback):
            return base.upgrade_timestamps(x_object, callback=callback)

        return self.walk_for_upgrade("ldap_timestamps", old_uuids,
                                    upgrade_one, procs=procs,
                                    callback=callback)

    def walk_for_upgrade(self, name, object_uuids, change, procs=None,
        callback=default_callback):
        """ Load, change and write each of <object_uuids>, for a site
        upgrade that walks all objects of a site (11 and 12).

        <change>(x_object, callback) changes the object and says True,
        or False when it needs no write. last_modified is left alone:
        nobody changed the objects, the way they are stored did.

        From worker_pool.WORKER_MIN_ITEMS objects on, <procs> workers
        share them out (--procs of otpme-site upgrade); each one is
        independent of the others. Fewer go in this process, with a sign
        of life now and then (UpgradeProgress): a job that says nothing
        for job_timeout seconds is stopped as hung. The pool sends its
        own (WorkerPool.keep_the_line_open()).

        An object is loaded without the cache of instances: every one is
        looked at once, and this process (or a worker) would keep what
        it loaded, up to OBJECT_CACHES, 10240 users by default. One
        that is written leaves the cache again anyway
        (cache.remove_modified_object()).
        """
        counts = {'written': 0, 'failed': 0, 'skipped': 0}

        def count(status):
            if status is False:
                counts['failed'] += 1
            else:
                counts[status] += 1

        def write_one(x_uuid, callback):
            """ "written", "skipped", or False for an object that could
            not be written. """
            x_object = backend.get_object(uuid=x_uuid, add_to_cache=False)
            if not x_object:
                return "skipped"
            x_object.acquire_lock(lock_caller="upgrade")
            try:
                if not change(x_object, callback):
                    return "skipped"
                result = x_object._write(update_last_modified=False,
                                        update_last_modified_by=False,
                                        callback=callback)
            except Exception as e:
                log_msg = _("Failed to upgrade object: {uuid}: {error}", log=True)[1]
                log_msg = log_msg.format(uuid=x_uuid, error=e)
                logger.warning(log_msg)
                result = False
            finally:
                x_object.release_lock(lock_caller="upgrade")
            if result is False:
                msg = _("Failed to upgrade object: {oid}")
                msg = msg.format(oid=x_object.oid)
                callback.send(msg, error=True)
                return False
            return "written"

        object_uuids = list(object_uuids)
        progress = UpgradeProgress(len(object_uuids), callback)
        if len(object_uuids) < worker_pool.WORKER_MIN_ITEMS:
            for x_uuid in object_uuids:
                progress.tick()
                count(write_one(x_uuid, callback))
        else:
            def handler(item, callback):
                return write_one(item['uuid'], callback)

            # Counted here, as the results come back: the workers say
            # nothing for an object that went well.
            def on_result(status):
                count(status)
                progress.tick()

            pool = worker_pool.WorkerPool(name=f"upgrade_{name}",
                                        handler=handler,
                                        callback=callback,
                                        procs=procs)
            pool.start()
            try:
                pool.run([{'uuid': x} for x in object_uuids],
                        on_result=on_result)
            finally:
                pool.stop()
            # An object that went with a worker that died was not written.
            counts['failed'] += len(object_uuids) - sum(counts.values())

        msg = _("Objects written: {count}")
        msg = msg.format(count=counts['written'])
        callback.send(msg)
        cache.flush()
        if counts['failed']:
            msg = _("Failed to upgrade {count} objects.")
            msg = msg.format(count=counts['failed'])
            return callback.error(msg)
        return callback.ok()

    def upgrade_modify_timestamp_index(self, procs: Union[int,None]=None,
        callback: JobCallback=default_callback):
        """ modifyTimestamp was left out of the index, so an LDAP filter
        on it found nothing. add_ldif() puts it there now. Put the value
        of every object of the site there that has none, without a new
        last_modified: nobody changed them. The realm only on its master
        site, it is written there.

        <procs> is how many workers write the objects, see
        walk_for_upgrade(). The site itself is written by
        run_site_upgrades() afterwards. """
        index_attribute = "ldif:modifyTimestamp"
        object_types = ["unit", "user", "group", "role"]
        msg = _("Putting modifyTimestamp into the index...")
        callback.send(msg)

        def add_to_index(x_object, callback=None):
            """ True if the object had a modifyTimestamp the index did
            not have. """
            values = x_object.ldif.get("modifyTimestamp") or []
            indexed = x_object.index.get(index_attribute) or []
            missing = [x for x in values if x not in indexed]
            for x_value in missing:
                x_object.add_index(index_attribute, x_value)
            return bool(missing)

        add_to_index(self)
        object_uuids = []
        realm = backend.get_object(object_type="realm", uuid=config.realm_uuid)
        if realm and realm.master == self.uuid:
            object_uuids.append(realm.uuid)
        for x_type in object_types:
            object_uuids += backend.search(object_type=x_type,
                                    attribute="uuid",
                                    value="*",
                                    realm=self.realm,
                                    site=self.name,
                                    return_type="uuid")
        # Most of them need no write after upgrade 11, which put
        # modifyTimestamp into the index already.
        return self.walk_for_upgrade("modify_timestamp_index",
                                    object_uuids, add_to_index,
                                    procs=procs, callback=callback)

    def run_site_upgrades(self, procs: Union[int,None]=None,
        callback: JobCallback=default_callback):
        """ Run the migrations of SITE_UPGRADES the site has not had.

        In order, from the one after upgrade_level. After each one the
        site keeps its number, so one that fails is where the next run
        starts again, and one that ran never runs again. A migration
        has to cope with having been cut short half way, though: the
        number is written after it, not with it.

        <procs> is for the ones that walk the site.
        """
        for number, version, method_name in self.get_pending_upgrades():
            msg = _("Running upgrade {number} ({version}): {method}")
            msg = msg.format(number=number, version=version,
                            method=method_name)
            callback.send(msg)
            method = getattr(self, method_name)
            result = method(procs=procs, callback=callback)
            if not result:
                return callback.error()
            self.upgrade_level = number
            if self._write(callback=callback) is False:
                return callback.error()
        return callback.ok()

    def upgrade_realm_user_acls(self, procs: Union[int,None]=None,
        callback: JobCallback=default_callback):
        """ Put the base ACL group REALM_USERS in place of the ACLs realm
        users got one by one before it, on every object of the site.
        Done once: with the old ACLs gone from the site and the new ones
        on it, there is nothing to do. """
        realm_user_role = backend.get_object(uuid=self.user_role_uuid)
        if not realm_user_role:
            return callback.ok()
        old_acls = [x for x in self.get_old_realm_user_acls(realm_user_role)
                    if x in self.acls]
        if old_acls:
            msg = _("Removing the ACLs realm users got one by one...")
            callback.send(msg)
            del_result = self.del_acl(acls=old_acls,
                                    force=True,
                                    recursive_acls=True,
                                    apply_default_acls=True,
                                    skip_units=self.get_no_acl_units(),
                                    procs=procs,
                                    verify_acls=False,
                                    verbose_level=1,
                                    callback=callback)
            if not del_result:
                return del_result
        new_acls = self.get_realm_user_acls(realm_user_role)
        if not [x for x in new_acls if x not in self.acls]:
            return callback.ok()
        msg = _("Giving realm users the ACL group REALM_USERS...")
        callback.send(msg)
        add_result = self.add_realm_user_acls(realm_user_role,
                                            procs=procs,
                                            callback=callback)
        if not add_result:
            return add_result
        callback.write_modified_objects()
        cache.flush()
        return callback.ok()

    def get_dead_acls(self):
        """ ACLs older versions gave that grant nothing, as a list of
        (object, [raw ACL]).

        view_public of the site admin role on the site: a token of that
        role is an admin, and otpme_acl.verify() lets an admin pass
        without one. And on the units of the site: Unit.add() gives a
        new unit the ACLs of its parent that the token adding it has, so
        every unit a site admin added below the site got a copy, those
        an upgrade adds (aclgroups, vlans) too, and from there the units
        below them. And on the realm, which the master site set up, an
        ACL with the owner type role and the UUID of the group
        realmusers: only roles and tokens own ACLs, and no role has
        that UUID.
        """
        dead_acls = []
        site_acl = f"role:{self.admin_role_uuid}:view_public"
        if site_acl in self.acls:
            dead_acls.append((self, [site_acl]))
        units = backend.search(object_type="unit",
                                attribute="acl",
                                value=site_acl,
                                realm=self.realm,
                                site=self.name,
                                return_type="instance")
        for unit in units:
            dead_acls.append((unit, [site_acl]))
        realm = backend.get_object(object_type="realm", uuid=self.realm_uuid)
        if realm and realm.master == self.uuid:
            realm_acl = f"role:{self.realm_users_group_uuid}:view_public"
            if realm_acl in realm.acls:
                dead_acls.append((realm, [realm_acl]))
        return dead_acls

    def get_duplicate_device_names(self):
        """ Device names of our site that a device of another site has
        too, as {name: [site, ...]}. Before device names were unique in
        the realm they were unique in their site only. """
        result = backend.search(object_type="device",
                                attribute="uuid",
                                value="*",
                                realm=self.realm,
                                return_attributes=['name', 'site'])
        sites_by_name = {}
        for x_data in result.values():
            try:
                x_name = x_data['name']
                x_site = x_data['site']
            except KeyError:
                continue
            if isinstance(x_name, list):
                x_name = x_name[0]
            if isinstance(x_site, list):
                x_site = x_site[0]
            sites_by_name.setdefault(x_name, []).append(x_site)
        duplicates = {}
        for x_name, x_sites in sites_by_name.items():
            if len(x_sites) < 2:
                continue
            if self.name not in x_sites:
                continue
            duplicates[x_name] = sorted(x_sites)
        return duplicates

    def upgrade_realm_index(self, procs: Union[int,None]=None,
        callback: JobCallback=default_callback):
        """ Realm.init() did not put auth_enabled and sync_enabled of
        the realm into the index. The table of "otpme-realm show" reads
        them from there, and said both were off. Only enable_auth and
        the like wrote them, and the realm refuses both for itself.

        The realm is written on its master site, so only there.
        <procs> is not used, see run_site_upgrades(). """
        realm = backend.get_object(object_type="realm",
                                uuid=config.realm_uuid)
        if not realm:
            return callback.ok()
        if realm.master != self.uuid:
            return callback.ok()
        missing = [x for x in ("auth_enabled", "sync_enabled")
                    if x not in realm.index]
        if not missing:
            return callback.ok()
        msg = _("Writing authentication and synchronization of the realm to the index...")
        callback.send(msg)
        for x_attribute in missing:
            realm.update_index(x_attribute, getattr(realm, x_attribute))
        if realm._write(callback=callback) is False:
            return callback.error()
        cache.flush()
        return callback.ok()

    def get_realm_view_acls(self):
        """ view_public on the realm for the site admin role and the
        realm user role of this site, as raw ACLs.

        "otpme-realm show" wants it, and for the realm a token in the
        admin role is not an admin (see OTPmeObject._verify_acl()).
        Realm.init() gives it to the roles of the first site. """
        role_uuids = [self.admin_role_uuid, self.user_role_uuid]
        return [f"role:{x}:view_public" for x in role_uuids if x]

    def add_realm_view_acls(
        self,
        sites: Union[List,None]=None,
        callback: JobCallback=default_callback,
        ):
        """ Put the ACLs of get_realm_view_acls() of these sites, or of
        this one, on the realm.

        The realm is written on its master site, and the sync takes it
        from there: on any other site the change would be lost. A sub
        site added there gets them when the master site runs
        upgrade_realm_view_acls().

        Site.add() runs before the first node of the new site joins,
        which is when its roles are added (add_base_objects()). Their
        UUIDs are set already, so the ACLs go on with an owner that is
        not there yet. """
        if sites is None:
            sites = [self]
        realm = backend.get_object(object_type="realm", uuid=config.realm_uuid)
        if not realm:
            return callback.ok()
        if realm.master != config.site_uuid:
            return callback.ok()
        missing = []
        for x_site in sites:
            for x_acl in x_site.get_realm_view_acls():
                if x_acl in realm.acls:
                    continue
                if x_acl in missing:
                    continue
                missing.append(x_acl)
        if not missing:
            return callback.ok()
        # The policies of the command that got us here ran already.
        add_result = realm.add_acl(raw_acls=missing,
                                force=True,
                                recursive_acls=False,
                                apply_default_acls=False,
                                ignore_unknown_owner=True,
                                verify_acls=False,
                                run_policies=False,
                                callback=callback)
        if not add_result:
            return add_result
        callback.write_modified_objects()
        cache.flush()
        return callback.ok()

    def upgrade_passuser_aclgroup(self, procs: Union[int,None]=None,
        callback: JobCallback=default_callback):
        """ Add the base ACL group PASSUSER, see aclgroup.py.

        upgrade() puts every base group in place on each run already,
        before the migrations (add_base_aclgroups()). As a migration of
        its own, a site from before it is in maintenance until it has
        run, so nobody works there without the group. Adding it again
        does no harm.

        <procs> is not used, see run_site_upgrades(). """
        from otpme.lib.classes.aclgroup import add_base_aclgroups
        msg = _("Adding the base ACL group PASSUSER...")
        callback.send(msg)
        return add_base_aclgroups(self, callback=callback)

    def upgrade_aclgroup_inherits(self, procs: Union[int,None]=None,
        callback: JobCallback=default_callback):
        """ An ACL group holds the groups it inherits from now, not the
        groups that inherit from it. On the group that gave the entries,
        the list let whoever kept a group of their own add any other
        group to it, REALM_USERS as well, and so change what that one
        grants wherever it is given, from another site too.

        Turns the lists round (aclgroup.turn_old_member_lists()), then
        puts the base groups in place again: what one of them inherits
        is what the code says, so one that was made a member of a group
        of somebody's no longer inherits from it.

        <procs> is not used, see run_site_upgrades(). """
        from otpme.lib.classes.aclgroup import add_base_aclgroups
        from otpme.lib.classes.aclgroup import turn_old_member_lists
        msg = _("Turning the member lists of the ACL groups round...")
        callback.send(msg)
        if not turn_old_member_lists(self, callback=callback):
            return callback.error()
        if not add_base_aclgroups(self, callback=callback):
            return callback.error()
        callback.write_modified_objects()
        cache.flush()
        return callback.ok()

    def upgrade_base_aclgroup_names(self, procs: Union[int,None]=None,
        callback: JobCallback=default_callback):
        """ The base ACL groups have their names in upper case now, like
        the base roles and access groups: realm_user is REALM_USERS,
        usermanager is USERMANAGER and so on. add_base_aclgroups()
        renames them, before it looks for them by the new name; their
        UUID stays, and with it every ACL they are given in.

        upgrade() runs that on each call already. As a migration of its
        own, a site from before it is in maintenance until it has run.

        <procs> is not used, see run_site_upgrades(). """
        from otpme.lib.classes.aclgroup import add_base_aclgroups
        return add_base_aclgroups(self, callback=callback)

    def upgrade_base_aclgroup_entries(self, procs: Union[int,None]=None,
        callback: JobCallback=default_callback):
        """ Make the base ACL groups hold what the code says, for the last
        time. From here on an upgrade adds to them only, because an admin
        may change them (aclgroup.add_base_aclgroups()). Nobody could
        before, so what they hold on top comes from an older version.

        <procs> is not used, see run_site_upgrades(). """
        from otpme.lib.classes.aclgroup import add_base_aclgroups
        return add_base_aclgroups(self, exact=True, callback=callback)

    def upgrade_realm_view_acls(self, procs: Union[int,None]=None,
        callback: JobCallback=default_callback):
        """ Site.add() gave the roles of a new site nothing on the realm:
        their admins and realm users could not run "otpme-realm show".
        Give it to the roles of every site of the realm.

        The realm is written on its master site, so only there.
        <procs> is not used, see run_site_upgrades(). """
        realm = backend.get_object(object_type="realm",
                                uuid=config.realm_uuid)
        if not realm:
            return callback.ok()
        if realm.master != self.uuid:
            return callback.ok()
        sites = backend.search(object_type="site",
                                attribute="uuid",
                                value="*",
                                realm=self.realm,
                                return_type="instance")
        msg = _("Giving the roles of every site view_public on the realm...")
        callback.send(msg)
        return self.add_realm_view_acls(sites=sites, callback=callback)

    def upgrade_device_read_oids(self, procs: Union[int,None]=None,
        callback: JobCallback=default_callback):
        """ The read OID of a device is realm and name now, see
        device.py. The index holds the one of before, with the site:
        write the index entries of our devices again.

        A name that a device of another site has too is one read OID for
        two devices, and a lookup by name takes either one. Said, but no
        reason to stop: the site stays in maintenance until the upgrade
        is done, and in maintenance nobody could rename them. Which one
        to rename is for the admin to decide; <unit>/<name> and the UUID
        name each of them.

        <procs> is not used, see run_site_upgrades(). """
        duplicates = self.get_duplicate_device_names()
        for x_name, x_sites in sorted(duplicates.items()):
            msg = _("Device name in more than one site, rename one of them: {name} ({sites})")
            msg = msg.format(name=x_name, sites=", ".join(x_sites))
            callback.send(msg)
        devices = backend.search(object_type="device",
                                attribute="uuid",
                                value="*",
                                realm=self.realm,
                                site=self.name,
                                return_type="instance")
        if not devices:
            return callback.ok()
        msg = _("Writing the index entries of the devices again...")
        callback.send(msg)
        for x_device in devices:
            result = x_device._write(update_last_modified_by=False,
                                    full_index_update=True,
                                    callback=callback)
            if result is False:
                return callback.error()
        cache.flush()
        return callback.ok()

    def upgrade_dead_acls(self, procs: Union[int,None]=None,
        callback: JobCallback=default_callback):
        """ Take away the ACLs of get_dead_acls(). They do no harm, but
        list_acls shows them as rights nobody has. <procs> is not used:
        every migration gets it, see run_site_upgrades(). """
        dead_acls = self.get_dead_acls()
        if not dead_acls:
            return callback.ok()
        msg = _("Removing ACLs that grant nothing...")
        callback.send(msg)
        for x_object, x_acls in dead_acls:
            del_result = x_object.del_acl(raw_acls=x_acls,
                                        force=True,
                                        verify_acls=False,
                                        verbose_level=1,
                                        callback=callback)
            if not del_result:
                return del_result
        callback.write_modified_objects()
        cache.flush()
        return callback.ok()

    @object_lock(full_lock=True)
    def add_early_objects(
        self,
        id_ranges: Union[str,None]=None,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Add site base objects. """
        from otpme.lib.classes.unit import Unit
        all_units = []
        # Create early base units.
        early_units = config.get_base_objects("unit", early=True)
        for u in early_units:
            unit_path = f"/{self.realm}/{self.name}/{u}"
            unit = Unit(path=unit_path)
            all_units.append(unit)
            if unit.exists():
                #unit.add_default_policies()
                continue
            # A unit with no_acls takes nothing from the site either.
            inherit_acls = not early_units[u]['no_acls']
            if not unit.add(verify_acls=False,
                            inherit_acls=inherit_acls,
                            callback=callback):
                msg = _("Problem adding base unit '{unit_path}'.")
                msg = msg.format(unit_path=unit_path)
                config.raise_exception()
                return callback.error(msg)
        # Add ID range policy.
        id_range_policy = IdrangePolicy(name=BASE_POLICY_NAME,
                                        realm=self.realm,
                                        site=self.name)
        id_range_policy.add(callback=callback)
        if id_ranges is None:
            id_ranges = "uidNumber:s:70000-80000,gidNumber:s:70000-80000"
        id_ranges = id_ranges.split(",")
        for id_range in id_ranges:
            if not id_range_policy.add_id_range(id_range=id_range,
                                        force=True,
                                        verify_acls=False,
                                        callback=callback):
                msg = _("Failed to add ID range: {id_range}")
                msg = msg.format(id_range=id_range)
                return callback.error(msg)
        id_range_policy._write(callback=callback)
        # Create base policies.
        self.add_base_policies(callback=callback)
        return True

    @object_lock(full_lock=True)
    def add_base_objects(
        self,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Add site base objects. """
        from otpme.lib.classes.unit import Unit
        # Create early base units.
        all_units = []
        early_units = config.get_base_objects("unit", early=True)
        for u in early_units:
            unit_path = f"/{self.realm}/{self.name}/{u}"
            unit = Unit(path=unit_path)
            all_units.append(unit)
            if unit.exists():
                #unit.add_default_policies()
                continue
            # A unit with no_acls takes nothing from the site either.
            inherit_acls = not early_units[u]['no_acls']
            if not unit.add(verify_acls=False,
                            inherit_acls=inherit_acls,
                            callback=callback):
                msg = _("Problem adding base unit '{unit_path}'.")
                msg = msg.format(unit_path=unit_path)
                config.raise_exception()
                return callback.error(msg)

        # Create base units.
        base_units = config.get_base_objects("unit")
        for u in base_units:
            unit_path = f"/{self.realm}/{self.name}/{u}"
            unit = Unit(path=unit_path)
            all_units.append(unit)
            if unit.exists():
                #unit.add_default_policies()
                continue
            # A unit with no_acls takes nothing from the site either.
            inherit_acls = not base_units[u]['no_acls']
            if not unit.add(verify_acls=False,
                            inherit_acls=inherit_acls,
                            callback=callback):
                msg = _("Problem adding base unit '{unit_path}'.")
                msg = msg.format(unit_path=unit_path)
                config.raise_exception()
                return callback.error(msg)

        # Add default policies to units.
        default_policies = config.get_default_policies("unit")
        for policy_name in default_policies:
            policy_objects = default_policies[policy_name]
            result = backend.search(attribute="name",
                                    value=policy_name,
                                    object_type="policy",
                                    return_type="instance",
                                    realm=config.realm,
                                    site=config.site)
            if not result:
                msg = _("Unknown default policy: {policy_name}")
                msg = msg.format(policy_name=policy_name)
                callback.send(msg)
                continue
            policy = result[0]
            for unit in all_units:
                if policy.uuid in unit.policies:
                    continue
                if policy_objects:
                    if unit.name not in policy_objects:
                        continue
                unit.add_policy(policy.name, force=True, verify_acls=False)

        # Default policies to site.
        default_policies = config.get_default_policies(self.type)
        for policy_name in default_policies:
            result = backend.search(attribute="name",
                                    value=policy_name,
                                    object_type="policy",
                                    return_type="instance",
                                    realm=config.realm,
                                    site=config.site)
            if not result:
                msg = _("Unknown default policy: {policy_name}")
                msg = msg.format(policy_name=policy_name)
                callback.send(msg)
                continue
            policy = result[0]
            if policy.uuid in self.policies:
                continue
            self.add_policy(policy.name, force=True, verify_acls=False)

        # Write objects.
        callback.write_modified_objects()
        cache.flush()

        # Create base access groups.
        from otpme.lib.classes.accessgroup import AccessGroup
        base_access_groups = config.get_base_objects("accessgroup")
        for g in base_access_groups:
            template = base_access_groups[g]['template']
            group = AccessGroup(name=g,
                                realm=self.realm,
                                site=self.name,
                                template=template)
            if group.exists():
                group.add_default_policies()
                continue

            if not group.add(verify_acls=False, callback=callback):
                msg = _("Problem adding base accessgroup '{g}'.")
                msg = msg.format(g=g)
                return callback.error(msg)

            # Do not enable sessions for MGMT and JOIN accessgroups.
            if group.name != config.join_access_group \
            and group.name != config.mgmt_access_group:
                group.enable_sessions(force=True,
                                    verify_acls=False,
                                    callback=callback)
                group.change_session_timeout(force=True,
                                            verify_acls=False,
                                            timeout="1D",
                                            callback=callback)
                group.change_unused_session_timeout(force=True,
                                                    verify_acls=False,
                                                     unused_timeout="1D",
                                                    callback=callback)
            if group.name == config.realm_access_group:
                realm_access_group = group
                # Set max sessions for REALM accessgroup.
                group.change_max_sessions(force=True,
                                        verify_acls=False,
                                        max_sessions=3,
                                        callback=callback)
                # Set relogin timeout for REALM accessgroup.
                group.change_relogin_timeout(force=True,
                                            verify_acls=False,
                                            relogin_timeout="1s",
                                            callback=callback)
                # Set session timeout values.
                group.change_session_timeout(force=True,
                                            verify_acls=False,
                                            timeout="1M")
                group.change_unused_session_timeout(force=True,
                                                    verify_acls=False,
                                                    unused_timeout="3W")
            if group.name == config.sso_access_group:
                sso_access_group = group
                # Set max sessions for SSO portal group to 3.
                group.change_max_sessions(force=True,
                                        verify_acls=False,
                                        max_sessions=3,
                                        callback=callback)
                # Set relogin timeout for SSO portal to 1 second.
                group.change_relogin_timeout(force=True,
                                            verify_acls=False,
                                            relogin_timeout="1m",
                                            callback=callback)
                # Set session timeout values.
                group.change_session_timeout(force=True,
                                            verify_acls=False,
                                            timeout="1M")
                group.change_unused_session_timeout(force=True,
                                                    verify_acls=False,
                                                    unused_timeout="1M")
                # Enable timeout pass on for SSO accessgroup.
                group.enable_timeout_pass_on(force=True,
                                            verify_acls=False,
                                            callback=callback)
                # The info of this group of purpose recovery_mail is the
                # recovery mail, one text per language (see
                # mail_templates). English is what we ship; any other
                # language is up to the administrator.
                from otpme.lib import mail_templates
                group.change_info(info=mail_templates.default_recovery_mail(),
                                purpose="recovery_mail",
                                language="en",
                                force=True,
                                verify_acls=False,
                                callback=callback)
                # The same for the notice about a new push address,
                # see upgrade_push_token_change_text().
                group.change_info(info=mail_templates.default_push_token_change(),
                                purpose="push_token_change",
                                language="en",
                                force=True,
                                verify_acls=False,
                                callback=callback)
            if group.name == config.ldap_access_group:
                # Set max sessions for ldap (ldaptor) accessgroup.
                group.change_max_sessions(force=True,
                                        verify_acls=False,
                                        max_sessions=3,
                                        callback=callback)
                # Set relogin timeout for ldap accessgroup.
                group.change_relogin_timeout(force=True,
                                            verify_acls=False,
                                            relogin_timeout="1m",
                                            callback=callback)
            if group.name != config.realm_access_group \
            and group.name != config.sso_access_group \
            and group.name != config.join_access_group:
                # Add some base groups as child groups of REALM group.
                realm_access_group.add_child_group(force=True,
                                                    verify_acls=False,
                                                    group_name=group.name,
                                                    callback=callback)
        # Create base clients.
        from otpme.lib.classes.client import Client
        base_clients = config.get_base_objects("client")
        for c in base_clients:
            template = base_clients[c]['template']
            attributes = base_clients[c]['attributes']
            client = Client(name=c,
                            realm=self.realm,
                            site=self.name,
                            template=template,
                            **attributes)
            if client.exists():
                client.add_default_policies()
                continue

            if not client.add(verify_acls=False, callback=callback):
                msg = _("Problem adding base client '{c}'")
                msg = msg.format(c=c)
                return callback.error(msg)

            ## Set accessgroup of client.
            #access_group = base_clients[c]['attributes']['accessgroup']
            #client.change_access_group(access_group=access_group,
            #                            verify_acls=False)

        # Create scripts.
        from otpme.lib.classes.script import Script
        for script_name in os.listdir(config.script_dir):
            script_path = f"{config.script_dir}/{script_name}"
            script = Script(name=script_name,
                            site=self.name,
                            realm=self.realm)
            if script.exists():
                script.add_default_policies()
                continue

            # Try to read script as base64 encoded string.
            try:
                fd = open(script_path, "r")
                script_base64 = encode(fd.read(), "base64")
                fd.close()
            except Exception as e:
                fd.close()
                msg = _("Error reading script file: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)
            # Add script.
            try:
                script.add(script_base64, verify_acls=False, callback=callback)
            except Exception as e:
                msg, log_msg = _("Error adding script: {e}", log=True)
                msg = msg.format(e=e)
                log_msg = log_msg.format(e=e)
                logger.critical(log_msg, exc_info=True)
                return callback.error(msg)

        # Create base groups.
        self.add_base_groups(callback=callback)

        # Add per-site users group.
        users_group = Group(name=config.users_group,
                            realm=self.realm,
                            site=self.name)
        if users_group.exists():
            users_group.add_default_policies()
        else:
            if not users_group.add(force=True, verify_acls=False, callback=callback):
                msg = _("Problem adding site users group '{users_group_path}'")
                msg = msg.format(users_group_path=users_group.path)
                return callback.error(msg)

        # Create base roles.
        from otpme.lib.classes.role import Role
        base_roles = config.get_base_objects("role")
        for r in base_roles:
            template = base_roles[r]['template']
            roles_unit = config.get_default_unit("role")
            role_path = f"/{self.realm}/{self.name}/{roles_unit}/{r}"
            # Select role UUID set by _add(). This is required because we
            # add REALM_USER role to REALM_USERS_GROUP on master site,
            # and both roles get an ACL on the realm there.
            role_uuid = None
            if r == config.realm_user_role:
                role_uuid = self.user_role_uuid
            if r == config.site_admin_role:
                role_uuid = self.admin_role_uuid

            # Add role.
            role = Role(path=role_path, template=template, uuid=role_uuid)
            if not role.add(verify_acls=False, callback=callback):
                msg = _("Problem adding base role '{role_path}'.")
                msg = msg.format(role_path=role.path)
                return callback.error(msg)

            # Add some base roles to realm access group by default.
            if role.name == config.site_admin_role \
            or role.name == config.realm_user_role:
                result = backend.search(object_type="accessgroup",
                                        attribute="name",
                                        value=config.realm_access_group,
                                        realm=self.realm,
                                        site=self.name,
                                        return_type="instance")
                if not result:
                    msg = _("Unable to find realm accessgroup.")
                    return callback.error(msg)

                realm_access_group = result[0]
                realm_access_group.add_role(role_name=role.name,
                                            force=True,
                                            verify_acls=False,
                                            callback=callback)
            # Set site admin role.
            if role.name == config.site_admin_role:
                self.admin_role_uuid = role.uuid
            # Set realm users role.
            if role.name == config.realm_user_role:
                realm_user_role = role
            # Set SSO users role.
            if role.name == config.sso_user_role:
                sso_user_role = role
                self.sso_user_role_uuid = role.uuid

        # Add site REALM_USER role to REALM_USERS_GROUP.
        master_site = self.get_master_site()
        if self.uuid == master_site.uuid:
            realm_users_group = backend.get_object(uuid=master_site.realm_users_group_uuid)
            realm_users_group.add_role(realm_user_role.name,
                                        force=True,
                                        verify_acls=False,
                                        callback=callback)
        # Add REALM_USER role to site users group.
        users_group.add_role(realm_user_role.name,
                            force=True,
                            verify_acls=False,
                            callback=callback)
        users_group._write(callback=callback)
        # Add SSO_USER role to SSO accessgroup.
        sso_access_group.add_role(sso_user_role.name,
                            force=True,
                            verify_acls=False,
                            callback=callback)
        sso_access_group._write(callback=callback)

        # Write objects.
        callback.write_modified_objects()
        cache.flush()

        # Add default config parameters. This need to be run two times
        # (e.g. after scripts are created). Once here and again in add().
        self.set_default_config_params(verify_acls=False,
                                    force=True,
                                    callback=callback)

        # Add template objects.
        self.add_object_templates(callback=callback)

        # Run base policies post methods.
        if not self.add_base_policies(callback=callback):
            msg = _("Problem adding base policies.")
            return callback.error(msg)
        for policy in self._base_policies_post_methods:
            post_methods = self._base_policies_post_methods[policy]
            for x in post_methods:
                method_name = list(x[0])[0]
                policy_method = getattr(policy, method_name)
                policy_method_args = dict(x[0][method_name])
                policy_method_args['callback'] = callback
                # We create base objects. So no user questions.
                policy_method_args['force'] = True
                # And no ACLs to check. Into the dict as force is: a post
                # method may name it itself, and a keyword next to the
                # dict would then be given twice.
                policy_method_args['verify_acls'] = False
                method_status = policy_method(**policy_method_args)
                # A base policy that is not configured completely must not
                # pass silently.
                if not method_status:
                    msg = _("Failed to configure base policy '{policy_name}': {method_name}: {method_args}")
                    msg = msg.format(policy_name=policy.name,
                                    method_name=method_name,
                                    method_args=x[0][method_name])
                    return callback.error(msg)

        # Add default policies to base policies.
        base_policies = config.get_base_objects("policy")
        for policy_name in base_policies:
            result = backend.search(object_type="policy",
                                    attribute="name",
                                    value=policy_name,
                                    return_type="instance")
            if not result:
                continue
            policy = result[0]
            if not policy.add_default_policies(callback=callback):
                msg = _("Failed to add default policies to policy '{policy_name}'.")
                msg = msg.format(policy_name=policy.name)
                return callback.error(msg)

        # Write objects.
        callback.write_modified_objects()
        cache.flush()

        # Create base ACL groups. Before the default ACLs: realm users
        # get one of them.
        from otpme.lib.classes.aclgroup import add_base_aclgroups
        if not add_base_aclgroups(self, callback=callback):
            msg = _("Problem adding base ACL groups.")
            return callback.error(msg)
        # Write objects.
        callback.write_modified_objects()
        cache.flush()

        # Add default ACLs.
        self.add_acls(callback=callback)

        # Add internal users.
        internal_users = config.get_internal_objects("user")
        per_site_users = config.get_per_site_objects("user")
        for user_name in internal_users:
            if user_name in per_site_users:
                continue
            # Create internal user.
            x_user = User(name=user_name,
                        realm=self.realm,
                        site=self.name)
            if x_user.exists():
                x_user.add_default_policies()
                continue
            try:
                x_user.add(verify_acls=False, callback=callback, **kwargs)
            except Exception as e:
                msg = _("Problem adding user: {e}")
                msg = msg.format(e=e)
                raise OTPmeException(msg) from e

        # Dicts where created before default policies so we have
        # to call add_default_policies() now.
        dicts = backend.search(object_type="dictionary",
                                attribute="name",
                                value="*",
                                return_type="instance")
        for dictionary in dicts:
            dictionary.add_default_policies()

        # Write objects.
        callback.write_modified_objects()
        cache.flush()

        # Create base scopes.
        from otpme.lib.classes.scope import Scope
        from otpme.lib.classes.scope import BASE_SCOPE_DEFAULTS
        default_scopes = {}
        base_scopes = config.get_base_objects("scope")
        for s in base_scopes:
            scope = Scope(name=s,
                        realm=self.realm,
                        site=self.name)
            if scope.exists():
                scope.add_default_policies()
                continue
            if not scope.add(verify_acls=False, callback=callback):
                msg = _("Problem adding base scope '{s}'.")
                msg = msg.format(s=s)
                return callback.error(msg)
            if not BASE_SCOPE_DEFAULTS.get(s):
                continue
            # Add SSO user role to default scopes.
            scope.add_role(sso_user_role.name,
                            force=True,
                            verify_acls=False,
                            run_policies=False,
                            callback=callback)
            default_scopes[s] = scope

        # Add oidc_default_scopes paramter.
        if default_scopes:
            self.set_config_param(parameter="oidc_default_scopes",
                                value=list(default_scopes),
                                verify_acls=False,
                                force=True,
                                callback=callback)
        # Write objects.
        callback.write_modified_objects()
        cache.flush()

        # Create admin user.
        return self.add_admin_user(callback=callback)

    def add_base_policies(self, callback: JobCallback=default_callback):
        """ Add base policies. """
        from otpme.lib import policy as _policy
        base_policies = config.get_base_objects("policy")
        for policy_name in base_policies:
            policy_config = base_policies[policy_name]
            policy_type = policy_config['type']
            call_methods = policy_config['call_methods']

            # Get policy class.
            policy_class = _policy.get_class(policy_type)

            # Create policy instance.
            policy = policy_class(name=policy_name,
                                    realm=self.realm,
                                    site=self.name)
            # Add post methods to run (e.g. add group to policy that is not yet
            # created).
            try:
                post_methods = policy_config['post_methods']
                self._base_policies_post_methods[policy] = post_methods
            except KeyError:
                pass

            # Check if object exists.
            if policy.exists():
                continue

            if not policy.add(verify_acls=False, callback=callback):
                msg = _("Problem adding base policy '{policy_name}'.")
                msg = msg.format(policy_name=policy.name)
                return callback.error(msg)

            # Set policy properties.
            for x in call_methods:
                method_name = list(x[0])[0]
                policy_method = getattr(policy, method_name)
                policy_method_args = dict(x[0][method_name])
                policy_method_args['callback'] = callback
                # We create base objects. So no user questions.
                policy_method_args['force'] = True
                # And no ACLs to check. Into the dict as force is: a post
                # method may name it itself, and a keyword next to the
                # dict would then be given twice.
                policy_method_args['verify_acls'] = False
                method_status = policy_method(**policy_method_args)
                # A base policy that is not configured completely must not
                # pass silently. It would else e.g. result in a policy that
                # adds no default policies to new objects.
                if not method_status:
                    msg = _("Failed to configure base policy '{policy_name}': {method_name}: {method_args}")
                    msg = msg.format(policy_name=policy.name,
                                    method_name=method_name,
                                    method_args=x[0][method_name])
                    return callback.error(msg)

        # Write objects.
        callback.write_modified_objects()
        cache.flush()

        return callback.ok()

    @object_lock(full_lock=True)
    def add_base_groups(self, callback: JobCallback=default_callback):
        """ Create base groups. """
        master_site = self.get_master_site()
        base_groups = config.get_base_objects("group")
        for g in base_groups:
            # Realm users group is only needed on master site.
            if g == config.realm_users_group:
                if self.uuid != master_site.uuid:
                    continue
            template = base_groups[g]['template']
            group = Group(name=g,
                        realm=self.realm,
                        site=self.name,
                        template=template)
            if group.exists():
                group.add_default_policies()
                continue

            if not group.add(verify_acls=False, callback=callback):
                msg = _("Problem adding base group '{group_path}'")
                msg = msg.format(group_path=group.path)
                return callback.error(msg)

            # Set realm users group UUID.
            if group.name == config.realm_users_group:
                if self.uuid == master_site.uuid:
                    self.realm_users_group_uuid = group.uuid
                else:
                    self.realm_users_group_uuid = master_site.realm_users_group_uuid

    @object_lock(full_lock=True)
    def add_admin_user(self, callback: JobCallback=default_callback):
        """ Create site admin user. """
        # Create admin user.
        msg = _("Adding admin user: {admin_user_name}")
        msg = msg.format(admin_user_name=config.admin_user_name)
        callback.send(msg)
        admin_user = User(name=config.admin_user_name,
                            realm=self.realm,
                            site=self.name)
        if not admin_user.exists():
            try:
                admin_user.add(add_default_token=True,
                                gen_qrcode=True,
                                verify_acls=False,
                                force=True,
                                callback=callback)
            except Exception as e:
                msg = _("Problem adding admin user: {e}")
                msg = msg.format(e=e)
                config.raise_exception()
                return callback.error(msg)

        # Write objects.
        callback.write_modified_objects()
        cache.flush()

        # Get admin user token UUID.
        admin_token_name = self.get_config_parameter('default_token_name')
        admin_token = admin_user.token(token_name=admin_token_name)
        self.admin_token_uuid = admin_token.uuid
        config.admin_token_uuid = admin_token.uuid

        # Get JOIN accessgroup.
        result = backend.search(object_type="accessgroup",
                                attribute="name",
                                value=config.join_access_group,
                                return_type="instance",
                                realm=self.realm,
                                site=self.name)
        if not result:
            msg = _("Unable to find {join_access_group} accessgroup.")
            msg = msg.format(join_access_group=config.join_access_group)
            return callback.error(msg)

        join_accessgroup = result[0]

        # Add admin token to JOIN access group.
        join_accessgroup.add_token(token_path=admin_token.rel_path,
                                    force=True,
                                    run_policies=False,
                                    verify_acls=False)

        # Write objects.
        callback.write_modified_objects()
        cache.flush()

        # Whitelist admin token in auth_on_action policy.
        try:
            auth_on_action_policy = backend.get_object(object_type="policy",
                                                        realm=self.realm,
                                                        site=self.name,
                                                        name="auth_on_action")
        except Exception:
            auth_on_action_policy = None

        if auth_on_action_policy:
            auth_on_action_policy.add_whitelist(token_path=admin_token.rel_path,
                                                force=True,
                                                verify_acls=False)

        # Write objects.
        callback.write_modified_objects()
        cache.flush()

        return self._write(callback=callback)

    @check_acls(['add:fido2_ca_cert'])
    @object_lock()
    @audit_log()
    @object_changelog("add FIDO2 CA certificate")
    def add_fido2_ca_cert(
        self,
        ca_cert: str,
        force: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        if isinstance(ca_cert, str):
            ca_cert = ca_cert.encode()
        # A file may hold several certificates, as the intermediates of
        # a maker come in one file. Each is kept under its own subject:
        # the attestation check finds a CA by the issuer of the key.
        # load_pem_x509_certificate() read the first one only, and the
        # whole file was kept under its subject.
        try:
            x_certs = x509.load_pem_x509_certificates(ca_cert)
        except Exception as e:
            msg = _("Failed to load PEM cert: {e}")
            msg = msg.format(e=e)
            return callback.error(msg)
        new_certs = {}
        for x_cert in x_certs:
            subject = x_cert.subject.rfc4514_string()
            if subject in new_certs:
                continue
            if subject in self.fido2_ca_certs:
                msg = _("Cert already added: {subject}")
                msg = msg.format(subject=subject)
                callback.send(msg)
                continue
            cert_pem = x_cert.public_bytes(serialization.Encoding.PEM)
            new_certs[subject] = cert_pem.decode()
        if not new_certs:
            msg = _("Cert already added.")
            return callback.error(msg)

        if len(new_certs) == 1:
            msg = _("Add FIDO2 CA certificate '{subject}' to site '{site_name}'?: ")
            msg = msg.format(subject=list(new_certs)[0], site_name=self.name)
        else:
            for subject in new_certs:
                callback.send(subject)
            msg = _("Add {count} FIDO2 CA certificates to site '{site_name}'?: ")
            msg = msg.format(count=len(new_certs), site_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        # An IncrementalDict: one item at a time, it has no update().
        for subject, cert_pem in new_certs.items():
            self.fido2_ca_certs[subject] = cert_pem
        return self._cache(callback=callback)

    @check_acls(['delete:fido2_ca_cert'])
    @object_lock()
    @audit_log()
    @object_changelog("remove FIDO2 CA certificate {subject}")
    def del_fido2_ca_cert(
        self,
        subject: str,
        force: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        if subject not in self.fido2_ca_certs:
            msg = _("Unknown CA cert: {subject}")
            msg = msg.format(subject=subject)
            return callback.error(msg)

        msg = _("Remove FIDO2 CA certificate '{subject}' from site '{site_name}'?: ")
        msg = msg.format(subject=subject, site_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        self.fido2_ca_certs.pop(subject)
        return self._cache(callback=callback)

    @check_acls(['add:sso_logo'])
    @object_lock()
    @audit_log()
    @object_changelog("add sso logo")
    def add_sso_logo(
        self,
        image_data: str,
        force: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Set the logo the SSO portal of this site shows. """
        from otpme.lib.humanize import units
        msg = _("Add SSO logo to site '{site_name}'?: ")
        msg = msg.format(site_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        # Check if data is base64 and decode.
        if stuff.is_base64(image_data):
            image_data = base64.b64decode(image_data)
        if isinstance(image_data, str):
            image_data = image_data.encode()

        if len(image_data) > SSO_LOGO_MAX_SIZE:
            msg = _("Logo must not be larger than {max_size}.")
            msg = msg.format(max_size=units.int2size(SSO_LOGO_MAX_SIZE))
            return callback.error(msg)

        magic_handler = magic.Magic(mime=True, uncompress=True)
        image_type = magic_handler.from_buffer(image_data)
        if image_type not in SSO_LOGO_TYPES:
            msg = _("Logo must be one of: {types}")
            msg = msg.format(types=", ".join(SSO_LOGO_TYPES))
            return callback.error(msg)

        self.sso_logo = base64.b64encode(image_data).decode()
        self.sso_logo_type = image_type
        return self._cache(callback=callback)

    @check_acls(['delete:sso_logo'])
    @object_lock()
    @audit_log()
    @object_changelog("remove sso logo")
    def del_sso_logo(
        self,
        force: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Remove the logo, so the portal shows the default one again. """
        if not self.sso_logo:
            msg = _("No SSO logo set.")
            return callback.error(msg)

        msg = _("Remove SSO logo of site '{site_name}'?: ")
        msg = msg.format(site_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        self.sso_logo = None
        self.sso_logo_type = None
        return self._cache(callback=callback)

    @check_acls(['dump:sso_logo'])
    @object_lock()
    @audit_log()
    def dump_sso_logo(
        self,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ The logo as base64. """
        if not self.sso_logo:
            msg = _("No SSO logo set.")
            return callback.error(msg)
        return callback.ok(self.sso_logo, return_value=True)

    @check_acls(['view:fido2_ca_cert'])
    @object_lock()
    def get_fido2_ca_certs(
        self,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        subjects = list(self.fido2_ca_certs.keys())
        subjects = "\n".join(subjects)
        return callback.ok(subjects)

    # FIXME: make sure we remove all references before deleting a site
    @check_acls(['delete:object'])
    @object_lock(full_lock=True)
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
        """ Delete site. """
        # We should never delete ourselves ;)
        if config.site == self.name:
            return callback.error(_("Cannot delete own site!"))

        # Get parent object to check ACLs.
        if verify_acls:
            if not self.verify_acl("delete:object"):
                msg = denied_msg(self, "delete:object")
                return callback.error(msg, exception=PermissionDenied)

        if run_policies:
            try:
                self.run_policies("delete", callback=callback, _caller=_caller)
            except Exception as e:
                return callback.error()

        if not self.ask_delete_confirmation(force=force, callback=callback):
            return callback.abort()

        # The sub sites of this site go with it. Nobody else would
        # remove them here: the site that could name them is the one
        # we delete.
        all_sites = backend.search(object_type="site",
                                    attribute="uuid",
                                    value="*",
                                    return_type="instance")
        for sub_site in all_sites:
            if sub_site.sub != self.uuid:
                continue
            msg = _("Deleting sub site: {sub_site}")
            msg = msg.format(sub_site=sub_site.name)
            callback.send(msg)
            if not sub_site.delete(force=True,
                                verify_acls=verify_acls,
                                run_policies=run_policies,
                                add_to_trash=add_to_trash,
                                callback=callback,
                                _caller=_caller):
                msg = _("Failed to delete sub site: {sub_site}")
                msg = msg.format(sub_site=sub_site.name)
                return callback.error(msg)

        # Get all objects of this site.
        result = backend.search(attribute="uuid",
                                value="*",
                                realm=config.realm,
                                site=self.name)
        objects = {}
        for x in result:
            object_id = backend.get_oid(x, instance=True)
            object_type = object_id.object_type
            if object_id.site != self.name:
                continue
            if object_type == "site":
                continue
            if object_type not in objects:
                objects[object_type] = []
            objects[object_type].append(object_id)

        # Delete objects in the correct order.
        for object_type in reversed(config.object_add_order):
            if object_type not in objects:
                continue
            for object_id in objects[object_type]:
                msg = _("Deleting: {object_id}")
                msg = msg.format(object_id=object_id)
                callback.send(msg)
                # The objects of the site go the same way the site
                # itself does: without add_to_trash nothing of it is
                # kept, or a site deleted past the trash would still
                # leave everything it contained in there.
                if add_to_trash:
                    if config.auth_token:
                        deleted_by = _("token:{token_path}")
                        deleted_by = deleted_by.format(token_path=config.auth_token.rel_path)
                    else:
                        deleted_by = "API"
                    trash.add(object_id, deleted_by)
                backend.delete_object(object_id, cluster=True)

        # Delete object using parent class.
        return super().delete(verbose_level=verbose_level,
                            force=force,
                            add_to_trash=add_to_trash,
                            callback=callback)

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
        # The two lists of the site that hold UUIDs of other objects. A
        # site that is deleted stays in trusted_sites and a host that is
        # deleted stays in sso_hosts; del_trust() and remove_sso_host()
        # take a UUID for those, but one has to know there is one.
        extra_ref_lists = [
                ('trusted_sites', 'site', None),
                ('sso_hosts', 'host', None),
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
        """ Recurse into the site's top level units. """
        all_units = backend.search(attribute="uuid",
                                    object_type="unit",
                                    value="*",
                                    return_type="instance",
                                    realm=config.realm,
                                    site=self.name)
        for unit in all_units:
            # Skip all non top level units.
            if unit and unit.unit:
                continue
            if verbose_level > 1:
                callback.send(_("Processing {oid}").format(oid=unit.oid))
            unit.remove_orphans(force=force, verbose_level=verbose_level,
                                recursive=recursive, report_nothing=False,
                                callback=callback)

    def show_config(self, callback: JobCallback=default_callback, **kwargs):
        """ Show site config. """
        if not self.verify_acl("view_public:object"):
            msg = denied_msg(self, "view_public:object")
            return callback.error(msg, exception=PermissionDenied)

        admin_token = ""
        if self.admin_token_uuid:
            if self.verify_acl("view:admin_token"):
                token = backend.get_object(object_type="token",
                                    uuid=self.admin_token_uuid)
                if token:
                    admin_token = token.rel_path

        admin_role = ""
        if self.admin_role_uuid:
            if self.verify_acl("view:admin_role"):
                role = backend.get_object(object_type="role",
                                    uuid=self.admin_role_uuid)
                if role:
                    admin_role = role.rel_path

        user_role = ""
        if self.user_role_uuid:
            if self.verify_acl("view:user_role"):
                role = backend.get_object(object_type="role",
                                    uuid=self.user_role_uuid)
                if role:
                    user_role = role.rel_path

        site_ca = ""
        if self.ca:
            if self.verify_acl("view:ca"):
                ca = backend.get_object(object_type="ca", uuid=self.ca)
                if ca:
                    site_ca = ca.rel_path

        # The keys and secrets below are asked for as view_all: plain
        # view must not show them, see otpme_acl.check_acl().
        cluster_key = ""
        if self.verify_acl("view_all:cluster_key") \
        or self.verify_acl("edit:cluster_key"):
            cluster_key = self.cluster_key

        lines = []

        auth_enabled = "-"
        if self.verify_acl("view:auth") \
        or self.verify_acl("enable:auth") \
        or self.verify_acl("disable:auth"):
            if self.auth_enabled:
                auth_enabled = True
            else:
                auth_enabled = False

        lines.append(f'AUTH_ENABLED="{auth_enabled}"')

        sync_enabled = "-"
        if self.verify_acl("view:sync") \
        or self.verify_acl("enable:sync") \
        or self.verify_acl("disable:sync"):
            if self.sync_enabled:
                sync_enabled = True
            else:
                sync_enabled = False

        lines.append(f'SYNC_ENABLED="{sync_enabled}"')

        # view:oidc was listed, and nothing showed the status it is for.
        oidc_enabled = "-"
        if self.verify_acl("view:oidc") \
        or self.verify_acl("enable:oidc") \
        or self.verify_acl("disable:oidc"):
            if self.oidc_enabled:
                oidc_enabled = True
            else:
                oidc_enabled = False

        lines.append(f'OIDC_ENABLED="{oidc_enabled}"')

        # Shown to whoever sees the site, as in the table of "show".
        lines.append(f'OTPME_VERSION="{self.otpme_version or ""}"')
        upgrade_level = get_upgrade_level_string(self.upgrade_level)
        lines.append(f'UPGRADE_LEVEL="{upgrade_level}"')

        trusted_sites = []
        if self.verify_acl("view:trusts") \
        or self.verify_acl("add:trust") \
        or self.verify_acl("delete:trust"):
            for x in self.trusted_sites:
                s = backend.get_object(object_type="site", uuid=x)
                if s:
                    trusted_sites.append(s.name)
                else:
                    trusted_sites.append(x)
        lines.append(f'TRUSTED_SITES="{",".join(trusted_sites)}"')

        if self.verify_acl("view:address") \
        or self.verify_acl("edit:address"):
            lines.append(f'ADDRESS="{self.address}"')
        else:
            lines.append('ADDRESS=""')

        if self.verify_acl("view:auth_fqdn") \
        or self.verify_acl("edit:auth_fqdn"):
            lines.append(f'AUTH_FQDN="{self.auth_fqdn}"')
        else:
            lines.append('AUTH_FQDN=""')

        if self.verify_acl("view:mgmt_fqdn") \
        or self.verify_acl("edit:mgmt_fqdn"):
            lines.append(f'MGMT_FQDN="{self.mgmt_fqdn}"')
        else:
            lines.append('MGMT_FQDN=""')

        if self.verify_acl("view:sso_fqdn") \
        or self.verify_acl("edit:sso_fqdn"):
            lines.append(f'SSO_FQDN="{self.sso_fqdn}"')
        else:
            lines.append('SSO_FQDN=""')

        if self.verify_acl("view:rest_fqdn") \
        or self.verify_acl("edit:rest_fqdn"):
            lines.append(f'REST_FQDN="{self.rest_fqdn}"')
        else:
            lines.append('REST_FQDN=""')

        if self.verify_acl("view_all:sso_secret") \
        or self.verify_acl("edit:sso_secret"):
            lines.append(f'SSO_SECRET="{self.sso_secret}"')
        else:
            lines.append('SSO_SECRET=""')

        if self.verify_acl("view_all:sso_csrf_secret") \
        or self.verify_acl("edit:sso_csrf_secret"):
            lines.append(f'SSO_CSRF_SECRET="{self.sso_csrf_secret}"')
        else:
            lines.append('SSO_CSRF_SECRET=""')

        if self.verify_acl("view_all:oidc_pairwise_secret") \
        or self.verify_acl("edit:oidc_pairwise_secret"):
            pw_secret = self.oidc_pairwise_secret or ""
            lines.append(f'OIDC_PAIRWISE_SECRET="{pw_secret}"')
        else:
            lines.append('OIDC_PAIRWISE_SECRET=""')

        if self.verify_acl("view_all:tiqr_secret") \
        or self.verify_acl("edit:tiqr_secret"):
            tiqr_secret = self.tiqr_secret or ""
            lines.append(f'TIQR_SECRET="{tiqr_secret}"')
        else:
            lines.append('TIQR_SECRET=""')

        if self.verify_acl("view:mgmt_cert"):
            lines.append(f'MGMT_CERT="{self.mgmt_cert}"')
        else:
            lines.append('MGMT_CERT=""')

        if self.verify_acl("view_all:mgmt_key"):
            lines.append(f'MGMT_KEY="{self.mgmt_key}"')
        else:
            lines.append('MGMT_KEY=""')

        if self.verify_acl("view:rest_cert"):
            lines.append(f'REST_CERT="{self.rest_cert}"')
        else:
            lines.append('REST_CERT=""')

        if self.verify_acl("view_all:rest_key"):
            lines.append(f'REST_KEY="{self.rest_key}"')
        else:
            lines.append('REST_KEY=""')

        if self.verify_acl("view:sso_cert"):
            lines.append(f'SSO_CERT="{self.sso_cert}"')
        else:
            lines.append('SSO_CERT=""')

        if self.verify_acl("view_all:sso_key"):
            lines.append(f'SSO_KEY="{self.sso_key}"')
        else:
            lines.append('SSO_KEY=""')

        if self.verify_acl("view:radius_cert"):
            lines.append(f'RADIUS_CERT="{self.radius_cert}"')
        else:
            lines.append('RADIUS_CERT=""')

        if self.verify_acl("view_all:radius_key"):
            lines.append(f'RADIUS_KEY="{self.radius_key}"')
        else:
            lines.append('RADIUS_KEY=""')

        if self.verify_acl("view:radius_ca_cert"):
            lines.append(f'RADIUS_CA_CERT="{self.radius_ca_cert}"')
        else:
            lines.append('RADIUS_CA_CERT=""')

        lines.append(f'CA="{site_ca}"')
        lines.append(f'ADMIN_ROLE="{admin_role}"')
        lines.append(f'USER_ROLE="{user_role}"')
        lines.append(f'ADMIN_TOKEN="{admin_token}"')

        lines.append(f'CLUSTER_KEY="{cluster_key}"')

        sso_hosts = []
        # The SSO hosts, so the ACLs of the SSO hosts. This asked for
        # the ones of the trusted sites, which is the block above: who
        # was given view:sso_hosts saw nothing here, and who was given
        # view:trusts saw something they were not given.
        if self.verify_acl("view:sso_hosts") \
        or self.verify_acl("add:sso_host") \
        or self.verify_acl("remove:sso_host"):
            for x in self.sso_hosts:
                s = backend.get_object(object_type="host", uuid=x)
                if s:
                    sso_hosts.append(s.name)
                else:
                    sso_hosts.append(x)
        lines.append(f'SSO_HOSTS="{",".join(sso_hosts)}"')


        return OTPmeObject.show_config(self,
                                    config_lines=lines,
                                    callback=callback,
                                    **kwargs)

    def show(self, **kwargs):
        """ Show site details """
        #if not self.verify_acl("view_public:object"):
        #    msg = ("Permission denied.")
        #    return callback.error(msg, exception=PermissionDenied)
        return self.show_config(**kwargs)

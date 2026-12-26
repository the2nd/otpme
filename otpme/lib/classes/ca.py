# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import time
import datetime
from typing import List
from typing import Union

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import oid
from otpme.lib import cli
from otpme.lib import config
from otpme.lib import backend
from otpme.lib.pki import utils
from otpme.lib.audit import audit_log
from otpme.lib.changelog import object_changelog
from otpme.lib.locking import object_lock
from otpme.lib.otpme_acl import check_acls
from otpme.lib.otpme_acl import denied_msg
from otpme.lib.job.callback import JobCallback
from otpme.lib.typing import match_class_typing
from otpme.lib.classes.otpme_object import OTPmeObject
from otpme.lib.protocols.utils import register_commands
from otpme.lib.classes.otpme_object import run_pre_post_add_policies
from otpme.lib.classes.otpme_object import name_len_setter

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

read_acls = []

write_acls = [
        "create_cert",
        "create_ca_cert",
        "create_server_cert",
        "create_client_cert",
        "create_node_cert",
        "create_host_cert",
        "update_crl",
        "renew",
        "revoke",
        ]

read_value_acls = {
                    "view"      : [
                                    "country",
                                    "state",
                                    "locality",
                                    "organization",
                                    "ou",
                                    "email",
                                    "cert",
                                    "key",
                                    "crl",
                                ],
        }

write_value_acls = {
                    "renew"     : [ "cert" ],
                    "revoke"    : [ "cert" ],
                    "edit"      : [
                                # One list entry and not two: the comma
                                # was missing, so this read
                                # "edit:configcrl_validity" and
                                # set_crl_validity(), which asks for
                                # "edit:crl_validity", could be run by
                                # nobody but an admin. "config" itself
                                # is asked for nowhere ("set:config" is
                                # the one every object has), so it goes.
                                "crl_validity",
                                ],
        }

default_acls = []

recursive_default_acls = []

# No add, del, enable, disable and auto_disable: a realm has its CA and a
# site its CA, made with them (Ca.add() from Site/Realm), and no other.
# OTPme trusts only those (Realm.update_ca_data()), so a CA added beside
# them issued certificates nothing accepts. And a base CA is not to be
# deleted or switched off.
commands = {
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
    'show'   : {
            'default'    : {
                'missing'    : {
                    'method'            : cli.show_getter("ca"),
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
                                        'site',
                                        ],
                    'job_type'          : 'thread',
                    },
                'exists'    : {
                    'method'            : 'show',
                    'args'              : ['realm'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'list'   : {
            'default'    : {
                'missing'    : {
                    'method'            : cli.list_getter("ca"),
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
                    'method'            : cli.list_getter("ca"),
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
    'create_client_cert'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'create_client_cert',
                    'args'              : [
                                        'cn',
                                        ],
                    'oargs'              : [
                                        'valid',
                                        'key_len',
                                        'cert_req',
                                        'key',
                                        'organization',
                                        'country',
                                        'state',
                                        'ou',
                                        'locality',
                                        'email',
                                        ],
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
                    'args'              : ['passphrase'],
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
    'dump_crl'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_crl',
                    'job_type'          : 'process',
                    },
                },
            },
    'crl_validity'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'set_crl_validity',
                    'args'              : ['crl_validity'],
                    'job_type'          : 'process',
                    },
                },
            },
    'update_crl'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'update_crl',
                    'job_type'          : 'process',
                    },
                },
            },
    'revoke'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'revoke_client_cert',
                    'args'              : ['cert'],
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
    return _get_acls(read_acls, write_acls, **kwargs)

def get_value_acls(split=False, **kwargs):
    result = _get_value_acls(read_value_acls, write_value_acls, split=split, **kwargs)
    config_params = config.get_config_parameters("ca")
    if split:
        read_acls = result[0]['view']
        set_acls = result[1]['set']
    else:
        read_acls = result['view']
        set_acls = result['set']
    for x in config_params:
        acl = f"config:{x}"
        read_acls.append(acl)
        set_acls.append(acl)
    return result

def get_default_acls(**kwargs):
    acls = _get_default_acls(default_acls, **kwargs)
    acls += config.get_default_acls("ca")
    return acls

def get_recursive_default_acls(**kwargs):
    acls = _get_recursive_default_acls(recursive_default_acls, **kwargs)
    acls += config.get_recursive_default_acls("ca")
    return acls

VALID_CERT_KEY_LENS = [
                        2048,
                        3072,
                        4096,
                        8192,
                    ]
# FIXME: we need to consider which types we need to support.
VALID_SIGN_ALGOS = [
                        #'md2',
                        #'md5',
                        #'sha',
                        #'sha1',
                        #'sha224',
                        'sha256',
                        'sha384',
                        'sha512',
                        #'dss',
                        #'dss1',
                        #'mdc2',
                        #'ripemd160',
                    ]

DEFAULT_UNIT = "cas"

REGISTER_BEFORE = []
REGISTER_AFTER = [
                "otpme.lib.classes.unit",
                ]

# Days a CRL is valid at least, see Ca.set_crl_validity().
MIN_CRL_VALIDITY = 2

def is_client_cert(cert):
    """ Whether <cert> is a client certificate as create_client_cert()
    makes them: for client authentication and nothing else, and no CA.
    A host or node certificate is for the server side too, a site or
    server certificate for the server side alone. """
    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID
    if isinstance(cert, str):
        cert = cert.encode()
    _cert = x509.load_pem_x509_certificate(cert)
    try:
        constraints = _cert.extensions.get_extension_for_class(x509.BasicConstraints)
    except x509.ExtensionNotFound:
        constraints = None
    if constraints and constraints.value.ca:
        return False
    try:
        ext_key_usage = _cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    except x509.ExtensionNotFound:
        return False
    return list(ext_key_usage.value) == [ExtendedKeyUsageOID.CLIENT_AUTH]

def register():
    register_oid()
    config.register_config_parameter(name="max_ca_name_len",
                                    ctype=int,
                                    default_value=64,
                                    setter=name_len_setter,
                                    object_types=['site', 'unit'])
    register_hooks()
    register_config()
    register_backend()
    register_object_unit()
    register_sync_settings()
    register_commands("ca", commands)
    config.register_recursive_default_acl("site", "+ca")
    config.register_default_acl("unit", "+ca")
    config.register_recursive_default_acl("unit", "+ca")

def register_object_unit():
    """ Register default unit for this object type. """
    config.register_default_unit("ca", DEFAULT_UNIT)
    config.register_base_object("unit", DEFAULT_UNIT, early=True)

def register_config():
    """ Registger config stuff. """
    # The subject fields of the certificates this CA issues. Shown by
    # the management interface, searched by nothing else.
    ca_sync = ["node:untrusted"]
    ca_types = ["ca"]
    config.register_index_attribute("country", sync=ca_sync,
                                    object_types=ca_types)
    config.register_index_attribute("email", sync=ca_sync,
                                    object_types=ca_types)
    config.register_index_attribute("locality", sync=ca_sync,
                                    object_types=ca_types)
    config.register_index_attribute("organization", sync=ca_sync,
                                    object_types=ca_types)
    config.register_index_attribute("ou", sync=ca_sync,
                                    object_types=ca_types)
    config.register_index_attribute("state", sync=ca_sync,
                                    object_types=ca_types)
    # Object types our config parameters are valid for.
    object_types = [
                        'site',
                        'unit',
                        'ca',
                    ]
    # Length for certificate keys.
    def key_len_setter(key_len, **kwargs):
        # The same list the parameter is registered with below, so a
        # value that is accepted here also passes that check.
        valid_key_lens = VALID_CERT_KEY_LENS
        if key_len not in valid_key_lens:
            msg = _("Invalid key len.")
            raise ValueError(msg)
        return key_len
    # 4096 as the default_*_key_len the certificates took before.
    config.register_config_parameter(name="cert_key_len",
                                    ctype=int,
                                    default_value=4096,
                                    setter=key_len_setter,
                                    valid_values=VALID_CERT_KEY_LENS,
                                    object_types=object_types)
    # Sign algorithm for certificates.
    def sign_algo_setter(sign_algo, **kwargs):
        # What pki.utils.SIGN_ALGOS can sign with.
        valid_sign_algos = VALID_SIGN_ALGOS
        if sign_algo not in valid_sign_algos:
            msg = _("Invalid sign algo.")
            raise ValueError(msg)
        return sign_algo
    config.register_config_parameter(name="cert_sign_algo",
                                    ctype=str,
                                    default_value="sha256",
                                    setter=sign_algo_setter,
                                    valid_values=VALID_SIGN_ALGOS,
                                    object_types=object_types)
    # Sign algorithm for CRLs.
    config.register_config_parameter(name="crl_sign_algo",
                                    ctype=str,
                                    default_value="sha256",
                                    setter=sign_algo_setter,
                                    valid_values=VALID_SIGN_ALGOS,
                                    object_types=object_types)
    # Default certificate settings.
    config.register_config_var("default_ca_validity", int, 5475)
    config.register_config_var("default_ca_key_len", int, 4096)
    config.register_config_var("default_node_validity", int, 5475)
    config.register_config_var("default_node_key_len", int, 4096)
    config.register_config_var("default_host_validity", int, 5475)
    config.register_config_var("default_host_key_len", int, 4096)
    # A client certificate is for a host outside of OTPme (backupd), so
    # it should not outlive its use by much; --valid gives more.
    config.register_config_var("default_client_validity", int, 365)
    config.register_config_var("default_server_validity", int, 5475)
    # The key of a client or server certificate (and of a host or node
    # certificate made without a CSR) is cert_key_len of the CA.

def register_oid():
    full_oid_schema = [ 'realm', 'site', 'unit', 'name' ]
    read_oid_schema = [ 'realm', 'site', 'name' ]
    # OID regex stuff.
    unit_path_re = oid.object_regex['unit']['path']
    realm_name_re = oid.object_regex['realm']['name']
    site_name_re = oid.object_regex['site']['name']
    unit_name_re = oid.object_regex['unit']['name']
    ca_name_re = '([0-9A-Za-z]([0-9A-Za-z_.-]*[0-9A-Za-z]){0,})'
    ca_path_re = f'{unit_path_re}[/]{ca_name_re}'
    # An OID is not a path, see accessgroup.py: no leading slash, and
    # the unit part is optional because the read OID has none.
    #ca_oid_re = f'ca|{ca_path_re}'
    ca_oid_re = (f'ca[|]{realm_name_re}[/]{site_name_re}'
                f'([/]{unit_name_re})*[/]{ca_name_re}')
    oid.register_oid_schema(object_type="ca",
                            full_schema=full_oid_schema,
                            read_schema=read_oid_schema,
                            name_regex=ca_name_re,
                            path_regex=ca_path_re,
                            oid_regex=ca_oid_re)
    rel_path_getter = lambda x: x[2:]
    oid.register_rel_path_getter(object_type="ca",
                                getter=rel_path_getter)
def register_hooks():
    config.register_auth_on_action_hook("ca", "create_cert")
    config.register_auth_on_action_hook("ca", "create_ca_cert")
    config.register_auth_on_action_hook("ca", "create_server_cert")
    config.register_auth_on_action_hook("ca", "create_client_cert")
    config.register_auth_on_action_hook("ca", "update_crl")
    config.register_auth_on_action_hook("ca", "set_crl")
    config.register_auth_on_action_hook("ca", "revoke_cert")
    config.register_auth_on_action_hook("ca", "set_config_parameter")

def register_backend():
    """ Register object for the file backend. """
    ca_dir_extension = "ca"
    def path_getter(ca_oid, ca_uuid):
        return backend.config_path_getter(ca_oid, ca_dir_extension)
    def index_rebuild(objects):
        after = [
                'realm',
                'site',
                'unit',
                'group',
                ]
        return backend.rebuild_object_index("ca", objects, after)
    # Register object to config.
    config.register_object_type(object_type="ca",
                            version=2,
                            tree_object=True,
                            add_after=["unit"],
                            sync_after=["unit"],
                            uniq_name=True,
                            object_cache=1024,
                            cache_region="tree_object",
                            backup_attributes=['realm', 'site', 'name'])
    # Register object to backend.
    class_getter = lambda: Ca
    backend.register_object_type(object_type="ca",
                                dir_name_extension=ca_dir_extension,
                                class_getter=class_getter,
                                index_rebuild_func=index_rebuild,
                                path_getter=path_getter)

def register_sync_settings():
    """ Register sync settings. """
    config.register_object_sync(host_type="node", object_type="ca")
    config.register_object_sync(host_type="host", object_type="ca")

@match_class_typing
class Ca(OTPmeObject):
    """ Creates CA object """
    commands = commands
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
        # Set our type (used in parent class)
        self.type = "ca"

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

        # SSL cert defaults
        self.country = None
        self.state = None
        self.locality = None
        self.organization = None
        self.ou = None
        self.email = None

        # CAs should not inherit ACLs by default.
        self.acl_inheritance_enabled = False
        self.crl = None
        self.crl_validity = 3650
        self.last_crl_update = 0.0
        # Objects we can handle certificates for.
        self.supported_objects = [ 'node', 'host' ]

        self._sync_fields = {
                    'node'  : {
                        'untrusted'  : [
                            "EXTENSIONS",
                            "OBJECT_CLASSES",
                            "EXTENSION_ATTRIBUTES",
                            "CERT",
                            "CRL",
                            ],
                        },
                    'host'  : {
                        # No untrusted list: a host is always of our
                        # own site, see get_sync_audience().
                        'trusted'  : [
                            "EXTENSIONS",
                            "OBJECT_CLASSES",
                            # Only the LDIF is built from them, and a
                            # host has no LDIF, see _base_sync_fields.
                            #"EXTENSION_ATTRIBUTES",
                            "CERT",
                            "CRL",
                            ],
                        },
                    }

    def upgrade_to_2(self, object_config):
        """ Version 2: the info has purposes, see upgrade_info_config(). """
        self.upgrade_info_config(object_config)

    def downgrade_to_1(self, object_config):
        """ A peer of version 1 knows no purposes of the info. """
        self.downgrade_info_config(object_config)

    def _get_object_config(self):
        """ Get object config dict. """
        object_config = {
            'CRL'                       : {
                                            'var_name'  : 'crl',
                                            'type'      : str,
                                            'required'  : False,
                                            'encoding'  : 'BASE64',
                                        },

            'REVOKED_CERTS'             : {
                                            'var_name'  : 'revoked_certs',
                                            'type'      : dict,
                                            'required'  : False,
                                        },

            'COUNTRY'                   : {
                                            'var_name'  : 'country',
                                            'type'      : str,
                                            'required'  : False,
                                        },

            'STATE'                     : {
                                            'var_name'  : 'state',
                                            'type'      : str,
                                            'required'  : False,
                                        },

            'LOCALITY'                  : {
                                            'var_name'  : 'locality',
                                            'type'      : str,
                                            'required'  : False,
                                        },

            'ORGANIZATION'              : {
                                            'var_name'  : 'organization',
                                            'type'      : str,
                                            'required'  : False,
                                        },

            'OU'                        : {
                                            'var_name'  : 'ou',
                                            'type'      : str,
                                            'required'  : False,
                                        },

            'EMAIL'                     : {
                                            'var_name'  : 'email',
                                            'type'      : str,
                                            'required'  : False,
                                        },
            'CRL_VALIDITY'              : {
                                            'var_name'  : 'crl_validity',
                                            'type'      : int,
                                            'required'  : False,
                                        },
            'LAST_CRL_UPDATE'           : {
                                            'var_name'  : 'last_crl_update',
                                            'type'      : float,
                                            'required'  : False,
                                        },
            }

        return object_config

    def set_variables(self):
        """ Set instance variables. """
        # Set OID.
        self.set_oid()

    def _set_name(self, name: str):
        """ Set object name. """
        # Make sure name is a string.
        name = str(name)
        # Only base CAs must have uppercase names.
        base_cas = config.get_base_objects("ca")
        if name.upper() in base_cas:
            self.name = name.upper()
        else:
            self.name = name.lower()

    @check_acls(['edit:crl_validity'])
    @object_lock()
    @audit_log()
    @object_changelog("set CRL validity to {crl_validity}")
    def set_crl_validity(
        self,
        crl_validity: int,
        force: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        try:
            crl_validity = int(crl_validity)
        except Exception:
            msg = _("CRL validity must be a number of days.")
            return callback.error(msg)
        # The master node signs the CRL anew once a day (hostd), so it
        # must be valid for longer: a CRL past its next update is
        # refused by every check, and nothing could connect.
        if crl_validity < MIN_CRL_VALIDITY:
            msg = _("CRL validity must be at least {days} days.")
            msg = msg.format(days=MIN_CRL_VALIDITY)
            return callback.error(msg)

        msg = _("Set CRL validity of CA '{ca_name}' to '{crl_validity}'?: ")
        msg = msg.format(ca_name=self.name, crl_validity=crl_validity)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        self.crl_validity = crl_validity
        # Signed anew at once, not with the next daily run.
        if not self.update_crl(force=True,
                            verify_acls=False,
                            callback=callback):
            return callback.error()
        return self._cache(callback=callback)

    @check_acls(['create_cert'])
    @object_lock(full_lock=True)
    @audit_log()
    @object_changelog("create certificate {cn}")
    def create_cert(
        self,
        cn: str,
        valid: int,
        self_signed: bool,
        basic_constraints: Union[List,None]=None,
        key_usage: Union[List,None]=None,
        ext_key_usage: Union[List,None]=None,
        cn_alt: Union[List,None]=None,
        key: Union[str,None]=None,
        cert_req: Union[str,None]=None,
        organization: Union[str,None]=None,
        country: Union[str,None]=None,
        state: Union[str,None]=None,
        locality: Union[str,None]=None,
        ou: Union[str,None]=None,
        email: Union[str,None]=None,
        key_len: Union[int,None]=None,
        sign_algo: Union[str,None]=None,
        timezone: Union[str,None]=None,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Create cert for the given common name. """
        if run_policies:
            try:
                self.run_policies("create_cert",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        if key_len is None:
            key_len = self.get_config_parameter("cert_key_len")

        if sign_algo is None:
            sign_algo = self.get_config_parameter("cert_sign_algo")

        # Create serial number.
        sn = self.gen_serial()

        # Set default values.
        if country is None:
            country = self.country
        if state is None:
            state = self.state
        if locality is None:
            locality = self.locality
        if organization is None:
            organization = self.organization
        if ou is None:
            ou = self.ou
        if email is None:
            email = self.email
        if timezone is None:
            timezone = config.timezone

        try:
            cert, \
            key = utils.create_certificate(cn=cn,
                                        sn=sn,
                                        key=key,
                                        key_len=key_len,
                                        sign_algo=sign_algo,
                                        ext_key_usage=ext_key_usage,
                                        timezone=timezone,
                                        cert_req=cert_req,
                                        key_usage=key_usage,
                                        basic_constraints=basic_constraints,
                                        ca_cert=self.cert, ca_key=self.key,
                                        self_signed=self_signed, country=country,
                                        state=state, locality=locality, ou=ou,
                                        organization=organization,
                                        email=email, valid=valid,
                                        cn_alt=cn_alt)
        except Exception as e:
            config.raise_exception()
            msg = _("Failed to create certificate: {e}")
            msg = msg.format(e=e)
            return callback.error(msg)

        return cert, key

    @check_acls(['create_ca_cert'])
    @object_lock(full_lock=True)
    @audit_log()
    @object_changelog("create CA certificate {cn}")
    def create_ca_cert(
        self,
        cn: str,
        self_signed: bool=False,
        key: Union[str,None]=None,
        key_len: Union[int,None]=None,
        cert_req: Union[str,None]=None,
        country: Union[str,None]=None,
        state: Union[str,None]=None,
        locality: Union[str,None]=None,
        organization: Union[str,None]=None,
        ou: Union[str,None]=None,
        email: Union[str,None]=None,
        valid=None,
        run_policies: bool=True,
        verbose_level: int=0,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Create CA cert for given common name. """
        if key_len is None:
            key_len = config.default_ca_key_len
        if valid is None:
            valid = config.default_ca_validity
        if run_policies:
            try:
                self.run_policies("create_ca_cert",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        # CA nsCertType should not be "critical" because not every client knows
        # all cert types.
        ext_key_usage = []

        # CA keyUsage should be "critical" as we dont want a CA cert to be used
        # for server or client authentication.
        key_usage = []
        key_usage.append("critical")
        key_usage.append("crl_sign")
        key_usage.append("key_cert_sign")

        # CA basicConstraints should also not be "critical".
        basic_constraints = []
        basic_constraints.append("CA:TRUE")

        # Create CA cert.
        if verbose_level > 0:
            msg = _("Generating CA certificate ({key_len} bits).")
            msg = msg.format(key_len=key_len)
            callback.send(msg)

        cert, \
        key = self.create_cert(cn=cn, valid=valid,
                            self_signed=self_signed, ext_key_usage=ext_key_usage,
                            key=key, key_len=key_len, key_usage=key_usage,
                            basic_constraints=basic_constraints, ou=ou,
                            cert_req=cert_req, organization=organization,
                            country=country, state=state, locality=locality,
                            email=email, callback=callback,
                            verify_acls=False)
        return cert, key

    @check_acls(['create_server_cert'])
    @object_lock(full_lock=True)
    @audit_log()
    @object_changelog("create server certificate {cn}")
    def create_server_cert(
        self,
        cn: str,
        cert_req: Union[str,None]=None,
        key: Union[str,None]=None,
        organization: Union[str,None]=None,
        country: Union[str,None]=None,
        state: Union[str,None]=None,
        valid: Union[int,None]=None,
        ou: Union[str,None]=None,
        key_len: Union[int,None]=None,
        locality: Union[str,None]=None,
        email: Union[str,None]=None,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Create server cert for given common name. """
        # Without a key_len create_cert() takes cert_key_len.
        if valid is None:
            valid = config.default_server_validity
        if run_policies:
            try:
                self.run_policies("create_server_cert",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        # Set server nsCertType
        ext_key_usage = []
        ext_key_usage.append("critical")
        ext_key_usage.append("SERVER_AUTH")

        # Server keyUsage should be "critical" as we dont want a server cert
        # to be used for certificate signing etc.
        key_usage = []
        key_usage.append("critical")
        key_usage.append("digital_signature")
        key_usage.append("key_encipherment")
        key_usage.append("data_encipherment")

        # Set basicConstraints for non-CA certs should also be "critical" and
        # contain "CA:FALSE" to indicate this is not a CA certificate.
        basic_constraints = []
        basic_constraints.append("critical")
        basic_constraints.append("CA:FALSE")

        # Create cert and key
        cert, \
        key = self.create_cert(cn=cn, cn_alt=[cn], valid=valid,
                            self_signed=False, ext_key_usage=ext_key_usage,
                            key=key, key_len=key_len, key_usage=key_usage,
                            basic_constraints=basic_constraints, ou=ou,
                            cert_req=cert_req, organization=organization,
                            country=country, state=state, locality=locality,
                            email=email, callback=callback,
                            verify_acls=False)
        return cert, key

    @check_acls(['create_client_cert'])
    @object_lock(full_lock=True)
    @audit_log()
    @object_changelog("create client certificate {cn}")
    def create_client_cert(
        self,
        cn: str,
        valid: Union[int,None]=None,
        key_len: Union[int,None]=None,
        cert_req: Union[str,None]=None,
        key: Union[str,None]=None,
        organization: Union[str,None]=None,
        country: Union[str,None]=None,
        state: Union[str,None]=None,
        ou: Union[str,None]=None,
        locality: Union[str,None]=None,
        email: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Create client cert for given common name. """
        # Without a key_len create_cert() takes cert_key_len.
        if valid is None:
            valid = config.default_client_validity

        msg = _("Create client certificate '{cn}' with CA '{ca_name}'?: ")
        msg = msg.format(cn=cn, ca_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("create_client_cert",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        # Client nsCertType should be critical as we verify this in
        # our daemons.
        ext_key_usage = []
        ext_key_usage.append("critical")
        ext_key_usage.append("CLIENT_AUTH")

        # Client keyUsage should be "critical" as we dont want a client
        # cert to be used for certificate signing etc.
        key_usage = []
        key_usage.append("critical")
        key_usage.append("digital_signature")
        key_usage.append("key_encipherment")
        key_usage.append("data_encipherment")

        # Set basicConstraints for non-CA certs should also be "critical"
        # and contain "CA:FALSE" to indicate this is not a CA certificate.
        basic_constraints = []
        basic_constraints.append("critical")
        basic_constraints.append("CA:FALSE")

        # Create cert and key
        cert, \
        key = self.create_cert(cn=cn, valid=valid,
                            self_signed=False, ext_key_usage=ext_key_usage,
                            key=key, key_len=key_len, key_usage=key_usage,
                            basic_constraints=basic_constraints, ou=ou,
                            cert_req=cert_req, organization=organization,
                            country=country, state=state, locality=locality,
                            email=email, callback=callback,
                            verify_acls=False)
        if _caller == "RAPI":
            return callback.ok((cert, key))
        return cert, key

    @object_lock(full_lock=True)
    def create_host_cert(
        self,
        cn: str,
        host_type: str="host",
        country: Union[str,None]=None,
        state: Union[str,None]=None,
        locality: Union[str,None]=None,
        organization: Union[str,None]=None,
        ou: Union[str,None]=None,
        email: Union[str,None]=None,
        self_signed: bool=False,
        ca_cert: Union[str,None]=None,
        ca_key: Union[str,None]=None,
        key: Union[str,None]=None,
        key_len: Union[int,None]=None,
        cert_req: Union[str,None]=None,
        valid: Union[int,None]=None,
        verify_acls: bool=True,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Create node/host cert for given common name. """
        if verify_acls:
            if host_type == "host":
                acl = "create_host_cert"
            else:
                acl = "create_node_cert"
            if not self.verify_acl(acl):
                msg = denied_msg(self, acl)
                return callback.error(msg, exception=PermissionDenied)

        # Set default values. Without a key_len create_cert() takes
        # cert_key_len; a host or node that sends a CSR has made its key
        # with default_host_key_len or default_node_key_len (join).
        if host_type == "host":
            if not valid:
                valid = config.default_host_validity
        else:
            if not valid:
                valid = config.default_node_validity

        # nsCertType should be critical as we verify this in our daemons.
        ext_key_usage = []
        ext_key_usage.append("critical")
        ext_key_usage.append("SERVER_AUTH")
        ext_key_usage.append("CLIENT_AUTH")

        # keyUsage should be "critical" as we dont want a host cert to be
        # used for certificate signing etc.
        key_usage = []
        key_usage.append("critical")
        key_usage.append("digital_signature")
        key_usage.append("key_encipherment")
        key_usage.append("data_encipherment")

        # Set basicConstraints for non-CA certs should also be "critical" and
        # contain "CA:FALSE" to indicate this is not a CA certificate.
        basic_constraints = []
        basic_constraints.append("critical")
        basic_constraints.append("CA:FALSE")

        # Create cert and key.
        cert, \
        key = self.create_cert(cn=cn, cn_alt=[cn], valid=valid,
                            self_signed=False, ext_key_usage=ext_key_usage,
                            key=key, key_len=key_len, key_usage=key_usage,
                            basic_constraints=basic_constraints, ou=ou,
                            cert_req=cert_req, organization=organization,
                            country=country, state=state, locality=locality,
                            email=email, callback=callback,
                            verify_acls=False)
        return cert, key

    def gen_serial(self):
        """ Generate uniq serial number. """
        # FIXME: how to make serial number uniq?
        sn = int(time.time() * 1000000)
        return sn

    @object_lock(full_lock=True)
    @backend.transaction
    def set_crl(
        self,
        crl: str,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Set site CRL. """
        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("set_crl",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        # Set CRL
        self.crl = crl
        self.last_crl_update = time.time()

        # Save our config before updating realm CA data.
        self._cache(callback=callback)

        # Update realm CA data.
        try:
            self.update_realm_ca_data(callback=callback)
        except Exception as e:
            msg = str(e)
            return callback.error(msg)

        return callback.ok()

    @check_acls(['update_crl'])
    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log()
    @object_changelog("update CRL")
    def update_crl(
        self,
        sign_algo: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        timezone: Union[str,None]=None,
        _caller: str="API",
        callback=default_callback,
        **kwargs,
        ):
        """ Remove outdated revoked certs from CA's CRL. """
        msg = _("Update CRL of CA '{ca_name}'?: ")
        msg = msg.format(ca_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("update_crl",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        # The serials whose certificate has run out: revoke_cert() keeps
        # them until 30 days after that, then they leave the CRL. The CRL
        # was built from itself before and kept every one of them, and
        # gave the others a new revocation date on every run.
        now = time.time()
        drop_serials = set()
        for serial in list(self.revoked_certs):
            if self.revoked_certs[serial] > now:
                continue
            drop_serials.add(serial)
            self.revoked_certs.pop(serial)

        if sign_algo is None:
            sign_algo = self.get_config_parameter("crl_sign_algo")
        if timezone is None:
            timezone = config.timezone

        log_msg = _("Building new CRL.", log=True)[1]
        logger.debug(log_msg)
        try:
            new_crl = utils.rebuild_crl(ca_cert=self.cert,
                                        ca_key=self.key,
                                        ca_crl=self.crl,
                                        drop_serials=drop_serials,
                                        sign_algo=sign_algo,
                                        timezone=timezone,
                                        next_update=self.crl_validity)
        except Exception as e:
            config.raise_exception()
            msg = _("Problem building CRL: {e}")
            msg = msg.format(e=e)
            return callback.error(msg)

        self.set_crl(new_crl, callback=callback)

        return callback.ok()

    def update_realm_ca_data(
        self,
        callback: JobCallback=default_callback,
        ):
        """ Update realm CA data. """
        realm = backend.get_object(uuid=config.realm_uuid,
                                    object_type="realm")
        try:
            realm.update_ca_data(force=True,
                                verify_acls=False,
                                callback=callback)
        except Exception as e:
            config.raise_exception()
            msg = _("Unable to update realm CA data: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

    def get_crl(
        self,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Get CA's CRL as base64 string """
        if not self.crl:
            msg = _("CA does not have a CRL.")
            return callback.error(msg)
        return callback.ok(self.crl)

    @check_acls(['revoke:cert'])
    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log()
    @object_changelog("revoke certificate")
    def revoke_cert(
        self,
        cert: str,
        crl_sign_algo: Union[str,None]=None,
        timezone: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Revoke certificate. """
        msg = _("Revoke certificate with CA '{ca_name}'?: ")
        msg = msg.format(ca_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("revoke_cert",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        if crl_sign_algo is None:
            crl_sign_algo = self.get_config_parameter("crl_sign_algo")
        if timezone is None:
            timezone = config.timezone

        # Make sure the cert was issued by ourselves: signed with our key,
        # not only named so. Only the serial goes on the CRL, so a
        # certificate of one's own with our name and the serial of a
        # node certificate would have revoked that one.
        cert_issuer = utils.get_issuer(cert)
        if cert_issuer != self.path \
        or not utils.is_issued_by(cert, self.cert):
            msg = _("Cert was not issued by this CA: {cert_issuer}")
            msg = msg.format(cert_issuer=cert_issuer)
            return callback.error(msg)

        # Try to revoke certificate.
        try:
            revoke_serial, \
            revoke_until, \
            new_crl = utils.revoke_certificate(ca_cert=self.cert,
                                                ca_key=self.key,
                                                cert=cert,
                                                ca_crl=self.crl,
                                                timezone=timezone,
                                                sign_algo=crl_sign_algo,
                                                next_update=self.crl_validity)
        except CertAlreadyRevoked:
            raise
        except Exception as e:
            config.raise_exception()
            msg = _("Error generating CRL: {e}")
            msg = msg.format(e=e)
            return callback.error(msg)

        if revoke_until > time.time():
            self.revoked_certs[revoke_serial] = revoke_until

        # If certificate was revoked successful update CRL and call
        # Realm().update_ca_data()
        self.crl = new_crl
        self.update_crl(force=True, verify_acls=False, callback=callback)

        # Write our config before updating realm CA data.
        self._cache(callback=callback)

        # Update realm CA data.
        try:
            self.update_realm_ca_data(callback=callback)
        except Exception as e:
            config.raise_exception()
            msg = str(e)
            return callback.error(msg)

        return callback.ok()

    @check_acls(['revoke:cert'])
    def revoke_client_cert(
        self,
        cert: str,
        force: bool=False,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Revoke a client certificate, one create_client_cert() made.

        Only those: the certificate of a host, a node, the site or a CA
        goes with its object (leave, renew_cert), and revoked here it
        would lock that one out.
        """
        try:
            client_cert = is_client_cert(cert)
        except Exception as e:
            msg = _("Not a certificate: {error}")
            msg = msg.format(error=e)
            return callback.error(msg)
        if not client_cert:
            msg = _("Not a client certificate, only those can be revoked here.")
            return callback.error(msg)
        try:
            return self.revoke_cert(cert=cert,
                                    force=force,
                                    run_policies=run_policies,
                                    verify_acls=False,
                                    _caller=_caller,
                                    callback=callback)
        except CertAlreadyRevoked:
            msg = _("Certificate is already revoked.")
            return callback.error(msg)

    # FIXME: implement generic renew that read subject, ext_key_usage etc. from given cert
    #        and renews it!!!
    #def renew(self, uuid, callback=default_callback, **kwargs):
    #    """ Revokes and renews an object certificate """
    #    # Get object.
    #    o = backend.get_object(uuid=uuid, realm=self.realm)

    #    if not o:
    #        return callback.error("Object does not exist: " + uuid)

    #    if not self.verify_acl("renew:" + o.type):
    #        msg = ("Permission denied.")
    #        return callback.error(msg, exception=PermissionDenied)

    #    if not o.cert:
    #        return callback.error("Object does not have a certificate: "
    #                            + o.path)

    #    if not o.type in self.supported_objects:
    #        return callback.error("Unable to handle object type: " + o.type)

    #    # Make sure the cert was issued by ourselves.
    #    cert_issuer = utils.get_issuer(o.cert)
    #    if cert_issuer != self.path:
    #        return callback.error("Cert was not issued by this CA: "
    #                            + cert_issuer)

    #    self.revoke(uuid=o.uuid)
    #    cn = utils.get_cn(o.cert)

    #    # Create new cert.
    #    cert, key = self.create_host_cert(cn=cn, host_type=o.type)

    #    o.cert = cert
    #    o.key = key

    #    callback.send(o.cert)

    #    return o._cache(callback=callback)

    @object_lock(full_lock=True)
    @backend.transaction
    def set_cert(
        self,
        cert: str,
        key: Union[str,None]=None,
        callback: JobCallback=default_callback,
        ):
        """ Set CA cert/key """
        # Set new cert/key.
        self.cert = cert
        self.key = key

        # Set initial CRL if needed.
        if self.key and not self.crl:
            # Generate CRL with one revoked dummy cert.
            callback.disable()
            try:
                cert, key = self.create_host_cert(cn="dummy-cert",
                                                host_type="host",
                                                key_len=1024,
                                                valid=1,
                                                verify_acls=False,
                                                callback=callback)
                self.revoke_cert(cert=cert,
                                force=True,
                                verify_acls=False,
                                callback=callback)
            except Exception as e:
                config.raise_exception()
                msg = _("WARNING: Problem generating initial CRL: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)
            finally:
                callback.enable()

        return self._cache(callback=callback)

    @object_lock(full_lock=True)
    @backend.transaction
    @run_pre_post_add_policies()
    @audit_log(ignore_args=['key'])
    @object_changelog("add")
    def add(
        self,
        cn: Union[str,None]=None,
        country: Union[str,None]=None,
        state: Union[str,None]=None,
        locality: Union[str,None]=None,
        organization: Union[str,None]=None,
        ou: Union[str,None]=None,
        email: Union[str,None]=None,
        cert: Union[str,None]=None,
        key: Union[str,None]=None,
        key_len: Union[int,None]=None,
        no_cert: bool=False,
        valid: Union[int,None]=None,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Add a CA. """
        if key_len is None:
            key_len = config.default_ca_key_len
        if valid is None:
            valid = config.default_ca_validity
        # Run parent class stuff e.g. verify ACLs.
        result = self._prepare_add(callback=callback, **kwargs)
        if result is False:
            return callback.error()

        # Make sure country code is of lenght 2.
        if country:
            if len(str(country)) > 2:
                return callback.error(_("Country code too long."))

        # Set SSL cert fields.
        self.country = country
        self.state = state
        self.locality = locality
        self.organization = organization
        self.ou = ou
        self.email = email
        # Update index.
        self.update_index("country", self.country)
        self.update_index("state", self.state)
        self.update_index("locality", self.locality)
        self.update_index("organization", self.organization)
        self.update_index("ou", self.ou)
        self.update_index("email", self.email)

        self.set_path()

        if not no_cert and not cert and not key:
            if not cn:
                cn = self.path
            # Create self signed CA cert if no cert/key is given.
            cert, \
            key = self.create_ca_cert(cn=cn,
                                    self_signed=True,
                                    key_len=key_len,
                                    valid=valid,
                                    verify_acls=False,
                                    verbose_level=verbose_level,
                                    callback=callback)
        if not no_cert:
            set_status = self.set_cert(cert=cert, key=key, callback=callback)
            if not set_status:
                return callback.error()

        # Add object using parent class
        return OTPmeObject.add(self, verbose_level=verbose_level,
                                callback=callback, **kwargs)

    @object_lock(full_lock=True)
    @backend.transaction
    def delete(
        self,
        force: bool=False,
        run_policies: bool=True,
        add_to_trash: bool=True,
        verify_acls: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Delete CA. """
        if not self.exists():
            return callback.error(_("CA does not exist."))

        # Make sure we do not delete a base CA
        base_cas = config.get_base_objects("ca")
        if self.name in base_cas:
            return callback.error(_("Cannot delete base CA."))

        # Get parent object to check ACLs.
        parent_object = self.get_parent_object()
        if verify_acls:
            if not self.verify_acl("delete:object"):
                del_acl = f"delete:{self.type}"
                if not parent_object.verify_acl(del_acl):
                    msg = denied_msg(self, "delete:object",
                                    others=[(parent_object, del_acl)])
                    return callback.error(msg, exception=PermissionDenied)

        if run_policies:
            try:
                self.run_policies("delete", callback=callback, _caller=_caller)
            except Exception as e:
                return callback.error()

        # xxxxxxxxxxxxxxxxx
        # TODO: revoke CA cert via parent CA!!!!
        if not self.ask_delete_confirmation(force=force, callback=callback):
            return callback.abort()

        # Delete object using parent class.
        return OTPmeObject.delete(self, verbose_level=verbose_level,
                                    force=force,
                                    add_to_trash=add_to_trash,
                                    callback=callback)

    def show_config(
        self,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Show CA config. """
        if not self.verify_acl("view_public:object"):
            msg = denied_msg(self, "view_public:object")
            return callback.error(msg, exception=PermissionDenied)

        lines = []

        country = ""
        if self.verify_acl("view:country") \
        or self.verify_acl("view_public"):
            if self.country:
                country = self.country
        lines.append(f'COUNTRY="{country}"')

        state = ""
        if self.verify_acl("view:state") \
        or self.verify_acl("view_public"):
            if self.state:
                state = self.state
        lines.append(f'STATE="{state}"')

        locality = ""
        if self.verify_acl("view:locality") \
        or self.verify_acl("view_public"):
            if self.locality:
                locality = self.locality
        lines.append(f'LOCALITY="{locality}"')

        organization = ""
        if self.verify_acl("view:organization") \
        or self.verify_acl("view_public"):
            if self.organization:
                organization = self.organization
        lines.append(f'ORGANIZATION="{organization}"')

        ou = ""
        if self.verify_acl("view:ou") \
        or self.verify_acl("view_public"):
            if self.ou:
                ou = self.ou
        lines.append(f'OU="{ou}"')

        email = ""
        if self.verify_acl("view:email") \
        or self.verify_acl("view_public"):
            if self.email:
                email = self.email
        lines.append(f'EMAIL="{email}"')

        crl_validity = ""
        if self.verify_acl("edit:crl_validity"):
            if self.crl_validity:
                crl_validity = self.crl_validity
        lines.append(f'CRL_VALIDITY="{crl_validity}"')

        # Not known for the CA of another site, its copy comes without.
        last_crl_update = ""
        if self.last_crl_update:
            last_crl_update = datetime.datetime.fromtimestamp(self.last_crl_update)
            last_crl_update = last_crl_update.strftime('%d.%m.%Y %H:%M:%S')
        lines.append(f'LAST_CRL_UPDATE="{last_crl_update}"')

        crl = ""
        if self.verify_acl("view:crl") \
        or self.verify_acl("view_public"):
            if self.crl:
                crl = self.crl
        lines.append(f'CRL="{crl}"')

        return OTPmeObject.show_config(self, config_lines=lines, callback=callback)

    def show(self, **kwargs):
        """ Show CA details. """
        #if not self.verify_acl("view_public:object"):
        #    msg = ("Permission denied.")
        #    return callback.error(msg, exception=PermissionDenied)
        return self.show_config(**kwargs)

    def move(self, new_unit, callback=default_callback):
        """ Disable unit change. """
        return callback.error("Cannot change CA unit.")

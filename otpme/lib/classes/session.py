# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import hmac
import time
import hashlib
import secrets
from typing import List
from typing import Union
from datetime import datetime
from datetime import timedelta

try:
    import simdjson as json
except Exception:
    try:
        import ujson as json
    except Exception:
        import json

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import cli
from otpme.lib.otpme_acl import denied_msg
from otpme.lib import srp
from otpme.lib import oid
from otpme.lib import sotp
from otpme.lib import stuff
from otpme.lib import config
from otpme.lib import backend
from otpme.lib import filetools
from otpme.lib import otpme_pass
from otpme.lib import mschap_util
from otpme.lib.audit import emit_audit
from otpme.lib.locking import object_lock
from otpme.lib.job.callback import JobCallback
from otpme.lib.typing import match_class_typing
from otpme.lib.protocols.utils import register_commands
from otpme.lib.classes.object_config import ObjectConfig
from otpme.lib.classes.otpme_object import OTPmeLockObject
from otpme.lib.classes.otpme_object import check_index_attribute

from otpme.lib.exceptions import *

logger = config.logger

default_callback = config.get_callback()

SESSIONS_DIR = f"{config.data_dir}/sessions"

commands = {
    'list'   : {
            'default'    : {
                'missing'    : {
                    'method'            : cli.list_sessions,
                    'oargs'             : [
                                        'show_all',
                                        'search_regex',
                                        ],
                    'job_type'          : None,
                    },
                'exists'    : {
                    'method'            : cli.list_sessions,
                    'oargs'             : [
                                        'show_all',
                                        'search_regex',
                                        ],
                    'job_type'          : None,
                    },
                },
            },
    'show'   : {
            'default'    : {
                'missing'    : {
                    'method'            : cli.show_sessions,
                    'oargs'             : [
                                        'max_len',
                                        'show_all',
                                        'output_fields',
                                        'search_regex',
                                        'reverse_sort',
                                        'header',
                                        'csv',
                                        'csv_sep',
                                        'sort_by'
                                        ],
                    'job_type'          : 'thread',
                    },
                'exists'    : {
                    'method'            : 'show',
                    'job_type'          : 'thread',
                    },
                },
            },
    'export'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'export_config',
                    'job_type'          : 'process',
                    },
                },
            },
    'del'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'delete',
                    'oargs'             : ['recursive'],
                    'job_type'          : 'thread',
                    },
                },
            },
    }

REGISTER_BEFORE = []
REGISTER_AFTER = ["otpme.lib.classes.token"]

def register():
    register_oid()
    #register_config()
    register_backend()
    register_sync_settings()
    register_commands("session", commands)

#def register_config():
#    """ Register config stuff. """
#    #config.register_config_var("rsp_len", int, 65)

def register_oid():
    full_oid_schema = [ 'realm', 'site', 'name' ]
    read_oid_schema = [ 'realm', 'site', 'name' ]
    realm_name_re = oid.object_regex['realm']['name']
    site_name_re = oid.object_regex['site']['name']
    # Our name is the session id the schema above names: user,
    # accessgroup, password type, uuid and hash, joined by ":". The line
    # below described a bare 32 char hash, which no session OID has
    # looked like for a long time -- the unescaped "|" reduced the
    # pattern to "^session" and nobody noticed.
    session_name_re = '([0-9A-Za-z][0-9A-Za-z_.@:-]*)'
    #session_oid_re = r'session|([a-fA-F\d]{32})'
    session_oid_re = (f'session[|]{realm_name_re}[/]{site_name_re}'
                    f'[/]{session_name_re}')
    oid.register_oid_schema(object_type="session",
                            full_schema=full_oid_schema,
                            read_schema=read_oid_schema,
                            oid_regex=session_oid_re)
    rel_path_getter = lambda x: x[2:]
    oid.register_rel_path_getter(object_type="session",
                                getter=rel_path_getter)

def register_sync_settings():
    """ Register sync settings. """
    config.register_cluster_sync(object_type="session")

def register_backend():
    """ Register object for the file backend. """
    backend.register_data_dir(name="session",
                            path=SESSIONS_DIR,
                            drop=True,
                            perms=0o770)
    def path_getter(object_id, object_uuid):
        session_name = object_id.name
        config_file_name = f"{session_name}.json"
        config_file = os.path.join(SESSIONS_DIR, config_file_name)
        config_paths = {}
        config_paths['config_file'] = config_file
        config_paths['remove_on_delete'] = [config_file]
        return config_paths
    # Register object to config.
    config.register_object_type(object_type="session",
                            version=1,
                            tree_object=False,
                            uniq_name=False,
                            object_cache=1024,
                            cache_region="session",
                            backup_attributes=['realm', 'site', 'name'])
    # Register index attributes.
    # The client a session belongs to. A client object is held only by
    # the site that owns it, see OTPmeHost.get_sync_parameters().
    session_types = ["session"]
    config.register_index_attribute('client', sync=[],
                                    object_types=session_types)
    # A session does not travel by sync list at all -- the cluster
    # carries it -- so it has no reduced view to be part of.
    # The access group it was opened for, the session it belongs to,
    # and who opened it. Each of those attributes is registered by the
    # other object types that set it as well.
    config.register_index_attribute('accessgroup', sync=[],
                                    object_types=session_types)
    config.register_index_attribute('child_session', sync=[],
                                    object_types=session_types)
    config.register_index_attribute('user_uuid', sync=[],
                                    object_types=session_types)
    config.register_index_attribute('token_uuid', sync=[],
                                    object_types=session_types)
    # Which node the session was opened on. Every object says where it
    # came from, see otpme_object.py; a session says it and stays where
    # it was said.
    config.register_index_attribute('origin', sync=[],
                                    object_types=session_types)
    config.register_index_attribute('client_ip', sync=[],
                                    object_types=session_types)
    config.register_index_attribute('temp_pass', sync=[],
                                    object_types=session_types)
    config.register_index_attribute('timeout', sync=[],
                                    object_types=session_types)
    config.register_index_attribute('unused_timeout', sync=[],
                                    object_types=session_types)
    config.register_index_attribute('session_id', sync=[],
                                    object_types=session_types)
    config.register_index_attribute('session_type', sync=[],
                                    object_types=session_types)
    # Already registerd by accessgroup.
    #config.register_index_attribute('child_session')
    config.register_index_attribute('creation_time', sync=[],
                                    object_types=session_types)
    def oid_getter(session_file):
        session_name = ".".join(session_file.split(".")[:-1])
        session_oid = oid.OTPmeOid(object_type="session",
                                    realm=config.realm,
                                    site=config.site,
                                    name=session_name)
        return session_oid
    def index_rebuild():
        counter = 0
        session_files = filetools.list_dir(SESSIONS_DIR)
        files_count = len(session_files)
        for session_file in session_files:
            counter += 1
            x_path = os.path.join(SESSIONS_DIR, session_file)
            log_msg = _("Processing session ({counter}/{files_count}): {x_path}", log=True)[1]
            log_msg = log_msg.format(counter=counter, files_count=files_count, x_path=x_path)
            logger.debug(log_msg)
            try:
                x_oid = oid_getter(session_file)
                backend.index_add(object_id=x_oid,
                                object_config="auto",
                                full_index_update=True)
            except Exception as e:
                log_msg = _("Failed to rebuild object index: {oid}: {e}", log=True)[1]
                log_msg = log_msg.format(oid=x_oid, e=e)
                logger.warning(log_msg)
    # Register object to backend.
    session_dir_extension = "session"
    from otpme.lib.session import get_class as session_get_class
    class_getter = session_get_class
    class_getter_args = {'SESSION_TYPE': 'session_type'}
    backend.register_object_type(object_type="session",
                                tree_object=False,
                                dir_name_extension=session_dir_extension,
                                class_getter=class_getter,
                                class_getter_args=class_getter_args,
                                index_rebuild_func=index_rebuild,
                                path_getter=path_getter)

def calc_expire_time(creation_time, timeout):
    creation_time = datetime.fromtimestamp(float(creation_time))
    timeout = timedelta(seconds=float(timeout))
    session_expire_timestring = creation_time + timeout
    session_expire = time.mktime(session_expire_timestring.timetuple())
    return session_expire

def calc_unused_expire_time(expire_time, last_used, unused_timeout):
    if last_used == 0:
        return
    session_expire = expire_time
    # Calculate unused session expiration timestamp.
    last_used = datetime.fromtimestamp(float(last_used))
    unused_timeout = timedelta(seconds=float(unused_timeout))
    unused_session_expire_timestring = last_used + unused_timeout
    unused_session_expire = time.mktime(unused_session_expire_timestring.timetuple())
    # Set unused expiry time to session expiry time if it would be after
    # session expiry
    if unused_session_expire > session_expire:
        unused_session_expire = session_expire
    return unused_session_expire

def get_child_sessions(session_uuid, tree_level=0):
    return_attributes = ['child_session']
    result = backend.search(object_type="session",
                            attribute="uuid",
                            value=session_uuid,
                            return_attributes=return_attributes)
    child_sessions = {}
    for child_uuid in result:
        tree_level += 1
        child_sessions[child_uuid] = str(tree_level)
        x_childs = get_child_sessions(child_uuid, tree_level)
        for x_uuid in x_childs:
            child_sessions[x_uuid] = x_childs[x_uuid]
    return child_sessions

@match_class_typing
class Session(OTPmeLockObject):
    """ OTPme session object. """
    # backup.backup_object() and restore_object() call these for every
    # object type. A session is no OTPmeBaseObject, and its config is
    # all there is to back up and restore.
    @classmethod
    def get_backup_data(cls, object_id, object_uuid, object_config, file_content):
        return file_content

    @classmethod
    def restore_object_data(cls, object_id, object_uuid, object_data, callback):
        pass

    def __init__(self,
        session_type: Union[str,None]=None,
        username: Union[str,None]=None,
        access_group: Union[str,None]=None,
        object_id: Union[oid.OTPmeOid,None]=None,
        object_config: Union[ObjectConfig,None]=None,
        uuid: Union[str,None]=None,
        pass_hash: Union[str,None]=None,
        pass_hash_params: Union[List,None]=None,
        temp_pass: bool=False,
        session_id: Union[str,None]=None,
        token: Union[str,None]=None,
        client: Union[str,None]=None,
        client_ip: Union[str,None]=None,
        authorize_host: Union[bool,None]=None,
        slp: Union[str,None]=None,
        ):
        """ Init. """
        super().__init__()
        self.realm = config.realm
        self.site = config.site
        #if pass_hash is not None:
        #    if pass_hash_params is None:
        #        msg = "Need <pass_hash_params>."
        #        raise OTPmeException(msg)
        # Set password hash.
        self.pass_hash = pass_hash
        self.pass_hash_params = pass_hash_params
        self.slp = slp
        self.temp_pass = temp_pass
        # Stuff for session renegotiation.
        self.reneg_started = False
        self.last_reneg = False
        self.reneg_hash = None
        # Some default values.
        self.child_sessions = []
        self.offline_data_key = None
        self._modified = False
        self.origin = None
        self.last_modified = None
        # Unix timestamp of the last fresh end-user authentication
        # against THIS session (FIDO2 step-up via OIDC prompt=login
        # or similar). Distinct from creation_time -- if a step-up
        # happens, the SSO session is kept (so peer RP sessions stay
        # alive) but auth_time in subsequent ID Tokens reflects the
        # step-up moment. None until first step-up; _resolve_auth_time
        # falls back to creation_time in that case.
        self.reauth_time = None
        # amr values the login proved beyond what its token class says
        # (Token.oidc_amr_values), e.g. "pin" and "mfa" for a tiqr login
        # whose PIN the node checked. Passed on to the OIDC sessions made
        # from this one, read for the amr of their ID tokens.
        self.extra_amr = []
        # Hash of the challenge in the SSO JWT of the login that made this
        # session, see set_sso_challenge(). None: no portal login.
        self.sso_challenge_hash = None
        # Be compatible with OTPmeLockObject.
        self.offline = False
        self.no_transaction = False
        # How long to cache a session e.g. in redis.
        self.cache_expire = 300
        self._lock = None

        self.index = {}
        # Set our object type.
        self.type = "session"

        if object_id:
            self.oid = object_id

        self.kwargs_object_config = None
        if object_config:
            self.kwargs_object_config = object_config
            # Load object.
            self._load()
            self._load_object()
            return

        # Set session type.
        self.session_type = session_type
        # Set session username.
        self.username = username
        # Set token that was used to authenticate the user.
        self.auth_token = token
        # Set accessgroup for this session.
        self.access_group = access_group

        # Set session ID.
        if session_id:
            self.session_id = session_id
        else:
            self.session_id = self.gen_session_id()

        # Set client.
        if client:
            self.client = client
        else:
            self.client = ""

        # Set client_ip.
        if client_ip:
            self.client_ip = client_ip
        else:
            self.client_ip = ""

        # Set authorize_host.
        if authorize_host is not None:
            self.authorize_host = authorize_host
        else:
            self.authorize_host = None

        # Try to resolve user UUID.
        result = backend.search(object_type="user",
                                attribute="name",
                                value=username,
                                return_type="uuid")
        if not result:
            msg = _("Unknown user: {username}")
            msg = msg.format(username=username)
            raise OTPmeException(msg)
        self.user_uuid = result[0]

        # Try to resolve accessgroup UUID.
        result = backend.search(object_type="accessgroup",
                                attribute="name",
                                value=access_group,
                                realm=config.realm,
                                site=config.site,
                                return_type="uuid")
        if not result:
            msg = _("Unknown accessgroup: {access_group}")
            msg = msg.format(access_group=access_group)
            raise OTPmeException(msg)
        self.access_group_uuid = result[0]

        # Generate session UUID.
        if uuid is None:
            uuid = stuff.gen_uuid()

        # Set session UUID. This UUID is used to uniquely identify a
        # session (e.g. on client side) because the session ID may
        # change on renegotiation.
        self.uuid = uuid

        # Node the session was created on.
        self.origin = config.uuid

        # Set session name.
        self.name = self.get_session_name()

        # Set our OID.
        self.set_oid()

    def __str__(self):
        if not self.oid:
            msg = _("Sesssion without OID: {obj_type}: {obj_id}")
            msg = msg.format(obj_type=self.type, obj_id=id(self))
            return msg
        return self.oid.read_oid

    @property
    def checksum(self):
        """ Get object checksum from backend. """
        checksum = self.object_config.checksum
        return checksum

    @property
    def sync_checksum(self):
        """ Get object sync_checksum from backend. """
        sync_checksum = self.object_config.sync_checksum
        return sync_checksum

    @property
    def last_used(self):
        """ Get last used timestamp. """
        last_used_timestamp = backend.get_last_used(self.uuid,
                                                    object_type="session")
        return last_used_timestamp

    @last_used.setter
    def last_used(self, timestamp):
        """ Set last used timestamp. """
        backend.set_last_used(self.oid, self.uuid, timestamp)

    @property
    def cache_expire_time(self):
        return self.cache_expire

    def set_oid(self):
        """ Set session OID. """
        self.oid = oid.OTPmeOid(object_type=self.type,
                                realm=self.realm,
                                site=self.site,
                                name=self.name)

    def add_index(
        self,
        key: Union[str,int,float],
        value: Union[str,int,float,None],
        ):
        """ Add attribute to session index.

        A session keeps its index itself, without the journal an
        OTPmeObject writes, but what may go in it is the same question
        -- see OTPmeObject.add_index().
        """
        check_index_attribute(key, self.type)
        try:
            values = self.index[key]
        except KeyError:
            self.index[key] = []
            values = self.index[key]
        if value in values:
            return
        values.append(value)

    def del_index(
        self,
        key: Union[str,int,float],
        value: Union[str,int,float,None]=None,
        ):
        """ Remove attribute from session index. """
        try:
            values = self.index[key]
        except KeyError:
            self.index[key] = []
            values = self.index[key]
        if value is not None:
            try:
                values.remove(value)
            except ValueError:
                pass
            return
        try:
            self.index.pop(key)
        except KeyError:
            pass

    def gen_session_id(self):
        """ Gen session ID.

        Returns a 32-char hex string backed by secrets.token_hex(16),
        i.e. 128 bits from the OS CSPRNG. Previously this was an HKDF
        derivation over (access_group, pass_hash) salted with the
        user's pass salt — deterministic IDs that would become
        predictable if the pass hash ever leaked, and that collided
        across re-logins of the same user in the same access group.
        """
        return secrets.token_hex(16)

    def _hash_sso_challenge(self, challenge: str):
        return hashlib.sha256(challenge.encode()).hexdigest()

    def set_sso_challenge(self, challenge: str):
        """ Bind this session to the SSO JWT with this challenge.

        authd makes one per portal login, and the site that signs the JWT
        puts it in: the home site of the user, before this session
        exists. So the JWT cannot name the session, but the session can
        name the JWT. """
        self.sso_challenge_hash = self._hash_sso_challenge(challenge)

    def check_sso_challenge(self, challenge: Union[str,None]):
        """ Is this the session of the SSO JWT with this challenge? """
        if not challenge or not self.sso_challenge_hash:
            return False
        return hmac.compare_digest(self._hash_sso_challenge(str(challenge)),
                                self.sso_challenge_hash)

    def get_session_name(self):
        """ Gen session name. """
        session_name = f"{self.username}:{self.access_group}:{self.session_type}:{self.uuid}:{self.session_id}"
        return session_name

    def export_config(self, callback: JobCallback=default_callback, **kwargs):
        """ Export session config. """
        if not self.exists():
            msg = _("Object '{object_oid}' does not exist.")
            msg = msg.format(object_oid=self.oid)
            return callback.error(msg)
        object_config = self.object_config.copy()
        object_config = json.dumps(object_config, indent=4)
        return callback.ok(object_config)

    def outdate(self):
        """ Delete expired session. """
        # FIXME: IS THIS STILL THE CASE?
        # FIXME: how and when to run a function or method to remove expired sessions from backend?
        #       there may be orphan session (those who have expired without beeing reused after expiry)
        # If session is expired remove it.
        if self.temp_pass:
            del_session = False
            auth_token = backend.get_object(uuid=self.auth_token)
            if auth_token:
                if not auth_token.temp_password_hash:
                    del_session = True
            else:
                del_session = True
            if del_session:
                self.delete(force=True, recursive=True, verify_acls=False)
                return False

        now = time.time()
        expire_time = self.expire_time()
        if now > expire_time:
            log_msg = _("Session '{session_name}' is expired by session timeout. Removing...", log=True)[1]
            log_msg = log_msg.format(session_name=self.name)
            logger.debug(log_msg)
            emit_audit("Session", "expired",
                       reason="session_timeout",
                       type=self.session_type,
                       session=self.session_id,
                       user=self.username,
                       ag=self.access_group,
                       client=self.client)
            self.delete(force=True, recursive=True, verify_acls=False)
            return False

        # If session is expired remove it and all childs that exist.
        unused_expire_time = self.unused_expire_time()
        if unused_expire_time:
            if now > unused_expire_time:
                log_msg = _("Session '{session_name}' is expired by unused session timeout. Removing...", log=True)[1]
                log_msg = log_msg.format(session_name=self.name)
                logger.debug(log_msg)
                emit_audit("Session", "expired",
                           reason="unused_timeout",
                           type=self.session_type,
                           session=self.session_id,
                           user=self.username,
                           ag=self.access_group,
                           client=self.client)
                self.delete(force=True, recursive=True, verify_acls=False)
                return False
        return True

    def _load_object(self):
        """ Do anything to load the object from the object config. """
        # Set instance variables
        self.set_variables()

    def exists(self, outdate: bool=False, **kwargs):
        """ Check if session exists. """
        # Without config we do not exist :)
        if not self._load():
            return False
        # Load object.
        self._load_object()
        if outdate:
            return self.outdate()
        return True

    def _load(self):
        """ Read session config from backend. """
        # Check if we got the object config via kwargs.
        object_config = None
        if self.kwargs_object_config:
            object_config = ObjectConfig(object_id=self.oid,
                                object_config=self.kwargs_object_config,
                                encrypted=False)
            self.kwargs_object_config = None

        # Try to get object config from backend.
        if not object_config:
            object_config = backend.read_config(object_id=self.oid)
        if not object_config:
            return False

        self.object_config = object_config

        return True

    def get_config_parameter(self, parameter: str):
        """ Try to get config parameter from object_config. """
        try:
            val = self.object_config.get(parameter, no_headers=True)
        except KeyError:
            val = None
        return val

    def get_sync_config(self, **kwargs):
        """ Get sync object config .  """
        # Get a copy of our object config.
        sync_config = self.object_config.copy()
        return sync_config

    def update_reauth_time(self, wait_for_cluster_writes: bool=False):
        """ Stamp ``reauth_time`` to now() and persist.

        Called by the step-up auth flow after the user has just
        re-authenticated against THIS SSO session (FIDO2 in response
        to OIDC ``prompt=login`` / ``max_age``). Other RP sessions
        attached to this SSO session stay alive; only the freshness
        indicator is bumped, so subsequent ID Tokens carry an
        ``auth_time`` reflecting the step-up moment.
        """
        self.reauth_time = time.time()
        return self.write_config(wait_for_cluster_writes=wait_for_cluster_writes)

    @object_lock()
    def write_config(self, wait_for_cluster_writes: bool=False):
        """ Write session config to backend.

        Default does not wait for cluster sync to maximise auth pps.
        OIDCSession overrides with wait_for_cluster_writes=True
        because the RP may hit /token or /userinfo on a different
        node immediately after the issuing node returns.
        """
        # Set object config.
        self.object_config = ObjectConfig(self.oid)

        self.last_modified = time.time()

        # Make sure password hashes etc. get encrypted.
        self.object_config.add(key='PASS_HASH', value=self.pass_hash,
                                    encryption=config.disk_encryption)
        self.object_config.add(key='SLP', value=self.slp,
                                    encryption=config.disk_encryption)
        if self.offline_data_key:
            self.object_config.add(key='OFFLINE_DATA_KEY',
                                    value=self.offline_data_key,
                                    encryption=config.disk_encryption)
        self.object_config['PASS_HASH_PARAMS'] = self.pass_hash_params
        self.object_config['TEMP_PASS'] = self.temp_pass
        self.object_config['REALM'] = self.realm
        self.object_config['SITE'] = self.site
        self.object_config['NAME'] = self.name
        self.object_config['UUID'] = self.uuid
        self.object_config['CREATION_TIME'] = self.creation_time
        self.object_config['REAUTH_TIME'] = self.reauth_time
        self.object_config['CHILD_SESSIONS'] = ",".join(self.child_sessions)
        self.object_config['SESSION_TYPE'] = self.session_type
        self.object_config['USER_UUID'] = self.user_uuid
        self.object_config['ACCESS_GROUP_UUID'] = self.access_group_uuid
        self.object_config['CLIENT'] = self.client
        self.object_config['CLIENT_IP'] = self.client_ip
        self.object_config['AUTHORIZE_HOST'] = self.authorize_host
        self.object_config['AUTH_TOKEN'] = self.auth_token
        self.object_config['EXTRA_AMR'] = ",".join(self.extra_amr or [])
        self.object_config['SSO_CHALLENGE_HASH'] = self.sso_challenge_hash
        self.object_config['SESSION_TIMEOUT'] = self.timeout
        self.object_config['UNUSED_SESSION_TIMEOUT'] = self.unused_timeout
        self.object_config['SESSION_ID'] = self.session_id
        self.object_config['INDEX'] = self.index
        self.object_config['ORIGIN'] = self.origin
        self.object_config['LAST_MODIFIED'] = self.last_modified

        # Update reneg stuff.
        self.object_config['RENEG_STARTED'] = self.reneg_started
        self.object_config['RENEG_HASH'] = self.reneg_hash
        self.object_config['LAST_RENEG'] = self.last_reneg

        # Subtype hook: subclasses populate any extra fields.
        self._set_extra_object_config()

        # Write session config.
        try:
            backend.write_config(object_id=self.oid,
                            instance=self,
                            full_index_update=True,
                            full_data_update=True,
                            wait_for_cluster_writes=wait_for_cluster_writes,
                            cluster=True)
        except Exception as e:
            log_msg = _("Failed to write session: {session_oid}: {error}", log=True)[1]
            log_msg = log_msg.format(session_oid=self.oid, error=e)
            logger.warning(log_msg)
            config.raise_exception()
            return False

        return True

    def _set_extra_object_config(self):
        """ Hook for subtypes to populate extra object_config fields
        before the backend write. Default no-op. """
        return

    def _set_extra_variables(self):
        """ Hook for subtypes to read back extra fields from
        object_config. Called at the end of set_variables(). Default
        no-op. """
        return

    def set_variables(self):
        """ Set instance variables. """
        # Get session name.
        self.name = self.get_config_parameter('NAME')

        self.uuid = self.get_config_parameter('UUID')
        self.session_id = self.get_config_parameter('SESSION_ID')
        self.offline_data_key = self.get_config_parameter('OFFLINE_DATA_KEY')

        # Get child sessions from config.
        if self.get_config_parameter('CHILD_SESSIONS') != "":
            self.child_sessions = self.get_config_parameter('CHILD_SESSIONS').split(',')

        self.realm = self.get_config_parameter('REALM')
        self.site = self.get_config_parameter('SITE')
        self.creation_time = self.get_config_parameter('CREATION_TIME')
        self.reauth_time = self.get_config_parameter('REAUTH_TIME')
        self.user_uuid = self.get_config_parameter('USER_UUID')
        self.pass_hash = self.get_config_parameter('PASS_HASH')
        self.slp = self.get_config_parameter('SLP')
        self.pass_hash_params = self.get_config_parameter('PASS_HASH_PARAMS')
        self.temp_pass = self.get_config_parameter('TEMP_PASS')
        self.session_type = self.get_config_parameter('SESSION_TYPE')
        self.access_group_uuid = self.get_config_parameter('ACCESS_GROUP_UUID')
        self.client = self.get_config_parameter('CLIENT')
        self.client_ip = self.get_config_parameter('CLIENT_IP')
        self.authorize_host = self.get_config_parameter('AUTHORIZE_HOST')
        self.auth_token = self.get_config_parameter('AUTH_TOKEN')
        extra_amr = self.get_config_parameter('EXTRA_AMR')
        self.extra_amr = [x for x in (extra_amr or "").split(",") if x]
        self.sso_challenge_hash = self.get_config_parameter('SSO_CHALLENGE_HASH')
        self.timeout = self.get_config_parameter('SESSION_TIMEOUT')
        self.unused_timeout = self.get_config_parameter('UNUSED_SESSION_TIMEOUT')
        self.origin = self.get_config_parameter('ORIGIN')
        self.last_modified = self.get_config_parameter('LAST_MODIFIED')

        user_oid = backend.get_oid(self.user_uuid,
                                object_type="user",
                                instance=True)
        if user_oid:
            self.username = user_oid.name
        else:
            msg = _("Unknown user: {user_uuid}")
            self.username = msg.format(user_uuid=self.user_uuid)

        accessgroup_oid = backend.get_oid(self.access_group_uuid,
                                        object_type="accessgroup",
                                        instance=True)
        if accessgroup_oid:
            self.access_group = accessgroup_oid.name
        else:
            msg = _("Unknown accessgroup: {access_group_uuid}")
            self.access_group = msg.format(access_group_uuid=self.access_group_uuid)

        # Get reneg stuff.
        reneg_started = self.get_config_parameter('RENEG_STARTED')
        if isinstance(reneg_started, bool) or isinstance(reneg_started, float):
            self.reneg_started = reneg_started
        last_reneg = self.get_config_parameter('LAST_RENEG')
        if isinstance(last_reneg, bool) or isinstance(last_reneg, float):
            self.last_reneg = last_reneg
        reneg_hash = self.get_config_parameter('RENEG_HASH')
        if reneg_hash != "":
            self.reneg_hash = reneg_hash

        # Get object index.
        try:
            self.index = self.object_config['INDEX']
        except Exception:
            pass

        # Subtype hook: subclasses read back any extra fields.
        self._set_extra_variables()

        return True

    def update_last_used_time(
        self,
        update_child_sessions: bool=False,
        ):
        """ Update the time this session was last used. """
        log_msg = _("Updating last used timestamp of session: {session_name}", log=True)[1]
        log_msg = log_msg.format(session_name=self.name)
        logger.debug(log_msg)
        self.last_used = time.time()

        if not update_child_sessions:
            return

        # Update child sessions.
        for session_uuid in self.child_sessions:
            result = backend.get_sessions(uuid=session_uuid,
                                        return_type="instance")
            if not result:
                continue
            session = result[0]
            if not session:
                continue
            # Not one that has expired and was not removed yet: it must
            # not come back to life.
            if not session.outdate():
                continue
            # FIXME: Do we need this? disabled groups would be still denied
            #        in User().authenticate(). does this check have a big performance impact?
            # Create accessgroup instance for this session to check if it is enabled.
            session_ag = backend.get_object(object_type="accessgroup",
                                                name=session.access_group,
                                                realm=self.realm,
                                                site=self.site)
            if not session_ag:
                log_msg = _("Accessgroup of session '{session_name}' does not exist anymore: {access_group}", log=True)[1]
                log_msg = log_msg.format(session_name=session.name, access_group=session.access_group)
                logger.critical(log_msg)
                continue
            if not session_ag.enabled:
                log_msg = _("Not updating timestamp for disabled child session '{session_name}'.", log=True)[1]
                log_msg = log_msg.format(session_name=session.name)
                logger.debug(log_msg)
                continue
            session.update_last_used_time(update_child_sessions=True)

    def expire_time(self):
        """ Return session expiration timestamp. """
        # Calculate session expiration timestamp.
        timeout = self.timeout
        creation_time = self.creation_time
        session_expire = calc_expire_time(creation_time, timeout)
        return session_expire

    def unused_expire_time(self):
        """ Return expiration timestamp when session is unused. """
        # Calculate session unused expiration timestamp.
        expire_time = self.expire_time()
        last_used = self.last_used
        unused_timeout = self.unused_timeout
        unused_session_expire = calc_unused_expire_time(expire_time,
                                                        last_used,
                                                        unused_timeout)
        return unused_session_expire

    @object_lock()
    def start_reneg(self, pass_hash: str):
        """ Mark session as waiting for renegotiation to finish. """
        # Set new password hash.
        self.reneg_hash = pass_hash
        # Update start timestamp.
        self.reneg_started = time.time()
        # Write it to session config.
        if self.write_config():
            log_msg = _("Started session renegotiation: {session_name}", log=True)[1]
            log_msg = log_msg.format(session_name=self.name)
            logger.debug(log_msg)
            status = True
        else:
            log_msg = _("Error writing renegotiation parameters: reneg_start: {session_name}", log=True)[1]
            log_msg = log_msg.format(session_name=self.name)
            logger.critical(log_msg)
            status = False
        return status

    @object_lock()
    def finish_reneg(self):
        """ Finalize session renegotiation (e.g. change session ID etc.). """
        # Set new session hash.
        old_pass_hash = self.pass_hash
        self.pass_hash = self.reneg_hash
        # The old session hash is kept in self.reneg_hash to allow
        # SOTPs generated from the old hash to be verified as long
        # as they are valid.
        self.reneg_hash = old_pass_hash
        # Update timestamp.
        self.last_reneg = time.time()
        # Reset reneg status.
        self.reneg_started = False
        # Write new session.
        if self.write_config():
            log_msg = _("Session renegotiation successful: {session_name}", log=True)[1]
            log_msg = log_msg.format(session_name=self.name)
            logger.debug(log_msg)
            status = True
        else:
            log_msg = _("Error writing renegotiation parameters: reneg_finish: {session_name}", log=True)[1]
            log_msg = log_msg.format(session_name=self.name)
            logger.critical(log_msg)
            status = False
        return status

    def verify(
        self,
        auth_type: str,
        password: Union[str,None]=None,
        password_hash: Union[str,None]=None,
        challenge: Union[str,None]=None,
        response: Union[str,None]=None,
        **kwargs,
        ):
        """ Verify session. """
        if auth_type not in ('clear-text', 'mschap'):
            log_msg = _("Not verifying session for auth type: {auth_type}", log=True)[1]
            log_msg = log_msg.format(auth_type=auth_type)
            logger.debug(log_msg)
            return {'status': None}
        if not (password or password_hash) and not (challenge and response):
            log_msg = _("Cannot verify session without password, password_hash or challenge+response.", log=True)[1]
            logger.warning(log_msg)
            return {'status': None}
        session_hashes = [ self.pass_hash ]
        # If we have a renegoiation hash we check it if its
        # younger than 60 seconds.
        if self.reneg_hash:
            reneg_age = time.time() - self.last_reneg
            if reneg_age <= 60:
                session_hashes.append(self.reneg_hash)

        for session_hash in session_hashes:
            if password or password_hash:
                verify_response = self._verify(auth_type="clear-text",
                                            session_hash=session_hash,
                                            password_hash=password_hash,
                                            password=password, **kwargs)
            elif challenge and response:
                verify_response = self._verify(auth_type="mschap",
                                            session_hash=session_hash,
                                            challenge=challenge,
                                            response=response, **kwargs)
            else:
                verify_response = {'status':None}
            verify_status = verify_response['status']
            if verify_status is not None:
                return verify_response
        return verify_response

    def _verify(
        self,
        auth_type: str,
        session_hash: str,
        password: Union[str,None]=None,
        password_hash: Union[str,None]=None,
        challenge: Union[str,None]=None,
        response: Union[str,None]=None,
        check_sotp: bool=False,
        do_reneg: bool=False,
        reneg_salt: Union[str,None]=None,
        rsp_hash_type: Union[str,None]=None,
        auth_ag: Union[str,None]=None,
        auth_share: Union[str,None]=None,
        check_auth: bool=True,
        check_slp: bool=True,
        check_srp: bool=True,
        ):
        """ Verify given session hash via password or MSCHAP challenge/response. """
        # default should be None -> session does not match request
        verify_response = {'status' : None}

        if auth_type == "clear-text":
            log_msg = _("Doing clear-text session verification.", log=True)[1]
            logger.debug(log_msg)

        if auth_type == "mschap":
            log_msg = _("Doing MSCHAP session verification.", log=True)[1]
            logger.debug(log_msg)

        # If the given hash is the old (before renegotiation) session hash
        # we dont need to verify it.
        if not self.reneg_started and session_hash == self.reneg_hash:
            check_auth = False
            check_srp = False
            check_slp = False

        if auth_type == "clear-text":
            if not password:
                if do_reneg or check_sotp or check_srp or check_slp:
                    raise OTPmeException(_("Need password."))
            if not password_hash:
                if do_reneg or check_auth:
                    raise OTPmeException(_("Need password_hash."))

        if auth_type == "mschap":
            if not challenge or not response:
                raise OTPmeException(_("Need MSCHAP challenge/response."))

            if do_reneg:
                msg = _("Unable to do session renegotiation for MSCHAP requests.")
                raise OTPmeException(msg)

        # Check for session renegotiation.
        if do_reneg:
            # First check for already started session renegotiation.
            if self.reneg_started:
                reneg_match = False
                if self.reneg_hash == password_hash:
                    reneg_match = True

                if reneg_match:
                    status = self.finish_reneg()
                    verify_response = {
                                    'type'      : 'reneg_end',
                                    'status'    : status,
                                    }
                    return verify_response

            # Check for new session renegotiation.
            if auth_type == "clear-text":
                sotp_verify_status = sotp.verify(password_hash=session_hash,
                                                password=password,
                                                session_uuid=self.uuid,
                                                reneg=True)
                if sotp_verify_status:
                    srotp = password

            if auth_type == "mschap":
                sotp_verify_status, \
                nt_key, \
                _srotp, \
                srotp_hash = sotp.verify(password_hash=session_hash,
                                        challenge=challenge,
                                        response=response,
                                        session_uuid=self.uuid,
                                        reneg=True)
                if sotp_verify_status:
                    srotp = _srotp

            if sotp_verify_status:
                if self.reneg_started:
                    log_msg = _("Got repeated renegotiation request: {session_name}", log=True)[1]
                    log_msg = log_msg.format(session_name=self.name)
                    logger.warning(log_msg)

                log_msg = _("Generating new RSP for session: {session_name}", log=True)[1]
                log_msg = log_msg.format(session_name=self.name)
                logger.debug(log_msg)
                # FIXME: where to get len of new session password from???
                # Generate new session hash.
                new_session_pass = sotp.derive_rsp(secret=srotp,
                                            hash_type=rsp_hash_type,
                                            salt=reneg_salt)
                if auth_type == "mschap":
                    new_session_hash = stuff.gen_nt_hash(new_session_pass)
                else:
                    new_session_hash = otpme_pass.gen_one_iter_hash(self.username,
                                                            new_session_pass)

                status = self.start_reneg(new_session_hash)
                verify_response = {
                                'type'      : 'reneg_start',
                                'status'    : status,
                                }
                return verify_response

        # Verify session.
        if check_auth:
            # Try to verify session with given clear-text password.
            if auth_type == "clear-text":
                if hmac.compare_digest(session_hash, password_hash):
                    verify_response = {
                                    'type'      : 'auth',
                                    'status'    : True,
                                    }
                    return verify_response

            # Try to verify session with given MSCHAP challenge/response.
            if auth_type == "mschap":
                try:
                    verify_status, nt_key = mschap_util.verify(session_hash,
                                                            challenge, response)
                except Exception as e:
                    verify_status = None
                    log_msg = _("Error verifying MSCHAP request (auth): {session_id}: {error}", log=True)[1]
                    log_msg = log_msg.format(session_id=self.session_id, error=e)
                    logger.critical(log_msg)
                if verify_status:
                    verify_response = {
                                    'type'      : 'auth',
                                    'status'    : True,
                                    'nt_key'    : nt_key,
                                    }
                    return verify_response

        # Check for SLP.
        if check_slp:
            if auth_type == "clear-text":
                # Check if given password matches logout password of this
                # session.
                if self.slp == password:
                    verify_response = {
                                    'type'      : 'logout',
                                    'status'    : True,
                                    'slp'       : self.slp,
                                    }
                    return verify_response

            if auth_type == "mschap":
                # Generate password hash of logout password of this session.
                _slp_hash = stuff.gen_nt_hash(self.slp)
                # Try to verify challenge/response with logout password hash for
                # this session.
                try:
                    verify_status, nt_key = mschap_util.verify(_slp_hash,
                                                                challenge,
                                                                response)
                except Exception as e:
                    verify_status = None
                    log_msg = _("Error verifying MSCHAP request (SLP): {session_id}: {error}", log=True)[1]
                    log_msg = log_msg.format(session_id=self.session_id, error=e)
                    logger.critical(log_msg)
                if verify_status:
                    verify_response = {
                                    'type'      : 'logout',
                                    'status'    : True,
                                    'slp'       : self.slp,
                                    'slp_hash'  : _slp_hash,
                                    'nt_key'    : nt_key,
                                    }
                    return verify_response

        # Check for SRP.
        if check_srp:
            # Build refresh pass from session hash.
            _srp = srp.gen(session_hash)

            if auth_type == "clear-text":
                # Verify given password matches refresh password of this session.
                if _srp == password:
                    verify_response = {
                                    'type'      : 'refresh',
                                    'status'    : True,
                                    'srp'       : _srp,
                                    }
                    return verify_response

            if auth_type == "mschap":
                # Generate password hash of refresh password of this session.
                _srp_hash = stuff.gen_nt_hash(_srp)
                # Try to verify challenge/response with refresh password hash
                # for this session.
                try:
                    mschap_verify_status, nt_key = mschap_util.verify(_srp_hash,
                                                                        challenge,
                                                                        response)
                except Exception as e:
                    mschap_verify_status = None
                    log_msg = _("Error verifying MSCHAP request (SRP): {session_id}: {error}", log=True)[1]
                    log_msg = log_msg.format(session_id=self.session_id, error=e)
                    logger.critical(log_msg)

                if mschap_verify_status:
                    verify_response = {
                                    'type'      : 'refresh',
                                    'status'    : True,
                                    'srp'       : _srp,
                                    'srp_hash'  : _srp_hash,
                                    'nt_key'    : nt_key,
                                    }
                    return verify_response

        # Check for SOTP.
        if check_sotp:
            if auth_type == "clear-text":
                auth_ag_uuid = None
                if not auth_share:
                    if auth_ag:
                        # Get sotp auth accessgroup.
                        result = backend.search(object_type="accessgroup",
                                                attribute="name",
                                                value=auth_ag,
                                                return_type="uuid")
                        if not result:
                            log_msg = _("Unknown accessgroup: {auth_ag}", log=True)[1]
                            log_msg = log_msg.format(auth_ag=auth_ag)
                            logger.critical(log_msg)
                            return verify_response
                        auth_ag_uuid = result[0]
                # Check if given password matches an SOTP of this session.
                sotp_verify_status = sotp.verify(password_hash=session_hash,
                                                password=password,
                                                access_group=auth_ag_uuid,
                                                share=auth_share)
                if sotp_verify_status:
                    verify_response = {
                                    'type'      : 'reauth',
                                    'status'    : True,
                                    'sotp'     : password,
                                    }
                    return verify_response

            if auth_type == "mschap":
                try:
                    sotp_verify_status, \
                    nt_key, \
                    _sotp, \
                    _sotp_hash = sotp.verify(password_hash=session_hash,
                                                challenge=challenge,
                                                response=response)
                except Exception as e:
                    sotp_verify_status = None
                    log_msg = _("Error verifying MSCHAP request (SOTP): {session_id}: {e}", log=True)[1]
                    log_msg = log_msg.format(session_id=self.session_id, e=e)
                    logger.critical(log_msg)

                if sotp_verify_status:
                    verify_response = {
                                    'type'      : 'reauth',
                                    'status'    : True,
                                    'sotp'      : _sotp,
                                    'sotp_hash' : _sotp_hash,
                                    'nt_key'    : nt_key,
                                    }
                    return verify_response

        # Return default status.
        return verify_response

    @object_lock()
    def add_child_session(self, session_uuid: str):
        """ Add session ID to child sessions. """
        # Add child session if its not already there.
        if session_uuid in self.child_sessions:
            return True
        self.child_sessions.append(session_uuid)
        self.add_index("child_session", session_uuid)
        return self.write_config()

    def _remove_unlinked_child(self, child_session):
        """ Delete a child session that could not be added to our child
        sessions: a logout of ours would not reach it. Logged, and left
        to run out when that fails too. """
        if child_session.uuid in self.child_sessions:
            self.child_sessions.remove(child_session.uuid)
        self.del_index("child_session", child_session.uuid)
        log_msg = _("Failed to add child session '{session_name}' to its parent session.", log=True)[1]
        log_msg = log_msg.format(session_name=child_session.name)
        logger.warning(log_msg)
        # Recursive: a new session of a SOTP login has its own children
        # already. The default callback gives back False on an error, it
        # does not raise.
        try:
            if not child_session.delete(force=True, recursive=True,
                                        verify_acls=False):
                raise OTPmeException("delete returned no success")
        except Exception as e:
            log_msg = _("Error removing child session '{session_name}': {error}", log=True)[1]
            log_msg = log_msg.format(session_name=child_session.name, error=e)
            logger.warning(log_msg)

    def add_oidc_child_session(
        self,
        client_uuid: str,
        scope: str="",
        nonce: Union[str,None]=None,
        redirect_uri: Union[str,None]=None,
        code_challenge: Union[str,None]=None,
        code_challenge_method: Union[str,None]=None,
        ttl: int=300,
        ):
        """ Attach an OIDCSession child for an /authorize request.

        Used by authd at the end of the /authorize success path to
        record the OIDC flow state under the freshly-created SSO
        session and issue an auth code. Returns ``(oidc_session,
        authcode)``; the plaintext authcode lives only in the
        return value -- only its SHA-256 hash is persisted.
        """
        from otpme.lib.session.oidc_session import OIDCSession
        client_obj = backend.get_object(object_type="client",
                                        uuid=client_uuid)
        if not client_obj:
            msg = _("Unknown OIDC client UUID: {uuid}")
            msg = msg.format(uuid=client_uuid)
            raise OTPmeException(msg)
        oidc_session = OIDCSession(username=self.username,
                                access_group=client_obj.access_group,
                                token=self.auth_token,
                                temp_pass=self.temp_pass,
                                client=client_uuid,
                                client_ip=self.client_ip,
                                scope=scope,
                                nonce=nonce,
                                redirect_uri=redirect_uri,
                                code_challenge=code_challenge,
                                code_challenge_method=code_challenge_method)
        # What the login proved beyond its token (amr of the ID token).
        oidc_session.extra_amr = list(self.extra_amr or [])
        authcode = secrets.token_urlsafe(32)
        oidc_session.set_authcode(authcode, expires_in=ttl)
        # Pass on timeouts.
        timeout = None
        unused_timeout = None
        session_ag = backend.get_object(uuid=self.access_group_uuid)
        if session_ag and session_ag.timeout_pass_on:
            timeout = session_ag.session_timeout
            unused_timeout = session_ag.unused_session_timeout
        # add() ends in write_config() so no separate write needed.
        # Both writes log their error and say False: without them there
        # is no code to give out. authd gave it all the same, and the
        # client found out at the exchange.
        if not oidc_session.add(timeout=timeout,
                                unused_timeout=unused_timeout):
            msg = _("Failed to write OIDC session.")
            raise OTPmeException(msg)
        if not self.add_child_session(oidc_session.uuid):
            # Not a child of ours, it would outlive our logout. The
            # client got no code, it has nothing to log out of.
            # The default callback gives back False on an error, it
            # does not raise. Left, the session only runs out: no code
            # was given out for it.
            try:
                if not oidc_session.delete(force=True, verify_acls=False,
                                           skip_backchannel=True):
                    raise OTPmeException("delete returned no success")
            except Exception as e:
                log_msg = _("Failed to remove OIDC session '{sid}': {err}", log=True)[1]
                log_msg = log_msg.format(sid=oidc_session.session_id, err=e)
                logger.warning(log_msg)
            msg = _("Failed to add OIDC session to its parent session.")
            raise OTPmeException(msg)
        emit_audit("OIDC", "session_attached",
                   parent_session=self.session_id,
                   child_session=oidc_session.session_id,
                   user=self.username,
                   client=client_obj.name,
                   client_uuid=client_uuid,
                   scope=scope,
                   redirect_uri=redirect_uri,
                   code_challenge_method=code_challenge_method,
                   ttl=ttl)
        return oidc_session, authcode

    # FIXME: create_child_sessions() creates all child sessions regardless if
    #        the token used for the request is allowed for the child
    #        session/accessgroup. Verification if the user/token is allowed for
    #        a session is done in session verification section. Maybe this
    #        behavior is a good idea because you can add permissions to access
    #        a child accessgroup/session after the user has logged in. (e.g. no
    #        re-login needed). A ugly side effect is the added amount of not used
    #        sessions to verify for each request.
    @object_lock()
    def create_child_sessions(
        self,
        groups_processed: Union[List,None]=None,
        offline_data_key: Union[str,None]=None,
        start_group: Union[object,None]=None,
        access_group: Union[str,None]=None,
        timeout: Union[int,None]=None,
        unused_timeout: Union[int,None]=None,
        ):
        """
        Walk through all child groups and add child sessions
        to parent session.
        """
        # If groups_processed is not set we where not called from ourselves
        # (see below in this method) so we create ourselves if needed and add
        # our accessgroup to groups_processed.
        if not groups_processed:
            # Add ourselves.
            if not self.exists():
                log_msg = _("Adding session '{session_name}'", log=True)[1]
                log_msg = log_msg.format(session_name=self.name)
                logger.debug(log_msg)
                # False on a backend error. Without the session there is
                # no login, and its child sessions would be in no
                # session: no logout would reach them.
                if not self.add(offline_data_key=offline_data_key,
                                timeout=timeout,
                                unused_timeout=unused_timeout):
                    log_msg = _("Failed to write session '{session_name}'.", log=True)[1]
                    log_msg = log_msg.format(session_name=self.name)
                    logger.warning(log_msg)
                    return False
                # Reload session config.
                self.exists()
            groups_processed = [ self.access_group ]
            access_group = self.access_group

        # From here on the session is there: False is "no session".
        # Create accessgroup instance.
        ag = backend.get_object(object_type="accessgroup",
                                    name=access_group,
                                    realm=self.realm,
                                    site=self.site)
        if not ag:
            return True

        # Start accessgroup used to pass on timeout values.
        if not start_group:
            start_group = ag

        # We only create sessions for enabled groups.
        if not ag.enabled:
            log_msg = _("Group '{group_name}' is disabled, will not create sessions.", log=True)[1]
            log_msg = log_msg.format(group_name=ag.name)
            logger.debug(log_msg)
            return True

        # Walk through all child sessions of the current accessgroup.
        for c in ag.childs(sessions=True):
            # FIXME: Should child sessions inherit client and client_ip from parent session?
            #        Currently they dont as for child sessions there was no direct client request
            client = None
            client_ip = None

            # Create child accessgroup instance.
            child_ag = backend.get_object(object_type="accessgroup",
                                            realm=self.realm,
                                            site=self.site,
                                            name=c)
            # Skip orphan groups.
            if not child_ag:
                continue
            # Only process enabled child groups.
            if not child_ag.enabled:
                continue

            # Create child session instance for each child accessgroup.
            child_session = Session(self.session_type,
                                    self.username,
                                    pass_hash=self.pass_hash,
                                    pass_hash_params=self.pass_hash_params,
                                    token=self.auth_token,
                                    access_group=c,
                                    client=client,
                                    client_ip=client_ip)
            # Add child session if it does not exist.
            if not child_session.exists():
                log_msg = _("Adding child session '{session_name}'.", log=True)[1]
                log_msg = log_msg.format(session_name=child_session.name)
                logger.debug(log_msg)
                if not child_session.add(timeout=timeout,
                                        unused_timeout=unused_timeout):
                    # The login goes on without this accessgroup.
                    log_msg = _("Failed to write child session '{session_name}'.", log=True)[1]
                    log_msg = log_msg.format(session_name=child_session.name)
                    logger.warning(log_msg)
                    continue

                # Only re-write the child config if the inherited timeouts
                # changed it. Session.add() already persists the object, so
                # an unconditional write_config() here duplicates a write and
                # a full index update for every child session.
                if start_group.timeout_pass_on:
                    child_session.timeout = start_group.session_timeout
                    child_session.unused_timeout = start_group.unused_session_timeout
                    child_session.write_config()
                # Add session to child sessions. The write below is a
                # second try: the link is in memory already.
                if not self.add_child_session(child_session.uuid) \
                and not self.write_config():
                    # Not a child of ours, it would outlive our logout.
                    self._remove_unlinked_child(child_session)
                    continue

            # Write config.
            self.write_config()

            # Skip already processed accessgroups.
            if c in groups_processed:
                continue

            # Add child accessgroup to list of already processed groups.
            groups_processed.append(c)

            # Create child sessions for this child session.
            child_session.create_child_sessions(groups_processed=groups_processed,
                                                start_group=start_group, access_group=c)
        return True

    @object_lock()
    def add(
        self,
        timeout: Union[int,None]=None,
        unused_timeout: Union[int,None]=None,
        offline_data_key: Union[str,None]=None
        ):
        """ Add a session. """
        # Set session creation time.
        self.creation_time = time.time()
        self.offline_data_key = offline_data_key

        if not timeout and not unused_timeout:
            # Get accessgroup instance to get timeout values from.
            ag = backend.get_object(object_type="accessgroup",
                                name=self.access_group,
                                realm=self.realm,
                                site=self.site)
            # FIXME: search accessgroup via backend.search!?
            #        what to do if accessgroup does not exist?
            # Get time values from accessgroup.
            if not ag:
                msg = _("Unknown accessgroup: {access_group}")
                msg = msg.format(access_group=self.access_group)
                raise OTPmeException(msg)
            # Set timeouts from accessgroup
            self.timeout = ag.session_timeout
            self.unused_timeout = ag.unused_session_timeout
        if timeout:
            self.timeout = timeout
        if unused_timeout:
            self.unused_timeout = unused_timeout

        self.add_index('creation_time', self.creation_time)
        self.add_index("session_id", self.session_id)
        self.add_index("user_uuid", self.user_uuid)
        self.add_index("token_uuid", self.auth_token)
        self.add_index("session_type", self.session_type)
        self.add_index("accessgroup", self.access_group_uuid)
        self.add_index("timeout", self.timeout)
        self.add_index("unused_timeout", self.unused_timeout)
        self.add_index('origin', self.origin)
        if self.client:
            self.add_index("client", self.client)
        if self.client_ip:
            self.add_index("client_ip", self.client_ip)
        if self.temp_pass:
            self.add_index("temp_pass", self.temp_pass)

        # Write session.
        result = self.write_config()
        # Set session last used time.
        self.last_used = time.time()
        # Audit logging.
        emit_audit("Session", "create",
                   type=self.session_type,
                   session=self.session_id,
                   user=self.username,
                   ag=self.access_group,
                   client=self.client,
                   ip=self.client_ip,
                   timeout=self.timeout,
                   unused_timeout=self.unused_timeout)
        return result

    @object_lock()
    def delete(
        self,
        force: bool=False,
        recursive: bool=False,
        verify_acls: bool=True,
        skip_backchannel_client: Union[str,None]=None,
        skip_backchannel: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Delete session.

        ``skip_backchannel_client``: UUID of an OIDC client whose
        OIDCSession (if found during a recursive cascade) should be
        deleted without firing a back-channel logout notification.
        Used during /end_session so the initiating RP isn't notified
        about a logout it just triggered itself.

        ``skip_backchannel``: when True, suppresses back-channel
        logout notifications for ALL OIDC child sessions during a
        recursive cascade. Used for hintless /end_session where we
        can't reliably identify which RP to notify -- killing the
        SSO session is correct, but blasting backchannel to every
        attached RP without a clear initiator is more disruptive
        than the spec requires and trips OIDC conformance tests
        that flag unsolicited backchannel hits.
        """
        if verify_acls and config.auth_token:
            if not config.auth_token.is_superuser():
                actor = None
                try:
                    actor = config.auth_token.rel_path
                except Exception:
                    pass
                # Try to get auth token of session.
                t = backend.get_object(object_type="token",
                                    uuid=self.auth_token)
                if not t:
                    emit_audit("AuthZ", "denied",
                               level='warning',
                               actor=actor,
                               object_type='session',
                               object=self.session_id,
                               method='delete',
                               reason='session_token_missing')
                    msg = _("Permission denied: Session token missing")
                    return callback.error(msg, exception=PermissionDenied)
                # Try to get session user.
                u = backend.get_object(object_type="user", uuid=t.owner_uuid)
                if not u:
                    emit_audit("AuthZ", "denied",
                               level='warning',
                               actor=actor,
                               object_type='session',
                               object=self.session_id,
                               method='delete',
                               reason='session_user_missing')
                    msg = _("Permission denied: Session user missing")
                    return callback.error(msg, exception=PermissionDenied)
                # Check if the current user is allowed to delete sessions of
                # the user.
                if not u.verify_acl("delete:session"):
                    emit_audit("AuthZ", "denied",
                               level='warning',
                               actor=actor,
                               object_type='session',
                               object=self.session_id,
                               session_user=u.name,
                               method='delete',
                               required_acls='delete:session')
                    msg = denied_msg(u, "delete:session")
                    return callback.error(msg, exception=PermissionDenied)

        # Get all child sessions.
        child_sessions = {}
        if self.child_sessions:
            for session_uuid in self.child_sessions:
                result = backend.search(object_type="session",
                                        attribute="uuid",
                                        value=session_uuid,
                                        return_type="instance")
                if not result:
                    continue
                s = result[0]
                child_sessions[s.name] = s

        if not force and config.auth_token:
            _cp = config.auth_token.confirmation_policy
            if child_sessions and _cp != "force":
                if recursive:
                    msg = _("Session '{session_name}' has child sessions:\n{child_sessions}\n Delete session and all child sessions?: ")
                else:
                    msg = _("Session '{session_name}' has child sessions:\n{child_sessions}\n Delete session AND LEAVE child sessions?: ")
                msg = msg.format(session_name=self.name, child_sessions=chr(10).join(child_sessions))
                answer = callback.ask(msg)
                if answer.lower() != "y":
                    return callback.abort()
            elif not child_sessions and _cp == "paranoid":
                msg = _("Delete session '{session_name}'?: ")
                msg = msg.format(session_name=self.name)
                answer = callback.ask(msg)
                if answer.lower() != "y":
                    return callback.abort()

        # Remove child sessions. One that is left does not keep this one:
        # a session left after a logout is worse than a child left, and
        # nobody would log it out again. The child runs out by its own
        # timeout (authd), and the caller gets told about it below.
        children_left = []
        if recursive:
            for x in child_sessions:
                session = child_sessions[x]
                # The default callback gives back False on an error, it
                # does not raise.
                try:
                    child_deleted = session.delete(recursive=recursive,
                                force=True,
                                verify_acls=verify_acls,
                                skip_backchannel_client=skip_backchannel_client,
                                skip_backchannel=skip_backchannel)
                except Exception as e:
                    config.raise_exception()
                    log_msg = _("Error removing child session '{session_name}': {error}", log=True)[1]
                    log_msg = log_msg.format(session_name=x, error=e)
                    logger.warning(log_msg)
                    child_deleted = False
                if not child_deleted:
                    children_left.append(x)

        try:
            backend.delete_object(self.oid,
                                cluster=True,
                                wait_for_cluster_writes=False)
        except UnknownObject:
            pass
        except Exception as e:
            config.raise_exception()
            msg = _("Error removing session '{session_name}': {error}")
            msg = msg.format(session_name=self.name, error=e)
            return callback.error(msg)

        # Audit logging.
        actor = None
        try:
            if config.auth_token:
                actor = config.auth_token.rel_path
        except Exception:
            pass
        emit_audit("Session", "delete",
                   type=self.session_type,
                   session=self.session_id,
                   user=self.username,
                   ag=self.access_group,
                   client=self.client,
                   recursive=recursive,
                   force=force,
                   actor=actor)
        if children_left:
            msg = _("Session '{session_name}' removed, but not its child sessions: {child_sessions}")
            msg = msg.format(session_name=self.name,
                            child_sessions=", ".join(children_left))
            return callback.error(msg)
        return callback.ok()

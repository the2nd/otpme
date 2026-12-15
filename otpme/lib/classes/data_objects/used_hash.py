# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
from typing import Union

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import oid
from otpme.lib import config
from otpme.lib.typing import match_class_typing
from otpme.lib.classes.otpme_object import OTPmeDataObject

REGISTER_BEFORE = []
REGISTER_AFTER = [
                "otpme.lib.classes.site",
                ]

def register():
    register_backend()

def register_backend():
    # Register index attributes.
    # A used hash is a record of a login, and a login is answered by
    # the home site of the user. Replay detection reads them there --
    # AuthHandler through User._get_used_sotp() -- and nowhere else.
    # conf_job and conf_result set expiry as well; confd reads it off
    # the job rather than the index. A session and a photo name their
    # user too, and a session its token, see there.
    #
    # Every subclass of UsedHash writes them, so all four are named.
    hash_types = ["used_otp",
                "used_sotp",
                "token_counter",
                "failed_pass"]
    config.register_index_attribute('user_uuid', sync=[],
                                    object_types=hash_types)
    config.register_index_attribute('token_uuid', sync=[],
                                    object_types=hash_types)
    config.register_index_attribute('expiry', sync=[],
                                    object_types=hash_types)
    config.register_index_attribute('accessgroup_uuid', sync=[],
                                    object_types=hash_types)
    config.register_index_attribute('session_uuid', sync=[],
                                    object_types=hash_types)

@match_class_typing
class UsedHash(OTPmeDataObject):
    """ Class that implements used hashes object. """
    def __init__(
        self,
        user_uuid: Union[str,None]=None,
        token_uuid: Union[str,None]=None,
        accessgroup_uuid: Union[str,None]=None,
        session_uuid: Union[str,None]=None,
        object_hash: Union[str,None]=None,
        counter: Union[int,None]=None,
        sync_time: Union[float,None]=None,
        expiry: Union[float,None]=None,
        object_id: Union[oid.OTPmeOid,None]=None,
        **kwargs,
        ):
        # Set our type (used in parent class).
        self.user_uuid = user_uuid
        self.token_uuid = token_uuid
        self.session_uuid = session_uuid
        self.accessgroup_uuid = accessgroup_uuid
        self.sync_time = sync_time
        self.object_hash = object_hash
        self.expiry = expiry
        self.counter = counter

        # Call parent class init.
        super().__init__(object_id=object_id, **kwargs)

    def _get_object_config(self):
        """ Get object config dict. """
        object_config = {
                        'USER_UUID'                 : {
                                                        'var_name'  : 'user_uuid',
                                                        'type'      : 'uuid',
                                                        'required'  : False,
                                                    },
                        'TOKEN_UUID'                : {
                                                        'var_name'  : 'token_uuid',
                                                        'type'      : 'uuid',
                                                        'required'  : False,
                                                    },
                        'SESSION_UUID'              : {
                                                        'var_name'  : 'session_uuid',
                                                        'type'      : 'uuid',
                                                        'required'  : False,
                                                    },
                        'ACCESSGROUP_UUID'          : {
                                                        'var_name'  : 'accessgroup_uuid',
                                                        'type'      : 'uuid',
                                                        'required'  : False,
                                                    },
                        'OBJECT_HASH'                 : {
                                                        'var_name'  : 'object_hash',
                                                        'type'      : str,
                                                        'required'  : True,
                                                        'encryption': config.disk_encryption,
                                                    },
                        'COUNTER'                   : {
                                                        'var_name'  : 'counter',
                                                        'type'      : int,
                                                        'required'  : False,
                                                        'encryption': config.disk_encryption,
                                                    },
                        'SYNC_TIME'                 : {
                                                        'var_name'  : 'sync_time',
                                                        'type'      : float,
                                                        'required'  : False,
                                                    },
                        'EXPIRY'                    : {
                                                        'var_name'  : 'expiry',
                                                        'type'      : float,
                                                        'required'  : False,
                                                    },
                        }

        return object_config

    def set_oid(self):
        """ Set our OID. """
        self.oid = oid.OTPmeOid(object_type=self.type,
                                realm=self.realm,
                                site=self.site,
                                user_uuid=self.user_uuid,
                                token_uuid=self.token_uuid,
                                accessgroup_uuid=self.accessgroup_uuid,
                                object_hash=self.object_hash)

    def _set_index(self):
        """ Add object reference UUIDs to index. """
        if self.user_uuid:
            self.add_index('user_uuid', self.user_uuid)
        if self.token_uuid:
            self.add_index('token_uuid', self.token_uuid)
        if self.accessgroup_uuid:
            self.add_index('accessgroup_uuid', self.accessgroup_uuid)
        if self.session_uuid:
            self.add_index('session_uuid', self.session_uuid)
        if self.expiry:
            self.add_index('expiry', self.expiry)

    def add(self):
        """ Add the object. """
        self._set_index()
        # Call base class add method.
        return super().add()

    def rebuild_index(self):
        """ The index anew out of the attributes of the object, as add()
        and the add() of the base class build it, not the INDEX of the
        config it was loaded from.

        For an object a host sends from an offline login (sync1.py): its
        INDEX said what the host wanted, and went into the index as it
        was. A token counter in the OID of its own token could name
        another token there, and get_token_counter() of that one took
        it as its highest and deleted its real ones.
        """
        self.index = {}
        self.index_journal = []
        self._set_index()
        self.update_index('create_time', self.create_time)
        self.update_index('realm_uuid', self.realm_uuid)
        self.update_index('site_uuid', self.site_uuid)
        self.add_index('origin', self.origin)
        # What write_config() writes.
        self.update_object_config()
        # They go into the index as well (SYNC_CHECKSUMS), as _write()
        # makes them. A new object gets a full index update: nothing to
        # put into a journal.
        self.update_sync_checksums()

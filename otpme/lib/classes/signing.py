# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import time

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import oid
from otpme.lib import json
from otpme.lib import stuff
from otpme.lib import config
from otpme.lib import backend
from otpme.lib import sign_key_cache
from otpme.lib.encoding.base import decode
from otpme.lib import encryption
from otpme.lib.classes.data_objects.revoked_signature import RevokedSignature

from otpme.lib.exceptions import *

logger = config.logger
#register_module("otpme.lib.classes.data_objects.revoked_signature")

def hash_sign_data(sign_data):
    """ Create sign data hash. """
    data_hash = stuff.gen_sha512(sign_data)
    return data_hash

def resolve_tags(tags, from_uuid=True):
    """ Resolve tags from UUID to OID and reverse. """
    object_tags = {}
    # Make sure we do not modify tags list we got. As strings: the
    # command line makes a number of "--tag 123", and an OID check of
    # an int ended in a traceback.
    tags = [str(x) for x in tags]
    for tag in list(tags):
        object_id = None
        object_uuid = None
        if not from_uuid:
            if oid.is_oid(tag):
                object_id = oid.get(tag)
                object_type = object_id.object_type

        if not object_id:
            try:
                object_type = tag.split(":")[0]
                object_xxx = tag.split(":")[1]
            except Exception:
                continue

        if object_type not in config.tree_object_types:
            continue

        try:
            x_list = object_tags[object_type]
        except Exception:
            x_list = []

        if from_uuid:
            if not stuff.is_uuid(object_xxx):
                msg = _("Invalid tag: {tag}")
                msg = msg.format(tag=tag)
                raise InvalidTag(msg)
            try:
                object_id = stuff.resolve_uuid(object_xxx)
            except UnknownUUID:
                x_list.append(object_xxx)
            else:
                x_list.append(object_id.full_oid)
        else:
            if not object_id:
                # <type>:<site>/<name> for an object of another site.
                # Without it only an OID could name one.
                search_site = config.site
                object_name = object_xxx
                site_given = False
                if "/" in object_xxx:
                    search_site, object_name = object_xxx.split("/", 1)
                    site_given = True
                result = stuff.search(object_type=object_type,
                                        attribute="name",
                                        value=object_name,
                                        realm=config.realm,
                                        site=search_site,
                                        return_type="full_oid")
                # Not in this site: in the whole realm. A group, user or
                # host name is unique there, and needs no site. A role
                # name is not (REALM_USER is in every site), so more than
                # one is refused; this site was asked first, so that
                # role:REALM_USER means the one of this site, as before.
                if not result and not site_given:
                    result = stuff.search(object_type=object_type,
                                            attribute="name",
                                            value=object_name,
                                            realm=config.realm,
                                            return_type="full_oid")
                    search_site = None
                if len(result) > 1:
                    sites = sorted(set(oid.get(x).site for x in result))
                    msg = _("Object in tag is in more than one site ({sites}), use <type>:<site>/<name>: {tag}")
                    msg = msg.format(sites=", ".join(sites), tag=tag)
                    raise InvalidTag(msg)
                if not result:
                    # Kept as it was written, it would be a tag no
                    # signature carries: a typo, or an object of another
                    # site, and nothing would check out anymore.
                    if search_site:
                        msg = _("Unknown object in tag (searched in site {site}): {tag}")
                        msg = msg.format(site=search_site, tag=tag)
                    else:
                        msg = _("Unknown object in tag: {tag}")
                        msg = msg.format(tag=tag)
                    raise InvalidTag(msg)
                object_id = result[0]
                object_id = oid.get(object_id)
            # An OID of an object that is not there: said as the name
            # above is, not as an UnknownOID the callers do not expect.
            try:
                object_uuid = stuff.resolve_oid(object_id)
            except UnknownOID:
                msg = _("Unknown object in tag: {tag}")
                msg = msg.format(tag=tag)
                raise InvalidTag(msg) from None
            tag_str = f"{object_type}:{object_uuid}"
            x_list.append(tag_str)
        # abc
        tags.remove(tag)
        object_tags[object_type] = x_list

    # Sort object tags by object type.
    sorted_tags = []
    for object_type in config.tree_object_types:
        try:
            x_list = object_tags[object_type]
        except Exception:
            continue
        sorted_tags += x_list
    sorted_tags += tags

    return sorted_tags

def drop_disabled_signers(signers):
    """ Remove the signers that are switched off. """
    for signer in list(signers):
        if signer.enabled:
            continue
        log_msg = _("Ignoring disabled signer: {signer_oid}", log=True)[1]
        log_msg = log_msg.format(signer_oid=signer.object_oid)
        logger.debug(log_msg)
        signers.remove(signer)
    return signers

def load_unpinned_signers(signers):
    """ Give a signer that does not pin its keys the keys it has now.

    A pinned signer keeps its keys in its file. One that is not pinned
    has none there, and nothing asked for them: it had no key to check
    a signature against, and every check that needed a signature from
    it failed. A signer whose user or role cannot be loaded is left
    out, the way a disabled one is. """
    for signer in list(signers):
        if signer.pinned:
            continue
        try:
            signer.load()
        except Exception as e:
            log_msg = _("Ignoring signer that cannot be loaded: {signer_oid}: {error}", log=True)[1]
            log_msg = log_msg.format(signer_oid=signer.object_oid, error=e)
            logger.warning(log_msg)
            signers.remove(signer)
    return signers

def get_signers(signer_type, username=None):
    """ Get signers configured for this host. """
    signers = _get_signers(signer_type, username=username)
    return load_unpinned_signers(signers)

def _get_signers(signer_type, username=None):
    """ The signers configured for this host, as their files say. """
    from otpme.lib.classes.command_handler import CommandHandler
    command_handler = CommandHandler(interactive=False)

    global_signers = command_handler.get_signers(signer_type=signer_type,
                                                private=False)
    if username is None:
        # Dropped here as well as below: a caller that asks for the
        # signers of this host without naming a user (confd, for one)
        # used to get the disabled ones along.
        return drop_disabled_signers(global_signers)

    force_signers_mapping = {
                            'token'         : "force_token_signers",
                            'key_script'    : "force_key_script_signers",
                            'agent_script'  : "force_agent_script_signers",
                        }
    try:
        force_signers_var = force_signers_mapping[signer_type]
        force_signers_para = config.find_conf_para_by_var(force_signers_var)
        force_signers_attr = getattr(config, force_signers_var)
        force_global_signers = True
    except Exception:
        force_signers_attr = None
        force_global_signers = False

    if force_signers_attr == False:
        force_global_signers = False
    elif isinstance(force_signers_attr, list):
        if username is not None:
            if username not in force_signers_attr:
                force_global_signers = False

    private_signers = None
    if signer_type in config.valid_private_signer_types:
        private_signers = command_handler.get_signers(signer_type=signer_type,
                                                    private=True,
                                                    username=username)
    signers = global_signers
    if force_global_signers:
        if private_signers:
            log_msg = _("Ignoring private signers because of {parameter} config file option.", log=True)[1]
            log_msg = log_msg.format(parameter=force_signers_para)
            logger.info(log_msg)
    else:
        if private_signers:
            signers = private_signers

    return drop_disabled_signers(signers)

def label_tags(tags, signature, object_label=None):
    """ The tags of a signature for a log message, the tag of the signed
    object by <object_label> where the caller gave one: on a host that
    tag stays a UUID when the object is not synced there (a script). """
    if not object_label:
        return list(tags)
    own_refs = {str(x) for x in (getattr(signature, "sign_ref", None),
                                getattr(signature, "sign_obj", None)) if x}
    return [object_label if str(x) in own_refs else x for x in tags]

def get_signature_info(signature, object_label=None):
    """ Describe the given signature for a log message.

    <object_label> names the signed object where the caller knows it: on
    a host the UUID of an object that is not synced there (a script)
    cannot be resolved, and the message said only the UUID. """
    try:
        sign_info = signature.get_sign_info()
    except Exception:
        # Without the signer/object OIDs the UUIDs have to do.
        if object_label:
            return f"{signature.signer_oid} for {object_label}"
        return signature.signer_oid
    tags = ",".join(label_tags(sign_info['tags'], signature, object_label))
    signer_oid = sign_info['signer_uuid']
    sign_ref = sign_info['sign_ref']
    if object_label:
        sign_ref = object_label
    return f"{signer_oid} for {sign_ref} (tags: {tags})"

def verify_signatures(signer_type, signers, signatures, sign_data,
    tags=None, login_interface=None, stop_on_fist_match=False,
    quiet=False, object_label=None):
    """
    Verify given signatures/data with the signers configured for this host.

    <quiet> leaves out the two lines a signature that verifies writes
    to the log. For a caller that runs again and again over the same
    unchanged data -- ssh.update_authorized_keys() rebuilds the
    authorized_keys of this host after every sync -- those say nothing
    beyond what the last run said. Nothing that goes wrong is kept
    quiet: a signature that does not verify is logged either way, and
    so is the refusal at the end.

    <object_label> names the signed object in what goes wrong, see
    get_signature_info().
    """
    found_valid_signature = False
    # Signatures we actually verified (e.g. signed by a signer we know).
    checked_signatures = 0
    # Why we skipped a signature. Without a valid one the caller has to
    # tell the user what was wrong with the ones we had.
    sign_errors = []
    for signer_uuid in signatures:
        if found_valid_signature:
            if stop_on_fist_match:
                break
        for sign_id in signatures[signer_uuid]:
            signature = signatures[signer_uuid][sign_id]['signature']
            sig = OTPmeSignature(signature=signature)
            if found_valid_signature:
                if stop_on_fist_match:
                    break
            for signer in signers:
                # Only verify signers/signatures that match.
                if sig.signer_uuid not in signer.signers:
                    continue

                checked_signatures += 1
                try:
                    signer.verify_signature(signature=sig,
                                            sign_data=sign_data,
                                            tags=tags,
                                            login_interface=login_interface,
                                            quiet=quiet,
                                            object_label=object_label)
                except (VerificationFailed,
                        SignatureRevoked,
                        FaultySignature,
                        InvalidPublicKey) as e:
                    # A signature that does not hold, for what it says
                    # or for what was done with it since: an answer, not
                    # a bug, so no raise_exception() as below.
                    # Resolved in the error paths only: it costs a lookup
                    # per signature and only a failure needs the details.
                    sign_info = get_signature_info(sig, object_label)
                    log_msg = _("Failed to verify signature: {sign_info}: {e}", log=True)[1]
                    log_msg = log_msg.format(sign_info=sign_info, e=e)
                    logger.warning(log_msg)
                    sign_errors.append(f"{sign_info}: {e}")
                    continue
                except NoTagsMatch as e:
                    # A signature that does not match the tags we ask for
                    # is the normal case for an object with more than one
                    # signature.
                    sign_info = get_signature_info(sig, object_label)
                    log_msg = _("Ignoring signature: {sign_info}: {e}", log=True)[1]
                    log_msg = log_msg.format(sign_info=sign_info, e=e)
                    logger.debug(log_msg)
                    sign_errors.append(f"{sign_info}: {e}")
                    continue
                except Exception as e:
                    config.raise_exception()
                    sign_info = get_signature_info(sig, object_label)
                    log_msg = _("Error verifying signature: {sign_info}: {e}", log=True)[1]
                    log_msg = log_msg.format(sign_info=sign_info, e=e)
                    logger.warning(log_msg)
                    sign_errors.append(f"{sign_info}: {e}")
                    continue
                found_valid_signature = True
                if stop_on_fist_match:
                    break

    if not found_valid_signature:
        if not checked_signatures:
            msg = _("No signature from a configured signer found.")
            raise OTPmeException(msg)
        msg = _("No valid signature found.")
        if sign_errors:
            sign_errors = ", ".join(sign_errors)
            msg = f"{msg} {sign_errors}"
        raise OTPmeException(msg)


class OTPmeSigner(object):
    """ OTPme signer class. """
    # Object types that can be used get
    # public keys to verify signatures.
    supported_signers = [
                            'user',
                            'role',
                            ]
    # Object types that can be signed.
    supported_signer_types = [
                                'token',
                                'key_script',
                                'push_script',
                                'auth_script',
                                'login_script',
                                'agent_script',
                                'backup_script',
                                'share_script',
                                # Host configuration management: one type
                                # per kind of job, so that the right to
                                # install a package is not also the right
                                # to swap the signers of a host. See
                                # data_objects/conf_job.py.
                                'repo_mgmt',
                                'sw_mgmt',
                                'signer_mgmt',
                                'service_mgmt',
                                'file_mgmt',
                                'host_mgmt',
                                # A shell on the host. Its own type on
                                # purpose: whoever may install a package
                                # is not thereby allowed to log in.
                                'remote_access',
                                # password_store_members: whose users get
                                # the key of a password, see otpme-pass.
                                'password',
                                ]

    def __init__(self, uuid=None, object_uuid=None,
        signer_type=None, pinned=False, tags=None,
        verify_token_opts=True, allow_throwaway_key=False):
        # Handle UUID.
        if not uuid:
            uuid = stuff.gen_uuid()
        if not stuff.is_uuid(uuid):
            msg = _("Invalid UUID: {uuid}")
            msg = msg.format(uuid=uuid)
            raise OTPmeException(msg)

        # Get logger.
        self.logger = config.logger
        self.uuid = uuid
        self.enabled = True

        # The signer object UUID.
        self.object_uuid = object_uuid
        # The signer object OID.
        self.object_oid = None
        # The signer type (e.g. token or auth_script).
        self.signer_type = signer_type
        # Tags of this signer.
        self.tags = tags
        # Indicates that the signer is pinned (e.g. inclues public key).
        self.pinned = pinned
        # Indicates that the signature must also include the token options
        # (e.g. command=) the SSH key is used with. A key without options
        # has no options tag to ask for, so this only applies to keys that
        # are used with options.
        self.verify_token_opts = verify_token_opts
        # Indicates that this signer may ask for a remote access session
        # on a key the job itself brings, instead of on a key this host
        # already holds for the user. Two things are needed for the
        # second kind -- the signature of the job and a key in
        # authorized_keys -- and only one for the first, so the host
        # says who may ask for it. Off unless somebody with root on this
        # host said otherwise, see confd/job.py check_throwaway_key().
        self.allow_throwaway_key = allow_throwaway_key

        # All signers with public keys.
        self.signers = {}
        # Attributes for loads()/dumps().
        self._attributes = [
                            'uuid',
                            'tags',
                            'pinned',
                            'enabled',
                            'object_uuid',
                            'signer_type',
                        ]
        # Attributes added after the first signers were written. A signers
        # file without them is still valid, so loads() must not require
        # them.
        self._optional_attributes = [
                            'verify_token_opts',
                            'allow_throwaway_key',
                        ]

    def __repr__(self):
        # We need a string when object is used as dict key!
        return self.__str__()

    def __hash__(self):
        return hash(self.__str__())

    def __str__(self):
        tags = None
        if self.tags is not None:
            tags = ",".join(self.tags)
        msg = (f"OTPmeSigner(type={self.signer_type}, object_oid={self.object_oid}, tags={tags})")
        return msg

    def __eq__(self, other):
        return self.__str__() == other.__str__()

    def __ne__(self, other):
        return self.__str__() != other.__str__()

    def __lt__(self, other):
        self_str = self.__str__()
        other_str = other.__str__()
        x = [self_str, other_str]
        x = sorted(x)
        if x[0] == self_str:
            return True
        return False

    def replace(self, s, r):
        return self.__str__().replace(s, r)

    def enable(self):
        """ Enable signer. """
        self.enabled = True

    def disable(self):
        """ Disable signer. """
        self.enabled = False

    def load(self, keep_gone=False):
        """ Load signer(s).

        With <keep_gone> a signer the current state no longer backs is
        left as it is: a user or role that was deleted, and a member a
        role does not have anymore, whether they were deleted or taken
        out of it. What they signed is out there -- the key script of an
        offline token, an agent script -- and still has to validate, so
        losing the key that was pinned for them is a decision, not
        something an update does on its own.
        """
        log_msg = _("Loading signer...", log=True)[1]
        self.logger.debug(log_msg)

        if not stuff.is_uuid(self.object_uuid):
            msg = _("Invalid signer UUID: {uuid}")
            msg = msg.format(uuid=self.object_uuid)
            raise UnknownObject(msg)

        if self.signer_type not in self.supported_signer_types:
            msg = _("Invalid signer type: {signer_type}")
            msg = msg.format(signer_type=self.signer_type)
            raise OTPmeException(msg)

        # Get OID
        object_id = None
        try:
            object_id = stuff.resolve_uuid(self.object_uuid)
        except UnknownUUID as e:
            if not keep_gone or not self.object_oid:
                msg = _("Unknown object: {object_uuid}")
                msg = msg.format(object_uuid=self.object_uuid)
                raise UnknownObject(msg) from e
        except Exception as e:
            msg = _("Unable to resolve UUID to OID: {object_uuid}: {e}")
            msg = msg.format(object_uuid=self.object_uuid, e=e)
            raise UnknownObject(msg) from e

        if not object_id:
            if keep_gone and self.object_oid:
                # The user or role is gone. What we know of it stays:
                # the OID we cached and the keys we pinned.
                log_msg = _("Signer object was deleted, keeping it: {object_oid}", log=True)[1]
                log_msg = log_msg.format(object_oid=self.object_oid)
                self.logger.info(log_msg)
                return
            msg = _("Unknown user/role: {uuid}")
            msg = msg.format(uuid=self.object_uuid)
            raise UnknownObject(msg)

        self.object_oid = object_id

        # Check object type.
        object_type = object_id.object_type
        if object_type not in self.supported_signers:
            msg = _("A signer is a user or a role, not: {object_id}")
            msg = msg.format(object_id=object_id)
            raise OTPmeException(msg)

        # For users we are done here.
        if object_type == "user":
            public_key = self.get_signer_key(self.object_uuid)
            signer = {
                        'oid'           : object_id.full_oid,
                        'uuid'          : self.object_uuid,
                        'public_key'    : public_key,
                    }
            self.signers[self.object_uuid] = signer
            return

        # For roles we have to check each member.
        role_members = self.get_role_members(object_id)
        members = {}
        for x_uuid in role_members:
            x_oid = role_members[x_uuid]
            try:
                x_key = self.get_signer_key(x_uuid)
            except Exception:
                # Ignore users without public key.
                continue
            signer = {
                        'oid'           : x_oid.full_oid,
                        'uuid'          : x_uuid,
                        'public_key'    : x_key,
                    }
            members[x_uuid] = signer
        if keep_gone:
            for x_uuid in self.signers:
                if x_uuid in members:
                    continue
                members[x_uuid] = self.signers[x_uuid]
                log_msg = _("Member of role is gone, keeping the key: {oid}", log=True)[1]
                log_msg = log_msg.format(oid=self.signers[x_uuid]['oid'])
                self.logger.info(log_msg)
        self.signers = members

        log_msg = _("Loaded {count} users from role: {object_id}", log=True)[1]
        log_msg = log_msg.format(count=len(role_members), object_id=object_id)
        self.logger.debug(log_msg)

    def loads(self, data):
        """ Load signer from string. """
        # Decode signer.
        try:
            signer_dict = json.decode(data, "base64")
        except Exception as e:
            msg = _("Found faulty signer")
            raise OTPmeException(msg) from e
        # Get data from signer info.
        for attr in self._attributes:
            if not attr in signer_dict:
                msg = _("Signer data misses attribute: {attr}")
                msg = msg.format(attr=attr)
                raise OTPmeException(msg)
            # Set value.
            value = signer_dict[attr]
            setattr(self, attr, value)

        # Keep the default of attributes the signers file does not have.
        for attr in self._optional_attributes:
            if attr not in signer_dict:
                continue
            setattr(self, attr, signer_dict[attr])

        object_oid = signer_dict['object_oid']
        object_oid = oid.get(object_id=object_oid)
        self.object_oid = object_oid

        # Load signers if pinned.
        if not self.pinned:
            return
        self.signers = signer_dict['signers']

    def dumps(self):
        """ Dump signer. """
        dump_data = {}
        for attr in self._attributes + self._optional_attributes:
            value = getattr(self, attr)
            dump_data[attr] = value
        dump_data['object_oid'] = self.object_oid.full_oid
        if self.pinned:
            dump_data['signers'] = self.signers
        signer_string = json.encode(data=dump_data,
                                    encoding="base64")
        return signer_string

    def get_sign_info(self):
        """ Resolve UUIDs to object OIDs. """
        sign_info = {}
        uuid_attributes = [
                            'object_uuid',
                        ]

        for x in self._attributes:
            if x in uuid_attributes:
                uuid = getattr(self, x)
                try:
                    object_id = stuff.resolve_uuid(uuid)
                except UnknownUUID:
                    sign_info[x] = uuid
                else:
                    sign_info[x] = object_id.full_oid
                continue

            if x != "tags":
                continue

            tags = resolve_tags(self.tags)
            sign_info[x] = tags

        return sign_info

    def check_outdated(self, uuid=None):
        """
        Check if the signer object or the key of the given
        signer is outdated.
        """
        deleted_val = "deleted"
        removed_val = "removed"
        outdated_val = "outdated"
        no_key_val = "no key"
        # Get copy of this signer object to update and compare.
        c_signer = self.__class__(object_uuid=self.object_uuid,
                                signer_type=self.signer_type,
                                pinned=self.pinned,
                                tags=self.tags)
        # Try to load copy of signer. This will resolve sigern UUIDs etc.
        # and will fail if the signer does not exist anymore.
        try:
            c_signer.load()
        except UnknownObject as e:
            log_msg = _("Unable to load object: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.warning(log_msg)
            config.raise_exception()
            return deleted_val
        except OTPmeException as e:
            # A user without a sign key: there is nothing to compare the
            # pinned key with. Said for this signer, instead of the whole
            # of show_signer stopping over it.
            log_msg = _("Unable to load signer: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.warning(log_msg)
            return no_key_val

        # Check if signer object (e.g. role) itself is outdated.
        if not uuid:
            object_outdated = False
            if self != c_signer:
                object_outdated = True
            # Only pinned signers include signers (role members).
            if self.pinned:
                if self.signers != c_signer.signers:
                    object_outdated = True
            if object_outdated:
                return outdated_val
            return False

        # Check if signer key is outdated.
        try:
            x_signer_key = self.signers[uuid]['public_key']
        except Exception:
            msg = _("Invalid signer UUID: {uuid}")
            msg = msg.format(uuid=uuid)
            raise OTPmeException(msg) from None

        if uuid not in c_signer.signers:
            # Gone from the role either way, but for two reasons that
            # are not the same: somebody took them out, or the user does
            # not exist anymore. The second keeps its pinned key.
            if self.user_is_deleted(uuid):
                return deleted_val
            return removed_val

        c_signer_key = c_signer.signers[uuid]['public_key']
        if x_signer_key != c_signer_key:
            return outdated_val

        return False

    def user_is_deleted(self, uuid):
        """ Whether the user of the given UUID is gone.

        Told apart from a user who is only no longer a member of the
        role: the first keeps the key that was pinned for them, the
        second does not.
        """
        try:
            object_id = stuff.resolve_uuid(uuid)
        except UnknownUUID:
            return True
        except Exception:
            # Whether it exists is not answered, so do not act as if it
            # did not.
            return False
        return not object_id

    def get_signer_key(self, uuid):
        """ Get signer public key. """
        # Try to get cached signing key.
        cached_pkey = sign_key_cache.get_cache(user_uuid=uuid)
        if not cached_pkey:
            msg = _("No signing key found for user: {uuid}")
            msg = msg.format(uuid=uuid)
            raise OTPmeException(msg)
        return cached_pkey

    def get_role_members(self, object_id):
        """ Get role members. """
        # For roles we need to get its members.
        from otpme.lib.classes.command_handler import CommandHandler
        role_members = {}
        role_name = object_id.name
        if config.use_backend:
            r = backend.get_object(object_id=object_id)
            for user_uuid in r.get_token_users(return_type="uuid"):
                user_oid = backend.get_oid(user_uuid,
                                        object_type="user",
                                        instance=True)
                if not user_oid:
                    continue
                role_members[user_uuid] = user_oid
        else:
            command_handler = CommandHandler(interactive=False)
            # FIXME: how to make sure to get role users from correct site???
            for x in command_handler.get_role_users(role_name=role_name,
                                                    return_type="uuid"):
                user_oid = stuff.resolve_uuid(x)
                if not user_oid:
                    continue
                role_members[x] = user_oid

        return role_members

    def verify_signature(self, signature, sign_data,
        tags=None, login_interface=None, quiet=False, object_label=None):
        """ Verify signature.

        <quiet> leaves out the two lines below, for a caller that
        verifies the same thing again on every run, see
        verify_signatures(). <object_label> names the signed object in
        them, see label_tags().
        """
        if signature.signer_uuid not in self.signers:
            msg = _("Signature not singed by this signer.")
            raise VerificationFailed(msg)

        # No data check here: signature.verify() below does it, and it
        # does it after the tag check. Else a signature that was made for
        # other tags (e.g. another host) would be reported as a data
        # mismatch instead of simply not being the one we are looking for.

        # Get signer key etc.
        entry = self.signers[signature.signer_uuid]
        object_oid = entry['oid']
        signer_key = entry['public_key']

        # Make sure we add additional tags to check for.
        check_tags = list(self.tags)
        if tags:
            for x in tags:
                # The token options tag is built from the options the
                # caller (e.g. ssh.py) parsed. An option that is not valid
                # anymore is dropped there, so the tag can differ from the
                # one that was signed. A signer may opt out of this check
                # (add_signer --no-verify-token-opts).
                if x.startswith("options:") and not self.verify_token_opts:
                    continue
                if x in check_tags:
                    continue
                check_tags.append(x)

        tags = label_tags(resolve_tags(signature.tags), signature, object_label)
        tags_str = ", ".join(tags)
        if not quiet:
            log_msg = _("Verifying signature: {oid} ({tags})", log=True)[1]
            log_msg = log_msg.format(oid=object_oid, tags=tags_str)
            self.logger.info(log_msg)

        signature.verify(signer_key,
                        sign_data,
                        tags=check_tags,
                        login_interface=login_interface)

        if not quiet:
            log_msg = _("Found valid signature: {oid} ({tags})", log=True)[1]
            log_msg = log_msg.format(oid=object_oid, tags=tags_str)
            self.logger.info(log_msg)

class OTPmeSignature(object):
    """ OTPme signature class. """
    def __init__(self, signature=None, signer_uuid=None,
        signer_oid=None, sign_obj=None, sign_data=None,
        tags=None, sign_ref=None):
        """ Init. """
        if not signature and not tags:
            msg = _("Need <tags>.")
            raise OTPmeException(msg)

        # Get logger.
        self.logger = config.logger

        self.uuid = stuff.gen_uuid()

        # The signer UUID.
        self.signer_uuid = signer_uuid
        # The signer OID.
        self.signer_oid = signer_oid
        # Tags of this signature.
        self.tags = tags
        # The object UUID this signature belongs to (e.g. script).
        self.sign_obj = sign_obj
        # The object UUID this signature was created for
        # (e.g. role, token, script).
        self.sign_ref = sign_ref
        # The data to be signed (e.g. script or SSH public key).
        self.sign_data = None
        # The RSA signature data.
        self.signature = None

        # Create signature ID.
        if self.tags:
            # Sort tags (needed for sign ID).
            self.tags.sort()
            self.sign_id = stuff.gen_sha256(",".join(self.tags))

        # Generate sign data hash.
        if sign_data:
            sign_data_hash = hash_sign_data(sign_data)
            self.sign_data = sign_data_hash


        # Attributes added to the sign template.
        self._attributes = [
                            'uuid',
                            'tags',
                            'sign_id',
                            'sign_obj',
                            'sign_ref',
                            'signer_uuid',
                        ]
        if signature:
            self.loads(signature)

    def __repr__(self):
        # We need a string when object is used as dict key!
        return self.__str__()

    def __hash__(self):
        return hash(self.__str__())

    def __str__(self):
        return self.uuid

    def __eq__(self, other):
        return self.__str__() == other.__str__()

    def __ne__(self, other):
        return self.__str__() != other.__str__()

    def replace(self, s, r):
        return self.__str__().replace(s, r)

    def loads(self, signature):
        """ Load signature. """
        log_msg = _("Loading signature...", log=True)[1]
        self.logger.debug(log_msg)
        # Decode signature.
        try:
            sig = json.decode(signature, "base64")
            sign_info = sig['sign_info']
            self.signature = sig['signature']
            self.signer_oid = sig['signer_oid']
            self.sign_data = sig['sign_data']
        except Exception as e:
            config.raise_exception()
            msg = _("Found faulty signature")
            raise OTPmeException(msg) from e
        # Get data from signature info.
        for attr in self._attributes:
            if not attr in sign_info:
                msg = _("Signature data misses attribute: {attr}")
                msg = msg.format(attr=attr)
                raise OTPmeException(msg)
            # Set value.
            value = sign_info[attr]
            setattr(self, attr, value)

    def dumps(self):
        """ Dump signature. """
        template = self.build_sign_template()
        dump_data = {
                        'sign_info'     : template,
                        'sign_data'     : self.sign_data,
                        'signature'     : self.signature,
                        'signer_oid'    : self.signer_oid,
                    }
        sign_string = json.encode(data=dump_data,
                                encoding="base64")
        return sign_string

    def get_sign_info(self):
        """ Resolve UUIDs from signature and tags to object OIDs. """
        sign_info = self.build_sign_template()

        uuid_attributes = [
                            'sign_obj',
                            'sign_ref',
                            'signer_uuid',
                        ]

        for x in dict(sign_info):
            if x in uuid_attributes:
                uuid = sign_info[x]
                if uuid is None:
                    continue
                try:
                    object_id = stuff.resolve_uuid(uuid)
                except UnknownUUID:
                    sign_info[x] = uuid
                else:
                    sign_info[x] = object_id.full_oid
                continue

            if x != "tags":
                continue

            tags = resolve_tags(self.tags)
            sign_info[x] = tags

        return sign_info

    def add_sign(self, data):
        """ Add signature data. """
        try:
            self.get_sign_info()
        except InvalidTag as e:
            msg = _("Unable to add signature data: {e}")
            msg = msg.format(e=e)
            raise e(msg) from e
        except Exception as e:
            msg = _("Unknown error adding signature data: {e}")
            msg = msg.format(e=e)
            raise e(msg) from e
        self.signature = data

    def revoke(self):
        """ Revoke this signature. """
        tags_str = resolve_tags(self.tags)
        tags_str = ", ".join(tags_str)
        log_msg = _("Revoking signature: {signer_oid} ({tags})", log=True)[1]
        log_msg = log_msg.format(signer_oid=self.signer_oid, tags=tags_str)
        self.logger.debug(log_msg)
        # Get signature hash.
        signature_hash = self.get_sign_hash()
        # Build revoked object.
        revoked_signature = RevokedSignature(signer=self.signer_oid,
                                            sign_ref=self.sign_ref,
                                            sign_tags=self.tags,
                                            signer_uuid=self.signer_uuid,
                                            signature_hash=signature_hash,
                                            revoked_object=self.sign_obj,
                                            revocation_time=time.time(),
                                            realm=config.realm,
                                            site=config.site)
        # Write revocation object.
        try:
            revoked_signature.add()
        except Exception as e:
            msg = _("Error writing signature revocation object: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

    def get_sign_template(self):
        """ Return sign template as json/base64 string. """
        sign_template = self.build_sign_template()
        sign_template = json.encode(data=sign_template,
                                    sort_keys=True,
                                    encoding="base64")
        return sign_template

    def get_sign_hash(self):
        """ Build signature hash for OID. """
        # Build hash of signature.
        sign_dump = self.dumps()
        signature_hash = stuff.gen_sha256(sign_dump)
        return signature_hash

    def build_sign_template(self):
        """ Build JSON sign template with given tags. """
        sign_template = {
                    'sign_id'       : self.sign_id,
                    'tags'          : list(self.tags),
                    'uuid'          : self.uuid,
                    'sign_obj'      : self.sign_obj,
                    'sign_ref'      : self.sign_ref,
                    'signer_uuid'   : self.signer_uuid,
                    'sign_data'     : self.sign_data,
                    }
        return sign_template

    def build_revocation_oid(self):
        """ Build signature revocation OID. """
        # Build revocation OID.
        signature_hash = self.get_sign_hash()
        object_id = oid.get(object_type="revoked_signature",
                            realm=config.realm,
                            site=config.site,
                            signer_uuid=self.signer_uuid,
                            signature_hash=signature_hash)
        return object_id

    def check_revoked(self):
        """ Check if signature was revoked. """
        sign_oid = self.build_revocation_oid()
        if not stuff.object_exists(sign_oid):
            return
        msg = _("Signature revoked.")
        raise SignatureRevoked(msg)

    def check_tags(self, tags, login_interface=None):
        """ Check if given tags match signature tags. """
        # Get login interface tags.
        login_interfaces = []
        # Create copy of signature tags to be modified while verifying.
        # We need this below when removing the login_interfaces tag.
        verify_tags = list(self.tags)
        if login_interface:
            found_login_interface_tag = False
            duplicate_login_interfaces_tag = False
            for x in list(verify_tags):
                if not x.startswith("login_interfaces:"):
                    continue
                if found_login_interface_tag:
                    duplicate_login_interfaces_tag = True
                    break
                found_login_interface_tag = True
                login_interface_tag = x
                login_interfaces = login_interface_tag.split(":")[1:]
                verify_tags.remove(x)

            if duplicate_login_interfaces_tag:
                msg = _("Ignoring invalid signature: More than one login_interfaces tag found.")
                raise OTPmeException(msg)

            if login_interfaces:
                login_interface_neg = f"-{login_interface}"
                if login_interface_neg in login_interfaces:
                    msg = _("Ignoring signature: Login interface denied by signature tag: {login_interface_tag}")
                    msg = msg.format(login_interface_tag=login_interface_tag)
                    raise OTPmeException(msg)
                if login_interface not in login_interfaces:
                    msg = _("Ignoring signature: Login interface not allowed by signature tag: {login_interface_tag}")
                    msg = msg.format(login_interface_tag=login_interface_tag)
                    raise OTPmeException(msg)

        # Sort tags.
        verify_tags.sort()

        # Check if the signature includes all the requested tags.
        failed_tags = []
        found_valid_sign_tags = True
        for tag in tags:
            if tag in verify_tags:
                continue
            failed_tags.append(tag)
            found_valid_sign_tags = False

        if failed_tags and not found_valid_sign_tags:
            failed_tags = resolve_tags(failed_tags)
            msg = _("Signature tags do not match: {failed_tags}")
            msg = msg.format(failed_tags=','.join(failed_tags))
            raise NoTagsMatch(msg)

    def verify_signature(self, public_key):
        """ Verify signature. """
        # Check if signature was revoked.
        self.check_revoked()
        # Load users public key via the algo-dispatching factory.
        try:
            key = decode(public_key, "base64")
            key = encryption.load_public_key(key)
        except Exception as e:
            msg = _("Unable to load public key: {e}")
            msg = msg.format(e=e)
            raise InvalidPublicKey(msg) from e

        # Verify signature.
        sign_template = self.get_sign_template()
        try:
            signature = decode(self.signature, "base64")
        except Exception as e:
            msg = _("Unable to decode signature: {e}")
            msg = msg.format(e=e)
            raise FaultySignature(msg) from e

        try:
            verify_status = key.verify(signature, sign_template)
        except Exception as e:
            msg = _("Ignoring faulty signature: {e}")
            msg = msg.format(e=e)
            raise FaultySignature(msg) from e

        if not verify_status:
            msg = _("Invalid signature.")
            raise VerificationFailed(msg)

    def verify(self, public_key, sign_data, tags=None, login_interface=None):
        """ Verify signature and tags. """
        # FIXME: how to handle signature check cache?
        ## Check cache.
        #cache_result = self.verify_sign_cache(check_signers,
        #                                    description=description)
        #if cache_result != None:
        #    return cache_result

        # Tags first: a signature that was made for other tags (e.g.
        # another host) is simply not the one we are looking for, and
        # saying that is more helpful than complaining about its data.
        if tags:
            self.check_tags(tags, login_interface=login_interface)

        # Verify signature data (hash). Without this check the signature
        # is not bound to the data we verify: the cryptographic signature
        # covers the sign template, which carries the hash the signer
        # signed, not the data in front of us.
        sign_data_hash = hash_sign_data(sign_data)
        if self.sign_data != sign_data_hash:
            # The tags matched, so this signature was meant for what we
            # verify -- but not for this version of it.
            msg = _("Signature data mismatch: signed data {signed_hash}, data to verify {verify_hash}")
            msg = msg.format(signed_hash=self.sign_data[0:16],
                            verify_hash=sign_data_hash[0:16])
            raise VerificationFailed(msg)

        self.verify_signature(public_key)

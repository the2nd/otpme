# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import glob
import socket

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import stuff
from otpme.lib import config
from otpme.lib import backend
from otpme.lib import filetools
from otpme.lib import multiprocessing

from otpme.lib.exceptions import *

logger = config.logger

REGISTER_BEFORE = []
REGISTER_AFTER = []

def host_data_getter(self):
    """ Host data (e.g. cert, key, secret, CRLs etc.). """
    from otpme.lib.multiprocessing import host_data
    # Make sure host data is (re)loaded (e.g. if cache was down).
    try:
        host_data['name']
    except Exception:
        try:
            update_data()
        except Exception as e:
            if not config.realm_join:
                log_msg = _("Failed to load host data: {e}", log=True)[1]
                log_msg = log_msg.format(e=e)
                logger.critical(log_msg)
                config.raise_exception()
    return host_data

def register():
    multiprocessing.register_shared_dict("host_data")
    config.register_property(name="host_data", getx=host_data_getter)

def get_cert_file(realm, site):
    site_cert_dir = os.path.dirname(config.ssl_site_cert_file)
    site_cert_filename = config.ssl_site_cert_file.format(realm=realm, site=site)
    site_cert_file = os.path.join(site_cert_dir, site_cert_filename)
    return site_cert_file

def remove_site_cert(realm, site):
    """ Remove the pinned cert of a site that was deleted.

    A site cert on disk is pinned, and a sync never replaces it (see
    write_site_certs()). A new site of the same name has a new cert,
    and the old file made every connection to it fail ("Failed to
    decrypt preauth key", otpme-dev, koeln.files, 2026-12-23). Without
    the file the next sync pins the cert of the new site.

    A deleted site needs no cert. A file that cannot be removed is
    logged: the site is deleted all the same.
    """
    site_cert_file = get_cert_file(realm=realm, site=site)
    try:
        os.remove(site_cert_file)
    except FileNotFoundError:
        return
    except OSError as e:
        log_msg = _("Failed to remove site certificate: {site_cert_file}: {error}", log=True)[1]
        log_msg = log_msg.format(site_cert_file=site_cert_file, error=e)
        logger.warning(log_msg)

def get_site_cert_files():
    """ The site certs in the SSL dir, of every site.

    Found by name and CN together: an offline leave does not know the
    realm, and a file of the admin that happens to have a dash in its
    name is not ours to touch.
    """
    from otpme.lib.pki.utils import get_cn
    site_cert_dir = os.path.dirname(config.ssl_site_cert_file)
    site_cert_files = []
    for x_file in glob.glob(os.path.join(glob.escape(site_cert_dir), "*-*.pem")):
        try:
            with open(x_file, "r") as fd:
                cert_cn = get_cn(fd.read())
        except Exception:
            continue
        # The CN is <site>.<realm>, and a sub site has a dot in its name
        # (berlin.files): try every place the two may be split at.
        parts = cert_cn.split(".")
        for i in range(1, len(parts)):
            site = ".".join(parts[:i])
            realm = ".".join(parts[i:])
            if get_cert_file(realm=realm, site=site) == x_file:
                site_cert_files.append(x_file)
                break
    return site_cert_files

def get_ssl_file_perms():
    # Realm users group may not exist (e.g. on realm init)
    try:
        stuff.group_exists(config.realm_users_group)
        realm_users_group = config.realm_users_group
    except Exception:
        realm_users_group = config.group

    files = {
            config.ssl_cert_file    : {
                                        'file_owner'    : config.user,
                                        'file_group'    : realm_users_group,
                                        'file_mode'     : 0o640,
                                    },
            config.ssl_key_file    : {
                                        'file_owner'    : config.user,
                                        'file_group'    : realm_users_group,
                                        'file_mode'     : 0o640,
                                    },
            config.ssl_ca_file    : {
                                        'file_owner'    : config.user,
                                        'file_group'    : realm_users_group,
                                        'file_mode'     : 0o640,
                                    },
            # We need this as user/group "otpme" with 0o644 because its updated from hostd.
            config.ssl_site_cert_file    : {
                                        'file_owner'    : config.user,
                                        'file_group'    : config.group,
                                        'file_mode'     : 0o644,
                                    },
            config.host_key_file    : {
                                        'file_owner'    : config.user,
                                        'file_group'    : "root",
                                        'file_mode'     : 0o600,
                                    },
        }
    return files

def get_file_owner_group(file):
    ssl_files_data = get_ssl_file_perms()
    try:
        file_data = ssl_files_data[file]
    except KeyError as err:
        msg = _("Missing file permissions: {file}")
        msg = msg.format(file=file)
        raise OTPmeException(msg) from err
    try:
        file_owner = file_data['file_owner']
    except KeyError as err:
        msg = _("Missing owner for file: {file}")
        msg = msg.format(file=file)
        raise OTPmeException(msg) from err
    try:
        file_group = file_data['file_group']
    except KeyError as err:
        msg = _("Missing group for file: {file}")
        msg = msg.format(file=file)
        raise OTPmeException(msg) from err
    try:
        file_mode = file_data['file_mode']
    except KeyError as err:
        msg = _("Missing mode for file: {file}")
        msg = msg.format(file=file)
        raise OTPmeException(msg) from err
    return file_owner, file_group, file_mode

def set_ssl_file_perms():
    files = get_ssl_file_perms()
    for file in files:
        if not os.path.exists(file):
            continue
        file_owner, file_group, file_mode = get_file_owner_group(file)
        filetools.set_fs_ownership(path=file, user=file_owner, group=file_group)
        filetools.set_fs_permissions(path=file, mode=file_mode)

def write_site_certs(site_certs, force_site_certs,
    file_owner, file_group, file_mode):
    """ Write the site certs to the ssl dir. """
    for x in  site_certs:
        site = x['name']
        realm = x['realm']
        cert = x['cert']
        site_cert_file = get_cert_file(realm=realm, site=site)
        # A site that has no certificate yet (a new site before its
        # first node joined) gives nothing to write. An empty file
        # would be pinned below, and the site would never get one.
        if not cert:
            continue
        # A site cert we already have is pinned: it stays whatever a
        # sync brings, and is only ever replaced when somebody asks
        # for it (otpme-tool sync --request-site-cert). Not compared
        # with what arrived either -- a cert that differs is exactly
        # the case this is here for. An empty file is no cert we have.
        if not force_site_certs:
            if os.path.exists(site_cert_file) \
            and os.path.getsize(site_cert_file) > 0:
                continue
        try:
            filetools.create_file(path=site_cert_file,
                                    content=cert,
                                    user=file_owner,
                                    group=file_group,
                                    mode=file_mode)
        except IOError as e:
            if e.errno != e.errno.EACCES:
                raise

def update_ssl_files(host_cert=None, host_key=None,
    ca_data=None, site_certs=None, force_site_certs=False,
    host_auth_key=None):
    """ Update SSL cert/key files. """
    # Create cert file if it does not exist.
    if host_cert:
        file_owner, file_group, file_mode = get_file_owner_group(config.ssl_cert_file)
        cert_dir = os.path.dirname(config.ssl_cert_file)
        if not os.path.exists(cert_dir):
            if not config.handle_files_dirs:
                msg = _("Unable to write SSL cert: No such file or directory: {cert_dir}")
                msg = msg.format(cert_dir=cert_dir)
                raise OTPmeException(msg)
            try:
                filetools.create_dir(path=cert_dir,
                                    user=config.user,
                                    group=config.group,
                                    mode=0o775)
            except IOError as e:
                if e.errno != e.errno.EACCES:
                    raise
        try:
            filetools.create_file(path=config.ssl_cert_file,
                                    content=host_cert,
                                    user=file_owner,
                                    group=file_group,
                                    mode=file_mode)
        except IOError as e:
            if e.errno != e.errno.EACCES:
                raise

    # Create key file if it does not exist.
    if host_key:
        file_owner, file_group, file_mode = get_file_owner_group(config.ssl_key_file)
        key_dir = os.path.dirname(config.ssl_key_file)
        if not os.path.exists(key_dir):
            if not config.handle_files_dirs:
                msg = _("Unable to write SSL key: No such file or directory: {key_dir}")
                msg = msg.format(key_dir=key_dir)
                raise OTPmeException(msg)
            try:
                filetools.create_dir(path=key_dir,
                                    user=config.user,
                                    group=config.group,
                                    mode=0o775)
            except IOError as e:
                if e.errno != e.errno.EACCES:
                    raise
        try:
            filetools.create_file(path=config.ssl_key_file,
                                    content=host_key,
                                    user=file_owner,
                                    group=file_group,
                                    mode=file_mode)
        except IOError as e:
            if e.errno != e.errno.EACCES:
                raise

    # Create CA file if it does not exist.
    if ca_data:
        file_owner, file_group, file_mode = get_file_owner_group(config.ssl_ca_file)
        ca_data_dir = os.path.dirname(config.ssl_ca_file)
        if not os.path.exists(ca_data_dir):
            if not config.handle_files_dirs:
                msg = _("Unable to write SSL CA data: No such file or directory: {ca_data_dir}")
                msg = msg.format(ca_data_dir=ca_data_dir)
                raise OTPmeException(msg)
            try:
                filetools.create_dir(path=ca_data_dir,
                                    user=config.user,
                                    group=config.group,
                                    mode=0o775)
            except IOError as e:
                if e.errno != e.errno.EACCES:
                    raise
        try:
            filetools.create_file(path=config.ssl_ca_file,
                                        content=ca_data,
                                        user=file_owner,
                                        group=file_group,
                                        mode=file_mode)
        except IOError as e:
            if e.errno != e.errno.EACCES:
                raise

    # Create site certs files.
    if site_certs:
        file_owner, file_group, file_mode = get_file_owner_group(config.ssl_site_cert_file)
        site_cert_dir = os.path.dirname(config.ssl_site_cert_file)
        if not os.path.exists(site_cert_dir):
            if not config.handle_files_dirs:
                msg = _("Unable to write site certficate: No such file or directory: {site_cert_dir}")
                msg = msg.format(site_cert_dir=site_cert_dir)
                raise OTPmeException(msg)
            try:
                filetools.create_dir(path=site_cert_dir,
                                    user=config.user,
                                    group=config.group,
                                    mode=0o775)
            except IOError as e:
                if e.errno != e.errno.EACCES:
                    raise
        write_site_certs(site_certs, force_site_certs,
                        file_owner, file_group, file_mode)

    # Create host key file if it does not exist.
    if host_auth_key:
        file_owner, file_group, file_mode = get_file_owner_group(config.host_key_file)
        key_dir = os.path.dirname(config.host_key_file)
        if not os.path.exists(key_dir):
            if not config.handle_files_dirs:
                msg = _("Unable to write host key: No such file or directory: {key_dir}")
                msg = msg.format(key_dir=key_dir)
                raise OTPmeException(msg)
            try:
                filetools.create_dir(path=key_dir,
                                    user=config.user,
                                    group=config.group,
                                    mode=0o775)
            except IOError as e:
                if e.errno != e.errno.EACCES:
                    raise
        try:
            filetools.create_file(path=config.host_key_file,
                                    content=host_auth_key,
                                    user="root",
                                    group="root",
                                    mode=file_mode)
        except IOError as e:
            if e.errno != e.errno.EACCES:
                raise

    # NOTE: this is now done on realm init and host/node join.
    ## Make sure files have sane permissions.
    #set_ssl_file_perms()


def read_host_type():
    """ Our type ("host" or "node") from config.host_type_file, if any. """
    try:
        with open(config.host_type_file, "r") as fd:
            host_type = fd.read().strip()
    except OSError:
        return None
    if host_type not in ("host", "node"):
        return None
    return host_type

def write_host_type(host_type):
    """ Write our type to config.host_type_file, if it says another. """
    if read_host_type() == host_type:
        return
    filetools.create_file(path=config.host_type_file,
                        content=host_type,
                        mode=0o644)

# The files the certificate and the key were last read from, see
# refresh_ssl_data().
_ssl_files_state = None

def get_ssl_files_state():
    """ When cert.pem, key.pem and the new files of a renewal changed. """
    from otpme.lib import host_cert_renew
    state = []
    for x_path in host_cert_renew.get_paths().values():
        try:
            x_stat = os.stat(x_path)
        except OSError:
            state.append(None)
            continue
        state.append((x_stat.st_ino, x_stat.st_mtime_ns, x_stat.st_size))
    return tuple(state)

def read_ssl_pair(cert, key):
    """ The certificate and the key to use: <cert> and <key> as read from
    cert.pem and key.pem, or the new pair of a renewal under way (the
    files of hostd, which a user cannot read). """
    global _ssl_files_state
    from otpme.lib import host_cert_renew
    _ssl_files_state = get_ssl_files_state()
    paths = host_cert_renew.get_paths()
    new_cert = host_cert_renew.read_file(paths['new_cert'])
    new_key = host_cert_renew.read_file(paths['new_key'])
    if not new_cert and not new_key:
        return cert, key
    return host_cert_renew.pick_pair(cert, key, new_cert, new_key)

def refresh_ssl_data():
    """ Read certificate and key again where hostd renewed them.

    A daemon gets the new pair with the reload that hostd asks for. A
    process of a user (otpme-agent, a login) read them when it started,
    and the old certificate is revoked by the renewal: its next
    connection would be refused. So the client asks here before it
    connects. Costs four stat() calls where nothing changed. """
    from otpme.lib import host_cert_renew
    if _ssl_files_state is None:
        return
    if get_ssl_files_state() == _ssl_files_state:
        return
    paths = host_cert_renew.get_paths()
    cert = host_cert_renew.read_file(paths['cert'])
    key = host_cert_renew.read_file(paths['key'])
    cert, key = read_ssl_pair(cert, key)
    if not cert or not key:
        return
    multiprocessing.host_data['cert'] = cert
    multiprocessing.host_data['key'] = key

def load_data(ignore_missing=False):
    """
    Update data of our host "host_data" dictionary as well
    as SSL cert/key files.
    """
    f_host_cert = None
    f_host_key = None
    f_ca_data = None
    f_host_auth_key = None

    if not config.realm_init:
        if not os.path.exists(config.uuid_file):
            raise Exception(_("Host is not a realm member."))

    # Try to read hosts SSL cert from file.
    if os.access(config.ssl_cert_file, os.R_OK):
        try:
            fd = open(config.ssl_cert_file, "r")
            f_host_cert = fd.read()
            fd.close()
        except IOError as e:
            if e.errno != e.errno.EACCES:
                raise

    # Try to read hosts SSL cert key from file.
    if os.access(config.ssl_key_file, os.R_OK):
        try:
            fd = open(config.ssl_key_file, "r")
            f_host_key = fd.read()
            fd.close()
        except IOError as e:
            if e.errno != e.errno.EACCES:
                raise

    # A renewal of the certificate that was under way, see
    # host_cert_renew.py.
    f_host_cert, f_host_key = read_ssl_pair(f_host_cert, f_host_key)

    # Try to read hosts CA data from file,
    if os.access(config.ssl_ca_file, os.R_OK):
        try:
            fd = open(config.ssl_ca_file, "r")
            f_ca_data = fd.read()
            fd.close()
        except IOError as e:
            if e.errno != e.errno.EACCES:
                raise

    # Try to read hosts RSA private key from file.
    if os.access(config.host_key_file, os.R_OK):
        try:
            fd = open(config.host_key_file, "r")
            f_host_auth_key = fd.read()
            fd.close()
        except IOError as e:
            if e.errno != e.errno.EACCES:
                raise
    try:
        host_fqdn = socket.getfqdn()
    except Exception as e:
        msg = _("Unable to get host FQDN: {e}")
        msg = msg.format(e=e)
        raise OTPmeException(msg) from e
    try:
        host_name = socket.gethostname()
    except Exception as e:
        msg = _("Unable to get host FQDN: {e}")
        msg = msg.format(e=e)
        raise OTPmeException(msg) from e

    if not ignore_missing:
        if not f_host_cert:
            msg = _("Unable to get host certificate from file: {ssl_cert_file}")
            msg = msg.format(ssl_cert_file=config.ssl_cert_file)
            raise OTPmeException(msg)
        if not f_host_key:
            msg = _("Unable to get host key from file: {ssl_key_file}")
            msg = msg.format(ssl_key_file=config.ssl_key_file)
            raise OTPmeException(msg)
        if not f_ca_data:
            msg = _("Unable to get host CA data from file: {ssl_ca_file}")
            msg = msg.format(ssl_ca_file=config.ssl_ca_file)
            raise OTPmeException(msg)

    # Our type from its file, which a user may read: out of our own
    # object (update_data()) it is known only to whoever may read the
    # tree. A check like "otpme-pass on hosts only" saw None for a user
    # on a node as well.
    host_type = read_host_type()
    if host_type:
        multiprocessing.host_data['type'] = host_type
    try:
        multiprocessing.host_data['type']
    except Exception:
        multiprocessing.host_data['type'] = None
    try:
        multiprocessing.host_data['realm']
    except Exception:
        multiprocessing.host_data['realm'] = None
    try:
        multiprocessing.host_data['site']
    except Exception:
        multiprocessing.host_data['site'] = None
    multiprocessing.host_data['name'] = host_name
    multiprocessing.host_data['fqdn'] = host_fqdn
    multiprocessing.host_data['cert'] = f_host_cert
    multiprocessing.host_data['key'] = f_host_key
    multiprocessing.host_data['ca_data'] = f_ca_data
    multiprocessing.host_data['auth_key'] = f_host_auth_key
    return

def update_data(host_cert=None, host_key=None, ca_data=None,
    site_certs=None, force_site_certs=False, host_auth_key=None,
    ignore_missing=None):
    """
    Update data of our host "host_data" dictionary as well
    as SSL cert/key files.
    """
    if site_certs is None:
        site_certs = {}

    if not config.realm_init:
        if not os.path.exists(config.uuid_file):
            raise Exception(_("Host is not a realm member."))

    if ignore_missing is None:
        ignore_missing = False
        if config.realm_init:
            ignore_missing = True
        if config.realm_join:
            ignore_missing = True

    # Load host data.
    load_data(ignore_missing)
    # Get data from files.
    f_host_cert = multiprocessing.host_data['cert']
    f_host_key = multiprocessing.host_data['key']
    f_host_auth_key = multiprocessing.host_data['auth_key']
    f_ca_data = multiprocessing.host_data['ca_data']

    # Update SSL cert file if needed.
    if host_cert is None:
        host_cert = f_host_cert

    # Update SSL key file if needed.
    if host_key is None:
        host_key = f_host_key

    # Update RSA key file if needed.
    if host_auth_key is None:
        host_auth_key = f_host_auth_key

    update_files = False
    if host_key:
        if host_key != f_host_key:
            update_files = True
    else:
        host_key = f_host_key

    if host_cert:
        if host_cert != f_host_cert:
            update_files = True
    else:
        host_cert = f_host_cert

    if ca_data:
        if ca_data != f_ca_data:
            update_files = True
    else:
        ca_data = f_ca_data

    #if site_cert:
    #    if site_cert != f_site_cert:
    #        update_files = True
    #else:
    #    site_cert = f_site_cert

    if site_certs:
        update_files = True

    if host_auth_key:
        if host_auth_key != f_host_auth_key:
            update_files = True
    else:
        host_auth_key = f_host_auth_key

    if update_files:
        update_files = False
        update_ssl_files(host_cert=host_cert,
                        host_key=host_key,
                        ca_data=ca_data,
                        site_certs=site_certs,
                        force_site_certs=force_site_certs,
                        host_auth_key=host_auth_key)

    if config.realm_init:
        multiprocessing.host_data['type'] = None
        return

    # Without the master key (a user) the tree cannot be read: what the
    # files say, our type among it (load_data()), is all there is.
    if not config.master_key:
        return

    # Try to get host object from backend.
    myhost = None
    if config.uuid:
        for t in ['node', 'host']:
            myhost = backend.get_object(object_type=t, uuid=config.uuid)
            if myhost:
                break

    if not myhost:
        msg = _("Don't know who i am :(. Please make sure {uuid_file} points to the correct OTPme object UUID.")
        msg = msg.format(uuid_file=config.uuid_file)
        raise OTPmeException(msg)
    if not myhost.name:
        msg = _("Uuhh don't know my hostname. This is most likely a result of a broken object configuration.")
        raise OTPmeException(msg)
    if not myhost.type:
        msg = _("Uuhh, '{hostname}' does not have host type set. This is most likely a result of a broken object configuration.")
        msg = msg.format(hostname=myhost.name)
        raise OTPmeException(msg)

    # The certificate of this host is not taken from its own object.
    # It is written when the host joins, and when it renews: the host
    # builds the CSR with its private key, the CA signs it, and the new
    # certificate comes back over dump_cert straight into the files (see
    # CommandHandler.renew_cert()). So the object never has to hand it
    # back, and a host is not given a copy of its own certificate it has
    # no use for.

    myrealm = backend.get_object(object_type="realm", name=myhost.realm)
    if not myrealm:
        msg = _("Realm '{realm}' does does not exists.")
        msg = msg.format(realm=myhost.realm)
        raise OTPmeException(msg)

    # Update SSL CA file if needed.
    if myrealm.ca_data:
        if myrealm.ca_data != ca_data:
            ca_data = myrealm.ca_data
            update_ssl_files(ca_data=ca_data)

    # NOTE: this is now done on realm init and host/node join.
    ## Make sure files have sane permissions.
    #set_ssl_file_perms()

    host_name = myhost.name
    host_fqdn = myhost.fqdn
    host_type = myhost.type
    host_realm = myhost.realm
    host_site = myhost.site

    config.host_type = host_type

    # For those who may not read our object, see load_data(). Written
    # here so a host or node that joined before there was the file gets
    # it with the next run of something as root (a daemon start before
    # it drops its privileges, otpme-tool). /etc/otpme is root's, so a
    # process that runs as the OTPme user cannot add it, and says so in
    # the debug log only.
    try:
        write_host_type(host_type)
    except PermissionError as e:
        log_msg = _("Cannot write host type file: {file}: {error}", log=True)[1]
        log_msg = log_msg.format(file=config.host_type_file, error=e)
        logger.debug(log_msg)
    except Exception as e:
        log_msg = _("Failed to write host type file: {file}: {error}", log=True)[1]
        log_msg = log_msg.format(file=config.host_type_file, error=e)
        logger.warning(log_msg)

    # Update host data in config.
    multiprocessing.host_data['name'] = host_name
    multiprocessing.host_data['fqdn'] = host_fqdn
    multiprocessing.host_data['type'] = host_type
    multiprocessing.host_data['realm'] = host_realm
    multiprocessing.host_data['site'] = host_site
    multiprocessing.host_data['cert'] = host_cert
    multiprocessing.host_data['key'] = host_key
    multiprocessing.host_data['ca_data'] = ca_data
    multiprocessing.host_data['auth_key'] = host_auth_key

# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import pytz
import datetime

from cryptography import x509
from cryptography.x509 import CRLReason
from cryptography.x509 import ReasonFlags
from cryptography.x509.oid import NameOID
from cryptography.x509.oid import ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import rsa

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib.exceptions import *

# The algorithms a certificate, a request or a CRL can be signed with,
# as cert_sign_algo and crl_sign_algo of a CA name them
# (classes/ca.py VALID_SIGN_ALGOS).
SIGN_ALGOS = {
            'sha256'    : hashes.SHA256,
            'sha384'    : hashes.SHA384,
            'sha512'    : hashes.SHA512,
            }

def get_sign_algo(sign_algo):
    """ The hash of <sign_algo>. """
    try:
        return SIGN_ALGOS[sign_algo]()
    except KeyError:
        msg = _("Unknown sign algorithm: {algorithm}")
        msg = msg.format(algorithm=sign_algo)
        raise OTPmeException(msg) from None

cn_attribute_order = [
                    'country',
                    'state',
                    'locality',
                    'organization',
                    'ou',
                    'email',
                ]

cn_attributes = {
    'common_name'               : 'COMMON_NAME',
    'country'                   : 'COUNTRY_NAME',
    'state'                     : 'STATE_OR_PROVINCE_NAME',
    'locality'                  : 'LOCALITY_NAME',
    'organization'              : 'ORGANIZATION_NAME',
    'ou'                        : 'ORGANIZATIONAL_UNIT_NAME',
    #'street_address'            : 'STREET_ADDRESS',
    'serial_number'             : 'SERIAL_NUMBER',
    'surname'                   : 'SURNAME',
    'given_name'                : 'GIVEN_NAME',
    'title'                     : 'TITLE',
    'generation_qualifier'      : 'GENERATION_QUALIFIER',
    #'x500_unique_identifier'    : 'X500_UNIQUE_IDENTIFIER',
    'dn_qualifier'              : 'DN_QUALIFIER',
    'pseudonym'                 : 'PSEUDONYM',
    #'user_uid'                  : 'USER_ID',
    'domain_component'          : 'DOMAIN_COMPONENT',
    'email'                     : 'EMAIL_ADDRESS',
    'jurisdiction_state'        : 'JURISDICTION_STATE_OR_PROVINCE_NAME',
    'jurisdiction_country'      : 'JURISDICTION_COUNTRY_NAME',
    'jurisdiction_locality'     : 'JURISDICTION_LOCALITY_NAME',
    'business_category'         : 'BUSINESS_CATEGORY',
    #'postal_address'            : 'POSTAL_ADDRESS',
    #'postal_code'               : 'POSTAL_CODE',
}

# The attributes a certificate request can be given, in the order they
# are written: the common name first, then these.
#
# Its own list and not cn_attribute_order, which is extended with every
# key of cn_attributes further down and holds two dozen names by the
# time anybody reads it. An attribute belongs here when both forms of a
# subject can write it, and both have to be able to write every one.
SUBJECT_ATTRIBUTE_ORDER = [
                    'country',
                    'state',
                    'locality',
                    'organization',
                    'ou',
                    'email',
                ]
# The names openssl writes in a "-subj" string, by our own name for the
# attribute. Ours, because the name cryptography keeps for an OID sits
# on a private attribute of it.
OPENSSL_SUBJECT_NAMES = {
                    'common_name'   : "CN",
                    'country'       : "C",
                    'state'         : "ST",
                    'locality'      : "L",
                    'organization'  : "O",
                    'ou'            : "OU",
                    'email'         : "emailAddress",
                }
# What openssl has to see escaped in a value: the separator itself, and
# the escape character.
OPENSSL_SUBJECT_ESCAPES = ["\\", "/"]

def get_subject_attributes(common_name, **kwargs):
    """ The attributes of a subject, in the order they are written.

    The common name first, then the ones of SUBJECT_ATTRIBUTE_ORDER
    that were given. One that was not given is left out: a request that
    says "OTPme/Development/otpme.org" about every user says less than
    one that says nothing.
    """
    attributes = [('common_name', common_name)]
    for name in SUBJECT_ATTRIBUTE_ORDER:
        value = kwargs.get(name)
        if not value:
            continue
        attributes.append((name, value))
    return attributes

def build_subject_name(common_name, **kwargs):
    """ The subject of a certificate request, as an x509.Name. """
    name_attributes = []
    for name, value in get_subject_attributes(common_name, **kwargs):
        attr_oid = getattr(NameOID, cn_attributes[name])
        name_attributes.append(x509.NameAttribute(attr_oid, value))
    return x509.Name(name_attributes)

def build_rfc4514_subject(common_name, **kwargs):
    """ The subject the way RFC 4514 writes it: "CN=alice,O=OTPme".

    What ykman takes. Its escaping is defined, and cryptography does it
    for us.
    """
    return build_subject_name(common_name, **kwargs).rfc4514_string()

def build_openssl_subject(common_name, **kwargs):
    """ The subject the way openssl takes it: "/O=OTPme/CN=alice".

    openssl refuses the RFC 4514 form, and the two escape differently.
    Built here rather than turned into the other one further down the
    line, where the only tool left is a shell.
    """
    parts = []
    for name, value in get_subject_attributes(common_name, **kwargs):
        for x_char in OPENSSL_SUBJECT_ESCAPES:
            value = value.replace(x_char, f"\\{x_char}")
        parts.append(f"{OPENSSL_SUBJECT_NAMES[name]}={value}")
    return "/" + "/".join(parts)

# The names openssl writes in an "-addext keyUsage=..." value, by our
# own name for the bit. Ours, because a key usage is one thing with two
# spellings and both ends have to agree on one.
OPENSSL_KEY_USAGE_NAMES = {
    'digital_signature'     : "digitalSignature",
    'content_commitment'    : "nonRepudiation",
    'key_encipherment'      : "keyEncipherment",
    'data_encipherment'     : "dataEncipherment",
    'key_agreement'         : "keyAgreement",
    'key_cert_sign'         : "keyCertSign",
    'crl_sign'              : "cRLSign",
    'encipher_only'         : "encipherOnly",
    'decipher_only'         : "decipherOnly",
}
# The same for an extended key usage, by the name cryptography has for
# the OID (ExtendedKeyUsageOID.EMAIL_PROTECTION and so on).
OPENSSL_EXT_KEY_USAGE_NAMES = {
    'SERVER_AUTH'           : "serverAuth",
    'CLIENT_AUTH'           : "clientAuth",
    'CODE_SIGNING'          : "codeSigning",
    'EMAIL_PROTECTION'      : "emailProtection",
    'TIME_STAMPING'         : "timeStamping",
    'OCSP_SIGNING'          : "OCSPSigning",
    'SMARTCARD_LOGON'       : "msSmartcardLogin",
    'ANY_EXTENDED_KEY_USAGE': "anyExtendedKeyUsage",
}

def build_key_usage(key_usage):
    """ The keyUsage extension, from our own names for the bits. """
    usage_kwargs = {}
    for name in key_usage_attributes:
        usage_kwargs[name] = name in key_usage
    for name in key_usage:
        if name in key_usage_attributes:
            continue
        msg = _("Unknown key usage: {usage}")
        msg = msg.format(usage=name)
        raise OTPmeException(msg)
    return x509.KeyUsage(**usage_kwargs)

def build_ext_key_usage(ext_key_usage):
    """ The extendedKeyUsage extension, from the names of the OIDs. """
    oids = []
    for name in ext_key_usage:
        try:
            oids.append(getattr(ExtendedKeyUsageOID, name.upper()))
        except AttributeError:
            msg = _("Unknown extended key usage: {usage}")
            msg = msg.format(usage=name)
            raise OTPmeException(msg) from None
    return x509.ExtendedKeyUsage(oids)

def build_san(email=None):
    """ The subjectAltName extension, with e-mail addresses in it.

    Where an S/MIME client looks for the address of the sender, and
    where a CA that follows current practice wants it -- the subject
    carries it as well (--email), but on its own that is the old way.
    """
    names = [x509.RFC822Name(x) for x in email or []]
    if not names:
        return None
    return x509.SubjectAlternativeName(names)

def build_openssl_extensions(san_email=None, key_usage=None,
    ext_key_usage=None):
    """ The extensions as openssl takes them, one "-addext" each.

    Built here and not in the shell that calls openssl: the names of the
    bits differ from ours, and a list has to be joined without anybody
    guessing about the separator.
    """
    extensions = []
    if san_email:
        addresses = ",".join([f"email:{x}" for x in san_email])
        extensions.append(f"subjectAltName={addresses}")
    if key_usage:
        # Asked for, so it is checked here too rather than only by
        # openssl, which would say so in a way nobody reads.
        build_key_usage(key_usage)
        names = ",".join([OPENSSL_KEY_USAGE_NAMES[x] for x in key_usage])
        # Critical, the way RFC 5280 asks for it and the way the same
        # request is built for a key on a card.
        extensions.append(f"keyUsage=critical,{names}")
    if ext_key_usage:
        build_ext_key_usage(ext_key_usage)
        names = []
        for x in ext_key_usage:
            names.append(OPENSSL_EXT_KEY_USAGE_NAMES[x.upper()])
        extensions.append(f"extendedKeyUsage={','.join(names)}")
    return extensions

key_usage_attributes = [
    'digital_signature',
    'content_commitment',
    'key_encipherment',
    'data_encipherment',
    'key_agreement',
    'key_cert_sign',
    'crl_sign',
    'encipher_only',
    'decipher_only',
]

for x in cn_attributes:
    if x in cn_attribute_order:
        continue
    cn_attribute_order.append(x)

def get_ca_chain(cert, crl=None, last_issuer=None, cert_chain=None):
    """ Return CA chain needed to verify given certificate
        and optionally include CA CRLs.
    """
    from otpme.lib.classes.ca import Ca
    if isinstance(cert, str):
        cert = cert.encode()
    if isinstance(crl, str):
        crl = crl.encode()
    issuer = get_issuer(cert)
    ca = Ca(path=issuer)

    if not ca.exists():
        msg = _("Unknown CA '{issuer}'.")
        msg = msg.format(issuer=issuer)
        raise Exception(msg)

    if issuer == last_issuer:
        return cert_chain

    if cert_chain:
        if crl:
            cert_chain = f"{cert_chain}{ca.cert}{ca.crl}"
        else:
            cert_chain = f"{cert_chain}{ca.cert}"
    else:
        if crl:
            cert_chain = f"{ca.cert}{ca.crl}"
        else:
            cert_chain = ca.cert

    cert_chain = get_ca_chain(ca.cert, crl=crl,
                            last_issuer=issuer,
                            cert_chain=cert_chain)
    return cert_chain

def get_issuer(cert):
    """ Get certificates issuer CN. """
    if isinstance(cert, str):
        cert = cert.encode()
    c = x509.load_pem_x509_certificate(data=cert, backend=default_backend())
    issuer = c.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
    issuer = issuer[0].value
    return issuer

def is_issued_by(cert, ca_cert):
    """ Whether <ca_cert> signed <cert>. The issuer name alone says
    nothing: anybody can write it into a certificate of their own. """
    if isinstance(cert, str):
        cert = cert.encode()
    if isinstance(ca_cert, str):
        ca_cert = ca_cert.encode()
    _cert = x509.load_pem_x509_certificate(data=cert, backend=default_backend())
    _ca_cert = x509.load_pem_x509_certificate(data=ca_cert, backend=default_backend())
    if _cert.issuer != _ca_cert.subject:
        return False
    try:
        _cert.verify_directly_issued_by(_ca_cert)
    except Exception:
        return False
    return True

def get_cn(cert):
    """ Return certificates common name. """
    if isinstance(cert, str):
        cert = cert.encode()
    c = x509.load_pem_x509_certificate(data=cert, backend=default_backend())
    cn = c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    cn = cn[0].value
    return cn

def check_crl(crl, sn):
    """ Check if cert serial number is present in CRL. """
    if isinstance(crl, str):
        crl = crl.encode()
    # Load CRL or create an emtpy one.
    _crl = x509.load_pem_x509_crl(crl, default_backend())
    # Check if cert serial number is found.
    for x in _crl:
        if x.serial_number != sn:
            continue
        return True
    return False

def verify_cn(cn, cert=None, csr=None):
    """ Make sure cert/crs matches given CN. """
    if isinstance(cert, str):
        cert = cert.encode()
    if isinstance(csr, str):
        csr = csr.encode()
    if cert:
        x = x509.load_pem_x509_certificate(data=cert, backend=default_backend())
    elif csr:
        x = x509.load_pem_x509_csr(csr, default_backend())
    else:
        msg = _("Need <cert> or <csr>.")
        raise OTPmeException(msg)

    _cn = x.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    _cn = _cn[0].value

    # Make sure common name matches.
    if cn == _cn:
        return True

    msg = _("Common name does not match: {name}")
    msg = msg.format(name=cn)
    raise OTPmeException(msg)

def create_csr(cn, key_len=2048, sign_algo="sha256",
    key=None, ca_cert=False, ca_path_len=None, **kwargs):
    """ Create CSR. """
    _sign_algo = get_sign_algo(sign_algo)

    # Make sure we convert strings to int()
    try:
        key_len = int(key_len)
    except Exception:
        msg = _("'key_len' must be int")
        raise OTPmeException(msg) from None

    if isinstance(key, str):
        key = key.encode()
    if isinstance(ca_cert, str):
        ca_cert = ca_cert.encode()

    # Load given key.
    if key:
        # Workaround for https://github.com/pyca/cryptography/issues/7236
        _key = serialization.load_pem_private_key(data=key,
                                            password=None,
                                            backend=default_backend(),
                                            unsafe_skip_rsa_key_validation=True)
    else:
        _key = rsa.generate_private_key(public_exponent=65537,
                                        key_size=key_len,
                                        backend=default_backend())

    # Create CSR builder.
    builder = x509.CertificateSigningRequestBuilder()
    # CA cert related settings.
    basic_constraints = x509.BasicConstraints(ca=ca_cert,
                                        path_length=ca_path_len)
    builder = builder.add_extension(basic_constraints, critical=False)

    # Add CN attributes.
    _cn = x509.NameAttribute(NameOID.COMMON_NAME, cn)


    cn_attrs = []
    cn_attrs.append(_cn)
    for x in cn_attribute_order:
        if x not in kwargs:
            continue
        x_name = cn_attributes[x]
        attr_oid = getattr(NameOID, x_name)
        attr_val = kwargs[x]
        if attr_val is None:
            continue
        x_attr = x509.NameAttribute(attr_oid, attr_val)
        cn_attrs.append(x_attr)

    csr_cn = x509.Name(cn_attrs)
    # Add CN.
    builder = builder.subject_name(csr_cn)

    # Gen CSR.
    request = builder.sign(private_key=_key,
                        algorithm=_sign_algo,
                        backend=default_backend())

    private_key = _key.private_bytes(encoding=serialization.Encoding.PEM,
                                    format=serialization.PrivateFormat.PKCS8,
                                    encryption_algorithm=serialization.NoEncryption())
    private_key = private_key.decode()
    csr = request.public_bytes(encoding=serialization.Encoding.PEM)
    csr = csr.decode()

    return csr, private_key

def create_certificate(cn, sn, cert_req=None, self_signed=False,
    sign_key=None, ca_cert=None, ca_key=None, key=None, key_usage=None,
    ext_key_usage=None, basic_constraints=None, cn_alt=None,
    override_cn_attributes=False, sign_algo="sha256", key_len=2048,
    timezone="UTC", valid=365, **kwargs):
    """ Create a certificate. """
    add_cn_attributes = False
    if override_cn_attributes:
        add_cn_attributes = True

    if isinstance(ca_cert, str):
        ca_cert = ca_cert.encode()
    if isinstance(ca_key, str):
        ca_key = ca_key.encode()
    if isinstance(cert_req, str):
        cert_req = cert_req.encode()
    if isinstance(key, str):
        key = key.encode()

    _sign_algo = get_sign_algo(sign_algo)

    # Make sure we convert strings to int()
    try:
        key_len = int(key_len)
    except Exception:
        msg = _("'key_len' must be int")
        raise OTPmeException(msg) from None

    try:
        valid = int(valid)
    except Exception:
        msg = _("<valid> must be int: {value}")
        msg = msg.format(value=valid)
        raise OTPmeException(msg) from None

    if self_signed and cert_req:
        if not sign_key:
            msg = _("Need <sign_key> when creating self signed cert from CSR.")
            raise OTPmeException(msg)
    if not self_signed and not (ca_cert and ca_key):
        raise OTPmeException(_("Need ca_cert and ca_key."))

    if not self_signed and (ca_cert and ca_key):
        CA_cert = x509.load_pem_x509_certificate(ca_cert, default_backend())
        # Workaround for https://github.com/pyca/cryptography/issues/7236
        CA_key = serialization.load_pem_private_key(data=ca_key,
                                                password=None,
                                                backend=default_backend(),
                                                unsafe_skip_rsa_key_validation=True)
    cn_attrs = []
    if cert_req:
        # Load CSR
        _csr = x509.load_pem_x509_csr(cert_req, default_backend())

        # Get CN attributes from CSR.
        for x in cn_attribute_order:
            x_name = cn_attributes[x]
            attr_oid = getattr(NameOID, x_name)
            x_attrs = _csr.subject.get_attributes_for_oid(attr_oid)
            for a in x_attrs:
                cn_attrs.append(a)

        # Get subject.
        cn_attr = _csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0]
        cn_val = cn_attr.value

        cn_attrs.append(cn_attr)

        # Make sure the CSR common name matches.
        if cn_val != cn:
            msg = _("Common name of CSR does not match: {name}")
            msg = msg.format(name=cn)
            raise OTPmeException(msg)

        # Get public key.
        cert_public_key = _csr.public_key()

    else:
        # Add CN attributes.
        cn_attr = x509.NameAttribute(NameOID.COMMON_NAME, cn)

        if key:
            # Load given key.
            # Workaround for https://github.com/pyca/cryptography/issues/7236
            _key = serialization.load_pem_private_key(data=key,
                                                password=None,
                                                backend=default_backend(),
                                                unsafe_skip_rsa_key_validation=True)
        else:
            # Generate key pair.
            _key = rsa.generate_private_key(public_exponent=65537,
                                            key_size=key_len,
                                            backend=default_backend())
        # Get public key.
        cert_public_key = _key.public_key()
        add_cn_attributes = True

    # Add CN attributes from kwargs.
    if add_cn_attributes:
        cn_attrs.append(cn_attr)
        for x in cn_attribute_order:
            if x not in kwargs:
                continue
            x_name = cn_attributes[x]
            attr_oid = getattr(NameOID, x_name)
            attr_val = kwargs[x]
            # Do not override with None values if disabled.
            if not override_cn_attributes:
                if attr_val is None:
                    continue
            x_attr = x509.NameAttribute(attr_oid, attr_val)
            cn_attrs.append(x_attr)

    # Get builder.
    builder = x509.CertificateBuilder()

    # Add CN.
    csr_cn = x509.Name(cn_attrs)
    builder = builder.subject_name(csr_cn)

    # Set altnames.
    if cn_alt:
        alt_names = []
        for x in cn_alt:
            alt_name = x509.DNSName(x)
            alt_names.append(alt_name)
        # Build subject alternative names.
        _alt_names = x509.SubjectAlternativeName(alt_names)
        # Add subject alternative names.
        builder = builder.add_extension(_alt_names, critical=False)

    # Set cert public key.
    builder = builder.public_key(cert_public_key)

    # Set cert serial number.
    builder = builder.serial_number(sn)

    # Check if we should generate a self-sign cert.
    if self_signed:
        if sign_key:
            # Workaround for https://github.com/pyca/cryptography/issues/7236
            _sign_key = serialization.load_pem_private_key(data=sign_key,
                                                password=None,
                                                backend=default_backend(),
                                                unsafe_skip_rsa_key_validation=True)
        else:
            # For self-signed certs we have to use the client cert key for signing.
            _sign_key = _key
        # Set issue subject to our own.
        cert_issuer = x509.Name(cn_attrs)
    else:
        # Sign key must be the CA key for non self-signed certs.
        _sign_key = CA_key
        # Set cert issuer to CA's CN.
        cert_issuer = CA_cert.subject
        cert_issuer = x509.Name(cert_issuer)

    # Add issuer.
    builder = builder.issuer_name(cert_issuer)

    # Set basic constraints.
    if basic_constraints:
        if basic_constraints[0] == "critical":
            basic_constraints_criticial = True
            basic_constraints.pop(0)
        else:
            basic_constraints_criticial = False

        ca = False
        path_len = None
        for x in list(basic_constraints):
            _x = x.split(":")
            x_key = _x[0]
            try:
                x_val = _x[1]
            except Exception:
                x_val = None

            if x_key == "CA":
                if x_val.lower() == "true":
                    ca = True
            if x_key == "pathlen":
                try:
                    path_len = int(x_val)
                except Exception:
                    msg = _("<pathlen> must be int().")
                    raise OTPmeException(msg) from None

        # Add basic constraints to our new cert.
        _basic_constraints = x509.BasicConstraints(ca=ca, path_length=path_len)
        builder = builder.add_extension(_basic_constraints,
                                    critical=basic_constraints_criticial)

    # Set key usage.
    if key_usage:
        if key_usage[0] == b"critical":
            key_usage_criticial = True
            key_usage.pop(0)
        else:
            key_usage_criticial = False

        key_usage_kwargs = {}
        for x in key_usage_attributes:
            if x not in key_usage:
                key_usage_kwargs[x] = False
                continue
            key_usage_kwargs[x] = True
        _key_usage = x509.KeyUsage(**key_usage_kwargs)
        builder = builder.add_extension(_key_usage, critical=key_usage_criticial)

    # Check if extended key usage should be critical.
    if ext_key_usage:
        if ext_key_usage[0] == "critical":
            ext_key_usage_critical = True
            ext_key_usage.pop(0)
        else:
            ext_key_usage_critical = False

        # Get extended key usage attributes.
        ext_key_usage_oids = []
        for x in ext_key_usage:
            try:
                attr_oid = getattr(ExtendedKeyUsageOID, x)
            except Exception:
                msg = _("Unknown extended key usage: {usage}")
                msg = msg.format(usage=x)
                raise OTPmeException(msg) from None
            ext_key_usage_oids.append(attr_oid)

        # Build extended key usage.
        if ext_key_usage_oids:
            _ext_key_usage = x509.ExtendedKeyUsage(ext_key_usage_oids)
            # Add extended key usage.
            builder = builder.add_extension(_ext_key_usage,
                                        critical=ext_key_usage_critical)

    # Calculate cert validity.
    tz = pytz.timezone(timezone)
    now = datetime.datetime.now(tz=tz)
    #sooner = now - datetime.timedelta(days=1)
    sooner = now
    later = now + datetime.timedelta(days=valid)

    # Set cert validity.
    builder = builder.not_valid_before(sooner)
    builder = builder.not_valid_after(later)

    # Sign the cert.
    cert = builder.sign(private_key=_sign_key,
                        algorithm=_sign_algo,
                        backend=default_backend())

    # Get cert in PEM format.
    cert_pem = cert.public_bytes(encoding=serialization.Encoding.PEM)
    cert_pem = cert_pem.decode()

    # Get key in PEM format.
    key_pem = None
    if not cert_req:
        key_pem = _key.private_bytes(encoding=serialization.Encoding.PEM,
                                    format=serialization.PrivateFormat.PKCS8,
                                    encryption_algorithm=serialization.NoEncryption())
        key_pem = key_pem.decode()
    return cert_pem, key_pem

def revoke_certificate(ca_cert, ca_key, cert=None, sn=None,
    ca_crl=None, reason=b"unspecified", next_update=365, valid=3650,
    sign_algo="sha256", timezone="UTC", crl_update=False):
    """ Revoke a certificate
            valid reasons are: unspecified, keyCompromise, CACompromise,
                               affiliationChanged, superseded,
                               cessationOfOperation, certificateHold,
                               removeFromCRL
    """
    _sign_algo = get_sign_algo(sign_algo)

    # Make sure we convert strings to int().
    try:
        valid = int(valid)
    except Exception:
        msg = _("<valid> must be int.")
        raise OTPmeException(msg) from None

    try:
        next_update = int(next_update)
    except Exception:
        t = type(next_update)
        msg = _("<next_update> must be int, got {value}.")
        msg = msg.format(value=t)
        raise OTPmeException(msg) from None

    if sn is not None:
        try:
            sn = int(sn)
        except Exception:
            msg = _("<sn> must be int.")
            raise OTPmeException(msg) from None

    if isinstance(ca_key, str):
        ca_key = ca_key.encode()
    if isinstance(ca_cert, str):
        ca_cert = ca_cert.encode()
    if isinstance(ca_crl, str):
        ca_crl = ca_crl.encode()
    if isinstance(cert, str):
        cert = cert.encode()

    # Load CA cert and key.
    CA_cert = x509.load_pem_x509_certificate(data=ca_cert,
                                        backend=default_backend())
    # Workaround for https://github.com/pyca/cryptography/issues/7236
    CA_key = serialization.load_pem_private_key(data=ca_key,
                                        password=None,
                                        backend=default_backend(),
                                        unsafe_skip_rsa_key_validation=True)

    # If we got an cert get serial number.
    if cert:
        Cert = x509.load_pem_x509_certificate(cert, default_backend())
        # Get certs serial number.
        try:
            sn = Cert.serial_number
        except AttributeError:
            sn = Cert.serial
        # Get certs expire date
        # The _utc variant: not_valid_after is deprecated and warned on
        # every realm init. Same UTC time, aware instead of naive.
        not_after = Cert.not_valid_after_utc
        not_after = not_after.strftime('%Y%m%d%H%M%SZ')

        # Calculate unix timestamp for certs "not_after" + 30 days.
        year = int(not_after[:4])
        month = int(not_after[4:6])
        day = int(not_after[6:8])
        hour = int(not_after[8:10])
        minute = int(not_after[10:12])
        cert_end_time = datetime.datetime(year, month, day, hour, minute)
        remove_time = cert_end_time + datetime.timedelta(days=30)
        # FIXME: Workaround for "OverflowError: mktime argument out of range"
        #        with time.mktime() on some platforms.
        #        http://stackoverflow.com/questions/2518706/python-mktime-overflow-error
        #revoke_until = time.mktime(remove_time.timetuple())
        epoch = datetime.datetime(1970, 1, 1)
        diff = remove_time - epoch
        revoke_until = diff.total_seconds()
    elif sn is not None:
        revoke_until = None
    else:
        msg = _("Need <sn>.")
        raise OTPmeException(msg)

    # Revocation date.
    tz = pytz.timezone(timezone)
    revocation_date = datetime.datetime.now(tz=tz)
    # Next CRL update.
    _next_update = datetime.timedelta(next_update, 0, 0)

    # Get CRL issuer from CA cert.
    crl_issuer = CA_cert.subject
    crl_issuer = x509.Name(crl_issuer)

    # CRL builder.
    builder = x509.CertificateRevocationListBuilder()
    builder = builder.issuer_name(crl_issuer)
    builder = builder.last_update(revocation_date)
    builder = builder.next_update(revocation_date + _next_update)

    # Load CRL or create an emtpy one.
    if ca_crl:
        old_crl = x509.load_pem_x509_crl(ca_crl, default_backend())
        # Add certs from old CRL.
        for x in old_crl:
            if crl_update:
                if x.serial_number == sn:
                    continue
                builder = builder.add_revoked_certificate(x)
            else:
                builder = builder.add_revoked_certificate(x)
                # Make sure we do not add an already revoked cert.
                if x.serial_number != sn:
                    continue
                msg = _("Certificate already revoked.")
                raise CertAlreadyRevoked(msg)

    # Create revoke object.
    revoked_cert = x509.RevokedCertificateBuilder()

    # Add revocation reason.
    if reason:
        _reason = getattr(ReasonFlags, reason.decode())
        _reason = CRLReason(_reason)
        revoked_cert = revoked_cert.add_extension(_reason, critical=False)
    # Add serial number.
    revoked_cert = revoked_cert.serial_number(sn)
    # Add revocation date.
    revoked_cert = revoked_cert.revocation_date(revocation_date)
    # Build revocation certificate.
    revoked_cert = revoked_cert.build(default_backend())
    # Add revoked cert.
    builder = builder.add_revoked_certificate(revoked_cert)
    # Build CRL.
    crl = builder.sign(private_key=CA_key,
                    algorithm=_sign_algo,
                    backend=default_backend())

    # Get CRL as PEM.
    crl_data = crl.public_bytes(encoding=serialization.Encoding.PEM)
    crl_data = crl_data.decode()

    serial_number = str(revoked_cert.serial_number)
    return serial_number, revoke_until, crl_data

def rebuild_crl(ca_cert, ca_key, ca_crl=None, drop_serials=None,
    next_update=365, sign_algo="sha256", timezone="UTC"):
    """ Sign the CRL anew, with a new next update, and without the
    serials in <drop_serials>. The other entries are taken over as they
    are, with the date they were revoked. Serial 1 stands in a CRL that
    would be empty, as revoke_certificate() keeps it. """
    _sign_algo = get_sign_algo(sign_algo)
    if drop_serials is None:
        drop_serials = set()
    drop_serials = {int(x) for x in drop_serials}
    next_update = int(next_update)
    if isinstance(ca_key, str):
        ca_key = ca_key.encode()
    if isinstance(ca_cert, str):
        ca_cert = ca_cert.encode()
    if isinstance(ca_crl, str):
        ca_crl = ca_crl.encode()
    CA_cert = x509.load_pem_x509_certificate(data=ca_cert,
                                        backend=default_backend())
    # Workaround for https://github.com/pyca/cryptography/issues/7236
    CA_key = serialization.load_pem_private_key(data=ca_key,
                                        password=None,
                                        backend=default_backend(),
                                        unsafe_skip_rsa_key_validation=True)
    now = datetime.datetime.now(tz=pytz.timezone(timezone))
    builder = x509.CertificateRevocationListBuilder()
    builder = builder.issuer_name(x509.Name(CA_cert.subject))
    builder = builder.last_update(now)
    builder = builder.next_update(now + datetime.timedelta(next_update))
    serials = set()
    if ca_crl:
        old_crl = x509.load_pem_x509_crl(ca_crl, default_backend())
        for x in old_crl:
            if x.serial_number in drop_serials:
                continue
            if x.serial_number in serials:
                continue
            serials.add(x.serial_number)
            builder = builder.add_revoked_certificate(x)
    if 1 not in serials:
        reason = CRLReason(ReasonFlags.unspecified)
        dummy = x509.RevokedCertificateBuilder().serial_number(1) \
                .revocation_date(now).add_extension(reason, critical=False) \
                .build(default_backend())
        builder = builder.add_revoked_certificate(dummy)
    crl = builder.sign(private_key=CA_key,
                    algorithm=_sign_algo,
                    backend=default_backend())
    return crl.public_bytes(encoding=serialization.Encoding.PEM).decode()

def check_ssl_cert_key(cert, key):
    from otpme.lib.pki.cert import SSLCert
    cert = SSLCert(cert=cert, key=key)
    message = "test"
    try:
        signature = cert.sign(message)
        cert.verify(message, signature)
    except Exception as err:
        msg = _("Key does not match certificate.")
        raise Exception(msg) from err

#def get_revoked_from_crl(crl):
#    """ Get revoked certificate serials from CRL. """
#    Crl = OpenSSL.crypto.load_crl(OpenSSL.crypto.FILETYPE_PEM, crl)
#    revoked = Crl.get_revoked()
#    # Return list with revoked certificate serial numbers.
#    return revoked
#

# FIXME: Whats the correct format for cert serials? for CRL generation we need hex format!
#def get_serial(cert):
#    """ Return certificates serial number. """
#    try:
#        global OpenSSL
#        if OpenSSL is None:
#            raise
#    except:
#        import OpenSSL
#        check_pyopenssl_version()
#    c = OpenSSL.crypto.load_certificate(OpenSSL.crypto.FILETYPE_PEM, cert)
#    serial_number = hex(c.get_serial_number())[2:]
#    #print(c.get_subject().get_components())
#    return serial_number


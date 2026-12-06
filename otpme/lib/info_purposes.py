# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
""" What the info texts of an object are for.

The info of an object is one dict of texts. A text is for a purpose and
a language. The default purpose is the text about the object itself: a
role in device_token_roles shows it on the SSO portal. Its texts are
stored under the language alone ("en", "de"), and the one under
DEFAULT_INFO_LANGUAGE is the administrator's own note, which no user is
ever shown. A text of another purpose is stored under
"<purpose>:<language>": the recovery mail of the SSO accessgroup is
"recovery_mail:de".

So an info written before purposes existed is the default purpose as it
is. The object config versions that brought them in (see
upgrade_info_config()) only move the texts that were the recovery mail
and the terms of use into their purposes, and put the purposes into the
index, as "info".

A purpose is registered here, with the object types it is for and what
its text may name. A typo in --purpose is refused at once, and so is a
placeholder nobody fills in: both would only show when somebody needs
the text.
"""
import os

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import config

from otpme.lib.exceptions import *

# The purpose of the texts about the object itself.
DEFAULT_PURPOSE = "default"

# The language of the administrator's own note, in the default purpose.
# The languages next to it hold what users are shown, and nothing that
# reads those ever falls back to this one.
DEFAULT_INFO_LANGUAGE = "info"

# Between the purpose and the language of a key.
SEPARATOR = ":"

# The index attribute that says which purposes an object has a text for.
INDEX_ATTRIBUTE = "info"

def _sso_access_group():
    return [config.sso_access_group]

def _recovery_mail_placeholders():
    from otpme.lib import mail_templates
    return mail_templates.RECOVERY_MAIL_PLACEHOLDERS

def _push_token_change_placeholders():
    from otpme.lib import mail_templates
    return mail_templates.PUSH_TOKEN_CHANGE_PLACEHOLDERS

# name: object_types ("all" or a list), object_names (a function that
# gives the names, or None for any), placeholders (a function, or None
# for a text that is not formatted).
PURPOSES = {
    DEFAULT_PURPOSE     : {
                        'object_types'  : "all",
                        'object_names'  : None,
                        'placeholders'  : None,
                        },
    'recovery_mail'     : {
                        'object_types'  : ["accessgroup"],
                        'object_names'  : _sso_access_group,
                        'placeholders'  : _recovery_mail_placeholders,
                        },
    'push_token_change' : {
                        'object_types'  : ["accessgroup"],
                        'object_names'  : _sso_access_group,
                        'placeholders'  : _push_token_change_placeholders,
                        },
    'sso_terms'         : {
                        'object_types'  : ["site"],
                        'object_names'  : None,
                        'placeholders'  : None,
                        },
    }

# The texts the first version with purposes moves into a purpose: what
# was stored under the languages of these objects was already the text
# of that purpose.
UPGRADE_PURPOSES = {
            'site'          : 'sso_terms',
            'accessgroup'   : 'recovery_mail',
            }

def get_type_purposes(object_type):
    """ The purposes an object of this type may have a text for, the
    name aside: what the completion offers before the object is named.
    check_purpose() still asks the name when the text is set. """
    purposes = []
    for purpose in sorted(PURPOSES):
        object_types = PURPOSES[purpose]['object_types']
        if object_types != "all" and object_type not in object_types:
            continue
        purposes.append(purpose)
    return purposes

def get_purposes(object_type, object_name):
    """ The purposes an object may have a text for. """
    purposes = []
    for purpose in sorted(PURPOSES):
        if not _purpose_matches(purpose, object_type, object_name):
            continue
        purposes.append(purpose)
    return purposes

def _purpose_matches(purpose, object_type, object_name):
    entry = PURPOSES[purpose]
    object_types = entry['object_types']
    if object_types != "all" and object_type not in object_types:
        return False
    if entry['object_names'] is None:
        return True
    return object_name in entry['object_names']()

def check_purpose(purpose, language, object_type, object_name):
    """ Raise OTPmeException for a purpose the object has none of, and
    for a language that cannot be one. """
    if purpose not in PURPOSES \
    or not _purpose_matches(purpose, object_type, object_name):
        purposes = get_purposes(object_type, object_name)
        msg = _("Unknown info purpose for {object_type} '{object_name}': {purpose}. Valid purposes: {purposes}")
        msg = msg.format(object_type=object_type,
                        object_name=object_name,
                        purpose=purpose,
                        purposes=", ".join(purposes))
        raise OTPmeException(msg)
    if not language or SEPARATOR in language:
        msg = _("Invalid language: {language}")
        msg = msg.format(language=language)
        raise OTPmeException(msg)
    if purpose == DEFAULT_PURPOSE:
        return
    # The note of the administrator is one, in the default purpose.
    if language == DEFAULT_INFO_LANGUAGE:
        msg = _("The info purpose {purpose} needs --language.")
        msg = msg.format(purpose=purpose)
        raise OTPmeException(msg)

def check_text(purpose, text):
    """ Raise OTPmeException when the text of the purpose names a
    placeholder nobody fills in. """
    get_placeholders = PURPOSES[purpose]['placeholders']
    if get_placeholders is None or not text:
        return
    from otpme.lib import mail_templates
    mail_templates.check_placeholders(text, get_placeholders())

def get_key(purpose, language):
    """ The key of the text of <purpose> in <language>. """
    if purpose == DEFAULT_PURPOSE:
        return language
    return f"{purpose}{SEPARATOR}{language}"

def split_key(key):
    """ The purpose and the language of a key. """
    if SEPARATOR not in key:
        return DEFAULT_PURPOSE, key
    purpose, language = key.split(SEPARATOR, 1)
    return purpose, language

def get_texts(info, purpose=DEFAULT_PURPOSE):
    """ The texts of <purpose> as {language: text}. <info> is the info
    of an object, an IncrementalDict on a loaded one, so it is read with
    items() alone. """
    texts = {}
    if info is None or not hasattr(info, "items"):
        return texts
    for key, text in info.items():
        x_purpose, language = split_key(key)
        if x_purpose != purpose:
            continue
        texts[language] = text
    return texts

def get_text(info, purpose, language, fallback="en"):
    """ The text of <purpose> a user reads, in <language>.

    Then in <fallback>, then in any other language, and else an empty
    string. Never the note of the administrator. """
    texts = get_texts(info, purpose)
    texts.pop(DEFAULT_INFO_LANGUAGE, None)
    for x_language in (language, fallback):
        text = texts.get(x_language)
        if text:
            return text
    for x_language in sorted(texts):
        text = texts[x_language]
        if text:
            return text
    return ""

def get_index_values(info):
    """ The purposes the info has a text for that is not empty: the
    values of the index attribute "info". """
    purposes = set()
    if info is None or not hasattr(info, "items"):
        return []
    for key, text in info.items():
        if not text or not str(text).strip():
            continue
        purposes.add(split_key(key)[0])
    return sorted(purposes)

def upgrade_info(info, object_type, object_name):
    """ The info of an object as the first version with purposes has it.

    The texts of the languages of the site were its terms of use, and
    those of the SSO accessgroup its recovery mail: they go to their
    purposes. The note of the administrator stays. Everything else is
    the default purpose as it is. Returns a new dict. """
    info = dict(info or {})
    purpose = UPGRADE_PURPOSES.get(object_type)
    if purpose is None:
        return info
    if not _purpose_matches(purpose, object_type, object_name):
        return info
    upgraded = {}
    for key, text in info.items():
        if key == DEFAULT_INFO_LANGUAGE or SEPARATOR in key:
            upgraded[key] = text
            continue
        upgraded[get_key(purpose, key)] = text
    return upgraded

def downgrade_info(info, object_type, object_name):
    """ The info for code from before purposes: the other way of
    upgrade_info().

    The texts of the purpose that code took from the languages go back
    there. A text of the default purpose in a language is left out: that
    code would take it for the other purpose, and send it as the
    recovery mail. The note of the administrator stays, and so do the
    texts of the other purposes: that code takes them for languages
    nobody asks for. Returns a new dict. """
    info = dict(info or {})
    purpose = UPGRADE_PURPOSES.get(object_type)
    if purpose is None:
        return info
    if not _purpose_matches(purpose, object_type, object_name):
        return info
    downgraded = {}
    for key, text in info.items():
        x_purpose, language = split_key(key)
        if x_purpose == purpose:
            downgraded[language] = text
            continue
        if x_purpose == DEFAULT_PURPOSE \
        and language != DEFAULT_INFO_LANGUAGE:
            continue
        downgraded[key] = text
    return downgraded

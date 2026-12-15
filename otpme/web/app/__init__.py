# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
from urllib.parse import urlsplit
from flask import Flask
from flask import flash
from flask import jsonify
from flask import redirect
from flask import request
from flask import session as flask_session
from flask import url_for
from flask_babel import Babel, get_locale, gettext
from flask_login import LoginManager
from flask_wtf.csrf import CSRFProtect, CSRFError
from flask_limiter import Limiter
#from werkzeug.middleware.proxy_fix import ProxyFix

app = Flask(__name__,
        static_url_path='/static')
        #static_folder='app/static',
        #template_folder='otpme/web/app/templates')

#app.wsgi_app = ProxyFix(
#    app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1
#)

# "en" is the source language and always available without a catalog.
# All other locales are discovered at startup from
#   otpme/web/app/translations/<code>/LC_MESSAGES/messages.mo
# Drop a compiled .mo into a new <code>/ directory (via `pybabel init`
# + `pybabel compile`) and the next gunicorn reload picks it up; no
# code edits required.
app.config['BABEL_DEFAULT_LOCALE'] = 'en'
app.config['BABEL_TRANSLATION_DIRECTORIES'] = 'translations'

def _discover_supported_locales():
    """ Build the supported-locales list by walking the translations
    directory. We require a *compiled* messages.mo (not just .po) so a
    half-edited catalog without `pybabel compile` doesn't get exposed
    with mostly-empty strings. "en" is prepended unconditionally as the
    source language. """
    locales = ['en']
    base = os.path.join(app.root_path,
                        app.config['BABEL_TRANSLATION_DIRECTORIES'])
    try:
        for entry in sorted(os.listdir(base)):
            if entry == 'en':
                continue
            mo = os.path.join(base, entry, 'LC_MESSAGES', 'messages.mo')
            if os.path.isfile(mo):
                locales.append(entry)
    except FileNotFoundError:
        pass
    return locales

SUPPORTED_LOCALES = _discover_supported_locales()

def _select_locale():
    """ Pick the locale for the current request. Priority: the logged-in
    user's persisted language pref (stashed in the Flask session at
    login by views._stash_user_language, since the web layer can run
    on an SSO host without direct backend access), then the browser's
    Accept-Language best match against SUPPORTED_LOCALES, else the
    Babel default. The user-pref always wins so an explicit choice in
    the OTPme profile is honored regardless of which browser the user
    happens to be on. We only honor the stashed pref while the user
    is *currently* authenticated, because the Flask session cookie can
    survive past logout and would otherwise pin /login to the previous
    user's language. """
    try:
        from flask_login import current_user
        if getattr(current_user, 'is_authenticated', False):
            lang = flask_session.get('user_language')
            if lang and lang in SUPPORTED_LOCALES:
                return lang
    except Exception as e:
        from otpme.lib import config
        log_msg = _("Locale selector: user-pref lookup failed: {error}", log=True)[1]
        log_msg = log_msg.format(error=e)
        config.logger.debug(log_msg)
    try:
        match = request.accept_languages.best_match(SUPPORTED_LOCALES)
        if match:
            return match
    except Exception as e:
        from otpme.lib import config
        log_msg = _("Locale selector: accept-language parse failed: {error}", log=True)[1]
        log_msg = log_msg.format(error=e)
        config.logger.debug(log_msg)
    return app.config['BABEL_DEFAULT_LOCALE']

babel = Babel(app, locale_selector=_select_locale)

# Flask-Babel auto-exposes `gettext`/`ngettext` as Jinja globals but
# NOT `get_locale`. Templates use it to set `<html lang="...">`, so
# expose it explicitly here. Wrapped in `str(...)` because get_locale()
# returns a Babel `Locale` object whose default __str__ is the BCP-47
# tag we want.
@app.context_processor
def _inject_get_locale():
    return {'get_locale': lambda: str(get_locale() or app.config['BABEL_DEFAULT_LOCALE'])}

# Expose the cached admin-access flag to every template so the header
# badge in base.html can be rendered without every view having to pass
# it in explicitly. The value is stashed / cleared in views.py
# (login, /settings/admin_access GET+POST, logout). Only surface it
# while the user is currently authenticated -- the flask_session
# cookie can survive briefly past logout in edge cases and we don't
# want a stale flag to leak into the anonymous /login header.
@app.context_processor
def _inject_admin_access_state():
    try:
        from flask_login import current_user
        if not getattr(current_user, 'is_authenticated', False):
            return {'admin_access_enabled': False}
        return {'admin_access_enabled':
                bool(flask_session.get('admin_access_enabled'))}
    except Exception:
        return {'admin_access_enabled': False}

# Whether our site is in maintenance, for the banner in base.html and
# the pages that offer nothing then (see views._site_maintenance()).
@app.context_processor
def _inject_site_maintenance():
    try:
        from otpme.web.app.views import _site_maintenance
        return {'site_maintenance': _site_maintenance()}
    except Exception:
        return {'site_maintenance': False}

# Every URL of a static file carries the mtime of the file (?v=). The
# files are sent without Cache-Control, so a browser may take one from
# its cache without asking: after an update a page then ran the old
# script against the new template and the new server. With the mtime
# in the URL a changed file is a new URL. For every url_for('static'),
# in the templates and in the code.
@app.url_defaults
def _static_file_version(endpoint, values):
    if endpoint != 'static' or 'v' in values:
        return
    filename = values.get('filename')
    if not filename:
        return
    path = os.path.join(app.static_folder, filename)
    try:
        values['v'] = int(os.stat(path).st_mtime)
    except OSError:
        pass

lm = LoginManager()
lm.init_app(app)
# Plain GET navigation to a @login_required route (e.g. /settings)
# without a live session previously hit Flask-Login's default
# ``abort(401)`` -- the browser rendered a bare "Unauthorized" page.
# Pointing ``login_view`` at the login route turns that into a 302 to
# /login so an idle tab degrades gracefully.
lm.login_view = 'login'


@lm.unauthorized_handler
def _handle_unauthorized():
    """ Flask-Login dispatches here when ``@login_required`` fires
    without a current_user.

    For AJAX/JSON callers (settings page buttons -- admin access
    toggle, device tokens, passkey list, ...), we return a structured
    401 with a ``redirect`` URL and a ``session_expired`` marker.
    The frontend's ``readJsonResponse`` helper navigates to /login
    on that signal instead of surfacing the bare "Unauthorized" text.

    Plain browser navigation falls through to the standard
    ``login_view`` redirect (302 /login). """
    accept = request.headers.get('Accept', '')
    is_ajax = ('application/json' in accept
               or request.headers.get('X-CSRFToken') is not None
               or request.headers.get('X-Requested-With') == 'XMLHttpRequest')
    if is_ajax:
        return jsonify({
            'error': gettext("Your session expired. Please log in again."),
            'redirect': url_for('login', _external=True, _scheme='https'),
            'session_expired': True,
        }), 401
    return redirect(url_for('login'))

# CSRF protection covers every state-mutating method (POST/PUT/PATCH/
# DELETE) on every route by default. HTML forms keep working via
# `form.hidden_tag()` (renders the synchronizer token as a hidden
# field); JSON-fetch callers send the same token via the
# `X-CSRFToken` header -- see static/csrf.js / fetchJSON().
csrf = CSRFProtect(app)


@app.errorhandler(CSRFError)
def _handle_csrf_error(e):
    """ CSRF synchronizer-token mismatch / expiry handler.

    The default Flask-WTF response is a 400 HTML page, which
    ``fetchJSON()`` callers try to ``resp.json()`` -- producing the
    unhelpful "JSON.parse: unexpected character at line 1 column 1"
    in the browser when the user leaves a page (login, settings) open
    long enough for the CSRF token bound to their Flask session to
    expire. We sniff the ``X-CSRFToken`` request header -- always
    attached by ``fetchJSON`` for state-mutating requests -- and serve
    a JSON body the frontend's ``readJsonResponse`` helper can
    surface as a readable message ("Your session expired...").
    ``csrf_expired`` tells ``fetchJSON`` to get a new token from
    /csrf_token and send the request once more, so the user sees this
    message only if that fails too.

    HTML form posts (no ``X-CSRFToken`` header, just a hidden field)
    go back to the page the form was on, with a message. The new page
    has a new token, so a second try works without a reload. """
    if request.headers.get('X-CSRFToken') is not None \
            or 'application/json' in request.headers.get('Accept', ''):
        payload = {
            'error': gettext("Your session expired. Please reload the page and try again."),
            'session_expired': True,
            'csrf_expired': True,
        }
        return jsonify(payload), 400
    # Lazy import: views is loaded after this module body.
    from otpme.web.app.views import _safe_next_url
    target = None
    if request.referrer:
        ref = urlsplit(request.referrer)
        path = ref.path
        if ref.query:
            path = f"{path}?{ref.query}"
        target = _safe_next_url(path)
    if not target:
        target = url_for('index', _external=True, _scheme='https')
    flash(gettext("The page was open too long. Please try again."))
    return redirect(target)


def _ratelimit_key():
    """ Per-request IP for Flask-Limiter buckets. Uses
    views.check_forwarded_for() so X-Forwarded-For is honoured ONLY for
    requests coming from a trusted reverse-proxy IP -- spoofing the
    header from outside the proxy doesn't break the rate-limit. Lazy
    import: views is loaded after this module body so a top-level
    import would deadlock. """
    from otpme.web.app.views import check_forwarded_for
    return check_forwarded_for()[0]


def _build_limiter_storage_uri():
    """ Build a Flask-Limiter storage URI from OTPme's configured cache
    backend (redis or memcached on a Unix socket). Sharing storage with
    the cache keeps counters consistent across gunicorn workers; in-
    memory (per-worker buckets) loosens the effective limit by the
    worker count.

    Falls back to ``memory://`` if detection fails -- the limit then
    becomes per-worker but the Flask-Limiter "production warning"
    is silenced (we've explicitly opted in). """
    try:
        from otpme.lib import config
        cache_module = config.get_cache_module()
        socket = cache_module.get_socket()
        if config.cache_type == 'redis':
            return f"redis+unix://{socket}"
        if config.cache_type == 'memcached':
            return f"memcached://{socket}"
    except Exception as e:
        try:
            from otpme.lib import config
            log_msg = _("Rate-limiter: could not build cache storage URI: {error}",
                        log=True)[1]
            log_msg = log_msg.format(error=e)
            config.logger.debug(log_msg)
        except Exception:
            pass
    return "memory://"


# Rate-limiter: protects credential-bearing endpoints (login,
# fido2_auth_begin) from brute-force and DoS. Per-IP keys via
# _ratelimit_key. Storage URI is built from OTPme's cache backend so
# counters are shared across gunicorn workers (and across SSO hosts
# if they target the same cache).
limiter = Limiter(
    key_func=_ratelimit_key,
    app=app,
    # No global default -- per-route decorators express intent. Keeps
    # static / GET-only endpoints unrestricted.
    default_limits=[],
    headers_enabled=True,
    strategy='fixed-window',
    storage_uri=_build_limiter_storage_uri(),
)

from otpme.web.app import views

from otpme.web.app.oidc import oidc_bp
app.register_blueprint(oidc_bp, url_prefix='/oidc')

# OIDC endpoints are API/spec-driven: RPs authenticate via client
# credentials (/token, /introspect, /revoke) or bearer tokens
# (/userinfo); /authorize uses the OAuth `state` parameter as its CSRF
# defense; /end_session uses `id_token_hint`. Requiring a Flask session
# CSRF token would break standards-compliant clients. The one browser-
# driven form (consent) ships with its own per-render nonce stored
# server-side in flask_session (see oidc/views.py _oidc_consent_nonce).
csrf.exempt(oidc_bp)

# The tiqr endpoints are reached by the phone app, which has no Flask
# session and therefore no CSRF token to present. What authorises them
# instead is the signed grant in the URL (enrollment) or the OCRA
# response itself (authentication).
#
# /tiqr is the phone and nothing else, so the CSRF boundary is a URL
# boundary too: everything under this prefix is exempt, without
# exception. The browser halves of the same flows live in views.py
# under /login/tiqr (starting a login, polling for its result, typing
# the response) and /settings/tiqr (managing enrolled phones), and keep
# their CSRF protection.
#
# Worth keeping that way. The phone URLs are fixed by the protocol --
# they travel into the app inside the enrollment metadata and cannot be
# changed afterwards -- while the browser ones are free. Mixing the two
# under one prefix would mean a route added to this blueprint by
# mistake becomes exempt with nothing in its URL to show it.
from otpme.web.app.tiqr import tiqr_bp
app.register_blueprint(tiqr_bp, url_prefix='/tiqr')
csrf.exempt(tiqr_bp)

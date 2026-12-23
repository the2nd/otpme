# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
""" The REST API of restd.

    schema.py   which commands there are and what they take, out of the
                help dicts ('_rest_commands')
    auth.py     who sends the request: a jwt token in access group MGMT
    handler.py  runs a command the way mgmtd does
    app.py      the Flask app gunicorn serves
"""
import os

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

API_PREFIX = "/api/v1"

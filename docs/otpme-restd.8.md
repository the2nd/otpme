# NAME

otpme-restd - the REST API of OTPme

# SYNOPSIS

**POST** **https://***node***:2032/api/v1/***type***/***command*  
**GET** **https://***node***:2032/api/v1/openapi.json**

# DESCRIPTION

**restd** lets a program run OTPme commands over HTTPS, with JSON in and
out. A script that adds users, for example, does not need the
**otpme-\*** tools and no login. It sends a JWT with each request
instead.

A command does over REST what it does on the command line. restd finds
the object, the command and its arguments the way **mgmtd** does, and
runs the command the same way. The token of the JWT needs the same
rights as a user who runs the command on the command line: roles, groups
and ACLs, see **otpme-token**(1).

restd runs on the master node only, like **mgmtd** takes commands only
there. **clusterd** starts it when the node becomes master and stops it
when the node gives up the role, see **otpme-controld**(8). It has no
command of its own.

# THE JWT

A JWT comes from a token of type **jwt**. **otpme-token --type jwt add**
makes the token and shows its JWT. A token has one JWT at a time:
**gen_jwt** makes a new one, and the old one stops working. See **JWT
Token** in **otpme-token**(1).

The token must be in the access group **MGMT**, directly or through a
role. Its user and the token must be enabled.

The JWT goes in the header of each request:

> Authorization: Bearer *JWT*

Without a valid JWT the answer is 401. It does not say why. The log of
restd does. **otpme-token test** says it too.

# REQUESTS

A command is a POST to **/api/v1/***type***/***command*, for example
**/api/v1/user/add** for **otpme-user add**. The body is a JSON object,
sent with the header **Content-Type: application/json**.

The object goes in the field **object**. Every other field has the name
the command line gives the value, not the name of the option. The
command line names them in its syntax, and the OpenAPI document lists
them. For **otpme-user add** the option **--roles** fills
**default_roles**, and **--no-default-token** sets **add_default_token**
to false.

An option without a value  
is true or false. false is the same as leaving it out.

A list  
is a JSON list of strings, not a text with commas.

A text  
is a JSON string.

Other values  
are taken as the command line takes them: **"30"** is the number 30. A
JSON number or true or false stays what it is.

A file  
is the content of the file. A binary file, such as a photo, is the
content in base64.

A field the command does not have is refused with 400. So is a missing
field the command needs, and a value the command does not allow, for
example a **return_type** it does not know.

**force** is set for every command. There is nobody to answer "Are you
sure?".

A new token gets no QR code, for example with **user/add**: the code is
made for a terminal. The secret and the PIN of the token are in
**output** if the token of the JWT may see them, with
**view_all:initial_secret** and **view_all:initial_pin**.

A policy of type **authonaction** does not apply: a program cannot log
in again, see **otpme-policy**(1). The JWT is what a request is checked
with.

A token is added with **/api/v1/token/add** and **token_type**, like
**otpme-token --type** *type* *add*. For a command of an object that has
a type, such as **gen_jwt**, restd takes the type from the object.

# ANSWERS

The answer is a JSON object:

> {"status": true, "output": "..."}

**output** is what the command says on the command line, as one text, in
English. On an error there is also **error**.

A command that lists or finds objects, such as **list_tokens** or
**find_roles**, also gives **data** when it works: a JSON list of
strings, one for each object. **output** has the same, one a line.

> {"status": true, "output": "berlin/admins", "data":
> \["berlin/admins"\]}

**list** gives the names of the objects the same way.

**show** without an object, or with a pattern such as **st\*** in
**object**, gives a JSON object for each row of its table. The keys are
the column headers of the table, the names **output_fields** takes. A
cell with more values, such as the roles of a group, is a list. A cell
the token of the JWT may not see is null; the table shows "-" there.
**output** says how many objects there are, as the line under the table
does. **max_len** is the size limit, as **-z** on the command line. The
fields that shape the table (**--raw**, **--csv**, **--csv-sep**) are
not there.

>     {"status": true, "output": "Total 1 group(s).",
>      "data": [{"groupname": "staff", "roles": ["admins", "users"],
>                "sync_users": null}]}

**show** with the name of one object gives the details of that object as
text, as on the command line.

The help of each type names these commands, in **\_rest_data**, and the
OpenAPI document shows **data** for them.

**200**  
The command worked.

**400**  
The request does not fit the command.

**401**  
No valid JWT.

**404**  
No such command, or not one the REST API has, or no such object.

**409**  
The command wanted to ask something. restd stops it there; nothing is
written. This happens when a command needs something only the command
line can give, for example **info** without a text.

**422**  
The command failed. **output** says why, as the command line would.

**503**  
This node is not the master, or the cluster is not ready.

A command runs to its end before the answer comes.

# COMMANDS

Not every command is there. The help of each type names those that are,
in **\_rest_commands**. **/api/v1/openapi.json** lists them all with
their fields, as OpenAPI 3.1. It needs no JWT.

There are commands of **user**, **group**, **role**, **token**, **host**
and **accessgroup**: add, delete, change, assign and show.

A token of these types can be added: **hotp**, **totp**, **motp**,
**password**, **otp_push**, **ssh**, **link** and **jwt**. A token that
is made with a device on the client cannot: fido2, u2f and the yubikey
types. Their settings can be changed, for example **uv** of fido2.

The password of a token (**password** of password, otp_push and ssh) is
set with a value or with **auto_password**. Without either the command
asks, and the answer is 409.

These are not there: the keys of a user, everything else that shows or
sets a secret (for example **dump_token_data**, **temp_password**,
**show_password**, **export**, and of the token types **secret**,
**pin**, **show_secret**, **show_pin**, **gen**, **gen_mschap**,
**gen_qrcode**), the signatures of a token, which are made with the
private key on the client, **admin_access**, **renew_cert**,
**public_key**, **deploy**, **test** of a token, and changing the
changelog.

# AUTHENTICATING USERS

A program can also ask whether the password or OTP of a user is right,
as a RADIUS server does. This is a normal auth request, not a login to
the REST API: the request still needs the JWT, and the user gets no
access to the API.

**/api/v1/auth/verify** takes **username**, **password** and, if needed,
**otp** and **client**. **password** is what a user types at a login
prompt. restd puts **otp** after it, so a password with a second factor
can come in two fields.

restd sends the request to **authd** on its node, so it is the same
request as one from RADIUS. The client decides the access group, and
with it the tokens, the policies, the count of failed logins and the
session times, see **otpme-client**(1). The address of the client is
always the address the request comes from. Without **client**, authd
finds the client by that address. A client with addresses only takes
requests from them, or from the networks they name, such as
**192.0.2.0/24**. restd checks this itself and refuses any other request
with **422**, before authd sees it. A user of another site is sent on to
that site.

It works for tokens a user types: password, hotp, totp, motp and the
script types. It does not work for fido2, ssh and otp_push. A MAC
address as username and password, as a switch sends it over RADIUS, is
refused with **422**: a MAC address is no secret.

When the user is authenticated, the answer has the SLP of the new
session in **data**. **output** is the message of authd, such as
**AUTH_OK_OTP** or **AUTH_OK_STATIC**.

>     {"status": true, "output": "AUTH_OK_OTP", "data": {"slp": "..."}}

**/api/v1/auth/logout** takes **username**, **slp** and **client**, if
verify had it, and ends that session. It only logs out, never in, and it
is not counted as a failed login. **output** is **SESSION_LOGOUT_OK**.

**/api/v1/auth/verify_mschap** is MS-CHAPv2, for a program that ends it
itself, such as a VPN server. It takes what the client sent, each as
hex: **auth_challenge** (the 16 bytes the server sent),
**peer_challenge** (16 bytes) and **nt_response** (24 bytes), with
**username** and, if needed, **client**. The username is the one the
client used for the NT response. It works for tokens with MS-CHAP on,
see **enable_mschap** in **otpme-token**(1).

When the user is authenticated, **data** has what the server needs to
finish: **authenticator_response** (the **S=...** string for the
client), **mppe_send_key** and **mppe_recv_key** (16 bytes each, in hex,
from the side of the server: the send key encrypts what the server
sends) and the SLP of the session. The hash of the password does not
leave restd.

>     {"status": true, "output": "...", "data": {"slp": "...",
>      "authenticator_response": "S=...",
>      "mppe_send_key": "...", "mppe_recv_key": "..."}}

**200**  
The user is authenticated, or logged out.

**400**  
The request does not fit the command.

**401**  
No valid JWT.

**422**  
The authentication or the logout failed. **error** does not say why. The
log of authd does.

**503**  
authd does not answer.

# NETWORK

restd listens on port 2032 on all addresses, so on the floating IP of
the site too.

restd runs four requests at a time. A client has 10 seconds for the TLS
handshake and the request line and headers of each request. No single
read or write on the connection waits longer than 30 seconds. A client
that is slower loses the connection, so a few slow clients cannot block
restd. A command that runs longer is not stopped.

A client connects to the REST FQDN of the site. It has to point to the
floating IP in DNS, so the client reaches the master node by it after a
failover too. restd shows the REST certificate of the site, made for
that name. See **REST API** in **otpme-site**(1) for **rest_fqdn**,
**rest_cert** and **rest_key**.

The CA of the site makes that certificate. A client then needs that CA
and the CAs above it, up to **REALM_CA**:

> **(otpme-ca dump_cert SITE_CA; otpme-ca dump_ca_chain SITE_CA) \>
> ca.pem**

A certificate of a public CA set with **rest_cert** needs nothing of
this.

restd does not start without a REST certificate and key, or with a pair
that does not fit; its log says so. A site from before the REST API gets
them with **otpme-site upgrade**.

# EXAMPLES

Make a token for a script, give it the rights it needs, and add it to
**MGMT**:

>     otpme-token --type jwt add --valid 90D alice/rest1
>     otpme-role add_token useradmins alice/rest1
>     otpme-accessgroup add_token MGMT alice/rest1

Add a user:

>     curl --cacert ca.pem -H "Authorization: Bearer $JWT" \
>         -H "Content-Type: application/json" \
>         -d '{"object": "bob", "group": "staff", "default_roles": ["staff"]}' \
>         https://berlin.example.org:2032/api/v1/user/add

Disable a token:

>     curl --cacert ca.pem -H "Authorization: Bearer $JWT" \
>         -H "Content-Type: application/json" \
>         -d '{"object": "bob/login"}' \
>         https://berlin.example.org:2032/api/v1/token/disable

Show the groups whose name starts with **st**, with three columns:

>     curl --cacert ca.pem -H "Authorization: Bearer $JWT" \
>         -H "Content-Type: application/json" \
>         -d '{"object": "st*", "output_fields": "groupname,roles,sync_users"}' \
>         https://berlin.example.org:2032/api/v1/group/show

List the tokens of a role, as UUIDs:

>     curl --cacert ca.pem -H "Authorization: Bearer $JWT" \
>         -H "Content-Type: application/json" \
>         -d '{"object": "staff", "return_type": "uuid"}' \
>         https://berlin.example.org:2032/api/v1/role/list_tokens

Check the password and OTP of alice for the client **webapp**, and end
the session again:

>     curl --cacert ca.pem -H "Authorization: Bearer $JWT" \
>         -H "Content-Type: application/json" \
>         -d '{"username": "alice", "password": "...", "otp": "123456", "client": "webapp"}' \
>         https://berlin.example.org:2032/api/v1/auth/verify
>     curl --cacert ca.pem -H "Authorization: Bearer $JWT" \
>         -H "Content-Type: application/json" \
>         -d '{"username": "alice", "slp": "...", "client": "webapp"}' \
>         https://berlin.example.org:2032/api/v1/auth/logout

Get the OpenAPI document:

>     curl --cacert ca.pem https://berlin.example.org:2032/api/v1/openapi.json

# FILES

*/var/log/otpme/otpme-restd.log*  
The log of restd: each request, with the address of the client and the
token, and why a JWT was refused. The directory is **LOG_DIR**, see
**otpme.conf**(5).

# SEE ALSO

**otpme**(7), **otpme-site**(1), **otpme-token**(1),
**otpme-accessgroup**(1), **otpme-client**(1), **otpme-controld**(8)

# AUTHOR

the2nd &lt;the2nd@otpme.org\>

# NOTE

This manual page was created with AI assistance.

# COPYRIGHT

Copyright © 2014-2025 the2nd. License: GPLv3

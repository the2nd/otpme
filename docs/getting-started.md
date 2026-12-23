# Getting Started with OTPme

This guide walks through the initial setup of an OTPme realm and explains
common day-to-day administration tasks using a practical example.

The example has a node `node1` and a host `host1`. The prompt in front of a
command shows where to run it, and as which user:

| Prompt | Where and as whom |
|--------|-------------------|
| `root@node1:~#` | root on the node: the site, the nodes and the cluster |
| `root@host1:~#` | root on the host: join, sync, signers and `login` |
| `dave@host1:~$` | the site admin on the host, with the YubiKey: most commands |
| `joe@host1:~$` | a normal user on the host |
| `root@node2:~#` | root on a second node (chapter 22) |
| `root@host2:~#` | root on a second host, to try things without touching `host1` |
| `root@berlin-node1:~#` | root on a node of a second site `berlin` |

## Prerequisites

### Testing without hosts and clients

If you just want to try out OTPme on a single node without setting up hosts or
RADIUS clients, you can initialize the realm with `localhost 127.0.0.1` as the
site FQDN and address. You can always migrate to a fully functional setup later.

### DNS records for a production setup

When using OTPme with real hosts and clients, the following DNS records are
required. The example uses the realm `otpme.org`, site `munich` and a
floating cluster IP `192.168.1.100`:

```
$ORIGIN _tcp.munich.otpme.org.
_otpme-join    SRV 10 1 2024 login.munich.otpme.org.
_otpme-realm   TXT "otpme.org"
_otpme-site    TXT "munich"

$ORIGIN munich.otpme.org.
login          A   192.168.1.100
node1          A   192.168.1.1
node2          A   192.168.1.2
mgmt           A   192.168.1.100
sso            A   192.168.1.100
rest           A   192.168.1.100
```

`rest` is the name of the REST API (chapter 38).

`node1`, `node2` etc. must match the hostnames and IPs of your actual nodes.

### Load balancing

For load-balanced authentication and login requests across multiple nodes, set
an auth FQDN for the site and add a round-robin DNS record for it:

```console
root@node1:~# otpme-site auth_fqdn munich auth.munich.otpme.org
```

```
$ORIGIN munich.otpme.org.
auth    A   192.168.1.1
        A   192.168.1.2
```

If you only have one site you can use the realm domain directly for all records
(e.g. `auth.otpme.org` instead of `auth.munich.otpme.org`).

## 1. Initialize a Realm

The first step is to initialize a realm. This creates the root CA, the master
site and the first node, the master node. The node is named after the host name
of the machine. The arguments are the realm name, the site name, the FQDN of
the site and its floating IP. The FQDN becomes the auth, the management and the
SSO FQDN of the site. Without the IP it is looked up in DNS under the FQDN.

```console
# Create the realm otpme.org with the site munich, the certificates and node1.
root@node1:~# otpme-realm init \
    --country DE \
    --state Bayern \
    --locality Muenchen \
    --organization "OTPme" \
    --ou IT \
    --email admin@otpme.org \
    --ca-valid 3650 \
    --ca-key-len 4096 \
    --site-valid 3650 \
    --site-key-len 4096 \
    --node-valid 3650 \
    --node-key-len 4096 \
    --dicts abbreviations-it,at-surnames,common-passwords,de-female,de-male,de-surnames,de-top10000,english-guessing,english,en-top10000,german-guessing,german,us-female,us-male,us-surnames \
    --id-ranges "uidNumber:s:70000-80000,gidNumber:s:70000-80000" \
    otpme.org munich login.munich.otpme.org 192.168.1.100
* Starting postgres...
* Creating otpme DB...
Verifying floating IP: 192.168.1.100
Generating encryption master key...
Adding site 'munich' with address '192.168.1.100' as realm master.
Adding unit: templates
Adding policy: password_strength
Adding dictionary: english
...
Adding realm CA '/otpme.org/munich/cas/REALM_CA'.
Adding site CA '/otpme.org/munich/cas/SITE_CA'.
Generating site certificate (4096 bits).
Adding node: node1
...
Token secret: <token_secret>
Token PIN: <pin>
Adding token root/login to role REALM_USER.
Adding token root/login to role SITE_ADMIN.
...
Creating DB indexes...
Realm initialized successful.
Adding token root/login to accessgroup JOIN.
Generating new certificate...
Generating new certificate...
```

> **Important:** Keep the token secret and the PIN of `root/login` in a safe
> place. OTPme shows them only here.

| Option | Description |
|--------|-------------|
| `--country` / `--state` / `--locality` | Location fields for CA certificates |
| `--organization` / `--ou` / `--email` | Organisation fields for CA certificates |
| `--ca-valid` | CA certificate validity in days (3650 = 10 years) |
| `--ca-key-len` | CA key length in bits |
| `--site-valid` / `--site-key-len` | Validity and key length for the site certificate |
| `--node-valid` / `--node-key-len` | Validity and key length for the node certificate |
| `--dicts` | Word dictionaries loaded into the password strength checker |
| `--id-ranges` | UID/GID ranges assigned to this realm |

`--dicts` takes only the dictionaries OTPme comes with. They are in
`/etc/otpme/dicts/`: `english`, `german`, `common-passwords`, `en-top10000`,
`de-top10000`, `english-guessing`, `german-guessing`, `us-male`, `us-female`,
`us-surnames`, `de-male`, `de-female`, `de-surnames`, `at-surnames` and
`abbreviations-it`. The example takes all of them. Without `--dicts` the site
gets none. Dictionaries can be added later, see `otpme-dictionary(1)`.

## 2. Start the Daemons

```console
# Start all OTPme daemons on node1. This prints nothing and returns before they are ready.
root@node1:~# otpme-controld start

# Show the state of the cluster. Wait until it says Online.
root@node1:~# otpme-cluster status
Reading cluster data from node: node1
Cluster status: Online
node1 (Quorum: 1) (Master: node1) (Objects: <checksum>) (Data: <checksum>) ...
```

## 3. Allow Local Management Without OTPme Login

So that root on `node1` can manage OTPme without logging in, set this option
in the configuration file of the node:

`/etc/otpme/otpme.conf`
```
USE_MGMTD_SOCKET="True"
```

This only works on a node. On a host every management command needs an OTPme
login.

```console
# Set USE_MGMTD_SOCKET="True" in this file.
root@node1:~# editor /etc/otpme/otpme.conf

# Show that root has no OTPme login.
root@node1:~# otpme-tool whoami
You are not logged in.

# Manage OTPme all the same, through the local socket.
root@node1:~# otpme-user list
TOKENSTORE
root
```

## 4. Configure Management and SSO FQDNs

`init` makes the FQDN of the site the management and the SSO FQDN too. To use
other names (e.g. `sso.munich.otpme.org` for the portal), change them. Both
need DNS records pointing to the floating IP. The management FQDN is used
by `mgmtd` and `ldapd`; the SSO FQDN is used by `httpd` for the SSO
portal. The commands create the corresponding certificates automatically:

```console
# Set the name mgmtd and ldapd are reached under, and create its certificate.
root@node1:~# otpme-site mgmt_fqdn munich mgmt.munich.otpme.org
This also creates a new mgmt certificate. Change mgmt FQDN of site 'munich' to 'mgmt.munich.otpme.org'?: y
Generating new certificate...

# Let ldapd load the new certificate. A reload is not enough.
root@node1:~# otpme-controld restart ldapd

# Set the name of the SSO portal, and create its certificate.
root@node1:~# otpme-site sso_fqdn munich sso.munich.otpme.org
This also creates a new SSO certificate. Change SSO FQDN of site 'munich' to 'sso.munich.otpme.org'?: y
Generating new certificate...

# Let the portal load its new certificate.
root@node1:~# otpme-controld reload httpd

# Check that LDAP shows a valid certificate for the new name.
root@node1:~# echo | openssl s_client -connect mgmt.munich.otpme.org:636 -CAfile /etc/otpme/ssl/ca.pem -verify_hostname mgmt.munich.otpme.org 2>/dev/null | grep Verification
Verification: OK
```

## 5. Join host1

Add `host1` on the node. This shows its JOTP, a one-time password for the
join:

```console
# Add the object for host1 and show its JOTP.
root@node1:~# otpme-host add host1
Adding host: host1
You can use the following JOTP to join the host: <jotp>

# Show the fingerprint of the site certificate, to compare it at the join.
root@node1:~# openssl x509 -in /etc/otpme/ssl/otpme.org-munich.pem -noout -fingerprint -sha256
sha256 Fingerprint=<fingerprint>
```

OTPme must be installed on `host1` (see the README), and `host1` must resolve
the DNS records of the site. Join `host1` with the JOTP. This shows a LOTP,
which lets the host leave the realm later.

`--jotp -` asks for the JOTP and does not show what you type. Given on the
command line, `--jotp <jotp>` works too, but then the JOTP is in the process
list, where every user of the machine can read it. Whoever reads it can join
a machine of their own with it.

The join asks for a new master password. It protects the key of this machine.
Keep it in a safe place: `otpme-tool regen_master_key` needs it if the key file
is lost.

```console
# Join host1 to the realm with the JOTP. Compare the fingerprint, and choose a master password.
root@host1:~# otpme-tool join --jotp -
JOTP: 
Generating encryption master key...
Please give new master password:
Please repeat master password:
Trying to join otpme.org/munich
Trust the following site certificate? sha256:<fingerprint> [y/n] y
Processing base objects from joind...
Starting OTPme daemons...
Creating DB indexes...
Host host1 joined realm otpme.org.
You can use the following LOTP to leave the realm: <lotp>

# Show that the first sync has run.
root@host1:~# otpme-tool sync_status
/otpme.org/munich: nsscache: 22:59:09 26.11.2026 (0:00:14)
/otpme.org/munich: objects: 22:59:15 26.11.2026 (0:00:08)
/otpme.org/munich: ssh_authorized_keys: 22:59:12 26.11.2026 (0:00:11)
/otpme.org/munich: token_counters: 22:59:12 26.11.2026 (0:00:11)
/otpme.org/munich: used_otps: 22:59:12 26.11.2026 (0:00:11)
```

At the join the host shows the fingerprint of the site certificate, in
lower case and without colons. Compare it with the one `openssl` printed
on the node.

## 6. Configure PAM on host1

The PAM module lets users of the realm log in on `host1`. At the first login
it also creates their home directory, from `/etc/skel`. The options for this
are `create_home` and `home_skel` on the `pam_otpme.py` line of the PAM file
`/etc/pam.d/otpme-auth`, see `pam_otpme(8)`.

Install `pam_python`, link the module and copy the OTPme PAM files.
`/etc/otpme/deploy` comes from the installation, when `etc/otpme` is copied to
`/etc` (see the README):

```console
# Install the PAM module that runs Python scripts as PAM modules.
root@host1:~# apt-get install libpam-python

# Link the OTPme script to where pam_python.so looks for it.
root@host1:~# ln -s /etc/otpme/deploy/pam/pam-python/pam_otpme.py /lib/security/

# Copy otpme-auth, otpme-account and otpme-session to /etc/pam.d/.
root@host1:~# cp /etc/otpme/deploy/pam/otpme-* /etc/pam.d/
```

The module finds OTPme through `/etc/otpme/PYTHONPATH`. The file must name the
`site-packages` directory of your OTPme. Create it if it is missing:

```console
# Check where the PAM module finds OTPme.
root@host1:~# cat /etc/otpme/PYTHONPATH
/opt/otpme/lib/python3.11/site-packages/
```

> **Warning:** Keep a root shell open until a login works. After the next step
> the local passwords no longer work for this service, only logins of the
> realm do.

In `/etc/pam.d/login` replace the default includes:

```
# Comment out the default includes:
#@include common-auth
#@include common-account
#@include common-session

# Add OTPme includes:
@include otpme-auth
@include otpme-account
@include otpme-session
```

The next chapter tests the login with the first user.

## 7. Site Admin with a YubiKey

> **Important:** Signatures decide what your hosts trust: scripts, SSH
> tokens, jobs and the members of the password store. Whoever has the sign
> key can run code as root on your hosts. So do all signing with a YubiKey
> in PIV mode. The private key never leaves the YubiKey. Software keys
> (`gen_keys`) are not safe: while they are used, the private key is
> unencrypted in memory and in otpme-agent. Use them only to test OTPme.

Add the user dave. The password token is only for the first login. Set its
password, then make dave an admin with the role `SITE_ADMIN`:

```console
# Add the user dave with a password token for the first login.
root@node1:~# otpme-user add --default-token-type password dave
Adding user: dave
Setting group: munich
Searching free ID for attribute: uidNumber (range s:70000-80000)
Using uidNumber: 70001
Adding token: login
NOTE: You may want to add a second factor token (e.g. OTP token) to improve security.
Token password: <password>
Adding token dave/login to role REALM_USER.

# Set the password of this token.
root@node1:~# otpme-token --type password password dave/login
New password: <password>
Re-type password: <password>

# Make dave a site admin.
root@node1:~# otpme-role add_token SITE_ADMIN dave/login
Add token 'dave/login' to role 'SITE_ADMIN'?: y
Adding token dave/login to role SITE_ADMIN.
```

Let dave log in on `host1`, and bring the user to `host1`. The sync runs in
the background, `sync_status` shows when it is done:

```console
# Let the token of dave log in on host1. This also brings dave to host1 with the next sync.
root@node1:~# otpme-host add_token host1 dave/login
Add token 'dave/login' to host 'host1'?: y
Adding token dave/login to host host1.

# Start a sync, so that host1 gets the user dave.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# Show when the sync is done.
root@host1:~# otpme-tool sync_status
/otpme.org/munich: nsscache: 22:59:09 26.11.2026 (0:01:33)
/otpme.org/munich: objects: 23:00:39 26.11.2026 (0:00:03)
/otpme.org/munich: ssh_authorized_keys: 23:00:37 26.11.2026 (0:00:05)
/otpme.org/munich: token_counters: 23:00:37 26.11.2026 (0:00:05)
/otpme.org/munich: used_otps: 23:00:37 26.11.2026 (0:00:05)

# Check that dave has arrived on host1. realmusers must be there.
root@host1:~# id dave
uid=70001(dave) gid=70001(munich) groups=70001(munich),70000(realmusers)
```

Test the PAM module: log in with the password. This creates `/home/dave`. If
it fails, look at `/var/log/syslog`:

```console
# Test the PAM login with the password.
root@host1:~# login dave
```

Put the YubiKey into `host1` and replace the token with the YubiKey:

```console
# Replace the password token with the YubiKey and create the keys of dave on it.
# WARNING: This erases all PIV keys on the YubiKey. To keep the keys on it, add -n.
dave@host1:~$ otpme-token --type yubikey_piv deploy --add-user-key -r dave/login
Password/OTP: <password>
Adding token: login
Smartcard password: <pin>
Confirm password: <pin>
Use token password to protect backup file? (y/n) y
Reset PIV-Applet? All keys, certs and PIN are deleted! [y/N]: y
PIV-Applet reset.
PIN changed.
PUK changed.
Key imported to slot AUTHENTICATION.
Key imported to slot KEY_MANAGEMENT.
Trying to preserve token ACLs...
Trying to preserve token config parameters...
Yubikey PIV token deployed successful.

# End the session that is still logged in with the password token.
dave@host1:~$ exit
```

The deploy writes an encrypted backup of the private keys to
`/dev/shm/dave_login.json`. Move it to a safe place. `/dev/shm` is gone after
a reboot.

> **Note:** Use RSA keys (the default) if you want to use `ssh-agent`.
> OpenSSH 9.2 cannot load an Ed25519 key from a YubiKey.

Let dave sign and decrypt on the YubiKey, keep the card open for 5 minutes
after the PIN, and add the key to the SSH agent at login. `otpme-shell` needs
the last one:

```console
# Let dave sign and decrypt on the YubiKey.
root@node1:~# otpme-user key_script dave scripts/key_script.sh -- --yubikey-piv
Change key script of user 'dave' to 'scripts/key_script.sh'?: y

# Keep the card open for 5 minutes after the PIN.
root@node1:~# otpme-user key_cache_time dave 5m
Change key cache time of user 'dave' to '5m'?: y

# Load the key into the SSH agent at login, without asking at each use. otpme-shell needs this.
# Without --no-confirm each use must be confirmed in a window, so it works only in a graphical session.
root@node1:~# otpme-user agent_script dave scripts/agent_script.sh -- --yubikey-piv --no-confirm
Change agent script of user 'dave' to 'scripts/agent_script.sh'?: y

# Bring the new token and these settings to host1.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys
```

From now on *the admin* is dave. Everything that signs is done here, logged
in with the YubiKey.

### How to Work From Here

Keep two terminals open: root on `node1` and root on `host1`. Most commands
from here on are run by the admin on `host1`. Log in first:

```console
# Log in with the YubiKey. Most commands from here on run in this session.
root@host1:~# login dave

# Show that the keys of the YubiKey are in the SSH agent.
dave@host1:~$ ssh-add -l
2048 SHA256:<fingerprint> PIV AUTH pubkey (RSA)
2048 SHA256:<fingerprint> KEY MAN pubkey (RSA)
```

OTPme asks the admin to log in again before actions like adding a token, with
`You need to re-authenticate for this action.` and the PIN of the YubiKey.
That comes from the policy `auth_on_action`, see *Log In Again Before an
Action* in chapter 16. One login holds for 30 seconds while you keep working.

Working through this guide, that means typing the PIN again and again. Let one
login hold longer, or do not ask dave at all. Run it as root on `node1`, which
is not asked:

```console
# Let one login hold for 1 hour while dave keeps working.
root@node1:~# otpme-policy --type authonaction reauth_timeout auth_on_action 1h
Change reauth timeout of policy 'auth_on_action' to '1h'?: y

# Or do not ask the token of dave at all.
root@node1:~# otpme-policy --type authonaction whitelist_token auth_on_action dave/login
The token is then exempt from the reauth. Whitelist token 'dave/login' in policy 'auth_on_action'?: y
```

The examples in this guide still show the question where OTPme asks without
these settings. The login again is there to protect an admin session that was
left open. In production, keep it or set a short time, and take dave off the
whitelist when you are done:

```console
# Ask the token of dave again.
root@node1:~# otpme-policy --type authonaction unwhitelist_token auth_on_action dave/login
Remove token 'dave/login' from whitelist of policy 'auth_on_action'?: y
```

Some commands need root on `host1`, for example a sync. Leave the admin
session for them:

```console
# Leave the admin session and run the command as root.
dave@host1:~$ exit
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys
```

To test something as another user, log in as that user and go back
afterwards. joe is added further down, so this is only how it will look:

```console
# root@host1:~# login joe
# joe@host1:~$ exit
# Go back to the admin.
root@host1:~# login dave
dave@host1:~$
```

A site admin may not change the site or the nodes. Those commands run as root
on `node1`:

```console
# Show the site.
root@node1:~# otpme-site show munich
```

## 8. Configure WLAN Access

The goal of this chapter: alice logs in with their own password through
the access point `ap01`.

### Set Up the Access Point

The access group decides who may use the WLAN. The access point is a RADIUS
client of OTPme. When it is added, OTPme shows its shared secret. FreeRADIUS
only takes requests from the addresses of its clients, and the tests below
come from `node1` itself, so the client also gets `127.0.0.1`:

```console
# Add the access group that decides who may use the WLAN.
dave@host1:~$ otpme-accessgroup add wlan
You need to re-authenticate for this action.
Smartcard password: <pin>
Adding accessgroup: wlan

# Add the access point as a RADIUS client. This shows its secret.
dave@host1:~$ otpme-client add ap01 192.168.1.10
Adding client: ap01
Radius secret: <secret>

# Connect the access point to the access group.
dave@host1:~$ otpme-client access_group ap01 wlan
Change access group of client 'ap01' to 'wlan'?: y

# Allow RADIUS requests from node1 itself.
dave@host1:~$ otpme-client add_address ap01 127.0.0.1
Add address '127.0.0.1' to client 'ap01'?: y

# Reload FreeRADIUS, so that it knows the new address.
root@node1:~# otpme-tool radius reload
Radius reloaded successful.
```

### Give alice Access

A new user gets a default token for realm logins. For the WLAN alice gets a
token of its own, a password token with MSCHAP, which WPA-Enterprise (PEAP)
needs. Access goes through a role, so that further users only have to be put
into the role:

```console
# Add the user alice.
dave@host1:~$ otpme-user add alice
Adding user: alice
Setting group: munich
Searching free ID for attribute: uidNumber (range s:70000-80000)
Using uidNumber: 70002
Adding token: login
Token secret: <token_secret>
Token PIN: <pin>
Adding token alice/login to role REALM_USER.

# Add the WLAN token of alice. This shows the password.
dave@host1:~$ otpme-token --type password add --enable-mschap alice/notebook-wlan
Adding token: notebook-wlan
Token password: <password>

# Add a role for all WLAN users.
dave@host1:~$ otpme-role add wlan-user
Adding role: wlan-user

# Give the role access to the WLAN.
dave@host1:~$ otpme-accessgroup add_role wlan wlan-user
Add role 'wlan-user' to accessgroup 'wlan'?: y
Adding role to accessgroup 'wlan'.

# Put the token of alice into the role.
dave@host1:~$ otpme-role add_token wlan-user alice/notebook-wlan
Add token 'alice/notebook-wlan' to role 'wlan-user'?: y
Adding token alice/notebook-wlan to role wlan-user.
```

### Test the Login

Test first against OTPme directly, then through FreeRADIUS, each with the
password and with MSCHAP:

```console
# Check the password directly with OTPme, without RADIUS.
root@node1:~# otpme-auth verify --socket alice <password> ap01
Accept

# Work out the MSCHAP values a WLAN device would send for this password.
root@node1:~# otpme-tool gen_mschap alice <password>
NT_KEY: <nt_key>
MSCHAP_CHALLENGE: <challenge>
MSCHAP_RESPONSE: <response>

# Check these MSCHAP values directly with OTPme.
root@node1:~# otpme-auth verify_mschap --socket alice <challenge> <response> ap01
NT_KEY: <nt_key>

# Send a real RADIUS request with the password to FreeRADIUS.
root@node1:~# otpme-tool radius test alice <password> ap01 <secret>
Sending radius request.
Radius request successful.

# Send a RADIUS request like a WLAN device does (EAP-MSCHAPv2).
root@node1:~# otpme-tool radius test --mschap alice <password> ap01 <secret>
Sending MSCHAP radius request.
Radius request successful.
```

With `--mschap` the test request carries the NAS-Identifier (`ap01`) only
with a fork of the Python package `radius-eap-mschapv2-client`, see the
README and `otpme-tool(1)`. The release on PyPI does not send it yet.

If a request gets no answer (`TimeoutError: timed out`), FreeRADIUS says why
in its log. With the module of OTPme (`USE_RADIUS_MOD`, the default) that is
`/var/log/freeradius/radius.log`. When FreeRADIUS runs `otpme-auth` instead,
it is `/var/log/otpme/radius.log` (see `FREERADIUS_LOG_DIR` in
`otpme.conf(5)`). A wrong secret looks like this, with the client the
address belongs to:

```
Dropping packet without response because of error: Received packet from 127.0.0.1 with invalid Message-Authenticator!  (Shared secret is incorrect.) (from client ap01-2)
```

## 9. Disable and Enable Users and Tokens

Disabling a user prevents all logins for that user. Individual tokens can also
be disabled independently. `-f` skips the question:

```console
# Disable alice, so that no token of alice works anymore.
dave@host1:~$ otpme-user -f disable alice
You need to re-authenticate for this action.
Smartcard password: <pin>

# Test the login. It must fail now.
root@node1:~# otpme-auth verify --socket alice <password> ap01
Reject

# Enable alice again.
dave@host1:~$ otpme-user -f enable alice

# Test the login. It must work again.
root@node1:~# otpme-auth verify --socket alice <password> ap01
Accept

# Disable only the WLAN token. alice and the other tokens stay active.
dave@host1:~$ otpme-token -f disable alice/notebook-wlan

# Test the login. It must fail now.
root@node1:~# otpme-auth verify --socket alice <password> ap01
Reject

# Enable the WLAN token again.
dave@host1:~$ otpme-token -f enable alice/notebook-wlan

# Test the login. It must work again.
root@node1:~# otpme-auth verify --socket alice <password> ap01
Accept
```

## 10. Login Failure Limits

You can configure a maximum number of failed login attempts per access group.
After the limit is reached the user is blocked for that access group:

```console
# Block a user after 3 failed logins for the access group wlan.
dave@host1:~$ otpme-accessgroup max_fail wlan 3
Change max fail of accessgroup 'wlan' to '3'?: y
You need to re-authenticate for this action.
Smartcard password: <pin>

# Log in twice with a wrong password.
root@node1:~# otpme-auth verify --socket alice $RANDOM ap01
Reject
root@node1:~# otpme-auth verify --socket alice $RANDOM ap01
Reject

# Show the failed logins at the access group, here (wlan (2)).
dave@host1:~$ otpme-token show alice/notebook-wlan$
 Token                Type      Status   Offline   Keep      Roles      Accessgroups  ...
---------------------------------------------------------------------------------------
 alice/notebook-wlan  password  Enabled  Disabled  Disabled  wlan-user  (wlan (2))    ...

Total 1 token(s).

# The third failed login blocks alice.
root@node1:~# otpme-auth verify --socket alice $RANDOM ap01
Reject

# Show the block at the access group, here (wlan (B)).
dave@host1:~$ otpme-token show alice/notebook-wlan$
 Token                Type      Status   Offline   Keep      Roles      Accessgroups  ...
---------------------------------------------------------------------------------------
 alice/notebook-wlan  password  Enabled  Disabled  Disabled  wlan-user  (wlan (B))    ...

Total 1 token(s).

# Wait 5 seconds, then test the right password. It must fail because of the block.
root@node1:~# otpme-auth verify --socket alice <password> ap01
Reject
```

> **Note:** A block can take up to 5 seconds to work. If the right password
> is used in this time, the login works and the failed logins are reset.

Unblock alice by hand:

```console
# Lift the block of alice for wlan.
dave@host1:~$ otpme-user unblock alice wlan
Unblock user 'alice'?: y
You need to re-authenticate for this action.
Smartcard password: <pin>

# Show that (B) is gone.
dave@host1:~$ otpme-token show alice/notebook-wlan$
 Token                Type      Status   Offline   Keep      Roles      Accessgroups  ...
---------------------------------------------------------------------------------------
 alice/notebook-wlan  password  Enabled  Disabled  Disabled  wlan-user  (wlan)        ...

Total 1 token(s).

# Test the right password. It must work again.
root@node1:~# otpme-auth verify --socket alice <password> ap01
Accept
```

Or let OTPme lift the block by itself:

```console
# Lift a block when there was no further failed login for one minute.
dave@host1:~$ otpme-accessgroup max_fail_reset wlan 1m
Change max fail reset time of accessgroup 'wlan' to '1m'?: y
You need to re-authenticate for this action.
Smartcard password: <pin>

# Block alice again with three wrong passwords.
root@node1:~# otpme-auth verify --socket alice $RANDOM ap01
Reject
root@node1:~# otpme-auth verify --socket alice $RANDOM ap01
Reject
root@node1:~# otpme-auth verify --socket alice $RANDOM ap01
Reject

# Wait 5 seconds, then test the right password. It must still fail.
root@node1:~# otpme-auth verify --socket alice <password> ap01
Reject

# Wait a minute and test the right password. It must work again.
root@node1:~# otpme-auth verify --socket alice <password> ap01
Accept
```

## 11. Auto Disable

Users and tokens can be configured to disable themselves automatically after a
given time. This is useful for temporary accounts or time-limited access:

```console
# Disable alice automatically in one minute.
dave@host1:~$ otpme-user auto_disable alice +1m
Change auto disable of user 'alice' to '+1m'?: y
You need to re-authenticate for this action.
Smartcard password: <pin>

# Test the login right away. It still works.
root@node1:~# otpme-auth verify --socket alice <password> ap01
Accept

# Test the login after one minute. It must fail.
root@node1:~# otpme-auth verify --socket alice <password> ap01
Reject

# Remove the time. Do this first: a relative time starts again when the user is enabled.
dave@host1:~$ otpme-user auto_disable alice 0
Change auto disable of user 'alice' to '0'?: y
You need to re-authenticate for this action.
Smartcard password: <pin>

# Enable alice again.
dave@host1:~$ otpme-user -f enable alice

# Test the login. It must work again.
root@node1:~# otpme-auth verify --socket alice <password> ap01
Accept
```

Time suffixes: `m` = minutes, `h` = hours, `D` = days, `W` = weeks.

### Auto Remove

A token or a role can be in a role, group, access group, client, host, node,
scope, VLAN or share for a while only. `--auto-remove` with `add_token` or
`add_role` gives the time it leaves again: the same format as `auto_disable`,
or a date like `"31.12.2026 14:00"`. `alice/notebook-wlan` is in the role
`wlan-user` already (chapter 8), so this only sets the time, after a question:

```console
# Let the token of alice leave the role wlan-user in one minute.
dave@host1:~$ otpme-role add_token --auto-remove +1m wlan-user alice/notebook-wlan
alice/notebook-wlan is already in role 'wlan-user'. Remove it at 26.11.2026 23:19:02?: y

# Test the login. It still works while the token is in the role.
root@node1:~# otpme-auth verify --socket alice <password> ap01
Accept

# Show who leaves the role and when.
dave@host1:~$ otpme-role list_auto_remove wlan-user
tokens	alice/notebook-wlan	26.11.2026 23:19:02
```

hostd on the master node takes the token out. It looks every 5 minutes, so it
can take that much longer. Then the token is no longer in the role, and its
WLAN logins fail. Put it back for good:

```console
# After at most 6 minutes the token is gone from the role. The list is empty now.
dave@host1:~$ otpme-role list_tokens wlan-user

# Test the login. It must fail, because alice is no longer in the role.
root@node1:~# otpme-auth verify --socket alice <password> ap01
Reject

# Put the token back for good.
dave@host1:~$ otpme-role add_token wlan-user alice/notebook-wlan
Add token 'alice/notebook-wlan' to role 'wlan-user'?: y
You need to re-authenticate for this action.
Smartcard password: <pin>
Adding token alice/notebook-wlan to role wlan-user.

# Test the login. It must work again.
root@node1:~# otpme-auth verify --socket alice <password> ap01
Accept
```

`--auto-remove 0` keeps a member that has a time. See *Members That Leave on
Their Own* in `otpme(7)`.

### Auto Delete

Objects can also delete themselves, e.g. a group for a project that ends.
`auto_delete` takes the same time format as `auto_disable`. A relative time
counts from when it is set. Units and sites have no `auto_delete`:

```console
# Add the group project1.
dave@host1:~$ otpme-group add project1
You need to re-authenticate for this action.
Smartcard password: <pin>
Adding group: project1
Searching free ID for attribute: gidNumber (range s:70000-80000)
Using gidNumber: 70005

# Delete project1 in one minute. OTPme asks first.
dave@host1:~$ otpme-group auto_delete project1 +1m
Change auto delete of group 'project1' to '+1m'?: y

# Show when it is deleted.
dave@host1:~$ otpme-group show project1 | grep AUTO_DELETE
AUTO_DELETE="06.12.2026 17:14:52"
```

hostd on the master node deletes the group, as `otpme-group del` does. It
looks every 5 minutes, so it can take that much longer. The group goes to the
trash, unless `auto_delete_objects_to_trash` in `otpme(7)` says no. The trash
is shown in more detail in the chapter about the trash:

```console
# After at most 6 minutes project1 is gone. The list is empty now.
dave@host1:~$ otpme-group list project1

# Show the trash entry. Deleted_By is API: hostd deleted it, not a user.
dave@host1:~$ otpme-trash show
 Trash_Id     Object                                   Deleted_By  Deletion_Date
 <trash_id>   group|otpme.org/munich/groups/project1   API         06.12.2026 17:17:41
 ...

# Remove the trash entry for good. OTPme asks first.
dave@host1:~$ otpme-trash del <trash_id>
The entry holds: group|otpme.org/munich/groups/project1. It cannot be restored afterwards. Remove trash entry '<trash_id>' for good?: y
Removed trash entry: <trash_id>
```

With `-u`, e.g. `otpme-user auto_delete -u alice +90D`, a user, token, host or
other object that keeps its last use is deleted once it was unused for that
long. See `auto_delete` in the man page of the object type, e.g.
`otpme-group(1)`.

## 12. Groups

The goal of this chapter: alice gets `management` as primary Linux group
and is also in `employees`.

Groups map to POSIX groups. The default group of a user becomes their primary
group. It takes a moment for `otpme-hostd` to bring changes to the system
users. `otpme-tool sync nsscache` starts it now, in the background. Run it as
root on `node1`, which has all users:

```console
# Add the group management.
dave@host1:~$ otpme-group add management
You need to re-authenticate for this action.
Smartcard password: <pin>
Adding group: management
Searching free ID for attribute: gidNumber (range s:70000-80000)
Using gidNumber: 70002

# Make management the primary group of alice.
dave@host1:~$ otpme-user group alice management
Change group of user 'alice' to 'management'?: y
Setting group: management

# Build the list of Linux users and groups on node1 again.
root@node1:~# otpme-tool sync nsscache
Command queued: sync_nsscache

# Show that management is the primary group of alice now (gid=).
root@node1:~# id alice
uid=70002(alice) gid=70002(management) groups=70002(management),70001(munich),70000(realmusers)

# Add the group employees.
dave@host1:~$ otpme-group add employees
Adding group: employees
Searching free ID for attribute: gidNumber (range s:70000-80000)
Using gidNumber: 70003

# Put alice into employees through the login token of alice.
dave@host1:~$ otpme-group add_token employees alice/login
Add token 'alice/login' to group 'employees'?: y
Adding token alice/login to group employees.

# Build the list of Linux users and groups again.
root@node1:~# otpme-tool sync nsscache
Command queued: sync_nsscache

# Show that alice is in employees now too (groups=).
root@node1:~# id alice
uid=70002(alice) gid=70002(management) groups=70002(management),70001(munich),70000(realmusers),70003(employees)

# Show the group employees as a table row.
dave@host1:~$ otpme-group show employees$
 Groupname  Unit    Status   Roles  Tokens       Hosts  Sync_Users  Policies        Inherit   Description
--------------------------------------------------------------------------------------------------------
 employees  groups  Enabled         alice/login                     auth_on_action  Disabled

Total 1 group(s).

# Show the tokens in the group.
dave@host1:~$ otpme-group list_tokens employees
alice/login

# Show the users these tokens belong to.
dave@host1:~$ otpme-group list_users employees
alice
```

## 13. Role-Based Group Membership (Recommended)

The goal of this chapter: alice is in `employees` through roles, not
directly. Then a new employee only has to be put into a role:

```console
# Take the token of alice directly out of employees again.
dave@host1:~$ otpme-group remove_token employees alice/login
Remove token 'alice/login' from group 'employees'?: y
You need to re-authenticate for this action.
Smartcard password: <pin>
Removing token alice/login from group employees.

# Build the list of Linux users and groups again.
root@node1:~# otpme-tool sync nsscache
Command queued: sync_nsscache

# Show that alice is no longer in employees.
root@node1:~# id alice
uid=70002(alice) gid=70002(management) groups=70002(management),70001(munich),70000(realmusers)

# Add the role management-user.
dave@host1:~$ otpme-role add management-user
Adding role: management-user

# Make all members of the role members of employees.
dave@host1:~$ otpme-group add_role employees management-user
Add role 'management-user' to group 'employees'?: y
Adding role to group 'employees'.

# Put the login token of alice into the role.
dave@host1:~$ otpme-role add_token management-user alice/login
Add token 'alice/login' to role 'management-user'?: y
Adding token alice/login to role management-user.

# Build the list again.
root@node1:~# otpme-tool sync nsscache
Command queued: sync_nsscache

# Show that alice is in employees again, through the role.
root@node1:~# id alice
uid=70002(alice) gid=70002(management) groups=70002(management),70001(munich),70000(realmusers),70003(employees)

# Show the role as a table row.
dave@host1:~$ otpme-role show management-user$
 Role             Unit   Status   Roles  Tokens       ...  Groups     Policies        Description
------------------------------------------------------------------------------------------------
 management-user  roles  Enabled         alice/login  ...  employees  auth_on_action

Total 1 role(s).

# Show the tokens in the role.
dave@host1:~$ otpme-role list_tokens management-user
alice/login

# Show the users these tokens belong to.
dave@host1:~$ otpme-role list_users management-user
alice
```

### Nested Roles

Roles can contain other roles. This is useful when you have multiple roles
(e.g. `management-user`, `marketing-user`) and want all of them to share a
common group membership via a single `employees` role:

```console
# Take the role management-user directly out of the group employees again.
dave@host1:~$ otpme-group remove_role employees management-user
Remove role 'management-user' from group 'employees'?: y
You need to re-authenticate for this action.
Smartcard password: <pin>
Removing role from group 'employees'.

# Build the list again.
root@node1:~# otpme-tool sync nsscache
Command queued: sync_nsscache

# Show that alice is no longer in employees.
root@node1:~# id alice
uid=70002(alice) gid=70002(management) groups=70002(management),70001(munich),70000(realmusers)

# Add a role employees for everybody who works here.
dave@host1:~$ otpme-role add employees
Adding role: employees

# Make all members of the role employees members of the group employees.
dave@host1:~$ otpme-group add_role employees employees
Add role 'employees' to group 'employees'?: y
Adding role to group 'employees'.

# Put the role management-user into the role employees.
dave@host1:~$ otpme-role add_role employees management-user
Add role 'management-user' to role 'employees'?: y
WARNING: Please make sure role ACLs do not allow any privilege escalation when adding a role to a role!
Adding role to role 'employees'.

# Build the list again.
root@node1:~# otpme-tool sync nsscache
Command queued: sync_nsscache

# Show that alice is in employees again, through both roles.
root@node1:~# id alice
uid=70002(alice) gid=70002(management) groups=70002(management),70001(munich),70000(realmusers),70003(employees)
```

alice now belongs to the `employees` group because the `management-user`
role is a member of the `employees` role which is assigned to the
`employees` group.

To also ensure that all management users are members of the `management` group,
add the role directly to that group as well:

```console
# Make everybody in management-user a member of the group management.
dave@host1:~$ otpme-group add_role management management-user
Add role 'management-user' to group 'management'?: y
Adding role to group 'management'.
```

## 14. Units

Units are organisational containers for users, groups and other objects (tokens are bound to users, not to units).
They can be used to delegate administration — e.g. allowing department
executives to manage users within their own unit:

```console
# Add the unit for the department.
dave@host1:~$ otpme-unit add management
Adding unit: management
You need to re-authenticate for this action.
Smartcard password: <pin>

# Add a unit for the users in it.
dave@host1:~$ otpme-unit add management/users
Adding unit: users

# Add a unit for the groups in it.
dave@host1:~$ otpme-unit add management/groups
Adding unit: groups

# Move alice into the unit for users.
dave@host1:~$ otpme-user move alice management/users
Move user 'alice' to unit '/otpme.org/munich/management/users'?: y
Moving user /otpme.org/munich/users/alice > /otpme.org/munich/management/users...
* NOT applying/removing default ACLs of new/old unit: ACL inheritance disabled

# Move the group management into the unit for groups.
dave@host1:~$ otpme-group move management management/groups
Move group 'management' to unit '/otpme.org/munich/management/groups'?: y
Moving group /otpme.org/munich/groups/management > /otpme.org/munich/management/groups...
* NOT applying/removing default ACLs of new/old unit: ACL inheritance disabled

# Show in the column Unit where alice is now.
dave@host1:~$ otpme-user show alice$
 Username  Unit              Group       Status   Authscript                  ...
--------------------------------------------------------------------------------
 alice     management/users  management  Enabled  scripts/auth_script.sh (d)  ...

Total 1 user(s).

# Show where the group is now.
dave@host1:~$ otpme-group show management$
 Groupname   Unit               Status   Roles            ...
-------------------------------------------------------------
 management  management/groups  Enabled  management-user  ...

Total 1 group(s).

# Test that alice still gets into the WLAN after the move.
root@node1:~# otpme-auth verify --socket alice <password> ap01
Accept
```

## 15. Delegate Unit Administration

The goal of this chapter: joe manages the users of `management/users`, and
nothing outside this unit.

An ACL group is a set of ACLs. You give the group on an object instead of
giving the ACLs one by one. Every site has base groups, for example
`USERMANAGER` and `USERADMIN`. You cannot change them. So add your own ACL
group and make a base group a member of it. You can then add more ACLs to
your group at any time.

Give the ACL group to a role, not to a token. Then you can change both sides
on their own:

- **What is allowed:** change the ACL group. This counts at once everywhere
  the group is given.
- **Who may do it:** add a token to the role or remove it. No ACL has to
  change.

Add joe. The `-r` flag replaces the default token of joe. The fixed password
makes testing easier:

```console
# Add joe to the unit of the department.
dave@host1:~$ otpme-user add management/users/joe
You need to re-authenticate for this action.
Smartcard password: <pin>
Adding user: joe
Setting group: munich
Searching free ID for attribute: uidNumber (range s:70000-80000)
Using uidNumber: 70003
Adding token: login
Token secret: <token_secret>
Token PIN: <pin>
Adding token joe/login to role REALM_USER.

# Replace the default token of joe with a password token.
dave@host1:~$ otpme-token --type password add -r joe/login
Replace existing token?: y
Adding token: login
NOTE: You may want to add a second factor token (e.g. OTP token) to improve security.
Token password: <password>
Trying to preserve token ACLs...
ACL not kept, the new token does not support it: generate:otp
ACL not kept, the new token does not support it: generate:qrcode
Trying to preserve token config parameters...

# Set the fixed test password "password", which the policy would refuse.
dave@host1:~$ otpme-token -f --type password password --weak-password joe/login password
```

Look at the ACL groups, and add a role for the people who manage the
department:

```console
# Show all ACL groups of the site.
dave@host1:~$ otpme-aclgroup show
 Aclgroupname              Unit       Status   Entries               Aclgroups    ...
------------------------------------------------------------------------------------
 GROUPMANAGER              aclgroups  Enabled  group:add:role                     ...
 ...
 USERADMIN                 aclgroups  Enabled  token:assign:policy   USERMANAGER  ...
                                               (10 of 23 total)
 USERMANAGER               aclgroups  Enabled  token:view                         ...
                                               (10 of 14 total)

Total 5 aclgroup(s).

# Show what the base group USERADMIN allows, with the ACLs it gets from USERMANAGER.
dave@host1:~$ otpme-aclgroup get_acls -r USERADMIN
token:assign:policy
token:delete:object
...
user:unblock
token:view (USERMANAGER)
...
user:view (USERMANAGER)

# Add the role for the people who manage the department.
dave@host1:~$ otpme-role add management-admin
Adding role: management-admin

# Add the token of joe to the role.
dave@host1:~$ otpme-role add_token management-admin joe/login
Add token 'joe/login' to role 'management-admin'?: y
Adding token joe/login to role management-admin.
```

Add your own ACL group with `USERADMIN` as a member. joe should also put new
users into the group `management` and the role `management-user`. `USERADMIN`
does not have these ACLs, so add them to your group:

```console
# Add your own ACL group for this role.
dave@host1:~$ otpme-aclgroup add management-acls
Adding aclgroup: management-acls

# Make USERADMIN a member, so your group grants all of its ACLs.
dave@host1:~$ otpme-aclgroup add_aclgroup management-acls USERADMIN
Add ACL group 'USERADMIN' to ACL group 'management-acls'?: y

# Add what USERADMIN does not have: set the default group, add tokens to a role and remove them.
dave@host1:~$ otpme-aclgroup add_entry management-acls group:add:default_group_user,group:remove:default_group_user,role:add:token,role:remove:token
Add group:add:default_group_user, group:remove:default_group_user, role:add:token, role:remove:token to ACL group 'management-acls'?: y

# Show everything your group grants now.
dave@host1:~$ otpme-aclgroup get_acls -r management-acls
group:add:default_group_user
group:remove:default_group_user
role:add:token
role:remove:token
token:assign:policy (USERADMIN)
...
user:view (USERMANAGER)
```

Give the group to the role. On an object, a group grants only the entries for
the type of that object. `@` counts on the unit, `++@` on everything in it,
and `-a -r` also on what is there already. So joe can also change or delete
their own user and token:

```console
# Give the group to the role on the unit and on everything in it.
dave@host1:~$ otpme-unit add_acl -a -r management/users role management-admin "@management-acls,++@management-acls"
Add ACL '@management-acls, ++@management-acls' to unit 'users'?: y

# Give it to the role on the group management.
dave@host1:~$ otpme-group add_acl management role management-admin "@management-acls"
Add ACL '@management-acls' to group 'management'?: y

# Give it to the role on the role management-user.
dave@host1:~$ otpme-role add_acl management-user role management-admin "@management-acls"
Add ACL '@management-acls' to role 'management-user'?: y
```

joe works on `host1`. Let joe log in there:

```console
# Allow joe to log in on host1.
dave@host1:~$ otpme-host add_token host1 joe/login
Add token 'joe/login' to host 'host1'?: y
Adding token joe/login to host host1.

# Leave the session of dave.
dave@host1:~$ exit

# Bring joe to host1.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# Log in as joe with the password "password". This also creates /home/joe.
root@host1:~# login joe
```

Test what joe may do. The last command must fail, because it is outside the
unit of joe.

`--roles` puts the new token into roles, in addition to the default roles
like `REALM_USER`. `--role` is for an account that should have only this one
role: it switches the default roles off. Without `REALM_USER` the user cannot
log in on a host.

```console
# Add a user in the unit of joe, with group and role.
joe@host1:~$ otpme-user add --group management --roles management-user management/users/user1
You need to re-authenticate for this action.
Password/OTP: <password>
Adding user: user1
Setting group: management
Searching free ID for attribute: uidNumber (range s:70000-80000)
Using uidNumber: 70004
Adding token: login
Token secret: <token_secret>
Token PIN: <pin>
Adding token user1/login to role management-user.
Adding token user1/login to role REALM_USER.

# Add one more token to the user. OTPme may ask joe to log in again.
joe@host1:~$ otpme-token --type password add user1/wlan
Adding token: wlan
NOTE: You may want to add a second factor token (e.g. OTP token) to improve security.
Token password: <password>

# Try to add a user outside the unit. This must fail.
joe@host1:~$ otpme-user add outsider
Permission denied: unit users: needs add:user
```

Go back to the admin:

```console
# Leave the session of joe.
joe@host1:~$ exit

# Log in as the admin again.
root@host1:~# login dave
```

### ACL Groups

Each entry of an ACL group is for an object type, e.g. `user:edit:attribute`
or `token:view:initial_secret`. You give the group with `add_acl`, in place of
an ACL:

| Form | Where it counts |
|------|-----------------|
| `@group` | on the object itself |
| `+@group` | on the objects in the unit, or on the tokens of the user |
| `++@group` | on the whole tree below the unit |

Every site has base groups. Their names are in upper case. Only an admin may
change their entries, and nobody can rename or delete them (see *Changing a
Base Group* below):

| Group | What it grants |
|-------|----------------|
| `REALM_USERS` | what every user of the realm may see (`view_public`, `view:attribute` on the site, units and groups, and the public attributes of users). The role `REALM_USER` has it on the site and the tree below; it is what LDAP clients and `otpme-shell` need. Access groups, clients and policies are not in it. |
| `USERMANAGER` | add, change and delete users in a unit, add tokens to them, and see the secret and PIN of a new token. No temporary passwords. |
| `USERADMIN` | everything of `USERMANAGER`, and more: e.g. change, delete, rename and move tokens, rename and move users, unblock users, their keys, photos and policies, and temporary passwords. |
| `GROUPMANAGER` | add and delete groups in a unit, and add and remove their members. |
| `PASSUSER` | work with the passwords of a unit, see `otpme-pass(1)`. |

alice should do less than joe. Add a second role with its own ACL group, and
make the smaller base group `USERMANAGER` a member. `++@group` does not count
on the unit itself, so give `@group` as well. Like other default ACLs,
`++@group` only reaches objects that are added from then on; `-a -r` hands it
to what is there already:

```console
# Add a second role that may do less.
dave@host1:~$ otpme-role add management-helpdesk
Adding role: management-helpdesk

# Add the token of alice to this role.
dave@host1:~$ otpme-role add_token management-helpdesk alice/login
Add token 'alice/login' to role 'management-helpdesk'?: y
Adding token alice/login to role management-helpdesk.

# Add an ACL group for this role.
dave@host1:~$ otpme-aclgroup add management-helpdesk-acls
Adding aclgroup: management-helpdesk-acls

# Make the smaller base group USERMANAGER a member.
dave@host1:~$ otpme-aclgroup add_aclgroup management-helpdesk-acls USERMANAGER
Add ACL group 'USERMANAGER' to ACL group 'management-helpdesk-acls'?: y

# Show what the group grants.
dave@host1:~$ otpme-aclgroup get_acls -r management-helpdesk-acls
token:view (USERMANAGER)
...
user:view (USERMANAGER)

# Give the group to the role on the unit and on everything in it.
dave@host1:~$ otpme-unit add_acl -a -r management/users role management-helpdesk "@management-helpdesk-acls,++@management-helpdesk-acls"
Add ACL '@management-helpdesk-acls, ++@management-helpdesk-acls' to unit 'users'?: y
```

`find_acls` lists where a group is given, also through groups that have it as
a member. Only an admin may run it:

```console
# Show where the group of the admins is given.
dave@host1:~$ otpme-aclgroup find_acls management-acls
unit|otpme.org/munich/management/users role:munich/management-admin:++@management-acls
unit|otpme.org/munich/management/users role:munich/management-admin:@management-acls
group|otpme.org/management role:munich/management-admin:@management-acls
...
role|otpme.org/munich/management-user role:munich/management-admin:@management-acls
```

Whoever has `add:entry` or `add:aclgroup` on a group can grant any ACL
wherever the group is given. Give those ACLs with care.

### Changing a Base Group

An admin can change the entries and members of a base group. No ACL allows it
to anybody else: what is in `REALM_USERS`, every user of the realm may do. For
example, the users of the realm should not see the phone numbers of other
users:

```console
# Take the phone number out of what every user of the realm may see.
dave@host1:~$ otpme-aclgroup remove_entry REALM_USERS user:view:attribute:telephoneNumber
Remove user:view:attribute:telephoneNumber from ACL group 'REALM_USERS'?: y

# Show that the group remembers the removed entry.
dave@host1:~$ otpme-aclgroup show REALM_USERS | grep REMOVED
REMOVED_ENTRIES="user:view:attribute:telephoneNumber"
REMOVED_ACLGROUPS=""
```

`otpme-site upgrade` adds the entries and members a new version of OTPme
brings to the base groups, see *Updating OTPme* below. What an admin removed
is not added again. Nor is a new entry that covers a removed one, or is covered
by it; the upgrade says so, and you can add it with `add_entry` if you want
it. What an admin added stays.

To go back to what OTPme gives the group, reset it. Entries and members that
were added are lost, and the removed ones are back:

```console
# Give REALM_USERS its default entries and members again.
dave@host1:~$ otpme-aclgroup reset REALM_USERS
Reset base ACL group 'REALM_USERS'? Entries and members that were added are lost: y
```

A base group still cannot be renamed, moved, disabled or deleted.

### Testing ACLs: Work as Another Token

An admin passes every ACL check, so as an admin you do not see what alice
may really do. With the global option `--impersonate-token` an admin works
as another token, with the ACLs of that token and its user. It is not
possible for your own token, for the admin token of the realm, and for tokens
or users in the site parameter `site_admin_blacklist`. Every use is written
to the log and the audit log. With `--api` the option has no effect. When
OTPme asks you to log in again, it asks for your own login, not for the one
of the token you work as.

```console
# Add a user with the rights of alice. This must work.
dave@host1:~$ otpme-user --impersonate-token alice/login add management/users/bob
Smartcard password: <pin>
Adding user: bob
Setting group: munich
Searching free ID for attribute: uidNumber (range s:70000-80000)
Using uidNumber: 70005
Adding token: login
Token secret: <token_secret>
Token PIN: <pin>
Adding token bob/login to role REALM_USER.

# Try the same outside the unit. This must fail.
dave@host1:~$ otpme-user --impersonate-token alice/login add bob2
Permission denied: unit users: needs add:user
```

If the helpdesk needs one more right, add it to `management-helpdesk-acls`.
If someone else takes over from joe, change only the role:
`otpme-role add_token management-admin <user>/login` and
`otpme-role remove_token management-admin joe/login`.

Before some actions, for example adding a token, OTPme asks for the login
again. Chapter 16 explains this.

## 16. Policies

Policies are rules OTPme applies to objects. This chapter shows the ones you
will need most.

### Password Policy

A password or a PIN is checked when it is set. The check comes from the
password policy `password_strength`. A new site has it, and every user, token,
host and node gets it. A token without a password policy of its own is checked
with the one of its user.

The policy asks for at least 8 characters with a number, an uppercase and a
lowercase letter and a special character. A PIN must have at least 4 digits.
On top of these rules a strength checker gives the password a score from 0 to
10, and the score must be at least 2. The score is about the years it takes to
guess the password at a million tries a second. The checker also looks the
password up in the dictionaries the realm was created with (`--dicts`).

```console
# Show which policies apply to the WLAN token of alice.
dave@host1:~$ otpme-token list_policies alice/notebook-wlan
auth_on_action
password_strength

# Show the rules of the policy password_strength.
dave@host1:~$ otpme-policy show password_strength
OID="policy|otpme.org/munich/policies/password_strength"
...
POLICY_TYPE="password"
PIN_MIN_LEN="4"
PASSWORD_MIN_LEN="8"
NUMBER_CHECK="True"
UPPERCASE_CHECK="True"
LOWERCASE_CHECK="True"
SPECIAL_CHAR_CHECK="True"
STRENGTH_CHECKER="spsc"
STRENGTH_CHECKER_OPTS="min_score=2;dict_order=abbreviations-it,at-surnames,..."
STRENGTH_CHECKER_ENABLED="True"
...
```

You can test a password against the policy without setting it. The output
shows the score and whether the password is strong enough:

```console
# Test a strong password.
dave@host1:~$ otpme-policy --type password test --password 'SuziMiller2019!' password_strength
{'crack_day': 1006,
 ...
 'min_score': 2,
 'score': 4.0,
 'strong_enough': True}

# Test a weak password, which the policy refuses.
dave@host1:~$ otpme-policy --type password test --password 'password' password_strength
Password must contain a number.
```

Put test passwords in single quotes. In double quotes the shell changes a
`!` followed by letters.

Set a password of your own. An admin can also set a password the policy
refuses, which needs the ACL `force_password`:

```console
# Set a password of your own for the test token of user1. It must meet the policy.
dave@host1:~$ otpme-token --type password password user1/wlan
You need to re-authenticate for this action.
Smartcard password: <pin>
New password: <password>
Re-type password: <password>

# As admin, set a password the policy would refuse.
dave@host1:~$ otpme-token --type password password --weak-password user1/wlan
New password: <password>
Re-type password: <password>
```

To see a stricter rule at work, raise the minimum length, test and set it back:

```console
# Ask for passwords of at least 12 characters.
dave@host1:~$ otpme-policy --type password password_min_len password_strength 12
Change password min length of policy 'password_strength' to '12'?: y

# Test a password of 11 characters, which is refused now.
dave@host1:~$ otpme-policy --type password test --password 'Suzi2019!Ab' password_strength
Password must be at least 12 characters long.

# Set the minimum back to the default.
dave@host1:~$ otpme-policy --type password password_min_len password_strength 8
Change password min length of policy 'password_strength' to '8'?: y
```

If you raise the minimum for good, raise the length of generated passwords and
PINs too (`default_static_pass_len`, `hotp_default_pin_len`). Otherwise OTPme
refuses what it generates itself. The PIN length, the strength score and the
other rules are in `otpme-policy(1)`.

### Login Times

The policy `workhours_login` only allows logins during working hours,
`weekend_login` at weekends. They can be applied to access groups or directly
to users:

```console
# Restrict the logins through the access group wlan.
dave@host1:~$ otpme-accessgroup add_policy wlan workhours_login
Add policy 'workhours_login' to accessgroup 'wlan'?: y

# Test the login. Outside of Mon-Fri 6-18 it must fail.
root@node1:~# otpme-auth verify --socket alice <password> ap01
Reject

# Remove the restriction again.
dave@host1:~$ otpme-accessgroup remove_policy wlan workhours_login
Remove policy 'workhours_login' from accessgroup 'wlan'?: y

# Restrict the logins of the user alice instead.
dave@host1:~$ otpme-user add_policy alice workhours_login
Add policy 'workhours_login' to user 'alice'?: y

# Test the login again. Outside of Mon-Fri 6-18 it must fail.
root@node1:~# otpme-auth verify --socket alice <password> ap01
Reject

# Remove the restriction again.
dave@host1:~$ otpme-user remove_policy alice workhours_login
Remove policy 'workhours_login' from user 'alice'?: y
```

`workhours_login` allows `* 6-18 * * 1-5`, Monday to Friday from 6 to 18.
The test above ran at 23:30, so both logins failed. During working hours they
would work.

### Log In Again Before an Action

When joe added the token `user1/wlan` above, OTPme may have asked joe to log
in again.
That comes from the policy `auth_on_action`. A new site has it, and every
object gets it. Before certain actions, e.g. adding a token, changing a PIN or
deleting an object, it asks the user to log in again with the token they are
logged in with.

It does not ask over the local socket of a node, so root on a node is not
asked. It does not ask in API mode either.

```console
# Show the policy. HOOKS lists the actions it asks before, per object type.
dave@host1:~$ otpme-policy show auth_on_action
...
POLICY_TYPE="authonaction"
HOOKS="realm:[pre_add_site,post_add_site,...],..."
REMOVED_HOOKS=""
WHITELIST="token:[token|otpme.org/root/login]"
REAUTH_TIMEOUT="30"
REAUTH_EXPIRY="0"
...
```

A login again holds while the user keeps working: every action within
`reauth_timeout` (30 seconds by default) starts it anew. `reauth_expiry` is how
long it holds at most from the first login again, however busy the user is.
It is 0 by default, which means no limit. The timeout must not be higher than
the expiry:

```console
# Ask again after 1 hour at the latest, even if the user keeps working.
dave@host1:~$ otpme-policy --type authonaction reauth_expiry auth_on_action 1h
Change reauth expiry of policy 'auth_on_action' to '1h'?: y
You need to re-authenticate for this action.
Smartcard password: <pin>

# Let a login hold for 5 minutes instead of 30 seconds.
dave@host1:~$ otpme-policy --type authonaction reauth_timeout auth_on_action 5m
Change reauth timeout of policy 'auth_on_action' to '5m'?: y
```

A timeout of 0 asks before every action.

Tokens and roles on the whitelist of the policy are never asked. A token in a
role counts, however deep the roles are nested:

```console
# Do not ask the token of joe.
dave@host1:~$ otpme-policy --type authonaction whitelist_token auth_on_action joe/login
The token is then exempt from the reauth. Whitelist token 'joe/login' in policy 'auth_on_action'?: y

# Ask the token of joe again.
dave@host1:~$ otpme-policy --type authonaction unwhitelist_token auth_on_action joe/login
Remove token 'joe/login' from whitelist of policy 'auth_on_action'?: y

# Do not ask the tokens in the role management-admin.
dave@host1:~$ otpme-policy --type authonaction whitelist_role auth_on_action management-admin
The role is then exempt from the reauth. Whitelist role 'management-admin' in policy 'auth_on_action'?: y

# Ask the tokens of the role again.
dave@host1:~$ otpme-policy --type authonaction unwhitelist_role auth_on_action management-admin
Remove role 'management-admin' from whitelist of policy 'auth_on_action'?: y
```

You can also stop asking before a single action, and ask again. A hook you
removed by hand stays removed, also when an OTPme update brings new hooks
(`update_hooks`):

```console
# Do not ask when a token is added to a user.
dave@host1:~$ otpme-policy --type authonaction remove_hook auth_on_action user pre_add_token
Remove hook 'pre_add_token' for user from policy 'auth_on_action'?: y

# Ask again when a token is added to a user.
dave@host1:~$ otpme-policy --type authonaction add_hook auth_on_action user pre_add_token
Add hook 'pre_add_token' for user to policy 'auth_on_action'?: y
```

The actions each object type knows are in the section AUTH ON ACTION HOOKS of
its man page, e.g. `otpme-user(1)`.

### Simplify User Creation

The goal of this section: joe only types `otpme-user add <name>`. Unit, group
and role come by themselves.

First, add a unit for the policies:

```console
# Add a unit for the policies of the department.
dave@host1:~$ otpme-unit add management/policies
Adding unit: policies
```

### Default Groups Policy

New users in `management/users` should get `management` as their default
group. A unit takes one policy of each type, so the standard policy has to go:

```console
# Add a policy for the default group of new users.
dave@host1:~$ otpme-policy --type defaultgroups add management/policies/management-groups
Adding policy: management-groups

# Make management the default group of new users.
dave@host1:~$ otpme-policy --type defaultgroups default_group management-groups management
Change default group of policy 'management-groups' to 'management'?: y

# Remove the standard policy from the unit.
dave@host1:~$ otpme-unit remove_policy management/users default_groups
Remove policy 'default_groups' from unit 'users'?: y

# Add the new policy to the unit.
dave@host1:~$ otpme-unit add_policy management/users management-groups
Add policy 'management-groups' to unit 'users'?: y
```

### Default Roles Policy

New users in the unit should be in the role `management-user`. The new
policy takes the place of `default_roles`, which gave `REALM_USER`, so it has
to give that role too. Without it the users cannot log in:

```console
# Add a policy for the default roles of new users.
dave@host1:~$ otpme-policy --type defaultroles add management/policies/management-roles
Adding policy: management-roles

# Add new users to the role management-user.
dave@host1:~$ otpme-policy --type defaultroles add_default_role management-roles management-user
Add default role 'management-user' to policy 'management-roles'?: y

# Keep REALM_USER too, which default_roles gave. Without it no login works.
dave@host1:~$ otpme-policy --type defaultroles add_default_role management-roles REALM_USER
Add default role 'REALM_USER' to policy 'management-roles'?: y

# Remove the standard policy from the unit.
dave@host1:~$ otpme-unit remove_policy management/users default_roles
Remove policy 'default_roles' from unit 'users'?: y

# Add the new policy to the unit.
dave@host1:~$ otpme-unit add_policy management/users management-roles
Add policy 'management-roles' to unit 'users'?: y
```

### Remove Object Templates Policy

If object templates are not needed, remove that policy from the unit:

```console
# Do not use object templates for new users in this unit.
dave@host1:~$ otpme-unit remove_policy management/users object_templates
Remove policy 'object_templates' from unit 'users'?: y
```

### Default Units Policy

joe should not have to name the unit. A `defaultunits` policy on joe says
where new objects go. A user has only one policy of this type, so the
standard policy has to go:

```console
# Add a policy that says where new objects of joe go.
dave@host1:~$ otpme-policy --type defaultunits add management/policies/management-units
Adding policy: management-units

# New users go to management/users.
dave@host1:~$ otpme-policy --type defaultunits set_unit management-units user management/users
Set default unit for user of policy 'management-units' to 'management/users'?: y

# Remove the standard policy from joe.
dave@host1:~$ otpme-user remove_policy joe default_units
Remove policy 'default_units' from user 'joe'?: y

# Add the new policy to joe.
dave@host1:~$ otpme-user add_policy joe management-units
Add policy 'management-units' to user 'joe'?: y
```

Test it as joe. The user lands in `management/users`, gets `management` as
default group and is in the role `management-user`:

```console
# Leave the session of dave.
dave@host1:~$ exit

# Log in as joe.
root@host1:~# login joe

# Add a user with the name only.
joe@host1:~$ otpme-user add user4
You need to re-authenticate for this action.
Password/OTP: <password>
Adding user: user4
Setting group: management
Searching free ID for attribute: uidNumber (range s:70000-80000)
Using uidNumber: 70006
Adding token: login
Token secret: <token_secret>
Token PIN: <pin>
Adding token user4/login to role management-user.
Adding token user4/login to role REALM_USER.

# Show that the user is in the unit management/users.
joe@host1:~$ otpme-user show user4$
 Username  Unit              Group       Status   ...
-----------------------------------------------------
 user4     management/users  management  Enabled  ...

Total 1 user(s).

# Leave the session of joe.
joe@host1:~$ exit

# Log in as the admin again.
root@host1:~# login dave

# Show that user4 has the default group management.
dave@host1:~$ otpme-group list_default_group_users management
alice
user1
user4

# Show that the token of user4 is in the role management-user.
dave@host1:~$ otpme-role list_tokens management-user
alice/login
user1/login
user4/login
```

### ID Range Policy

A new user gets a `uidNumber`, a new group a `gidNumber`. Both come from an
`idrange` policy. The site has `id_range` with the ranges given with
`--id-ranges` at realm init, here 70000-80000:

```console
# Show the ID ranges of the site.
dave@host1:~$ otpme-policy show id_range
...
ID_RANGES="uidNumber:s:70000-80000,gidNumber:s:70000-80000"
VERIFY_NEW_ID="True"
RECHECK_ID_RANGES="False"
...
```

A user or group added without a number gets the next free one from the policy
of its unit. If the unit has none, or none for that attribute, the policy of
the site counts. A unit further up does not count. A number given by hand must
lie in a range as well.

To give the users of the management unit a range of their own, add a policy
with a `uidNumber` range and assign it to the unit:

```console
# Add an ID range policy for the department.
dave@host1:~$ otpme-policy --type idrange add management/policies/management-ids
Adding policy: management-ids

# Give it its own range for user IDs, handed out in order.
dave@host1:~$ otpme-policy --type idrange add_id_range management-ids uidNumber:s:80001-89999
Add ID range 'uidNumber:s:80001-89999' to policy 'management-ids'?: y

# Add the policy to the unit.
dave@host1:~$ otpme-unit add_policy management/users management-ids
Add policy 'management-ids' to unit 'users'?: y
```

A range is written `<attribute>:<type>:<start>-<end>`. The attribute is
`uidNumber` or `gidNumber`. Type `s` hands out the numbers in order and goes on
after the last one it handed out. Type `r` takes a free number at random.
Ranges must not overlap with any range of any `idrange` policy, also not with
those of other sites.

The next user added to the unit gets the first free number of the new range:

```console
# Add a user to test the range.
dave@host1:~$ otpme-user add management/users/user2
Adding user: user2
Setting group: management
Searching free ID for attribute: uidNumber (range s:80001-89999)
Using uidNumber: 80001
...

# Show that the user has a number from the new range.
dave@host1:~$ otpme-user show_ldif user2 -a uidNumber
uidNumber: 80001
```

Before a number is handed out, the policy checks that no user or group has it
already (`disable_id_check` turns that off). A range of type `s` goes on after
the last number it handed out. When that was the last number of the range, it
starts over from its start. When all numbers after the last one are taken,
e.g. because they were given by hand, no number is found and the user is not
added. With `enable_id_range_recheck` the policy then looks for gaps from the
start of the range, e.g. the numbers of deleted users:

```console
# When no number after the last one is free, look for gaps from the start of the range.
dave@host1:~$ otpme-policy --type idrange enable_id_range_recheck management-ids
Enable ID range recheck for policy 'management-ids'?: y
```

### Token ACLs Policy

When joe added the token `user1/wlan`, the token got its ACLs from the policy
`token_acls`. A new site has it, and every user gets it. When a token is added
to the user, the policy gives three kinds of ACLs:

| Kind | Given on | Given to | Default |
|---|---|---|---|
| user ACLs | the user | the new token | `view_all`, `gen_keys`, `encrypt`, `decrypt`, `sign` |
| token ACLs | the new token | the token itself and the default token of the user | `view`, `edit:pin`, `edit:password`, `delete` |
| creator ACLs | the new token | the token that added it, when it belongs to another user (here `joe/login`) | `view`, `edit`, `delete` |

```console
# Show which ACLs a new token gets.
dave@host1:~$ otpme-policy show token_acls
...
USER_ACLS="view_all,gen_keys,encrypt,decrypt,sign"
TOKEN_ACLS="view,edit:pin,edit:password,delete"
TOKEN_CREATOR_ACLS="view,edit,delete"
...

# Show the ACLs of the token joe added.
dave@host1:~$ otpme-token list_acls user1/wlan
role:munich/REALM_USER:@REALM_USERS
role:munich/management-admin:@management-acls
role:munich/management-helpdesk:@management-helpdesk-acls
token:joe/login:delete
token:joe/login:edit
token:joe/login:view
token:user1/login:delete
token:user1/login:edit:password
token:user1/login:edit:pin
token:user1/login:view
token:user1/wlan:delete
token:user1/wlan:edit:password
token:user1/wlan:edit:pin
token:user1/wlan:view
```

A token type can bring more ACLs of its own, and a token gets only the ones its
type knows. When a token is deleted, the same ACLs are taken away.

To allow users to disable their own tokens, e.g. when a notebook is lost, add
`disable` to the token ACLs. The user can then disable the token with their
default token:

```console
# Let users disable their own new tokens, e.g. when a notebook is lost.
dave@host1:~$ otpme-policy --type tokenacls add_token_acl token_acls disable
Add token ACL 'disable' to policy 'token_acls'?: y

# Add a token to test it. The change counts only for new tokens.
dave@host1:~$ otpme-token --type password add user1/test
Adding token: test
NOTE: You may want to add a second factor token (e.g. OTP token) to improve security.
Token password: <password>

# Show that the new token has the ACL disable.
dave@host1:~$ otpme-token list_acls user1/test
...
token:user1/test:delete
token:user1/test:disable
token:user1/test:edit:password
token:user1/test:edit:pin
token:user1/test:view
```

A change to the policy counts for tokens added or deleted after it. Tokens
that exist already keep the ACLs they have. The commands for the other two
kinds are `add_user_acl` and `add_creator_acl`, and `del_...` takes an ACL away
again.

### Default Policies Policy

A new object gets its policies from the `defaultpolicies` policy of the unit
it is added to. A unit right below the site gets them from the site, and a
token from the unit of its user. A unit further up does not count.

The site has `default_policies` on the site and on every unit. It lists
policies per object type: `auth_on_action` for every type, `password_strength`
for users, tokens, hosts and nodes, `default_units` and `token_acls` for users,
and the default groups, roles and templates and itself for units. That is how
every new unit gets it as well.

```console
# Show which policies new objects get.
dave@host1:~$ otpme-policy show default_policies
...
DEFAULT_POLICIES="realm:[auth_on_action],site:[auth_on_action,id_range,default_policies],unit:[...],..."
...
```

To give the management users and their tokens a stricter password policy, add
a password policy:

```console
# Add a password policy for the department.
dave@host1:~$ otpme-policy --type password add management/policies/management-passwords
Adding policy: management-passwords

# Ask for at least 12 characters.
dave@host1:~$ otpme-policy --type password password_min_len management-passwords 12
Change password min length of policy 'management-passwords' to '12'?: y

# Make generated passwords long enough for this policy. They have 10 characters by default.
dave@host1:~$ otpme-unit config management/users default_static_pass_len 16
```

Changing `default_policies` would change it for every unit, and a unit takes
one policy of each type. So add a `defaultpolicies` policy for
`management/users` that lists what `default_policies` lists for users and
tokens, with the new password policy in place of `password_strength`. Tokens
need it too: a token gets a password policy of its own and is only checked with
the one of its user when it has none.

```console
# Add a list of policies for new objects in the unit.
dave@host1:~$ otpme-policy --type defaultpolicies add management/policies/management-defaults
Adding policy: management-defaults

# New users are asked to log in again before important actions.
dave@host1:~$ otpme-policy --type defaultpolicies add_default_policy management-defaults user auth_on_action
Add default policy 'auth_on_action' for user to policy 'management-defaults'?: y

# New users get the stricter password policy.
dave@host1:~$ otpme-policy --type defaultpolicies add_default_policy management-defaults user management-passwords

# New users get the standard default units.
dave@host1:~$ otpme-policy --type defaultpolicies add_default_policy management-defaults user default_units

# New users get the standard token ACLs.
dave@host1:~$ otpme-policy --type defaultpolicies add_default_policy management-defaults user token_acls

# New tokens also ask for the login again.
dave@host1:~$ otpme-policy --type defaultpolicies add_default_policy management-defaults token auth_on_action

# New tokens get the stricter password policy too.
dave@host1:~$ otpme-policy --type defaultpolicies add_default_policy management-defaults token management-passwords

# Remove the standard list from the unit, because a unit takes one policy of each type.
dave@host1:~$ otpme-unit remove_policy management/users default_policies

# Add the new list to the unit.
dave@host1:~$ otpme-unit add_policy management/users management-defaults
```

This list has only users and tokens. Other new objects in this unit, also sub
units, get no policies from it. Use it only for a unit that holds users, or
add the other object types too.

The next user added to the unit, and the tokens added to that user, get the new
password policy:

```console
# Add a user to test it.
dave@host1:~$ otpme-user add management/users/user3
Adding user: user3
Setting group: management
Searching free ID for attribute: uidNumber (range s:80001-89999)
Using uidNumber: 80002
...

# Show that the user has management-passwords.
dave@host1:~$ otpme-user list_policies user3
management-passwords
auth_on_action
default_units
token_acls

# Show that the token of the user has it too.
dave@host1:~$ otpme-token list_policies user3/login
management-passwords
auth_on_action
```

A new object gets the listed policies without a check of rights. If one of them
cannot be assigned, the object is not added. Because of that, whoever adds a
policy to the list needs what assigning that policy needs. Objects that exist
already keep the policies they have.

## 17. See Who Changed What

The goal of this chapter: see in the changelog what dave and joe did, give a
reason for a change, and forbid clearing the changelog.

Every change to an object writes an entry in its changelog: who made it, when,
and what was done. You can add a comment to a change, for example a ticket
number. You can only change or remove the comment. What was done and by whom
stays as it is.

```console
# Show the changes to user1. joe added the user, dave added a token.
dave@host1:~$ otpme-user changelog user1
0: 2026-11-26 23:27:43: joe/login: add
1: 2026-11-26 23:27:46: joe/login: add token wlan
2: 2026-11-26 23:34:23: dave/login: add token test

# Show the changes to the token. dave set its password.
dave@host1:~$ otpme-token changelog user1/wlan
0: 2026-11-26 23:29:59: dave/login: change password
1: 2026-11-26 23:31:14: dave/login: change password
```

To say why you make a change, add `--changelog "<text>"` to the command. It
works with every command that changes an object. The text is stored as the
comment of the entry, in square brackets. Adding a token is written to the
changelog of the user:

```console
# Add a token for user4 and say why.
dave@host1:~$ otpme-token --changelog "Ticket 4713: new notebook" --type password add user4/notebook
Adding token: notebook
NOTE: You may want to add a second factor token (e.g. OTP token) to improve security.
Token password: <password>

# The comment is with the entry in the changelog of the user.
dave@host1:~$ otpme-user changelog user4
0: 2026-11-26 23:33:04: joe/login: add
1: 2026-11-26 23:35:50: dave/login: add token notebook [Ticket 4713: new notebook]
```

You can change or remove the comment later:

```console
# Change the description of user4 and say why in the changelog.
dave@host1:~$ otpme-user --changelog "Ticket 4711: joined the helpdesk" description user4 "Helpdesk"
Change description of user 'user4'?: y

# Show the entry. The number in front is its entry ID.
dave@host1:~$ otpme-user changelog user4
0: 2026-11-26 23:33:04: joe/login: add
1: 2026-11-26 23:35:50: dave/login: add token notebook [Ticket 4713: new notebook]
2: 2026-11-26 23:35:52: dave/login: change description [Ticket 4711: joined the helpdesk]

# Replace the comment of this entry. This writes an entry of its own.
dave@host1:~$ otpme-user edit_changelog user4 2 "Ticket 4712: joined the helpdesk"
Edit changelog entry '2' of user 'user4'?: y

# Remove the comment. The entry itself stays.
dave@host1:~$ otpme-user del_changelog user4 2
Delete comment of changelog entry '2' of user 'user4'?: y

# Show that the entry is still there, without the comment.
dave@host1:~$ otpme-user changelog user4
0: 2026-11-26 23:33:04: joe/login: add
1: 2026-11-26 23:35:50: dave/login: add token notebook [Ticket 4713: new notebook]
2: 2026-11-26 23:35:52: dave/login: change description
3: 2026-11-26 23:36:08: dave/login: edit changelog entry 2
4: 2026-11-26 23:36:09: dave/login: delete changelog comment 2

# Do not allow anyone to clear the changelogs in this unit.
dave@host1:~$ otpme-unit config management/users allow_changelog_clearing False

# Try to clear the changelog of user4. This must fail.
dave@host1:~$ otpme-user clear_changelog user4
Changelog clearing not allowed.
```

`allow_changelog_clearing` is read from the object, then its units, then the
site. A value set on a token counts first, for whoever is logged in with that
token. If the changelog of an object changes too often, turn it off with the
config parameter `changelog`.

## 18. Confirmation Policy

The goal of this chapter: decide when OTPme asks before a change, and try it
on your own token only.

OTPme asks before it changes or deletes an object. The config parameter
`confirmation_policy` says when:

- **paranoid:** ask before every change. To delete an object, type its name.
  This is the default.
- **normal:** ask only before deleting, and type the name.
- **force:** never ask.

OTPme reads the policy from the token you are logged in with, then from the
unit of its user, then from the site. So a value on a unit counts for the users
in that unit, not for the objects in it.

```console
# Ask dave only before deleting something.
dave@host1:~$ otpme-token config dave/login confirmation_policy normal

# Change a description. OTPme does not ask now.
dave@host1:~$ otpme-user description user4 "Helpdesk team"

# Try to delete user4. OTPme asks for the name. Press Enter without a name, so nothing is deleted.
dave@host1:~$ otpme-user del user4
User has tokens: login, notebook
Please type 'user4' to delete object:
Command aborted

# Ask dave before every change again.
dave@host1:~$ otpme-token config dave/login confirmation_policy paranoid

# Skip the question for this one command with -f.
dave@host1:~$ otpme-user -f description user4 "Helpdesk"
```

To set the policy for everyone, set it on the site as root on a node, for
example `otpme-site config munich confirmation_policy normal`. Do not use
`force` on the site: nobody is asked any more, not even before deleting an
object.

### Parameters the Site Enforces

A config parameter is looked up at the object, then at each unit above it,
then at the site, and the first value found wins. So whoever may set a
parameter on their own token can often lift a rule that a unit sets. A site can
turn this around for single parameters: for a parameter named in
`force_site_config_parameters` only the value of the site counts. The values on
units, users and tokens are not used at all. If the site has no value for it,
the default of the parameter applies. Only root on a node can change the site,
so a site admin cannot undo it.

An example is `allow_changelog_clearing`. The unit `management/users` forbids to
clear changelogs (see chapter 17). But a value on a token counts
first, so an admin who sets it on their own token can clear changelogs all the
same, and so remove the record of what they did:

```console
# Allow it on the token of dave.
dave@host1:~$ otpme-token config dave/login allow_changelog_clearing True
You need to re-authenticate for this action.
Smartcard password: <pin>

# Clear the changelog of user4. It works: the value of the token wins over the one of the unit.
dave@host1:~$ otpme-user clear_changelog user4
Clear complete changelog of user 'user4'?: y

# Show the changelog. Only the clearing itself is left.
dave@host1:~$ otpme-user changelog user4
0: 2026-11-27 11:20:01: dave/login: clear changelog
```

Now forbid it on the site and enforce the value of the site. `-a` adds the
parameter to the list:

```console
# Forbid it on the site.
root@node1:~# otpme-site config munich allow_changelog_clearing False

# Enforce the value of the site.
root@node1:~# otpme-site config -a munich force_site_config_parameters allow_changelog_clearing

# Show both on the site.
root@node1:~# otpme-site show_config munich | grep -E "allow_changelog_clearing|force_site_config_parameters"
 'allow_changelog_clearing': False,
 'force_site_config_parameters': ['allow_changelog_clearing'],

# Change user4, then try to clear its changelog again. It fails now, though the token still says True.
dave@host1:~$ otpme-user description user4 "Helpdesk team"
Change description of user 'user4'?: y
dave@host1:~$ otpme-user clear_changelog user4
Changelog clearing not allowed.

# Remove the value on the token. It is not used anyway.
dave@host1:~$ otpme-token config -d dave/login allow_changelog_clearing
```

To stop enforcing a parameter, remove only it from the list, e.g. `otpme-site
config -d munich force_site_config_parameters allow_changelog_clearing`. Only
parameters that can be set on a site can be enforced, and
`force_site_config_parameters` cannot enforce itself.

## 19. More Ways to Join a Host

`host1` joined with a JOTP in chapter 5. This chapter shows the other ways. To
try them without touching `host1`, use a second machine, `host2`. The join
command must always be run as root on the host itself. Without `-u` it logs in
as the OTPme user `root`, and it adds the host object if it is not there:

```console
# Join host2 with the OTPme login of root. This also adds the host object.
root@host2:~# otpme-tool join
Generating encryption master key...
Please give new master password: <password>
Please repeat master password: <password>
Trying to join otpme.org/munich
Trust the following site certificate? sha256:<fingerprint> [y/n] y
Password/OTP: <otp>
Processing base objects from joind...
Starting OTPme daemons...
Creating DB indexes...
Host host2 joined realm otpme.org.
You can use the following LOTP to leave the realm: <lotp>
```

On a machine that is not in the realm, OTPme asks whether to trust the site
certificate. Compare the fingerprint with the one from chapter 5, or give it
with `--check-site-cert` as there. It asks again after every leave.

### Joining as a Normal User

To let a normal user like joe join hosts, use a role and an ACL group, as in
chapter 15. The role logs in through the access group `JOIN`. The ACL group
allows joining and leaving there, and adding host objects in the unit `hosts`:

```console
# Add a role for the people who may join hosts.
dave@host1:~$ otpme-role add host-joiners
Adding role: host-joiners

# Add the token of joe to the role.
dave@host1:~$ otpme-role add_token host-joiners joe/login
Add token 'joe/login' to role 'host-joiners'?: y
Adding token joe/login to role host-joiners.

# Let the role log in through the access group JOIN.
dave@host1:~$ otpme-accessgroup add_role JOIN host-joiners
Add role 'host-joiners' to accessgroup 'JOIN'?: y
Adding role to accessgroup 'JOIN'.

# Add an ACL group for joining hosts.
dave@host1:~$ otpme-aclgroup add host-join-acls
Adding aclgroup: host-join-acls

# Allow it to join and leave hosts and to add host objects.
dave@host1:~$ otpme-aclgroup add_entry host-join-acls accessgroup:join:host,accessgroup:leave:host,unit:add:host
Add accessgroup:join:host, accessgroup:leave:host, unit:add:host to ACL group 'host-join-acls'?: y

# Give the group to the role on the access group JOIN.
dave@host1:~$ otpme-accessgroup add_acl JOIN role host-joiners "@host-join-acls"
Add ACL '@host-join-acls' to accessgroup 'JOIN'?: y

# Give it to the role on the unit hosts, where new host objects go.
dave@host1:~$ otpme-unit add_acl hosts role host-joiners "@host-join-acls"
Add ACL '@host-join-acls' to unit 'hosts'?: y
```

Test it. When a host leaves, its certificate is revoked and it is disabled, but
the object stays. So delete the object, and joe has to add it again:

```console
# Take host2 out of the realm again.
root@host2:~# otpme-tool leave
Stopping OTPme daemons...
Password/OTP: <otp>
Host host2 left realm otpme.org.

# Delete the host object, so joe has to add it.
dave@host1:~$ otpme-host del host2
Please type 'host2' to delete object: host2

# Join host2 with the login of joe.
root@host2:~# otpme-tool -u joe join
Trying to join otpme.org/munich
Trust the following site certificate? sha256:<fingerprint> [y/n] y
Password/OTP: <password>
Processing base objects from joind...
Starting OTPme daemons...
Creating DB indexes...
Host host2 joined realm otpme.org.
You can use the following LOTP to leave the realm: <lotp>
```

A leave needs two rights: `leave:host` on the access group `JOIN`, and `leave`
on the host itself. Who adds a host object gets `join` and `leave` on it, so
joe may make `host2` leave again. A host that someone else added, for example
an admin, joe may not make leave. To allow it for one host:

```console
# Let the role make host2 leave, also when someone else added it.
dave@host1:~$ otpme-host add_acl host2 role host-joiners leave
Add ACL 'leave' to host 'host2'?: y

# Take it away again. del_acl wants the ACL as list_acls shows it.
dave@host1:~$ otpme-host del_acl host2 role:munich/host-joiners:leave
Delete ACL 'role:munich/host-joiners:leave' from host 'host2'?: y
```

For all hosts in the unit `hosts`, add `host:leave` to `host-join-acls`, and
give the group with `++@host-join-acls` on the unit.

### Joining via JOTP

This is the way `host1` joined: the host object is added first, and that shows
a JOTP (join one-time password). With it, a user can join this one host without
the general right to join hosts:

```console
# Take host2 out of the realm.
root@host2:~# otpme-tool leave

# Delete the host object.
dave@host1:~$ otpme-host del host2

# Add the host object again. This shows its JOTP.
dave@host1:~$ otpme-host add host2
Adding host: host2
You can use the following JOTP to join the host: <jotp>

# Join with the JOTP. This shows a LOTP, a one-time password for leaving.
root@host2:~# otpme-tool join --jotp -
JOTP: 
Trying to join otpme.org/munich
Trust the following site certificate? sha256:<fingerprint> [y/n] y
...
Host host2 joined realm otpme.org.
You can use the following LOTP to leave the realm: <lotp>
```

### Leaving via LOTP and Joining Again

The LOTP that the join printed lets the host leave the realm without a login.
Leaving revokes the certificate of the host and makes a new JOTP. The host
object stays. `otpme-host show` prints the JOTP, and the LOTP while the host is
joined.

```console
# Leave with the LOTP, without a login. "--lotp -" asks for it, like the JOTP.
root@host2:~# otpme-tool leave --lotp -
LOTP: 
Stopping OTPme daemons...
Host host2 left realm otpme.org.

# Show the host. Leaving made a new JOTP.
dave@host1:~$ otpme-host show host2
...
ENABLED="False"
...
JOTP="<jotp>"
ALLOW_JOTP_REJOIN="False"
LOTP=""
...

# Join again with the new JOTP.
root@host2:~# otpme-tool join --jotp -
JOTP: 
...
```

By default only an admin sees the new JOTP. With `enable_jotp_rejoin`,
`otpme-tool leave` prints it, so whoever leaves the realm can join again
without an admin. When you turn it off, the printed JOTP stops working.

```console
# Show the new JOTP to whoever leaves, so they can join again without an admin.
dave@host1:~$ otpme-host enable_jotp_rejoin host2
Enable JOTP rejoin for host 'host2'?: y

# Leave with the LOTP from the last join. This now prints the new JOTP.
root@host2:~# otpme-tool leave --lotp -
LOTP: 
Stopping OTPme daemons...
Host host2 left realm otpme.org.
You can use the following JOTP to re-join the host: <jotp>

# Join again with the printed JOTP.
root@host2:~# otpme-tool join --jotp -
JOTP: 
...

# Turn it off again. A JOTP that was printed stops working.
dave@host1:~$ otpme-host disable_jotp_rejoin host2
Disable JOTP rejoin for host 'host2'?: y
```

### A Lost Machine

If a notebook is lost or reinstalled, it has not left the realm. Disable the
host first, then make a JOTP for the new machine. `gen_jotp` refuses a host
that has joined and is still enabled. A join with `-f` takes the place of the
old machine: the certificate of the old one is revoked, and the host is
enabled again. Tokens, roles and sync users stay as they are.

A machine that is still in the realm cannot join. In this test `host2` is still
in it, so first remove its realm data, as on a new machine:

```console
# Lock the old machine out.
dave@host1:~$ otpme-host disable host2
Disable host 'host2'?: y

# Make a JOTP for the new machine.
dave@host1:~$ otpme-host gen_jotp host2
Generate new JOTP for host 'host2'?: y
You can use the following JOTP to join the host: <jotp>

# Only for this test: remove the realm data from host2, like on a new machine.
root@host2:~# otpme-tool leave --offline
Stopping OTPme daemons...

# Join as the new machine. The old certificate is revoked and the host is enabled again.
root@host2:~# otpme-tool -f join --jotp -
JOTP: 
...
Host host2 joined realm otpme.org.
You can use the following LOTP to leave the realm: <lotp>
```

### Switching JOTP and LOTP Off

If a join or a leave should always need a login, switch the JOTP or the LOTP
off. Nodes have the same commands in `otpme-node`. When you switch the LOTP on
again, it is printed. A host that has joined and is enabled gets no JOTP when
you switch it on, so nobody can take over a running machine. It gets a new one
when it leaves, or from `gen_jotp` after you disable it.

```console
# A join of this host now always needs a login.
dave@host1:~$ otpme-host disable_jotp host2
Disable JOTP for host 'host2'?: y

# Leaving the realm now always needs a login.
dave@host1:~$ otpme-host disable_lotp host2
Disable LOTP for host 'host2'?: y

# Allow the JOTP again. A host that has joined and is enabled gets a new one when it leaves.
dave@host1:~$ otpme-host enable_jotp host2
Enable JOTP for host 'host2'?: y

# Allow the LOTP again. This prints it.
dave@host1:~$ otpme-host enable_lotp host2
Enable LOTP for host 'host2'?: y
You can use the following LOTP to make the host leave the realm: <lotp>
```

### Who May Log in to a Host

By default, login to a host is restricted: only tokens explicitly assigned to
the host (directly or via a role) are permitted, and only users with such
tokens are synced to the host. That is why `dave/login` and `joe/login` were
added to `host1` before.

### Unlimit Logins

To allow all realm users to log in and be synced to a host, remove the login
restriction. `limit_logins` goes back to how a host starts: only the tokens and
roles assigned to it may log in. The sync runs in the background, and
`otpme-tool sync_status` shows when it is done:

```console
# Let every user of the realm log in on host1. This also brings them to the host.
dave@host1:~$ otpme-host unlimit_logins host1
Unlimit logins of host 'host1'?: y

# Get the users.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# alice is on the host now.
root@host1:~# id alice
uid=70002(alice) gid=70002(management) groups=70002(management),70000(realmusers),70001(munich),70003(employees)

# Go back: only assigned tokens and roles may log in.
dave@host1:~$ otpme-host limit_logins host1
Limit logins of host 'host1'?: y

# Sync again.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# alice is gone from the host. This must fail.
root@host1:~# id alice
id: 'alice': no such user
```

### Controlling Which Users Are Synced

Without unlimiting logins, there are several ways to bring users to a host.
These users are sync users: they come without their tokens, so they cannot
log in. A host takes sync users only after `enable_sync_users`. Leave it on
for `host1`, chapter 34 needs it again:

```console
# Let host1 take sync users.
dave@host1:~$ otpme-host enable_sync_users host1
Enable sync users for host 'host1'?: y
```

A single user:

```console
# Bring alice to host1 without letting alice log in.
dave@host1:~$ otpme-host add_sync_user host1 alice
Add sync user 'alice' to host 'host1'?: y
Adding user user|otpme.org/munich/management/users/alice to host host1.

# Get the user.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# alice is on the host.
root@host1:~# id alice
uid=70002(alice) gid=70002(management) groups=70002(management),70000(realmusers),70001(munich),70003(employees)

# Remove alice from the list again.
dave@host1:~$ otpme-host remove_sync_user host1 alice
Remove sync user 'alice' from host 'host1'?: y
```

All users of a role. See also *Pinning the Keys of the Users* in chapter 34:

```console
# Bring all users of the role management-user to host1.
dave@host1:~$ otpme-host add_sync_role host1 management-user
Add sync role 'management-user' to host 'host1'?: y

# Get the users.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# user4 is on the host, but may not log in.
root@host1:~# id user4
uid=70006(user4) gid=70002(management) groups=70002(management),70000(realmusers),70001(munich),70003(employees)

# Remove the role from the list again.
dave@host1:~$ otpme-host remove_sync_role host1 management-user
Remove sync role 'management-user' from host 'host1'?: y
```

The users of a group:

```console
# Add a group for users that should come to the host.
dave@host1:~$ otpme-group add sync-users
Adding group: sync-users
Searching free ID for attribute: gidNumber (range s:70000-80000)
Using gidNumber: 70004

# Add user2 to the group as sync user.
dave@host1:~$ otpme-group add_sync_user sync-users user2
Add sync user 'user2' to group 'sync-users'?: y
Adding user user|otpme.org/munich/management/users/user2 to group sync-users.

# Name the group on the host.
dave@host1:~$ otpme-host add_sync_group host1 sync-users
Add sync group 'sync-users' to host 'host1'?: y

# Get the users.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# user2 is on the host.
root@host1:~# id user2
uid=80001(user2) gid=70002(management) groups=70002(management),70000(realmusers),70001(munich),70003(employees)

# Remove the group from the list again.
dave@host1:~$ otpme-host remove_sync_group host1 sync-users
Remove sync group 'sync-users' from host 'host1'?: y

# Sync again, so the test users leave the host.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys
```

A role with sync users (`otpme-role add_sync_user`) brings them only to hosts
that have this role with `add_role` and take sync users. `add_role` also lets
the tokens of the role log in.

Turning off `sync_by_login_token` brings every user and token of the realm to
the host. Sync users then make no difference.

## 20. Offline Logins

The goal of this chapter: joe can log in on `host1` when no node can be
reached, for example with a notebook on the road.

Offline logins are enabled per token. After an online login, the host then
keeps an encrypted copy of the token. With session keeping, the copy also holds
the login session, and an offline login takes it up again:

```console
# Allow hosts to keep an encrypted copy of the token of joe.
dave@host1:~$ otpme-token enable_offline joe/login
Enable offline usage of token 'joe/login'?: y

# Also keep the login session in this copy, so an offline login takes it up again.
dave@host1:~$ otpme-token enable_session_keep joe/login
Enable session keeping for token 'joe/login'?: y

# Leave the session of dave.
dave@host1:~$ exit

# Log in as joe while the nodes can be reached. This writes the offline copy.
root@host1:~# login joe

# Show that the copy is there.
joe@host1:~$ otpme-tool show_offline_token
{'login_token': 'joe/login', 'offline_tokens_pinned': False}

# Leave the session of joe.
joe@host1:~$ exit
```

Now test the login without the nodes. The login first waits until the
connection to the nodes times out, here about 20 seconds. Then it uses the
offline copy:

```console
# Disconnect host1 from the network, for example pull the cable.
# Log in as joe. No node answers, so the offline copy is used.
root@host1:~# login joe

# Leave the session of joe.
joe@host1:~$ exit

# Connect host1 to the network again.
```

### Pin the Offline Copy

On a host with special security requirements you can pin the offline copy. A
login then no longer replaces it, and every login must also pass the copy. So
even someone who controls the nodes cannot allow a login with another token:

```console
# Log in as joe.
root@host1:~# login joe

# Pin the offline copy.
joe@host1:~$ otpme-tool pin_offline_token
Offline tokens successfully pinned.

# Show that the copy is pinned.
joe@host1:~$ otpme-tool show_offline_token
{'login_token': 'joe/login', 'offline_tokens_pinned': True}

# Unpin it again, so the next chapters are not affected.
joe@host1:~$ otpme-tool unpin_offline_token
Offline tokens successfully unpinned.

# Leave the session of joe.
joe@host1:~$ exit

# Log in as the admin again.
root@host1:~# login dave
```

### Restrict Which Users May Log In

`VALID_LOGIN_USERS` and `DENY_LOGIN_USERS` in `/etc/otpme/otpme.conf` say who
may log in on this host. With `VALID_LOGIN_USERS`, everybody else is refused. A
user in `DENY_LOGIN_USERS` is refused, also when `VALID_LOGIN_USERS` names them:

```
# Everybody else is refused.
VALID_LOGIN_USERS="joe,alice"

# Refused, also when VALID_LOGIN_USERS names them.
DENY_LOGIN_USERS="alice"
```

## 21. Dynamic Groups

The goal of this chapter: joe gets local groups at login, for example `plugdev`
for USB devices, without a change to `/etc/group`. The groups count for the
session, and they must exist on the host. You can set them on a host, a token
or a role. Each level gets its own group here, so you can see that all three
work:

```console
# Give everybody who logs in on host1 the local group plugdev.
dave@host1:~$ otpme-host add_dynamic_group host1 plugdev
Add dynamic group 'plugdev' to host 'host1'?: y

# Give whoever logs in with the token of joe the local group audio.
dave@host1:~$ otpme-token add_dynamic_group joe/login audio
Add dynamic group 'audio' to token 'joe/login'?: y

# Give the tokens in the role management-admin the local group video.
dave@host1:~$ otpme-role add_dynamic_group management-admin video
Add dynamic group 'video' to role 'management-admin'?: y

# Leave the session of dave.
dave@host1:~$ exit

# Bring the changes to host1. The login reads them from the host.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# Log in as joe.
root@host1:~# login joe

# Show the groups of joe. plugdev, audio and video must be there.
joe@host1:~$ id -nG
munich audio video plugdev realmusers

# Leave the session of joe.
joe@host1:~$ exit

# Log in as the admin again.
root@host1:~# login dave

# Remove the group from the host again.
dave@host1:~$ otpme-host remove_dynamic_group host1 plugdev
Remove dynamic group 'plugdev' from host 'host1'?: y

# Remove the group from the token.
dave@host1:~$ otpme-token remove_dynamic_group joe/login audio
Remove dynamic group 'audio' from token 'joe/login'?: y

# Remove the group from the role.
dave@host1:~$ otpme-role remove_dynamic_group management-admin video
Remove dynamic group 'video' from role 'management-admin'?: y
```

`ALLOW_DYNAMIC_GROUPS` and `DENY_DYNAMIC_GROUPS` in `/etc/otpme/otpme.conf` say
which dynamic groups a user may get on this host. With a list in
`ALLOW_DYNAMIC_GROUPS`, only these groups are added. `False` adds none. A group
in `DENY_DYNAMIC_GROUPS` is never added:

```
# Only these groups are added.
ALLOW_DYNAMIC_GROUPS="plugdev"

# No dynamic groups on this host.
ALLOW_DYNAMIC_GROUPS="False"

# This group is never added.
DENY_DYNAMIC_GROUPS="wheel"
```

## 22. Extending the Cluster

The goal of this chapter: `node2` joins the cluster. You check its state, move
the master role to `node2` and bring it back.

More nodes give you high availability and load balancing. Install OTPme on the
new server (see README). Use three nodes in production. With two nodes, each
node keeps the site alive alone. If they lose the connection to each other,
both go on writing.

```console
# Join node2 with the OTPme login of root. A site admin may not do this.
root@node2:~# otpme-tool join --host-type node
...
Trust the following site certificate? sha256:<fingerprint> [y/n] y
Password/OTP: <otp>
Processing base objects from joind...
Starting OTPme daemons...
Creating DB indexes...
Node node2 joined realm otpme.org.
You can use the following LOTP to leave the realm: <lotp>

# Show the state of the cluster. A green node has what the master has.
root@node1:~# otpme-cluster status
Reading cluster data from node: node1
Reading cluster data from node: node2
Cluster status: Online
node1 (Quorum: 2) (Master: node1) (Objects: <checksum>) (Data: <checksum>) (Sessions: <checksum>)
node2 (Quorum: 2) (Master: node1) (Objects: <checksum>) (Data: <checksum>) (Sessions: <checksum>)

# If a node is not green, list the objects that differ.
root@node1:~# otpme-cluster status --diff

# Compare the full objects. This can take long and cause high load.
root@node1:~# otpme-cluster status --diff --full

# Compare the full index entries. This can also take long and cause high load.
root@node1:~# otpme-cluster status --diff --full-index
```

The cluster always has a master node. It holds the floating IP from the realm
init:

```console
# Make node2 the master. Run it on the node that should get the role.
root@node2:~# otpme-cluster master_failover --wait
Checking for cluster quorum...
Checking node sync status: node2
Setting master failover status on current master node: node1
Master node ready...
Trying to switch to new master node: node2
Master failover request successful.

# Show that node2 is the master now.
root@node1:~# otpme-cluster status
...
node1 (Quorum: 2) (Master: node2) ...
node2 (Quorum: 2) (Master: node2) ...

# On the master, hand the role to any other node.
root@node2:~# otpme-cluster master_failover --random --wait
Checking for cluster quorum...
Trying to find a node to switch to...
Will switch to node: node1
Setting master failover status on current master node: node2
Master node ready...
Trying to switch to new master node: node1
Master failover request successful.

# On the master, hand the role to a given node.
root@node1:~# otpme-cluster master_failover --to node2 --wait
...
Master failover request successful.

# Make node1 the master again, as the next chapters expect.
root@node1:~# otpme-cluster master_failover --wait
...
Master failover request successful.
```

Without an option, the node you run the command on takes the role. `--to`
and `--random` must run on the master. `--wait` waits while the master is
busy, for example with running jobs. Without it, the command stops with the
answer of the master. Changes to objects work only on the master. On another
node root gets `Please connect to master node.`.

To say which node should have the role after a restart, set
`preferred_master_node` on the site. clusterd hands the role to that node once
per start of the daemon: right away, or as soon as the parameter is set. While
it runs, it does not take the role back after a failover:

```console
# Let node2 take the role whenever its clusterd starts.
root@node1:~# otpme-site config munich preferred_master_node node2

# node2 takes the role right away. Show it.
root@node2:~# otpme-cluster status
...
node1 (Quorum: 2) (Master: node2) ...
node2 (Quorum: 2) (Master: node2) ...

# Give the role back and remove the parameter again.
root@node1:~# otpme-cluster master_failover --wait
root@node1:~# otpme-site config -d munich preferred_master_node
```

## 23. Fileserver and Shares

The goal of the first part: joe gets a share through a role, writes a file to
it, and sees that a read-only share refuses this.

OTPme shares are directories on the nodes. Users mount them on their hosts with
FUSE. All nodes must see the same files below `/otpme-mounts/`, for example
with CephFS or a central NFS mount. OTPme does not copy files between nodes.

### Adding a Share

Prepare the role and the directory. The share will force the group
`management`, and a user who is not in this group cannot mount it. So the role
also makes joe a member of the group:

```console
# Add a role for the people who may use the share.
dave@host1:~$ otpme-role add testshare-users
Adding role: testshare-users

# Add the token of joe to the role.
dave@host1:~$ otpme-role add_token testshare-users joe/login
Add token 'joe/login' to role 'testshare-users'?: y
Adding token joe/login to role testshare-users.

# Make the tokens of the role members of the group management.
dave@host1:~$ otpme-group add_role management testshare-users
Add role 'testshare-users' to group 'management'?: y
Adding role to group 'management'.

# Bring the group change to the node, so it knows joe is in the group.
root@node1:~# otpme-tool sync nsscache
Command queued: sync_nsscache

# Add the directory of the share on the shared storage.
root@node1:~# mkdir /otpme-mounts/testshare

# Give it to the group management.
root@node1:~# chgrp management /otpme-mounts/testshare

# Let only this group in. New files inherit the group.
root@node1:~# chmod 2770 /otpme-mounts/testshare
```

Add the share. The *force* options set the group of new files and directories
and their modes:

```console
# Add the share. New files belong to management and get fixed modes.
dave@host1:~$ otpme-share add --force-group management --force-directory-mode 0o770 --force-create-mode 0o660 testshare
Adding share: testshare

# Let the role use the share.
dave@host1:~$ otpme-share add_role testshare testshare-users
Add role 'testshare-users' to share 'testshare'?: y
Adding role to share 'testshare'.
```

Instead of `mkdir`, the add script of a share can make the directory. The
scripts that come with OTPme do nothing. They run as `nobody`, so they usually
call a helper of yours with `sudo`. See `otpme-share(1)`.

### Accessing a Share

A login through PAM mounts the shares of the user. They are below
`/otpme/<user>/<realm>/<site>/<share>`. `otpme-user disable_auto_mount` turns
this off for a user. The agent mounts the shares in the background, so a share
can take a second or two to appear after the login.

After a mount, OTPme sets a larger readahead on the mountpoint, so large files
are read faster. That needs root, so the mount runs
`sudo -n <BIN_DIR>/setreadahead <mountpoint>` as the user. On every host where
users mount shares, `BIN_DIR` in `/etc/otpme/otpme.conf` must be the directory
of the OTPme commands, `/opt/otpme/bin/` for the install of the README, and
the sudo rule that comes with OTPme must be installed. Without it the mount
still works, only slower on large reads:

```console
# Check that BIN_DIR is the directory of the OTPme commands.
root@host1:~# grep BIN_DIR /etc/otpme/otpme.conf
BIN_DIR="/opt/otpme/bin/"

# Install sudo, if it is not there yet.
root@host1:~# apt-get install sudo

# Install the sudo rule that lets every user run setreadahead.
root@host1:~# cp /etc/otpme/deploy/sudoers.d/otpme /etc/sudoers.d/otpme
root@host1:~# chmod 440 /etc/sudoers.d/otpme

# Check the rule.
root@host1:~# visudo -c
/etc/sudoers: parsed OK
...
/etc/sudoers.d/otpme: parsed OK
```

The rule names `/opt/otpme/bin/setreadahead`. If `BIN_DIR` is another
directory, change the path in `/etc/sudoers.d/otpme` as well, see
`otpme-mount(1)`. `/etc/otpme/deploy` comes from the installation, when
`etc/otpme` is copied to `/etc` (see README).

Mount the shares of joe:

```console
# Leave the session of dave.
dave@host1:~$ exit

# Bring the changes to host1.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# Log in as joe. This mounts the shares of joe.
root@host1:~# login joe

# Show the mounted shares.
joe@host1:~$ otpme-mount
otpme.org/munich/testshare  /otpme/joe/otpme.org/munich/testshare

# Write a file to the share.
joe@host1:~$ touch /otpme/joe/otpme.org/munich/testshare/file1

# Show that the file has the group management and the mode 660.
joe@host1:~$ ls -l /otpme/joe/otpme.org/munich/testshare
total 0
-rw-rw---- 1 joe management 0 Nov 26 23:59 file1

# Unmount all shares.
joe@host1:~$ otpme-mount -a -u

# Mount all shares again.
joe@host1:~$ otpme-mount -a

# Leave the session of joe.
joe@host1:~$ exit

# Log in as the admin again.
root@host1:~# login dave
```

A share can be made read-only:

```console
# Make the share read-only.
dave@host1:~$ otpme-share enable_ro testshare
Make share readonly?: y

# Leave the session of dave.
dave@host1:~$ exit

# Log in as joe.
root@host1:~# login joe

# Try to write a file. This must fail.
joe@host1:~$ touch /otpme/joe/otpme.org/munich/testshare/file2
touch: cannot touch '/otpme/joe/otpme.org/munich/testshare/file2': Read-only file system

# Leave the session of joe.
joe@host1:~$ exit

# Log in as the admin again.
root@host1:~# login dave

# Let the share be written to again.
dave@host1:~$ otpme-share disable_ro testshare
Make share read-write?: y
```

### Disabling a Share

A disabled share cannot be mounted, and where it is mounted already, every
access to it is refused within a second or so. When the share is enabled again,
the mounts that are still there work again. To see this, use two terminals on
`host1`: dave stays logged in in the first one, joe works in the second one:

```console
# In a second terminal on host1, log in as joe.
root@host1:~# login joe

# Read the share. This works.
joe@host1:~$ ls /otpme/joe/otpme.org/munich/testshare
file1

# In the first terminal, disable the share.
dave@host1:~$ otpme-share disable testshare
Disable share 'testshare'?: y

# Read the share again. It stays mounted, but this must fail.
joe@host1:~$ ls /otpme/joe/otpme.org/munich/testshare
ls: cannot access '/otpme/joe/otpme.org/munich/testshare': Permission denied

# Enable the share again.
dave@host1:~$ otpme-share enable testshare
Enable share 'testshare'?: y

# Read the share. This works again.
joe@host1:~$ ls /otpme/joe/otpme.org/munich/testshare
file1
```

### Share Notifications

Every online host connects to `idled` on the master node at login, so it can
react at once when a share changes. With `send_share_notifications`, disabling
a share tells the hosts to unmount it, and enabling it tells them to mount it:

```console
# Tell the hosts at once when a share changes.
root@node1:~# otpme-site config munich send_share_notifications True

# Disable the share. The hosts now unmount it.
dave@host1:~$ otpme-share disable testshare

# Show the mounted shares. testshare is gone.
joe@host1:~$ otpme-mount

# Enable the share. The hosts mount it again.
dave@host1:~$ otpme-share enable testshare

# Show the mounted shares. testshare is back.
joe@host1:~$ otpme-mount
```

`--no-share-notify` does not tell the hosts for this one command.
`--no-persist-mount` makes a change count for the running login only, so an
offline login does not mount the share again. `otpme-tool who` shows who is
logged in, and where. By default it works only on nodes. To let hosts run it
too, set the site parameter `allow_who_from_hosts` to `True`:

```console
# Disable the share without telling the hosts.
dave@host1:~$ otpme-share disable --no-share-notify testshare

# testshare is still listed, but every access to it is refused.
joe@host1:~$ otpme-mount

# Enable it. This counts for the running login, an offline login does not mount it again.
dave@host1:~$ otpme-share enable --no-persist-mount testshare

# Show who is logged in, and where.
root@node1:~# otpme-tool who
 User  Login Token  Host   Ip           Connect Time         Login Time           Session    Version
------------------------------------------------------------------------------------------------------
 joe   joe/login    host1  192.168.1.2  2026-11-27 00:02:28  2026-11-27 00:02:23  <session>  0.3.0a293

# Leave the session of joe in the second terminal.
joe@host1:~$ exit
```

### Limiting Share Access to Specific Hosts

With `limit_hosts`, a share can only be mounted on the hosts on its list. A role
on a share counts twice: its tokens may mount the share, and its hosts are the
places to mount it at. Fill the list before `limit_hosts`, or the share can be
mounted nowhere:

```console
# Add a role for the hosts that may mount the share.
dave@host1:~$ otpme-role add testshare-hosts
Adding role: testshare-hosts

# Put host1 into the role.
dave@host1:~$ otpme-role add_host testshare-hosts host1
Add host 'host1' to role 'testshare-hosts'?: y

# Put the role on the share.
dave@host1:~$ otpme-share add_role testshare testshare-hosts
Add role 'testshare-hosts' to share 'testshare'?: y
Adding role to share 'testshare'.

# Allow the share only on the hosts on its list.
dave@host1:~$ otpme-share limit_hosts testshare
The share gets unmounted on all other hosts. Limit access to share 'testshare' to the assigned hosts?: y

# In a second terminal on host1, log in as joe.
root@host1:~# login joe

# Show the mounted shares. testshare is there.
joe@host1:~$ otpme-mount

# In the first terminal, take host1 out of the role.
dave@host1:~$ otpme-role remove_host testshare-hosts host1

# Show the mounted shares. testshare is gone.
joe@host1:~$ otpme-mount

# Put host1 back into the role.
dave@host1:~$ otpme-role add_host testshare-hosts host1

# Show the mounted shares. testshare is back.
joe@host1:~$ otpme-mount

# Take the limit away again. The lists stay as they are.
dave@host1:~$ otpme-share unlimit_hosts testshare
The share may then be mounted on any host. Unlimit access to share 'testshare'?: y

# Leave the session of joe in the second terminal.
joe@host1:~$ exit
```

Instead of a role you can put a single host (`otpme-share add_host`) or a host
group (`otpme-share add_group`) on a share. A role is the most flexible way,
because a role can be a member of another role.

### Choosing the Nodes That Serve a Share

By default a share is served by all nodes of its site. When a host mounts
a share it picks one of these nodes at random. If the node cannot be
reached, refuses the share or does not have the share root directory, the
host tries the next one. That is why every node of a share must hold the
same files under the share root (see the start of this chapter): OTPme does
not copy files from node to node.

If only some nodes should serve a share, for example only the nodes that
have the storage mounted, add them to the share. The first node you add
ends the "all nodes of the site" rule: from then on only the listed nodes
serve the share, and any other node refuses to mount it.

```console
# Let only node1 serve the share.
dave@host1:~$ otpme-share add_node testshare node1
Add node 'node1' to share 'testshare'?: y
Adding node node1 to share testshare.

# Show the nodes of the share.
dave@host1:~$ otpme-share list_nodes testshare
node1

# Take node1 off again. With no node left, all nodes serve the share.
dave@host1:~$ otpme-share remove_node testshare node1
Remove node 'node1' from share 'testshare'?: y
```

#### Pools

If many shares are served by the same nodes, add the nodes to a *pool*
instead of adding them to every share. A pool is a named list of nodes of
one site, and shares are the only thing pools are for. Add the pool to the
shares: its nodes serve them, and a node that you add to the pool later
serves all of these shares too.

```console
# Add a pool, a named list of nodes. By default it goes into the unit "pools".
dave@host1:~$ otpme-pool add storage
Adding pool: storage

# Put node1 into the pool.
dave@host1:~$ otpme-pool add_node storage node1
Add node 'node1' to pool 'storage'?: y
Adding node node1 to pool storage.

# Put node2 into the pool.
dave@host1:~$ otpme-pool add_node storage node2
Add node 'node2' to pool 'storage'?: y
Adding node node2 to pool storage.

# Let the nodes of the pool serve the share.
dave@host1:~$ otpme-share add_pool testshare storage
Add pool 'storage' to share 'testshare'?: y
Adding pool storage to share testshare.

# Show the pools of the share.
dave@host1:~$ otpme-share list_pools testshare
storage

# Show the nodes of the pool. list_nodes of the share does not show them.
dave@host1:~$ otpme-pool list_nodes storage
node1
node2
```

A share can have own nodes and pools at the same time. It is then served by
its own nodes and by the nodes of all its pools.

A disabled pool gives no nodes to its shares, and a disabled node serves no
share. A share whose only pool is disabled, and that has no own nodes,
cannot be mounted until the pool is enabled again:

```console
# Disable the pool. It now gives no nodes to its shares.
dave@host1:~$ otpme-pool disable storage
Disable pool 'storage'?: y

# Enable the pool again.
dave@host1:~$ otpme-pool enable storage
Enable pool 'storage'?: y

# Take the pool off the share, so all nodes serve it again.
dave@host1:~$ otpme-share remove_pool testshare storage
Remove pool 'storage' from share 'testshare'?: y
```

A host gets the list of nodes of a share when the user logs in, and again
with every mount. Hosts are not told when the nodes change. A mount on a
node that was taken off the share ends there, and the host switches to
another node from the list it has. So keep at least one node of the old
list on the share when you change its nodes or pools. If none is left,
users have to log in again to reach the share.

See `otpme-pool(1)` and the section "Pool and Node Management" in
`otpme-share(1)` for all commands.

### Home Shares

A normal share hands out its root directory to everybody. A home share gives
every user a directory of their own below it, and nothing else. The directory
is made at the first mount of the user, owned by the user and with mode
`0700` by default. How it is named is chosen when the share is added:

| Option | Directory name |
|--------|----------------|
| `--home-share` | the user UUID; a renamed user keeps the directory |
| `--home-share-uid` | the user name, as one expects e.g. below `/home` |

```console
# Add the directory of the share on the shared storage.
root@node1:~# mkdir /otpme-mounts/homes

# Add a home share. Each directory is named after its user.
dave@host1:~$ otpme-share add --home-share-uid homes
Adding share: homes

# Let all users of the realm use it.
dave@host1:~$ otpme-share add_role homes REALM_USER
Add role 'REALM_USER' to share 'homes'?: y
Adding role to share 'homes'.

# Make new home directories readable for their group.
dave@host1:~$ otpme-share home_share_permissions homes 0o750
Set home share permissions of share 'homes' to '0o750'?: y
```

Test it as joe:

```console
# Leave the session of dave.
dave@host1:~$ exit

# Bring the changes to host1.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# Log in as joe. The first mount makes the home directory of joe.
root@host1:~# login joe

# Write a file to it.
joe@host1:~$ touch /otpme/joe/otpme.org/munich/homes/myfile

# Show the share. joe sees only their own files.
joe@host1:~$ ls -la /otpme/joe/otpme.org/munich/homes
total 4
drwxr-x--- 2 joe munich    1 Nov 27 00:10 .
drwx------ 4 joe munich 4096 Nov 27 00:10 ..
-rw-r----- 1 joe munich    0 Nov 27 00:10 myfile

# Leave the session of joe.
joe@host1:~$ exit

# Log in as the admin again.
root@host1:~# login dave
```

A root mount token gets no home dir. It mounts the root directory of the share.
Think of a university: the students each see only their own home dir and hand
in their exams there, and a lecturer with a root mount token reaches them.

The mount runs with the rights of the user. A user who is not root can only
enter the home dirs that the file modes allow, for example with
`home_share_permissions 0o750` and membership in the group of the home dir:

```console
# Let the token of root mount the top of the share.
dave@host1:~$ otpme-share add_root_mount_token homes root/login
The token then reaches the home directories of all users. Add root mount token 'root/login' to share 'homes'?: y

# Leave the session of dave.
dave@host1:~$ exit

# Log in to OTPme as root.
root@host1:~# otpme-tool login root
Starting otpme-agent (root)...
Password/OTP: <otp>
Realm login successful: otpme.org/munich (authd): LOGIN_OK_OTP

# Mount the shares of root.
root@host1:~# otpme-mount -a

# Show the top of the share. The directory of joe is there.
root@host1:~# ls /otpme/root/otpme.org/munich/homes
joe

# Unmount the shares of root.
root@host1:~# otpme-mount -a -u

# Log out of OTPme.
root@host1:~# otpme-tool logout
Successfully logged out.

# Log in as the admin again.
root@host1:~# login dave
```

### Encrypted Shares

OTPme supports encrypted shares where file content and path names are
encrypted on the client side. Every user who needs access to the share
(including the creating user) must have a public/private key pair.

> **Note:** Keys made with `gen_keys` are only meant to demonstrate and test
> OTPme. While they are used, the private keys are held unencrypted in memory
> and in otpme-agent. For real use we recommend a YubiKey in PIV mode, see
> *Site Admin with a YubiKey* in chapter 7 and *Way 2: A YubiKey* below: there
> the private key never leaves the key.

joe needs keys before the encrypted shares. Share keys are encrypted for the
keys of a user, so new keys later would lock joe out of the shares. Use only
**one** of the next two ways.

#### Way 1: Test Keys

`gen_keys` makes the keys on the client, and the server gets the private keys
only encrypted with the key password of the user (key mode `client`). With
`--server` the server makes them instead and keeps the private keys wrapped
with a key that the client encrypts with the key password (key mode
`server`). `otpme-user get_key_mode joe` shows the mode of a user.

```console
# Leave the session of dave.
dave@host1:~$ exit

# Log in as joe.
root@host1:~# login joe

# Make the keys of joe. joe chooses the key password. Use this for tests only.
joe@host1:~$ otpme-user gen_keys joe
You need to re-authenticate for this action.
Password/OTP: <password>
Generating key (algo=rsa, len=3072)...
Encrypting private key...

# Leave the session of joe.
joe@host1:~$ exit

# Log in as the admin again.
root@host1:~# login dave
```

OTPme asks for the key password in a dialog, twice for each of the two keys.
At the first access to an encrypted share it asks for it again.

#### Way 2: A YubiKey (Recommended)

With a YubiKey in PIV mode the private key never leaves the key. The deploy
replaces (`-r`) the token of joe, so joe can then only log in on hosts with the
PAM module and with the YubiKey. `--add-user-key` makes the keys of the YubiKey
the keys of the user. Without a YubiKey, skip this: `joe/login` then stays a
password token, and the rest of the guide works with it.

Signing and decrypting happen on the card, always through otpme-agent. The key
script never sees the PIN. A login with the YubiKey opens the card, otherwise
the agent asks for the PIN. In a graphical session the agent asks to confirm
each use of the card. A slot after `--yubikey-piv` (e.g. `AUTHENTICATION`) is
optional: it is only the slot `gen_csr` uses when it is not told one.

```console
# Plug in only the YubiKey of joe. This ERASES its PIV keys and replaces the token of joe.
dave@host1:~$ otpme-token --type yubikey_piv deploy --add-user-key -r joe/login

# Instead of the command above, for a YubiKey that already has its keys: do not touch the card.
dave@host1:~$ otpme-token --type yubikey_piv deploy --add-user-key -n -r joe/login

# Let the key script use the YubiKey.
dave@host1:~$ otpme-user key_script joe scripts/key_script.sh -- --yubikey-piv

# Let the agent keep the card open for 5 minutes (default: until the agent ends).
dave@host1:~$ otpme-user key_cache_time joe 5m

# Add the key of the YubiKey to the SSH agent at login, without asking at each use.
dave@host1:~$ otpme-user agent_script joe scripts/agent_script.sh -- --yubikey-piv --no-confirm
```

#### The Encrypted Share

The admin adds the share and is asked for a master password. Store it in a safe
place. It is needed to decrypt the share if the last token is removed and no
share keys are left. An encrypted share takes tokens, no roles:

```console
# Add the directory of the share.
root@node1:~# mkdir /otpme-mounts/testcrypt

# Give it to the group management.
root@node1:~# chgrp management /otpme-mounts/testcrypt

# Let only this group in.
root@node1:~# chmod 2770 /otpme-mounts/testcrypt

# Add the share. Keep its master password in a safe place. dave keeps a key but does not mount it.
dave@host1:~$ otpme-share add --crypt --no-mount-token --force-group management testcrypt
Adding share: testcrypt
Generating AES key for encrypted share...
Password: <password>
Reenter password: <password>
Loading encrypt public key: dave

# Let joe use the share. An encrypted share takes tokens, no roles.
# dave decrypts the key of the share with the YubiKey for this. OTPme asks for the PIN,
# unless the card is still open from the login.
dave@host1:~$ otpme-share add_token testcrypt joe/login
Sending request to re-encrypt share key for user: joe
Loading encrypt public key: joe
Add token 'joe/login' to share 'testcrypt'?: y
Adding token joe/login to share testcrypt.

# Leave the session of dave.
dave@host1:~$ exit

# Bring the changes to host1.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# Log in as joe. This mounts the share.
root@host1:~# login joe

# Write a file to the share.
joe@host1:~$ echo secret > /otpme/joe/otpme.org/munich/testcrypt/file1

# Read it. joe sees the plain text.
joe@host1:~$ cat /otpme/joe/otpme.org/munich/testcrypt/file1
secret

# Show where file1 is on the node, below the root directory of the share.
# getfattr is in the package attr.
joe@host1:~$ getfattr -n user.otpme.encrypted_path /otpme/joe/otpme.org/munich/testcrypt/file1
getfattr: Removing leading '/' from absolute path names
# file: otpme/joe/otpme.org/munich/testcrypt/file1
user.otpme.encrypted_path="/5X5Vg5zzd6Y5yAB8t_hZwehlIGIyx_0r-P_kGhwVbgsp"

# Leave the session of joe.
joe@host1:~$ exit

# Look at the directory on the node. The file name is encrypted.
root@node1:~# ls -la /otpme-mounts/testcrypt
total 6
drwxrws--- 2 root management    4 Nov 27 00:14 .
drwxr-xr-x 5 root root          3 Nov 27 00:13 ..
-rw-r----- 1 joe  management 4132 Nov 27 00:14 5X5Vg5zzd6Y5yAB8t_hZwehlIGIyx_0r-P_kGhwVbgsp
-rw-r--r-- 1 root management  262 Nov 27 00:14 otpmecryptfs.conf
-rw-r--r-- 1 root management   16 Nov 27 00:14 otpmecryptfs.diriv
-rw-r--r-- 1 joe  management   68 Nov 27 00:14 otpmecryptfs.keycheck

# Log in as the admin again.
root@host1:~# login dave
```

`user.otpme.encrypted_path` tells you where a file is on the node. No file
stores it: OTPme works it out when you ask. So `getfattr -d` does not show
it, a copy does not take it along, and it cannot be set. It helps to get a
file back by hand, without a restore share (see *Restore Shares* in
chapter 32). The backup of an encrypted share holds the encrypted names, so
restore the file by its encrypted path. Then copy it back to the same path
below the root directory of the share. The encrypted name of a file belongs
to its directory, so it only works there:

```console
# Restore file1 of the encrypted share by its encrypted path.
root@node1:~# otpme-backup restore --path /5X5Vg5zzd6Y5yAB8t_hZwehlIGIyx_0r-P_kGhwVbgsp --destination /tmp/restore share:testcrypt

# Put it back where it was on the node.
root@node1:~# cp -a /tmp/restore/5X5Vg5zzd6Y5yAB8t_hZwehlIGIyx_0r-P_kGhwVbgsp /otpme-mounts/testcrypt/
```

### Encrypted Home Shares

A home share (see *Home Shares* above) can be encrypted. Every home dir is then
encrypted on its own, with a key per user, and the share has no key of its own:
adding it asks for no master password. At the first mount the user is asked for
a new password. The key of the home dir is made from it and kept in the share,
encrypted with the keys of the user. Save the password in a safe place. When a
token is removed from a home share, the key of its user stays by default,
because it is the only key the home dir can be read with.

An encrypted share takes no roles, and an encrypted home share no root mount
token, so add the tokens one by one:

```console
# Add the directory of the share.
root@node1:~# mkdir /otpme-mounts/homes-crypt

# Add the share. Each home directory gets its own key, so there is no master password.
dave@host1:~$ otpme-share add --crypt --home-share homes-crypt
Adding share: homes-crypt

# Let joe use the share.
dave@host1:~$ otpme-share add_token homes-crypt joe/login
Add token 'joe/login' to share 'homes-crypt'?: y
Adding token joe/login to share homes-crypt.

# Leave the session of dave.
dave@host1:~$ exit

# Bring the changes to host1.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# Log in as joe. The first mount asks for a new password. Keep it in a safe place.
root@host1:~# login joe

# Write a file to the home directory.
joe@host1:~$ touch /otpme/joe/otpme.org/munich/homes-crypt/myfile

# Show it.
joe@host1:~$ ls -la /otpme/joe/otpme.org/munich/homes-crypt
total 4
drwx------ 2 joe munich    4 Nov 27 00:20 .
drwx------ 6 joe munich 4096 Nov 27 00:20 ..
-rw-r----- 1 joe munich    0 Nov 27 00:20 myfile

# Leave the session of joe.
joe@host1:~$ exit

# Log in as the admin again.
root@host1:~# login dave
```

### SOTP Signing for Shares and Management

A host mounts a share with an SOTP, a one-time password of the login session.
The `otpme-*` commands authenticate to mgmtd with one as well. With SOTP
signing the client must also sign the SOTP with the sign private key of the
user. The share or the access group keeps its own copy of the sign public key
of every user and checks the signature against that copy, not against the key
in the user object.

#### What It Protects Against

This matters as soon as you have more than one site. Say the users live in
site berlin and the shares are in site munich. A user of berlin logs in at
munich with a JWT that the nodes of berlin issue. Whoever controls the nodes of
berlin can issue such a JWT for any user of berlin, and can also change the
public key of the user there.

- **Without signing** the JWT is enough. The attacker logs in at munich, gets
  an SOTP and mounts the shares of munich. In the same way they log in and
  manage munich through mgmtd, with all the rights of that user.
- **With signing** the attacker also needs the private key of the user, which
  is on the YubiKey of the user. The copy of the public key sits in the share
  or the access group of munich, and the nodes of berlin cannot change it.

With one site only there is less to win: whoever controls its nodes controls
the shares anyway. Turn it on all the same if you plan a second site.

A user who makes a new key pair (e.g. with a new YubiKey) is locked out until
`update_sign_public_keys` takes over the new key. That is on purpose: if the
copy followed the user object by itself, the site of the user would get back
the very control the copy takes away from it.

#### A Share That Asks for a Signed SOTP

An encrypted share needs the private key of the user anyway: without it the
files cannot be read. Signing matters most for a share without encryption,
where an SOTP alone would show the files in plain text. So add a share of its
own for it, testsign.

On a share signing is all or nothing: every user with a token on it must have a
sign key, and the share takes no roles, because a role would bring in users
whose key the share does not hold. So add the tokens one by one, as on an
encrypted share.

```console
# Add the directory of the share.
root@node1:~# mkdir /otpme-mounts/testsign

# Give it to the group management.
root@node1:~# chgrp management /otpme-mounts/testsign

# Let only this group in.
root@node1:~# chmod 2770 /otpme-mounts/testsign

# Add the share.
dave@host1:~$ otpme-share add --force-group management testsign
Adding share: testsign

# Let joe use the share. A share with SOTP signing takes tokens, no roles.
dave@host1:~$ otpme-share add_token testsign joe/login
Add token 'joe/login' to share 'testsign'?: y
Adding token joe/login to share testsign.

# Let the share ask for a signed SOTP. Every user with a token on it needs a sign key.
dave@host1:~$ otpme-share enable_sotp_signing testsign
Clients without a sign key then cannot access the share anymore. Enable SOTP signing for share 'testsign'?: y

# Show which shares ask for it.
dave@host1:~$ otpme-share show --fields sharename,encrypted,sotp_signing,roles,tokens
 Sharename    Encrypted  Sotp_Signing  Roles            Tokens     
-------------------------------------------------------------------
 homes        False      False         REALM_USER                  
 homes-crypt  True       False                          joe/login  
 testcrypt    True       False                          joe/login  
 testshare    False      False         testshare-hosts             
                                       testshare-users             
 testsign     False      True                           joe/login  

Total 5 share(s).

# Leave the session of dave.
dave@host1:~$ exit

# Bring the changes to host1.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# Log in as joe. This mounts the share.
root@host1:~# login joe

# Write a file to the share. The host signs the SOTP with the key of joe when it connects to the node.
joe@host1:~$ echo secret > /otpme/joe/otpme.org/munich/testsign/file1

# Read it.
joe@host1:~$ cat /otpme/joe/otpme.org/munich/testsign/file1
secret

# Leave the session of joe.
joe@host1:~$ exit

# Log in as the admin again.
root@host1:~# login dave
```

The host signs the SOTP when it connects to the node for the share, at the
first access after the login. With the test keys of `gen_keys` a dialog asks
for the key password then: `Private key password for command pkey_sign (Share
auth: otpme.org/munich/testsign)`. With a YubiKey the card signs, and the card
is open from the login.

#### Management That Asks for a Signed SOTP

The access group `MGMT` decides who may use mgmtd. Unlike a share it does not
need a key for every user: it asks for a signature only from the users whose
key it holds. The others go on as before, so you can turn it on while the users
are still getting their keys.

The tokens get into `MGMT` through its parent group `REALM`, and that brings no
key. So add the tokens of the admins to `MGMT` itself: that copies their key
into it.

```console
# Let the management of munich ask for a signed SOTP.
dave@host1:~$ otpme-accessgroup enable_sotp_signing MGMT
Clients of users with a sign key stored in the accessgroup then have to sign. Enable SOTP signing for accessgroup 'MGMT'?: y
You need to re-authenticate for this action.
Smartcard password: <pin>

# Add the token of dave. This copies the key of dave, and from now on every otpme-* command of dave is signed.
dave@host1:~$ otpme-accessgroup add_token MGMT dave/login
Add token 'dave/login' to accessgroup 'MGMT'?: y
Adding token dave/login to accessgroup MGMT.

# Show it.
dave@host1:~$ otpme-accessgroup show --fields accessgr.,childs,tokens,sotp_signing
 Accessgr.  Childs  Tokens      Sotp_Signing  
----------------------------------------------
 JOIN               root/login  False         
 LDAP                           False         
 MGMT               dave/login  True          
 REALM      LDAP                False         
            MGMT                              
 SSO                            False         
 wlan                           False         

Total 6 accessgroup(s).

# After new keys, e.g. a new YubiKey, take the new key over, or dave stays out.
dave@host1:~$ otpme-accessgroup update_sign_public_keys MGMT dave
Sign public keys are up to date.
```

Without force this protects only the users whose key `MGMT` holds. A user
without a key there still gets in without signing, and so does a JWT from
berlin for that user. `enable_force_sotp_signing` closes that gap: every user
must sign, and only the tokens in `MGMT` itself, with a key, can manage munich.
A token that only gets in through `REALM` is refused. The column
`Sotp_Signing` then says `forced`.

> **Warning:** With forced signing a user without keys, e.g. with only a
> password token, cannot run any `otpme-*` command. So they cannot deploy a
> YubiKey for themselves either (`otpme-token --type yubikey_piv deploy`). An
> admin must deploy it for them and then add the new token to `MGMT`. Turn force
> on when all admins have their keys, and keep `root` on a node, which manages
> OTPme through the local socket (`USE_MGMTD_SOCKET`), as the way back.

```console
# Now every user must sign.
dave@host1:~$ otpme-accessgroup enable_force_sotp_signing MGMT
Clients without a sign key then cannot authenticate anymore. Force SOTP signing for accessgroup 'MGMT'?: y

# Leave the session of dave.
dave@host1:~$ exit

# Log in as joe.
root@host1:~# login joe

# Try a command. joe has no token in MGMT, so it is refused.
joe@host1:~$ otpme-user list joe
Exception: Failed to connect via agent: Daemon requires SOTP signing: mgmtd: SOTP signing required.

# Leave the session of joe.
joe@host1:~$ exit

# Log in as the admin again.
root@host1:~# login dave

# joe and alice still need otpme-* commands further down. Do not force it for this guide.
dave@host1:~$ otpme-accessgroup disable_force_sotp_signing MGMT
Do no longer force SOTP signing for accessgroup 'MGMT'?: y
```

### A Second Site and a Sub Site for Files

A realm can have more than one site. Each site has its own cluster, its own
CA and its own admins, usually one per location. Users and groups belong to
one site, their home site, and are seen in all sites of the realm. Sites are
added on the master site of the realm, here munich.

A **sub site** belongs to another site, its parent site. Its name starts with
the name of the parent site and a dot: `berlin.files` belongs to `berlin`. It
is added on the parent site, not on the master site, and its CA is signed by
the CA of the parent site. Otherwise it is a normal site with a cluster of its
own. It is meant as a separate place for file shares, and its admins decide
who may use them.

Together with SOTP signing (see *SOTP Signing for Shares and Management*
above) this keeps the files safe even when the nodes of munich or berlin are
taken over. Whoever controls them can make a JWT and an SOTP for a user, and
can change the key of the user there. But the share on berlin.files keeps its
own copy of the key of the user and asks for an SOTP signed with the private
key, which is on the YubiKey of the user.

You need two more servers or VMs with OTPme installed (see the README):
`berlin-node1` for berlin and `files-node1` for berlin.files. Add DNS records
for both, like those of munich at the start of this guide. The TXT record of
the sub site has its full name:

```
$ORIGIN _tcp.berlin.otpme.org.
_otpme-join     SRV 10 1 2024 login.berlin.otpme.org.
_otpme-realm    TXT "otpme.org"
_otpme-site     TXT "berlin"
$ORIGIN berlin.otpme.org.
login           A   192.168.2.100
berlin-node1    A   192.168.2.1

$ORIGIN _tcp.files.berlin.otpme.org.
_otpme-join     SRV 10 1 2024 login.files.berlin.otpme.org.
_otpme-realm    TXT "otpme.org"
_otpme-site     TXT "berlin.files"
$ORIGIN files.berlin.otpme.org.
login           A   192.168.3.100
files-node1     A   192.168.3.1
```

#### The Site berlin

Add the site on the master site, with the name of its first node, its FQDN
and its floating IP. Give it ID ranges of its own: they must not overlap with
those of munich (see *ID Range Policy* in chapter 16). `add` makes no keys:
the first node makes the CA and the certificate of the site when it joins.

```console
# Add the site berlin with its first node.
root@node1:~# otpme-site add --id-ranges "uidNumber:s:90000-100000,gidNumber:s:90000-100000" berlin berlin-node1 login.berlin.otpme.org 192.168.2.100
Adding site: berlin
Adding role to group 'realmusers'.
Adding unit: templates
...
Adding site CA '/otpme.org/berlin/cas/SITE_CA'.
Adding ca: SITE_CA
Adding node: berlin-node1
You can use the following JOTP to join the node: <jotp>
Site added successful.

# Show the sites. berlin is disabled (D) until its first node has joined.
root@node1:~# otpme-site show --fields site,status,address
 Site    Status     Address        
-----------------------------------
 munich  Master     192.168.1.100  
 berlin  Slave (D)  192.168.2.100  

Total 2 site(s).
```

The first node joins with the JOTP. Its own site has no node yet, so
`login.berlin.otpme.org` does not answer: the node asks the joind of munich.
`-s` names the site to join, and the domain at the end is where the joind is
looked up in DNS. Compare the fingerprint with the one of the site
certificate of munich, as for host1 in chapter 5:

```console
# Join the first node of berlin.
root@berlin-node1:~# otpme-tool -s berlin join --host-type node --jotp - munich.otpme.org
JOTP: 
...
Trying to join otpme.org/berlin
Trust the following site certificate? sha256:<fingerprint> [y/n] y
Processing base objects from joind...
Generating site certificate (3072 bits).
...
Adding admin user: root
...
Starting OTPme daemons...
Creating DB indexes...
Node berlin-node1 joined realm otpme.org.

# Show the cluster of berlin.
root@berlin-node1:~# otpme-cluster status
Reading cluster data from node: berlin-node1
Cluster status: Online
berlin-node1 (Quorum: 1) (Master: berlin-node1) (Objects: <checksum>) (Data: <checksum>) (Sessions: <checksum>)
```

berlin has its own `root` now. The join gave it all rights on berlin.

#### The Sub Site berlin.files

The sub site is added on berlin, by root of berlin. It needs the ACL
`add:site` on its parent site, not on the realm, which belongs to the master
site. Its first node asks the joind of berlin:

```console
# Add the sub site on its parent site.
root@berlin-node1:~# otpme-site add --id-ranges "uidNumber:s:100001-110000,gidNumber:s:100001-110000" berlin.files files-node1 login.files.berlin.otpme.org 192.168.3.100
Adding site: berlin.files
Adding unit: templates
...
Adding node: files-node1
You can use the following JOTP to join the node: <jotp>
Site added successful.

# Join the first node of the sub site.
root@files-node1:~# otpme-tool -s berlin.files join --host-type node --jotp - berlin.otpme.org
JOTP: 
...
Trying to join otpme.org/berlin.files
Trust the following site certificate? sha256:<fingerprint> [y/n] y
Processing base objects from joind...
Generating site certificate (3072 bits).
...
Node files-node1 joined realm otpme.org.

# Show the cluster of the sub site.
root@files-node1:~# otpme-cluster status
Reading cluster data from node: files-node1
Cluster status: Online
files-node1 (Quorum: 1) (Master: files-node1) (Objects: <checksum>) (Data: <checksum>) (Sessions: <checksum>)

# The master site learns of the sub site with its next sync of the sites.
root@node1:~# otpme-site show --fields site,status,address
 Site          Status  Address        
--------------------------------------
 munich        Master  192.168.1.100  
 berlin        Slave   192.168.2.100  
 berlin.files  Sub     192.168.3.100  

Total 3 site(s).
```

#### Who May Log In to the Sub Site

A user of munich who opens a share on berlin.files logs in there with a JWT
that munich makes. berlin.files lets in only who is in its access group
`REALM`, and munich makes no JWT for anyone else ("Token not in accessgroup").
To let in all users of munich, put the role `REALM_USER` of munich into the
role `REALM_USER` of berlin.files: that role is in `REALM` already. For two
sites that let each other's users in, do it on both sides.

A new node knows the objects of munich only after its first sync with
munich: its roles, users and groups. So start the sync first. It runs in the
background and takes a moment. If `add_role` says
`Unknown role: munich/REALM_USER`, the sync is not done yet: wait a moment
and try again.

```console
# Bring the roles, users and groups of munich to the node.
root@files-node1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# Let all users of munich log in to berlin.files.
root@files-node1:~# otpme-role add_role REALM_USER munich/REALM_USER
Add role 'munich/REALM_USER' to role 'REALM_USER'?: y
WARNING: Please make sure role ACLs do not allow any privilege escalation when adding a role to a role!
Adding role to role 'REALM_USER'.
```

#### A Share on the Sub Site

The share works like the ones of munich. The node needs the users and groups
of munich before it can give the directory to the group `management`: the
sync above brought them. Who may use the share is decided here, on
berlin.files: the token of joe is added and its key copied into the share.

```console
# Add the directory of the share.
root@files-node1:~# mkdir /otpme-mounts/secure

# Give it to the group management of munich.
root@files-node1:~# chgrp management /otpme-mounts/secure

# Let only this group in.
root@files-node1:~# chmod 2770 /otpme-mounts/secure

# Add the share.
root@files-node1:~# otpme-share add --force-group management secure
Adding share: secure

# Let joe of munich use the share.
root@files-node1:~# otpme-share add_token secure joe/login
Add token 'joe/login' to share 'secure'?: y
Adding token joe/login to share secure.

# Let the share ask for a signed SOTP.
root@files-node1:~# otpme-share enable_sotp_signing secure
Clients without a sign key then cannot access the share anymore. Enable SOTP signing for share 'secure'?: y

# Show the share.
root@files-node1:~# otpme-share show --fields sharename,encrypted,sotp_signing,roles,tokens
 Sharename  Encrypted  Sotp_Signing  Roles  Tokens     
-------------------------------------------------------
 secure     False      True                 joe/login  

Total 1 share(s).

# Bring the change to host1.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# Log in as joe. The shares of berlin.files are mounted under the name of the sub site.
root@host1:~# login joe

# Write a file to the share. The host signs the SOTP with the key of joe.
joe@host1:~$ echo secret > /otpme/joe/otpme.org/berlin.files/secure/file1

# Read it.
joe@host1:~$ cat /otpme/joe/otpme.org/berlin.files/secure/file1
secret

# Leave the session of joe.
joe@host1:~$ exit

# Look at the directory on the node of the sub site.
root@files-node1:~# ls -la /otpme-mounts/secure
total 12
drwxrws--- 2 root management 4096 Nov 27 13:05 .
drwxr-xr-x 4 root root       4096 Nov 27 12:57 ..
-rw-r----- 1 joe  management    7 Nov 27 13:05 file1

# Log in as the admin again.
root@host1:~# login dave
```

At the first access after the login the host logs in to berlin.files and
signs the SOTP. With the test keys of `gen_keys` a dialog asks for the key
password then (`Private key password for command pkey_sign (Share auth:
otpme.org/berlin.files/secure)`), with a YubiKey the card signs.

## 24. Encrypting, Decrypting and Signing Files

The goal of the first part: joe encrypts and signs a file, sees that a change
to it is detected, and sends dave a file only dave can read.

Log in as a user with a key pair (see chapter 23). `otpme-tool` encrypts,
decrypts, signs and verifies files:

```console
# Leave the session of dave.
dave@host1:~$ exit

# Log in as joe.
root@host1:~# login joe

# Make a test file.
joe@host1:~$ echo test > test.txt

# Encrypt the file with the key of joe.
joe@host1:~$ otpme-tool encrypt test.txt test.txt.enc
Loading encrypt public key: joe

# Decrypt it and print it. The key password is asked in a dialog.
joe@host1:~$ otpme-tool decrypt test.txt.enc /dev/stdout
Loading encrypt private key...
Decrypting private key...
test
```

`decrypt` writes to a file. To see the content, give `/dev/stdout` as the file.

Signing and verifying:

```console
# Sign the file.
joe@host1:~$ otpme-tool sign test.txt test.txt.sig
Loading sign private key...
Decrypting private key...

# Check the signature. This prints Verified OK.
joe@host1:~$ otpme-tool verify test.txt.sig test.txt
Verified OK

# Change the file.
joe@host1:~$ echo changed >> test.txt

# Check the signature again. This must fail.
joe@host1:~$ otpme-tool verify test.txt.sig test.txt
Verification failure
...:error:02000068:rsa routines:RSA_verify_PKCS1_PSS_mgf1:bad signature:...
```

### Encrypting for Another User

To encrypt a file for another user, give that user with `-u`. The file is
encrypted with their public key, so only they can decrypt it:

```console
# Encrypt the file for dave.
joe@host1:~$ otpme-tool encrypt -u dave test.txt /tmp/for-dave.enc
Loading encrypt public key: dave

# Let dave read the encrypted file.
joe@host1:~$ chmod 644 /tmp/for-dave.enc

# Try to decrypt it as joe. This must fail.
joe@host1:~$ otpme-tool decrypt /tmp/for-dave.enc /dev/stdout
Public Key operation error
...:error:02000079:rsa routines:RSA_padding_check_PKCS1_OAEP_mgf1:oaep decoding error:...

# Leave the session of joe.
joe@host1:~$ exit

# Log in as the admin.
root@host1:~# login dave

# Decrypt the file with the YubiKey of dave. OTPme asks for the PIN.
dave@host1:~$ otpme-tool decrypt /tmp/for-dave.enc /dev/stdout
test
changed

# Leave the session of dave.
dave@host1:~$ exit

# Remove the test file.
root@host1:~# rm /tmp/for-dave.enc

# Log in as the admin again.
root@host1:~# login dave
```

### Script Signature Verification

The goal of this part: `host1` runs the agent script only with a valid signature
of dave. The admin signs the script (see *Site Admin with a YubiKey* in chapter
7), and root on the host adds the admin as a trusted signer. The script and its
signatures come with the login:

```console
# Sign the agent script with the YubiKey of dave. OTPme shows the data and asks.
dave@host1:~$ otpme-script sign scripts/agent_script.sh
You need to re-authenticate for this action.
Smartcard password: <pin>
Sign the following data?
{'sign_data': '<checksum>',
 'sign_obj': 'script|otpme.org/munich/scripts/agent_script.sh',
 ...}
[y/n] y

# Check the signature.
dave@host1:~$ otpme-script verify_sign scripts/agent_script.sh
dave: Signature OK ({'sign_data': '<checksum>', ...})

# Leave the session of dave.
dave@host1:~$ exit

# Let host1 run the agent script only with a valid signature of dave.
root@host1:~# otpme-tool add_signer --signer-type agent_script "user|otpme.org/dave"

# Show the signers of host1.
root@host1:~# otpme-tool show_signer
 Uuid (*Pinned)  Status   Type          Verify Opts  Throwaway Key  User/Role                       ...
-----------------------------------------------------------------------------------------------------
 <uuid>*         Enabled  agent_script  yes          no             user|otpme.org/munich/users/dave ...

# Log in as joe. The login now checks the signature of the script.
root@host1:~# login joe

# The SSH agent runs.
joe@host1:~$ echo $SSH_AUTH_SOCK
/tmp/ssh-<random>/agent.<pid>

# Leave the session of joe.
joe@host1:~$ exit

# Log in as the admin again.
root@host1:~# login dave
```

Without a valid signature the login still works, but without the SSH agent.
`SSH_AUTH_SOCK` is then empty, and the journal of `host1` says
`Failed to start ssh agent: Got no SSH script signatures to verify`.

From now on `host1` runs the agent script only with a valid signature. If you
change the script, its signature no longer holds, so sign it again with
`otpme-script resign scripts/agent_script.sh`. `add_signer` pins the current key
of dave. After a key change, run `otpme-tool update_signer` on the host.

### Token Signature Verification (SSH)

Besides scripts, it is also possible to sign tokens. Currently SSH tokens
are supported (note: YubiKey PIV tokens are also SSH tokens). This allows a
host to only accept SSH public keys that have been signed by a trusted user.

First, joe makes an SSH key, and the admin adds it as a token and assigns it to
the host:

```console
# Leave the session of dave.
dave@host1:~$ exit

# Log in as joe.
root@host1:~# login joe

# Make an SSH key for joe.
joe@host1:~$ ssh-keygen -t ed25519
Generating public/private ed25519 key pair.
Enter file in which to save the key (/home/joe/.ssh/id_ed25519):
Created directory '/home/joe/.ssh'.
Enter passphrase (empty for no passphrase):
Enter same passphrase again:
Your identification has been saved in /home/joe/.ssh/id_ed25519
Your public key has been saved in /home/joe/.ssh/id_ed25519.pub
...

# Show the public key, to copy it for the next step.
joe@host1:~$ cat ~/.ssh/id_ed25519.pub
ssh-ed25519 <ssh_public_key> joe@host1

# Leave the session of joe.
joe@host1:~$ exit

# Log in as the admin.
root@host1:~# login dave

# Add an SSH token with the public key of joe.
dave@host1:~$ otpme-token --type ssh add joe/ssh "<ssh_public_key>"
Adding token: ssh
NOTE: You may want to add a second factor token (e.g. OTP token) to improve security.

# Allow this token on host1.
dave@host1:~$ otpme-host add_token host1 joe/ssh
Add token 'joe/ssh' to host 'host1'?: y
Adding token joe/ssh to host host1.

# Leave the session of dave.
dave@host1:~$ exit

# Bring the token to host1.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# Show the SSH keys of joe. The new key is there.
root@host1:~# otpme-get-authorized-keys joe
environment="OTPME_USER=joe" ssh-ed25519 <ssh_public_key> joe/ssh
```

Now add a token signer on the host. After this, only signed SSH keys are
accepted. The admin signs the token, and the key comes back:

```console
# Accept SSH keys on host1 only with a valid signature of dave.
root@host1:~# otpme-tool add_signer --signer-type token "user|otpme.org/dave"

# Build the list of SSH keys again.
root@host1:~# otpme-tool sync ssh_authorized_keys
Command queued: sync_ssh_authorized_keys

# Show the SSH keys of joe. The key is gone, because it is not signed.
root@host1:~# otpme-get-authorized-keys joe

# Log in as the admin.
root@host1:~# login dave

# Sign the SSH token with the YubiKey of dave.
dave@host1:~$ otpme-token --type ssh sign joe/ssh
Sign the following data?
...
[y/n] y

# Leave the session of dave.
dave@host1:~$ exit

# Bring the signature to host1.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# Show the SSH keys of joe. The key is back.
root@host1:~# otpme-get-authorized-keys joe
environment="OTPME_USER=joe" ssh-ed25519 <ssh_public_key> joe/ssh

# Log in as the admin again.
root@host1:~# login dave
```

The sync runs in the background, so wait for it with `otpme-tool sync_status`.
From now on `host1` takes no unsigned SSH key. This also counts for the SSH keys
of YubiKey PIV tokens, so sign them too if they should work for SSH.

### Signing Automatically

Signing by hand is easy to forget. OTPme can sign when something changes, in
two places:

- A token is added to a role, group, access group, host or node. The token
  is signed for that assignment. A host that trusts the signer then accepts
  its SSH key.
- A script is added or changed. The script is signed.

The signature always comes from the user who makes the change. If they cannot
sign, the command fails. So use this for admins with a YubiKey (see *Site
Admin with a YubiKey* in chapter 7).

`auto_sign` is set on the object that should be signed: a role, group, access
group, host, node or script, or a unit or the site for everything below it.
Whoever changes the object signs:

```console
# Add a role for SSH users.
dave@host1:~$ otpme-role add ssh-users
Adding role: ssh-users

# Sign every token that is added to this role.
dave@host1:~$ otpme-role config ssh-users auto_sign True
```

The admin adds a token to the role. It is signed without `--sign`. To skip
the signature for one command, use `--no-auto-sign`. `get_sign` shows the
result, one line per signature: the UUID of the signer and the signature.
`otpme-token add_sign` takes such a line back, for a signature of your own
that the token lost. A deleted signature is revoked and cannot come back.

```console
# Add the SSH token of joe. dave signs it without --sign.
dave@host1:~$ otpme-role add_token ssh-users joe/ssh
Add token 'joe/ssh' to role 'ssh-users'?: y
Adding token joe/ssh to role ssh-users.
Sign the following data?
...
[y/n] y

# Show the signatures, one line each. There is one more now.
dave@host1:~$ otpme-token --type ssh get_sign joe/ssh
<user_uuid>:<signature>
<user_uuid>:<signature>

# Take the token out of the role. Its signature for the role goes too.
dave@host1:~$ otpme-role remove_token ssh-users joe/ssh
Remove token 'joe/ssh' from role 'ssh-users'?: y
Remove signature?
user|otpme.org/munich/users/dave:
...
[y/n] y
Removing token joe/ssh from role ssh-users.

# Add it again, but skip the signature for this one command.
dave@host1:~$ otpme-role add_token --no-auto-sign ssh-users joe/ssh
Add token 'joe/ssh' to role 'ssh-users'?: y
Adding token joe/ssh to role ssh-users.

# Show the signatures. There is none for the role.
dave@host1:~$ otpme-token --type ssh get_sign joe/ssh
<user_uuid>:<signature>

# Take the token out of the role again.
dave@host1:~$ otpme-role remove_token ssh-users joe/ssh
Remove token 'joe/ssh' from role 'ssh-users'?: y
Removing token joe/ssh from role ssh-users.
```

`sign_changes` is set on the user or token who makes the change. Then
everything they change in these two places is signed, whatever the object
says. A value on the login token comes first, then the one on the user:

```console
# The role no longer asks for signatures.
dave@host1:~$ otpme-role config ssh-users auto_sign False

# Sign everything dave changes in these places.
dave@host1:~$ otpme-user config dave sign_changes True

# Add the token to the role. It is signed because of dave.
dave@host1:~$ otpme-role add_token ssh-users joe/ssh
Add token 'joe/ssh' to role 'ssh-users'?: y
Adding token joe/ssh to role ssh-users.
Sign the following data?
...
[y/n] y

# Show the signatures. The one for the role is there.
dave@host1:~$ otpme-token --type ssh get_sign joe/ssh
<user_uuid>:<signature>
<user_uuid>:<signature>

# Take the token out of the role.
dave@host1:~$ otpme-role remove_token ssh-users joe/ssh
Remove token 'joe/ssh' from role 'ssh-users'?: y
Remove signature?
...
[y/n] y
Removing token joe/ssh from role ssh-users.

# A value on the login token counts before the one on the user.
dave@host1:~$ otpme-token config dave/login sign_changes False

# Add the token again. It is not signed now.
dave@host1:~$ otpme-role add_token ssh-users joe/ssh
Add token 'joe/ssh' to role 'ssh-users'?: y
Adding token joe/ssh to role ssh-users.

# Show the signatures. There is none for the role.
dave@host1:~$ otpme-token --type ssh get_sign joe/ssh
<user_uuid>:<signature>

# Take the token out of the role.
dave@host1:~$ otpme-role remove_token ssh-users joe/ssh
Remove token 'joe/ssh' from role 'ssh-users'?: y
Removing token joe/ssh from role ssh-users.

# Turn it off for dave again.
dave@host1:~$ otpme-user config dave sign_changes False
```

`sign_changes False` does not stop a signature that the object asks for with
`auto_sign`. Only `--no-auto-sign` skips it, for one command.

## 25. SSH Login Configuration

The goal of this chapter: joe logs in by SSH on `host1`, with the key from
chapter 24 that dave signed.

`/etc/ssh/sshd_config.d/otpme.conf` needs these lines, with the path that
`command -v` shows:

```
AuthorizedKeysCommand /opt/otpme/bin/otpme-get-authorized-keys
AuthorizedKeysCommandUser root
PermitUserEnvironment yes
```

`AuthorizedKeysCommand` asks OTPme for the SSH keys of a user. It must run as
root. `PermitUserEnvironment` lets the key line tell the session which OTPme
user logged in.

```console
# Leave the session of dave.
dave@host1:~$ exit

# Show where otpme-get-authorized-keys is installed. sshd needs the full path.
root@host1:~# command -v otpme-get-authorized-keys
/opt/otpme/bin/otpme-get-authorized-keys

# Create the sshd config for OTPme, with the content above.
root@host1:~# editor /etc/ssh/sshd_config.d/otpme.conf

# Check the sshd config. This must print nothing.
root@host1:~# sshd -t

# Load the new config. Open SSH sessions stay.
root@host1:~# systemctl reload ssh

# Log in as joe.
root@host1:~# login joe

# Log in by SSH with the key of joe. No password is needed for the key.
joe@host1:~$ ssh joe@host1

# Leave the SSH session.
joe@host1:~$ exit

# Leave the session of joe.
joe@host1:~$ exit

# Log in as the admin again.
root@host1:~# login dave
```

To ask for the key and the OTPme password, add the block below to the file, and
use the OTPme PAM files for sshd as well, see
`/etc/otpme/deploy/pam/examples/sshd`. Keep a root shell open while you test
this.

```
Match Group realmusers
    AuthenticationMethods publickey,password
```

## 26. TOTP Login and Second Factor Authentication

The goal of this chapter: joe logs in with an authenticator app, the host
refuses plain passwords, and at the end a password with TOTP also protects the
offline data.

If you do not have a hardware token or smartcard, you can use a TOTP token
with any TOTP authenticator app (e.g. Google Authenticator). The host gets
changes with the next sync, or after `SYNC_INTERVAL` (default 180s, see
`/etc/otpme/otpme.conf`):

```console
# Add a TOTP token. Scan the QR code with an authenticator app.
dave@host1:~$ otpme-token --type totp add joe/totp
Adding token: totp
<QR code>
Token secret: <token_secret>
Token PIN: <pin>

# Allow logins to the realm with this token.
dave@host1:~$ otpme-role add_token REALM_USER joe/totp
Add token 'joe/totp' to role 'REALM_USER'?: y
Adding token joe/totp to role REALM_USER.

# Allow logins on host1 with this token.
dave@host1:~$ otpme-host add_token host1 joe/totp
Add token 'joe/totp' to host 'host1'?: y
Adding token joe/totp to host host1.

# Leave the session of dave.
dave@host1:~$ exit

# Bring the changes to host1.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# Log in as joe. At the prompt enter the PIN and then the OTP from the app.
root@host1:~# login joe

# Leave the session of joe.
joe@host1:~$ exit

# Log in as the admin again.
root@host1:~# login dave
```

### Allow Only Certain Token Types

A `forcetoken` policy says which tokens may log in. It is checked at every
login on the role, host, node, client or access group it is assigned to, for
admin tokens too. A link token is checked as the token it points to.

The site has two of them, assigned to nothing:

| Policy | Pass types it lets in |
|---|---|
| `force_token_otp` | `otp` (hotp, totp, motp), `otp_push`, `tiqr` |
| `force_token_non_static` | the same, and `ssh_key` and `smartcard` (fido2, u2f, passkey, yubikey_hmac, yubikey_piv) |

> **Warning:** A `forcetoken` policy counts for admin tokens too.
> `force_token_otp` lets in no smartcards, so it would lock out an admin with a
> YubiKey. Keep a root shell open when you add such a policy to a host.

To refuse plain passwords on your host, and keep the YubiKey of the admin
working, use `force_token_non_static`. The test with the password `password`
only works if joe has no YubiKey (*Way 1* in chapter 23):

```console
# Show the policy. It allows OTP, push, SSH keys and smartcards, but no plain passwords.
dave@host1:~$ otpme-policy show force_token_non_static

# Use it on host1. The YubiKey of dave stays allowed.
dave@host1:~$ otpme-host add_policy host1 force_token_non_static
Add policy 'force_token_non_static' to host 'host1'?: y

# Leave the session of dave.
dave@host1:~$ exit

# Bring the change to host1.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# Log in as joe with the password "password". This must fail. Then press Ctrl+C.
root@host1:~# login joe
Login incorrect

# Log in as joe with PIN and OTP. This works.
root@host1:~# login joe

# Leave the session of joe.
joe@host1:~$ exit

# Log in as the admin with the YubiKey. This works.
root@host1:~# login dave

# Remove the policy from host1 again.
dave@host1:~$ otpme-host remove_policy host1 force_token_non_static
Remove policy 'force_token_non_static' from host 'host1'?: y
```

You can also add your own policy. It has two lists, and a token must match both
of them where they are set: its token type must be in `force_token_types`, and
its pass type in `force_pass_types`. A new policy has no token types and the
pass types `otp`, `otp_push`, `tiqr`, `ssh_key` and `smartcard`. To let in only
TOTP and FIDO2 tokens:

```console
# Add your own policy.
dave@host1:~$ otpme-policy --type forcetoken add totp-fido2
Adding policy: totp-fido2

# Let it allow only TOTP and FIDO2 tokens.
dave@host1:~$ otpme-policy --type forcetoken force_token_types totp-fido2 totp,fido2
Change forced token types of policy 'totp-fido2' to 'totp,fido2'?: y

# Show the policy. It is not used anywhere yet.
dave@host1:~$ otpme-policy show totp-fido2
OID="policy|otpme.org/munich/policies/totp-fido2"
...
POLICY_TYPE="forcetoken"
FORCE_TOKEN_TYPES="totp,fido2"
FORCE_PASS_TYPES="otp,otp_push,tiqr,ssh_key,smartcard"
...
```

Each command replaces its list, and `""` empties it, so it no longer limits
anything.

A password token is of the pass type `static`. Only with its second factor
enabled, as in the next section, it counts as `otp`.

### Using TOTP as Second Factor

For offline logins it is recommended to use a password token with the TOTP
token as second factor. The offline data is then encrypted with the password
and the PIN, and not with the PIN alone. The TOTP token then no longer logs in
alone:

```console
# Add a password token.
dave@host1:~$ otpme-token --type password add joe/pass
Adding token: pass
NOTE: You may want to add a second factor token (e.g. OTP token) to improve security.
Token password: <password>

# Make the TOTP token its second factor.
dave@host1:~$ otpme-token --type password 2f_token joe/pass totp
Change second factor token of token 'joe/pass' to 'totp'?: y

# Turn the second factor on.
dave@host1:~$ otpme-token --type password enable_2f joe/pass
Enable second factor token?: y

# Allow an offline copy of this token.
dave@host1:~$ otpme-token enable_offline joe/pass
Enable offline usage of token 'joe/pass'?: y

# Keep the login session in this copy.
dave@host1:~$ otpme-token enable_session_keep joe/pass
Enable session keeping for token 'joe/pass'?: y

# Allow logins to the realm with this token.
dave@host1:~$ otpme-role add_token REALM_USER joe/pass
Add token 'joe/pass' to role 'REALM_USER'?: y
Adding token joe/pass to role REALM_USER.

# Allow logins on host1 with this token.
dave@host1:~$ otpme-host add_token host1 joe/pass
Add token 'joe/pass' to host 'host1'?: y
Adding token joe/pass to host host1.

# The TOTP token no longer logs in alone: remove it from the realm role.
dave@host1:~$ otpme-role remove_token REALM_USER joe/totp
Remove token 'joe/totp' from role 'REALM_USER'?: y
Removing token joe/totp from role REALM_USER.

# Remove it from host1 too.
dave@host1:~$ otpme-host remove_token host1 joe/totp
Remove token 'joe/totp' from host 'host1'?: y
Removing token joe/totp from host host1.

# Leave the session of dave.
dave@host1:~$ exit

# Bring the changes to host1.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# Log in as joe. At the prompt enter the password, the PIN and the OTP, in this order.
root@host1:~# login joe

# Leave the session of joe.
joe@host1:~$ exit

# Log in as the admin again.
root@host1:~# login dave
```

## 27. 802.1x and MAB Port Authentication

The goal of this chapter: a switch lets devices in by their MAC address and
users by their login, and puts them into the right VLAN. Configure your switch
to send RADIUS requests to the OTPme nodes.

Without a real switch only the 802.1X login can be tested, because
`otpme-tool radius test` sends no MAC address.

Both MAB and 802.1X need an access group and a client for the switch. If the
switch sends a NAS-Identifier, the client name must match it. If not, the IP
address of the switch is used:

```console
# Add the access group that decides who gets into the LAN.
dave@host1:~$ otpme-accessgroup add lan
Adding accessgroup: lan

# Add the switch as a RADIUS client. This shows its secret.
dave@host1:~$ otpme-client add switch1 192.168.1.20
Adding client: switch1
Radius secret: <secret>

# Connect the switch to the access group.
dave@host1:~$ otpme-client access_group switch1 lan
Change access group of client 'switch1' to 'lan'?: y

# An address belongs to one client only. Take the test address from ap01 first.
dave@host1:~$ otpme-client del_address ap01 127.0.0.1
Remove address '127.0.0.1' from client 'ap01'?: y

# Allow test requests from node1 itself.
dave@host1:~$ otpme-client add_address switch1 127.0.0.1
Add address '127.0.0.1' to client 'switch1'?: y
```

FreeRADIUS knows a client by the address it sends from, with one secret for
it. So an address belongs to one client only, and `add_address` refuses one
that another client has.

### MAB (MAC Authentication Bypass)

With MAB the switch asks with the MAC address of a host or device. Devices
that cannot log in, such as printers, are `otpme-device` objects. You can also
put hosts and devices into roles, and the roles into the access group:

```console
# Set the MAC address of host1.
dave@host1:~$ otpme-host mac host1 90:1b:0e:46:46:15
Change MAC address of host 'host1' to '90:1b:0e:46:46:15'?: y

# Let host1 into the LAN.
dave@host1:~$ otpme-accessgroup add_host lan host1
Add host 'host1' to accessgroup 'lan'?: y

# Add a device that cannot log in, for example a printer.
dave@host1:~$ otpme-device add printer1
Adding device: printer1

# Set its MAC address.
dave@host1:~$ otpme-device mac printer1 90:1b:0e:46:46:16
Change MAC address of device 'printer1' to '90:1b:0e:46:46:16'?: y

# Let the printer into the LAN.
dave@host1:~$ otpme-accessgroup add_device lan printer1
Add device 'printer1' to accessgroup 'lan'?: y
```

To put every new host or device into an access group, set `hosts_accessgroup`
or `devices_accessgroup` on the site.

### 802.1X Authentication

For 802.1X, add the token of the user to the access group. Only `password` and
`yubikey_piv` tokens can do 802.1X:

```console
# Let the WLAN token of alice into the LAN.
dave@host1:~$ otpme-accessgroup add_token lan alice/notebook-wlan
Add token 'alice/notebook-wlan' to accessgroup 'lan'?: y
Adding token alice/notebook-wlan to accessgroup lan.

# Turn on 802.1X for the switch.
dave@host1:~$ otpme-client enable_dot1x switch1
Enable dot1x auth for client 'switch1'?: y

# Test the login through FreeRADIUS. It must be accepted.
root@node1:~# otpme-tool radius test alice <password> switch1 <secret>
Sending radius request.
Radius request successful.

# Give the test address back to ap01. The later tests send their requests from it as ap01.
dave@host1:~$ otpme-client del_address switch1 127.0.0.1
Remove address '127.0.0.1' from client 'switch1'?: y

# Allow test requests from node1 for ap01 again.
dave@host1:~$ otpme-client add_address ap01 127.0.0.1
Add address '127.0.0.1' to client 'ap01'?: y
```

The requests of `otpme-tool radius test` come from `127.0.0.1`, and
FreeRADIUS takes the secret of the client that has that address. With the
address still at `switch1`, the test with ap01 in the SSO chapter gets no
answer, and `/var/log/freeradius/radius.log` says `Shared secret is
incorrect.`

### VLAN Assignment

VLANs are objects. The VLAN ID is optional: switches with named VLANs (e.g.
Cisco) get the name of the VLAN instead.

There are two ways to give an object a VLAN: make it a member of the VLAN, or
name the VLAN in the `vlans` config parameter of the object. A member wins over
the config parameter. For 802.1X the VLAN of the token counts, for MAB the VLAN
of the host or device. Naming a VLAN needs the ACL `assign` on it, so an
operator can hand out the guest VLAN but not the server VLAN:

```console
# Add a VLAN with an ID. The switch gets the ID.
dave@host1:~$ otpme-vlan add guests 100
Adding vlan: guests

# Add a VLAN without an ID. The switch gets the name.
dave@host1:~$ otpme-vlan add printers
Adding vlan: printers

# Put the role wlan-user into the VLAN guests.
dave@host1:~$ otpme-vlan add_role guests wlan-user
Add role 'wlan-user' to vlan 'guests'?: y
Adding role to vlan 'guests'.

# Put the printer into the VLAN printers.
dave@host1:~$ otpme-vlan add_device printers printer1
Add device 'printer1' to vlan 'printers'?: y

# The other way: name the VLAN in a config parameter of the object.
dave@host1:~$ otpme-host config host1 vlans guests

# Let the role management-admin name this VLAN on objects.
dave@host1:~$ otpme-vlan add_acl guests role management-admin assign
Add ACL 'assign' to vlan 'guests'?: y
```

The members are kept on the VLAN, not on the role or the token. To see from
the other side where a role or a token is in, use the `find_` commands. They
show only what the object itself is put into: the token of alice is in
`guests` through its role, not on its own. So ask the token for its roles, and
the roles for their VLANs:

```console
# Show the VLANs the role wlan-user is in.
dave@host1:~$ otpme-role find_vlans wlan-user
guests

# The token of alice is in no VLAN on its own. This shows nothing.
dave@host1:~$ otpme-token find_vlans alice/notebook-wlan

# Show the roles of the token.
dave@host1:~$ otpme-token find_roles alice/notebook-wlan
wlan-user
```

`find_clients`, `find_hosts` and `find_nodes` work the same way, for tokens
and roles. Each needs the ACL `find:<type>s` on the token or the role, e.g.
`find:vlans`.

With a second site, an object can name one VLAN per site, as `<site>/<vlan>`.
The site that answers the RADIUS request decides with its parameter
`vlan_trusts`, because the port is in its network. Entries on the site `munich`
look like this:

| Entry | Meaning |
|-------|---------|
| `berlin` | Objects of site `berlin` may get any VLAN. |
| `berlin:munich` | Objects of site `berlin` may get any VLAN of `munich`. |
| `berlin:munich/home` | Objects of site `berlin` may get only the VLAN `home` of `munich`. |
| `berlin:berlin/clients` | Objects of site `berlin` may get only the VLAN `clients` of `berlin`, which `munich` then switches in its own network. |

`-a` adds a VLAN to the parameter instead of replacing it:

```console
# Let berlin accept VLANs for objects of munich.
root@berlin-node1:~# otpme-site config berlin vlan_trusts munich

# After the sync, also name a VLAN of berlin on host1.
dave@host1:~$ otpme-host config -a host1 vlans berlin/guests
```

### 802.1X on the Host

This part needs a real switch. The PAM module has these options:

- `do_dot1x=auto|force` — *auto* does 802.1X only when the default gateway cannot be reached; *force* always does it at login, which restarts the network connection
- `dot1x_connection` — the Network Manager connection to use (default: `dot1x-lan`)
- `dot1x_token_type` — the token type to use, e.g. `yubikey_piv` or `password`
- `dot1x_timeout` — how many seconds to wait for the port authentication

The PAM line then looks like this:

```
auth [success=1 default=ignore] pam_python.so pam_otpme.py try_first_pass \
    do_dot1x=force dot1x_token_type=yubikey_piv dot1x_timeout=10 \
    cache_login_tokens use_smartcard=auto use_ssh_agent=auto start_ssh_agent=auto \
    create_home home_skel=/etc/skel \
    check_offline_pass_strength=password_strength;0:6,1:6,2:6,3:5,4:5,5:5,6:3,7:3,8:3,9:3,10:3
```

First add a Network Manager connection. The user and password in it are
placeholders, the PAM module sets them at login. `ca-cert` and
`domain-suffix-match` make the supplicant check the RADIUS server before it
sends a password. All nodes share the site certificate, whose SAN is
`munich.otpme.org`, so one `domain-suffix-match` covers every node:

```console
# Leave the session of dave.
dave@host1:~$ exit

# Add the Network Manager connection.
root@host1:~# nmcli connection add type ethernet con-name "dot1x-lan" ifname enp0s25 802-1x.eap ttls 802-1x.phase2-auth pap 802-1x.ca-cert /etc/otpme/ssl/ca.pem 802-1x.domain-suffix-match munich.otpme.org 802-1x.anonymous-identity "anonymous@otpme.org" 802-1x.identity "user" 802-1x.password "pass"

# Add the 802.1X options to the PAM line. Keep a root shell open.
root@host1:~# editor /etc/pam.d/otpme-auth

# Log in as the admin again.
root@host1:~# login dave
```

## 28. LDAP

The goal of this chapter: a service like Nextcloud checks logins over LDAP, and
only the members of a role may log in there.

OTPme has an LDAP server, `ldapd`. Services like Nextcloud or a mail server
use it to check logins and to read users and groups. Every node speaks LDAPS
on port 2026. On the floating IP, haproxy takes port 636 and spreads the
connections over the ldapd of all nodes. The certificate is the one of the
management FQDN (chapter 4).

### A Client per Service

Each service is an OTPme client. The client is named in the bind DN, as a
`dc=` left of the realm. It picks the access group of the client, so only
tokens and roles in that group may bind. Without a client in the DN the bind
is refused. One ldapd serves many services, each with its own access group.

```console
# Add the access group that decides who may use Nextcloud.
dave@host1:~$ otpme-accessgroup add nextcloud
Adding accessgroup: nextcloud

# Add Nextcloud as a client. Its name is a dc= part of the bind DN.
dave@host1:~$ otpme-client add nextcloud
Adding client: nextcloud

# Connect the client to the access group.
dave@host1:~$ otpme-client access_group nextcloud nextcloud
Change access group of client 'nextcloud' to 'nextcloud'?: y

# Add a role for everyone who may use Nextcloud.
dave@host1:~$ otpme-role add nextcloud-users
Adding role: nextcloud-users

# Add a password token of alice to the role.
dave@host1:~$ otpme-role add_token nextcloud-users alice/notebook-wlan
Add token 'alice/notebook-wlan' to role 'nextcloud-users'?: y
Adding token alice/notebook-wlan to role nextcloud-users.

# Let the role log in through the access group.
dave@host1:~$ otpme-accessgroup add_role nextcloud nextcloud-users
Add role 'nextcloud-users' to accessgroup 'nextcloud'?: y
Adding role to accessgroup 'nextcloud'.
```

### A Service Account

Services like Nextcloud and SOGo read many objects. So give each service its
own account and set `ldap_verify_acls` to `False` on its token. Then OTPme
checks no ACLs for it, and it finds every object. It gets the attributes in
`ldif_whitelist_attributes` and no others, so set a whitelist on the token as
well, with everything the service needs. A search filter cannot test other
attributes either. `ldap_verify_acls` is read from the token that searches,
then its user, unit and site. Do not set it on the site or on normal users.
`ldif_whitelist_attributes` is read from the token only, and without a value
there from the site. Only an admin can change these parameters.

```console
# Add a service account. Nextcloud uses it to read users and groups.
dave@host1:~$ otpme-user add nextcloud-svc
Adding user: nextcloud-svc
Setting group: munich
Searching free ID for attribute: uidNumber (range s:70000-80000)
Using uidNumber: 70007
Adding token: login
Token secret: <token_secret>
Token PIN: <pin>
Adding token nextcloud-svc/login to role REALM_USER.

# Replace its default token with a password token.
dave@host1:~$ otpme-token --type password add -r nextcloud-svc/login
Replace existing token?: y
Adding token: login
NOTE: You may want to add a second factor token (e.g. OTP token) to improve security.
Token password: <password>
Trying to preserve token ACLs...
ACL not kept, the new token does not support it: generate:otp
ACL not kept, the new token does not support it: generate:qrcode
Trying to preserve token config parameters...

# Set its password. Nextcloud needs it in its LDAP settings.
dave@host1:~$ otpme-token --type password password nextcloud-svc/login
New password:
Re-type password:

# Let the service account use the access group through the role.
dave@host1:~$ otpme-role add_token nextcloud-users nextcloud-svc/login
Add token 'nextcloud-svc/login' to role 'nextcloud-users'?: y
Adding token nextcloud-svc/login to role nextcloud-users.

# Skip the ACL check for this token.
dave@host1:~$ otpme-token config nextcloud-svc/login ldap_verify_acls False

# Say what Nextcloud may read: users with their photo, and groups with their members.
dave@host1:~$ otpme-token config nextcloud-svc/login ldif_whitelist_attributes "dn,objectClass,uid,cn,displayName,entryUUID,mail,givenName,sn,jpegPhoto,ou,uidNumber,gidNumber,memberUid"
```

The new password token keeps the ACLs of the old token, but not the two that
only an HOTP token has. The password must pass the password policy
`password_strength` (see *Password Policy*): upper and lower case letters, a
number and a special character.

### The DN of an Object

Units and the site are `ou=` parts, the realm is made of `dc=` parts. alice is
in the unit `management/users` of the site `munich`, so the client `nextcloud`
binds alice as:

```
uid=alice,ou=users,ou=management,ou=munich,dc=nextcloud,dc=otpme,dc=org
```

An anonymous bind is accepted, but every search and every compare needs a
login:

```console
# Install the LDAP tools on host1.
root@host1:~# apt-get install ldap-utils

# Log in by LDAP as alice and search for alice. -W asks for the password.
dave@host1:~$ LDAPTLS_CACERT=/etc/otpme/ssl/ca.pem ldapsearch -H ldaps://mgmt.munich.otpme.org -D "uid=alice,ou=users,ou=management,ou=munich,dc=nextcloud,dc=otpme,dc=org" -W -b "dc=nextcloud,dc=otpme,dc=org" "(uid=alice)"
Enter LDAP Password:
# extended LDIF
#
# LDAPv3
# base <dc=nextcloud,dc=otpme,dc=org> with scope subtree
# filter: (uid=alice)
# requesting: ALL
#

# alice, users, management, munich, nextcloud.otpme.org
dn: uid=alice,ou=users,ou=management,ou=munich,dc=nextcloud,dc=otpme,dc=org
objectClass: inetOrgPerson
objectClass: organizationalPerson
objectClass: person
objectClass: posixAccount
cn: alice
createTimestamp: 20261126221008Z
displayName: alice
entryUUID: <uuid>
gidNumber: 70002
homeDirectory: /home/alice
l: munich
loginShell: /bin/bash
modifyTimestamp: 20261126223046Z
sn: alice
uid: alice
uidNumber: 70002

# search result
search: 2
result: 0 Success

# numResponses: 2
# numEntries: 1

# Try the same without the client in the DN. This must fail.
dave@host1:~$ LDAPTLS_CACERT=/etc/otpme/ssl/ca.pem ldapsearch -H ldaps://mgmt.munich.otpme.org -D "uid=alice,ou=users,ou=management,ou=munich,dc=otpme,dc=org" -W -b "dc=otpme,dc=org" "(uid=alice)"
Enter LDAP Password:
ldap_bind: Invalid credentials (49)
```

`createTimestamp` and `modifyTimestamp` are in the LDAP time format, in UTC.
A search filter can ask for a time span, e.g.
`"(&(objectClass=person)(modifyTimestamp>=20261125000000Z))"` finds the users
changed since 25 November 2026.

### What a Token May Read

Without an ACL a token only gets the attributes in the site parameter
`ldif_whitelist_attributes`. By default these are the ones a client needs to
find an object, e.g. the name and the mail address. Every other attribute
needs the ACL `view:attribute:<attr>` on the object. The role `REALM_USER` has
the ACL group `REALM_USERS`. It shows the attributes of groups and units, and
the public ones of users, e.g. the phone number at work and the unix account
(see *ACL Groups*). Private ones, e.g. `mobile` and `jpegPhoto`, are not in it.
A user sees their own.

An admin gets all attributes. Nobody gets `userPassword` and `userPKCS12`.
`otpme-user show_ldif` shows what LDAP shows you. The service account gets
what is in the whitelist of its token:

```console
# Search all users as the service account.
dave@host1:~$ LDAPTLS_CACERT=/etc/otpme/ssl/ca.pem ldapsearch -H ldaps://mgmt.munich.otpme.org -D "uid=nextcloud-svc,ou=users,ou=munich,dc=nextcloud,dc=otpme,dc=org" -W -b "dc=nextcloud,dc=otpme,dc=org" "(uid=*)"
Enter LDAP Password:
...
# search result
search: 2
result: 0 Success

# numResponses: 11
# numEntries: 10
```

A user with a photo (`jpegPhoto`) shows the difference: alice does not get the
photo of others, and the service account does. The whitelist of a token
replaces the one of the site, so set all of it, see `otpme(7)`. To show an
attribute to all users, add it to the ACL group instead:

```console
# Show the mobile number of each user to all others.
root@node1:~# otpme-aclgroup add_entry REALM_USERS user:view:attribute:mobile
```

Big attributes can be held back until a search asks for them by name. SOGo
asks for all attributes in every address book search, and would otherwise get
the photo of every hit:

```console
# Send big attributes only when a search asks for them by name.
root@node1:~# otpme-site config munich ldap_on_request_attributes jpegPhoto
```

### Auth Cache

A service that binds for every request, e.g. a mail server, can be answered
from a cache. A cached answer counts for `auth_cache_timeout` seconds (60 by
default), and only for the same user, client and password:

```console
# Answer repeated logins of this service from a cache.
dave@host1:~$ otpme-client enable_auth_cache nextcloud
Enable auth cache for client 'nextcloud'?: y

# Keep a cached answer for 300 seconds.
dave@host1:~$ otpme-client auth_cache_timeout nextcloud 300
Change auth cache timeout of client 'nextcloud' to '300'?: y
```

See `otpme-client(1)` and the LDAP parameters in `otpme(7)`.

## 29. SSO Portal

OTPme comes with an SSO web portal. Users sign in there, see and manage
their own tokens and sessions, and web applications such as Nextcloud or
SOGo sign their users in through it — the portal is also the OpenID
Connect provider of the site.

The portal runs on every node of the site. Users reach it by the SSO FQDN
you set in chapter 4. That name points to the floating IP, so in practice
the master node answers.

### Who May Sign In: the SSO Access Group and the SSO Token

Who may sign in to the portal is decided by the access group `SSO`, like
every other login is decided by an access group. Every site has it, and the
role `SSO_USER` is in it. So a token in `SSO_USER` may sign in.

The token a user signs in with is the *SSO token*. Its name is the site
config parameter `default_sso_token_name`; the default is
`sso-<realm>-<site>`, here `sso-otpme.org-munich`. The name is what makes
a token the SSO token:

- the portal deploys and recovers this token,
- the tokens a user adds in the portal — passkeys, authenticator apps,
  tiqr phones — get its roles and access groups,
- `add_token` and `remove_token` of a role or access group ask whether
  the tokens the portal manages for the user should go along.

The SSO token has a name of its own, not the name of the default token
`login`. That keeps the realm login and the portal login apart: the user
can have a FIDO2 key for the portal and an OTP token for the hosts. With
several sites, each site has its own SSO token name, so one security key
can be registered at every portal.

There are two ways to give a user an SSO token.

#### You Add the SSO Token

Add a password token with the name of the SSO token. It is what gets the
user in the first time. With `enable_sso_deploy` the portal asks the user
at the first login to set up a real token — here a FIDO2 key. The new
token replaces the password token: it takes over its name and all its
roles and access groups.

```console
# Ask users to accept the terms of use before a token is set up.
root@node1:~# otpme-site config munich sso_confirm_terms True

# Add the SSO token of alice. This prints a password for the first login.
dave@host1:~$ otpme-token --type password add alice/sso-otpme.org-munich
Adding token: sso-otpme.org-munich
NOTE: You may want to add a second factor token (e.g. OTP token) to improve security.
Token password: <password>

# At the first login, alice replaces this password token with a FIDO2 key.
dave@host1:~$ otpme-token --type password enable_sso_deploy alice/sso-otpme.org-munich fido2
Enable SSO deploy of a 'fido2' token for token 'alice/sso-otpme.org-munich'?: y

# Let the token sign in to the portal. Answer yes if OTPme offers to add the portal tokens.
dave@host1:~$ otpme-role add_token SSO_USER alice/sso-otpme.org-munich
Add token 'alice/sso-otpme.org-munich' to role 'SSO_USER'?: y
Adding token alice/sso-otpme.org-munich to role SSO_USER.

# The portal shows a certificate of the site CA, which no browser knows. To test without an official
# certificate, open http://sso.munich.otpme.org/certs (plain HTTP), download site_ca.pem and let the
# browser trust it. Compare its fingerprint with the one of the site CA first.
root@node1:~# otpme-ca dump_cert SITE_CA | openssl x509 -noout -fingerprint -sha256
sha256 Fingerprint=<fingerprint>

# In a browser, open https://sso.munich.otpme.org and sign in as alice with the printed password.
# Accept the terms and register the FIDO2 key.
# Show which version of the terms alice accepted.
dave@host1:~$ otpme-user show_sso_terms alice
munich	1	2026-11-26 15:39:12	en
```

Before the first login `show_sso_terms` says
`User 'alice' has accepted no terms of use.` After it, the FIDO2 key has
taken the place of the password token, with its name and its role:
`otpme-token show "alice/*"` shows `alice/sso-otpme.org-munich` as a
`fido2` token in `SSO_USER`. The columns of `show_sso_terms` are the site
of the portal, the version, when and the language.

Because the token is the SSO token, `add_token` offers to add the tokens
the portal manages for alice as well: security keys, passkeys,
authenticator apps, tiqr phones and push tokens. This is the same for every role and
access group, and for `remove_token`. Answer yes, so all portal tokens of
alice get the same access. `--skip-portal-token` adds or removes the SSO
token alone. A token alice adds in the portal later gets the roles and
access groups of the SSO token by itself.

Without a type at `enable_sso_deploy` the user chooses one. Which types
are offered is decided by `sso_allow_fido2_deploy`, `sso_allow_totp_deploy`
(both on by default), `sso_allow_password_deploy`,
`sso_allow_tiqr_deploy` and `sso_allow_otp_push_deploy` (all off by default).

#### The User Gets the SSO Token by the Account Recovery

You do not have to add the SSO token yourself. The login page of the
portal has a link "Can't sign in?". There a user enters their username.
OTPme looks up the recovery mail address of that user, the LDAP attribute
`otpmeRecoveryMail`, and sends a mail with a link to it. The link sets up a
new SSO token. The same way helps a user who lost their SSO token.

The page gives the same answer for every username, whether the user
exists and has a recovery mail address or not. So nobody can find out
with it which accounts there are.

For a user who has no SSO token yet, the portal creates one only where
`sso_token_deploy_roles` or `sso_token_deploy_accessgroups` is set. These
say which roles or access groups the new token is added to — `SSO_USER`,
so the user can sign in with it:

```console
# Show the link "Can't sign in?" on the login page.
root@node1:~# otpme-site config munich sso_show_recover_link True

# Allow the account recovery.
root@node1:~# otpme-site config munich allow_sso_account_recovery True

# Let users choose a FIDO2 key or an authenticator app.
root@node1:~# otpme-site config munich allow_sso_token_recovery fido2,totp
Warning, parameter already set. Override?: y

# Add new tokens from a recovery to the role SSO_USER.
root@node1:~# otpme-site config munich sso_token_deploy_roles SSO_USER
```

The mail is sent by the home site of the user, over the SMTP relay of the
site. Without a sender no mail is sent:

```console
# Set the sender of the recovery mail.
root@node1:~# otpme-site config munich sso_recovery_mail_from noreply@example.org

# Set the mail server that sends it.
root@node1:~# otpme-site config munich smtp_relay_server mail.example.org
```

`smtp_relay_port`, `smtp_relay_starttls`, `smtp_relay_auth`,
`smtp_relay_username` and `smtp_relay_password` set the rest of the
connection.

##### The Recovery Mail

The text of the recovery mail is the *info text of the access group
`SSO`* of the site that sends it, one text per language. A new site writes
an English text there:

```console
# Show the English text.
dave@host1:~$ otpme-accessgroup dump_info --language en SSO
```

```
Account recovery

Hello,

we received a request to recover the SSO token for the account '{user_name}'.

To set up a fresh SSO token, open the following link within the next {minutes} minutes:

{reset_url}

If you did not request this, you can ignore this message -- your existing token stays untouched.
```

The first line is the subject, then comes an empty line, then the body.
These placeholders are filled in:

| Placeholder | Filled in with |
|-------------|----------------|
| `{user_name}` | the name of the user |
| `{minutes}` | how long the link works, from `sso_recovery_link_ttl` |
| `{reset_url}` | the recovery link |

A text with another placeholder is refused when you set it.

To change the text, or to add one for another language, run `info` with
the language. Without a text after the group name the command opens the
current text in your editor:

```console
# Change the English text in your editor.
dave@host1:~$ otpme-accessgroup info --language en SSO

# Add a German text.
dave@host1:~$ otpme-accessgroup info --language de SSO
Change info of accessgroup 'SSO'?: y
```

When you leave the editor without a change, the command says
`Nothing changed.` and asks nothing.

A user gets the text in their own language (`otpme-user language`), or
in the language their browser asks for when they have none. Where there
is no text for it, the English one is used, and where that is missing too,
the text OTPme brings, translated into the language of the user. A text
written without `--language` is the administrator's own note about the
access group and is never sent.

The mail goes to the recovery mail address of the user. Users can set it
themselves on the settings page of the portal, or you set it:

```console
# Set the address the recovery mail goes to.
dave@host1:~$ otpme-user add_attribute alice otpmeRecoveryMail=alice@example.org
Add attribute 'otpmeRecoveryMail' to user 'alice'?: y

# To test it, click "Can't sign in?" in the browser and enter alice. The link in the mail
# sets up a new SSO token and replaces the old one.
```

`allow_sso_account_recovery`, `allow_sso_token_recovery`,
`sso_token_deploy_roles` and `sso_recovery_mail_from` can also be set on a
unit or a user, so the recovery can be allowed for some users only. A
link from the mail works for 15 minutes (`sso_recovery_link_ttl`).

#### Terms of Use

The portal can ask users to accept its terms of use before an SSO token is
set up for them. It then shows the terms with a box to tick, before the
user chooses a token type: at the deploy of the first login, at a
re-deploy from the settings page, and at an account recovery that creates
the SSO token. A recovery that only replaces the SSO token of a user who has
one does not show the terms: that user accepted them when the token was first
set up.
`sso_confirm_terms`, which you set above for the site, can also be set on a
unit or a single user.

The terms are the info text of the site, one text per language. The first
line of a text must be `Version: <version>`; a text without it, or an
empty one, is ignored as if there was none. A new site has an English
text with `Version: 1`:

```console
# Show the English terms.
root@node1:~# otpme-site dump_info --language en munich
```

```
Version: 1

Terms of use

Your SSO token is personal. Do not give it to anybody, and do not tell anybody its PIN or password.
Your device tokens, for example for WLAN access, are personal as well. You must not give them or their passwords to others.
If you lose a token, or think that somebody else knows its secret, tell your administrator at once.
Your logins are logged (time, address, application) to protect your account.
The terms can change. You will be asked again when they do.
```

To change it, or to add a text for another language, run `info` with the
language. Without a text after the site name the command opens the current
text in your editor:

```console
# Change the English text in your editor.
root@node1:~# otpme-site info --language en munich

# Add a German text.
root@node1:~# otpme-site info --language de munich
Change info of site 'munich'?: y
```

A user gets the text in their own language, else the English one. If you
set a text without the version line, the command warns you, and the
portal goes on showing the English text.

The portal keeps on the user which version they accepted, with the time
and the language. It asks again only when the version changes. So fix a
typo without changing the version, and give the text a new version when
users have to accept a change:

```console
# Show what alice accepted, per site of the portal.
dave@host1:~$ otpme-user show_sso_terms alice
munich	1	2026-11-26 15:39:12	en

# Forget that alice accepted, so the portal asks at the next token setup.
dave@host1:~$ otpme-user reset_sso_terms alice
Reset all terms of use of user 'alice'?: y
```

After the reset `show_sso_terms` says `User 'alice' has accepted no terms
of use.` again. A recovery that replaces the SSO token does not ask, see
above; a new deploy from the settings page does.

A user of another site who signs in at this portal accepts the terms of
this site. Here only the value of `sso_confirm_terms` on the portal's site
counts. What the user accepted is kept on the user at their home site.

### Applications

A token in `SSO` may sign in to the portal, but that alone gets it into no
application. Every application has its own access group, and the token has
to be in it as well. So you decide per application who may use it.

The access group of an application has to be a *child group* of `SSO`. For
other access groups a child group means "the tokens of the parent get in
here too". `SSO` is the exception: the portal reads its child groups to
decide which applications it shows a user, and a token that is only in
`SSO` is still turned away by the application.

Here we use two applications, Nextcloud and SOGo. The access group `nextcloud`
is there from chapter 28:

```console
# Show Nextcloud in the portal: make its access group a child of SSO.
dave@host1:~$ otpme-accessgroup add_child_group SSO nextcloud
Add child group 'nextcloud' to accessgroup 'SSO'? The tokens of this group gain access to the child group.: y
You need to re-authenticate for this action.
Smartcard password:

# Add the access group of SOGo.
dave@host1:~$ otpme-accessgroup add sogo
Adding accessgroup: sogo

# Make it a child of SSO too.
dave@host1:~$ otpme-accessgroup add_child_group SSO sogo
Add child group 'sogo' to accessgroup 'SSO'? The tokens of this group gain access to the child group.: y
```

#### Granting Access with Roles

Give access to the access groups of the applications with roles, not with
single tokens. Then a new application needs one step: add the role to its
access group, and every user in the role may use it. With single tokens
you would have to add the token of every user to every new access group.

If all portal users use the same applications, you need no new role: add the
role `SSO_USER` to the access groups of the applications.

If users need different applications, add a role for each kind of user. Put
each role into `SSO_USER`, so its tokens may sign in to the portal, and add it
to the access groups of its applications. In this example management users get
Nextcloud and SOGo, marketing users get Nextcloud only:

```console
# Add a role for the management users of the portal.
dave@host1:~$ otpme-role add management-sso-user
Adding role: management-sso-user

# Add a role for the marketing users of the portal.
dave@host1:~$ otpme-role add marketing-sso-user
Adding role: marketing-sso-user

# Put the management role into SSO_USER, so its tokens may sign in.
dave@host1:~$ otpme-role add_role SSO_USER management-sso-user
Add role 'management-sso-user' to role 'SSO_USER'?: y
WARNING: Please make sure role ACLs do not allow any privilege escalation when adding a role to a role!
Adding role to role 'SSO_USER'.

# Do the same for the marketing role.
dave@host1:~$ otpme-role add_role SSO_USER marketing-sso-user
Add role 'marketing-sso-user' to role 'SSO_USER'?: y
WARNING: Please make sure role ACLs do not allow any privilege escalation when adding a role to a role!
Adding role to role 'SSO_USER'.

# Management gets Nextcloud.
dave@host1:~$ otpme-accessgroup add_role nextcloud management-sso-user
Add role 'management-sso-user' to accessgroup 'nextcloud'?: y
Adding role to accessgroup 'nextcloud'.

# Management also gets SOGo.
dave@host1:~$ otpme-accessgroup add_role sogo management-sso-user
Add role 'management-sso-user' to accessgroup 'sogo'?: y
Adding role to accessgroup 'sogo'.

# Marketing gets Nextcloud only.
dave@host1:~$ otpme-accessgroup add_role nextcloud marketing-sso-user
Add role 'marketing-sso-user' to accessgroup 'nextcloud'?: y
Adding role to accessgroup 'nextcloud'.
```

`otpme-role add_role SSO_USER management-sso-user` puts
`management-sso-user` into `SSO_USER`. Its tokens then reach everything
`SSO_USER` is assigned to — the access group `SSO`, and with it the portal —
plus what `management-sso-user` itself is assigned to.

Now put the SSO token of a user into the role for that user. It no longer
has to be in `SSO_USER` itself. Add it first and then remove it, so the user
keeps access. When you add the SSO token, OTPme asks whether the tokens the
portal manages for the user should be added as well. Say yes, or alice cannot
use a passkey for Nextcloud:

```console
# Put the SSO token of alice into the management role.
dave@host1:~$ otpme-role add_token management-sso-user alice/sso-otpme.org-munich
Add token 'alice/sso-otpme.org-munich' to role 'management-sso-user'?: y
Adding token alice/sso-otpme.org-munich to role management-sso-user.

# Take it out of SSO_USER. It still gets in through the nested role.
dave@host1:~$ otpme-role remove_token SSO_USER alice/sso-otpme.org-munich
Remove token 'alice/sso-otpme.org-munich' from role 'SSO_USER'?: y
Removing token alice/sso-otpme.org-munich from role SSO_USER.
```

`otpme-token show "alice/*"` then shows the token with the role
`management-sso-user`, and in brackets what it gets through it: the role
`(SSO_USER)` and the access groups `(SSO)`, `(nextcloud)` and `(sogo)`. Here
OTPme did not offer to add portal tokens, because alice had none yet.

#### Applications for Tokens from the Account Recovery

A new SSO token that the account recovery creates goes into the roles of
`sso_token_deploy_roles`. With roles per kind of user, set it on the unit
of those users, so they get the right role and with it the right
applications:

```console
# New SSO tokens from a recovery in this unit get the management role.
dave@host1:~$ otpme-unit config management sso_token_deploy_roles management-sso-user
```

`sso_token_deploy_accessgroups` puts new tokens from a recovery directly into
an access group, without a role. Both parameters hold a list, e.g.
`nextcloud,sogo`, and both can be set on the site, a unit or a user.

#### Example: Nextcloud with OpenID Connect

The portal is the OpenID Connect provider of the site. Nextcloud signs in
its users with the app `user_oidc`. First switch on the OIDC provider of
the site; this creates the key the tokens are signed with:

```console
# Switch on the OIDC provider of the site.
root@node1:~# otpme-site enable_oidc munich
Enable OIDC for site 'munich'?: y
```

The client `nextcloud` is there from chapter 28, so make it an OIDC client. The
client ID is the name of the client. A new client gets the default scopes with
`otpme-client add --enable-oidc`. An existing one needs them added:

```console
# Make the client an OIDC client.
dave@host1:~$ otpme-client enable_oidc nextcloud
Enable OIDC auth for client 'nextcloud'?: y

# Let Nextcloud receive the scope openid.
dave@host1:~$ otpme-scope add_client openid nextcloud
Add client 'nextcloud' to scope 'openid'?: y
Adding client to scope: openid

# Let it receive the name of the user.
dave@host1:~$ otpme-scope add_client profile nextcloud
Add client 'nextcloud' to scope 'profile'?: y
Adding client to scope: profile

# Let it receive the mail address.
dave@host1:~$ otpme-scope add_client email nextcloud
Add client 'nextcloud' to scope 'email'?: y
Adding client to scope: email
```

Register where Nextcloud gets the user back after the login and after the
logout, and where OTPme tells Nextcloud that the user signed out of the
portal. `otpme` at the end of the backchannel URL is the identifier you
give the provider in Nextcloud:

```console
# Set where Nextcloud gets the user back after the login.
dave@host1:~$ otpme-client add_oidc_redirect_uri nextcloud https://cloud.example.org/index.php/apps/user_oidc/code
Add OIDC redirect URI 'https://cloud.example.org/index.php/apps/user_oidc/code' to client 'nextcloud'?: y

# Set where the user goes after the logout.
dave@host1:~$ otpme-client add_oidc_logout_redirect_uri nextcloud https://cloud.example.org/
Add OIDC logout redirect URI 'https://cloud.example.org/' to client 'nextcloud'?: y

# Set where OTPme tells Nextcloud that the user signed out of the portal.
dave@host1:~$ otpme-client oidc_backchannel_logout_uri nextcloud https://cloud.example.org/index.php/apps/user_oidc/backchannel-logout/otpme
Change OIDC backchannel logout URI of client 'nextcloud' to 'https://cloud.example.org/index.php/apps/user_oidc/backchannel-logout/otpme'?: y
```

`user_oidc` reads the name, the mail address and the photo of the user from
the ID token and never asks `/userinfo`. By default OTPme puts these claims
into `/userinfo` only, so switch them on for this client:

```console
# Put name and mail into the ID token.
dave@host1:~$ otpme-client config nextcloud oidc_id_token_user_claims True
```

Print the client secret:

```console
# Show the client secret for the Nextcloud settings.
dave@host1:~$ otpme-client show_secret nextcloud
<secret>
```

The secret is all the command prints, so it can go straight into a script.
If it got out, `otpme-client secret nextcloud` makes a new one; Nextcloud
then needs the new secret.

On the Nextcloud server, register OTPme as a provider with the identifier
`otpme`, the client ID `nextcloud`, the secret and the discovery URL of
the site. You can do it on the admin page "OpenID Connect" of Nextcloud,
or with `occ`:

```bash
sudo -u www-data php occ user_oidc:provider otpme \
    --clientid=nextcloud \
    --clientsecret=<secret> \
    --discoveryuri=https://<sso_fqdn>/oidc/.well-known/openid-configuration \
    --scope="openid profile email"
```

Finally give Nextcloud a tile in the portal. The login URL starts the
login at Nextcloud; the number at the end is the ID Nextcloud gave the
provider (the first one is 1):

```console
# Give Nextcloud a tile in the portal.
dave@host1:~$ otpme-client login_url nextcloud https://cloud.example.org/index.php/apps/user_oidc/login/1
Change login URL of client 'nextcloud' to 'https://cloud.example.org/index.php/apps/user_oidc/login/1'?: y
```

The tile shows the name of the client and no picture. Set the name users
should read and a logo:

```console
# Set the name on the tile.
dave@host1:~$ otpme-client sso_name nextcloud "Nextcloud"
Change SSO name of client 'nextcloud' to 'Nextcloud'?: y

# Set the logo on the tile.
dave@host1:~$ otpme-client sso_logo nextcloud /path/to/nextcloud.png
Set SSO logo of client 'nextcloud'?: y

# In a browser, sign in to the portal as alice and click the tile. Nextcloud opens, signed in.
```

`otpme-client del_sso_logo nextcloud` removes the logo again.

An application that signs the user out sends them to the logout endpoint
of the portal (`/oidc/end_session`). What happens there is decided by the
config parameter `oidc_logout_scope`:

- `sso` (the default) signs the user out completely: the portal session
  ends, and with it every application session below it. Every application
  with a backchannel logout URI is told.
- `rp` ends only the session of this application. The user stays signed in
  to the portal and to the other applications.

Use `rp` for an application that should have its own, shorter session, with
`otpme-client config nextcloud oidc_logout_scope rp`. The parameter can also be set on the site or a unit, as the default for
the clients below it.

What Nextcloud learns about the user is decided by the scopes. A scope is
granted only if the application asks for it, the client is in the scope
and the token of the user (or one of its roles) is in the scope. The three
default scopes already hold the role `SSO_USER`. For Nextcloud groups, use
the scope `groups` and add the client, the users and the groups Nextcloud
may see to it, see `otpme-scope(1)`. The OIDC parameters of a client, like
the lifetime of the access token or a consent screen, are in the section
"OIDC Provider" of `otpme(7)`, the commands in `otpme-client(1)`.

#### Example: an Application with a Helper

An application that cannot do OIDC, but has a login form, gets on the
portal through a helper page. Here that is SOGo. A login takes three
tabs:

1. The user clicks the tile. The portal opens a new tab at once and shows
   "Loading..." there. Meanwhile it gets a one time password for the
   access group of the application. Then it posts the password, with the
   username, to the helper in that tab.
2. The helper opens the login page of the application in another tab. It
   waits until the page has a form, for up to 10 seconds, so a form that
   the page builds with JavaScript works as well.
3. It puts the username and the password into the form, sends it and
   closes its own tab. The tab of the application stays.

The application checks the password with OTPme. SOGo does that over LDAP,
with `dc=sogo` in the bind DN (see chapter 28). The one time password is
made for the access group of the client, and it is only taken for a login
through that access group. It does not log in to another application:
whoever runs SOGo, or has broken into it, sees the password, but cannot use
it to log in to Nextcloud. It is good for about a minute, and it is not the
password of the user. Two clients with the same access group take each
other's passwords, so give each application with a helper an access group
of its own. The access group has to be a child of `SSO`, as `sogo` is from
above.

The helper fills the form with JavaScript. A browser allows that only on
the origin of the application: the same scheme, host and port. So the
helper must come from the origin of the login page. Either put it on the
web server of the application, which then needs PHP, or let the reverse
proxy in front of the application serve it under a path of its own. OTPme
brings a helper, `otpme/web/sso.php` in the OTPme package:

```console
# Copy the helper to the web server of SOGo.
root@mail:~# scp root@host1:/opt/otpme/lib/python3*/site-packages/otpme/web/sso.php /var/www/html/otpme-sso.php
```

Then add the client:

```console
# Add SOGo as a client.
dave@host1:~$ otpme-client add sogo

# Let its logins go through the access group sogo, the child of SSO from above.
dave@host1:~$ otpme-client access_group sogo sogo

# Set the login page of SOGo.
dave@host1:~$ otpme-client login_url sogo https://mail.example.org/SOGo/

# Set the helper. It must have the same origin as the login page.
dave@host1:~$ otpme-client helper_url sogo https://mail.example.org/otpme-sso.php

# Let the portal log in through the helper.
dave@host1:~$ otpme-client enable_sso sogo

# Set the name on the tile.
dave@host1:~$ otpme-client sso_name sogo "SOGo"
```

In a browser, sign in to the portal as alice and click the tile. The new
tab says "Loading...", then the helper shows a button. Click it: SOGo opens
in another tab and alice is signed in.

The helper can open the application without that click:

```console
# Let the helper open SOGo without the click.
dave@host1:~$ otpme-client enable_sso_popup sogo
```

A browser takes a tab that no click asked for for a popup, and may block
it. Then the helper shows its button after all, and one click opens SOGo.
To have it open by itself, allow popups for `https://mail.example.org` in
the settings of the browser before the first login. Do not allow them from
the message of the popup blocker instead: the browser then opens the
blocked tab itself, the helper never gets hold of it and cannot fill in the
form. That one login fails; close the tab and click the button. From the
next login on SOGo opens by itself.

### Certificate

A new site makes a certificate for the SSO FQDN with its own CA. No browser
knows that CA. For a test, let the browser trust the site CA: every node
serves it over plain HTTP at `http://<sso_fqdn>/certs` (see
`httpd_socket_uri` in `otpme(7)`). For real use set a certificate of your
own, together with its key:

```console
# Set your own certificate and key. Use the full chain, e.g. fullchain.pem.
root@node1:~# otpme-site sso_cert --key /path/to/key.pem munich /path/to/fullchain.pem
```

Pass the full chain, not the certificate alone — with Let's Encrypt that
is `fullchain.pem`, not `cert.pem`. A browser usually copes with the
certificate alone, mobile apps do not, and they refuse to connect.

The portal takes the new pair when httpd is reloaded. Do this on every
node (and every SSO host, see below):

```console
# Let the portal on node1 load it.
root@node1:~# otpme-controld reload httpd

# Let the portal on node2 load it too.
root@node2:~# otpme-controld reload httpd
```

If certificate and key do not fit each other, the command says so, and the
portal keeps the pair it has. When you change the SSO FQDN later with
`otpme-site sso_fqdn`, a new certificate of the site CA replaces yours, so
set your own again afterwards.

### Logo

The portal shows the OTPme logo on its login and recovery pages. To show
your own, set a PNG or JPEG of at most 512 KiB. The tiqr app shows the
same logo:

```console
# Set the logo of the portal.
root@node1:~# otpme-site sso_logo munich /path/to/logo.png
Add SSO logo to site 'munich'?: y
```

The portal serves it at `https://<sso_fqdn>/logo`.

`otpme-site del_sso_logo munich` goes back to the OTPme logo.

### Running the Portal on a Host

A node has everything of its site and runs the portal as it is. A host
gets no keys or secrets of the site, so it cannot run the portal until you
make it an *SSO host*. Then it is synced the certificate and key of the
portal and the two secrets the portal signs its cookies and protects its
forms with.

The portal needs packages a plain host does not have, Flask and gunicorn
among them. Install OTPme on an SSO host with
`pip3 install 'otpme[ssohost]'` (see the README). Without them controld
logs `Failed to ensure daemon: httpd: No module named 'gunicorn'`.

On the host, set `SSO_SERVER` in `/etc/otpme/otpme.conf` and reload
controld. It then starts `otpme-httpd` on the host:

```
# /etc/otpme/otpme.conf
SSO_SERVER="True"
```

Here `host2` is the SSO host, as it is the backup host later. This test takes
it off the list again at the end, so it does not keep the secrets of the
portal in use:

```console
# Make host2 an SSO host, so it gets what the portal needs.
root@node1:~# otpme-site add_sso_host munich host2
Add SSO host 'host2' to site 'munich'?: y

# Bring the certificate, key and secrets to host2.
root@host2:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# Set SSO_SERVER="True" in this file.
root@host2:~# editor /etc/otpme/otpme.conf

# Read the config. The portal starts within a few seconds.
root@host2:~# otpme-controld reload

# Show that the portal runs on host2.
root@host2:~# pgrep -af otpme-httpd
736929 otpme-httpd
736932 gunicorn: master [otpme-httpd-https]
736933 gunicorn: master [otpme-httpd-http]
736936 gunicorn: worker [otpme-httpd-http]
...
737033 gunicorn: worker [otpme-httpd-https]
...

# Only for this test: set SSO_SERVER back to "False" in the file.
root@host2:~# editor /etc/otpme/otpme.conf

# Read the config. The portal stops.
root@host2:~# otpme-controld reload

# Take host2 off the list of SSO hosts.
root@node1:~# otpme-site remove_sso_host munich host2
Remove SSO host 'host2' from site 'munich'?: y
```

`otpme-tool sync` only queues the sync; hostd does it within a few
seconds. The portal on host2 has two listeners: `otpme-httpd-https` for the
portal and `otpme-httpd-http` for the CA certificates at `/certs`.

An SSO host is typically placed in the DMZ, so the nodes do not have to be
reachable from the internet. That is safe because an SSO host, like any
host, holds no token secrets: it cannot check a login itself. It hands
every login to `authd` on the nodes, and everything else the portal needs —
sessions, OpenID Connect, passkey and tiqr logins — to `ssod`. So the
firewall has to allow connections from the SSO host to the nodes on these
ports, besides the ports every host needs:

| Daemon  | Port |
|---------|------|
| `authd` | 2020 |
| `ssod`  | 2029 |

The SSO host connects to the addresses of the auth FQDN of the site (see
`otpme-site auth_fqdn`), or to the floating IP if none is set.

#### Several SSO Hosts Behind a Load Balancer

You can run the portal on several SSO hosts and put them behind an HTTP or
TCP load balancer. All of them get the same secrets, so a session cookie
made by one host is valid on all others, and the state of a login in
progress is kept by `ssod` on the nodes. No sticky sessions are needed.

With an HTTP load balancer, the portal sees the address of the load
balancer instead of the client. Add the load balancer's IP to
`reverse_proxy_ips`. The portal then takes the client address from the
`X-Forwarded-For` header, for its logs and its rate limits. It trusts that
header only from the addresses listed there. If a second proxy stands in
front of the load balancer, add its address as well.

The rate limits of the portal are counted on each host, so behind a load
balancer with several hosts a client gets as many tries as there are
hosts.

### Device Tokens

Many devices cannot do a login with OTP, for example a phone in the WLAN
or a mail app. For these, users can add *device tokens* in the portal: a
separate password for each device. If a device is lost, the user deletes
its token and the other devices keep working.

The portal adds a device token to a role, and the role decides what the
token may do. Here we use the role `wlan-user` from chapter 8, which is in
the access group `wlan`, so a device token in it gets WLAN access.

A role is offered for device tokens only when it has the config parameter
`device_token_suffix`. The portal builds the token name from the realm, the
site, the device name and the suffix: the device `iphone` becomes the token
`device-otpme.org-munich-iphone-wlan`.

```console
# Offer the role wlan-user for device tokens. Its token names end in -wlan.
dave@host1:~$ otpme-role config wlan-user device_token_suffix wlan
```

WLAN with PEAP/MSCHAPv2 needs MSCHAP on the token. It is off by default,
because MSCHAP keeps the NT hash of the password on the server:

```console
# Turn on MSCHAP for its device tokens.
dave@host1:~$ otpme-role config wlan-user device_token_mschap True
```

The portal shows the info text of the role, so users know what the role
is for. Only a text with a language is shown; the portal picks the one in
the language of the user. A text without a language is a note for
administrators and is never shown:

```console
# Set the English text the portal shows for the role.
dave@host1:~$ otpme-role info --language en wlan-user "A password for each device that uses the company WLAN."
Change info of role 'wlan-user'?: y

# Set the German text.
dave@host1:~$ otpme-role info --language de wlan-user "Ein Passwort pro Gerät für das Firmen-WLAN."
Change info of role 'wlan-user'?: y
```

Finally offer the role to the users. Set `device_token_roles` on the site for
all users, or on a unit or a single user. The value of the user counts first,
then its unit and the units above it, then the site:

```console
# Offer the role to all users of the site.
root@node1:~# otpme-site config munich device_token_roles wlan-user
```

Test it. If a device is lost, its token is deleted and the other devices keep
working:

```console
# In a browser, sign in to the portal as alice. In the settings, add a device token
# named iphone for the WLAN, and note its password.
# Show that the token alice/device-otpme.org-munich-iphone-wlan is in the role.
dave@host1:~$ otpme-role list_tokens wlan-user
alice/device-otpme.org-munich-iphone-wlan
alice/notebook-wlan

# Test the WLAN login with the password of the device.
root@node1:~# otpme-auth verify --socket alice <device_password> ap01
Accept

# Test the same as WLAN with PEAP/MSCHAP.
root@node1:~# otpme-tool radius test --mschap alice <device_password> ap01 <secret>
Sending MSCHAP radius request.
Radius request successful.

# In the portal, delete the device token, as after losing the device.
# Test the login again. This must fail.
root@node1:~# otpme-auth verify --socket alice <device_password> ap01
Reject

# The WLAN token of alice on the other device still works.
root@node1:~# otpme-auth verify --socket alice <password> ap01
Accept
```

The device token is a `password` token in the role `wlan-user`, and gets
the access group `wlan` through it. A deleted device token goes to the
trash, as long as `add_device_token_to_trash` is on (the default), see
below. `otpme-auth verify` ends with exit code 0 for `Reject` as well; the
answer is what it prints.

More config parameters of the role:

- `device_token_types` — `password` (the default) and/or `totp`. With
  both, the user chooses for each token.
- `max_device_tokens` — how many device tokens a user may have in this
  role.

### Tokens Users Manage Themselves

On the settings page of the portal users can manage their own login
tokens of five types: FIDO2 security keys, passkeys, authenticator apps
(TOTP), tiqr phones and push tokens. A token a user adds there gets the roles and
access groups of their SSO token, so it reaches the same applications.

Each type has three config parameters, on the site, a unit or a user:

| Type | May be used at all | Users manage their own | Limit per user |
|------|--------------------|------------------------|----------------|
| FIDO2 security key | `sso_allow_fido2` | `sso_allow_fido2_mgmt` | `sso_max_fido2_token` |
| Passkey | `sso_allow_passkeys` | `sso_allow_passkey_mgmt` | `sso_max_passkey_token` |
| Authenticator app | `sso_allow_totp` | `sso_allow_totp_mgmt` | `sso_max_totp_token` |
| tiqr phone | `sso_allow_tiqr` | `sso_allow_tiqr_mgmt` | `sso_max_tiqr_token` |
| Push token | `sso_allow_otp_push` | `sso_allow_otp_push_mgmt` | `sso_max_otp_push_token` |

- *May be used at all* covers signing in with the type and its card on the
  settings page. It is on by default; only an explicit `False` switches the
  type off.
- *Users manage their own* lets users list, add, enable, disable and
  delete their tokens of that type. It is off by default: which
  credentials users may add or remove on their own is your decision.
  Signing in with a token that exists is not affected.
- *Limit per user* is unset by default, which means no limit. Tokens an
  administrator adds are not counted against it.

```console
# Let users manage their own FIDO2 keys.
root@node1:~# otpme-site config munich sso_allow_fido2_mgmt True

# Let users manage their own passkeys.
root@node1:~# otpme-site config munich sso_allow_passkey_mgmt True

# Let users manage their own authenticator apps.
root@node1:~# otpme-site config munich sso_allow_totp_mgmt True

# Let users manage their own tiqr phones.
root@node1:~# otpme-site config munich sso_allow_tiqr_mgmt True

# Allow at most three FIDO2 keys per user.
root@node1:~# otpme-site config munich sso_max_fido2_token 3

# In the portal, sign in as alice and add an authenticator app in the settings.
# Show the tokens of alice. The new one is there.
dave@host1:~$ otpme-token show "alice/*"
 Token                                Type      Status   ...  Roles                Accessgroups  ...
 ...
 alice/totp-otpme.org-munich-pixel8  totp      Enabled  ...  management-sso-user  (SSO)         ...
                                                              (SSO_USER)           (nextcloud)
                                                                                   (sogo)

# In the portal, delete the authenticator app again.
# Show the trash. The token is there.
dave@host1:~$ otpme-trash show
 Trash_Id                     Object                                                   Deleted_By                        Deletion_Date
 ...
 <trash_id>                   token|otpme.org/munich/alice/totp-otpme.org-munich-pixel8  token:alice/sso-otpme.org-munich  26.11.2026 16:39:20

# Restore it. The app on the phone works again.
dave@host1:~$ otpme-trash restore <trash_id>
Restoring: token|otpme.org/munich/alice/totp-otpme.org-munich-pixel8
Adding token alice/totp-otpme.org-munich-pixel8 to role management-sso-user.
Restored 1 objects.
```

The portal names the token after the realm, the site and the device name
the user gave (here `pixel8`). It gets the roles of the SSO token, so it
reaches the same access groups, and the restore puts it back into them.

Some notes on the types:

- **FIDO2** keys are registered for a Relying Party ID, by default the
  realm name (`force_fido2_rp realm`). A browser hands out a credential
  only when the RP ID is the FQDN of the page or a domain above it, so this
  works only when the SSO FQDN is below the realm name, like
  `sso.munich.otpme.org` for the realm `otpme.org`. Only if it is not, set
  `force_fido2_rp` to `sso_fqdn`. The setting applies to keys registered
  from then on.

- **FIDO2 keys of a known maker:** A FIDO2 key carries an attestation
  certificate that says who made it. With `check_fido2_attestation_cert`
  on (site, unit, user or token), a key is only taken when that certificate
  is valid and was signed by a CA certificate of the site. Only the CA that
  signed the key counts, not a root above it. The check is made when a key
  is deployed; keys that are deployed stay as they are.

  For YubiKeys you need two roots for older keys and the intermediates for
  firmware 5.7.4 and later. Yubico has the intermediates in one file, and
  `add_fido2_ca_cert` adds every certificate in it. That file also holds
  the CAs of the other functions of a YubiKey (PIV, OpenPGP and more).
  Remove those again: each CA on the site is one it trusts to say that a
  key is a FIDO2 key.

  ```console
  # Download the first Yubico root for older keys.
  root@node1:~# wget https://developers.yubico.com/PKI/yubico-fido-ca-1.pem
  # Download the second one.
  root@node1:~# wget https://developers.yubico.com/PKI/yubico-fido-ca-2.pem
  # Download the intermediates for firmware 5.7.4 and later.
  root@node1:~# wget https://developers.yubico.com/PKI/yubico-intermediate.pem
  # Trust the first root.
  root@node1:~# otpme-site add_fido2_ca_cert munich yubico-fido-ca-1.pem
  Add FIDO2 CA certificate 'CN=Yubico U2F Root CA Serial 457200631' to site 'munich'?: y
  # Trust the second root.
  root@node1:~# otpme-site add_fido2_ca_cert munich yubico-fido-ca-2.pem
  Add FIDO2 CA certificate 'CN=Yubico FIDO Root CA Serial 450203556' to site 'munich'?: y
  # Trust the intermediates.
  root@node1:~# otpme-site add_fido2_ca_cert munich yubico-intermediate.pem
  CN=Yubico Attestation Intermediate A 1
  CN=Yubico Attestation Intermediate B 1
  CN=Yubico FIDO Attestation A 1
  ...
  CN=YubiHSM Attestation B2 1
  Add 15 FIDO2 CA certificates to site 'munich'?: y
  # Remove the CAs for other YubiKey functions, such as PIV and OpenPGP.
  root@node1:~# otpme-site list_fido2_ca_certs munich | grep -v -e FIDO -e U2F | while read subject; do otpme-site -f del_fido2_ca_cert munich "$subject"; done
  # Show the CAs that are left.
  root@node1:~# otpme-site list_fido2_ca_certs munich
  CN=Yubico U2F Root CA Serial 457200631
  CN=Yubico FIDO Root CA Serial 450203556
  CN=Yubico FIDO Attestation A 1
  CN=Yubico FIDO Attestation B 1
  CN=Yubico FIDO Attestation B2 1
  # Accept new FIDO2 keys only with a certificate of these CAs. Keys already set up stay.
  root@node1:~# otpme-site config munich check_fido2_attestation_cert True
  ```

  Without a CA for the maker of a key, that key is refused once the check
  is on.

- **Passkeys** are always registered for the SSO FQDN of the site.
- **tiqr** needs the tiqr app on the phone, and the phone has to trust the
  certificate of the portal — set the full chain, see *Certificate* above.
  The app shows the account under `tiqr_service_display_name` (default: the
  realm name) and with the logo of the site. The name must not contain
  spaces. With a space the tiqr app refuses every login.

  ```console
  # Set the name the tiqr app shows.
  root@node1:~# otpme-site config munich tiqr_service_display_name OTPme
  ```

  To add a phone, the user scans a QR code. The code works for 5 minutes
  (`tiqr_enrollment_expiry`). To sign in, the user scans a QR code and
  confirms on the phone. That code works for 3 minutes
  (`tiqr_challenge_expiry`).

  By default a user cannot choose tiqr for their SSO token. To offer it,
  and to offer it in the account recovery too, add tiqr to the token
  types of the recovery:

  ```console
  # Let users choose tiqr for their SSO token.
  root@node1:~# otpme-site config munich sso_allow_tiqr_deploy True
  # Offer tiqr in the account recovery too.
  root@node1:~# otpme-site config munich allow_sso_token_recovery fido2,totp,tiqr
  Warning, parameter already set. Override?: y
  ```

  If somebody may know the tiqr secret of the site, make a new one with
  `otpme-site tiqr_secret munich`. Phones that are set up keep working. A
  user who is signing in with tiqr at that moment has to start again.

  `tiqr_auth_scheme`, `tiqr_enroll_scheme` and `tiqr_ocra_suite` are for
  special setups, see `otpme(7)`. Normally you leave them as they are.

The login page shows the buttons *Security Key* and *Sign in with tiqr*.
If you do not use one of them, hide it with the site parameter
`sso_show_fido2_button` or `sso_show_tiqr_button`.

For users of other sites the TOTP, passkey, tiqr and push cards need trust
entries, see *Users of Other Sites* below.

When a user deletes a token on the settings page, it goes to the trash.
You can restore it with `otpme-trash`, and it works again: the key, phone
or app still holds what it needs. There is one parameter per type, on the
site, a unit or a user. All are on by default:

| Parameter | Token type |
|-----------|------------|
| `add_fido2_token_to_trash` | security keys |
| `add_passkey_to_trash` | passkeys |
| `add_totp_token_to_trash` | authenticator apps |
| `add_tiqr_token_to_trash` | tiqr phones |
| `add_otp_push_token_to_trash` | push tokens |
| `add_device_token_to_trash` | device tokens |

With `False` a token of that type is deleted right away, without the trash.

### Push Tokens: One-Time Passwords by Mail or SMS

A push token (`otp_push`) needs no app and no key. It has a password of its
own, the *push password*, and OTPme sends the user a one-time password (OTP).
The user logs in twice:

1. The first login is with the push password. It fails and has the OTP sent.
   It is not counted as a failed login.
2. The second login is with the push password and the OTP right behind it, as
   one word: `secret` and `123456` are `secret123456`.

Both are normal logins, so this works with every program that asks for a
password, also with a VPN client or a graphical login. It does not work with
MSCHAP and 802.1X. The SSO portal asks for the OTP on a page of its own.

The OTP is good for five minutes, for one login, and for the access group the
user logged in to. A token sends at most five OTPs within an hour
(`otp_push_max_per_hour`).

#### Set Up the Mail

A script on the nodes sends the OTP. The one OTPme ships sends it by mail, over
the SMTP relay of the site (`smtp_relay_server`, see the account recovery
above). It needs `curl` on every node:

```console
# Set the sender of the mail. Without it no mail is sent.
root@node1:~# otpme-site config munich push_token_mail_from noreply@example.org

# The script that sends the mail needs curl, on every node.
root@node1:~# apt install curl
```

#### Log In With a Push Token

```console
# Set the mail address of joe.
dave@host1:~$ otpme-user add_attribute joe mail=joe@example.org
Add attribute 'mail' to user 'joe'?: y

# Add the push token.
dave@host1:~$ otpme-token --type otp_push add joe/push
Adding token: push
Push password: <password>

# Test it: enter the push password, and joe gets a mail. No login takes this OTP.
dave@host1:~$ otpme-token test joe/push
Password: 
Calling push script to send OTP to user...
Token verified successful.

# Allow logins to the realm with this token.
dave@host1:~$ otpme-role add_token REALM_USER joe/push
Add token 'joe/push' to role 'REALM_USER'?: y
Adding token joe/push to role REALM_USER.

# Allow logins on host1 with this token.
dave@host1:~$ otpme-host add_token host1 joe/push
Add token 'joe/push' to host 'host1'?: y
Adding token joe/push to host host1.

# Leave the session of dave.
dave@host1:~$ exit

# Bring the changes to host1.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# Log in as joe with the push password. This fails, and joe gets a mail. Then press Ctrl+C.
root@host1:~# login joe
Login incorrect

# Log in again with the push password and the OTP behind it, as one word.
root@host1:~# login joe

# Leave the session of joe.
joe@host1:~$ exit

# Log in as the admin again.
root@host1:~# login dave
```

#### Where the OTP Goes

Each token has a *target*. Without one the OTP goes to the attribute `mail` of
the user:

| Type | Target | The OTP goes to |
|------|--------|-----------------|
| `mail` | `mail` | the mail address of the user |
| `mail` | `recovery_mail` | the recovery mail address of the user |
| `sms` | `mobile` | the mobile number of the user |
| both | `custom` | an address or number kept in the token |

```console
# Send it to another address.
dave@host1:~$ otpme-token --type otp_push push_target joe/push mail custom joe@example.com
Change push target of token 'joe/push'?: y

# Send it to the mail address of joe again.
dave@host1:~$ otpme-token --type otp_push push_target joe/push mail mail
Change push target of token 'joe/push'?: y
```

The OTP must go where the user can read it without this login. Set
`push_token_mail_attribute` or `push_token_phone_attribute` to send all OTPs to
one attribute of the user, for example `otpmeRecoveryMail`. Then there is no
target to choose, and an address in a token does not count.

For SMS, add `sms` to `push_token_types` and write a script that hands the OTP
to your SMS gateway. Set it with `default_otp_push_script`. What the script
gets is in `otpme-token(1)`, the access data of the gateway
(`push_token_api_*`) in `otpme(7)`.

#### Push Tokens in the Portal

Signing in to the portal with a push token is allowed by default
(`sso_allow_otp_push`). Everything else has to be switched on:

```console
# Let users choose a push token for their SSO token.
root@node1:~# otpme-site config munich sso_allow_otp_push_deploy True

# Offer it in the account recovery too.
root@node1:~# otpme-site config munich allow_sso_token_recovery fido2,totp,tiqr,otp_push
Warning, parameter already set. Override?: y

# Let users manage their own push tokens.
root@node1:~# otpme-site config munich sso_allow_otp_push_mgmt True

# Let users enter an address of their own.
root@node1:~# otpme-site config munich push_token_custom_address True

# Set the mail address of alice.
dave@host1:~$ otpme-user add_attribute alice mail=alice@example.org
Add attribute 'mail' to user 'alice'?: y

# In the portal, sign in as alice and add a push token in the settings.
# Show the tokens of alice. The new one is there.
dave@host1:~$ otpme-token show "alice/*"

# Sign in to the portal with the new token: first its push password, then the portal asks for the OTP.
```

The user gives the token a name, chooses where the OTP goes and sets the push
password, which the password policy has to accept. Then the portal sends an OTP
there, and the token is only set up when the user enters it. The deploy page
and the account recovery work the same way. A new address is confirmed like
this too, and OTPme sends a notice to the old mail address.

The portal only offers addresses the user has. An address of their own is off
by default (`push_token_custom_address`). For phone numbers the allowed
prefixes have to be set as well, for example `push_token_phone_prefixes +49`:
somebody could enter a number that costs a lot.

> **Note:** With `otp_push` in `allow_sso_token_recovery` and an OTP that goes
> to the recovery mail, the recovery link and the OTP are in the same mailbox.
> Whoever can read it can take over the account, as with every other token
> type.

### What Users May Do in the Portal

Some more functions of the portal are off by default and have to be
switched on with a config parameter on the site, a unit or a user. For
example:

```console
# Let users see their own sessions and end them.
root@node1:~# otpme-site config munich sso_allow_session_mgmt True

# Let users change their phone numbers on the profile page.
root@node1:~# otpme-site config munich sso_allow_profile_edit telephoneNumber,mobile

# In the portal, sign in as alice and set a mobile number on the profile page.
# The portal asks alice to authenticate again first.
# Show that the number is on the user.
dave@host1:~$ otpme-user show_ldif alice -a mobile
mobile: <number>
```

Do not let users change `mail` if an application identifies users by their mail
address.

Which token types a user may choose for a new SSO token, at the first
login and in the recovery, is decided by the `sso_allow_*_deploy`
parameters, see above. `sso_allow_totp_deploy False` leaves authenticator apps
for the SSO token to the administrator.

### Admin Access and Temporary Passwords

Sometimes the IT support has to work as a user for a while, for example to
set up a notebook. For that a token can get a temporary password: a second
password that works next to its own one for a while (one hour by default),
and is gone afterwards. The user does not have to tell anybody their own
password.

The admin access lets the user decide whether the support may do that. Name
the role of the support in `admin_access_role`:

```console
# Add a role for the IT support, and put the token of joe into it.
dave@host1:~$ otpme-role add it-support
Adding role: it-support
dave@host1:~$ otpme-role add_token it-support joe/login
Add token 'joe/login' to role 'it-support'?: y
Adding token joe/login to role it-support.

# Let this role set temporary passwords for the users who allow it.
root@node1:~# otpme-site config munich admin_access_role it-support
```

Now the settings page of the portal shows the card *Admin Access* to the
users of the site. When alice switches on *Allow admin access*, the portal
sets `allow_temp_passwords` on alice and gives the role `it-support` the ACL
`set_temp_password` on the tokens alice signs in with: the default token and
the SSO token. While it is on, the portal shows *Admin access enabled* at the
top. When alice switches it off, the ACL is taken away again, and a
temporary password that is still active is removed.

The admin can do the same on the command line:

```console
# Switch on the admin access for alice, as the toggle in the portal does.
dave@host1:~$ otpme-user enable_admin_access alice
The admin access role may then set temporary passwords for the user. Enable admin access for user 'alice'?: y
```

joe of the IT support then sets the temporary password. `--generate` makes
one up, `--duration` says how long it works:

```console
# Leave the session of dave.
dave@host1:~$ exit

# Log in as joe.
root@host1:~# login joe

# Give the token of alice a temporary password for 8 hours.
joe@host1:~$ otpme-token temp_password --generate --duration 8h alice/login
Set temporary password of token 'alice/login'?: y
New password: <password>
Token temp password set: alice/login (Duration: 8h, Auth token: joe/login)

# joe can now log in as alice with this password, e.g. on the new notebook.
# Take the temporary password away when the work is done.
joe@host1:~$ otpme-token temp_password --remove alice/login
Remove temporary password of token 'alice/login'?: y

# Leave the session of joe.
joe@host1:~$ exit

# Log in as the admin again.
root@host1:~# login dave

# Switch the admin access for alice off again.
dave@host1:~$ otpme-user disable_admin_access alice
This also removes any active temporary password. Disable admin access for user 'alice'?: y
```

Without the admin access, an admin can allow temporary passwords by hand:
`allow_temp_passwords` on the site, a unit, a user or a token, and the ACL
`set_temp_password` for whoever sets them. The base ACL group `USERADMIN`
has it, `USERMANAGER` does not. A user of another site gets the admin access
at the portal of this site only when their home site lists this site in
`admin_access_trusts`, see *Users of Other Sites*. See `otpme-user(1)` and
`otpme-token(1)`.

### Asking for a New Authentication

Before a user adds a new way to sign in, the portal asks them to
authenticate again. So an unlocked browser is not enough to take over the
account. Each case has its own config parameter on the site, a unit or a
user. All of them are on by default:

| Parameter | The portal asks before the user |
|-----------|---------------------------------|
| `deploy_login_token_reauth` | deploys the SSO token again |
| `deploy_fido2_token_reauth` | adds a security key |
| `deploy_passkey_reauth` | adds a passkey |
| `deploy_tiqr_token_reauth` | adds a tiqr phone |
| `deploy_totp_token_reauth` | adds an authenticator app |
| `deploy_otp_push_token_reauth` | adds a push token, or changes its address or password |
| `deploy_device_token_reauth` | adds a device token |
| `sso_profile_edit_reauth` | changes an attribute or the photo on the profile page |

The portal does not ask in two cases:

- The user signs in with a password token that has `enable_sso_deploy`,
  and replaces it with a new token. Asking again would only ask for the
  same password.
- The user sets up a new SSO token with the link in the recovery mail.
  They cannot sign in at that point, so the link is the proof.

`deploy_device_token_reauth False` stops asking before a device token is added.

`sso_reauth_timeout` says how long the new authentication holds. It also
counts for changing the recovery mail. The default is 120 seconds and the
lowest value is 60. Time units like `5m` work.

### Users of Other Sites

A user can sign in at the portal of another site of the realm. The portal
of `munich` then works with a user whose home site is `berlin`. What the
portal may do for such a user is decided by *trust lists* on the sites.
Without an entry a user of another site gets nothing there. Users of the
own site need no entry.

| Parameter | Set on | Allows |
|-----------|--------|--------|
| `device_token_roles_trusts` | portal site | device tokens in roles of the portal site |
| `sso_token_deploy_trusts` | portal site | a new SSO token in roles or access groups of the portal site |
| `sso_allow_passkeys_trusts` | both sites | passkeys of users of other sites |
| `sso_allow_totp_trusts` | both sites | authenticator apps of users of other sites |
| `sso_allow_tiqr_trusts` | both sites | tiqr phones of users of other sites |
| `sso_allow_otp_push_trusts` | both sites | setting up and managing push tokens of users of other sites |
| `admin_access_trusts` | home site | the admin access (temporary password) at the portal of another site |

The first two are set on the portal site and have two kinds of entries:

- the bare site, e.g. `berlin`: the users of `berlin` may get roles
  (or access groups) of this site at all;
- one entry for each role or access group, e.g. `berlin:wlan-user`. In
  front of the colon is the home site of the users, after it a role of the
  portal site — the site the parameter is set on. So `berlin:wlan-user` on
  `munich` means "users of `berlin` may get `munich`'s role `wlan-user`".
  For `sso_token_deploy_trusts` the type is part of the entry:
  `berlin:role/SSO_USER` or `berlin:accessgroup/nextcloud`.

Both are needed. On `munich`, users of `berlin` get device tokens in the
role `wlan-user`, and new SSO tokens in the role `SSO_USER`:

```console
# On munich, let users of berlin get device tokens in the role wlan-user.
root@node1:~# otpme-site config munich device_token_roles_trusts berlin,berlin:wlan-user

# Let new SSO tokens of users of berlin go into the role SSO_USER of munich.
root@node1:~# otpme-site config munich sso_token_deploy_trusts berlin,berlin:role/SSO_USER
```

The bare site entry is the general permission. Without it no role entry of
that site counts. So to suspend a site for a while, remove only the bare
entry, for example with `device_token_roles_trusts berlin:wlan-user`. The role
entries stay and count again as soon as you put it back.

For `sso_token_deploy_trusts` a suspended site means: the recovery still
creates the new SSO token, but it gets into no role or access group of
`munich`, so the user cannot sign in with it. The portal logs a warning.

The passkey, TOTP, tiqr and push lists have to be set on both sites, because each
side protects something of its own. The portal site protects its backend
and access groups: a token added there gives the user a new way in. The
home site protects the secrets of its users: they are shown by the portal
site, so whoever controls that site could capture them. On the portal site
the list names the home sites of the users, on the home site the portal
sites:

```console
# On the portal site, allow authenticator apps of users of berlin.
root@node1:~# otpme-site config munich sso_allow_totp_trusts berlin

# On their home site, allow the same for the portal of munich.
root@berlin-node1:~# otpme-site config berlin sso_allow_totp_trusts munich
```

`admin_access_trusts` is set on the home site of the users and names the
portal sites where their admin access may be shown and changed:

```console
# On the home site, allow the admin access of its users at the portal of munich.
root@berlin-node1:~# otpme-site config berlin admin_access_trusts munich
```

The section "SSO Portal" in `otpme(7)` lists all parameters of the portal,
and the section "SSO Configuration" in `otpme-site(1)` the commands.

## 30. Trash

The goal of this chapter: bring a deleted user back, and remove an entry from
the trash for good.

OTPme includes a trash that keeps deleted objects. Every object deleted via
a tree command (e.g. `otpme-user del`) is moved to the trash instead of
being permanently removed. One deletion makes one entry, with every object it
took along, e.g. a user and its tokens:

```console
# Add a test user.
dave@host1:~$ otpme-user add testuser
Adding user: testuser
Setting group: munich
Searching free ID for attribute: uidNumber (range s:70000-80000)
Using uidNumber: 70008
Adding token: login
Token secret: <token_secret>
Token PIN: <pin>
Adding token testuser/login to role REALM_USER.

# Delete the user. The user and its token go to the trash.
dave@host1:~$ otpme-user del testuser
User has tokens: login
Please type 'testuser' to delete object: testuser
Removing token testuser/login from role REALM_USER.

# Show the trash, with the trash ID and the OID of each object.
dave@host1:~$ otpme-trash show
 Trash_Id     Object                                   Deleted_By        Deletion_Date
 ...
 <trash_id>   token|otpme.org/munich/testuser/login    token:dave/login  27.11.2026 00:42:59
              user|otpme.org/munich/users/testuser     token:dave/login  27.11.2026 00:42:59

# Show the data of the user before you restore it. Use the OID from the list.
dave@host1:~$ otpme-trash dump <trash_id> "<object_oid>"
{'ACLS': ['role:<uuid>:+@<uuid>',
...

# Restore the user and its token. The entry leaves the trash.
dave@host1:~$ otpme-trash restore <trash_id>
Restoring: user|otpme.org/munich/users/testuser
Restoring: token|otpme.org/munich/testuser/login
Adding token testuser/login to role REALM_USER.
Restored 2 objects.

# Show that the user is back.
dave@host1:~$ otpme-user show testuser$
 Username  Unit   Group   Status   Authscript                  Admin_Access  Policies           Inherit   Description
----------------------------------------------------------------------------------------------------------------------
 testuser  users  munich  Enabled  scripts/auth_script.sh (d)  Disabled      auth_on_action     Disabled
                                                                             default_units
                                                                             password_strength
                                                                             token_acls
Total 1 user(s).

# Delete the user again. This makes a new entry.
dave@host1:~$ otpme-user del testuser

# Show the trash, to get the new trash ID.
dave@host1:~$ otpme-trash show

# Remove this one entry for good.
dave@host1:~$ otpme-trash del <trash_id>
The entry holds: token|otpme.org/munich/testuser/login, user|otpme.org/munich/users/testuser. It cannot be restored afterwards. Remove trash entry '<trash_id>' for good?: y
Removed trash entry: <trash_id>

# Show that the entry is gone.
dave@host1:~$ otpme-trash show
```

`del` names what the entry holds and asks first. With `n` the entry stays
(`Command aborted`); `-f` (`otpme-trash -f del <trash_id>`) removes it
without asking.

`dump` prints the whole config of the object as it was deleted, as a
Python dict. The `$` in `testuser$` makes the name a regular expression that
ends there, so `show` finds testuser and not testuser2.

`otpme-trash show` lists the 10 newest entries and then says
`Size limit exceeded. Listed 10 entries out of 11.` `-z` lists more, e.g.
`otpme-trash show -z 100`.

Nothing leaves the trash by itself. It grows until you remove entries.

`restore --keep` keeps the entry in the trash. `restore --objects <oid1,oid2>`
restores only these objects, and the entry stays.

`otpme-trash empty` removes **every** entry for good. For an admin this means
the entries of all users, so you cannot restore any of them afterwards. It
says how many entries that are and asks first, for an admin:

```
This removes all <count> entries of the trash, those of every user, for good. Nothing can be restored afterwards. Empty the trash?: 
```

A user who is no admin sees and handles only the entries of what their own
token deleted. `empty` and `del` then remove only those. That is allowed by
default. To keep normal users from removing their entries for good, switch off
`allow_non_admin_trash_empty`. It covers `empty` and `del`; restoring still
works. It is read from the token, then its user, its unit and its site, so it
can also be switched off for one unit or one user only:

```console
# Do not let users who are no admin empty the trash.
root@node1:~# otpme-site config munich allow_non_admin_trash_empty False

# Let the users of the unit management/users empty their own entries all the same.
dave@host1:~$ otpme-unit config management/users allow_non_admin_trash_empty True
```

A user who may not then gets `You need to be admin to run this command.` for
`empty` and for `del`.

## 31. Backup and Restore

The goal of this chapter: back up all objects, bring back a single changed
object, and know what a full rebuild needs.

OTPme includes a backup tool that exports all OTPme objects (excluding trash)
to a given directory. It holds the objects of OTPme, not the data of shares and
not the index. For share data, see the next chapter.

```console
# Write all objects of this node into a new directory with the date as its name.
root@node1:~# otpme-tool backup -d /var/backups/otpme
...
Backing up: aclgroup|otpme.org/munich/aclgroups/management-acls
Backing up: aclgroup|otpme.org/munich/aclgroups/management-helpdesk-acls
Backing up: data_revision|otpme.org/munich
Backed up 281 object(s), 0 failed.

# Save /etc/otpme too. It holds the master key, without which a backup cannot be read.
# umask 077 makes the archive readable by root alone.
root@node1:~# (umask 077; tar czf /root/otpme-etc.tar.gz /etc/otpme)
tar: Removing leading `/' from member names

# Show the backups. Each directory is one snapshot.
root@node1:~# ls /var/backups/otpme
2026-11-27_00:43:27

# Find the backup file of user4.
root@node1:~# ls /var/backups/otpme/<snapshot>/user | grep user4
otpme.org+user4.json
```

A snapshot has one directory per object type and one JSON file per object.
The file of a user is named after the realm and the user.

> **Warning:** `/etc/otpme` holds the master key (`otpme.key`). Keep this copy
> apart from the backups and protect it. Whoever has both can read all objects.
> Without `umask 077`, `tar` makes the archive readable by every user.

The object configs stay encrypted in the backup, as they are on disk, with
the master key of the node that wrote it. Each node has a master key of its
own, so only that node can read the backup.

To restore a single object, give its backup file:

```console
# Change user4.
dave@host1:~$ otpme-user description user4 "Changed by mistake"
Change description of user 'user4'?: y

# Restore the user from its backup file. OTPme asks before it writes over the object.
# This runs on the master node, from a backup of that node: each node has its own master key.
root@node1:~# otpme-tool restore -f /var/backups/otpme/<snapshot>/user/<file>.json
Restoring: user|otpme.org/munich/management/users/user4
Object exists. Overwrite?: y

# Show that the old description is back.
dave@host1:~$ otpme-user show user4$
 Username  Unit              Group       Status   Authscript                  Admin_Access  Policies           Inherit   Description
--------------------------------------------------------------------------------------------------------------------------------------
 user4     management/users  management  Enabled  scripts/auth_script.sh (d)  Disabled      auth_on_action     Disabled  Helpdesk
                                                                                            default_units
...
```

`restore -f` runs through the management daemon on the master node. On
another node it says `Please connect to master node.`, and a backup file of
another node ends in `Failed to decrypt object config`.

To clean up old backups:

```console
# Show which backups are older than 30 days. --dry-run removes nothing.
root@node1:~# otpme-tool backup -d /var/backups/otpme --remove-older-than 30d --dry-run
No backup in /var/backups/otpme is older than 30d.
```

It names each snapshot it would remove (`Would remove: <path>`); without
`--dry-run` it removes them (`Removed: <path>`). With `--remove-older-than` it writes no new
backup. Only directories named like a snapshot count, other files in the
directory stay as they are.

**Disaster recovery, do not run this now:** On a new node, first put
`/etc/otpme` back. With the OTPme daemons stopped, run
`otpme-tool restore -d /var/backups/otpme/<snapshot>`. This restores all
objects, also those of other sites, and builds the index again.

## 32. Integrated Deduplication Backup Service

The goal of this chapter: `host2` takes the backups, `testshare` is backed up,
a file comes back, and joe can mount old states as a share of their own.

OTPme includes a built-in deduplication backup service. The backup server is a
host. A node can be one as well, but should not. There are two backup modes:

- **pack** — backup data (chunks) is written to pack files of approximately 512 MB each. File and directory metadata is stored in an SQLite database. This is the default for nodes and more space-efficient.
- **tree** — in addition to pack files, the full directory tree including files is stored on the backup server. This allows mounting the backup repository from any host (e.g. via a restore share). This is the default for shares.

### Backup Server Configuration

Here `host2`, which joined in chapter 19, is the backup server. A backup
host needs the packages of `backupd`: install OTPme there with
`pip3 install 'otpme[backuphost]'` (see the README). Add the following
settings to `/etc/otpme/otpme.conf` on `host2`:

```
# Enable the backup service on this host.
BACKUP_SERVER="True"
# Root directory for all backup repositories.
BACKUP_DIR="/var/backups"
# Allow new repositories from these client certificate CNs (comma-separated, or False).
ALLOW_NEW_BACKUP_REPOS="node1.munich.otpme.org,node2.munich.otpme.org"
```

```console
# Let host2 accept backups, with the settings above.
root@host2:~# editor /etc/otpme/otpme.conf

# Let controld read the file. It starts backupd.
root@host2:~# otpme-controld reload

# Show that backupd runs and listens on port 2028.
root@host2:~# pgrep -af otpme-backupd
12345 otpme-backupd
12347 otpme-backupd ListenSSL: tcp://[::]:2028
```

`otpme-controld restart backupd` does not do it: controld reads
`BACKUP_SERVER` when it loads its config, so before the reload backupd is no
daemon it runs. It says nothing then and logs
`Not reloading child daemon that is not running: backupd`.

A restore share (see below) is mounted on the backup host as the user who
mounts it, so the backup host has to know every user of the site, not only
those who may log in there. Turn off `sync_by_login_token` for it; who may
log in stays as it is:

```console
# Let host2 get every user of the site.
root@node1:~# otpme-host disable_sync_by_login_token host2
Disable sync by login token for host 'host2'?: y
```

Without it a mount fails on the backup host with
`Failed to resolve mount user: Unknown user: joe`.

### Backup Configuration Parameters

On the master node, all backup settings are managed via config parameters.
They can be set on sites, units, nodes, and shares (unless noted otherwise):

| Parameter | Description |
|---|---|
| `backup_enabled` | Enable or disable backups (`True`/`False`) |
| `backup_interval` | Backup interval (e.g. `1D`, defaults to 24h) |
| `backup_key` | AES backup key (64-character hex string; auto-generated if not set) |
| `backup_repo_password` | Repository password |
| `backup_script` | OTPme backup script (e.g. `scripts/backup_script.sh`) |
| `backup_server` | Backup host name (e.g. `host2`) |
| `backup_host_fp` | SHA256 fingerprint of the backup server certificate; without it no backup runs |
| `backup_time` | Time window for starting backups (e.g. `22:00-05:00`) |
| `backup_excludes` | Directories/files to exclude (nodes and shares only) |
| `backup_includes` | Directories/files to include (nodes and shares only) |
| `backup_exclude_special` | Exclude special files such as device files |
| `backup_mode` | `pack` or `tree` (nodes and shares only) |

```console
# Keep the backups on host2.
root@node1:~# otpme-site config munich backup_server host2

# Set the password of the backup repositories.
root@node1:~# otpme-site config munich backup_repo_password "<password>"

# Let OTPme make the key the backups are encrypted with.
root@node1:~# otpme-site config munich backup_key

# Let backups start only at night.
root@node1:~# otpme-site config munich backup_time "22:00-05:00"

# Back up once a day.
root@node1:~# otpme-site config munich backup_interval 1D

# Turn on backups for all nodes and shares.
root@node1:~# otpme-site config munich backup_enabled True
```

None of these print anything. `backup_enabled True` on the site backs up
every node and every share each night, a node with its whole system. To back
up some shares only, leave it off on the site and turn it on per share:

```console
# Back up testshare and testcrypt only.
root@node1:~# otpme-share config testshare backup_enabled True
root@node1:~# otpme-share config testcrypt backup_enabled True
```

> **Warning:** Without `backup_key` the backups cannot be read. Keep a copy of
> it in a safe place, apart from the backups. `otpme-site show_config munich`
> shows it.

Every host of the realm has a certificate of the site CA, so TLS alone would
take any of them for the backup server. That is why a backup only talks to a
server whose certificate has the fingerprint in `backup_host_fp`. Without it,
no backup, restore or listing runs. With a wrong one, it fails before the
repository password is sent. `get_server_fp` shows the fingerprint. The server
first has to prove its host key, so the fingerprint is the one of the `host2`
the realm knows. Compare it with the one on `host2` itself before you set it:

```console
# Show the fingerprint of the certificate of host2.
root@node1:~# otpme-backup get_server_fp share:testshare
740cd2177e32bf380939845c4544e610a282e9aac5f9cc319581e9c7f8d3c51b

# Compare it with the certificate on host2 itself.
root@host2:~# openssl x509 -in /etc/otpme/ssl/cert.pem -noout -fingerprint -sha256
sha256 Fingerprint=74:0C:D2:17:7E:32:BF:38:09:39:84:5C:45:44:E6:10:A2:82:E9:AA:C5:F9:CC:31:95:81:E9:C7:F8:D3:C5:1B

# Let only host2 with that certificate take the backups.
root@node1:~# otpme-site config munich backup_host_fp <fingerprint>
```

`get_server_fp` prints 64 hex characters; `backup_host_fp` also takes the form
openssl prints, with colons and in upper case. A host backs itself up with
`BACKUP_HOST_FP` in its `otpme.conf` instead, see `otpme.conf(5)`.

`otpme-node config -a node1 backup_excludes some/dir` adds a directory to the
excludes of a node. The retention is set with the files `.daily`, `.weekly` and
`.monthly` in the repository, see `otpme-backup(1)`.

### Running Backups and Restoring

You can test a backup in dry-run mode before running it for real:

```console
# Show what would be backed up.
root@node1:~# otpme-backup start --dry-run share:testshare
dir	.
file	file1

# Back up the share now.
root@node1:~# otpme-backup start share:testshare

# List the snapshots.
root@node1:~# otpme-backup list share:testshare
NAME                 FILES  INODES  DATA  STORED  START                END                  DURATION  STATUS
-------------------------------------------------------------------------------------------------------------
2026-11-27T00-46-02      1       2   0 B     0 B  2026-11-27 00:46:02  2026-11-27 00:46:02  0s        ok
-------------------------------------------------------------------------------------------------------------
TOTAL                    1       2   0 B     0 B

1 snapshot(s)

# Show what a snapshot holds.
root@node1:~# otpme-backup ls share:testshare <snapshot>
drwxrws---     0:70002          0 2026-11-26 23:59  .
-rw-rw---- 70003:70002          0 2026-11-26 23:59  file1

# Make a directory for the restore.
root@node1:~# mkdir -p /tmp/restore

# Restore file1 from the snapshot.
root@node1:~# otpme-backup restore --snapshot <snapshot> --path file1 --destination /tmp/restore share:testshare

# Show the restored file.
root@node1:~# ls -l /tmp/restore
-rw-rw---- 1 joe management 0 26. Nov 23:59 file1

# Remove the test directory.
root@node1:~# rm -r /tmp/restore

# Show what a backup of the whole node would hold.
root@node1:~# otpme-backup start --dry-run node:node1
```

`otpme-backup start` prints nothing; `list` shows what it made. A dry run
lists each entry with its type and writes nothing, also before the first
backup. A restored file goes into the destination directory with its owner,
group and mode. The dry run of the node lists its whole system, without what
`backup_excludes` leaves out. With `backup_enabled` off for the node it says
`Backups disabled for object: node:node1` instead.

### Restore Shares

When a share has been backed up in tree mode, you can create a restore
share that allows mounting the backup repository on any host — including
for encrypted shares:

```console
# Add a restore share for the backups of testshare.
dave@host1:~$ otpme-share add --restore testshare testshare-restore
Adding share: testshare-restore

# Let the users of testshare mount it.
dave@host1:~$ otpme-share add_role testshare-restore testshare-users
Add role 'testshare-users' to share 'testshare-restore'?: y
Adding role to share 'testshare-restore'.

# Back up the encrypted share testcrypt as well.
root@node1:~# otpme-backup start share:testcrypt

# Its restore share needs a token of testcrypt: the share key of that token opens the snapshots.
dave@host1:~$ otpme-share add --restore testcrypt --restore-token joe/login testcrypt-restore
Adding share: testcrypt-restore
Adding token joe/login to share testcrypt-restore.

# Leave the session of dave.
dave@host1:~$ exit

# Bring the changes to host1.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# Log in as joe. This mounts the restore shares, which can take a few seconds.
root@host1:~# login joe

# Show the backups in the restore share. Each snapshot is a directory.
joe@host1:~$ ls /otpme/joe/otpme.org/munich/testshare-restore
2026-11-27T00-46-02

# Show the file in a snapshot.
joe@host1:~$ ls -l /otpme/joe/otpme.org/munich/testshare-restore/<snapshot>/
-rw-rw---- 1 joe  management    0 26. Nov 23:59 file1

# Show the file in a snapshot of testcrypt. It is decrypted with the share key of joe.
joe@host1:~$ ls -l /otpme/joe/otpme.org/munich/testcrypt-restore/<snapshot>/
-rw-r----- 1 joe  management    7 27. Nov 00:14 file1

# Leave the session of joe.
joe@host1:~$ exit

# Log in as the admin again.
root@host1:~# login dave
```

## 33. Configuration Jobs

The goal of this chapter: dave installs a package on `host1` with a signed job,
sees failed and refused jobs, and cleans them up.

With `otpme-deploy` you send jobs to your hosts, for example to install a
package or restart a service. Every job is signed by the user who makes it.
Here that is the admin with the YubiKey (see *Site Admin with a YubiKey* in
chapter 7). A job only runs if both of these say yes:

- The nodes: this user may send jobs to this host (config parameter
  `allow_confd_jobs`).
- The host: it trusts this user or role for this type of job. Such a user
  or role is called a *signer*.

Most job types give full control over the host. Only allow users you would
also give root.

### Setup

Add a role for the admins who send jobs, put the admin in it, and allow the
role to send jobs to the hosts of the unit `hosts`:

```console
# Add a role for the admins who send jobs.
dave@host1:~$ otpme-role add host-admins
Adding role: host-admins

# Put the token of dave into the role.
dave@host1:~$ otpme-role add_token host-admins dave/login
Add token 'dave/login' to role 'host-admins'?: y
Adding token dave/login to role host-admins.

# Let the role send jobs to the hosts of the unit hosts.
dave@host1:~$ otpme-unit config hosts allow_confd_jobs 'role|otpme.org/munich/host-admins'
```

On each host, as root, get the new role and trust it for the job type
`signer_mgmt`. This is the only step you must do on the host. All other
signers can then be added with a job:

```console
# Leave the session of dave.
dave@host1:~$ exit

# Bring the role to host1.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# Let host1 trust the role for jobs that change signers.
root@host1:~# otpme-tool add_signer --signer-type signer_mgmt 'role|otpme.org/munich/host-admins'

# Show the signers of host1.
root@host1:~# otpme-tool show_signer
 Uuid (*Pinned)  Status   Type          Verify Opts  Throwaway Key  User/Role                                 Signers                         Tags
------------------------------------------------------------------------------------------------------------------------------------------------
 <uuid>*         Enabled  agent_script  yes          no             user|otpme.org/munich/users/dave          user|otpme.org/munich/users/dave
 <uuid>*         Enabled  signer_mgmt   yes          no             role|otpme.org/munich/roles/host-admins   user|otpme.org/munich/users/dave
 <uuid>*         Enabled  token         yes          no             user|otpme.org/munich/users/dave          user|otpme.org/munich/users/dave
```

`add_signer` prints nothing. The new signer is the role; the column
*Signers* names who signed that entry, here dave. The other two lines are the
signers for agent scripts and tokens from chapter 24.

Log in as the admin and tell `host1` to trust the role for package jobs. With
`--unit hosts` a job goes to all hosts of the unit. Each of them needs the
signer first, or it refuses the job:

```console
# Log in as the admin again.
root@host1:~# login dave

# Send a job: host1 should also trust the role for package jobs.
dave@host1:~$ otpme-deploy add --on-demand --host host1 --arg type=sw_mgmt --arg 'signer=role|otpme.org/munich/host-admins' signer_mgmt add_signer
Sign the following data?
{'sign_data': '<hash>',
 'sign_id': '<id>',
 'sign_obj': '<uuid>',
 'sign_ref': '<uuid>',
 'signer_uuid': 'user|otpme.org/munich/users/dave',
 'tags': ['action:add_signer',
          'arg:signer=role|otpme.org/munich/host-admins',
          'arg:type=sw_mgmt',
          'job_type:signer_mgmt',
          'target:host1',
          'targets:1'],
 'uuid': '<uuid>'}
[y/n] y
Added job <job_uuid> (signer_mgmt add_signer) for: host1
Told all 1 host(s) to look now.

# List the jobs, to get the job UUID.
dave@host1:~$ otpme-deploy list
<job_uuid> 2026-11-27 00:49 signer_mgmt add_signer signer=role|otpme.org/munich/host-admins type=sw_mgmt 1 host(s) dave/login (0 ok, 0 failed, 1 pending)

# Watch the result come in.
dave@host1:~$ otpme-deploy results --watch <job_uuid>
### host|otpme.org/host1 signer_mgmt add_signer signer=role|otpme.org/munich/host-admins type=sw_mgmt ok (exit 0) 2026-11-27 00:49 job <job_uuid>
added signer: sw_mgmt role|otpme.org/munich/host-admins
1 ok, 0 failed, 0 refused, 0 pending
```

The tags in what you sign say what the job does and for which hosts, so you
see it before your key signs it. `results --watch` ends when every host has
answered.

### Sending a Job

Install a package. Hosts look for new jobs once a minute, `--on-demand`
tells them to look now:

```console
# Install htop on host1.
dave@host1:~$ otpme-deploy add --on-demand --host host1 --arg packages=htop sw_mgmt install
Sign the following data?
...
[y/n] y
Added job <job_uuid> (sw_mgmt install) for: host1
Told all 1 host(s) to look now.

# List the jobs, to get the job UUID.
dave@host1:~$ otpme-deploy list
...
<job_uuid> 2026-11-27 00:49 sw_mgmt install packages=htop 1 host(s) dave/login (0 ok, 0 failed, 1 pending)

# Watch the result come in.
dave@host1:~$ otpme-deploy results --watch <job_uuid>
### host|otpme.org/host1 sw_mgmt install packages=htop ok (exit 0) 2026-11-27 00:49 job <job_uuid>
Reading package lists...
...
The following NEW packages will be installed:
  htop
...
Setting up htop (3.2.2-2) ...
1 ok, 0 failed, 0 refused, 0 pending

# Show that htop is installed.
dave@host1:~$ command -v htop
/usr/bin/htop
```

The result holds what the job printed on the host, here the output of apt.

A job that failed, was refused or still waits for a host is kept until you
say you have seen it. If a host has no signer for a job type, it refuses the
job. The job is not lost: add the signer and the host runs it. To take a job
back, cancel it. Hosts that did not run it yet will not run it:

```console
# Send a job that must fail: this package does not exist.
dave@host1:~$ otpme-deploy add --on-demand --host host1 --arg packages=no-such-package sw_mgmt install

# The result says why.
dave@host1:~$ otpme-deploy results --watch <job_uuid>
...
E: Unable to locate package no-such-package
0 ok, 1 failed, 0 refused, 0 pending

# List the jobs that failed. A failed job is kept until you say you have seen it, also after conf_job_max_age.
dave@host1:~$ otpme-deploy list --failed
<job_uuid> 2026-11-27 00:50 sw_mgmt install packages=no-such-package 1 host(s) dave/login (0 ok, 1 failed, 0 pending)

# Say that you have seen it.
dave@host1:~$ otpme-deploy ack <job_uuid>
Job acknowledged: <job_uuid>

# Send a job to host2. It has no signer for packages, so it refuses the job.
dave@host1:~$ otpme-deploy add --on-demand --host host2 --arg packages=htop sw_mgmt install

# Show the job, once host2 has answered. The state of host2 is refused.
dave@host1:~$ otpme-deploy show <job_uuid>
uuid: <job_uuid>
type: sw_mgmt
action: install
args: packages=htop
created: 2026-11-27 00:50
expiry: 2026-12-27 00:50
signer: user|otpme.org/dave
token: dave/login
ok: -
failed: -
refused: host|otpme.org/host2
pending: -

# Take the job back. A refused job would otherwise run as soon as the signer is there.
dave@host1:~$ otpme-deploy cancel <job_uuid>
Job cancelled: <job_uuid>

# Show that the job is cancelled.
dave@host1:~$ otpme-deploy list
...
<job_uuid> 2026-11-27 00:50 sw_mgmt install packages=htop 1 host(s) dave/login (cancelled, 0 ok, 0 failed, 1 refused)
```

After `ack` the failed job is still in `list --failed`, now with `acked`
(and in cyan instead of red): you have seen it, and it may go once it is
older than `conf_job_max_age`, see `otpme-deploy(1)`.

### Job Types

Each job type needs its own signer:

| Job type | What it does |
|----------|--------------|
| `sw_mgmt` | install, remove and upgrade packages |
| `repo_mgmt` | add and remove apt repositories |
| `service_mgmt` | start, stop, restart, enable and disable services |
| `file_mgmt` | write and remove files |
| `host_mgmt` | reboot and shut down the host |
| `signer_mgmt` | change which signers the host trusts |
| `remote_access` | a shell on the host, see chapter 35 |

For example, to restart a service:

```console
# Let host1 trust the role for service jobs.
dave@host1:~$ otpme-deploy add --on-demand --host host1 --arg type=service_mgmt --arg 'signer=role|otpme.org/munich/host-admins' signer_mgmt add_signer

# Restart the cron service on host1.
dave@host1:~$ otpme-deploy add --on-demand --host host1 --arg unit=cron.service service_mgmt restart
Sign the following data?
...
[y/n] y
Added job <job_uuid> (service_mgmt restart) for: host1
Told all 1 host(s) to look now.

# List the jobs, to get the job UUID.
dave@host1:~$ otpme-deploy list
...
<job_uuid> 2026-11-27 00:51 service_mgmt restart unit=cron.service 1 host(s) dave/login (0 ok, 0 failed, 1 pending)

# Watch the result come in.
dave@host1:~$ otpme-deploy results --watch <job_uuid>
### host|otpme.org/host1 service_mgmt restart unit=cron.service ok (exit 0) 2026-11-27 00:51 job <job_uuid>
1 ok, 0 failed, 0 refused, 0 pending
```

### Hosts of Another Site

For a host of another site, give the site with `-s`, for the job and for
every command about it, for example `otpme-deploy list -s berlin`.

All job types and their arguments are in `otpme-deploy(1)`.

## 34. Password Manager

The goal of this chapter: joe keeps server passwords encrypted in OTPme, dave
joins as a new member, and `host1` can read the passwords offline.

`otpme-pass` keeps passwords in OTPme, for example the iDRAC and root
passwords of a server. A password object holds one or more entries. So the
object `server1` can hold the entries `idrac` and `root`.

The entries are encrypted on your host. The nodes store them, but cannot
read them. So the commands that read or change entries only work on a host,
not on a node.

To read a password a user needs two things:

- The ACL to read it.
- A key for this password. Only users with their own keys can get one (see
  `gen_keys` in chapter 23).

### Setup

Add a role for the users of the passwords and put joe in it. As in chapter 15,
add your own ACL group with the base group `PASSUSER` as a member, and give it
to the role. The members of the role get the keys of the passwords in this
unit:

```console
# Add a role for the users of the passwords.
dave@host1:~$ otpme-role add pass-users
Adding role: pass-users

# Add the token of joe to the role.
dave@host1:~$ otpme-role add_token pass-users joe/login
Add token 'joe/login' to role 'pass-users'?: y
Adding token joe/login to role pass-users.

# Add your own ACL group for the role.
dave@host1:~$ otpme-aclgroup add pass-acls
Adding aclgroup: pass-acls

# Make the base group PASSUSER a member.
dave@host1:~$ otpme-aclgroup add_aclgroup pass-acls PASSUSER
Add ACL group 'PASSUSER' to ACL group 'pass-acls'?: y

# Give the group to the role on the unit passwords and on the passwords in it.
dave@host1:~$ otpme-unit add_acl passwords role pass-users "@pass-acls,+@pass-acls"
Add ACL '@pass-acls, +@pass-acls' to unit 'passwords'?: y

# The members of the role get the keys of the passwords in this unit.
dave@host1:~$ otpme-unit config passwords password_store_members 'role|otpme.org/munich/pass-users'
```

The members must be signed, so that nobody who controls a node can add
themselves. Until then nobody gets a key. The user who signs needs a sign
key and the ACL `set:config:password_store_members` on the unit. Here the
admin signs (see chapter 7), and each host trusts the signatures of the
admin:

```console
# Sign the members.
dave@host1:~$ otpme-unit sign_password_members passwords
Sign password_store_members of unit passwords?
+ joe
(y/n): y
Sign the following data?
{'sign_data': '<hash>',
 'sign_id': '<id>',
 'sign_obj': 'unit|otpme.org/munich/passwords',
 'sign_ref': 'password_store_members',
 'signer_uuid': 'user|otpme.org/munich/users/dave',
 'tags': ['password_store_members:<unit_uuid>'],
 'uuid': '<uuid>'}
[y/n] y
```

OTPme first shows who comes in (`+`) and who goes (`-`), then the data your
key signs.

The host must know the members to write down their keys. A sync role brings
the users of a role to the host, without allowing them to log in. It counts
only on a host that takes sync users; `host1` does since chapter 19
(`enable_sync_users`). For a role of another site use `<site>/<role>`:

```console
# Bring the users of the role to host1, without letting them log in.
dave@host1:~$ otpme-host add_sync_role host1 pass-users
Add sync role 'pass-users' to host 'host1'?: y

# Show the sync roles of host1.
dave@host1:~$ otpme-host list_sync_roles host1
pass-users
```

On each host, as root, trust the signatures of the admin:

```console
# Leave the session of dave.
dave@host1:~$ exit

# Bring the changes to host1.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# Let host1 trust the signature of dave for password members.
root@host1:~# otpme-tool add_signer --signer-type password 'user|otpme.org/dave'
```

`add_signer` prints nothing.

### Pinning the Keys of the Users

The host gets the public keys of the members from the nodes. Whoever
controls a node could hand in a key of their own for a member, and read
every password that is written after that. To stop this, set this in
`/etc/otpme/otpme.conf` on each host and reload:

```
PIN_USER_KEYS="True"
```

```console
# Set PIN_USER_KEYS="True" in this file.
root@host1:~# editor /etc/otpme/otpme.conf

# Read the config.
root@host1:~# otpme-controld reload

# Sync. The host now writes down the key of each user.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# Show users whose key changed. Now there are none.
root@host1:~# otpme-tool update_user_keys --list
No user key changed.
```

If the key of a member changes later, that member gets no new password keys
from this host until you accept the new key with
`otpme-tool update_user_keys <user>`.

### Working with Passwords

Log in as joe on `host1` and add a password. The ACLs are on the token
`joe/login`, so log in with this token. You are asked for the password twice.
A second `add` with another entry name adds to the same object:

```console
# Log in as joe with the token joe/login, the one in the role.
root@host1:~# login joe

# Add the password server1 with the entry idrac.
joe@host1:~$ otpme-pass add --username root --url https://server1-idrac.example.org server1 idrac
You need to re-authenticate for this action.
Password/OTP:
Adding pass: server1
Password:
Repeat password:

# Add a second entry to the same password.
joe@host1:~$ otpme-pass add --username root server1 root
Loading encrypt private key...
Decrypting private key...
Password:
Repeat password:

# Show the entries, without the passwords.
joe@host1:~$ otpme-pass list_entries server1
server1/idrac
    username: root
    url: https://server1-idrac.example.org
    notes:
server1/root
    username: root
    url:
    notes:

# Show one entry with its password.
joe@host1:~$ otpme-pass show_password server1 idrac
server1/idrac
    username: root
    password: <password>
    url: https://server1-idrac.example.org
    notes:

# Copy the password to the clipboard instead. This needs a desktop
# (wl-clipboard, xclip or xsel). The clipboard is cleared after 45 seconds.
joe@host1:~$ otpme-pass clipboard server1 idrac
Password of server1/idrac copied to the clipboard, cleared in 45 seconds.

# Set a new password for the entry.
joe@host1:~$ otpme-pass change_entry --password server1 idrac
Password:
Repeat password:

# Delete the second entry.
joe@host1:~$ otpme-pass del_entry server1 root
The password of the entry is gone afterwards. Delete entry 'root' of password 'server1'?: y
Entry deleted: server1/root
```

The first `add` makes the key of the password, there is nothing to open yet.
From then on each command opens the key with the private key of joe: a
dialog asks for its password, the one joe set with `gen_keys`. joe has
key caching off, so the agent asks again when the key is no longer in
memory.

A password can belong to a node, host, device or client. Then you find it
there:

```console
# Add a password that belongs to node1.
joe@host1:~$ otpme-pass add --node node1 --username root node1 idrac
Adding pass: node1
Adding node node1 to pass node1.
Password:
Repeat password:

# Show the passwords of node1.
joe@host1:~$ otpme-node show_password node1
node1/idrac
    username: root
    password: <password>
    url:
    notes:

# Leave the session of joe.
joe@host1:~$ exit
```

### When Members Change

When a user joins the role, the signature is out of date. The admin signs
the members again, then a member gives out the keys. This is also needed
when a user leaves: the user loses the key, and the entries get a new one.
What they read before, they may still know, so change those passwords.

```console
# Log in as the admin.
root@host1:~# login dave

# Add dave to the role.
dave@host1:~$ otpme-role add_token pass-users dave/login
Add token 'dave/login' to role 'pass-users'?: y
Adding token dave/login to role pass-users.

# Sign the members again. Only dave is new.
dave@host1:~$ otpme-unit sign_password_members passwords
Sign password_store_members of unit passwords?
+ dave
(y/n): y
Sign the following data?
...
[y/n] y

# Leave the session of dave.
dave@host1:~$ exit

# Bring the change to host1.
root@host1:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# Log in as joe, who already has the keys.
root@host1:~# login joe

# Give the new member the keys of all passwords in the unit.
joe@host1:~$ otpme-pass update_keys --all --unit passwords
Updating keys: passwords/node1
Loading encrypt private key...
Decrypting private key...
Updating keys: passwords/server1
Keys updated: 2, failed: 0

# Leave the session of joe.
joe@host1:~$ exit

# Log in as dave.
root@host1:~# login dave

# Read the password. dave has a key now.
dave@host1:~$ otpme-pass show_password server1 idrac
server1/idrac
    username: root
    password: <password>
    url: https://server1-idrac.example.org
    notes:
```

### Offline Use

A host can keep the passwords, to read them when no node can be reached.
They stay encrypted. The admin names the host, then joe reads a password
without asking a node. At the end go back to the admin:

```console
# Let host1 keep the passwords of this unit.
dave@host1:~$ otpme-unit config passwords password_offline_cache 'host|otpme.org/host1'

# Leave the session of dave.
dave@host1:~$ exit

# Log in as joe. The agent fetches the passwords.
root@host1:~# login joe

# Read a password without asking a node.
joe@host1:~$ otpme-pass show_password --offline server1
Passwords kept on this host, as of 2026-11-27 00:56:45.
Loading encrypt private key...
Decrypting private key...
server1/idrac
    username: root
    password: <password>
    url: https://server1-idrac.example.org
    notes:

# Leave the session of joe.
joe@host1:~$ exit

# Log in as the admin again.
root@host1:~# login dave
```

See `otpme-pass(1)` for all commands.

## 35. Remote Shell

The goal of this chapter: dave gets a shell on `host2`, without an open SSH port
there.

`otpme-shell` gives you a shell on a host you cannot reach otherwise, for
example a machine behind NAT or with a broken sshd. The host needs no open
SSH port. The host and your terminal both connect out to the master node of
the site, and speak SSH to each other through it. The node cannot read the
session.

You need three things:

- You may send jobs to the host (`allow_confd_jobs`, see chapter 33).
- The host trusts you for the job type `remote_access`.
- An SSH key in your SSH agent, from an SSH token that may log in to the
  host as the user you want to be. A key in `~/.ssh/authorized_keys` does
  not count.

Both sides must reach the master node on port 2031.

### Getting a Shell

Prepare `host2`. The YubiKey token of dave may log in there, so its SSH key
opens the shell, and `host2` trusts the role `host-admins` for shells:

```console
# Let the YubiKey token of dave log in on host2.
dave@host1:~$ otpme-host add_token host2 dave/login
Add token 'dave/login' to host 'host2'?: y
Adding token dave/login to host host2.

# Bring the token and the role to host2.
root@host2:~# otpme-tool sync
Command queued: sync_objects
Command queued: sync_token_data
Command queued: sync_ssh_authorized_keys

# Let host2 trust the role host-admins for shells.
root@host2:~# otpme-tool add_signer --signer-type remote_access 'role|otpme.org/munich/host-admins'

# Show who may ask for a shell on host2.
root@host2:~# otpme-tool show_signer --signer-type remote_access
 Uuid (*Pinned)  Status   Type           Verify Opts  Throwaway Key  User/Role                                 Signers                           Tags
----------------------------------------------------------------------------------------------------------------------------------------------------------
 <uuid>*         Enabled  remote_access  yes          no             role|otpme.org/munich/roles/host-admins   user|otpme.org/munich/users/dave
```

Get a shell as the admin. Each shell is a job, and its result says who got in
and how the session ended:

```console
# Show that the key of the YubiKey is in the SSH agent.
dave@host1:~$ ssh-add -l
2048 SHA256:<fingerprint> PIV AUTH pubkey (RSA)
2048 SHA256:<fingerprint> KEY MAN pubkey (RSA)

# Get a shell on host2 as dave.
dave@host1:~$ otpme-shell --user dave host2
Sign the following data?
{'sign_data': '<hash>',
 'sign_id': '<id>',
 'sign_obj': '<job_uuid>',
 'sign_ref': '<uuid>',
 'signer_uuid': 'user|otpme.org/munich/users/dave',
 'tags': ['action:shell',
          'arg:user=dave',
          'job_type:remote_access',
          'target:host2',
          'targets:1'],
 'uuid': '<uuid>'}
[y/n] y

# Show that you are on host2.
dave@host2:~$ hostname
host2

# Leave the shell.
dave@host2:~$ exit
logout
Connection to host2 closed.

# Run one command instead of a shell.
dave@host1:~$ otpme-shell --user dave --command 'uptime' host2
Sign the following data?
...
[y/n] y
 00:59:03 up 9 days, 12:28,  2 users,  load average: 0.19, 0.24, 0.25
Connection to host2 closed.

# List the jobs, to get the job UUID.
dave@host1:~$ otpme-deploy list
...
<job_uuid> 2026-11-27 00:58 remote_access shell user=dave 1 host(s) dave/login (1 ok, 0 failed, 0 pending)
<job_uuid> 2026-11-27 00:59 remote_access shell command=uptime user=dave 1 host(s) dave/login (1 ok, 0 failed, 0 pending)

# Show who got in and how the session ended.
dave@host1:~$ otpme-deploy results <job_uuid>
### host|otpme.org/host2 remote_access shell user=dave ok (exit 0) 2026-11-27 00:58 job <job_uuid>
remote access as dave for 1 key(s) of dave
session ended, shell exit 0
```

If the SSH agent will not sign with the key, `otpme-shell` says so:

```
No key of ours got us in: <fingerprint>: the SSH agent refused to sign with it. A key added with ssh-add -c waits for a confirmation, which needs a graphical session (see --no-confirm of agent_script.sh).
```

Then the job counts as failed. Mark it as seen with `otpme-deploy ack`, see
chapter 33.

Without `--user` you get a root shell, which needs an SSH token that may log in
as root. For a host of another site, add `-s <site>`.

### A Key for One Session

Without an SSH agent, a new key can be made for one session. This is
weaker: the signature of the job is then all that is needed, and it gets any
shell, also root. So the host must allow it for each signer. Only give this
to users you would also give root.

```console
# Let dave bring a new key for one session on host2.
root@host2:~# otpme-tool add_signer --signer-type remote_access --allow-throwaway-key 'user|otpme.org/dave'

# Get a root shell with a key made for this session.
dave@host1:~$ otpme-shell --throwaway-key --expiry 30s host2
Sign the following data?
{...
 'tags': ['action:shell',
          'arg:pubkey=SHA256:<fingerprint>',
          'job_type:remote_access',
          'target:host2',
          'targets:1'],
 ...}
[y/n] y

# Leave the shell.
root@host2:~# exit
logout
Connection to host2 closed.

# Show the signers, to get the UUID of the one you just added.
root@host2:~# otpme-tool show_signer --signer-type remote_access
 Uuid (*Pinned)  Status   Type           Verify Opts  Throwaway Key  User/Role                                 Signers                           Tags
----------------------------------------------------------------------------------------------------------------------------------------------------------
 <uuid>*         Enabled  remote_access  yes          no             role|otpme.org/munich/roles/host-admins   user|otpme.org/munich/users/dave
 <signer_uuid>*  Enabled  remote_access  yes          yes            user|otpme.org/munich/users/dave          user|otpme.org/munich/users/dave

# Remove this signer again, so this weaker way is closed.
root@host2:~# otpme-tool del_signer <signer_uuid>
```

The job names the public half of the new key (`arg:pubkey`), and host2 lets
in only this key. `add_signer` and `del_signer` print nothing.

A shell that stays open keeps the master role on its node, a master failover
waits for it. See `otpme-shell(1)` for details.

## 36. Inventory

The goal of this chapter: see what runs on the hosts, find hosts by package,
system or hardware, and turn a search result into a job.

Every host and node reports its system, its packages and its hardware to
the nodes of its site. It checks once a minute and only sends what changed.
You do not have to set anything up. Package lists and the reboot check work
on Debian and Ubuntu. Other systems report the rest.

### Who May Read It

Admins may read every host. For a node, only the realm admin may. To let
others read the inventory, name a token or role. Here the role `host-admins`
may read the hosts of the unit `hosts`:

```console
# Let the role host-admins read the inventory of the hosts in the unit hosts.
dave@host1:~$ otpme-unit config hosts allow_inventory 'role|otpme.org/munich/host-admins'
```

### Looking at One Host

```console
# Show the system, kernel and OTPme version of host1.
dave@host1:~$ otpme-inventory show host1
host: host1
os: Linux
os_version: debian-12
arch: amd64
kernel: 6.1.0-54-amd64
reboot_required: no
otpme_version: 0.3.0a293
packages: 2664
vendor: FUJITSU
model: ESPRIMO P910
serial: <serial>
last_update: 2026-11-27 00:49

# Show its hardware.
dave@host1:~$ otpme-inventory hardware host1
bios_date: 07/17/2013
bios_vendor: FUJITSU // American Megatrends Inc.
...
chassis_type: mini-tower
cpu_count: 4
cpu_model: Intel(R) Core(TM) i5-3470 CPU @ 3.20GHz
memory: 31.2G
model: ESPRIMO P910
serial: <serial>
vendor: FUJITSU
virtual: no
controller: 0000:00:1f.2 Intel Corporation 7 Series/C210 Series Chipset Family 6-port SATA Controller [AHCI mode] vendor_id=8086 device_id=1e02 subsystem_id=1734:11d6 driver=ahci
nic: enp0s25 <mac> Intel Corporation 82579LM Gigabit Network Connection (Lewisville) vendor_id=8086 device_id=1502 subsystem_id=1734:11d9 driver=e1000e
disk: sda 223.6G ATA OCZ-VERTEX3 MI serial=<serial> controller=0000:00:1f.2
...

# List its Python packages.
dave@host1:~$ otpme-inventory packages --filter 'python3-*' host1
python3-alabaster 0.7.12-1
python3-all 3.11.2-1+b1
python3-all-dev 3.11.2-1+b1
python3-anyio 3.6.2-1
python3-appdirs 1.4.4-3
python3-apt 2.6.0
...
```

`show` is the short view. `hardware` has a line per controller, network
card and disk.

### Searching All Hosts

Each line of the result says the host and what matched. You can search by
package, with or without a version:

```console
# Find the hosts that have openssl.
dave@host1:~$ otpme-inventory search openssl
host1 openssl=3.0.22-1~deb12u2
host2 openssl=3.0.22-1~deb12u2

# Find the hosts with a version 3 of openssl.
dave@host1:~$ otpme-inventory search 'openssl=3.*'
host1 openssl=3.0.22-1~deb12u2
host2 openssl=3.0.22-1~deb12u2
```

Or by system, kernel or OTPme version. With `'*'` you see which versions are
running:

```console
# Find the hosts that run Debian.
dave@host1:~$ otpme-inventory search --os-version 'debian-*'
host1 debian-12
host2 debian-12

# Show which kernels are running.
dave@host1:~$ otpme-inventory search --kernel '*'
host1 6.1.0-54-amd64
host2 6.1.0-56-amd64

# Show which OTPme versions are running.
dave@host1:~$ otpme-inventory search --otpme-version '*'
host1 0.3.0a293
host2 0.3.0a293
```

Find the hosts that have to be rebooted. Debian only reports this for a new
kernel:

```console
# Find the hosts that have to be rebooted.
dave@host1:~$ otpme-inventory search --reboot-required
No hosts found.
```

Search by hardware. Put the search in quotes, because the shell reads `<`
and `>` itself. If you give more than one, all of them must match:

```console
# Find the hosts with less than 7 GB of memory.
dave@host1:~$ otpme-inventory search --hardware 'memory<7G'
No hosts found.

# Find the hosts with a disk of at least 500 GB.
dave@host1:~$ otpme-inventory search --hardware 'disk_size>=500G'
No hosts found.

# Combine them: physical Debian hosts with openssl.
dave@host1:~$ otpme-inventory search --os-version 'debian-*' --hardware virtual=no openssl
host1 openssl=3.0.22-1~deb12u2
```

host2 is a virtual machine, so the last search leaves it out.

Other hardware fields are, for example, `service_tag=ABC1234` and
`nic=ec:f4:bb:11:22:33` (which host has this MAC address).

### From a Search to a Job

The result can go straight into a job (see chapter 33). This upgrades htop,
from chapter 33, on all hosts that have it:

```console
# Put the names of the hosts that have htop into a variable.
dave@host1:~$ hosts=$(otpme-inventory search htop | cut -d' ' -f1 | sort -u | paste -sd,)

# Check the list before you send a job.
dave@host1:~$ echo "$hosts"
host1

# Upgrade htop on these hosts.
dave@host1:~$ otpme-deploy add --on-demand --host "$hosts" --arg packages=htop sw_mgmt upgrade
Sign the following data?
{...
 'tags': ['action:upgrade',
          'arg:packages=htop',
          'job_type:sw_mgmt',
          'target:host1',
          'targets:1'],
 ...}
[y/n] y
Added job <job_uuid> (sw_mgmt upgrade) for: host1
Told all 1 host(s) to look now.

# List the jobs, to get the job UUID.
dave@host1:~$ otpme-deploy list
...
<job_uuid> 2026-11-27 01:01 sw_mgmt upgrade packages=htop 1 host(s) dave/login (0 ok, 0 failed, 1 pending)

# Watch the result come in.
dave@host1:~$ otpme-deploy results --watch <job_uuid>
### host|otpme.org/host1 sw_mgmt upgrade packages=htop ok (exit 0) 2026-11-27 01:01 job <job_uuid>
Reading package lists...
Building dependency tree...
Reading state information...
htop is already the newest version (3.2.2-2).
0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
1 ok, 0 failed, 0 refused, 0 pending
```

Only host1 has htop, from chapter 33, so the list holds only host1.

To reboot a host that needs it, use
`otpme-deploy add --host host1 --expiry 1h host_mgmt reboot`. With `--expiry`
it does not reboot hours later if it was offline.

### Reference Hosts

A reference host also reports which packages its system offers. Then OTPme
knows what can be updated. You need one host for each OS version and
architecture. A second one is a stand-in. A host learns this within an hour.
The list is as new as the last apt update on that host.

```console
# Let host1 report which packages its system offers.
root@node1:~# otpme-site config munich reference_hosts host1

# Show the systems and their reference hosts.
dave@host1:~$ otpme-inventory systems
debian-12 amd64 hosts=2 reference_host=host1 packages=64717 last_report=2026-11-27 01:02

# Show which openssl host1 could install, and which it has.
dave@host1:~$ otpme-inventory available --host host1 openssl
openssl=3.0.22-1~deb12u2 installed=3.0.22-1~deb12u2

# Find the hosts with an older openssl than their system offers.
dave@host1:~$ otpme-inventory search --upgradable openssl
No hosts found.

# Show everything that can be updated on host1.
dave@host1:~$ otpme-inventory search --upgradable --host host1
No hosts found.
```

`packages` in `systems` is the number of packages the system offers. Here
everything is up to date, so `--upgradable` finds nothing.

### One Inventory for Several Sites

With more than one site you can keep all inventories in one place. Here
`berlin` reports to `munich`. Both sides must agree: `berlin` says where it
reports, `munich` says whose inventories it keeps. Without
`allow_foreign_inventory` the `allow_inventory` of each host decides who may
read them:

```console
# Let berlin report its inventory to munich.
root@berlin-node1:~# otpme-site config berlin inventory_site munich

# Let munich keep the inventories of berlin.
root@node1:~# otpme-site config munich inventory_trusts berlin

# Set who may read them on munich.
root@node1:~# otpme-site config munich allow_foreign_inventory 'role|otpme.org/munich/host-admins'
```

See `otpme-inventory(1)` for all commands and hardware fields.

## 37. Software Bundles

The goal of this chapter: say once which software a user or host needs, and
install it on any host with one job.

A software bundle holds packages, other bundles of its site, and the users
and hosts of its site it is for. The jobs are those of chapter 33, so the
role `host-admins` needs its `sw_mgmt` signer on the host.

### Packages

A package is for every system, for one OS (`--os debian`) or for one OS
version (`--os-version debian-12`, as the inventory names it). A package can
have a version. It goes to apt exactly as given, so it has to be the full
version, for example `1.2.2-2+deb12u1` and not `1.2`.

Here `base` is for everybody and `marketing` for the marketing team. Debian
calls Firefox `firefox-esr` and Ubuntu calls it `firefox`, so each name is
added only for its OS:

```console
# Add a bundle for everybody.
dave@host1:~$ otpme-swbundle add base
Adding swbundle: base

# Add a package for every system.
dave@host1:~$ otpme-swbundle add_package base thunderbird
Add package 'thunderbird' to software bundle 'base'?: y

# Add Firefox under the name of each OS.
dave@host1:~$ otpme-swbundle add_package --os debian base firefox-esr
Add package 'firefox-esr@debian' to software bundle 'base'?: y
dave@host1:~$ otpme-swbundle add_package --os ubuntu base firefox
Add package 'firefox@ubuntu' to software bundle 'base'?: y
No package lists for ubuntu (see reference_hosts), cannot check package: firefox

# Add a bundle for marketing.
dave@host1:~$ otpme-swbundle add marketing
Adding swbundle: marketing

# Add a package for every system.
dave@host1:~$ otpme-swbundle add_package marketing gimp
Add package 'gimp' to software bundle 'marketing'?: y

# Add a package only for Debian 12, in exactly this version.
dave@host1:~$ otpme-swbundle add_package --os-version debian-12 marketing inkscape=1.2.2-2+deb12u1
Add package 'inkscape=1.2.2-2+deb12u1@debian-12' to software bundle 'marketing'?: y
```

OTPme looks into the package lists of the reference hosts (see *Reference
Hosts* in chapter 36). It says when a package or a version is not there, or
when there is no list for the system. It adds the package anyway, because
the package may come from a repository the reference hosts do not have.

A bundle has one entry per package and system. To change the version, remove
the package first with `remove_package` and the same options.

### Bundles in Bundles

A bundle can take in the packages of other bundles of its site, and those of
the bundles they take in. A loop is refused. `list_packages -r` shows what a
job gets, with the system of each package after the `@`:

```console
# Let marketing take in the packages of base.
dave@host1:~$ otpme-swbundle add_bundle marketing base
Add software bundle 'base' to software bundle 'marketing'?: y

# Show the packages of marketing, with those it takes in.
dave@host1:~$ otpme-swbundle list_packages -r marketing
firefox-esr@debian
firefox@ubuntu
gimp
inkscape=1.2.2-2+deb12u1@debian-12
thunderbird
```

### Users and Hosts

```console
# joe needs the software of marketing.
dave@host1:~$ otpme-swbundle add_user marketing joe
Add user 'joe' to software bundle 'marketing'?: y

# host1 needs the software of base.
dave@host1:~$ otpme-swbundle add_host base host1
Add host 'host1' to software bundle 'base'?: y

# Show the bundles.
dave@host1:~$ otpme-swbundle show
 Swbundlename  Unit       Status   Packages                            Bundles  Users  Hosts  Policies        Inherit   Description
-------------------------------------------------------------------------------------------------------------------------------------
 base          swbundles  Enabled  firefox-esr@debian                                  host1  auth_on_action  Disabled
                                   firefox@ubuntu
                                   thunderbird
 marketing     swbundles  Enabled  gimp                                base     joe           auth_on_action  Disabled
                                   inkscape=1.2.2-2+deb12u1@debian-12
Total 2 swbundle(s).

# The bundles of joe are in the line sw-bundles.
dave@host1:~$ otpme-user show joe
...
	sw-bundles:		marketing
...

# The bundles of host1 are in the line SW_BUNDLES.
dave@host1:~$ otpme-host show host1
...
SW_BUNDLES="base"
...
```

`show` lists only the own packages of a bundle. What it takes in is in the
column *Bundles*.

### Installing

`users=` installs the bundles of these users, `host_bundles=yes` those of the
target host. The node puts the bundles into one list of packages when the
job is made, and shows it before you sign. The job carries only this list,
so the host installs what the signature says. Every host takes the packages
for its own system and leaves the rest, here `firefox`. A package that is
installed already stays as it is. If nothing is left, the job does nothing
and says so. `host_bundles` takes one target host, because the job is
one list for all of its hosts:

```console
# Install the software of joe on host1.
dave@host1:~$ otpme-deploy add --on-demand --host host1 --arg users=joe sw_mgmt install
Packages to install: gimp, inkscape=1.2.2-2+deb12u1@debian-12, thunderbird, firefox-esr@debian, firefox@ubuntu
Sign the following data?
{...
 'tags': ['action:install',
          'arg:packages=<85 bytes, '
          'sha256:<hash>>',
          'job_type:sw_mgmt',
          'target:host1',
          'targets:1'],
 ...}
[y/n] y
Added job <job_uuid> (sw_mgmt install) for: host1
Told all 1 host(s) to look now.

# List the jobs, to get the job UUID.
dave@host1:~$ otpme-deploy list
...
<job_uuid> 2026-11-27 01:02 sw_mgmt install packages=<85B> 1 host(s) dave/login (0 ok, 0 failed, 1 pending)

# Watch the result come in.
dave@host1:~$ otpme-deploy results --watch <job_uuid>
### host|otpme.org/host1 sw_mgmt install packages=<85B> ok (exit 0) 2026-11-27 01:03 job <job_uuid>
Reading package lists...
...
gimp is already the newest version (2.10.34-1+deb12u10).
thunderbird is already the newest version (1:153.6.0esr-1~deb12u2).
firefox-esr is already the newest version (153.6.0esr-1~deb12u2).
...
The following NEW packages will be installed:
  enchant-2 inkscape lib2geom1.2.0 libatkmm-1.6-1v5 libcairomm-1.0-1v5 ...
...
Setting up inkscape (1.2.2-2+deb12u1) ...
1 ok, 0 failed, 0 refused, 0 pending

# Install the software of host1 itself.
dave@host1:~$ otpme-deploy add --on-demand --host host1 --arg host_bundles=yes sw_mgmt install
Packages to install: thunderbird, firefox-esr@debian, firefox@ubuntu
Sign the following data?
{...
 'tags': ['action:install',
          'arg:packages=thunderbird,firefox-esr@debian,firefox@ubuntu',
          ...
[y/n] y
Added job <job_uuid> (sw_mgmt install) for: host1
Told all 1 host(s) to look now.
```

A long list of packages is not written out in what you sign, only its
length and hash: the list itself is in `Packages to install` above, and the
hash binds the job to it. In `otpme-deploy list` it reads `<85B>`.

### New Users and Hosts

The config parameters `user_sw_bundles` and `host_sw_bundles` of the site or a
unit put every new user or host below it into bundles. That happens without
another check, so setting them needs `add:user` (or `add:host`) on every
bundle named. A user or host that is deleted is taken out of its bundles:

```console
# Put every new user of the unit users into base.
dave@host1:~$ otpme-unit config users user_sw_bundles base
You need to re-authenticate for this action.
Smartcard password: <pin>

# Put every new host of the unit hosts into base.
dave@host1:~$ otpme-unit config hosts host_sw_bundles base
```

Both commands print nothing else. `otpme-unit show_config users` then shows
`{'user_sw_bundles': ['munich/base']}`, the bundle with its site.

See `otpme-swbundle(1)` for all commands.

## 38. REST API

The goal of this chapter: an HR program adds the users of `management/users`
and disables them when they leave, and a web app checks the logins of joe.
Both talk to OTPme over HTTPS with JSON.

`restd` runs on the master node of the site, on port 2032. A program sends a
JWT with each request instead of a login. The JWT comes from a token of type
`jwt`. What the program may do comes from the roles, groups and ACLs of that
token, like for a user on the command line. A command does over REST what it
does on the command line. See `otpme-restd(8)` for everything.

### The Name of the API

`init` made the FQDN of the site the name of the REST API too, with a
certificate of the site CA. Give it a name of its own, as for the management
and the SSO FQDN in chapter 4. The name needs a DNS record for the floating
IP (see *Prerequisites*), so a program reaches the master node by it after a
failover too:

```console
# Set the name of the REST API, and create its certificate.
root@node1:~# otpme-site rest_fqdn munich rest.munich.otpme.org

# Let restd load the new certificate. Run this on the master node, only it runs restd.
root@node1:~# otpme-controld reload restd

# Show the name. site show shows it only when asked for.
root@node1:~# otpme-site show --fields +rest_fqdn munich
```

The certificate is made by the CA of the site. A program must trust that CA
and the CAs above it:

```console
# Write the CAs a program needs into ca.pem.
dave@host1:~$ (otpme-ca dump_cert SITE_CA; otpme-ca dump_ca_chain SITE_CA) > ca.pem
```

With a certificate of a public CA (`otpme-site rest_cert`) a program needs
none of this.

### A Token for the HR Program

The program gets a user of its own, without a token to log in, and a JWT
token. `add` shows the JWT once: OTPme keeps only its ID. With `--valid 1Y`
the JWT works for one year; without it, it works until you make a new one:

```console
# Add a user for the program, without a default token.
dave@host1:~$ otpme-user add --no-default-token hr-sync

# Add its JWT token. Keep the JWT for the program.
dave@host1:~$ otpme-token --type jwt add --valid 1Y hr-sync/rest
Adding token: rest
<jwt>
```

The program should do what joe does in chapter 15: manage the users of
`management/users`, and nothing outside. So put the token into the role
`management-admin`. Like every token that manages OTPme, it must also be in
the access group `MGMT`:

```console
# Give the token the rights of the role management-admin.
dave@host1:~$ otpme-role add_token management-admin hr-sync/rest
Add token 'hr-sync/rest' to role 'management-admin'?: y

# Let the token use the REST API.
dave@host1:~$ otpme-accessgroup add_token MGMT hr-sync/rest
Add token 'hr-sync/rest' to accessgroup 'MGMT'?: y

# Check the JWT the way the REST API does.
dave@host1:~$ otpme-token test hr-sync/rest
JWT: <jwt>
JWT verified: hr-sync/rest
```

The REST API answers a wrong JWT only with 401, it does not say why.
`otpme-token test` does, e.g. that a newer JWT replaced it or that it ran
out.

### Requests

The examples use `curl` and `jq`. A short shell function keeps them
readable: `rest <type>/<command> '<JSON>'` sends the JSON with the JWT, and
passes more options on to curl:

```console
dave@host1:~$ JWT='<jwt>'
dave@host1:~$ API=https://rest.munich.otpme.org:2032/api/v1
dave@host1:~$ rest() { curl -s --cacert ca.pem -H "Authorization: Bearer $JWT" -H "Content-Type: application/json" -d "$2" "${@:3}" "$API/$1"; }
```

A command is `POST /api/v1/<type>/<command>`, e.g. `user/add` for
`otpme-user add`. The object goes in the field `object`. Every other field has
the name the command line gives the value, not the name of the option:
`--roles` fills `default_roles`. The OpenAPI document lists all commands with
their fields. It needs no JWT:

```console
# List all commands of the API.
dave@host1:~$ curl -s --cacert ca.pem "$API/openapi.json" | jq -r '.paths | keys[]'

# Show the fields of user/add.
dave@host1:~$ curl -s --cacert ca.pem "$API/openapi.json" | jq '.paths["/api/v1/user/add"].post.requestBody.content["application/json"].schema.properties | keys'
```

Add bob to `management/users`, in the group `management` and the role
`management-user`. A list is a JSON list, not a text with commas. The answer
has `status`, and in `output` what the command says on the command line:

```console
# Add the user bob.
dave@host1:~$ rest user/add '{"object": "management/users/bob", "group": "management", "default_roles": ["management-user"]}' | jq
```

`--force` is set for every request: there is nobody to answer "Are you
sure?". A command that still wants to ask something, e.g. for a password, is
stopped with 409, and nothing is written.

### Data

Commands that list or find objects answer with a JSON list in `data` too.
`show` gives a JSON object for each row of its table, with the column headers
as keys. A cell with more values is a list, a cell the token may not see is
`null`. That is what a program works with:

```console
# Show the enabled users of the group management, one name a line.
dave@host1:~$ rest user/show '{"object": "*", "output_fields": "username,group,status", "max_len": 1000}' | jq -r '.data[] | select(.group == "management" and .status == "Enabled") | .username'

# List the tokens in the role management-user. bob/login is there now.
dave@host1:~$ rest role/list_tokens '{"object": "management-user"}' | jq -r '.data[]'
```

`show` gives 10 users at most, as on the command line. `max_len` is the size
limit, as `-z` there. `show` with the name of one object gives its details as
text, as on the command line.

### Errors

When bob leaves, the program disables the user. The token may not touch a user
outside `management/users`, and a field the command does not have is refused.
The HTTP status says what went wrong:

```console
# Disable bob.
dave@host1:~$ rest user/disable '{"object": "bob"}' | jq

# dave is not in management/users: refused with 422, output says why.
dave@host1:~$ rest user/disable '{"object": "dave"}' | jq

# A field user/disable does not have: refused with 400.
dave@host1:~$ rest user/disable '{"object": "bob", "reason": "left"}' | jq
{
  "status": false,
  "output": "",
  "error": "Unknown field: reason"
}

# Show only the HTTP status.
dave@host1:~$ rest user/disable '{"object": "dave"}' -o /dev/null -w '%{http_code}\n'
422
```

| Status | Meaning |
|---|---|
| 200 | The command worked. |
| 400 | The request does not fit the command. |
| 401 | No valid JWT. |
| 404 | No such command, or not one the REST API has, or no such object. |
| 409 | The command wanted to ask something. |
| 422 | The command failed. `output` says why. |
| 503 | Not the master node, or the cluster is not ready. |

Not every command is there: keys and everything that shows or sets a secret
are not. `otpme-restd(8)` lists what is left out.

### A New JWT

A token has one JWT at a time. `gen_jwt` makes a new one, and the old one
stops working at once. To swap a JWT without a gap, add a second JWT token
with the same roles, move the program over, then delete the first one:

```console
# Make a new JWT for the HR program.
dave@host1:~$ otpme-token gen_jwt --valid 1Y hr-sync/rest
The old JWT stops working. Generate a new JWT for token 'hr-sync/rest'?: y
<jwt>
```

`del_jwt` stops the JWT and keeps the token. Disabling the token or its user
stops it too.

### Checking Logins

A web app can also check the logins of its users through the REST API, as a
RADIUS server does. This is a normal auth request, not a login to the API:
the client of the app decides the access group, and with it the tokens, the
policies, the failed login count and the session times. Here the app checks
the PIN and the TOTP of joe (chapter 26):

```console
# Add the access group of the app.
dave@host1:~$ otpme-accessgroup add intranet

# Add the client of the app, and connect it to the access group.
dave@host1:~$ otpme-client add intranet-web
dave@host1:~$ otpme-client access_group intranet-web intranet
Change access group of client 'intranet-web' to 'intranet'?: y

# Take requests for this client only from the server of the app, here host1.
dave@host1:~$ otpme-client add_address intranet-web <address_of_host1>

# Let joe log in with the TOTP token, through a role.
dave@host1:~$ otpme-role add intranet-user
dave@host1:~$ otpme-accessgroup add_role intranet intranet-user
dave@host1:~$ otpme-role add_token intranet-user joe/totp
```

The app has a JWT token of its own. It needs no rights, only `MGMT`:

```console
dave@host1:~$ otpme-user add --no-default-token intranet-app
dave@host1:~$ otpme-token --type jwt add intranet-app/rest
dave@host1:~$ otpme-accessgroup add_token MGMT intranet-app/rest
dave@host1:~$ JWT='<jwt_of_intranet-app>'
```

`auth/verify` takes the user name, the password as the user types it at a
login prompt, and the client. `otp` is put after the password, so a PIN and
an OTP can come in two fields. The address of the client is always the address
the request comes from. The answer has the SLP of the new session:

```console
# Check the PIN and the OTP of joe.
dave@host1:~$ rest auth/verify '{"username": "joe", "password": "<pin>", "otp": "<otp>", "client": "intranet-web"}' | jq
{
  "status": true,
  "output": "AUTH_OK_OTP",
  "data": {
    "slp": "<slp>"
  }
}
```

A wrong PIN or OTP gives 422 and counts as a failed login. When joe logs out
of the app, it ends the session with the SLP. This only logs out, it is never
a login and never a failed one:

```console
# End the session of joe.
dave@host1:~$ rest auth/logout '{"username": "joe", "slp": "<slp>", "client": "intranet-web"}' | jq
{
  "status": true,
  "output": "SESSION_LOGOUT_OK"
}
```

Tokens a user types work: password, hotp, totp, motp and the script types.
fido2, ssh and otp_push do not.

## 39. Renewing Certificates

The goal of this chapter: the certificate of the site gets a new end date, and
the hosts renew their certificates by themselves, on time.

Certificates run out. The certificate of the site is renewed by hand. In
chapter 1, `--site-valid 3650` made it good for 10 years. A host renews its
own certificate before it runs out, without anyone doing anything.

### The Certificate of the Site

Look when the certificate of the site runs out, and renew it. `renew_cert`
makes a new certificate for the key the site has. Nodes and hosts only use
that key, so they need nothing for it. The site CA, and the certificates of
nodes and hosts it signed, stay as they are:

```console
# Show when the certificate of the site runs out.
dave@host1:~$ otpme-site dump_cert munich | openssl x509 -noout -enddate
notAfter=<date>

# Renew it for the key the site has.
dave@host1:~$ otpme-site renew_cert munich
Renew the certificate of site 'munich'? The key stays: y
Site certificate renewed. The key stays, nothing else has to be done.
```

The new certificate is good for 5475 days (15 years). `--valid` takes
another number of days.

### A New Key for the Site

Do not do this now, it is only described here. Only when the key of the site
may be known to others, give the site a new key with `--key`. The old
certificate is revoked. This is more work, because every node and every host
keeps the certificate of the site it knows, of this site and of the other
sites. Until it fetches the new one, its logins and connections to `munich`
fail. So it goes in two steps:

1. Renew the certificate and the key: `otpme-site renew_cert --key munich`.
   It asks first, and at the end says what has to follow.
2. On every node and every host, of this site and of the other sites, fetch
   the new certificate: `otpme-tool sync --request-site-cert sites`.

What else changes with the new key:

- **Encrypted config parameters.** `backup_key`, `backup_repo_password`,
  `smtp_relay_password`, `push_token_api_key` and `push_token_api_password`
  are encrypted with the key of the site. `renew_cert --key` encrypts them
  again with the new key. If one of them cannot be decrypted, nothing is
  changed.
- **RADIUS.** Devices that trust the CA of the realm go on working. A device
  that was told to trust the old certificate itself needs the new one.
- **JWTs.** A JWT is signed with the key of the site, so every JWT of the site
  stops working. Make new ones with `otpme-token gen_jwt`, e.g. for the
  programs of chapter 38.
- **Requests under way** at that moment (logins, jobs on other sites, backup
  mounts) fail once. Start them again.

### The Certificates of the Hosts

A host renews its certificate by itself. Once an hour `hostd` asks a node of
its site whether the certificate is due, and the node decides. Look when the
certificate of `host1` runs out, or ask the inventory (chapter 36) about all
hosts:

```console
# Show when the certificate of host1 runs out.
root@host1:~# openssl x509 -noout -enddate -in /etc/otpme/ssl/cert.pem
notAfter=<date>

# Show the hosts whose certificate runs out by the end of 2027.
dave@host1:~$ otpme-inventory search --cert-valid-until '<=31.12.2027'
```

Four config parameters of the site say how it goes. Each can also be set on a
unit or a host:

| Parameter | Default | Meaning |
|---|---|---|
| `host_cert_valid` | `15Y` | How long a new host certificate is good: at the join, with `otpme-tool renew_cert` and with the renewal by hostd. |
| `host_cert_renew` | `6M` | How long before its end a host renews its certificate. At most half of the lifetime is used. |
| `host_cert_key_renew` | off | The host makes a new key with each renewal. |
| `host_cert_renew_at` | not set | Every host certificate made before this day is renewed. |

Shorter certificates are safer: a stolen one is of use for less time. Let
them be good for 2 years, renewed 3 months before the end. With
`host_cert_key_renew` each renewal also brings a new key, so a key is good
only until the next renewal. That counts where a copy of `/etc/otpme/ssl` may
be left somewhere, e.g. in an old backup of the host or on a disk that was
thrown out. The host itself is fine; a host that was broken into needs more
than a new key.

```console
# New host certificates are good for 2 years.
dave@host1:~$ otpme-site config munich host_cert_valid 2Y

# Renew them 3 months before the end.
dave@host1:~$ otpme-site config munich host_cert_renew 3M

# Make a new key with each renewal.
dave@host1:~$ otpme-site config munich host_cert_key_renew True
```

A certificate a host has now keeps its end date until it is renewed. A host
that is offline the whole time from the start of the renewal until its
certificate runs out cannot connect any more and must join again. The
default of 6 months leaves room for a host that is away for a long time.

Renew the certificate of one host now, by hand, on the host:

```console
# Renew the certificate of host1. OTPme and otpme-agent are reloaded.
root@host1:~# otpme-tool renew_cert
```

### Renewing All Host Certificates at Once

`host_cert_valid 2Y` counts only for new certificates. The hosts that joined
before keep their certificates of 15 years, and with them their keys, until
these are renewed. To bring them all to the new rules now, renew all host
certificates at once. `host_cert_renew_at` takes a day: every host certificate
made before that day is renewed. Today or a day in the past means at the next
hourly check of `hostd`, a day still to come means on that day. With
`host_cert_key_renew` set above, the hosts get new keys too:

```console
# Renew every host certificate made before today.
dave@host1:~$ otpme-site config munich host_cert_renew_at $(date +%F)
```

The renewal goes in two steps, so a host always has a good certificate:

1. The host sends a certificate request. The node signs it and keeps the new
   certificate as pending. The host writes it to
   `/etc/otpme/ssl/cert-new.pem`. The old certificate stays good.
2. The host connects with the new certificate. That shows it has the
   certificate and its key. Now the node takes the new certificate and revokes
   the old one. The host writes it to `cert.pem` and removes `cert-new.pem`.

If the host stops in between, `hostd` finishes the renewal when it runs
again. Watch it on the host:

```console
# While cert-new.pem is there, a renewal is under way.
root@host1:~# ls /etc/otpme/ssl/

# hostd logs each renewal that is done.
root@host1:~# grep "Host certificate renewed" /var/log/otpme/otpme-hostd.log
```

The inventory shows the new dates after the next report of the host. Then
remove the day again. It does no harm to keep it, a certificate made on that
day or later is not renewed again, but a day left behind is easy to forget:

```console
# Show the hosts that have a certificate from today.
dave@host1:~$ otpme-inventory search --cert-valid-from ">=$(date +%d.%m.%Y)"

# Remove the day.
dave@host1:~$ otpme-site config -d munich host_cert_renew_at
```

Processes of users, `otpme-agent` among them, take the renewed certificate
with their next connection. See *Certificates and Keys* in `otpme-host(1)` and
the parameters in `otpme(7)`.

## 40. Updating OTPme

The goal of this chapter: node1 and node2 run a new version of OTPme, and the
site is brought up to it.

A new version may store objects in another way, or bring config parameters,
ACLs of the base groups and changes that have to happen once to the site.

Before you update, read the section *Incompatible* in
[CHANGELOG.md](https://github.com/the2nd/otpme/blob/main/CHANGELOG.md) for
the new version and for every version between it and the one you run. It
says when the steps of this chapter are not enough, for example when all
nodes of a site, or the nodes and the hosts, must be updated together.

While the nodes run different versions, nothing may be changed. So update one
node after the other in maintenance, and bring the site up to the new version
with `otpme-site upgrade` when all of them run it.

First make sure that every node of the site is online and has what the master
has. `otpme-site upgrade` does not start while a node is offline:

```console
# Show that every node is online. A green node has what the master has.
root@node1:~# otpme-cluster status
Reading cluster data from node: node1
Reading cluster data from node: node2
Cluster status: Online
node1 (Quorum: 2) (Master: node1) (Objects: <checksum>) (Data: <checksum>) (Sessions: <checksum>)
node2 (Quorum: 2) (Master: node1) (Objects: <checksum>) (Data: <checksum>) (Sessions: <checksum>)
```

A disabled node does not count. Update it before you enable it again, see
`otpme-node(1)`.

Switch maintenance on. Then no object of the site is added, changed or
deleted while the nodes run different versions. Logins go on, and the SSO
portal shows a notice:

```console
# Switch maintenance on for the whole update.
root@node1:~# otpme-site maintenance munich on
Switch maintenance of site 'munich' on?: y
```

Update one node after the other, and never the master. Start with node1:
hand the master role to node2 first, so the logins go on while the daemons
of node1 restart. Install the same variant as before, see README:

```console
# Make node2 the master. Run it on the node that should get the role.
root@node2:~# otpme-cluster master_failover --wait
...
Master failover request successful.

# Update OTPme on node1 in its venv.
root@node1:~# /opt/otpme/bin/pip3 install --upgrade 'otpme[node]'

# Restart the daemons of node1, so they run the new code.
root@node1:~# otpme-controld restart

# Wait until node1 is online again.
root@node1:~# otpme-cluster status
...
node1 (Quorum: 2) (Master: node2) ...
node2 (Quorum: 2) (Master: node2) ...
```

`pip3 install --upgrade` can also bring back the release of
`radius-eap-mschapv2-client` from PyPI. If you use the fork, install it again,
see README.

Then give the master role back to node1, which runs the new version now, and
update node2. With more nodes, update each of them the same way, one after
the other, and only when the one before is online again:

```console
# Make node1 the master again.
root@node1:~# otpme-cluster master_failover --wait
...
Master failover request successful.

# Update OTPme on node2.
root@node2:~# /opt/otpme/bin/pip3 install --upgrade 'otpme[node]'

# Restart the daemons of node2.
root@node2:~# otpme-controld restart

# Wait until node2 is online again.
root@node1:~# otpme-cluster status
...
node1 (Quorum: 2) (Master: node1) ...
node2 (Quorum: 2) (Master: node1) ...
```

When every node runs the new version, bring the site up to it. The master
node carries it out, node1 here. The command adds the new config parameters
and what the base groups are missing, runs the upgrades the site has not had
yet, and stores the objects in the format of the new version. The first run
of a new version writes every object once, so it can take a while:

```console
# Show why the site is in maintenance.
root@node1:~# otpme-site maintenance munich
Site 'munich' is in maintenance:
Switched on by hand.
Site is at OTPme <old_version>, this node runs <new_version>.
...

# Bring the site up to the new version.
root@node1:~# otpme-site upgrade munich
...
Site 'munich' stays in maintenance:
Switched on by hand.

# Switch maintenance off again.
root@node1:~# otpme-site maintenance munich off
Switch maintenance of site 'munich' off?: y
```

Maintenance that was switched on by hand stays on after the upgrade, so you
can check the site first. If the upgrade fails or is cut short, run it again;
it goes on where it stopped.

What an admin removed from a base group is not added again, see *Changing a
Base Group* in chapter 15. The upgrades of each version are listed in
`otpme-site(1)`.

Update the hosts after the nodes, in the same way: update OTPme and restart
its daemons with `otpme-controld restart`. A host does not hold up the site
upgrade.

# OTPme

OTPme is a clustered, distributed, multi-site authentication and
authorization system. It combines identity management, PKI, single sign-on,
RADIUS, LDAP, PAM, file shares and backup under a single directory tree.

A user in OTPme does not have one password for everything. They have many
tokens: a YubiKey for the workstation, a password for the WLAN of the
laptop, another one for the mail on the phone. If a device is lost, you
delete its token. All other devices keep working, and no password has to
be changed.

## What OTPme offers

### SSO portal

OTPme comes with an SSO portal. Through it, users reach web applications
such as Nextcloud or SOGo. The portal is an OIDC provider, so any
application that speaks OIDC can be connected.

An application without OIDC can be connected through the SSO helper
(`otpme/web/sso.php`). Like the password manager of a browser, it fills in
the login form of the application with the user name and a one-time
password (OTP). The only thing the application needs is to check the
password with OTPme, through LDAP or RADIUS. The OTP is good for this one
application only. An attacker who took over the Nextcloud server cannot use
it to log in anywhere else.

To log in at the portal, users can use FIDO2 keys, passkeys, tiqr and TOTP.
Users deploy and manage these tokens themselves in the settings of the
portal. The portal can stand in a DMZ: it holds no token secrets.

### Device tokens

A user can make one or more tokens per device, a password or TOTP. With it
a notebook or smartphone gets onto the VPN or the WLAN, or reaches the
groupware (IMAP, SMTP, CalDAV, CardDAV). If a device is lost or stolen,
disable or delete its tokens. All other devices keep working, without a
new password.

### Tokens

OTPme knows passwords, HOTP, TOTP, FIDO2/U2F, passkeys, YubiKey HMAC,
YubiKey GPG, YubiKey PIV, mOTP, SSH keys, tiqr, script tokens, link
tokens (a token that points to the token of another user) and JWT tokens
for programs that use the REST API.
`otpme-token deploy` writes a token onto its hardware. A YubiKey in PIV
mode gets a sign and an encrypt key, and a backup of the keys can be kept,
so a lost key can be replaced.

### Clients and access groups

Every service (a RADIUS NAS, an LDAP application, an application on the
SSO portal) is a client in OTPme, and every client belongs to an access
group. Only the tokens and roles in that group can log in to it. An access
group also sets how long a session lasts and how many may run at once.

### RADIUS

OTPme comes with a FreeRADIUS module. Any application that speaks RADIUS
can be connected, MSCHAPv2 included. The most common use is WLAN with WPA
Enterprise.

802.1X port authentication works too. The OTPme PAM module brings up the
network connection and sends the password, or an OTP made from a YubiKey
in PIV mode, to the RADIUS server. The answer can carry a VLAN. Devices
that cannot log in themselves, such as printers and IP phones, are let in
by their MAC address.

### PAM module

OTPme comes with a PAM module written in Python (pam_python). With it any
Linux host can log in its users with OTPme. It supports passwords, HOTP,
TOTP, FIDO2, YubiKey HMAC, YubiKey GPG and YubiKey PIV.

A YubiKey in PIV mode is recommended. It can do 802.1X, and it keeps the
sign and encrypt keys of the user safe on the key. With them the user can
use SOTP signing and encrypted file shares, and can sign configuration jobs
(see below).

The PAM module also starts the ssh-agent and adds the YubiKey to it, and it
mounts the shares of the user. Offline login works too: the host keeps an
encrypted cache of the login data and checks the login against it when no
node can be reached.

### LDAP server

OTPme comes with an LDAP server (based on ldaptor). Any application that
speaks LDAP can log in its users with OTPme. The users can also be an
address book, for example for SOGo.

The `dc` of the bind DN names the OTPme client, for example
`uid=alice,ou=users,ou=munich,dc=nextcloud,dc=otpme,dc=org`. So the OTP is
good for this one client only, as with the SSO helper.

### REST API

Programs manage OTPme over HTTPS with JSON, for example an HR system that
adds users and disables them when they leave. A program sends the JWT of a
token of type `jwt` instead of a login. It may do what the roles, groups
and ACLs of that token allow, as a user on the command line. Commands that
list or show objects answer with JSON data, and an OpenAPI document lists
every command with its fields. Keys and secrets are left out.

A web application can also check the password or OTP of its users over the
REST API, as a RADIUS server does: the client of the application decides
the access group, and the session ends with its logout password. See
[otpme-restd(8)](https://otpme.readthedocs.io/en/latest/otpme-restd.8/).

### Sites

A realm can have any number of sites, for example one per location. The
nodes of a site form a cluster, with load balancing (LDAP, RADIUS) and
failover (a floating IP).

You can manage all users on the master site, or run each site as its own
administrative area. The secrets of a user stay on the user's site. If one
site is taken over, the secrets of the other sites are not. But this also
means: when the link between two sites is down, only the users of the own
site can log in.

If you do not want that, set up a site trust. Each site is still its own
administrative area, but the secrets are synced to the trusted site, and
that site checks the logins itself. Then a site that is taken over also
gives away the secrets of the sites that trust it.

### Roles

OTPme has a flexible role system. Instead of adding tokens to an
application (an access group) one by one, you make a role, add the role to
the access group, and add the users and tokens to the role. When the users
of the role need another access group, you add the role there, not every
token. A role can go wherever a token can go, and a role can be added to
another role.

### File shares

OTPme can be a redundant file server. Clients mount a share with FUSE. You
can say which users and tokens may use a share, and limit it to some
hosts.

A share can be encrypted. The plain share keys stay on the client, the
server stores only encrypted share keys. The share key can be opened with
a YubiKey in PIV mode, which is the safest way. CephFS is the recommended
storage. NFS works too, but then the storage is not redundant.

### ACLs and ACL groups

Rights in OTPme are ACLs. Every action, for example adding a user, has an
ACL of its own. ACLs can be set on the site, on units and on every object.
To make this easier there are ACL groups, for example `USERMANAGER`. You
give a user the group instead of the single ACLs. You can make your own ACL
groups and change them, so you do not have to hand out single ACLs again.

### Policies

OTPme has several policy types, for example `logintimes` (logins only at
some times), `password` (password quality), `authonaction` (authenticate again
before a sensitive action) and `autodisable` (accounts and tokens for a
limited time). Policies can be set on the site, on units and on objects.

### Digital signatures

OTPme uses digital signatures for more security. For example, a host can
have a user or role as a "signer" that may sign SSH public keys for that
host. An SSH key then only works there when it carries the signature of the
signer.

### SSH key management

OTPme manages SSH public keys in one place, simply and safely. Hosts,
users, tokens and roles are all OTPme objects, so you can assign SSH keys
in a simple and flexible way. When you disable a user, a token or a role,
its SSH keys go away from the hosts.

### Configuration jobs and software bundles

OTPme has a flexible and safe configuration and software management.
Admins make signed jobs, for example to install new software. A host runs a
job only if it is signed by a signer the host trusts.

Software bundles make this easier. You assign a bundle to a host or a user,
so you say once which software a user or host needs. After a fresh install,
one command installs the software the user needs.

### Inventory

Every node and host sends updates about its installed software and its
hardware. You can search this inventory, to make good decisions, for
example for new configuration jobs. You quickly see which hosts still miss
an update or need a reboot, or with one command the serial number of a
machine.

### Remote shell

OTPme gives you a shell on hosts behind a firewall or a NAT gateway. The
connection goes through the master node of the site and is encrypted end to
end. Inside, it is SSH, so you need a valid SSH key. The request must be
signed, so only a user who is a signer on the host can open such a
connection.

### Dynamic groups

On a token, a role or a host you can say which groups of the host a user
gets on login, for example `plugdev`. So you do not have to change the
local groups of a host. This needs the user to log in through the OTPme PAM
module.

### Object changelog

Every object keeps a changelog of its own. One command shows who changed
what on it. When you run a command on an object, you can add a note to the
changelog, for example a ticket number. So you can link a change to other
systems.

### Password manager

OTPme comes with a password manager. The passwords are stored on the nodes
and encrypted and decrypted on the client with a YubiKey in PIV mode. You
can set rights on units and on single passwords. Some hosts can keep an
offline cache of the passwords, so they can be read even when no node can
be reached. A password can be assigned to an OTPme object, for example a
host, so it is quick to find.

### Trash

OTPme has a trash. A deleted object goes there and can be restored from
there.

### Audit log

OTPme keeps a detailed audit log. It can also be sent over the network
(syslog and RELP) to a central log server. Log messages that cannot be
sent, for example because the syslog server cannot be reached, are sent
again later.

### Backup tool

`otpme-tool backup` writes all objects into files. From such a backup you
can restore the whole directory tree or single objects.

### Backup server

OTPme comes with a deduplicating backup system. It backs up and restores
whole hosts, nodes and shares. The backups are stored encrypted on the
backup host. You can set flexible retention times. They are set on the
backup server, not on the machine that is backed up. So an attacker who
took over that machine cannot delete its old backups on the backup server.

### Restore shares

If a share uses the backup mode `tree` (the default), you can make a
restore share for it. Through it the user reaches the old backups and
copies their files back without help. The admin only makes the restore
share and gives it to the user.

### More

- **PKI** — a realm CA, a CA per site, and certificates for nodes and
  hosts. No external CA is needed.
- **Resolvers** — import users and groups from an external source and keep
  them in step.
- **Server scripts** — scripts that run during a login, when a share is
  made or mounted, and before or after a backup.
- **Config inheritance** — most parameters go down from the site to units,
  nodes, hosts, users and tokens; the most specific one wins.

Full architecture, daemon layout and config-parameter reference are in the
[otpme.7](https://otpme.readthedocs.io/en/latest/otpme.7/) manpage.
A hands-on walkthrough is in the
[Getting Started guide](https://otpme.readthedocs.io/en/latest/getting-started/).

## How OTPme is written

OTPme is developed with AI assistance. Code, tests and manpages are written
that way. Large parts have been read and reviewed line by line, others have
not: the backup module is one of them. Which is a further reason for the
warning below — do not run this in production yet.

---

# Installation

> **Warning:** OTPme is alpha software. Do not use it in production. Expect breaking changes, incomplete features and bugs.

The full documentation is at [https://otpme.readthedocs.io](https://otpme.readthedocs.io).
These steps install OTPme on Debian 12 (bookworm, Python 3.11). Every machine of
a realm is either a **node** (a server of the realm) or a **host** (a client
that joins it). Install the same way on both; the pip install variant below
decides what the machine can do.

## Debian packages

Needed on every machine:

```bash
apt-get install python3.11-venv python3-dev build-essential cmake gcc gobjc++ \
    pkg-config python3-pybind11 libacl1-dev libnss-cache liboath0 liboath-dev \
    libpcsclite1 libpcsclite-dev libpq-dev libre2-9 libre2-dev libsystemd-dev \
    postgresql postgresql-server-dev-all redis redis-server redis-tools \
    dbus-x11 fuse3 libpam-python ykcs11 pwgen
```

Only on a node, for RADIUS, the floating IP of the cluster and the mails of
push tokens:

```bash
apt-get install freeradius freeradius-python3 haproxy curl
```

Debian builds the Python module of FreeRADIUS so that it handles one
request at a time. A package built without this limit is on GitHub in
[deploy/freeradius](https://github.com/the2nd/otpme/tree/main/deploy/freeradius).
Its `README`, also in `/etc/otpme/deploy/freeradius/`, says how to install
it and how to build it for another version.

OTPme starts PostgreSQL, Redis, FreeRADIUS and HAProxy itself, with its own
configuration. Stop the services Debian started and keep them from starting
at boot:

```bash
systemctl disable --now postgresql redis-server
# On a node:
systemctl disable --now freeradius haproxy
```

## The OTPme user and NSS

```bash
# OTPme runs its daemons as this user.
useradd -r -U -d /var/lib/otpme otpme
```

Users and groups of OTPme reach the system through libnss-cache. In
`/etc/nsswitch.conf`, add `cache` at the end of the lines `passwd`, `group`
and `shadow`:

```
passwd:         files systemd cache
group:          files systemd cache
shadow:         files systemd cache
```

## Install OTPme

OTPme lives in a venv in `/opt/otpme`. Its programs are in `/opt/otpme/bin`.

```bash
python3 -m venv /opt/otpme
. /opt/otpme/bin/activate
pip3 install cython
```

Then pick the variant for what the machine should do:

| Command | Role |
|---|---|
| `pip3 install otpme` | **host** — client, otpme-agent, PAM, nsscache, offline login. |
| `pip3 install 'otpme[backuphost]'` | **backup host** — a host that takes the backups of nodes, shares and hosts. |
| `pip3 install 'otpme[ssohost]'` | **SSO host** — a host that runs the SSO/OIDC portal. It holds no token secrets, so it can stand in a DMZ. |
| `pip3 install 'otpme[node]'` | **node** — everything, including the two above. |
| `pip3 install 'otpme[node,dev]'` | node plus the tools for development (`pytest`, `coverage`, `ruff`). |

A backup host or SSO host also needs `BACKUP_SERVER="True"` or
`SSO_SERVER="True"` in `/etc/otpme/otpme.conf`, see the backup and SSO chapters
of the Getting Started guide. Without the packages of `ssohost`, controld logs
`Failed to ensure daemon: httpd: No module named 'gunicorn'`.

On a node, `otpme-tool radius test --mschap` sends the NAS-Identifier of
its test request only with a fork of `radius-eap-mschapv2-client`; the
release on PyPI does not send it yet. Install the fork after OTPme. The fork
is version 1.0.4, which `otpme[node]` accepts, so a later
`pip3 install 'otpme[node]'` keeps it; `pip3 install --upgrade` puts the
newer release from PyPI back:

```bash
pip3 install git+https://github.com/the2nd/RADIUS-EAP-MSCHAPv2-Python-client
```

Put `/opt/otpme/bin` on the `PATH` of root, for example in
`/etc/profile.d/otpme.sh`:

```bash
export PATH="/opt/otpme/bin:$PATH"
```

## Configuration files

pip puts the configuration files and the manpages into the venv. Copy the
configuration to `/etc/otpme` and install the manpages:

```bash
cp -a /opt/otpme/lib/python3.11/site-packages/etc/otpme /etc/
cp -a /etc/otpme/otpme.conf.dist /etc/otpme/otpme.conf
otpme-install-manpages
```

In `/etc/otpme/otpme.conf`, set the `pg_ctl` of the PostgreSQL that Debian
installed (15 on bookworm):

```
POSTGRES_PG_CTL_BIN="/usr/lib/postgresql/15/bin/pg_ctl"
```

The PAM module runs in the Python of the system, not in the venv. It finds
the packages of the venv through `/etc/otpme/PYTHONPATH`:

```bash
echo /opt/otpme/lib/python3.11/site-packages/ > /etc/otpme/PYTHONPATH
```

To use a YubiKey with the PAM module, stop the gpg-agent of systemd from
taking the card:

```bash
systemctl --global mask --now gpg-agent.service gpg-agent.socket \
    gpg-agent-ssh.socket gpg-agent-extra.socket gpg-agent-browser.socket
```

## First steps

The [Getting Started guide](https://otpme.readthedocs.io/en/latest/getting-started/)
goes on from here. Its first chapters set up a working realm:

1. **Initialize a Realm** — `otpme-realm init` on the first node. It creates
   the realm, the first site and its CAs, and the admin user `root`. Keep the
   token secret and the PIN it shows; OTPme shows them only once.
2. **Start the Daemons** — `otpme-controld start`, then `otpme-cluster status`.
3. **Allow Local Management Without OTPme Login** — `USE_MGMTD_SOCKET` lets
   root on a node manage OTPme through the local socket.
4. **Configure Management and SSO FQDNs** and their certificates.
5. **Join host1** — `otpme-tool join` on the first host.
6. **Configure PAM on host1** — log in with OTPme.
7. **Site Admin with a YubiKey** — a personal admin instead of `root`.

The DNS records a realm needs are at the start of the guide. A realm for a
first test can also be made with `localhost 127.0.0.1` as FQDN and address,
on one node and without hosts.

## Installing from Git

For development, run OTPme straight from a clone. The venv then holds only
the dependencies, the code comes from the clone:

```bash
python3 -m venv /opt/otpme
. /opt/otpme/bin/activate
pip3 install cython
git clone https://github.com/the2nd/otpme.git /opt/otpme/otpme
cd /opt/otpme/otpme
# Install the dependencies of a node (or of the role you need) ...
pip3 install '.[node]'
# ... and remove OTPme itself from the venv again, then link the programs
# in /usr/local/bin to the clone.
./switch_install.sh git
echo /opt/otpme/lib/python3.11/site-packages/ > /etc/otpme/PYTHONPATH
```

`switch_install.sh git` runs `pip3 uninstall otpme` and links every program
in `/usr/local/bin` to `otpme/bin/command.py` of the clone, which finds the
clone by its own path. The configuration files come from `deploy/` of the
clone, to the places a pip install has them:

```bash
mkdir -p /etc/otpme/deploy
cp -a deploy/otpme.conf.dist deploy/schema deploy/dicts deploy/scripts /etc/otpme/
cp -a deploy/pam /etc/otpme/deploy/
cp -a /etc/otpme/otpme.conf.dist /etc/otpme/otpme.conf
```

> **Warning:** Check that `/opt/otpme/lib/python3.11/site-packages/otpme` is
> not a symlink to the clone. Older setups linked it there. With that link,
> `pip3 install .` writes the files of the package into the clone, and
> `pip3 uninstall otpme` (also the one in `switch_install.sh git`) deletes
> them from it — the whole `otpme/` directory of the clone. Remove the
> link first (`rm /opt/otpme/lib/python3.11/site-packages/otpme`); the
> programs find the clone without it. If it happened, `git checkout -- otpme`
> brings the files back.

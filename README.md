# OTPme

OTPme is a distributed, multi-site authentication and authorization system
that combines identity management, PKI, single sign-on, RADIUS, LDAP, PAM
and file shares under a single directory tree. The machines of the realm are
run from the same tree: signed configuration jobs they fetch themselves, an
inventory of what is on them, and a shell on a host that has no open port.

Its central design principle: every user carries **many independent tokens**
instead of one shared password. A user might unlock their workstation with a
YubiKey in PIV mode, mount an encrypted OTPme file share with the same card,
get onto the wired network through 802.1X with it, connect to WLAN with a
per-device password over RADIUS, and use a dedicated application-scoped
token for CalDAV/CardDAV/IMAP from a smartphone — all managed under one
identity. Lose a laptop, delete that laptop's token; no other device is
affected and no password anywhere needs rotating.

## What OTPme offers

### Tokens

- **Token types** — passwords (Argon2/PBKDF2/HKDF), HOTP/TOTP, FIDO2/U2F,
  WebAuthn passkeys, YubiKey HMAC challenge-response, YubiKey in PIV mode,
  mOTP, SSH keys, `tiqr` (the browser shows a QR code, the phone answers it
  over its own connection), `otp_push` (OTPme makes the OTP and sends it,
  e.g. by mail or SMS), short-lived SSO temp-passwords, script-driven
  tokens for custom auth backends, and *link tokens* that delegate to
  another user's token.
- **Deployment to hardware** — `otpme-token deploy` writes a token onto the
  device it belongs on: a FIDO2 or U2F key, the HMAC or OATH applet of a
  YubiKey, its GPG applet for an SSH key, or its PIV applet with a sign and
  an encrypt key. A PIV deployment can keep an encrypted backup of the
  private keys, locally or on the server, so a lost card can be replaced.
- **Second factors and PINs** — a token can require a second token, and an
  OTP token can require a PIN. In `mode2` the server holds only half of the
  secret and the PIN is the other half, so the PIN is stored nowhere.
- **Signed tokens** — a token can carry signatures, and a host can be told
  to accept an SSH key only when its token is signed by somebody that host
  trusts.

### Who may log in where

- **Access control by client + access group** — every service (RADIUS NAS,
  LDAP consumer, SSO relying party, …) is an OTPme *client* bound to
  an *access group*; only tokens or roles in that group can authenticate.
  Access groups carry per-service session lifetime and parallel-session
  caps, and can be nested into child access groups. The SSO access group
  is an exception — its rights do not cascade to children, so each
  service listed in the SSO portal can be permissioned individually.
- **Roles, groups, units** — role-in-role composition, groups usable as
  sync groups, and a unit tree that most things inherit along.
- **Object-level ACLs** — orthogonal to access groups: fine-grained
  view/modify/delete/enable/disable permissions on individual objects,
  inheritable down the unit tree, assignable to a user/token or a role.
- **Policies** — a pluggable rule engine: `password` (quality / dictionary
  strength), `authonaction` (step-up reauth on sensitive actions),
  `logintimes` (cron-style login windows), `autodisable`
  (time-boxed accounts / tokens), `forcetoken` (restrict which token types
  and methods a service accepts), `idrange` (sequential or random UID/GID
  allocation), `tokenacls`, and `objecttemplates` /
  `default{groups,roles,units,policies}` for zero-touch defaults on
  freshly created objects.
- **Resolvers** — import users and groups from an external source and keep
  them in step.
- **Per-object config inheritance** — most parameters cascade
  site → unit → node/host → user → token, with most-specific match wins.

### How services ask

- **PAM module** for system login, with `nsscache` integration for POSIX
  user/group lookups.
- **RADIUS** via FreeRADIUS (rlm_python module or `otpme-auth` as
  ntlm_auth drop-in) — WLAN, VPN, anything RADIUS-capable, including
  MSCHAP / MS-CHAPv2 (PEAP, EAP-MSCHAPv2) for Windows-flavoured
  supplicants.
- **802.1X port authentication** — the answer can carry a VLAN, assigned to
  a token, a role or along the config cascade. Devices that cannot
  authenticate themselves, such as printers and IP phones, are let in by
  their MAC address (MAB) and get a VLAN of their own.
- **LDAP frontend** (`ldapd`) — external services bind through a familiar
  LDAP interface; the `dc=<client>` component selects which access group
  the bind is scoped to.
- **Web SSO portal with OIDC provider** — front-end can be deployed into a
  DMZ (`ssohost` install) with no backend secrets on the box. OIDC scopes
  are objects of their own and are assigned like anything else, so what a
  relying party learns about a user is a permission and not a setting.
  Users can register a token for themselves at their first login there.
- **Offline authentication** — during an online login, hosts cache the
  token and session data encrypted with an Argon2i-derived key from the
  user's password / PIN / smartcard response. When the server is
  unreachable, hosts authenticate against the local cache with OTP replay
  protection; used OTPs and counters resync back to the server on
  reconnect. Expiry is bounded by both login-age and inactivity.
- **Client-side agent** (`otpme-agent`) — holds session state and, when
  configured, keeps an unlocked YubiKey PIV handler so subsequent
  sign / verify / encrypt / decrypt operations (e.g. mounting an
  encrypted share) don't prompt for the PIV PIN again.

### The realm itself

- **Realms, sites, units** — a distributed topology with intra-site cluster
  replication (`clusterd`) and cross-site synchronisation (`syncd`/`hostd`),
  optional cross-site *trust cascades* for federated login.
- **Built-in PKI** — realm CA, per-site CAs, and node/host certs for
  daemon-to-daemon TLS; no external CA required.
- **File shares** — FUSE-mounted OTPme shares served by `fsd`, with
  optional transparent per-share encryption (share key wrapped per user).
  Shares can be pinned to a *node pool* to control placement and locality.
- **Encrypted backups** to a dedicated backup host, with e-mail reporting.
  Snapshots can be listed, browsed and restored file by file.
- **Restore shares** — a share can be a view of the backups of another
  share. Mounting it mounts the snapshots from the backup host, with the
  snapshot as the top directory, so a user walks back through the days and
  copies their own file out without anybody restoring anything for them. An
  encrypted share stays encrypted: the restore share is given a token of
  the original share, and the share key of that token is what opens the
  snapshots.
- **Server-side scripts** (`scriptd`) — hooks executed during specific
  events: `auth` scripts run inside the authentication flow, `share`
  scripts fire when a share is created or mounted (e.g. to set up
  directories or permissions), and `backup` scripts run as pre/post
  hooks around backup jobs.

### Running the machines of the realm

- **Configuration jobs** (`otpme-deploy`) — install a package, add a
  repository, restart a service, write a file, reboot. A job is signed with
  the sign key of whoever makes it, and what it will do is shown before
  they sign. The host then checks that signature against the signers it
  holds for that kind of job and decides for itself: the realm cannot push
  anything onto a host that did not agree to take it. Hosts fetch their
  jobs, so nothing has to reach in from outside.
- **Inventory** (`otpme-inventory`) — which system a host runs, which
  packages are on it and what hardware it is made of. Searchable, so you
  can see what is out there: the hosts that still have the old openssl, the
  ones on a given release, the ones with a particular model. The hosts an
  answer names are also the list a job can be made for.
- **Remote shell** (`otpme-shell`) — a shell on a host that has no open SSH
  port and that you cannot reach: behind NAT, in a customer network, with a
  broken sshd. Both ends meet at a node and speak SSH to each other through
  it, so whatever carries the session cannot read it. Which key gets you in
  are the SSH keys the host allows for that user anyway.

### Looking back

- **Trash & restore** — a deleted object is not gone. It is moved to the
  trash, where it can be listed, dumped to see what it was, restored, or
  removed for good. A token that is replaced lands there too, so a
  replacement that went wrong can be undone.
- **Audit log** — a dedicated trail of who changed which object,
  independent of the daemon logs. It can be sent to a log server, and a
  configuration job is audited on both ends: on the node that made it and
  on the host that ran it.
- **Object changelog** — each object carries its own history of what was
  changed on it and by whom.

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

Only on a node, for RADIUS and the floating IP of the cluster:

```bash
apt-get install freeradius freeradius-python3 haproxy
```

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

# Changelog

All notable changes of OTPme. The newest version is at the top.
"Unreleased" holds the changes since the last version.

Sections, if a version has any:

- **Incompatible**: read before you update.
- **Security**
- **Added**
- **Changed**
- **Fixed**
- **Removed**

## Unreleased

## 0.3.0a300 - 2026-12-26

### Incompatible

- All users have to log in to the SSO portal once more after the
  update: a session from before is not bound to its login (see
  Security). Update all nodes of a site: as long as one runs the old
  version, a portal login that it handles does not work on the others.

### Security

- SSO portal: the login of a deleted session could go on with another
  session of the same user and token, by somebody who had copied its
  cookies and knew the UUID of the other session. Now each login works
  only with its own session.
- SSO portal: a node of another site could delete nearly any token of a
  user logged in to its portal, not only the device tokens it manages.
  Now the home site of the user checks that the token is a device token
  of that portal.
- OIDC: the access tokens of a client went on working after the client
  was disabled or `disable_oidc` was run for it, until they ran out.
  Now `/userinfo` refuses them, and `/introspect` says they are not
  active, also if another client of the access group asks. If the client
  is enabled again, a token that has not run out works again.
- Mounted backups: a changed client could read a file of a snapshot
  that the user was not allowed to read when the snapshot was made, if
  the permissions of the file in the repository let them. Now a read
  checks the permissions of the snapshot, as opening the file does.
- The auth cache of the RADIUS module (`otpme-client
  enable_auth_cache`) let a user in for longer than
  `auth_cache_timeout`: each answer from the cache started the time
  anew, and after the first one a deleted session no longer ended the
  entry. So a disabled user or an old password still worked as long as
  requests kept coming. Now only a login that authd checked is cached.
  LDAP was not affected.

### Added

- Shares: an alarm when a user changes many files in a short time, as
  ransomware does. Set `share_change_alarm` to a number of files on the
  site, unit or share (default 0: off); `share_change_alarm_window` is
  the time in seconds (default 60). A file that is overwritten, renamed
  or deleted counts once, files made on the same mount do not count.
  The alarm goes to the log and the audit log, and as a mail to
  `share_change_alarm_mail_to` if that and
  `share_change_alarm_mail_from` are set. Nothing is stopped. See
  otpme-share(1).

### Changed

- The audit log has an "AuthZ denied" entry also if a command is
  refused because it is for admins only, e.g. adding a resolver,
  `find_acls` or setting some config parameters. It says
  `reason=admin_required` or `reason=superuser_required`. Before, only
  a missing ACL was logged that way.
- The daemons need less memory: a process they start shares the memory
  of its parent for longer. Before, Python's garbage collector made a
  copy of nearly all of it in each process, which could fill the memory
  of a small node.

### Fixed

- A backup could lose the content of a file with several hardlinks: if
  the directory of its first path was renamed, moved out of the source
  or excluded since the previous snapshot, the other paths still
  pointed to the old one. The backup said nothing, a restore failed
  with "The file of the hardlink is not in the snapshot". The next
  backup stores such files again; snapshots already made stay as they
  are.
- A mounted snapshot of a repository in tree mode could show an old
  symlink target, or the content of another file for a hardlink, if the
  link had changed since the previous snapshot. New snapshots are
  right; a restore was right before, also of the old ones.
- The `list` commands, e.g. `otpme-user list`, reported success if the
  search failed, with the error message in place of the list. The REST
  API answered 200 with `status: true`. Now the command fails, and the
  REST API answers 422 with the message in `error`.
- The `show` commands, e.g. `otpme-user show`, printed columns with
  more than one value, such as the policies, one character per line if
  an older version of the Python package `prettytable` was installed.
- A command such as `list` with a missing argument failed with an
  internal error of mgmtd instead of "Failed to get arguments: ...".
- REST API: stopping `otpme-controld` with Ctrl-C could leave the web
  server of `otpme-restd` behind. It kept port 2032, so the REST API
  did not work any more after the next start, also after a restart or a
  master failover, and the log still said "REST API listening". If you
  see "Address already in use" there, stop the old process once: it is
  called "gunicorn: master [otpme-restd]".
- `otpme-restd` starts its web server again if it is gone.
- The preferred master node (`preferred_master_node`) could start idled,
  racd and restd twice when it came up. The second ones failed with
  "Address already in use", and a failover left the first ones running.
- REST API: a new certificate that could not be loaded, e.g. because the
  disk was full, was not tried again: the old one stayed in use until
  `otpme-restd` was restarted. Now the next reload tries it again.
- The CA of a site could lose its key when the master node of the master
  site changed while it sent the list of sites: the master node of the
  other site wrote the reduced copy over its own CA. Now a node takes
  nothing of its own site from another site. If the log says "Cannot
  update CRL, the CA has no key", restore the CA from a backup.
- One CA without the time of its last CRL update stopped the daily CRL
  update of all CAs of the site.
- `otpme-ca show_config` failed for the CA of another site. Its last CRL
  update is not known here and is now shown empty.

## 0.3.0a299 - 2026-12-23

### Incompatible

- A node no longer sends the cluster key to the cluster daemon of
  another node, but a one-time password made from it (see Security). A
  node with the old version is turned away by one with the new one and
  the other way round. Update all nodes of a site together.
- `otpme-site cluster_key` takes a key of 32 characters or more only.
  A shorter key that is already set keeps working.
- A client signs the SOTP bound to its connection (see Security). A
  node with the new version turns away a signature of an old client,
  and the other way round. Logins to an access group or share with
  SOTP signing need clients and nodes of the same version.
- `otpme-site renew_cert` keeps the key of the site and only makes a
  new certificate for it. A new key needs `--key` now. Who renews
  after the key may have become known to others must add `--key`.
- `otpme-host enable_sync_groups` and `disable_sync_groups` are
  `enable_sync_users` and `disable_sync_users`, and so are their ACLs.
  The switch now turns all sync users of a host on and off: those of
  the host and its roles, of the sync groups and of the sync roles.
  They come without any token, not even their default token, and a
  sync group no longer brings its tokens. Sync roles and the sync
  users of the host count only with the switch on, and only with
  `sync_by_login_token` on: without it the host gets every user
  anyway. A host that had only sync groups on gets every user and
  token now. `otpme-site upgrade` renames the ACLs (upgrade 20) and
  the switch on the hosts. See Sync Configuration in otpme-host(1).

### Security

- A client signed the bare SOTP for an access group or share with SOTP
  signing. A node it logged in to could pass the SOTP and its
  signature on to another node of the site within a minute and log in
  there as the user. Now the client signs the SOTP with a hash of the
  session key appended, as with SSH, smartcard and FIDO2, and the
  signature is good on this one connection only.

- The cluster key of a site went over the wire in the preauth request
  of a connection to clusterd. That request is encrypted with the RSA
  key of the site only, and the outer TLS is classic on OpenSSL older
  than 3.5 (Debian 12). Who records such a connection today could read
  the key once RSA is broken. Now a node sends a one-time password made
  from the key, in its host authentication, inside the encrypted
  session. It is bound to the session key of the connection, so it is
  of no use on any other connection. A session OTP is now also
  compared in constant time.
- A client could ask authd, mgmtd, syncd and clusterd for a session
  without the post-quantum session encryption, with TLS only. These
  daemons now refuse such a client. OTPme clients always ask for it.

### Added

- REST API: the daemon `restd` runs on the master node of a site, on
  port 2032. A program sends `POST /api/v1/<type>/<command>` with a
  JSON body and the JWT of a `jwt` token in access group `MGMT`. The
  command runs as on the command line, with the rights of the token
  and with force; one that wants to ask something is stopped (409).
  The answer is the text of the command, in English. Open are commands
  of user, group, role, token, host and accessgroup, without keys and
  secrets; `GET /api/v1/openapi.json` lists them. Tokens of type hotp,
  totp, motp, password, otp_push, ssh, link and jwt can be added, and
  the password of a token can be set; tokens made with a device on the
  client (fido2, u2f, yubikey) cannot. Commands that list or find
  objects answer with a JSON list in `data` too, and `show` with a JSON
  object for each row of its table. `auth/verify` is an auth request of
  a user with password or OTP for a client, as RADIUS sends it, through
  authd; it answers with the SLP of the session, and `auth/logout` ends
  the session with it. `auth/verify_mschap` is the same for MS-CHAPv2:
  it takes the challenges and the NT response and answers with the
  authenticator response and the MPPE keys of the server, for a
  program that ends MS-CHAPv2 itself; the hash of the password stays
  in restd. A client with addresses takes these requests
  only from them, and a MAC address as username and password (MAB) is
  refused. A connection has 10 seconds for the TLS handshake and the
  headers of each request, so slow clients cannot block restd.
  Policies of type `authonaction` do not apply in restd. The site has
  a name, a certificate and a key for the API: `otpme-site rest_fqdn`,
  `rest_cert` and `rest_key`. A new site gets its site FQDN and a
  certificate of the site CA; `otpme-site upgrade` gives a site from
  before its `mgmt_fqdn` and a certificate (upgrade 21). `otpme-site
  show --fields +rest_fqdn` shows the name. See otpme-restd(8).
- Token type `jwt`, for programs that use the REST API. `add` shows
  its JWT, `gen_jwt` makes a new one and stops the one before,
  `del_jwt` stops it, `test` checks a JWT. A JWT is signed with the
  key of the site; the token keeps only its ID. The token never logs
  in. New ACLs `generate:jwt`, `delete:jwt` and `view:jwt`. See JWT
  Token in otpme-token(1).
- `otpme-token find_clients` and `find_vlans`, and `otpme-role
  find_hosts`, `find_nodes` and `find_vlans`: where a token or a role
  is assigned. Each needs the ACL `find:<type>s` on the token or role.
  Every type that takes a token or a role with `add_token` or
  `add_role` now has its `find_` command.
- A host renews its certificate by itself. `hostd` asks `syncd` on a
  node once an hour. The node decides with `host_cert_renew` (default
  `6M` before the end, at most half of the lifetime). The new
  certificate is kept as pending on the node and in `cert-new.pem` on
  the host. It takes the place of the old one only after the host
  confirmed it with a connection that uses it. A host that stops in
  between finishes the renewal on its next run and always has a good
  certificate. New config parameters for site, unit and host:
  `host_cert_valid` (how long a new host certificate is good, also for
  the join and `otpme-tool renew_cert`), `host_cert_renew` and
  `host_cert_key_renew` (a new key with each renewal, default off).
  `host_cert_renew_at` takes a day (`2026-12-20` or `20.12.2026`):
  every host certificate made before that day is renewed once the day
  has come, with `host_cert_key_renew` with a new key.
  Processes of users, `otpme-agent` among them, take the renewed
  certificate with their next connection.
- `otpme-site renew_cert [--valid <days>] site` renews the certificate
  of the site for the key it has, for a certificate that runs out.
  Nodes and hosts need nothing for it. With `--key [--key-len <bits>]`
  the site gets a new key as well. Both ask first and say what
  follows, see otpme-site(1).

### Fixed

- The RADIUS module had the MPPE keys of MS-CHAPv2 the wrong way
  round: MS-MPPE-Send-Key got the receive key of the server and
  MS-MPPE-Recv-Key its send key. Now they are as in RFC 3079 and
  FreeRADIUS rlm_mschap. This matters only for plain MS-CHAPv2 with
  MPPE encryption, such as PPTP or L2TP VPNs; there the link did not
  work. PEAP and EAP-TTLS take their keys from TLS.
- A site that was deleted and added again with the same name could not
  be reached from the other nodes and hosts: they kept the pinned
  certificate of the old site ("Failed to decrypt preauth key"). A node
  or host that removes a deleted site now removes its certificate in
  `/etc/otpme/ssl/` too, and the next sync pins the new one.
- When the site CA could not make the certificate for `mgmt_fqdn`,
  `sso_fqdn` or `rest_fqdn`, for example without its key, the reason
  was followed by "cannot unpack non-iterable bool object". Now only
  the reason is shown. `otpme-site mgmt_fqdn` and `sso_fqdn` then no
  longer keep the new name with the certificate of the old one, and
  the join of the first node of a site and the realm init stop there
  instead of going on without the certificate.
- `otpme-site renew_cert` with a new key left the config parameters
  that are encrypted with the key of the site unreadable:
  `backup_key`, `backup_repo_password`, `smtp_relay_password`,
  `push_token_api_key` and `push_token_api_password`. Backups stopped,
  and without a copy of `backup_key` the old backups could not be read
  any more. `renew_cert --key` now encrypts them again with the new
  key, and changes nothing when one of them cannot be decrypted.
- After a new key of the site, authd went on signing and decrypting
  with the old one until it was restarted. It now reads the key again
  when it changed.
- After `otpme-site renew_cert` the RADIUS server went on showing the
  old certificate of the site until it was reloaded for another
  reason. It is now reloaded.

- Deleting objects at the same time in the same directory (for example
  several configuration job results of one host) could fail with "No
  such file or directory": one delete removed the empty parent
  directory while another one looked at it. Empty parents are now
  removed only where it can be done.
- Portal settings: the buttons and switches of a token (tiqr, security
  keys, passkeys, TOTP, push) ran out of the page in a narrow window.
  They now go below the name where the line is too short.

## 0.3.0a298 - 2026-12-15

### Incompatible

- The protocol between clients and daemons changed (key exchange,
  encryption and message format). Update all nodes and hosts together.
  An old client can not talk to a new daemon, and the other way round.
- Backup: the snapshot index of a repository has a new format (schema
  4). backupd migrates a repository the first time a backup opens it.
  This takes about 10 to 15 minutes for 16 million entries, and the
  log shows the progress. An interrupted migration goes on at the next
  backup. Until then a restore mount of the repository is refused. An
  older backupd can not open a migrated repository.
- Backup: a new client needs a new backupd. It sends with the new
  backupd commands `blocks_exist` and `store_items` only, and a backup
  to a backup server from before fails with "Unknown command". Update
  the backup servers first and restart them with `otpme-controld
  restart`.
- `otpme-client oidc_sector_identifier_uri` has no `--validate` any
  more: the URI is always fetched now (see Security). A script that
  still passes it fails with an unknown option; leave it out.

### Security

- Offline tokens: a host sends the token counters and used OTPs of
  offline logins back to the node, and the node took the index of
  these objects as the host sent it. A user with an offline login on a
  host of their own could make a counter of their own token count for
  any other HOTP or Yubikey HMAC token, with a very high number and a
  sync time far ahead. That token then refused every login, also after
  a resync. Now the node builds the index itself, the token in the
  object must be the one it is sent for, and a sync time more than 5
  minutes ahead is refused.
- OIDC: the sector identifier URI of a client was fetched only with
  `--validate`. Anybody who may edit one client could put it into the
  sector of another client, get the same pairwise identifiers and match
  its users with their own. Now the URI is always fetched, when it is
  set and when a redirect URI is added, and it must list every redirect
  URI of the client. `--no-validate` skips this and needs the new ACL
  `edit:unchecked_oidc_sector_identifier_uri`. A client whose URI was
  set before without a check now fetches it when a redirect URI is
  added; if the node cannot reach it, set it again with
  `--no-validate`.
- Tokens: after a login with an OTP, the OTP is saved as used, so it
  cannot be used again. If saving failed, the login still worked, and
  the same OTP could be used again until it ran out. Offline, an error
  reading the used OTPs let every used OTP work again. Now the login
  fails in both cases. This affects TOTP, HOTP, MOTP, OATH and
  Yubikey-HMAC tokens.
- Tokens: two logins at the same time with the same OTP both worked,
  on one node or on two. Now only one of them logs in. The check and
  the save of a used OTP run under a lock on the master node. This
  affects TOTP, HOTP, MOTP, OATH and Yubikey-HMAC tokens. For 60
  seconds after a master failover, and while a node cannot reach the
  master, two nodes can still both take the same OTP, see
  otpme-cluster(1).
- OIDC: when the user had to allow a client first, its `max_age` was
  lost on the consent screen. A user who left the screen open longer
  than the client allows got a code without logging in again.
- SSO portal: a password could be set as the SSO token with the link
  of a recovery mail, or in a deploy, even with
  `sso_allow_password_deploy` off. The last step of a deploy or
  recovery now asks whether the token type may be deployed, also for
  a type that was turned off after the first step.
- SSO portal: the account recovery with a FIDO2 key could put the key
  on another FIDO2 token of the user that was not deployed yet, for
  example one an admin added for a VPN. Now it goes to the new token of
  the recovery only.
- OIDC: the URL of the `picture` claim gave the photo of the user for
  good, after a logout, after the consent was taken back and after the
  user was disabled. Now a disabled user gives no photo, and neither
  does a user who took back the consent of a client that asks for one.
  Browsers keep the photo for an hour, not a day.
- SSO portal: the page of the recovery link sent its URL, with the
  token in it, as Referer with each of its requests, and could be
  cached by the browser. Now it sends no Referer and is not cached.
- mgmtd: a connection could still send commands after its session
  expired, until authd removed the session. That is up to a minute, or
  longer when the removal fails. Now mgmtd checks the expiry times of
  the session on every command.
- OTPme no longer needs orjson, because orjson has known security
  problems. fsd and backupd now use the `json` module of Python.
- OIDC: `/end_session` with a valid ID token of another session logged
  out the browser that opened the link, without a question. Now the
  portal asks first, as it does without an ID token. This is for
  clients with `oidc_logout_scope sso`, the default.
- The inner encryption of the connections (inside TLS) is new. The
  client offers its key exchange methods and the daemon picks one. Both
  sides check the offer, so it can not be changed on the way. The only
  method is the hybrid post-quantum X25519MLKEM768. Before, it was a
  fixed P-384 ECDH. The realm session password (RSP) of a realm login
  comes from the same key exchange.
- The messages are encrypted with AES-256-GCM instead of Fernet. The
  binary data of a message is now encrypted and authenticated too. Each
  message has a number: a message that is sent again, left out or
  reordered ends the connection. A daemon no longer takes an
  unencrypted request on an encrypted connection.
- The connections of share mounts to fsd are now encrypted the same
  way. Before, they had TLS only.
- `otpme-trash del`, `restore` and `dump` take only a trash ID as
  OTPme makes it. Before, a path in the ID led out of the trash, and
  `del` removed that directory on every node.
- Backup: a restore mount no longer shows the internal directories
  `tree` and `snapshots` of the repository. Before, a user could read
  the files of every snapshot through them, also of snapshots the user
  has no access to. A snapshot can no longer be named `tree` or
  `snapshots`. A snapshot whose name only starts with these words (for
  example `treehouse`) can be opened again.
- Backup: a restore of a part of a snapshot no longer links a hardlink
  to a file outside of the destination. Before, the restore set owner,
  mode, ACL and xattrs of the snapshot on that file. A hardlink whose
  file is not part of the restore is now restored as a file of its own,
  with the right content. Before, its restore failed.
- SSO portal: the SSO JWT counts only with the session it was made for.
  Before, a JWT whose session had ended (logout, password change, an
  admin deleting it) kept working with any other live session, also
  one of another user. An expired session that is not removed yet no
  longer counts either.
- OIDC: an expired OIDC session that was not removed yet still counted
  for the code exchange, `/userinfo` and `/introspect` (`active` for
  its refresh token). An error while checking the session let a
  refresh issue tokens all the same. Now it is a server error.

### Added

- A node or host whose CPU has no AES instructions (AES-NI) logs a
  warning when it starts. The encryption of the connections then runs
  in software and is slow. A virtual machine with a generic CPU type
  read a share at half speed. Give it the CPU type of the host.

- The TLS of the daemons no longer fixes the key exchange to secp384r1.
  OpenSSL now picks the group. With OpenSSL 3.5 or newer (Debian 13)
  the daemons agree on the hybrid post-quantum group X25519MLKEM768.
  Every connection also saves a round trip: the fixed curve made each
  handshake a HelloRetryRequest. Restart the daemons to use it.

- New config parameter `httpd_access_log` (site, unit, node, host; off
  by default). When it is on, httpd logs one line for each request: the
  peer address, `X-Forwarded-For`, the request, the status and the user
  agent. An SSO host gets it with its sync. httpd reads it when it
  starts.

### Changed

- authd removes expired sessions in a process of its own ("Session
  outdater" in `ps`), once a minute. Before, its main loop did it and
  waited meanwhile, and it loaded all sessions at once.
- Cluster locks (OTP push logins, OIDC `/token`): a node that is not the
  master keeps its connection to the master open for the next lock.
  Before, it made a new connection for every lock.
- A daemon looks for the node or host of a connection once. A backup
  server does not know the hosts, and it looked for the host again with
  every request. A restore from a backup server is about 1.6 times as
  fast now.
- A restore fetches the next blocks while a thread decrypts and checks
  the ones it has. It asks for up to 64 blocks at once (new backupd
  command `retrieve_blocks`), and sends the next request before the
  answer to the last one is read. Files of 1 MiB and more are written
  by a thread of their own, smaller ones right away. Where nothing is
  in the way, a file is written under its name, without a temporary
  file. In a test over a link of 111 MiB/s, a restore of 43,000 small
  files came at 48 MiB/s and one of 1.2 GiB in large files at 104
  MiB/s. With a backup server from before, the client asks for one
  block at a time, as before.
- A large message is received straight into its buffer. Before, a
  message of 16 MB was received in about a thousand pieces, each
  copied once more.
- A backup server should have the socket buffer limits of
  `deploy/sysctl/99-otpme.conf`. backupd asks for a large socket
  buffer, and the kernel gives at most `net.core.wmem_max`. With the
  default of 208 KiB a restore read at 97 MiB/s instead of 105 MiB/s
  in a test.
- `otpme-backup restore` logs "Restoring file" on debug level now, not
  on info.
- A backup encrypts the path of a directory once, not again for each
  file in it. In an incremental backup of 406,000 files that took 5 s
  instead of 21 s in a test. A restore decrypts the paths the same way.
- `otpme-backup start` says at the end what it backed up and how fast:
  files, size, time, files per second, what it read and how fast, and
  what it stored. Before, it said nothing.
- A backup sends its requests ahead and does not wait for each answer.
  It asks whether up to 256 blocks are there in one request (new
  backupd command `blocks_exist`), and sends up to 256 blocks and file
  entries in one request (new backupd command `store_items`). Threads
  hash, compress and encrypt the blocks, and the backup reads the next
  file while the blocks of the one before are hashed. In a test over a
  link of 111 MiB/s, a backup of 1.6 GiB in large files came at 98 to
  103 MiB/s instead of 22 MiB/s, and one of 43,000 small files at 55
  MiB/s instead of 5 MiB/s.
- A backup compresses with zlib level 1, not 6. That takes half the
  CPU, and the packs of the small files in the test above were 10%
  larger. A large block whose start does not compress is not
  compressed at all. Repositories hold blocks of either level.
- backupd has the kernel write a pack to the disk while it fills, each
  32 MiB. Before, the kernel wrote it only when the pack was full, and
  backupd read nothing from the client for up to 2 s.

### Fixed

- ID ranges: two `otpme-tool mass_object_add` runs at the same time
  could give two users or groups the same uidNumber or gidNumber. In a
  range of type `s` an import now goes on after the last number handed
  out, as adding a single user does. Without `enable_id_range_recheck`
  it no longer takes the gaps before that number.
- Backup: a backup to a remote backup server downloaded the whole
  snapshot index of the repository each time, all snapshots of it:
  4.7 GB for a host of 500,000 files. Now it gets only what it needs of
  the last snapshot, 24 bytes per file. The start no longer counts the
  whole index either, which took up to an hour on a cold disk. This
  needs a new client and a new backup server. With an older one of
  them, the backup works as before.
- Each OTPme command run as root set owner and mode of `otpme.key`,
  `otpme.uuid` and some 30 directories again, also when they were
  right. That changed their ctime, so every backup read these files
  again, and other tools that check the ctime saw a change. Now only
  wrong owners and modes are set.
- Sessions: when a session was deleted with its child sessions and one
  of them could not be deleted, this was not reported. The logout and
  "end session" in the portal said it worked, and an OIDC session with
  working tokens could stay. The session is still deleted, but now an
  error names the child sessions that are left.
- OIDC: revoking a consent in the portal said it worked when the
  consent could not be saved, or when an OIDC session of the client
  could not be deleted. The consent or the tokens of the session then
  stayed good. Now the portal reports an error. The sessions are
  deleted also when the consent could not be saved.
- Sessions: when a session could not be saved during a login, the
  login still worked, and its child sessions were made all the same.
  A child session that could not be linked to its parent session
  stayed. In both cases a logout could not reach these sessions, they
  were good until their timeout. Now such a login fails, and a child
  session that is not linked is deleted. A failed login of this kind
  is not counted against the user.
- Sessions: when an access group has `max_sessions` set, a new login
  deletes the oldest session of the token. If that session could not
  be deleted, the login still worked, and the user had more sessions
  than allowed. Now the next oldest session is tried, and the login
  fails if no session can be deleted.
- Tokens: when the new counter of a FIDO2, passkey or HOTP token could
  not be saved after a login, the login still worked. Now it fails.
- OIDC: when the OIDC session could not be written, a client still got
  a code, or tokens that did not work. The code or the old refresh
  token then stayed good for another try. It is a `server_error` now.
- Shares: a file in a share could not be read or written past 4 GiB.
  Files larger than that need a new client and a new fsd.
- Shares: when a file was open twice, closing it once made the other
  open file go by its name. If another client had replaced the file in
  the meantime, it read and wrote the new file. Each open file now has
  its own handle on fsd.
- Backup: a restore mount could not list a snapshot with a name like
  `daily[`, and showed the files of one like `v1+2` with the snapshot
  name still at their end.
- SSO portal: two sessions of one user, logged in with tokens of
  different access groups, could see the app list of the other one
  for up to 30 seconds. The list is cached per login now.
- SSO portal: if the link of an account recovery could not be closed
  after the recovery, this was only a warning in the log. The link
  stays valid until it expires, so it is a critical entry now.
- Backup: an ACL or extended attributes that could not be read were
  left out of the snapshot without a word. A restore that could not
  set the owner, the mode, an ACL or the extended attributes, or could
  not remove an old ACL, said "Restore complete"; the file kept its old
  ACL. Now the backup counts such an entry as not backed up, and the
  restore ends with an error that says what is missing.
- Backup: `verify` said OK and `restore` wrote a file cut off without
  a word when the blocks of a file did not add up to its size in the
  snapshot. Now `verify` fails, and `restore` restores the file with
  what it has and ends with an error that names it in the log. In a
  snapshot made by an older OTPme this can be a file that changed
  while it was read.
- Backup: a snapshot could be marked complete before all of its blocks
  were safely on the disk, and a failed sync of a pack file was only
  logged. After a crash or power cut some files of such a snapshot
  could not be restored. Now the blocks are synced first, and a failed
  sync fails the backup and leaves the snapshot incomplete.
- Backup: when the `chunks` file of a snapshot was missing or cut off,
  `gc`, `delete` of another snapshot and the retention removed blocks
  of that snapshot. It was still listed, but its files could not be
  restored. Now its blocks are read from the snapshot index. If that
  does not know the snapshot either, nothing is deleted and the command
  fails with the name of the snapshot.
- Cluster: when a node could not remove a trash entry, for example on
  a read-only file system, it still told the other node "done". The
  entry stayed on that node for good. Now the other node sends the
  request again until it works, and the error is in the log.
- A change whose transaction could not be saved, for example because
  the disk was full, kept its objects locked until the daemon was
  restarted. Now the change is rolled back and the objects are free
  again.
- The SSO portal on a node: FIDO2, tiqr and push logins were refused
  with "not the SSO portal" in the authd log. The name of a gunicorn
  worker has a colon, and authd did not find the user of the local
  socket connection.
- The SSO portal: a login page or settings page that was open for more
  than one hour no longer asks for a reload. The CSRF token is now good
  as long as the session. If the server refuses a token anyway, the
  page gets a new one and sends the request again. A refused form goes
  back to its page with "The page was open too long. Please try
  again.".
- The SSO portal: "Your session expired. Please log in again." and two
  other messages of the portal were not translated.
- Backup: a file overwritten with the same length and its old mtime set
  back (`cp -p`, `rsync --inplace`, `tar`) kept its old content in the
  new snapshot. A file with a changed ctime is now read again. After a
  `chmod -R` the next backup reads the files once more, but stores
  nothing new.
- Backup: a file of 8 GiB or more broke off the backup, and the
  snapshot stayed incomplete on every run.
- Backup: the data of a snapshot (`DATA` in `otpme-backup list`, the
  report of the backup daemon) is now the size of its files. Before, it
  was only what the backup read, and an unchanged snapshot showed 0 B.
  Old snapshots keep the old value.
- Backup: a file or directory that could not be read was left out with
  only a warning in the log, and the backup was reported as successful.
  Now the log names what is missing, the backup daemon reports the
  backup as failed, and a backup run by hand ends with an error. The
  snapshot is still made, with all the rest. `otpme-backup list` shows
  the number in the status, e.g. `ok (3 not backed up)`.
- Backup: a file that changed while it was read was only noticed by
  its mtime and size, and its entry had the size from before the read.
  Now the ctime counts too, the size is what was read, and the backup
  gives a warning (no failed backup). A file removed while it was read
  is no longer in the snapshot with half of its content.
- OIDC: `/revoke` and `/end_session` answered as if it had worked when
  the session could not be deleted, and the token stayed good. Now
  `/revoke` answers 503, so the client knows the token still exists,
  and `/end_session` shows an error page instead of sending the
  browser back to the client.
- OIDC: `/token` and `/introspect` answer a server error with HTTP 500
  instead of 400. With a 400 a client may throw its refresh token away.
- Logout: a logout whose session could not be deleted on the server
  counted as done, without a word. Now authd and the SSO portal log it,
  and the audit log has `logout_failed`. The browser is logged out as
  before.
- OIDC: a client that asks with `prompt=none` and `max_age`, for a
  login that is too old, gets `login_required` back. Before, the SSO
  portal showed its reauth page, which nobody saw, and the client got
  no answer. `prompt=login none` is now an error (`invalid_request`).
- OIDC: when a client asks `/introspect` about a token of another
  client of its access group, `client_id` in the answer is now the
  client the token was issued to, not the one that asks.
- Object writes: when moving or removing a directory or file, or an
  index write, failed in a commit, the error went to the log only. The
  commit counted as done and its journal was gone, so nothing repaired
  it. A renamed object could not be read any more, a deleted one came
  back with an index rebuild. Now the commit stops there, the journal
  stays, and the replay does the rest.
- A command whose change could not be saved or committed said it was
  done. Now it fails with the error. A commit that failed halfway is
  still finished by the replay.

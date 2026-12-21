# Mokey ChangeLog

## [v2.14.5] - 2026-12-21

- mokey's service account keeps its FreeIPA session instead of signing in
  with Kerberos on every call. Each such call left a credential cache in
  `/run/ipa/ccaches` on the FreeIPA server, hundreds of thousands a week
  with a frequent health check, until the disk filled up (#108, thanks
  @thesefer). Delete the leftover `mokey~*` files there once after
  upgrading

## [v2.14.4] - 2026-12-15

- mokey works with a hand-written krb5.conf that doesn't set
  `forwardable = true`, as is common in containers: every FreeIPA call
  failed with error 2100 "Credential cache is empty" because FreeIPA's
  constrained delegation needs a forwardable ticket. Tickets are now
  forwardable unless krb5.conf says `forwardable = false` (goipa v1.2.2,
  #103, thanks @KaidenP)

## [v2.14.3] - 2026-12-14

- The x86-64 release binaries, `.deb` and `.rpm` packages run on CPUs
  without AVX2 again, such as virtual machines with a baseline CPU model:
  from v2.10.0 to v2.14.2 they exited with SIGILL at startup (#102, thanks
  @Nihlus). The release build had moved to a newer build image; it is now
  pinned, and every release and pull request checks that the binary starts
  on a baseline x86-64 CPU. The container image and the COPR packages were
  not affected
- Go 1.27.5 and golang.org/x/net 0.64.0: fixes GO-2026-7052 and the other
  net/http and HTTP/2 issues of the Go security release

## [v2.14.2] - 2026-12-08

- Signing in with a password an admin just reset now shows the
  change-password form where FreeIPA's web login wrongly answers "invalid
  password" (kinit with FAST armor failing on `kadmin/changepw`): mokey asks
  the KDC whether the password is expired and correct (goipa v1.2.1, #100).
  For such a user a wrong password counts twice towards the lockout. Users
  whose auth type requires FAST, OTP, RADIUS, an external IdP or a passkey
  still see "invalid credentials"
- With `accounts.staged_signup`, a new account keeps its signup password
  on FreeIPA 4.13.6+ and on RHEL 9 builds from 4.13.4-1.el9_9.2 (current
  `freeipa-server` images). FreeIPA now refuses a password expiry past the
  last password change plus the policy's max lifetime; mokey counted from
  activation, so the user had to change the password at first login and
  mokey logged "Failed to clear new-password expiry". mokey now counts from
  the password change at signup
- The demo stand seeds again on these FreeIPA versions: its setup step
  failed with "krbPasswordExpiration is beyond the password policy maximum
  life". The demo realm's global password policy now never expires
  passwords
- Dependencies: goipa 1.2.1, fasthttp 1.81, go-redis 9.24, Google API client
  0.317, branca 2.0.10; Astro 7.4.14, Starlight 0.43.2 and Mermaid 12.4 for
  the documentation site

## [v2.14.1] - 2026-11-25

- Single-use mail links (invite, password reset, account verification,
  email change, OTP recovery) now work once even when submitted twice at
  the same moment; a failed attempt leaves the link usable unless it
  already created the account (#91)

## [v2.14.0] - 2026-11-25

- New `admin.invite_groups` (off by default): the invite form can put the
  invited user into groups the admin sponsors, with an end date when
  `groups.durations` is set (#87, thanks @jameslawfer). Each group is
  checked again when the invite is accepted; a group that no longer
  qualifies is skipped and logged, and the account is still created
- Dependencies: fasthttp 1.79, golang.org/x/net 0.63, Google API client
  0.316; Astro 7.4.13 and Starlight 0.43 for the documentation site

### Upgrade notes

- With `admin.invite_groups` on, mokey's service account adds the invited
  users, so its role needs the `Mokey Modify Sponsored Group Membership`
  permission from the groups guide, even without `groups.durations`

## [v2.13.0] - 2026-11-20

- New `[server.csp]`: extra Content-Security-Policy sources per fetch
  directive, for fonts or images that custom CSS loads from another host
  (#85, thanks @jameslawfer)
- OIDC: a client that requests the `ssh` scope gets the user's FreeIPA SSH
  public keys in the `ssh_public_keys` claim, so Gitea and similar apps can
  sync keys from FreeIPA (#83, thanks @leonitousconforti)
- Admin Apps page (`hydra.manage_clients`, off by default): create, edit,
  rotate the secret of and delete OAuth clients, and choose who may sign in,
  without the Hydra CLI. The secret is shown once and never stored
- Who may sign in to a client can be kept in the client itself (Hydra
  `metadata.mokey`); a `[[hydra.clients]]` entry still wins, then the Apps
  page setting, then `hydra.default_deny`. "Everyone" overrides
  `default_deny`
- Apps catalog: an admin can hide a client from it (`metadata.mokey.catalog`)
- New `hydra.public_url`: shows the issuer and endpoint URLs next to a new
  client secret
- Narrowing a client's access on the Apps page revokes the consents of users
  who lose it, in the background
- Stricter OAuth client checks on the Apps page: client IDs and redirect URIs
- Directory sync attribute rules (`[[sync.google.rules]]`, none by default):
  put Google users into FreeIPA groups by organizational unit, department,
  title, cost center or email domain, and take the groups away when they no
  longer match. The admin Settings tab lists each rule with the users it
  matched and the HBAC and sudo rules that reach its groups. mokey doesn't
  create or change HBAC or sudo rules
- Directory sync: a dry run on `/admin/sync` lists each group addition and
  the rules or Google group behind it, not only the count
- `mokey sync` prints group additions and removals, and `--dry-run` says
  when the brake would hold a real run
- Directory sync: `sync.google.org_units` entries must start with `/`; one
  without it never matched anyone and now stops mokey at startup

### Upgrade notes

- The Hydra consent sweep now starts whenever `hydra.admin_url` is set,
  not only when `[[hydra.clients]]` or `default_deny` limit a client. Each run
  ends after one client-list call when nothing is limited; set
  `consent_sweep_interval = "0"` to turn it off
- A client whose `metadata.mokey` is an empty object is treated as having no
  access rule (`default_deny` applies)
- Directory sync brake: `max_disable_percent` now also counts the accounts
  that would lose a mapped (or rule) group in a run, and holds those
  removals when more than that percent would. When the brake trips on locks,
  it now also holds that run's group removals; group additions still apply.
  Apply on `/admin/sync` approves them together
- Directory sync: rule groups go into the `Mokey Sync Group Membership`
  permission filter like mapped groups
- Nothing else changes unless `hydra.manage_clients` is turned on. For PKCE on
  public clients created on the Apps page, enable
  `oauth2.pkce.enforced_for_public_clients` in Hydra

## [v2.12.0] - 2026-11-17

- Directory sync (`[sync]`, off by default): Google Workspace as an account
  source, ported from google2ipa. Creates, updates, locks, unlocks and
  deletes FreeIPA accounts and maps Google groups to FreeIPA groups, with a
  dry run, a mass-lock brake, lock markers kept in mokey storage (so
  `krbPrincipalExpiration` stays with account expiry), an admin page at
  `/admin/sync`, `mokey sync [--dry-run]` for a CronJob or timer, and a Helm
  CronJob. Synced fields and groups are read-only in the portal. Needs
  sqlite3 or redis storage. See the Directory sync guide, including the
  migration from google2ipa
- Directory sync changes group members through a permission scoped to the
  managed, default and mapped groups (`Mokey Sync Group Membership`), not
  `Group Administrators`. Don't put `Group Administrators` on mokey's role:
  it lets the service account change every group. A run reports groups
  outside the permission as one error and skips their changes
- Moving from google2ipa: the first sync run updates `cn` on every managed
  account whose `cn` differs from the Google full name, a one-time burst of
  updates
- Links in account mails (password reset, verification, email change, OTP
  recovery, invites) only work for their own flow: a link of one kind is
  refused by the others
- Admin People row menu: roomier expiry and sponsor forms that show the
  current value, with a "Clear expiry" action
- A panic in a background task is logged with its stack instead of
  stopping the process
- goipa v1.2.0: typed FreeIPA calls instead of raw RPC; the trusted-AD
  username check uses the IPA domain from `default.conf` instead of the
  lower-cased realm

### Upgrade notes

- Directory sync is off by default. Turning it on needs the FreeIPA
  permission `Mokey Sync Group Membership` (member write, filtered to the
  sync's groups) and user add/modify/disable/enable/delete rights on
  mokey's role, plus sqlite3 or redis storage; `mokey sync` as a separate
  process needs redis (Directory sync guide, `mokey_ipa_sync_groups` in the
  Ansible role). Update the permission's filter whenever `group_mapping`,
  `default_groups` or `managed_group` change; `/admin/sync` lists groups
  outside it
- Where `default.conf` names a domain other than the lower-cased Kerberos
  realm, usernames of trusted AD users are now matched against that domain
- Mail links sent by v2.11 and earlier still work until they expire

## [v2.11.0] - 2026-11-17

- Account lifecycle (`[lifecycle]`, off by default): expiry dates
  (`krbPrincipalExpiration`) shown to the user with reminder mails; the
  sponsor of an account is its FreeIPA `manager`, sees a "People you
  sponsor" section on Groups and extends accounts by `renewal_period`, never
  past their own expiry; optional automatic expiry for sponsored accounts
  with a mass-change brake; admin Lifecycle page and People actions to set
  expiry and sponsor. There is no automatic lock of inactive accounts:
  FreeIPA doesn't see SSH key logins. See the Account expiry guide
- Forward-auth for web apps (`[forward_auth]`, off by default): Traefik,
  ingress-nginx, Caddy, Envoy Gateway and Istio ask mokey, which signs the
  user in and admits them by FreeIPA group or HBAC rule. App sessions are
  rechecked against FreeIPA and revoked on sign-out, password change and
  account disable. Set `server.trusted_proxies` to the proxy; see the
  Forward-auth guide
- Go 1.27.4 toolchain (GO-2026-6859 in net/http) and Fiber 3.7
- Invites can preset the username and name (#76)
- Phone numbers are stored in E.164 form without spaces (+380123456789);
  numbers typed with their own country code are split correctly
- Helpdesk "Inactive" list no longer needs FreeIPA to record logins: last
  activity is the latest of a mokey sign-in, a password change and a
  FreeIPA login read from every server
- Admin People list is paginated (50 per page) and says when only the first
  500 accounts are loaded; search is answered by FreeIPA and no longer
  loads group memberships, so typing a username is fast
- Searching People now runs in FreeIPA: partial email matches need `mail` in
  its user search fields (`ipa config-mod
  --usersearch=uid,givenname,sn,telephonenumber,ou,title,mail`); without it
  only a full address matches
- Slack: an invite message names the inviter and carries the link; the
  sign-up, email-change and OTP-recovery messages carry their links too, and
  names are escaped so they cannot inject formatting or mentions
- Emails: no more "Hi ," without a name, no empty grey box on invites, an
  invite says who invited you instead of describing the admin's device,
  the site name is plain in the header and body (brackets stay in the
  subject), and the "copy the URL" help text no longer breaks words
- mokey keeps its connections to FreeIPA open between requests instead of
  opening a new one for every page
- Security and Passkeys pages ask FreeIPA for the account once instead of
  twice, which takes about 300 ms off each
- A request that times out (408) or fails with another status that has no
  error page no longer logs "template is undefined"; failed requests log
  the username instead of `<nil>` or the whole account, client errors log
  at warn level
- Slack log lines show when a message was sent as a UTC time
- Admin invite form shows email, first and last name and username in one
  row with labels instead of hiding them under "More details"
- Admin: Helpdesk (password expiring and expired, locked out, inactive)
  has its own page; Requests lists only what waits for a decision
- Admin People and Audit log pages warn when `storage.driver` is `memory`:
  the audit log and activity data are lost on restart
- `mokey.toml.sample`: the `[hydra]` examples use TOML syntax, so they
  work when uncommented (#80, thanks @leonitousconforti)
- Security: every portal form posts. Pressing Enter on the password step
  before the page had wired its button (or a password manager submitting at
  once) sent the form as a GET, putting the password in the URL, browser
  history and proxy access logs
- Security: `accounts.block_users` ignores case. FreeIPA accepts a login in
  any case, so a blocked `admin` could sign in as `Admin`
- Captchas are kept in `storage`, so with `storage.driver = "redis"` a
  captcha shown by one replica is accepted by another
- With `storage.driver = "redis"`, mokey refuses to start unless
  `email.token_secret` and `server.csrf_secret` are set: with a generated
  token secret, links mailed by one replica fail on another. Other drivers still generate them when blank and warn that
  emailed links stop working after a restart. A blank `csrf_secret` (as in
  `mokey.toml.sample`) is now generated instead of used as an empty key
- Background sweeps (password expiry reminders, membership expiry, Hydra
  consent sweep) run on one replica per interval instead of on every one,
  so replicas no longer send duplicate reminder emails

### Upgrade notes

- Writing expiry dates needs the optional FreeIPA permission
  `Mokey Modify Principal Expiration` on mokey's role (Install guide,
  `mokey_ipa_expiry_permission` in the Ansible role); only with
  `[lifecycle]` renewal or admin-set expiry. With `renewal_period`, remove
  `manager` from FreeIPA's `User Self service` rule so users can't change
  their own sponsor (Account expiry guide, `mokey_ipa_selfservice_no_manager`
  in the Ansible role); mokey warns at startup while the rule allows it
- The standard install now gives mokey's role the read-only
  `RBAC Readers` privilege, which the startup check of the `User Self
  service` rule needs. Existing installs: `ipa role-add-privilege 'Mokey
  User Manager' --privilege='RBAC Readers'` (the Ansible role adds it);
  without it mokey logs "could not check"
- With `storage.driver = "redis"`, set `server.csrf_secret` and
  `email.token_secret` (the same on every replica) before upgrading, or
  mokey does not start.
- Everyone signs in again once after the upgrade: Fiber 3.7 stores sessions
  under a new storage key, so sessions from earlier releases are not found.
- Phone numbers already stored with a space (+380 123456789) keep working and
  are rewritten without it on the next profile save.

## [v2.10.0] - 2026-11-08

- Time-bound group membership: set `groups.durations` and a join request
  carries an end date; the sponsor approves or shortens it, and mokey removes
  the member in FreeIPA when it ends (revoking Hydra consents, emailing the
  user, writing `group membership expired` to the audit log). Members get
  reminders and can request an extension; `[[groups.rules]]` cap or require
  a limit for chosen groups. Failed removals are retried, counted in
  `mokey_group_membership_expiry_failures_total` and listed on the admin
  Requests page. Off by default; existing memberships are untouched
- COPR packages for RHEL 8, 9 and 10, Rocky Linux and AlmaLinux (EPEL chroots)
  next to Fedora; the Ansible role picks the matching COPR repository
- Guide for moving from upstream ubccr/mokey 0.5 (YAML, MySQL) and 0.6:
  config keys, FreeIPA privileges, storage and what users notice
- Container images are also tagged with the minor version (`2.10`), which
  follows that minor's patch releases
- Notification emails sent after a request (sponsor removal, new sign-in)
  could carry a value from a later request; request values are now copied

### Upgrade notes

- Time-bound membership only: the FreeIPA privilege `Mokey Expire
  Memberships` (commands in [the groups guide](docs/guides/groups.md#time-bound-membership))
  is needed only when `groups.durations` is set, and `storage.driver` must
  be `sqlite3` or `redis`: mokey refuses to start with `memory`. Without
  `groups.durations` nothing changes.

## [v2.9.1] - 2026-11-06

- Documentation site moved to Astro Starlight; old URLs keep working
- Diagrams in the docs use the mokey colours in light and dark themes
- "Skip to content" link as the first stop when tabbing through the portal
- Empty states centre their sentence above the action again
- Removed unused translation strings and dead CSS (no behaviour change)

## [v2.9.0] - 2026-11-06

- New look: slate colour tokens, IBM Plex Sans in 400/500/600, hairline
  cards without shadows, an accent focus ring on keyboard focus and a dark
  theme matched to the light one
- Grouped sidebar (Your account, Access, Administration) with a pinned
  footer holding the user and Sign out; on phones it opens as a menu
- Sign-in and security is a hub: a protection status card (password,
  authenticator app, two-step sign-in) with a next step, a "Ways to sign
  in" list that opens Authenticator app, Passkeys and Password, then
  active sessions and recent activity
- OTP setup is a numbered set of steps
- The admin page is split into Requests (pending sign-ups, OTP recovery
  requests and the helpdesk views), People (invite, user search and list)
  and Audit log. Row actions sit in a menu
- Sign-in card redesigned, with `autocomplete` hints for password managers;
  every page without a session (sign-up, recovery, errors) uses the same
  centred look, and the two-step sign-in links to username and
  authenticator recovery again
- Success messages appear as a toast in the corner instead of pushing the
  page down; errors stay inline above the form they belong to
- Wider content column, with two columns for Profile and Sign-in and
  security on large screens
- CAPTCHA: the instruction comes first, then the picture with a "New
  picture" button that works from the keyboard, then the field
- New "m-key" logo and favicons
- Empty states on lists that used to render blank
- **Upgrade:** a custom `site.css` or template override that targets
  `.profile-tab-nav`, `.nav-pills`, `.login-head`, `.tab-content` or
  `.mokey-user-chip` needs updating; the markup behind those classes
  changed
- **Upgrade:** the admin panel is three pages (`/admin`, `/admin/people`,
  `/admin/log`); links to the old single page land on Requests
- **Upgrade:** operators with `site.templates_dir` overrides of `header.html`,
  `footer.html` or `index.html` must refresh them: the shell depends on
  `$.shell` and on `footer.html` closing its wrappers. `#site-logo` now only
  exists on unauthenticated pages
- Bookmarks to `/password`, `/otp` and `/passkey` still work; the pages are
  now reached from Sign-in and security

## [v2.8.0] - 2026-11-05

- App catalog (`accounts.enable_apps`, off by default, needs Hydra): an
  Apps tab lists the OAuth clients a user can sign in to. Clients limited
  to a sponsored group get "Request access", which queues a join request
  for the sponsors like the Groups tab does
- Outgoing webhooks: `[[webhooks]]` POSTs every audit event as JSON, signed
  with HMAC-SHA256 when a `secret` is set, filtered by `events`. Delivery is
  asynchronous with retries; secrets in event fields are redacted
- `format = "slack"` turns a webhook into a Slack incoming-webhook post
- Read-only JSON API under `/api/v1/` with bearer tokens (`api.tokens`):
  audit events by sequence cursor, pending group requests, the OTP recovery
  queue. Off by default
- Audit log entries now keep their sequence number, level and redacted
  attributes
- Helpdesk view in the admin panel: accounts whose password expires soon or
  has expired, accounts locked out by failed logins and inactive accounts,
  with unlock, password reset and block from the list. New option
  `admin.inactive_days` (default 90). Inactive accounts need FreeIPA to
  record logins, which it does not by default; the view says so
- RPM spec for Fedora COPR (`packaging/rpm`, `.copr/Makefile`): built
  offline from a vendored source tarball, `mokey` user from sysusers.d
- Ansible role (`ansible/roles/mokey`): FreeIPA service principal, role
  and privileges via `freeipa.ansible_freeipa`, RPM install, keytab fetched
  once (`mokey_rotate_keytab` to rotate), templated config, service
- The systemd unit shipped in the deb/rpm packages is hardened
  (`ProtectSystem=strict`, empty capability set, syscall filter, ...) and
  restarts on failure
- **Upgrade:** with the deb/rpm unit only `/var/lib/mokey` is writable;
  move a `sqlite3` database kept elsewhere there
- `mokey.toml.sample` no longer sets a placeholder Slack token, which
  turned Slack messages on for anyone who copied the file
- Install guide: on hosts running sssd, mokey must use the canonical
  `mokey/<fqdn>` principal; the `mokey/mokey` alias fails to log in there

## [v2.7.0] - 2026-11-04

- Redis over TLS with a private CA: `storage.redis.ca_file`, and
  `cert_file`/`key_file` for mutual TLS. Either one turns TLS on; an
  unreadable or invalid file stops mokey at startup
- A storage driver that fails to start now stops mokey with the driver's
  error instead of a generic one
- Several replicas on one Redis no longer lose updates to the session
  index, group join requests or the OTP recovery queue: each rewrite holds
  a short Redis lock. The audit sequence is a Redis `INCR`
- **Upgrade:** a Redis ACL user limited to specific commands now also
  needs `+incr +eval`
- `memory` and `sqlite3` guard the same rewrites with an in-process lock
- Integration tests against the demo stand's FreeIPA and browser tests
  with passkey registration (`test/`), run weekly in CI
- A user's first passkey can be registered on stock FreeIPA: its
  self-service rule may write `ipapasskey` but not the `ipapasskeyuser`
  object class FreeIPA adds on the first passkey, so registration failed
  with "Insufficient access". mokey's service account now adds the class
  (covered by the User Administrators privilege it already needs)
- Removing a passkey reloads the Passkeys tab; the swapped-in list had its
  script blocked by CSP, so registering another passkey did nothing until
  a reload
- Logging moved from logrus to `log/slog`. Lines are still logfmt on
  stderr with the same field names, but levels are upper case
  (`level=INFO`), timestamps carry milliseconds
  (`time=2026-11-04T10:15:00.123Z`), there is no colour on a TTY,
  and a few formatted messages became a fixed message plus fields
  (`msg=Listening url=http://0.0.0.0:8866`). `--loglevel trace` now
  means `debug`. Anything that parses the log lines should be checked
- Secrets are redacted in logs: values under keys such as `password`,
  `otp`, `token` or `*_secret`, and the password of any
  `scheme://user:pass@` URL, including inside error messages. A bad
  `storage.redis.url` no longer prints its password at startup, and a
  malformed OTP URI is no longer logged with its secret
- govalidator replaced by standard library checks; an email address with
  a trailing dot in the domain (`user@example.com.`) is now rejected
- HTTP stack moved to Fiber v3.6.1; Fiber v2 no longer gets security
  fixes. Routes, status codes, cookies and config keys are unchanged.
  Sessions saved in redis or sqlite3 by earlier versions stay signed in.
  New session ids are 43-character tokens instead of UUIDs
- Small differences from the Fiber v3 file server: a directory under
  `/static` answers 404 instead of 403, and static files and `/healthz`
  carry `charset=utf-8` in `Content-Type`
- The rate limiter now also counts `/auth` and `/signup` POSTs rejected
  with an error, such as a missing CSRF token; before only failed
  responses written by the handler counted

## [v2.6.0] - 2026-11-04

- Passkeys are registered for the FreeIPA domain as WebAuthn relying party
  ID, as FreeIPA itself does and SSSD expects. mokey used the portal's host
  name, so passkeys registered in mokey did not work for logins to enrolled
  hosts; users should register them again. mokey must be served at the IPA
  domain or a host name under it to register passkeys (`localhost` for
  testing)
- Per-request interface language: `site.languages` lists the languages on
  offer and each request gets the best match for the browser's
  `Accept-Language`, falling back to `site.default_language`. Emails sent
  in the background or on someone else's action use the recipient's
  FreeIPA `preferredlanguage`. Unset, mokey behaves as before
- `<html lang>` follows the page language instead of always saying `en`
- Translation files outside the built-in set declare their BCP 47 code
  with a top-level `language_code`
- Durations ("1 hour" in emails, "3 hours ago" on pages) are translated,
  with Russian/Ukrainian plural forms; go-humanize is gone
- A test checks that every built-in language has exactly English's keys
  and printf verbs
- Built-in Dutch translation is complete; Russian and Ukrainian are new
  built-in languages
- Documentation site at <https://neverlless.github.io/mokey/> (MkDocs
  Material, built from `docs/`): task guides for password reset, signup,
  OTP tokens, passkeys, OIDC with Hydra, group self-service and the Access
  page, an install page, and comparisons with upstream mokey, noggin, LTB
  Self Service Password and Keycloak
- Companion guide: mokey next to any OIDC provider
- The Docs workflow builds the site with `mkdocs build --strict` on pull
  requests and publishes it to GitHub Pages from `main`; CI skips changes
  that only touch `mkdocs.yml`

## [v2.5.0] - 2026-11-03

- Optional breached-password check against Have I Been Pwned
  (`accounts.check_breached_passwords`, off by default). It uses the
  k-anonymity range API and accepts the password if the API is unreachable
- A user who loses the group that admits them to a `[[hydra.clients]]`
  client has their Hydra consent sessions for it revoked, so their refresh
  tokens stop working: at once for removals made in mokey, and through a
  sweep (`hydra.consent_sweep_interval`, default `1h`) or their next
  sign-in attempt for removals made directly in FreeIPA. The sweep is on
  by default wherever `[[hydra.clients]]` or `default_deny` is configured
- `[[hydra.clients]]` group checks and the Access page count membership
  through nested groups, not only direct membership
- Passwords are checked against FreeIPA 4.13's libpwquality rules:
  required digits, upper- and lowercase letters and special characters
  (negative credits), length credits, `maxrepeat`, `maxsequence`,
  palindromes and `usercheck`. The requirements list shows them, along
  with the dictionary check (`dictcheck`), which only FreeIPA can run
- The password requirements now show when the Password page is first
  opened, not only after a rejected change
- Users who sign in through an external identity provider, RADIUS, or a
  smart card or passkey only see why on the Password page instead of a
  form that cannot work, and get an explanatory email instead of a reset
  link. Active Directory usernames (`user@ad.example.com`, `AD\user`) are
  told to change their password in Active Directory. See
  [Users without a FreeIPA password](docs/configuration.md#users-without-a-freeipa-password)
- mokey uses neverlless/goipa v1.1.0; stage users get their password from
  the typed `stageuser_add` call
- Redis: documented which URL options apply, the minimal ACL and the
  versions tested (Redis 8.10, Valkey 9.1)
- Dependencies: Fiber 2.52.16, fasthttp 1.77.0, slack-go 0.33.0,
  golang.org/x/net 0.62.0. Fiber v2 is now marked deprecated upstream in
  favour of v3; the HTTP stack decision is on the v2.7 roadmap

## [v2.4.3] - 2026-10-26

- mokey uses neverlless/goipa v1.0.0 and calls FreeIPA only through its
  typed calls; the hand-written JSON-RPC requests are gone. No
  configuration changes. Those requests trusted the system CA roots
  instead of the FreeIPA CA in `/etc/ipa/ca.crt`, and admin calls flipped
  the shared service client's session on every call, which could fail a
  concurrent request with a 401. The Access page's HBAC check now
  evaluates every rule, not only the first 100
- The demo shipped without its `mokey.toml`: `.gitignore` hid it, so a
  fresh clone of v2.4.1 or v2.4.2 could not start `examples/demo`

## [v2.4.2] - 2026-10-24

- mokey uses [neverlless/goipa](https://github.com/neverlless/goipa), the
  maintained continuation of ubccr/goipa, at v0.4.0. No configuration
  changes. With `--log-level trace` the old library dumped every FreeIPA
  request, session cookie and body included, so passwords and OTP codes
  reached the log; the new one does not log at all. Kerberos logins now
  read `include`/`includedir` in `/etc/krb5.conf`, so hosts enrolled with an
  ipa-client 4.13 find the KDC without DNS SRV records
- The Access page's "Can I log into…" check reported every host as denied
  (#56). hbactest answers in the top-level `result` object, not in
  `result.result` where mokey read it, so `value` and the matched rules were
  always empty
- Group approvals no longer report success when FreeIPA refused the change
  (#56). `group_add_member` and `group_remove_member` answer HTTP 200 with
  no error and list per-member refusals in `result.failed`, which mokey
  never read: a denied or failed approval cleared the request, was audited
  as approved and mailed the user an approval. Already being in the
  requested state still counts as done. The test FreeIPA now returns the
  shapes a 4.13 server sends, so the tests catch this

## [v2.4.1] - 2026-10-23

- One-command demo: `docker compose -f examples/demo/compose.yml up -d`
  starts a fresh FreeIPA, seeds the mokey service account and demo users,
  enrolls mokey into it and catches its mail in Mailpit. See
  [examples/demo](examples/demo)
- Container self-enrollment (`IPA_ENROLL=true`) works without DNS SRV
  records for the realm. ipa-client-install 4.13 writes `[realms]` to
  `/etc/krb5.conf.d/freeipa-realm`, which the Go Kerberos library behind
  goipa does not read, so mokey found no KDC and restarted in a loop. The
  entrypoint now copies the realm into `/etc/krb5.conf` after enrollment.
  Installs on hosts enrolled with a 4.13 client are still affected when the
  realm has no SRV records; fixed in v2.4.2

## [v2.4.0] - 2026-10-23

mokey can be pulled, verified and installed more easily: an arm64 image,
signed images with SBOMs, provenance for the release archives, and the Helm
chart published as an OCI artifact.

- Container image for linux/arm64 next to linux/amd64. The builder stage
  cross-compiles, so only the runtime stage's package install is emulated
- Container images are signed with cosign (keyless) and carry an SBOM and
  provenance attestation; release archives get an SPDX SBOM and a GitHub
  build provenance attestation. See "Verifying releases" in the README
- The Helm chart is published to `oci://ghcr.io/neverlless/charts/mokey` on
  every release, versioned with mokey. Its `appVersion` had stayed at 2.0.1,
  so an install without `image.tag` ran mokey 2.0.1
- `mokey --version` reports the module version for `go install` builds
  instead of "dev"
- The OIDC client example has its own go.mod: gorilla/mux, negroni,
  pkg/errors and go-oidc v2 are no longer requirements of mokey itself

## [v2.3.1] - 2026-10-22

- Module path is now `github.com/neverlless/mokey/v2`. Go modules require the
  `/v2` suffix for v2+ tags, so the Go proxy rejected every v2.x release:
  `go install github.com/neverlless/mokey@latest` installed v1.9.1 and
  pkg.go.dev showed no v2 version. Install with
  `go install github.com/neverlless/mokey/v2@latest`

## [v2.3.0] - 2026-10-22

Hydra OAuth clients can be limited to FreeIPA groups, the staged-signup
approval queue works again, and the build moves to Go 1.27.3 with the Go
security fixes. Most of this release came from reports by @ads103.

- Hydra OAuth clients can be restricted to FreeIPA groups (#51, proposed by
  @ads103). Optional `[[hydra.clients]]` entries list the groups allowed to
  use a client, and `hydra.default_deny` closes clients without an entry.
  A denied user gets mokey's own 403 page and the consent request is rejected
  in Hydra, without redirecting back to the client. Default behaviour is
  unchanged
- Plain-HTTP mode can listen on IPv6 (upstream ubccr/mokey#175). Fiber
  defaulted to `tcp4`, so `listen = "[::]:8866"` failed without TLS and an
  address like `":8866"` bound IPv4 only. The listener is now dual-stack, as
  the TLS path already was
- Admin → Pending approval stayed empty with `staged_signup` and
  `require_admin_verify` (#46, reported by @ads103). `stageuser_find` omits
  `userclass` unless `all` is set, so every verified signup was filtered out
  of the queue; approving or denying through the API still worked. The
  listing now asks for all attributes, and the test FreeIPA leaves
  `userclass` out of `user_find`/`stageuser_find` results unless `all` is
  set, so the test suite catches this case
- Passkey registration stops with an error when the session cannot be saved
  after the registration challenge is consumed. The save error used to be
  ignored, which left the single-use challenge valid in session storage
- A failed write of a single-use token's "used" marker (password reset,
  account verify, email change, invite, OTP recovery) is logged as an error.
  It used to be ignored silently, leaving the link reusable until it expired.
  Other dropped storage errors are now logged or returned, and CI's gosec run
  no longer excludes G104 (unhandled errors)
- The docker-compose dev environment uses the `mokey.test` domain instead of
  `mokey.local` (#41, Jarl Gullberg). `.local` is reserved for mDNS, and under
  Podman the duplicate DNS answers kept the FreeIPA container from starting.
  Only the dev stack changes; deployed instances are not affected. An existing
  dev stack was provisioned as `MOKEY.LOCAL` and has to be recreated with
  `docker compose down -v`
- Go dependencies updated (#40): go-webauthn 0.18.1, fasthttp 1.74.0,
  gofiber storage (redis 3.6.0, sqlite3 2.3.0), x/net 0.59.0, x/oauth2 0.37.0.
  Building from source needs Go 1.26 or newer
- Go dependencies updated (#45): go-webauthn 0.18.2, fasthttp 1.76.0,
  gofiber storage (redis 3.6.2, sqlite3 2.3.1), prometheus client_golang
  1.25.0, slack-go 0.30.1, gjson 1.20.0, go-humanize 1.1.0, x/net 0.61.0
- Builds use Go 1.27.3 (go.mod `toolchain go1.27.3`; the Docker image
  already built with Go 1.27) and pick up the Go security fixes in
  `net/http`, `net/textproto`, `crypto/tls`, `crypto/x509` and
  `html/template` that govulncheck reports against go1.26.8. Building from
  source still works with Go 1.26. Passkey registration builds the EC public
  key through `ecdsa.ParseUncompressedPublicKey` instead of the `X`/`Y`
  fields that Go 1.26 deprecated

## [v2.2.3] - 2026-09-14

Markup and accessibility fixes in the templates, most of them contributed by
Jarl Gullberg (@Nihlus).

- Unmatched tags in seven templates (#36): a stray `</em>` in the captcha
  hint on the signup, forgot-password, forgot-username, OTP-recovery and
  resend-verification pages, and `</div>` closing before `</form>` on the
  account and password pages
- Inline styles in the email templates quote font names with `'` instead of
  `&quot;` (#37). CSS accepts either, and the escaped form made editors
  report the markup as broken
- `type="username"` and `type="otp"`, neither of which the HTML spec defines,
  are `type="text"` on the login, signup, forgot-password, OTP-recovery and
  resend-verification pages (#39). Browsers already fell back to text, so the
  fields behave as before
- Form labels are tied to their fields with `for`/`id` on the login, signup,
  account, password, admin, access, SSH key and OTP forms, and the captcha,
  user search and access-check fields have visible labels now (#38). Screen
  readers announce each field by its label, and clicking a label focuses its
  field
- The current-password field on the password page is `id="current-password"`.
  `password` is already the id of the tab it sits in, which is also where the
  change-password response is swapped in

## [v2.2.2] - 2026-09-10

Readability fixes for the pages around signing in.

- The confirmation shown after forgot-password, resend-verification, OTP
  recovery, password reset, account verification and signup no longer runs
  out of its card (#34). The sentence sat in a Bootstrap badge, which never
  wraps, and v2.2.1's longer anti-enumeration wording made it overflow. These
  messages are alerts now, balanced so no word is left alone on the last
  line, and the forgot-* pages end with a button back to login
- Primary buttons are readable in the dark theme. Their label stayed
  Bootstrap's white on the lightened dark-theme accent: 2.9:1, and 2.2:1 on
  hover, well under WCAG AA. The label is dark there now (6.2:1, hover 8.4:1);
  the light theme is unchanged

## [v2.2.1] - 2026-09-09

Mail delivery (#31): three separate ways a send could go wrong without
anyone hearing about it.

- SMTP AUTH negotiates a mechanism instead of always sending `PLAIN`. The
  mechanism is picked from what the server advertises after `EHLO`: `PLAIN`
  when offered, otherwise `LOGIN` (not in Go's `net/smtp`, implemented here).
  A server offering neither is refused with an error naming what it does
  advertise, rather than a bare `504 Unrecognized authentication type`
- Credentials are still never sent over a plaintext link, but the refusal now
  names the knob — `email.smtp_tls` — instead of Go's bare "unencrypted
  connection". With the default `smtp_tls = "off"`, setting
  `email.smtp_username` used to fail with nothing pointing at TLS
- The server's answer to the final `.` is read and reported. It was
  discarded, so a message rejected after `DATA` (size, policy, antispam)
  counted as delivered; the session also ends with `QUIT` now
- Signup says the verification email failed instead of sending the user to an
  inbox nothing was delivered to. The forgot-password, forgot-username and
  resend-verification pages deliberately keep their uniform response — a
  delivery error shown only for accounts that exist would be an enumeration
  oracle — but they no longer flatly claim an email was sent

## [v2.2.0] - 2026-09-08

Deployment review release: the fourteen issues raised by the first outside
evaluation, several of which shared a root cause.

- Email tokens: the "issued" marker was written before delivery was attempted
  and never rolled back, so a rejected recipient locked the user out of
  retrying until the token expired. It is now scoped to a resend cooldown
  (`email.resend_cooldown`, default 3 minutes) and cleared when delivery
  fails — this covered password reset, invites and OTP recovery too. The
  account page no longer renders "settings updated" next to a delivery error
- Passwords are validated against the policy FreeIPA actually enforces, not
  only `accounts.min_passwd_*`; the stricter of the two wins. Staged signups
  no longer hand over an account whose password is already expired
- FreeIPA's reason for refusing a password change reaches the user instead of
  an empty error, on the expiry form and at signup — where a rejected password
  had also been leaving a half-created account that blocked the retry
- Password requirements stay on screen when a change is rejected, and are
  shown on the signup and invite forms
- Phone numbers are a country and a national number, validated against E.164,
  with a searchable picker built from the ISO 3166 / ITU-T E.164 tables
- Groups and Access are switchable features (`accounts.enable_groups`,
  `accounts.enable_access`): the tabs and the routes behind them both go
- Email subject affixes are configurable (`email.subject_prefix`,
  `email.subject_suffix`) for gateways that only pass a marked subject
- Fixed: `site.favicon` was ignored — the page linked at the embedded asset
  rather than the route the favicon is served from; a configured `.png` or
  `.svg` now carries the right content type
- Fixed: form fields were drawn in the same colour as the card behind them,
  so they read as inactive. Editable fields are recessed wells with a border
  clearing 3:1 in both themes; read-only values sit flat
- Fixed: cancelling OTP or passkey registration reported a failure
- Fixed: the light/dark toggle moved from beside the logo to the footer
- Go 1.27, and go-webauthn 0.18, which rejects a relying party id that is an
  IP address — reaching the portal that way now explains itself instead of
  failing as a system error

## [v2.1.0] - 2026-08-20

Recovery and account hygiene release.

- OTP recovery: login-page entry, email-confirmed queue, admin approve sets auth-type to password for re-enrollment (enumeration-safe)
- Connected apps: new card on the Security page lists OAuth clients the
  user has granted access to (via Hydra's admin API), with per-app revoke
- Leave group: mirrors the join flow — leave requests go through the same
  sponsor approval queue (FreeIPA only allows a sponsor's own session to
  mutate membership), plus an instant member-removal action for sponsors
  on the groups they manage
- Fixed: the Slack notification for a username reminder omitted the
  username(s) — the email had them, Slack only showed a generic line
- Fixed: the "Forgot Username" success message could overflow its card
  instead of wrapping; added a "Log in" button back to the login page

## [v2.0.1] - 2026-08-18

Visual refresh release.

- Visual refresh: Bootstrap 5.3, IBM Plex Sans/Mono (self-hosted,
  latin + cyrillic), a calmer console look — 1px borders instead of
  shadows, tighter radius, steel-blue accent, monospace for
  identifiers (usernames, IPs, ranges, groups) — and a first-class
  dark mode: toggle in the top bar, follows the system preference by
  default. Custom `site.css` overrides keep working; deployments that
  override templates should re-sync `header.html` (theme init script
  and updated SRI hashes)
- Static asset URLs are versioned (`?v=`) so browsers can no longer pin
  stale CSS against fresh SRI hashes after an upgrade
- Wider console shell; compact list-page action buttons; the admin
  "Unlock" action is now labeled "Clear lockout" to distinguish it from
  Block/Unblock; dropped the subid SSSD hint line

## [v2.0.0] - 2026-08-18

Differentiators release: features no other FreeIPA portal has, driven by
the Aug 2026 demand sweep (see `docs/ROADMAP.md`). All new behavior is
opt-in or permission-free; no breaking changes for existing deployments.

- "What can I access" page: a new Access tab lists the HBAC rules
  (hosts, services) and sudo rules (hosts, commands, run-as) that apply
  to the logged-in user, with a "can I log into host X?" simulator
  backed by FreeIPA's hbactest. Read-only, runs entirely with the
  user's own session — no configuration or extra privileges needed

- Group self-service: any group with FreeIPA member managers shows up as
  joinable on the new Groups tab; users request to join, sponsors approve
  or deny in-app (approval runs with the sponsor's own session — vanilla
  FreeIPA, no server-side extensions). Sponsors get an email on new
  requests, requesters on the decision

- Subordinate ID self-service (`accounts.enable_subid`, default off):
  a "Subordinate IDs" section on the account page shows the user's
  subid range or generates one with a click (`subid_generate`) — for
  rootless podman/docker on IPA-enrolled hosts. One range per user,
  allocation is permanent. Requires the "Subordinate ID
  Administrators" privilege on the service account

- Staged-users signup backend (`accounts.staged_signup`, default off):
  registrations are created as FreeIPA *stage users* instead of
  disabled active accounts, so unapproved signups never appear in the
  active user tree. Email verification (and admin approval with
  `require_admin_verify`) activates the account via
  `stageuser_activate`; denying a registration deletes the staged
  entry. FreeIPA expires the password on activation, so the first
  login goes through the password-change flow. Requires the service
  account to have the "Stage User Administrators" privilege (see
  README). Signups from before the switch finish through the old flow

## [v1.9.1] - 2026-08-17

- Fix: opening `/security` as a full page returned 500 — the page
  template was missing the session/activity variables that the
  htmx-loaded variant received (regression in v1.9.0)

## [v1.9.0] - 2026-08-17

Sessions and notifications release — the account-console features users
expect from Keycloak/Authentik-class portals.

- Active session list on the Security page: browser, OS, IP, and
  sign-in time for every device, with per-session revocation and a
  "Sign out other sessions" action. Revoking deletes the session
  server-side; ownership is enforced through a per-user index
- Recent account activity on the Security page: the user's own slice
  of the audit trail (logins, failed attempts, password/key changes),
  newest first
- Failed logins now appear in the audit trail (admin view included) —
  the audit hook previously ignored error-level events
- Optional new sign-in notification emails (`email.notify_new_login`,
  default off): browser, OS, and IP, sent asynchronously

## [v1.8.0] - 2026-08-17

Account lifecycle release, driven by upstream demand and community pain
points (see `docs/ROADMAP.md` for the research trail).

- Password expiry package:
  - "your password expires in N days" banner in the portal
    (`accounts.password_expiry_warning_days`, default 14)
  - the change/reset/expired-password forms show the effective FreeIPA
    password policy (min length, character classes, history, lifetime)
  - optional expiry reminder emails (`email.password_expiry_reminders`,
    e.g. `[14, 7, 3, 1]`) from a built-in background sweep — replaces
    standalone cron tools like freeipa-pen/ipa-notify
  - **the mokey service account needs the built-in "Password Policy
    Readers" privilege** — see the README setup section
- Account lockout: Unlock action in the admin user list, and users who
  hit the FreeIPA failure-lockout threshold are told the account is
  temporarily locked instead of the generic error
- Admin approval for signups: with `accounts.require_admin_verify`,
  email-verified registrations land in a "Pending approval" queue in
  the admin panel with approve (enables + welcome email) and deny
  (deletes) actions (ubccr#121, ubccr#76)
- Forgotten-username recovery by email at `/auth/forgotuser` —
  enumeration-safe, linked from the login pages (ubccr#134)
- `accounts.enable_captcha` toggle for deployments behind another
  anti-abuse layer (ubccr#155)
- `accounts.otp_readonly_groups`: members see their OTP tokens
  view-only — for orgs issuing hardware tokens centrally (ubccr#146)
- Richer profile editing: display name, work phone, and opt-in login
  shell selection (`accounts.allow_change_shell` + `allowed_shells`)
- Release artifacts are now GPG-signed: `checksums.txt.sig` in every
  release, public key in `docs/mokey-release-signing-key.asc`
  (fingerprint `8898 9195 DE87 B333 6A09 E09F 7DD4 FC45 4196 AE11`) —
  see the README "Verifying releases" section (ubccr#135)
- Password-changed notification emails are now opt-in
  (`email.notify_password_change`, default off)
- Fix: OTP tokens created via mokey were invalid for hours on non-UTC
  servers — notBefore was sent in local time as UTC (ubccr#159)

## [v1.7.0] - 2026-08-17

Upkeep release: the v1.6 audit tooling becomes a permanent CI gate, and
the remaining audit items are closed.

- CI now runs govulncheck, gosec, and staticcheck on every push and PR;
  Dependabot watches Go modules, GitHub Actions, and the Docker base image
- **Security**: nonce-based Content-Security-Policy — `script-src` no
  longer allows `unsafe-inline`; every inline script carries a
  per-request nonce. If you override templates (`site.templates_dir`),
  add `nonce="{{ .cspNonce }}"` to your inline `<script>` tags and
  replace `onclick=` handlers (hyperscript `_=` attributes work)
- **Security**: `hide_invalid_username_error = true` now also hides
  locked and blocked account state on the login form — unknown, locked,
  and blocked usernames are indistinguishable
- OIDC flow tests against a fake Hydra admin API (login, skip, consent
  claims, MFA gate, front-channel logout, session revocation) — server
  package coverage 61.6%

## [v1.6.0] - 2026-08-17

Reliability release: test coverage for the core flows, a security audit,
and the fixes it produced. The "alpha" label is removed from the README.

- Add a handler test suite driving the real application against a fake
  FreeIPA server: login (all outcomes), CSRF, rate limiting, expired
  password, password change/reset with session invalidation, signup and
  email verification, invites, email change confirmation, OTP token
  lifecycle, admin gating — server package coverage 10.7% → 57%
- Security audit (gosec, govulncheck, staticcheck, manual review) —
  report in `docs/security-audit-v1.6.md`; all high/medium findings fixed:
  - **Security**: `X-Forwarded-For` is no longer trusted by default; new
    `server.trusted_proxies` option (IPs/CIDRs) controls which proxies may
    supply forwarded headers. Previously the header could bypass login
    rate limiting and forge audit-log IPs. **Deployments behind a reverse
    proxy should set `trusted_proxies` to keep real client IPs in logs.**
  - **Security**: email tokens (password reset, invite, verify, email
    change) fail closed when the storage backend errors — a broken
    backend no longer disables single-use enforcement
  - **Security**: dependency and toolchain CVE patches — fiber v2.52.12,
    x/net v0.55.0, Go toolchain 1.25.13 (`govulncheck`: 27 reachable
    vulnerabilities → 0)
  - **Security**: `GET /auth/logout` no longer destroys the session
    (logout CSRF); the Hydra front-channel logout path is unaffected
  - Session id is regenerated when an expired-password change logs the
    user in
  - `Strict-Transport-Security` is sent on https responses
- Fix error pages returning HTTP 200 instead of 403/404/500
- Document the username-enumeration trade-off of
  `hide_invalid_username_error` (default unchanged)

## [v1.5.1] - 2026-08-16

- Fix password class counting to match FreeIPA's `util/ipa_pwd.c`: five
  character categories and a repeat penalty only for 3+ identical
  consecutive characters — passwords FreeIPA accepts are no longer
  rejected [ubccr#170](https://github.com/ubccr/mokey/issues/170)
- Fix expired-password change for OTP users: the single-use TOTP code is
  no longer re-used for auto-login (FreeIPA rejected it as a replay and
  showed an error although the password was changed); OTP users are
  redirected to the login page instead [ubccr#127](https://github.com/ubccr/mokey/issues/127)
- README FreeIPA setup: use the canonical service principal in
  `role-add-member` and grant the `System: Read UPG Definition`
  permission required by signup/invites
- Document that `templates_dir`/`static_assets_dir` overrides must be
  refreshed after upgrades [ubccr#150](https://github.com/ubccr/mokey/issues/150)

## [v1.5.0] - 2026-08-16

- Add admin panel (`admin.enabled`, access via FreeIPA group `admin.group`
  or `admin.users` list, enforced server-side)
- Admin invites: send an invite link by email; the invited user completes
  their own profile and the account is enabled immediately — works with
  self-signup disabled
- Admin user management: searchable user list with block/unblock and
  password-reset-email actions
- Admin audit log: last 1000 AUDIT events (logins, password/email changes,
  key/token/passkey changes, admin actions) kept in the existing storage
  backend, 90-day retention
- Email change now goes through the regular Update button on account
  settings; the separate Change control is removed
- One-command local dev environment (`scripts/dev/setup-mokey.sh`) with
  test users and an SMTP debug sink

## [v1.4.0] - 2026-08-16

- Add self-service passkey registration and removal (FreeIPA 4.11+); passkeys
  are stored only in FreeIPA via `user_add_passkey`/`user_remove_passkey`
- Invalidate active sessions on password change
- Upgrade Hydra integration to the v2 admin API (hydra-client-go v26); see
  `docs/hydra-v2-migration.md` for upgrading Hydra v1.x deployments
- Build container image only on version tags and manual dispatch

## [v1.3.0] - 2026-08-15

- Implement Hydra OIDC logout flow — users are redirected back to the
  client's `post_logout_redirect_uri` after logout [ubccr#75](https://github.com/ubccr/mokey/issues/75)
- Add self-service email change with confirmation link sent to the new
  address; the old address is notified after the change [ubccr#100](https://github.com/ubccr/mokey/issues/100)
- Add Keycloak identity broker guide (`docs/keycloak.md`) for SAML-only
  service providers [ubccr#136](https://github.com/ubccr/mokey/issues/136)
- Build container image only on version tags and manual dispatch

## [v1.2.0] - 2026-08-15

- Add multi-language support for the interface and emails; English and Dutch
  built in, custom languages via `site.translations_dir` [ubccr#157](https://github.com/ubccr/mokey/pull/157)
- Publish container image to ghcr.io (`ghcr.io/neverlless/mokey`) with
  optional container-side FreeIPA enrollment
- Add Helm chart (`charts/mokey`) with health probes, ingress, and
  ServiceMonitor support
- Add production docker-compose example
- Add complete configuration reference (`docs/configuration.md`) [ubccr#119](https://github.com/ubccr/mokey/issues/119)

## [v1.1.0] - 2026-08-15

- Project is now maintained standalone (detached from ubccr/mokey fork network)
- Module path renamed to github.com/neverlless/mokey
- Add arm64 (aarch64) release builds [ubccr#172](https://github.com/ubccr/mokey/pull/172)
- Add `accounts.enable_signup` option to disable self-registration [ubccr#156](https://github.com/ubccr/mokey/issues/156)
- Add `server.tls_min_version` and `server.tls_ciphers` options [ubccr#131](https://github.com/ubccr/mokey/issues/131)
- Add `accounts.single_page_login` option — username and password on one page [ubccr#154](https://github.com/ubccr/mokey/issues/154)
- Fix: stopped TLS listener no longer falls through to a plain HTTP listener
- Fix: reject emails with an empty local part during username generation
- Fix: IPv6 SMTP host addresses are now handled correctly
- Add CI workflows, CONTRIBUTING.md, SECURITY.md, and project roadmap

## [v0.6.6] - 2025-11-24

- Modify OIDC payload params (effects Hydra support)

## [v0.6.5] - 2024-10-28

- Update fiber, htmx (v2.0.3), hyperscript (v0.9.13)
- Add config option to hide invalid username error on login [#92](https://github.com/ubccr/mokey/issues/92)

## [v0.6.4] - 2024-05-28

- Update fiber
- Add option to require admin verification [#121](https://github.com/ubccr/mokey/issues/121)
- Fix OTP enabled bug [#125](https://github.com/ubccr/mokey/issues/125)

## [v0.6.3] - 2023-02-09

- Update fiber
- Update hydra go client
- Trim spaces in names when creating/updating account
- Add better error messages for name length
- Add ability to better control log level

## [v0.6.2] - 2023-01-26

- Fix sshpubkey update bug

## [v0.6.1] - 2023-01-26

- Fix account settings update bug
- Add hydra login prometheus counters

## [v0.6.0] - 2023-01-25

- Major re-write. New login flow and template layout
- Upgrade to bootstrap 5
- Remove database dependency
- Switch to using Fiber web framework and htmx frontend
- New email text/html templates
- Add terms of service url to sign up page [#97](https://github.com/ubccr/mokey/issues/97)
- Add better messaging for disabled user at login [#22](https://github.com/ubccr/mokey/issues/22)
- Notification email sent anytime account updated [#82](https://github.com/ubccr/mokey/issues/82)
- Allow configuring default hash algorithm for OTP [#99](https://github.com/ubccr/mokey/issues/99)
- Add user block list [#83](https://github.com/ubccr/mokey/issues/83)
- Make server timeouts configurable [#109](https://github.com/ubccr/mokey/issues/109)

## [v0.5.6] - 2021-05-18

- Add config option to replace unexpired password tokens
- Add email flag to resetpw command
- Relax CSP settings to allow inline images and js
- Add change expired password login flow

## [v0.5.5] - 2021-03-25

- Add security related HTTP headers #55
- Upgrade to latest hydra sdk. Tested against hydra v1.9.2
- Verify nsaccountlock before sending password reset email @cmd-ntrf
- Add option to require admin verification to enable new account @cmd-ntrf
- Restrict username to lowercase and not only number when signing up @cmd-ntrf
- Add option to always skip consent in hydra login flow @isard-vdi

## [v0.5.4] - 2020-07-14

- Fix bug with missing set-cookie header issue #53

## [v0.5.3] - 2019-10-29

- Update Login/Conset flow for hydra v1.0.3+oryOS.10
- Add support for SMTP AUTH (@cdwertmann)
- Implement fully encrypted SMTP connection (@g5pw)
- Fix bug if session keys change or session gets corrupted
- Upgrade to echo v4

## [v0.5.2] - 2018-09-12

- Add option to disable user signup
- Add new command for re-sending verify emails

## [v0.5.1] - 2018-09-12

- Major code refactor to use echo framework
- Add user signup/registration (Fixes #8)
- Add support for new Login/Conset flow in hydra 1.0.0
- Add ApiKey support for hydra consent
- Add CAPTCHA support
- Add Globus support to user account sign up
- Simplify login to be more like FreeIPA (password+otp)
- Remove security questions
- Remove dependecy on krb5-libs (now using pure go kerberos library)
- Update build to use vgo

## [v0.0.6] - 2018-01-09

- Add new OAuth/OpenID Connect consent endpoint for Hydra
- Add support for api key access to consent endpoint
- Add user status command
- Add support for FreeIPA 4.5
- Fix optional security question on password reset for fresh accounts (PR #11)

## [v0.0.5] - 2017-08-01

- Add support for managing SSH Public Keys
- Add support for managing OTP Tokens
- Add support for enabling Two-Factor Authentication
- Refresh UI

## [v0.0.4] - 2015-09-03

- Min password length configurable option
- Add HMAC signed tokens

## [v0.0.3] - 2015-09-02

- Rate limiting configurable option
- Re-locate static template directory
- Add check for empty user name in forgot password

## [v0.0.2] - 2015-08-29

- Add rpm spec
- Set ipahost from /etc/ipa/default.conf

## [v0.0.1] - 2015-08-28

- Initial release

[v0.0.1]: https://github.com/ubccr/mokey/releases/tag/v0.0.1
[v0.0.2]: https://github.com/ubccr/mokey/releases/tag/v0.0.2
[v0.0.3]: https://github.com/ubccr/mokey/releases/tag/v0.0.3
[v0.0.4]: https://github.com/ubccr/mokey/releases/tag/v0.0.4
[v0.0.5]: https://github.com/ubccr/mokey/releases/tag/v0.0.5
[v0.0.6]: https://github.com/ubccr/mokey/releases/tag/v0.0.6
[v0.5.1]: https://github.com/ubccr/mokey/releases/tag/v0.5.1
[v0.5.2]: https://github.com/ubccr/mokey/releases/tag/v0.5.2
[v0.5.3]: https://github.com/ubccr/mokey/releases/tag/v0.5.3
[v0.5.4]: https://github.com/ubccr/mokey/releases/tag/v0.5.4
[v0.5.5]: https://github.com/ubccr/mokey/releases/tag/v0.5.5
[v0.5.6]: https://github.com/ubccr/mokey/releases/tag/v0.5.6
[v0.6.0]: https://github.com/ubccr/mokey/releases/tag/v0.6.0
[v0.6.1]: https://github.com/ubccr/mokey/releases/tag/v0.6.1
[v0.6.2]: https://github.com/ubccr/mokey/releases/tag/v0.6.2
[v0.6.3]: https://github.com/ubccr/mokey/releases/tag/v0.6.3
[v0.6.4]: https://github.com/ubccr/mokey/releases/tag/v0.6.4
[v0.6.5]: https://github.com/ubccr/mokey/releases/tag/v0.6.5
[v0.6.6]: https://github.com/ubccr/mokey/releases/tag/v0.6.6

# authwatch

A small root daemon that watches system authentication events, keeps a
human-readable audit trail, detects suspicious login behaviour, and emails
alerts through the [Brevo](https://www.brevo.com/) transactional API.

- **Audit trail** — every login attempt, method, key and source address.
- **Detection** — brute force, success after failures, username probing,
  unknown public keys, new addresses, root logins.
- **Alerting** — one email per finding, with cooldowns and an hourly cap.
  CRITICAL findings always send, even when the hourly cap is reached.
- **No local MTA** — email is handed to the shared `brevo-alert` command,
  which posts to the Brevo transactional API; credentials are configured in
  `/etc/brevo-alert/brevo.env` for all consumers.

The shipped systemd unit logs records to **systemd-journald**
(`journalctl -u authwatch`), so rotation, retention and access control come
from journald. `--output file` writes `/var/log/authwatch.log` instead.

It replaces the two earlier per-platform scripts:

| Old script | Covered |
| --- | --- |
| `authwatch-journal.sh` | systemd journal (`ssh`, `systemd-logind`) |
| `authwatch-auth-or-secure.sh` | `/var/log/auth.log` / `/var/log/secure` |

Both are now a single `authwatch.sh` with a `--source` switch.

## Overview

```mermaid
flowchart LR
    subgraph Sources
        J["systemd journal<br/>sshd, su, sudo, login, logind"]
        A["auth.log or secure"]
        S["stdin<br/>tests and backfill"]
    end

    subgraph Authwatch["authwatch.sh"]
        P["handle_line<br/>parse event"]
        R["emit_record<br/>audit trail"]
        D["detection rules"]
        F["report_finding<br/>FINDING line"]
        C{"cooldown / hourly cap?"}
    end

    subgraph Outputs
        L["journald, log file<br/>or stdout"]
        AL["brevo-alert --subject"]
        M["Brevo email<br/>+ shared delivery log"]
        ST["state directory<br/>known IPs + cooldowns"]
    end

    J --> P
    A --> P
    S --> P
    P --> R --> L
    P --> D --> F --> C
    C -->|suppressed| L
    C -->|allowed| AL
    AL --> M
    D <--> ST
    C --> ST
```

## What is recorded

| Event | Log `Type` | `Status` | `AuthMethod` |
| --- | --- | --- | --- |
| SSH public key accepted | `SSH` | `SUCCESS` | `publickey` (+ `KeyHash`) |
| SSH password accepted | `SSH` | `SUCCESS` | `password` |
| SSH keyboard-interactive accepted | `SSH` | `SUCCESS` | `keyboard-interactive` |
| SSH password rejected | `SSH` | `FAILED` | `password` |
| SSH keyboard-interactive rejected | `SSH` | `FAILED` | `keyboard-interactive` |
| SSH public key rejected | `SSH` | `FAILED` | `publickey` |
| PAM authentication failure | `PAM` | `FAILED` | `pam` |
| Local logind session opened | `LOGIN` | `SUCCESS` | `session` |
| `su` session opened | `SU` | `SUCCESS` | `session` |

PAM failures are audited but do not feed the brute-force counters: sshd already
logs its own `Failed password` line for the same attempt, and counting both
would double every failure.

Keyboard-interactive covers clients that authenticate through PAM (common when
`PasswordAuthentication no` is set). Journal mode filters by syslog identifier
(`sshd`, `sshd-auth`, `sshd-session`, `su`, `sudo`, `login`, `systemd-logind`),
so local `su`/`sudo` PAM lines are captured as well.

## What triggers an alert

Detection runs in-process on SSH events. Each finding is written to the journal
as a `FINDING` line and emailed once (subject to cooldown and rate cap).

| Rule | Severity | Trigger | Defaults |
| --- | --- | --- | --- |
| `success-after-failures` | CRITICAL | A successful login for a user+IP after repeated failures | ≥5 failures in 600 s |
| `key-unknown` | CRITICAL | Publickey login accepted, but the key is not in a readable `authorized_keys` | — |
| `key-unverified` | WARNING | Publickey login accepted and the key could not be checked (no fingerprint or no readable key file) | — |
| `brute-force-ip` | WARNING | Many failed attempts from one IP | ≥20 in 300 s |
| `brute-force-user` | WARNING | Many failed attempts against one username from any address | ≥20 in 600 s |
| `user-enumeration` | WARNING | Many distinct usernames tried from one IP | ≥20 in 600 s |
| `new-ip` | WARNING | First successful login for a user from an address never seen before | on |
| `root-login` | CRITICAL / WARNING | Successful root login: password or keyboard-interactive (CRITICAL) or key (WARNING) | on |

Defaults live in `/etc/authwatch.conf` (see Configuration).

Finding line in the journal:

```
FINDING severity=CRITICAL rule=success-after-failures user=alice ip=203.0.113.5 summary=alice succeeded after 6 failed attempts from 203.0.113.5
```

```bash
journalctl -u authwatch -g 'FINDING severity=CRITICAL'
```

## Requirements

- Linux with bash 4.2 or newer.
- `root` (journal access, `/run` lock, state and log writes).
- `brevo-alert` on `PATH`, installed and configured with
  `/etc/brevo-alert/brevo.env` (it supplies the HTTPS/curl + jq transport).
- One event source: `journalctl` (systemd) or `/var/log/auth.log` /
  `/var/log/secure`.
- `ssh-keygen` (openssh-client) for resolving key fingerprints.
- A Brevo account with a verified sender and an API key (only for alerts).

### Platform support

The daemon targets systemd-based Linux with glibc. There is no distro-specific
code; it probes both unit names and both auth-log paths.

| Platform | Event source | Status |
| --- | --- | --- |
| Debian 10+, Ubuntu 18.04+ | journal (`sshd` identifier) or `/var/log/auth.log` | supported |
| RHEL/CentOS/Rocky/Alma 8+, Fedora | journal (`sshd` identifier) or `/var/log/secure` | supported |
| RHEL/CentOS 7 | journal (`sshd` identifier) or `/var/log/secure` | supported; systemd 219 handled |
| openSUSE/SLES, Arch | journal | expected to work, not exercised here |
| Alpine, Devuan, Void, Gentoo/OpenRC, NixOS | — | not supported without adaptation |

On non-systemd systems there is no `journalctl`; `--source authlog` can work only
if a compatible auth log exists and `bash`, `getent`, `flock` and (for alerts)
`brevo-alert` are installed. Non-FHS distributions such as NixOS need path
changes.

SELinux is not specially handled. The shipped unit runs as root and can write
state and `/var/log/authwatch.log` and execute `brevo-alert` (which writes
`/var/log/brevo-alert.log`) under the default unconfined service domain; a
confined/custom policy needs matching rules.

## Installation

```bash
# 0. Shared delivery command (install from the brevo-alert repo first):
#    /usr/local/bin/brevo-alert + /etc/brevo-alert/brevo.env (600 root)

# 1. Dependencies
apt install openssh-client               # Debian/Ubuntu
# dnf install openssh-clients            # RHEL/CentOS

# 2. Files
install -m 755 authwatch.sh /usr/local/bin/authwatch.sh
install -m 644 authwatch.service /etc/systemd/system/authwatch.service
install -D -m 644 README.md /usr/local/share/doc/authwatch/README.md

# 3. Detection tuning (no credentials; defaults are fine for most hosts)
install -m 600 config.example.conf /etc/authwatch.conf
$EDITOR /etc/authwatch.conf

# 4. Start
systemctl daemon-reload
systemctl enable --now authwatch

# 5. Prove email works (delegates to brevo-alert --test)
authwatch.sh --test-alert
```

Brevo credentials, sender and recipient are configured only in
`/etc/brevo-alert/brevo.env`, shared with the other alert producers on the
host. If `brevo-alert` is missing, authwatch still writes the audit trail and
`FINDING` lines but disables email with a warning.

Check the daemon:

```bash
systemctl status authwatch
journalctl -u authwatch -f
journalctl -u authwatch -g FINDING
```

If you migrated from the old two-script setup, remove its flat log and
logrotate rule once you no longer need them:

```bash
rm -f /var/log/login_attempts.log /etc/logrotate.d/login-monitor
```

### Migrating from `login-monitor`

The project was previously named `login-monitor`. If an earlier build is
installed, move its config and state before starting `authwatch`:

```bash
systemctl disable --now login-monitor
mv /etc/login-monitor.conf /etc/authwatch.conf
mv /var/lib/login-monitor /var/lib/authwatch
rm -f /etc/systemd/system/login-monitor.service
systemctl daemon-reload

# install authwatch.sh + authwatch.service (steps above), then:
systemctl enable --now authwatch
authwatch.sh --test-alert
```

## Configuration

`/etc/authwatch.conf` holds detection tunables only and is a shell fragment
sourced by the daemon. It must be a regular file owned by the user running
authwatch (root for the unit) and must not be group/world accessible (use mode
`600`); an unsafe config is rejected before it is sourced. Missing config is
allowed (thresholds at defaults; delivery is controlled by `--no-alerts`,
`--alert-dry-run`, and the shared command). CLI options always take precedence
over config assignments.

Brevo delivery settings (`BREVO_API_KEY`, `BREVO_SENDER_EMAIL`,
`ALERT_RECIPIENT_EMAIL`, optional `BREVO_SENDER_NAME`) live in
`/etc/brevo-alert/brevo.env` and are owned by `brevo-alert`.

| Variable | Default | Meaning |
| --- | --- | --- |
| `BRUTE_IP_COUNT` | `20` | Failed attempts from one IP that trigger an alert |
| `BRUTE_IP_WINDOW` | `300` | Seconds for the brute-force window |
| `BRUTE_USER_COUNT` | `20` | Failed attempts against one username from any address that trigger an alert |
| `BRUTE_USER_WINDOW` | `600` | Seconds for the per-username brute-force window |
| `FAILS_BEFORE_SUCCESS` | `5` | Failures for a user+IP that make the next success critical |
| `SUCCESS_FAIL_WINDOW` | `600` | Seconds for the failure-then-success window |
| `ENUM_USER_COUNT` | `20` | Distinct usernames from one IP that trigger an alert |
| `ENUM_WINDOW` | `600` | Seconds for the username-probing window |
| `ALERT_COOLDOWN` | `1800` | Seconds before the same rule+user+IP can email again (`0` = off) |
| `MAX_ALERTS_PER_HOUR` | `6` | Hourly cap for WARNING email; CRITICAL always sends (`0` = unlimited) |
| `NEW_IP_ALERTS` | `1` | Alert on a user's first login from a new address |
| `ROOT_LOGIN_ALERTS` | `1` | Alert on successful root logins |
| `AUTHLOG_BACKFILL_LINES` | `0` | Lines replayed from the auth log when authlog mode starts |

If `brevo-alert` is not on `PATH`, alerting is disabled with a warning at
startup — detection and the audit trail continue. Shared configuration or
transport errors from `brevo-alert` (exit status 2 or 1) are logged as delivery
failures; they never stop the daemon.

## Alert delivery

- **One email per finding.** A sustained attack produces one email per
  `rule+user+IP` per `ALERT_COOLDOWN`, capped at `MAX_ALERTS_PER_HOUR`.
  CRITICAL findings ignore the hourly cap (their cooldown still applies), so a
  burst of WARNINGs cannot silence a compromise alert.
- **Suppressed alerts are still findings.** The `FINDING` line is always
  journaled, even when cooling down, rate-limited or running with
  `--no-alerts`.
- **Delivery failures never stop monitoring.** The failed send is reported to
  stderr/journald, details are appended by `brevo-alert` to
  `/var/log/brevo-alert.log`, and the daemon continues. The record was already
  written, and journald buffers events while a send is in flight.
- **Dry run** — `--alert-dry-run` calls `brevo-alert --subject ... --dry-run`,
  which prints the full email instead of sending it, and writes no persistent
  state (baselines and cooldowns are untouched, and the shared log is not
  touched).

Subject and body:

```
Subject: [debian] CRITICAL authwatch: alice succeeded after 6 failed attempts from 203.0.113.5

2026-12-14 06:44:07 — authwatch on debian

Severity: CRITICAL
Rule:     success-after-failures
User:     alice
Source:   203.0.113.5

alice succeeded after 6 failed attempts from 203.0.113.5

6 failed attempts from 203.0.113.5 were followed by a successful publickey login for alice within 10 minutes.

(Automatic message from authwatch.sh on debian)
```

Delivery results and failures are appended by `brevo-alert` to
`/var/log/brevo-alert.log` (mode `600`, root:root), rotated by
`/etc/logrotate.d/brevo-alert` installed with the shared tool. Authwatch does
not write a separate alert log. Failure detail from the Brevo API is in that
shared log; authwatch logs rate-limit suppression in its own audit output.

## Usage

```
authwatch.sh [options]

  --source SOURCE      auto (default), journal, authlog, stdin
  --log-file PATH      Audit log destination (default: /var/log/authwatch.log)
  --output MODE        file (default) or stdout
  --key-dir DIR        Directory with per-user authorized_keys files (repeatable,
                       replaces the default list)
  --config PATH        Detection tuning config (default: /etc/authwatch.conf)
  --state-dir PATH     Baseline and cooldown state (default: /var/lib/authwatch)
  --no-alerts          Detect and journal findings, but send no email
  --alert-dry-run      Print alert emails (via brevo-alert --dry-run)
  --test-alert         Send a test email through brevo-alert and exit
  --no-lock            Skip the single-instance lock (one-off/backfill runs)
  -h, --help           Show help
```

Examples:

```bash
# Normal daemon use: pick journald or auth.log automatically
authwatch.sh

# What the systemd unit runs: records go to journald
authwatch.sh --output stdout

# Opt back into a flat file
authwatch.sh --output file --log-file /var/log/authwatch.log

# Replay a file: full detection and email rendering, nothing sent
authwatch.sh --source stdin --output stdout --alert-dry-run < sample.log

# Detection only, no email (still journals FINDING lines)
authwatch.sh --no-alerts

# Check the shared Brevo delivery command
authwatch.sh --test-alert

# Non-standard per-user key directory
authwatch.sh --key-dir /etc/ssh/keys --key-dir /srv/keys
```

## Log format

One line per event. Under journald each line is prefixed by journald metadata:

```
Dec 14 06:44:07 host authwatch.sh[812]: [2026-12-14 06:44:07] SSH - User: alice, IP: 203.0.113.5, Status: SUCCESS, AuthMethod: publickey, KeyHash: 256 SHA256:owz7...Qw alice@laptop (ED25519)
Dec 14 06:44:07 host authwatch.sh[812]: [2026-12-14 06:44:07] SSH - User: bob, IP: 198.51.100.7, Status: FAILED, AuthMethod: password
Dec 14 06:44:07 host authwatch.sh[812]: [2026-12-14 06:44:07] PAM - User: alice, IP: 192.0.2.11, Status: FAILED, AuthMethod: pam
```

Extract just the records:

```bash
journalctl -u authwatch -o cat | grep -v '^FINDING '
```

`KeyHash` is the matching line from the user's `authorized_keys` as printed by
`ssh-keygen -l`, or `N/A` when the presented key is not found in any configured
key file.

With `--output file`, the log file is created with mode `640`, owned by
`root:adm` (or `root:admin`, `root:wheel`, `root:root`, whichever group exists
first).

## State

Persistent state lives in `/var/lib/authwatch/` (mode `700`, files `600`):

| File | Purpose |
| --- | --- |
| `known_ips.tsv` | `user<TAB>ip<TAB>first_seen` — baseline for the `new-ip` rule |
| `cooldowns.tsv` | `rule\|user\|ip<TAB>until_epoch` — survives restarts |

Both are written atomically or append-only and are safe to delete to rebuild the
baseline (the next login from each address will alert again). Detection windows
(brute force, enumeration, success-after-failures) are in-memory and reset on
restart; fixed windows are anchored at the first matching attempt.

## How it works

### Call flow

```mermaid
flowchart TD
    A["main(args)"] --> B["parse_args / validate_config"]
    B --> C["load_config + validate_tunables"]
    C --> D{"--test-alert?"}
    D -->|yes| E["run_test_alert"]
    D -->|no| F["init_alerting + ensure_state_dir"]
    F --> G["ensure_log_file + acquire_lock"]
    G --> H["load_state (known IPs, cooldowns)"]
    H --> I{"find_event_source"}
    I -->|journal| J["run_journal_source"]
    I -->|authlog| K["run_authlog_source"]
    I -->|stdin| L["read_lines"]
    J --> L
    K --> L
    L --> M["handle_line"]
```

### Detection flow

```mermaid
flowchart TD
    L["handle_line<br/>parse + NOW"] --> R["emit_record<br/>audit first"]
    R --> S{"event"}
    S -->|SSH publickey success| T["key-unknown / key-unverified"]
    S -->|SSH success| U["success-after-failures<br/>new-ip / root-login"]
    S -->|SSH failure| V["brute-force-ip<br/>brute-force-user<br/>user-enumeration"]
    T --> F["report_finding"]
    U --> F
    V --> F
    F --> J["journal FINDING line"]
    F --> C{"cooldown / hourly cap"}
    C -->|suppressed| X["journal only"]
    C -->|pass| Y["brevo-alert --subject"]
    Y -->|send| M["Brevo email"]
    Y --> Z["/var/log/brevo-alert.log"]
```

### Startup order

1. `parse_args` / `validate_config` — CLI only, no side effects.
2. `load_config` / `validate_tunables` — validates ownership and permissions
   of `/etc/authwatch.conf`, sources it (missing config is allowed), restores
   CLI options, and rejects invalid numbers.
3. `init_alerting` — sets the host name and disables email with a warning if
   the shared `brevo-alert` command is missing (`--alert-dry-run` is exempt).
4. `ensure_state_dir` / `ensure_log_file` — `700`/`640` permissions.
5. `acquire_lock` — `flock` on `/run/authwatch.lock`; a second instance
   exits instead of running twice (the old `pidof` check was racy).
6. `load_state` — known addresses and cooldowns.
7. `find_event_source` — `auto` prefers the journal when `journalctl` exists and
   an `ssh`/`sshd`/`systemd-logind` unit is loaded, otherwise the first existing
   auth log.

### Event matching

`handle_line` tests the line against each known pattern in order and returns as
soon as one matches, so each line costs one pass instead of the previous six
`grep -o | cut` subshells:

| Pattern | Fields written |
| --- | --- |
| `Accepted publickey for USER from IP` | `SSH SUCCESS publickey`, key hash looked up |
| `Accepted password for USER from IP` | `SSH SUCCESS password` |
| `Accepted keyboard-interactive[/pam] for USER from IP` | `SSH SUCCESS keyboard-interactive` |
| `Failed password for [invalid user ]USER from IP` | `SSH FAILED password` (user, not `invalid`) |
| `Failed keyboard-interactive[/pam] for [invalid user ]USER from IP` | `SSH FAILED keyboard-interactive` |
| `Failed publickey for [invalid user ]USER from IP` | `SSH FAILED publickey` |
| `... authentication failure ... user=U rhost=IP` | `PAM FAILED pam` |
| `New session N of user U` | `LOGIN SUCCESS session` |
| `su... session opened for user U(...)` | `SU SUCCESS session` |

Key resolution only happens for a **successful** publickey login. Files
searched for `USER`:

1. `~USER/.ssh/authorized_keys` (home directory from `getent passwd`)
2. `<key-dir>/USER` for every `--key-dir` (defaults: `/etc/ssh/authorized_keys`,
   `/shared/ssh_keys`, `/opt/ssh/authorized_keys`)

`ssh-keygen -l` output is cached per file and mtime, so repeated logins by the
same user do not re-fork `ssh-keygen`.

## Behaviour changes from the old scripts

- **Alerting added** — brute force, success-after-failures, username probing,
  unknown keys, new addresses and root logins, delivered through the shared
  `brevo-alert` command with cooldown and rate limiting here.
- **One script instead of two**, selected with `--source`. `auto` prefers the
  journal on systemd hosts.
- **`invalid user` bug fixed**: `Failed password for invalid user admin` used to
  be logged as user `invalid`; it now logs `admin`.
- **`KeyHash: N/A` is actually emitted** when no key matches. The old
  `echo | grep | head || echo N/A` pipeline always reported success, leaving an
  empty field.
- **Key matching is literal**, not a regex, so `+`, `/` and `.` in fingerprints
  cannot cause false or missed matches.
- **No key enumeration on failed logins.** The old code ran `ssh-keygen` and
  scanned four directories on every failure (a fork-heavy amplification target
  under brute force) and wrote misleading `PossibleKeyHashes`. Failures now
  record only the user, IP and method.
- **Hardcoded `/home/martin`, `/home/jump` paths removed.** They could never
  match anything, because the loop appended the username to a path that already
  ended in `authorized_keys`. Use `--key-dir` for custom key stores.
- **The journal backend matches syslog identifiers, not units.** `sshd`,
  `sshd-auth`, `sshd-session`, `su`, `sudo`, `login` and `systemd-logind` are
  followed, so `su`/`sudo` PAM events in per-session scopes are no longer
  missed. The `ssh.service`/`sshd.service` unit check only decides whether the
  journal is usable, so the backend still works on RHEL/CentOS.
- **`pidof` replaced with `flock`**; the systemd unit now uses
  `Restart=on-failure` + `RestartSec=5s` instead of `Restart=always`, so a
  misconfiguration no longer produces a tight restart loop.
- **`read -r` / `IFS=`** is used for log lines, so backslashes are no longer
  mangled.
- **Startup backfill**: `--since -5min` re-reads recent journal records instead
  of `--since now`, so events during a restart are not lost.
- Record format keeps the old shape, so existing log consumers keep working.
  Successful publickey logins always use the `KeyHash` label (the auth.log
  script used `UsedKeyHash`), and `AuthMethod` is included for every event that
  has one.

## Operations

### Retention

Records live in the journal, so retention is controlled by journald
(`/etc/systemd/journald.conf`):

- `SystemMaxUse=`, `SystemMaxFileSize=`, `MaxRetentionSec=` cap disk usage.
- `journalctl --vacuum-time=90d` / `--vacuum-size=1G` prunes on demand.
- `Storage=persistent` keeps records across reboots; `volatile` loses them.
- `NEW_IP` baselines and cooldowns are separate, in `/var/lib/authwatch/`.

Shared delivery logs are rotated by `/etc/logrotate.d/brevo-alert` (installed
with the `brevo-alert` repo). No restart is needed after rotation because each
write reopens the log.

### Flat-file mode

If you prefer `/var/log/authwatch.log`, remove `--output stdout` from
`ExecStart` in the unit (the script then defaults to `file`) and add:

```
/var/log/authwatch.log {
    weekly
    rotate 12
    compress
    missingok
    notifempty
    create 640 root adm
}
```

No restart is needed because each record reopens the audit file for append.
`tail -F` handles rotation of the source auth log itself.

### Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| `no usable event source found` | No `journalctl` and no `/var/log/auth.log`/`secure`; pass `--source`. |
| `no SSH or logind units found in the journal` | Unusual unit names; check `systemctl list-units | grep -E 'ssh|logind'`. |
| `alerting disabled: shared delivery command 'brevo-alert' not found...` | Install `brevo-alert` and keep `/usr/local/bin` on `PATH`. |
| `delivery failed: ... (brevo-alert rc=2)` | Invalid/missing `/etc/brevo-alert/brevo.env` or usage error; run `sudo brevo-alert --test --dry-run`. |
| `delivery failed: ... (brevo-alert rc=1)` | API key, verified sender, or network; see `/var/log/brevo-alert.log`. |
| `test alert delivery failed` | Shared test failed; inspect `sudo brevo-alert --test` and `/var/log/brevo-alert.log`. |
| `config ... has insecure mode` / ownership error | `chown root:root /etc/authwatch.conf && chmod 600 /etc/authwatch.conf` (same for the shared config, owned by `brevo-alert`). |
| Finding in journal but no email | Cooldown, hourly cap (WARNING only), `--no-alerts` or `--alert-dry-run`. |
| `another instance is already running` | Stale service plus a manual run; stop one. |
| `KeyHash: N/A` on every login | Key file location not covered; add `--key-dir`. |

### Testing

The offline suite uses `--source stdin --alert-dry-run --no-lock`, temporary
config/state paths, a stub `brevo-alert` supplied through `BREVO_ALERT_BIN`,
and never sends email:

```bash
./tests/run-tests.sh
```

It covers parsing, brute force, success-after-failures, username enumeration,
root logins, known/unknown keys, new-address baselines, in-run and persisted
cooldowns, dry-run state isolation, missing config, shared delivery arguments
and the test-alert path. The script is also safe to `source`: `main` only runs
when executed directly (`BASH_SOURCE[0] == $0`).

## Limitations

- **Auth events only.** It does not watch file integrity, processes, kernel
  modules or outbound traffic; use `auditd`, AIDE or Wazuh for that. It also
  does not block attackers — `fail2ban`/`CrowdSec` are better at active
  response.
- **Fixed windows.** Detection windows are anchored at the first attempt and
  reset on restart (the hourly email cap resets too); they are not sliding
  windows and there is no cross-host correlation or GeoIP/ASN enrichment.
- **Email is best effort.** A failure is logged but not retried beyond the next
  cooldown expiration. If the host is compromised and egress is blocked, no
  alert leaves the machine; a dead-man switch or off-host log copy is the
  antidote.
- **Key checks only read files.** A valid key supplied through sshd's
  `AuthorizedKeysCommand`, a chroot, or a custom `AuthorizedKeysFile` outside the
  searched paths can be reported as `key-unknown`; add its directory with
  `--key-dir`.
- **Synchronous delivery** can pause parsing while `brevo-alert` runs; it caps
  each request at 20 s (5 s connect timeout) and retries twice, so a network
  outage can delay detection by about a minute. journald buffers auth events,
  so nothing is lost, but alerts are delayed.
- Linux-oriented: relies on `getent`, `flock`, `journalctl`/log files, and
  `stat -c` (with a BSD `stat -f` fallback). On a non-Linux host it warns and
  skips the lock, which is fine for `--source stdin` testing only.
- `systemd-logind` emits `New session` for SSH logins too, so a remote login
  produces both an `SSH` and a `LOGIN` record.
- Alert emails reveal usernames, source IPs and login times. Journal access is
  governed by journald; authwatch config/state and the shared
  `/etc/brevo-alert/brevo.env` are root-only.

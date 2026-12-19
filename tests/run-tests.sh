#!/usr/bin/env bash
#
# run-tests.sh -- offline tests for authwatch.sh.
#
# Uses --source stdin, --output stdout and --alert-dry-run, with temporary
# config, state and log paths. No email is sent and nothing outside the temp
# directory is touched.
#
# Usage: ./tests/run-tests.sh

set -uo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
TMP=$(mktemp -d)
readonly SCRIPT_DIR
readonly MONITOR="${SCRIPT_DIR}/../authwatch.sh"
readonly TMP
readonly CONFIG="${TMP}/config.conf"
readonly STATE="${TMP}/state"
readonly STUB_BIN="${TMP}/bin"

FAILURES=0
TESTS=0
OUT=""
HOST_SHORT=$(hostname -s 2>/dev/null || uname -n)
HOST_SHORT=${HOST_SHORT%%.*}

cleanup() {
    rm -rf -- "$TMP"
}
trap cleanup EXIT

# Offline stand-in for the shared brevo-alert command.
mkdir -p "$STUB_BIN"
cat > "$STUB_BIN/brevo-alert" <<'EOF'
#!/usr/bin/env bash
set -u
subject=""
mode="send"
dry_run=0
while (( $# )); do
    case "$1" in
        --subject) subject=$2; shift 2 ;;
        --dry-run) dry_run=1; shift ;;
        --test) mode="test"; shift ;;
        --config) shift 2 ;;
        *) echo "stub brevo-alert: unknown argument: $1" >&2; exit 2 ;;
    esac
done
host=$(hostname -s 2>/dev/null || uname -n)
host=${host%%.*}
if [[ $mode == test ]]; then
    subject="[$host] brevo-alert delivery test"
    body="Test message from brevo-alert on $host.
If you received this, the shared Brevo delivery settings work."
else
    body=$(cat)
fi
if (( dry_run )); then
    printf '%s\n' "--- DRY RUN: email not sent ---"
    printf 'To: %s\nSubject: %s\n\n%s\n' "admin@example.com" "$subject" "$body"
else
    printf 'stub brevo-alert: sent %s\n' "$subject"
fi
EOF
chmod 755 "$STUB_BIN/brevo-alert"
export BREVO_ALERT_BIN="$STUB_BIN/brevo-alert"

run_monitor() {
    local config=${1:-$CONFIG}

    bash "$MONITOR" \
        --source stdin \
        --output stdout \
        --alert-dry-run \
        --no-lock \
        --config "$config" \
        --state-dir "$STATE" \
        --log-file "${TMP}/audit.log" 2>&1
}

write_config() {
    cat >"$CONFIG" <<'EOF'
BRUTE_IP_COUNT=3
BRUTE_IP_WINDOW=300
FAILS_BEFORE_SUCCESS=2
SUCCESS_FAIL_WINDOW=600
ENUM_USER_COUNT=3
ENUM_WINDOW=600
ALERT_COOLDOWN=1800
MAX_ALERTS_PER_HOUR=50
NEW_IP_ALERTS=0
ROOT_LOGIN_ALERTS=1
EOF
    chmod 600 "$CONFIG"
}

write_new_ip_config() {
    sed 's/^NEW_IP_ALERTS=0$/NEW_IP_ALERTS=1/' "$CONFIG" >"${TMP}/config-newip.conf"
    chmod 600 "${TMP}/config-newip.conf"
}

write_cap_config() {
    sed 's/^MAX_ALERTS_PER_HOUR=50$/MAX_ALERTS_PER_HOUR=1/' "$CONFIG" >"${TMP}/config-cap.conf"
    chmod 600 "${TMP}/config-cap.conf"
}

write_user_brute_config() {
    sed -e 's/^BRUTE_IP_COUNT=3$/BRUTE_IP_COUNT=50\nBRUTE_USER_COUNT=2\nBRUTE_USER_WINDOW=600/' \
        -e 's/^ENUM_USER_COUNT=3$/ENUM_USER_COUNT=50/' \
        "$CONFIG" >"${TMP}/config-userbrute.conf"
    chmod 600 "${TMP}/config-userbrute.conf"
}

check() {
    local name=$1 pattern=$2
    TESTS=$(( TESTS + 1 ))
    if grep -qF -- "$pattern" <<<"$OUT"; then
        printf 'ok   %s\n' "$name"
    else
        printf 'FAIL %s\n     expected: %s\n' "$name" "$pattern"
        FAILURES=$(( FAILURES + 1 ))
        printf '%s\n' "$OUT" | sed 's/^/     | /'
    fi
}

check_absent() {
    local name=$1 pattern=$2
    TESTS=$(( TESTS + 1 ))
    if grep -qF -- "$pattern" <<<"$OUT"; then
        printf 'FAIL %s\n     unexpected: %s\n' "$name" "$pattern"
        FAILURES=$(( FAILURES + 1 ))
    else
        printf 'ok   %s\n' "$name"
    fi
}

check_count() {
    local name=$1 pattern=$2 expected=$3 actual
    TESTS=$(( TESTS + 1 ))
    actual=$(printf '%s\n' "$OUT" | grep -cF -- "$pattern")
    if [[ $actual == "$expected" ]]; then
        printf 'ok   %s\n' "$name"
    else
        printf 'FAIL %s\n     expected %s occurrence(s), got %s\n' "$name" "$expected" "$actual"
        FAILURES=$(( FAILURES + 1 ))
    fi
}

check_file_absent() {
    local name=$1 file=$2
    TESTS=$(( TESTS + 1 ))
    if [[ -e $file ]]; then
        printf 'FAIL %s\n     unexpected file: %s\n' "$name" "$file"
        FAILURES=$(( FAILURES + 1 ))
    else
        printf 'ok   %s\n' "$name"
    fi
}

check_file_content() {
    local name=$1 file=$2 expected=$3
    TESTS=$(( TESTS + 1 ))
    if [[ -f $file && $(<"$file") == "$expected" ]]; then
        printf 'ok   %s\n' "$name"
    else
        printf 'FAIL %s\n     expected: %q\n' "$name" "$expected"
        FAILURES=$(( FAILURES + 1 ))
        [[ -f $file ]] && sed 's/^/     | /' "$file"
    fi
}

check_equals() {
    local name=$1 expected=$2 actual=$3
    TESTS=$(( TESTS + 1 ))
    if [[ $actual == "$expected" ]]; then
        printf 'ok   %s\n' "$name"
    else
        printf 'FAIL %s\n     expected: %q\n     actual:   %q\n' \
            "$name" "$expected" "$actual"
        FAILURES=$(( FAILURES + 1 ))
    fi
}

reset_state() {
    rm -rf -- "$STATE"
}

test_normal_login() {
    reset_state
    OUT=$(printf '%s\n' \
        'Dec 14 06:00:00 host sshd[1]: Accepted password for alice from 203.0.113.5 port 1 ssh2' \
        | run_monitor)
    check "normal login is audited" "User: alice, IP: 203.0.113.5, Status: SUCCESS"
    check_absent "normal login raises no finding" "FINDING"
}

test_bruteforce_and_success() {
    reset_state
    OUT=$(printf '%s\n' \
        'Dec 14 06:00:01 host sshd[1]: Failed password for bob from 192.0.2.9 port 1 ssh2' \
        'Dec 14 06:00:02 host sshd[1]: Failed password for bob from 192.0.2.9 port 2 ssh2' \
        'Dec 14 06:00:03 host sshd[1]: Failed password for bob from 192.0.2.9 port 3 ssh2' \
        'Dec 14 06:00:04 host sshd[1]: Accepted password for bob from 192.0.2.9 port 4 ssh2' \
        | run_monitor)
    check "brute force detection" "rule=brute-force-ip"
    check "success after failures detection" "rule=success-after-failures"
    check "brute force email" "Subject: [${HOST_SHORT}] WARNING authwatch"
    check "failed attempts audited" "User: bob, IP: 192.0.2.9, Status: FAILED"
}

test_keyboard_interactive() {
    reset_state
    OUT=$(printf '%s\n' \
        'Dec 14 06:05:01 host sshd[1]: Failed keyboard-interactive/pam for bob from 192.0.2.20 port 1 ssh2' \
        'Dec 14 06:05:02 host sshd[1]: Failed keyboard-interactive/pam for bob from 192.0.2.20 port 2 ssh2' \
        'Dec 14 06:05:03 host sshd[1]: Failed keyboard-interactive/pam for bob from 192.0.2.20 port 3 ssh2' \
        'Dec 14 06:05:04 host sshd[1]: Accepted keyboard-interactive/pam for bob from 192.0.2.20 port 4 ssh2' \
        'Dec 14 06:05:05 host sshd[1]: Accepted keyboard-interactive for carol from 203.0.113.9 port 1 ssh2' \
        'Dec 14 06:05:06 host sshd[1]: Failed keyboard-interactive/pam for invalid user a from 192.0.2.21 port 1 ssh2' \
        'Dec 14 06:05:07 host sshd[1]: Failed keyboard-interactive/pam for invalid user b from 192.0.2.21 port 2 ssh2' \
        'Dec 14 06:05:08 host sshd[1]: Failed keyboard-interactive/pam for invalid user c from 192.0.2.21 port 3 ssh2' \
        | run_monitor)
    check "keyboard-interactive failures audited" "User: bob, IP: 192.0.2.20, Status: FAILED"
    check "keyboard-interactive success audited" "User: bob, IP: 192.0.2.20, Status: SUCCESS"
    check "keyboard-interactive brute force" "rule=brute-force-ip"
    check "keyboard-interactive success after failures" "rule=success-after-failures"
    check "keyboard-interactive without pam suffix audited" \
        "User: carol, IP: 203.0.113.9, Status: SUCCESS"
    check "invalid user with keyboard-interactive parsed" \
        "User: c, IP: 192.0.2.21, Status: FAILED"
    check "keyboard-interactive enumeration" "rule=user-enumeration"
}

test_enumeration() {
    reset_state
    OUT=$(printf '%s\n' \
        'Dec 14 06:10:01 host sshd[1]: Failed password for invalid user a from 198.51.100.7 port 1 ssh2' \
        'Dec 14 06:10:02 host sshd[1]: Failed password for invalid user b from 198.51.100.7 port 2 ssh2' \
        'Dec 14 06:10:03 host sshd[1]: Failed password for invalid user c from 198.51.100.7 port 3 ssh2' \
        | run_monitor)
    check "username enumeration detection" "rule=user-enumeration"
    check "invalid user parsed correctly" "User: c, IP: 198.51.100.7, Status: FAILED"
}

test_root_login() {
    reset_state
    OUT=$(printf '%s\n' \
        'Dec 14 06:20:01 host sshd[1]: Accepted password for root from 203.0.113.5 port 1 ssh2' \
        'Dec 14 06:20:02 host sshd[1]: Accepted keyboard-interactive/pam for root from 203.0.113.6 port 1 ssh2' \
        | run_monitor)
    check "root password login detection" "rule=root-login"
    check "root login is critical" "severity=CRITICAL rule=root-login"
    check "root keyboard-interactive login is critical" \
        "severity=CRITICAL rule=root-login user=root ip=203.0.113.6"
}

test_critical_bypasses_cap() {
    reset_state
    write_cap_config
    OUT=$(printf '%s\n' \
        'Dec 14 06:25:01 host sshd[1]: Failed password for bob from 192.0.2.9 port 1 ssh2' \
        'Dec 14 06:25:02 host sshd[1]: Failed password for bob from 192.0.2.9 port 2 ssh2' \
        'Dec 14 06:25:03 host sshd[1]: Failed password for bob from 192.0.2.9 port 3 ssh2' \
        'Dec 14 06:25:04 host sshd[1]: Failed password for dave from 192.0.2.10 port 1 ssh2' \
        'Dec 14 06:25:05 host sshd[1]: Failed password for dave from 192.0.2.10 port 2 ssh2' \
        'Dec 14 06:25:06 host sshd[1]: Failed password for dave from 192.0.2.10 port 3 ssh2' \
        'Dec 14 06:25:07 host sshd[1]: Accepted password for root from 203.0.113.9 port 1 ssh2' \
        | run_monitor "${TMP}/config-cap.conf")
    check "hourly cap suppresses warning email" "rate cap reached"
    check "critical finding still reported" "severity=CRITICAL rule=root-login"
    check "critical email bypasses the cap" \
        "Subject: [${HOST_SHORT}] CRITICAL authwatch: root logged in with password"
    check_count "warning and critical both emailed" "--- DRY RUN: email not sent" 2
}

test_unknown_key() {
    reset_state

    local keydir="${TMP}/keys" known unknown
    mkdir -p "$keydir"
    ssh-keygen -q -t ed25519 -N '' -f "${TMP}/known" -C 'known@test'
    ssh-keygen -q -t ed25519 -N '' -f "${TMP}/other" -C 'other@test'
    cp "${TMP}/known.pub" "${keydir}/alice"
    known=$(ssh-keygen -l -f "${TMP}/known.pub" | awk '{print $2}')
    unknown=$(ssh-keygen -l -f "${TMP}/other.pub" | awk '{print $2}')

    OUT=$(printf '%s\n' \
        "Dec 14 06:30:01 host sshd[1]: Accepted publickey for alice from 203.0.113.5 port 1 ssh2: ED25519 ${known}" \
        "Dec 14 06:30:02 host sshd[1]: Accepted publickey for alice from 203.0.113.5 port 2 ssh2: ED25519 ${unknown}" \
        | bash "$MONITOR" --source stdin --output stdout --alert-dry-run --no-lock \
            --config "$CONFIG" --state-dir "$STATE" \
            --key-dir "$keydir" 2>&1)
    check "known key resolves" "KeyHash: 256 SHA256:"
    check "unknown key detection" "rule=key-unknown"
    check "unknown key is critical" "severity=CRITICAL rule=key-unknown"
}

test_new_ip() {
    reset_state
    write_new_ip_config

    local fixture="${TMP}/newip.log"
    printf '%s\n' \
        'Dec 14 07:00:01 host sshd[1]: Accepted password for dave from 203.0.113.70 port 1 ssh2' \
        'Dec 14 07:00:02 host sshd[1]: Accepted password for dave from 203.0.113.71 port 2 ssh2' \
        'Dec 14 07:00:03 host sshd[1]: Accepted password for dave from 203.0.113.70 port 3 ssh2' \
        >"$fixture"

    # Build the baseline without email, then replay: known addresses are quiet.
    OUT=$(bash "$MONITOR" --source stdin --output stdout --no-alerts --no-lock \
        --config "${TMP}/config-newip.conf" --state-dir "$STATE" 2>&1 <"$fixture")
    check "first login from a new address is a finding" "rule=new-ip"
    OUT=$(bash "$MONITOR" --source stdin --output stdout --alert-dry-run --no-lock \
        --config "${TMP}/config-newip.conf" --state-dir "$STATE" 2>&1 <"$fixture")
    check_absent "known addresses stay quiet" "rule=new-ip"
}

test_dry_run_leaves_no_state() {
    reset_state
    OUT=$(printf '%s\n' \
        'Dec 14 07:10:01 host sshd[1]: Accepted password for erin from 203.0.113.80 port 1 ssh2' \
        | run_monitor)
    check_file_absent "dry run writes no known-IP baseline" "${STATE}/known_ips.tsv"
    check_file_absent "dry run writes no cooldowns" "${STATE}/cooldowns.tsv"
}

test_journal_unit_detection() {
    local stubdir="${TMP}/bin" result

    mkdir -p "$stubdir"
    cat >"$stubdir/systemctl" <<'EOF'
#!/usr/bin/env bash
unit=${!#}
case "$unit" in
    ssh.service|systemd-logind.service) printf 'LoadState=loaded\n' ;;
    *) printf 'LoadState=not-found\n' ;;
esac
EOF
    chmod +x "$stubdir/systemctl"

    # Old systemd prints LoadState=loaded (no --value support).
    result=$(PATH="$stubdir:$PATH" bash -c 'source "$1"; journal_units' _ "$MONITOR")
    check_equals "systemd units parsed from LoadState" \
        $'ssh.service\nsystemd-logind.service' "$result"
}

test_journal_identifier_filter() {
    local stubdir="${TMP}/bin-ident" args_file="${TMP}/journal-args.txt" result

    mkdir -p "$stubdir"
    cat >"$stubdir/systemctl" <<'EOF'
#!/usr/bin/env bash
printf 'LoadState=loaded\n'
EOF
    cat >"$stubdir/journalctl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >"$ARGS_FILE"
EOF
    chmod +x "$stubdir/systemctl" "$stubdir/journalctl"

    ARGS_FILE="$args_file" PATH="$stubdir:$PATH" bash -c '
        source "$1"
        run_journal_source
    ' _ "$MONITOR" 2>/dev/null
    result=$(<"$args_file")
    check_equals "journal source filters by syslog identifier" \
        "-f --since=-5min -t sshd -t sshd-auth -t sshd-session -t su -t sudo -t login -t systemd-logind" \
        "$result"
}

test_cooldown_file_rewrite() {
    reset_state
    mkdir -p "$STATE"

    # White-box: source the daemon so an expired entry is rewritten.
    local remaining
    remaining=$(bash -c '
        source "$1"
        STATE_DIR=$2
        NOW=1000
        ALERT_DRY_RUN=0
        COOLDOWN["stale|192.0.2.1"]=500
        COOLDOWN["fresh|192.0.2.1"]=1010
        save_cooldowns
        printf "%s\n" "${!COOLDOWN[@]}"
    ' _ "$MONITOR" "$STATE")

    check_file_content "expired cooldowns are pruned" \
        "${STATE}/cooldowns.tsv" $'fresh|192.0.2.1\t1010'
    check_equals "expired cooldowns are pruned from memory" \
        "fresh|192.0.2.1" "$remaining"
}

test_brute_force_user() {
    reset_state
    write_user_brute_config
    OUT=$(printf '%s\n' \
        'Dec 14 06:35:01 host sshd[1]: Failed password for alice from 192.0.2.31 port 1 ssh2' \
        'Dec 14 06:35:02 host sshd[1]: Failed password for alice from 192.0.2.32 port 1 ssh2' \
        | run_monitor "${TMP}/config-userbrute.conf")
    check "per-user brute force detection" "rule=brute-force-user"
    check "per-user brute force finding" \
        "severity=WARNING rule=brute-force-user user=alice ip=-"
    check_absent "single attempts per IP do not trigger IP rule" "rule=brute-force-ip"
}

test_critical_does_not_consume_cap() {
    reset_state
    write_cap_config
    OUT=$(printf '%s\n' \
        'Dec 14 06:36:01 host sshd[1]: Accepted password for root from 203.0.113.9 port 1 ssh2' \
        'Dec 14 06:36:02 host sshd[1]: Failed password for bob from 192.0.2.9 port 1 ssh2' \
        'Dec 14 06:36:03 host sshd[1]: Failed password for bob from 192.0.2.9 port 2 ssh2' \
        'Dec 14 06:36:04 host sshd[1]: Failed password for bob from 192.0.2.9 port 3 ssh2' \
        | run_monitor "${TMP}/config-cap.conf")
    check "warning email still sent after critical" \
        "Subject: [${HOST_SHORT}] WARNING authwatch: 3 failed attempts from 192.0.2.9"
    check_count "critical and warning both emailed" "--- DRY RUN: email not sent" 2
}

test_zero_threshold_rejected() {
    reset_state
    sed 's/^FAILS_BEFORE_SUCCESS=2$/FAILS_BEFORE_SUCCESS=0/' \
        "$CONFIG" >"${TMP}/config-zero.conf"
    chmod 600 "${TMP}/config-zero.conf"
    OUT=$(printf '%s\n' \
        'Dec 14 06:37:01 host sshd[1]: Accepted password for alice from 203.0.113.5 port 1 ssh2' \
        | run_monitor "${TMP}/config-zero.conf")
    check "zero failure threshold rejected" "FAILS_BEFORE_SUCCESS must be a positive integer"
    check_absent "invalid config produces no finding" "FINDING"
}

test_config_permissions_rejected() {
    reset_state
    cp "$CONFIG" "${TMP}/config-loose.conf"
    chmod 644 "${TMP}/config-loose.conf"
    OUT=$(printf '%s\n' \
        'Dec 14 06:38:01 host sshd[1]: Accepted password for alice from 203.0.113.5 port 1 ssh2' \
        | run_monitor "${TMP}/config-loose.conf")
    check "group/world-readable config rejected" "insecure mode 644"

    ln -s "$CONFIG" "${TMP}/config-link.conf"
    OUT=$(printf '%s\n' \
        'Dec 14 06:38:02 host sshd[1]: Accepted password for alice from 203.0.113.5 port 1 ssh2' \
        | run_monitor "${TMP}/config-link.conf")
    check "symlink config rejected" "must not be a symlink"
}

test_config_does_not_override_cli() {
    reset_state
    cat >"${TMP}/config-override.conf" <<'EOF'
SOURCE="journal"
OUTPUT_MODE="file"
LOG_FILE="/nonexistent/authwatch.log"
STATE_DIR="/nonexistent/authwatch-state"
ALERTS_ENABLED=0
NEW_IP_ALERTS=0
EOF
    chmod 600 "${TMP}/config-override.conf"
    OUT=$(printf '%s\n' \
        'Dec 14 06:39:01 host sshd[1]: Accepted password for alice from 203.0.113.5 port 1 ssh2' \
        | run_monitor "${TMP}/config-override.conf")
    check "config cannot override event source" "User: alice, IP: 203.0.113.5, Status: SUCCESS"
    check_absent "config cannot override output mode" "FINDING"
}

test_authlog_backfill() {
    local stubdir="${TMP}/bin-tail" args_file="${TMP}/tail-args.txt"

    mkdir -p "$stubdir"
    cat >"$stubdir/tail" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >"$ARGS_FILE"
EOF
    chmod +x "$stubdir/tail"

    ARGS_FILE="$args_file" PATH="$stubdir:$PATH" bash -c '
        source "$1"
        AUTHLOG_BACKFILL_LINES=5
        auth_log_file() { printf "/var/log/auth.log"; }
        run_authlog_source
    ' _ "$MONITOR" 2>/dev/null

    local result
    result=$(<"$args_file")
    check_equals "authlog replays configured backfill lines" \
        "-n 5 -F -- /var/log/auth.log" "$result"
}

test_cooldown_persists() {
    reset_state
    local fixture="${TMP}/brute.log"
    printf '%s\n' \
        'Dec 14 06:40:01 host sshd[1]: Failed password for carol from 192.0.2.50 port 1 ssh2' \
        'Dec 14 06:40:02 host sshd[1]: Failed password for carol from 192.0.2.50 port 2 ssh2' \
        'Dec 14 06:40:03 host sshd[1]: Failed password for carol from 192.0.2.50 port 3 ssh2' \
        'Dec 14 06:40:04 host sshd[1]: Failed password for carol from 192.0.2.50 port 4 ssh2' \
        >"$fixture"

    OUT=$(run_monitor <"$fixture")
    check "cooldown limits a burst to one email" "--- DRY RUN: email not sent"
    check_count "cooldown emails once within a run" "--- DRY RUN: email not sent" 1

    # Seed a persisted cooldown and replay: the finding stays, the email does not.
    mkdir -p "$STATE"
    printf 'brute-force-ip||192.0.2.50\t%s\n' "$(( $(date +%s) + 1800 ))" \
        >"${STATE}/cooldowns.tsv"
    OUT=$(run_monitor <"$fixture")
    check "persisted cooldown keeps the finding" "rule=brute-force-ip"
    check_absent "persisted cooldown suppresses the email" "--- DRY RUN: email not sent"
}

test_missing_config() {
    reset_state
    OUT=$(printf '%s\n' \
        'Dec 14 06:50:01 host sshd[1]: Accepted password for alice from 203.0.113.5 port 1 ssh2' \
        | bash "$MONITOR" --source stdin --output stdout --alert-dry-run --no-lock \
            --config "${TMP}/does-not-exist.conf" --state-dir "$STATE" 2>&1)
    check "missing config warns" "config not found"
    check "audit continues without config" "User: alice, IP: 203.0.113.5"
}

test_test_alert() {
    OUT=$(bash "$MONITOR" --test-alert --alert-dry-run \
        --config "${TMP}/does-not-exist.conf" 2>&1)
    check "test alert prints an email" "Subject: [${HOST_SHORT}] brevo-alert delivery test"
    check "test alert uses shared delivery" "Test message from brevo-alert"
}

main() {
    command -v ssh-keygen >/dev/null 2>&1 || {
        echo "ssh-keygen is required for the key test" >&2
        exit 1
    }

    write_config
    test_normal_login
    test_bruteforce_and_success
    test_keyboard_interactive
    test_enumeration
    test_root_login
    test_critical_bypasses_cap
    test_unknown_key
    test_new_ip
    test_dry_run_leaves_no_state
    test_journal_unit_detection
    test_journal_identifier_filter
    test_authlog_backfill
    test_cooldown_file_rewrite
    test_cooldown_persists
    test_brute_force_user
    test_critical_does_not_consume_cap
    test_zero_threshold_rejected
    test_config_permissions_rejected
    test_config_does_not_override_cli
    test_missing_config
    test_test_alert

    printf '\n%d checks, %d failure(s)\n' "$TESTS" "$FAILURES"
    (( FAILURES == 0 ))
}

main "$@"

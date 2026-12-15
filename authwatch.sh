#!/usr/bin/env bash
#
# authwatch.sh -- watch authentication events, keep an audit trail, and
# email alerts about suspicious logins.
#
# Event sources:
#   journal   systemd journal (sshd, su, sudo, login, systemd-logind)
#   authlog   classic log files (/var/log/auth.log or /var/log/secure)
#   stdin     read events from standard input (for testing and backfills)
#
# Detection runs in-process. Findings are written to the journal and emailed
# through the Brevo transactional API.
#
# Usage:
#   authwatch.sh [options]
#   authwatch.sh --source stdin --alert-dry-run < sample.log
#   authwatch.sh --test-alert
#
# Requires bash 4.2+, root, and curl + jq for email delivery.
# See README.md for configuration, detection rules and the log format.

set -uo pipefail

if (( BASH_VERSINFO[0] < 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] < 2) )); then
    echo "ERROR: bash 4.2 or newer is required (running $BASH_VERSION)" >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

readonly DEFAULT_LOG_FILE="/var/log/authwatch.log"
readonly DEFAULT_ALERT_LOG="/var/log/authwatch-alerts.log"
readonly DEFAULT_CONFIG_FILE="/etc/authwatch.conf"
readonly DEFAULT_STATE_DIR="/var/lib/authwatch"
readonly DEFAULT_LOCK_FILE="/run/authwatch.lock"

# How far back to replay the journal on startup, so events logged while the
# service was restarting are not lost.
readonly JOURNAL_BACKFILL="-5min"

# Fixed detection windows are anchored at the first matching attempt. This is
# the internal clock granularity used for pruning bookkeeping.
readonly TRACKING_PRUNE_INTERVAL=60

# Directories (besides the user's own ~/.ssh) that may hold a per-user
# authorized_keys file. Override with --key-dir.
DEFAULT_KEY_DIRS=(
    "/etc/ssh/authorized_keys"
    "/shared/ssh_keys"
    "/opt/ssh/authorized_keys"
)
KEY_DIRS=("${DEFAULT_KEY_DIRS[@]}")

# Defaults for tunables; /etc/authwatch.conf may override them.
BRUTE_IP_COUNT=20           # failed attempts from one IP...
BRUTE_IP_WINDOW=300         # ...within this many seconds
BRUTE_USER_COUNT=20         # failed attempts against one username...
BRUTE_USER_WINDOW=600       # ...from any address within this many seconds
FAILS_BEFORE_SUCCESS=5      # failures for a user+IP...
SUCCESS_FAIL_WINDOW=600     # ...within this many seconds, followed by success
ENUM_USER_COUNT=20          # distinct usernames from one IP...
ENUM_WINDOW=600             # ...within this many seconds
ALERT_COOLDOWN=1800         # do not repeat the same rule+user+IP for this long
MAX_ALERTS_PER_HOUR=6       # 0 = unlimited
NEW_IP_ALERTS=1             # alert on a user's first login from a new address
ROOT_LOGIN_ALERTS=1         # alert on successful root logins
AUTHLOG_BACKFILL_LINES=0    # lines replayed by tail when authlog mode starts

# Brevo settings, filled in by load_config().
BREVO_API_KEY=""
SENDER_EMAIL=""
SENDER_NAME=""
RECIPIENT_EMAIL=""

# Runtime options.
SOURCE="auto"
OUTPUT_MODE="file"
LOG_FILE="$DEFAULT_LOG_FILE"
ALERT_LOG="$DEFAULT_ALERT_LOG"
CONFIG_FILE="$DEFAULT_CONFIG_FILE"
STATE_DIR="$DEFAULT_STATE_DIR"
LOCK_FILE="$DEFAULT_LOCK_FILE"
ALERTS_ENABLED=1
ALERT_DRY_RUN=0
LOCK_ENABLED=1
TEST_ALERT=0

# Runtime state.
NOW=0
HOST_SHORT=""
ALERT_HOUR_START=0
ALERTS_THIS_HOUR=0
LAST_PRUNE=0

# Cache of `ssh-keygen -l` output keyed by "path:mtime".
declare -A FINGERPRINT_CACHE=()

# Persistent state, loaded at startup.
declare -A KNOWN_IPS=()
declare -A COOLDOWN=()

# In-memory detection windows.
declare -A IP_FAIL_START=() IP_FAIL_COUNT=()
declare -A UF_FAIL_START=() UF_FAIL_COUNT=()
declare -A USER_FAIL_START=() USER_FAIL_COUNT=() USER_FAIL_IPS=()
declare -A ENUM_START=() ENUM_COUNT=() ENUM_SEEN=()

# ---------------------------------------------------------------------------
# Diagnostics
# ---------------------------------------------------------------------------

warn() {
    printf 'WARNING: %s\n' "$*" >&2
}

info() {
    printf '%s\n' "$*" >&2
}

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

now_epoch() {
    printf -v "$1" '%(%s)T' -1
}

now_text() {
    printf -v "$1" '%(%F %T)T' -1
}

# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

usage() {
    cat <<'EOF'
Usage: authwatch.sh [options]

Monitor authentication events, keep an audit trail, and email alerts about
suspicious logins through the Brevo API.

Options:
  --source SOURCE      Event source: auto (default), journal, authlog, stdin
  --log-file PATH      Audit log destination (default: /var/log/authwatch.log)
  --output MODE        file (default) or stdout
  --key-dir DIR        Directory with per-user authorized_keys files (repeatable,
                       replaces the default list)
  --config PATH        Alert/detection config (default: /etc/authwatch.conf)
  --state-dir PATH     Baseline and cooldown state (default: /var/lib/authwatch)
  --alert-log PATH     Delivery log (default: /var/log/authwatch-alerts.log)
  --no-alerts          Detect and journal findings, but send no email
  --alert-dry-run      Print alert emails instead of sending them
  --test-alert         Send a test email and exit
  --no-lock            Skip the single-instance lock (one-off/backfill runs)
  -h, --help           Show this help

Examples:
  authwatch.sh
  authwatch.sh --source journal
  authwatch.sh --source stdin --output stdout --alert-dry-run < sample.log
  authwatch.sh --test-alert
EOF
}

parse_args() {
    while (( $# )); do
        case "$1" in
            --source)
                [[ -n ${2:-} ]] || fail "--source requires a value"
                SOURCE="$2"
                shift 2
                ;;
            --log-file)
                [[ -n ${2:-} ]] || fail "--log-file requires a value"
                LOG_FILE="$2"
                shift 2
                ;;
            --output)
                [[ -n ${2:-} ]] || fail "--output requires a value"
                OUTPUT_MODE="$2"
                shift 2
                ;;
            --key-dir)
                [[ -n ${2:-} ]] || fail "--key-dir requires a value"
                if [[ ${KEY_DIRS[*]} == "${DEFAULT_KEY_DIRS[*]}" ]]; then
                    KEY_DIRS=()
                fi
                KEY_DIRS+=("$2")
                shift 2
                ;;
            --config)
                [[ -n ${2:-} ]] || fail "--config requires a value"
                CONFIG_FILE="$2"
                shift 2
                ;;
            --state-dir)
                [[ -n ${2:-} ]] || fail "--state-dir requires a value"
                STATE_DIR="$2"
                shift 2
                ;;
            --alert-log)
                [[ -n ${2:-} ]] || fail "--alert-log requires a value"
                ALERT_LOG="$2"
                shift 2
                ;;
            --no-alerts)
                ALERTS_ENABLED=0
                shift
                ;;
            --alert-dry-run)
                ALERT_DRY_RUN=1
                shift
                ;;
            --test-alert)
                TEST_ALERT=1
                shift
                ;;
            --no-lock)
                LOCK_ENABLED=0
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                fail "unknown option: $1 (try --help)"
                ;;
        esac
    done
}

validate_config() {
    case "$SOURCE" in
        auto|journal|authlog|stdin) ;;
        *) fail "invalid --source '$SOURCE' (expected auto, journal, authlog or stdin)" ;;
    esac

    case "$OUTPUT_MODE" in
        file|stdout) ;;
        *) fail "invalid --output '$OUTPUT_MODE' (expected file or stdout)" ;;
    esac

    [[ -n $LOG_FILE ]] || fail "--log-file must not be empty"
    [[ -n $STATE_DIR ]] || fail "--state-dir must not be empty"
}

# Validate tunables after the config has been sourced.
validate_tunables() {
    local name value

    for name in BRUTE_IP_COUNT BRUTE_USER_COUNT FAILS_BEFORE_SUCCESS \
                ENUM_USER_COUNT; do
        value=${!name}
        [[ $value =~ ^[1-9][0-9]*$ ]] || fail "config $name must be a positive integer"
    done

    for name in BRUTE_IP_WINDOW BRUTE_USER_WINDOW SUCCESS_FAIL_WINDOW \
                ENUM_WINDOW ALERT_COOLDOWN MAX_ALERTS_PER_HOUR \
                AUTHLOG_BACKFILL_LINES; do
        value=${!name}
        [[ $value =~ ^[0-9]+$ ]] || fail "config $name must be a non-negative integer"
    done

    for name in BRUTE_IP_WINDOW BRUTE_USER_WINDOW SUCCESS_FAIL_WINDOW \
                ENUM_WINDOW; do
        value=${!name}
        (( value >= TRACKING_PRUNE_INTERVAL )) \
            || fail "config $name must be at least $TRACKING_PRUNE_INTERVAL"
    done

    for name in NEW_IP_ALERTS ROOT_LOGIN_ALERTS; do
        value=${!name}
        [[ $value == 0 || $value == 1 ]] || fail "config $name must be 0 or 1"
    done
}

# ---------------------------------------------------------------------------
# Configuration loading
# ---------------------------------------------------------------------------

load_config() {
    if [[ ! -e $CONFIG_FILE && ! -L $CONFIG_FILE ]]; then
        warn "config not found: $CONFIG_FILE (thresholds at defaults)"
        return 0
    fi

    # The config file is sourced as root: verify it before executing anything.
    [[ ! -L $CONFIG_FILE ]] \
        || fail "config $CONFIG_FILE must not be a symlink"
    [[ -f $CONFIG_FILE ]] \
        || fail "config $CONFIG_FILE is not a regular file"

    local info owner mode
    info=$(stat -c '%u %a' -- "$CONFIG_FILE" 2>/dev/null \
        || stat -f '%u %Lp' -- "$CONFIG_FILE" 2>/dev/null) \
        || fail "cannot stat config: $CONFIG_FILE"
    read -r owner mode <<<"$info"

    (( owner == EUID )) \
        || fail "config $CONFIG_FILE must be owned by uid $EUID (found uid $owner)"
    [[ $mode =~ ^[0-7]{3,4}$ ]] \
        || fail "cannot determine permissions of config $CONFIG_FILE (mode: $mode)"
    (( (8#$mode & 077) == 0 )) \
        || fail "config $CONFIG_FILE has insecure mode $mode (must not be group/world accessible; use 600)"

    if [[ ! -r $CONFIG_FILE ]]; then
        warn "cannot read config: $CONFIG_FILE (thresholds at defaults)"
        return 0
    fi

    # shellcheck source=/dev/null
    if ! . "$CONFIG_FILE"; then
        warn "cannot read config: $CONFIG_FILE (thresholds at defaults)"
        return 0
    fi
}

# ---------------------------------------------------------------------------
# Log file setup
# ---------------------------------------------------------------------------

admin_group() {
    local group
    for group in adm admin wheel; do
        if getent group "$group" >/dev/null 2>&1; then
            printf '%s' "$group"
            return
        fi
    done
    printf 'root'
}

ensure_log_file() {
    local dir group

    [[ $OUTPUT_MODE == file ]] || return 0

    if [[ -L $LOG_FILE ]]; then
        fail "refusing symlink log file: $LOG_FILE"
    fi
    if [[ -e $LOG_FILE && ! -f $LOG_FILE ]]; then
        fail "log path is not a regular file: $LOG_FILE"
    fi

    if [[ ! -e $LOG_FILE ]]; then
        dir=$(dirname -- "$LOG_FILE")
        [[ -d $dir ]] || fail "log directory does not exist: $dir"
        ( umask 027; : >>"$LOG_FILE" ) || fail "cannot create log file: $LOG_FILE"
    fi

    chmod 640 "$LOG_FILE" || warn "cannot chmod 640 $LOG_FILE"
    if (( EUID == 0 )); then
        group=$(admin_group)
        chown "root:$group" "$LOG_FILE" || warn "cannot chown root:$group $LOG_FILE"
    fi
}

ensure_alert_log() {
    local dir group

    if [[ -L $ALERT_LOG ]]; then
        warn "refusing symlink alert log: $ALERT_LOG"
        return 1
    fi
    if [[ -e $ALERT_LOG && ! -f $ALERT_LOG ]]; then
        warn "alert log path is not a regular file: $ALERT_LOG"
        return 1
    fi

    if [[ ! -e $ALERT_LOG ]]; then
        dir=$(dirname -- "$ALERT_LOG")
        [[ -d $dir ]] || { warn "alert log directory does not exist: $dir"; return 1; }
        ( umask 027; : >>"$ALERT_LOG" ) || { warn "cannot create alert log: $ALERT_LOG"; return 1; }
    fi

    chmod 640 "$ALERT_LOG" || warn "cannot chmod 640 $ALERT_LOG"
    if (( EUID == 0 )); then
        group=$(admin_group)
        chown "root:$group" "$ALERT_LOG" || warn "cannot chown root:$group $ALERT_LOG"
    fi
}

ensure_state_dir() {
    mkdir -p -- "$STATE_DIR" || fail "cannot create state directory: $STATE_DIR"
    chmod 700 "$STATE_DIR" || warn "cannot chmod 700 $STATE_DIR"
}

# ---------------------------------------------------------------------------
# Single-instance lock
# ---------------------------------------------------------------------------

acquire_lock() {
    (( LOCK_ENABLED )) || return 0

    if ! command -v flock >/dev/null 2>&1; then
        warn "flock not found; continuing without a single-instance lock"
        return 0
    fi

    # File descriptor 9 is held for the lifetime of the process.
    exec 9>>"$LOCK_FILE" || fail "cannot open lock file: $LOCK_FILE"
    flock -n 9 || fail "another instance is already running (lock: $LOCK_FILE)"
}

# ---------------------------------------------------------------------------
# Key fingerprint resolution
# ---------------------------------------------------------------------------

# Print one candidate authorized_keys path per line for the given user.
candidate_key_files() {
    local user=$1 home dir

    # Never build paths from suspicious usernames (log lines are trusted, but
    # this keeps a malformed record from escaping the key directories).
    case "$user" in
        ""|.|..|*/*) return 0 ;;
    esac

    home=$(getent passwd "$user" 2>/dev/null | cut -d: -f6)
    if [[ -n $home ]]; then
        printf '%s\n' "$home/.ssh/authorized_keys"
    fi

    for dir in "${KEY_DIRS[@]}"; do
        printf '%s\n' "$dir/$user"
    done
}

# Print the `ssh-keygen -l` output for a file, cached by path and mtime.
fingerprints_for_file() {
    local file=$1 mtime cache_key

    [[ -f $file && -r $file ]] || return 0

    # GNU stat first, BSD stat as a fallback for local testing.
    mtime=$(stat -c %Y -- "$file" 2>/dev/null || stat -f %m -- "$file" 2>/dev/null) || mtime=""
    cache_key="$file:$mtime"

    if [[ -z ${FINGERPRINT_CACHE[$cache_key]+set} ]]; then
        FINGERPRINT_CACHE[$cache_key]=$(ssh-keygen -l -f "$file" 2>/dev/null)
    fi

    printf '%s\n' "${FINGERPRINT_CACHE[$cache_key]}"
}

# Print the authorized_keys fingerprint line matching a logged key hash, or N/A.
match_key_hash() {
    local user=$1 hash=$2 file fingerprint

    if [[ -z $hash ]]; then
        printf 'N/A'
        return
    fi

    while IFS= read -r file; do
        while IFS= read -r fingerprint; do
            [[ -n $fingerprint ]] || continue
            # Literal substring match: fingerprints are not regexes.
            if [[ $fingerprint == *"$hash"* ]]; then
                printf '%s' "$fingerprint"
                return
            fi
        done < <(fingerprints_for_file "$file")
    done < <(candidate_key_files "$user")

    printf 'N/A'
}

# True when at least one authorized_keys file for the user can be read.
key_files_readable() {
    local file

    while IFS= read -r file; do
        [[ -f $file && -r $file ]] && return 0
    done < <(candidate_key_files "$1")

    return 1
}

# Extract the first SHA256 fingerprint from an sshd log line.
extract_key_hash() {
    local line=$1
    if [[ $line =~ (SHA256:[A-Za-z0-9+/]+) ]]; then
        printf '%s' "${BASH_REMATCH[1]}"
    fi
}

# ---------------------------------------------------------------------------
# Audit trail output
# ---------------------------------------------------------------------------

# Append one audit record.
#   $1 type, $2 user, $3 ip, $4 status, $5 auth method, $6 extra label, $7 extra value
emit_record() {
    local record ts
    now_text ts
    record=$(printf '[%s] %s - User: %s, IP: %s, Status: %s' \
        "$ts" "$1" "$2" "$3" "$4")

    [[ -n ${5:-} ]] && record+=", AuthMethod: $5"
    if [[ -n ${6:-} && -n ${7:-} ]]; then
        record+=", $6: $7"
    fi

    if [[ $OUTPUT_MODE == stdout ]]; then
        printf '%s\n' "$record"
    else
        printf '%s\n' "$record" >>"$LOG_FILE" || fail "cannot write to $LOG_FILE"
    fi
}

# ---------------------------------------------------------------------------
# Alert delivery (Brevo transactional API)
# ---------------------------------------------------------------------------

log_alert() {
    local level=$1 message=$2 ts
    now_text ts

    if (( ALERT_DRY_RUN )); then
        printf '%s %s: %s\n' "$ts" "$level" "$message" >&2
        return 0
    fi

    if ! printf '%s %s: %s\n' "$ts" "$level" "$message" >>"$ALERT_LOG"; then
        printf '%s %s: %s\n' "$ts" "$level" "$message" >&2
    fi
}

init_alerting() {
    HOST_SHORT=$(hostname -s 2>/dev/null || uname -n)
    HOST_SHORT=${HOST_SHORT%%.*}
    SENDER_NAME=${SENDER_NAME:-$HOST_SHORT}

    (( ALERT_DRY_RUN )) && return 0
    (( ALERTS_ENABLED )) || return 0

    if [[ -z $BREVO_API_KEY || -z $SENDER_EMAIL || -z $RECIPIENT_EMAIL ]]; then
        ALERTS_ENABLED=0
        warn "alerting disabled: BREVO_API_KEY, SENDER_EMAIL and RECIPIENT_EMAIL must be set in $CONFIG_FILE"
        return 0
    fi

    if ! command -v curl >/dev/null 2>&1; then
        ALERTS_ENABLED=0
        warn "alerting disabled: curl not found"
        return 0
    fi

    if ! command -v jq >/dev/null 2>&1; then
        ALERTS_ENABLED=0
        warn "alerting disabled: jq not found"
        return 0
    fi

    ensure_alert_log || ALERTS_ENABLED=0
}

# Build the alert body. Echoes the text.
build_alert_body() {
    local severity=$1 rule=$2 summary=$3 user=$4 ip=$5 detail=$6 ts
    now_text ts

    printf '%s — authwatch on %s\n\n' "$ts" "$HOST_SHORT"
    printf 'Severity: %s\n' "$severity"
    printf 'Rule:     %s\n' "$rule"
    printf 'User:     %s\n' "${user:-(not applicable)}"
    printf 'Source:   %s\n\n' "${ip:-(not applicable)}"
    printf '%s\n\n' "$summary"
    if [[ -n $detail ]]; then
        printf '%s\n\n' "$detail"
    fi
    printf '(Automatic message from authwatch.sh — log: %s)\n' "$ALERT_LOG"
}

# POST one email through the Brevo transactional API.
send_brevo_email() {
    local subject=$1 body=$2 payload response rc

    payload=$(jq -nc \
        --arg name "$SENDER_NAME" \
        --arg sender "$SENDER_EMAIL" \
        --arg to "$RECIPIENT_EMAIL" \
        --arg subject "$subject" \
        --arg body "$body" \
        '{sender:{name:$name,email:$sender},to:[{email:$to}],subject:$subject,textContent:$body}') \
        || { log_alert ERROR "jq failed to build the Brevo payload"; return 1; }

    # Pass the API key through curl's config stream so it never appears in the
    # process argument list (which local users can read via /proc).
    response=$(curl -sS --max-time 20 \
        --config <(printf 'header = "api-key: %s"\n' "$BREVO_API_KEY") \
        -X POST "https://api.brevo.com/v3/smtp/email" \
        -H "accept: application/json" \
        -H "content-type: application/json" \
        -d "$payload" 2>&1); rc=$?

    if (( rc == 0 )) && [[ $response == *'"messageId"'* ]]; then
        return 0
    fi

    log_alert ERROR "Brevo send failed (curl rc=$rc): $response"
    return 1
}

# Deliver one alert email (or print it in dry-run mode).
deliver_alert() {
    local subject=$1 body=$2

    if (( ALERT_DRY_RUN )); then
        printf '%s\n' "--- ALERT (dry run): email not sent ---"
        printf 'To: %s\nSubject: %s\n\n%s\n' \
            "${RECIPIENT_EMAIL:-<unset>}" "$subject" "$body"
        return 0
    fi

    if (( ! ALERTS_ENABLED )); then
        warn "alerts disabled; not sending: $subject"
        return 1
    fi

    if send_brevo_email "$subject" "$body"; then
        log_alert INFO "sent: $subject"
        return 0
    fi

    log_alert ERROR "delivery failed: $subject"
    return 1
}

# ---------------------------------------------------------------------------
# Findings: cooldown, rate limiting and dispatch
# ---------------------------------------------------------------------------

# Record a finding, then email it unless it is cooling down or rate limited.
#   $1 rule, $2 severity, $3 summary, $4 user, $5 ip, $6 detail
report_finding() {
    local rule=$1 severity=$2 summary=$3 user=${4:-} ip=${5:-} detail=${6:-}
    local key="$rule|$user|$ip" subject body

    printf 'FINDING severity=%s rule=%s user=%s ip=%s summary=%s\n' \
        "$severity" "$rule" "${user:--}" "${ip:--}" "$summary" >&2

    (( ALERTS_ENABLED || ALERT_DRY_RUN )) || return 0

    if (( NOW - ALERT_HOUR_START >= 3600 )); then
        ALERT_HOUR_START=$NOW
        ALERTS_THIS_HOUR=0
    fi

    if (( ALERT_COOLDOWN > 0 )) && (( ${COOLDOWN[$key]:-0} > NOW )); then
        return 0
    fi

    # The hourly cap limits WARNING email; CRITICAL findings always send,
    # still subject to their own cooldown.
    if [[ $severity != CRITICAL ]] \
        && (( MAX_ALERTS_PER_HOUR > 0 && ALERTS_THIS_HOUR >= MAX_ALERTS_PER_HOUR )); then
        log_alert WARNING "rate cap reached; suppressed: $summary"
        return 0
    fi

    COOLDOWN[$key]=$(( NOW + ALERT_COOLDOWN ))
    save_cooldowns

    subject="[$HOST_SHORT] $severity authwatch: $summary"
    body=$(build_alert_body "$severity" "$rule" "$summary" "$user" "$ip" "$detail")
    if [[ $severity != CRITICAL ]]; then
        ALERTS_THIS_HOUR=$(( ALERTS_THIS_HOUR + 1 ))
    fi
    deliver_alert "$subject" "$body"
}

# ---------------------------------------------------------------------------
# Persistent state
# ---------------------------------------------------------------------------

load_state() {
    local file user ip until key

    file="$STATE_DIR/known_ips.tsv"
    if [[ -r $file ]]; then
        while IFS=$'\t' read -r user ip _; do
            [[ -n $user && -n $ip ]] && KNOWN_IPS["$user|$ip"]=1
        done <"$file"
    fi

    file="$STATE_DIR/cooldowns.tsv"
    if [[ -r $file ]]; then
        while IFS=$'\t' read -r key until; do
            [[ -n $key && -n $until ]] && COOLDOWN["$key"]=$until
        done <"$file"
    fi
}

remember_known_ip() {
    local user=$1 ip=$2
    local key="$user|$ip"

    [[ -n ${KNOWN_IPS[$key]:-} ]] && return 0
    KNOWN_IPS[$key]=1

    # A dry run must not change persistent state.
    (( ALERT_DRY_RUN )) && return 0
    printf '%s\t%s\t%s\n' "$user" "$ip" "$NOW" >>"$STATE_DIR/known_ips.tsv" \
        || warn "cannot persist known IP: $user $ip"
}

save_cooldowns() {
    local key tmp="$STATE_DIR/cooldowns.tsv.tmp"

    # A dry run must not change persistent state.
    (( ALERT_DRY_RUN )) && return 0

    # Drop expired entries from memory as well as from the file.
    for key in "${!COOLDOWN[@]}"; do
        (( COOLDOWN[$key] > NOW )) || unset "COOLDOWN[$key]"
    done

    if ! {
        for key in "${!COOLDOWN[@]}"; do
            printf '%s\t%s\n' "$key" "${COOLDOWN[$key]}"
        done
    } >"$tmp"; then
        warn "cannot persist alert cooldowns"
        return 1
    fi

    if ! mv -- "$tmp" "$STATE_DIR/cooldowns.tsv"; then
        warn "cannot persist alert cooldowns"
        return 1
    fi
}

# ---------------------------------------------------------------------------
# Detection windows (fixed windows anchored at the first attempt)
# ---------------------------------------------------------------------------

note_ip_failure() {
    local ip=$1 start=${IP_FAIL_START[$1]:-}

    if [[ -z $start ]] || (( NOW - start >= BRUTE_IP_WINDOW )); then
        IP_FAIL_START[$ip]=$NOW
        IP_FAIL_COUNT[$ip]=0
    fi
    IP_FAIL_COUNT[$ip]=$(( ${IP_FAIL_COUNT[$ip]:-0} + 1 ))
}

ip_failure_count() {
    local ip=$1 start=${IP_FAIL_START[$1]:-}

    if [[ -n $start ]] && (( NOW - start < BRUTE_IP_WINDOW )); then
        printf '%s' "${IP_FAIL_COUNT[$ip]:-0}"
    else
        printf '0'
    fi
}

note_user_failure() {
    local user=$1 ip=$2 key="$1|$2" start=${UF_FAIL_START["$1|$2"]:-}

    if [[ -z $start ]] || (( NOW - start >= SUCCESS_FAIL_WINDOW )); then
        UF_FAIL_START[$key]=$NOW
        UF_FAIL_COUNT[$key]=0
    fi
    UF_FAIL_COUNT[$key]=$(( ${UF_FAIL_COUNT[$key]:-0} + 1 ))
}

user_failure_count() {
    local key="$1|$2" start=${UF_FAIL_START["$1|$2"]:-}

    if [[ -n $start ]] && (( NOW - start < SUCCESS_FAIL_WINDOW )); then
        printf '%s' "${UF_FAIL_COUNT[$key]:-0}"
    else
        printf '0'
    fi
}

reset_user_failures() {
    local key="$1|$2"
    unset 'UF_FAIL_START[$key]' 'UF_FAIL_COUNT[$key]'
}

note_user_attempt() {
    local user=$1 ip=$2 start=${USER_FAIL_START[$1]:-} ips

    if [[ -z $start ]] || (( NOW - start >= BRUTE_USER_WINDOW )); then
        USER_FAIL_START[$user]=$NOW
        USER_FAIL_COUNT[$user]=0
        USER_FAIL_IPS[$user]=""
    fi
    USER_FAIL_COUNT[$user]=$(( ${USER_FAIL_COUNT[$user]:-0} + 1 ))

    ips=${USER_FAIL_IPS[$user]:-}
    if [[ "|$ips|" != *"|$ip|"* ]]; then
        USER_FAIL_IPS[$user]=${ips:+$ips|}$ip
    fi
}

user_attempt_count() {
    local user=$1 start=${USER_FAIL_START[$1]:-}

    if [[ -n $start ]] && (( NOW - start < BRUTE_USER_WINDOW )); then
        printf '%s' "${USER_FAIL_COUNT[$user]:-0}"
    else
        printf '0'
    fi
}

user_attempt_ip_count() {
    local user=$1 start=${USER_FAIL_START[$1]:-} ips
    local -a parts=()

    if [[ -n $start ]] && (( NOW - start < BRUTE_USER_WINDOW )); then
        ips=${USER_FAIL_IPS[$user]:-}
        if [[ -n $ips ]]; then
            IFS='|' read -r -a parts <<<"$ips"
            printf '%s' "${#parts[@]}"
            return
        fi
    fi
    printf '0'
}

note_enumeration() {
    local ip=$1 user=$2 start=${ENUM_START[$1]:-} seen

    if [[ -z $start ]] || (( NOW - start >= ENUM_WINDOW )); then
        ENUM_START[$ip]=$NOW
        ENUM_COUNT[$ip]=0
        start=$NOW
    fi

    seen="en|$ip|$user"
    [[ ${ENUM_SEEN[$seen]:-} == "$start" ]] && return 0
    ENUM_SEEN[$seen]=$start
    ENUM_COUNT[$ip]=$(( ${ENUM_COUNT[$ip]:-0} + 1 ))
}

enumeration_count() {
    local ip=$1 start=${ENUM_START[$1]:-}

    if [[ -n $start ]] && (( NOW - start < ENUM_WINDOW )); then
        printf '%s' "${ENUM_COUNT[$ip]:-0}"
    else
        printf '0'
    fi
}

# Drop expired bookkeeping occasionally so long-running daemons stay bounded.
prune_tracking() {
    (( NOW - LAST_PRUNE >= TRACKING_PRUNE_INTERVAL )) || return 0
    LAST_PRUNE=$NOW

    local key
    for key in "${!IP_FAIL_START[@]}"; do
        (( NOW - IP_FAIL_START[$key] >= BRUTE_IP_WINDOW )) \
            && unset "IP_FAIL_START[$key]" "IP_FAIL_COUNT[$key]"
    done
    for key in "${!UF_FAIL_START[@]}"; do
        (( NOW - UF_FAIL_START[$key] >= SUCCESS_FAIL_WINDOW )) \
            && unset "UF_FAIL_START[$key]" "UF_FAIL_COUNT[$key]"
    done
    for key in "${!USER_FAIL_START[@]}"; do
        (( NOW - USER_FAIL_START[$key] >= BRUTE_USER_WINDOW )) \
            && unset "USER_FAIL_START[$key]" "USER_FAIL_COUNT[$key]" "USER_FAIL_IPS[$key]"
    done
    for key in "${!ENUM_START[@]}"; do
        (( NOW - ENUM_START[$key] >= ENUM_WINDOW )) \
            && unset "ENUM_START[$key]" "ENUM_COUNT[$key]"
    done
    for key in "${!ENUM_SEEN[@]}"; do
        (( NOW - ENUM_SEEN[$key] >= ENUM_WINDOW )) \
            && unset "ENUM_SEEN[$key]"
    done
}

# ---------------------------------------------------------------------------
# Detection rules
# ---------------------------------------------------------------------------

detect_failed_login() {
    local user=$1 ip=$2 method=$3 ip_count enumeration user_count source_count

    [[ -n $user ]] || return 0
    case "$ip" in ""|unknown|localhost) return 0 ;; esac

    note_ip_failure "$ip"
    note_user_failure "$user" "$ip"
    note_enumeration "$ip" "$user"
    note_user_attempt "$user" "$ip"

    ip_count=$(ip_failure_count "$ip")
    if (( ip_count >= BRUTE_IP_COUNT )); then
        report_finding brute-force-ip WARNING \
            "$ip_count failed attempts from $ip" "" "$ip" \
            "$ip_count failed $method attempts came from $ip within $(( BRUTE_IP_WINDOW / 60 )) minutes (latest target: $user)."
    fi

    user_count=$(user_attempt_count "$user")
    if (( user_count >= BRUTE_USER_COUNT )); then
        source_count=$(user_attempt_ip_count "$user")
        report_finding brute-force-user WARNING \
            "$user was targeted by $user_count failed attempts" "$user" "" \
            "$user_count failed $method attempts targeted $user from $source_count address(es) within $(( BRUTE_USER_WINDOW / 60 )) minutes."
    fi

    enumeration=$(enumeration_count "$ip")
    if (( enumeration >= ENUM_USER_COUNT )); then
        report_finding user-enumeration WARNING \
            "$enumeration usernames probed from $ip" "" "$ip" \
            "$enumeration distinct usernames were tried from $ip within $(( ENUM_WINDOW / 60 )) minutes."
    fi

    prune_tracking
}

detect_successful_login() {
    local user=$1 ip=$2 method=$3 fails

    case "$ip" in ""|unknown|localhost) return 0 ;; esac

    fails=$(user_failure_count "$user" "$ip")
    if (( fails >= FAILS_BEFORE_SUCCESS )); then
        report_finding success-after-failures CRITICAL \
            "$user succeeded after $fails failed attempts from $ip" "$user" "$ip" \
            "$fails failed attempts from $ip were followed by a successful $method login for $user within $(( SUCCESS_FAIL_WINDOW / 60 )) minutes."
    fi
    reset_user_failures "$user" "$ip"

    if (( NEW_IP_ALERTS )) && [[ -z ${KNOWN_IPS["$user|$ip"]:-} ]]; then
        report_finding new-ip WARNING \
            "$user logged in from a new address $ip" "$user" "$ip" \
            "This is the first successful login recorded for $user from $ip."
    fi
    remember_known_ip "$user" "$ip"

    if (( ROOT_LOGIN_ALERTS )) && [[ $user == root ]]; then
        if [[ $method == password || $method == keyboard-interactive ]]; then
            report_finding root-login CRITICAL \
                "root logged in with $method from $ip" root "$ip" \
                "A $method login for root was accepted from $ip. Password and keyboard-interactive logins for root are normally disabled."
        else
            report_finding root-login WARNING \
                "root logged in from $ip using $method" root "$ip" \
                "A successful $method login for root was accepted from $ip."
        fi
    fi
}

detect_publickey_login() {
    local user=$1 ip=$2 matched=$3 hash=$4

    [[ -z $matched || $matched == N/A ]] || return 0

    if [[ -z $hash ]]; then
        report_finding key-unverified WARNING \
            "could not verify the public key used by $user" "$user" "$ip" \
            "The sshd record contained no SHA256 fingerprint, so the key used by $user could not be matched against authorized_keys."
    elif key_files_readable "$user"; then
        report_finding key-unknown CRITICAL \
            "$user used a public key that is not in authorized_keys" "$user" "$ip" \
            "Key provided: $hash
No readable authorized_keys entry for $user matches this key."
    else
        report_finding key-unverified WARNING \
            "could not verify the public key used by $user" "$user" "$ip" \
            "Key provided: $hash
No readable authorized_keys file was found for $user."
    fi
}

# ---------------------------------------------------------------------------
# Event classification
# ---------------------------------------------------------------------------

handle_ssh_event() {
    local user=$1 ip=$2 status=$3 method=$4 hash=${5:-} matched

    if [[ $status == SUCCESS && $method == publickey ]]; then
        matched=$(match_key_hash "$user" "$hash")
        emit_record SSH "$user" "$ip" "$status" "$method" KeyHash "$matched"
        detect_publickey_login "$user" "$ip" "$matched" "$hash"
    else
        emit_record SSH "$user" "$ip" "$status" "$method"
    fi

    if [[ $status == SUCCESS ]]; then
        detect_successful_login "$user" "$ip" "$method"
    else
        detect_failed_login "$user" "$ip" "$method"
    fi
}

handle_pam_failure() {
    local line=$1 user ip
    local user_re='(^|[[:space:]])user=([^ ]+)'
    local rhost_re='(^|[[:space:]])rhost=([^ ]*)'

    if [[ $line =~ $user_re ]]; then
        user=${BASH_REMATCH[2]}
    else
        return 0
    fi

    if [[ $line =~ $rhost_re ]]; then
        ip=${BASH_REMATCH[2]}
    fi

    emit_record PAM "$user" "${ip:-unknown}" FAILED pam
}

handle_session_event() {
    local line=$1
    local logind_re='New session [0-9]+ of user ([^ .]+)'
    local su_re='su(\[[0-9]+\])?: .*session opened for user ([^ (]+)'

    # systemd-logind: "New session 2 of user alice."
    if [[ $line =~ $logind_re ]]; then
        emit_record LOGIN "${BASH_REMATCH[1]}" localhost SUCCESS session
        return 0
    fi

    # su: "session opened for user root(uid=0) by alice(uid=1000)"
    if [[ $line =~ $su_re ]]; then
        emit_record SU "${BASH_REMATCH[2]}" localhost SUCCESS session
        return 0
    fi
}

# Classify a single log line and emit a record when it matches a known event.
handle_line() {
    local line=$1 user ip hash
    local accepted_publickey='Accepted publickey for ([^ ]+) from ([^ ]+)'
    local accepted_password='Accepted password for ([^ ]+) from ([^ ]+)'
    local accepted_keyboard='Accepted keyboard-interactive(/pam)? for ([^ ]+) from ([^ ]+)'
    local failed_password='Failed password for (invalid user )?([^ ]+) from ([^ ]+)'
    local failed_publickey='Failed publickey for (invalid user )?([^ ]+) from ([^ ]+)'
    local failed_keyboard='Failed keyboard-interactive(/pam)? for (invalid user )?([^ ]+) from ([^ ]+)'

    now_epoch NOW

    # SSH successful publickey login
    if [[ $line =~ $accepted_publickey ]]; then
        user=${BASH_REMATCH[1]}
        ip=${BASH_REMATCH[2]}
        hash=$(extract_key_hash "$line")
        handle_ssh_event "$user" "$ip" SUCCESS publickey "$hash"
        return 0
    fi

    # SSH successful password login
    if [[ $line =~ $accepted_password ]]; then
        handle_ssh_event "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" SUCCESS password
        return 0
    fi

    # SSH successful keyboard-interactive/PAM login
    if [[ $line =~ $accepted_keyboard ]]; then
        handle_ssh_event "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" SUCCESS keyboard-interactive
        return 0
    fi

    # SSH failed password login (the "invalid user" prefix must be skipped)
    if [[ $line =~ $failed_password ]]; then
        handle_ssh_event "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" FAILED password
        return 0
    fi

    # SSH failed keyboard-interactive/PAM login
    if [[ $line =~ $failed_keyboard ]]; then
        handle_ssh_event "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}" FAILED keyboard-interactive
        return 0
    fi

    # SSH failed publickey login
    if [[ $line =~ $failed_publickey ]]; then
        handle_ssh_event "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" FAILED publickey
        return 0
    fi

    # PAM authentication failure
    if [[ $line == *"authentication failure"* ]]; then
        handle_pam_failure "$line"
        return 0
    fi

    # Local session (logind) or su session
    handle_session_event "$line"
    return 0
}

# ---------------------------------------------------------------------------
# Event sources
# ---------------------------------------------------------------------------

# Consume log lines from stdin.
read_lines() {
    local line
    while IFS= read -r line; do
        handle_line "$line"
    done
    return 0
}

# Print the journald units that exist on this host. Parses LoadState=
# instead of using --value, which systemd 219 (RHEL/CentOS 7) lacks.
journal_units() {
    local unit state

    command -v systemctl >/dev/null 2>&1 || return 0

    for unit in ssh.service sshd.service systemd-logind.service; do
        state=$(systemctl show -p LoadState "$unit" 2>/dev/null) || continue
        if [[ ${state#LoadState=} == loaded ]]; then
            printf '%s\n' "$unit"
        fi
    done
}

run_journal_source() {
    local -a args=(-f --since="$JOURNAL_BACKFILL")
    local -a identifiers=(sshd sshd-auth sshd-session su sudo login systemd-logind)
    local identifier units

    command -v journalctl >/dev/null 2>&1 || fail "journalctl not found"

    units=$(journal_units)
    [[ -n $units ]] || fail "no SSH or logind units found in the journal"

    # Match syslog identifiers rather than units: su/sudo/login run in
    # per-session scopes, so a unit filter would miss their PAM events.
    for identifier in "${identifiers[@]}"; do
        args+=(-t "$identifier")
    done

    info "watching journal identifiers: ${identifiers[*]}"
    journalctl "${args[@]}" | read_lines
}

auth_log_file() {
    if [[ -f /var/log/auth.log ]]; then
        printf '%s' "/var/log/auth.log"
    elif [[ -f /var/log/secure ]]; then
        printf '%s' "/var/log/secure"
    else
        return 1
    fi
}

run_authlog_source() {
    local log

    log=$(auth_log_file) || fail "neither /var/log/auth.log nor /var/log/secure exists"

    info "watching $log"
    tail -n "$AUTHLOG_BACKFILL_LINES" -F -- "$log" | read_lines
}

find_event_source() {
    case "$SOURCE" in
        auto)
            if command -v journalctl >/dev/null 2>&1 && [[ -n $(journal_units) ]]; then
                printf 'journal'
            elif auth_log_file >/dev/null; then
                printf 'authlog'
            else
                return 1
            fi
            ;;
        *)
            printf '%s' "$SOURCE"
            ;;
    esac
}

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

run_test_alert() {
    local body

    now_epoch NOW
    init_alerting

    body=$(build_alert_body INFO test-alert \
        "test alert from authwatch.sh on $HOST_SHORT" "" "" \
        "If you received this, the Brevo settings in $CONFIG_FILE work.")
    deliver_alert "[$HOST_SHORT] authwatch test" "$body" \
        || fail "test alert delivery failed"
    info "test alert processed"
}

main() {
    parse_args "$@"
    validate_config

    # Restrictive default permissions for state files and logs we create.
    umask 077

    # Remember CLI/runtime options so config assignments cannot override them.
    local cli_source=$SOURCE cli_output=$OUTPUT_MODE cli_log=$LOG_FILE
    local cli_alert_log=$ALERT_LOG cli_config=$CONFIG_FILE cli_state=$STATE_DIR
    local cli_lock=$LOCK_FILE cli_alerts=$ALERTS_ENABLED
    local cli_dry_run=$ALERT_DRY_RUN cli_lock_enabled=$LOCK_ENABLED
    local cli_test_alert=$TEST_ALERT
    local -a cli_key_dirs=("${KEY_DIRS[@]}")

    load_config

    SOURCE=$cli_source
    OUTPUT_MODE=$cli_output
    LOG_FILE=$cli_log
    ALERT_LOG=$cli_alert_log
    CONFIG_FILE=$cli_config
    STATE_DIR=$cli_state
    LOCK_FILE=$cli_lock
    ALERTS_ENABLED=$cli_alerts
    ALERT_DRY_RUN=$cli_dry_run
    LOCK_ENABLED=$cli_lock_enabled
    TEST_ALERT=$cli_test_alert
    KEY_DIRS=("${cli_key_dirs[@]}")

    validate_config
    validate_tunables

    if (( TEST_ALERT )); then
        run_test_alert
        return
    fi

    now_epoch NOW
    ALERT_HOUR_START=$NOW

    init_alerting
    ensure_state_dir
    ensure_log_file
    acquire_lock
    load_state

    local source
    source=$(find_event_source) || fail "no usable event source found (try --source)"

    case "$source" in
        journal) run_journal_source ;;
        authlog) run_authlog_source ;;
        stdin) read_lines ;;
        *) fail "unsupported source: $source" ;;
    esac
}

# Allow sourcing for tests without running the daemon.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    main "$@"
fi

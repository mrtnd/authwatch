#!/bin/bash

# Log file location
LOG_FILE="/var/log/login_attempts.log"

# Ensure log file exists and has proper permissions
if [ ! -f "$LOG_FILE" ]; then
    touch "$LOG_FILE"
    chmod 640 "$LOG_FILE"
    chown root:adm "$LOG_FILE"
fi

# Function to get all possible key hashes for a user with their full fingerprint lines
get_key_hashes() {
    local user=$1
    local home_dir=$(getent passwd "$user" | cut -d: -f6)
    local auth_keys="${home_dir}/.ssh/authorized_keys"
    local hashes=""

    # Check default user home directory
    if [ -f "$auth_keys" ] && [ -r "$auth_keys" ]; then
        hashes=$(ssh-keygen -l -f "$auth_keys" 2>/dev/null)
    fi

    # Check system-wide per-user keys
    if [ -z "$hashes" ] && [ -f "/etc/ssh/authorized_keys/$user" ] && [ -r "/etc/ssh/authorized_keys/$user" ]; then
        hashes=$(ssh-keygen -l -f "/etc/ssh/authorized_keys/$user" 2>/dev/null)
    fi

    # Check common shared locations
    for shared_dir in "/shared/ssh_keys" "/opt/ssh/authorized_keys"; do
        if [ -f "$shared_dir/$user" ] && [ -r "$shared_dir/$user" ]; then
            new_hashes=$(ssh-keygen -l -f "$shared_dir/$user" 2>/dev/null)
            if [ -n "$new_hashes" ]; then
                [ -n "$hashes" ] && hashes="$hashes\n$new_hashes" || hashes="$new_hashes"
            fi
        fi
    done

    [ -n "$hashes" ] && echo -e "$hashes" || echo "N/A"
}

# Function to match log hash with authorized keys
match_key_hash() {
    local user=$1
    local log_hash=$2
    local all_hashes=$(get_key_hashes "$user")

    if [ "$all_hashes" = "N/A" ]; then
        echo "N/A"
    elif [ -n "$log_hash" ]; then
        echo "$all_hashes" | grep "$log_hash" | head -n1 || echo "N/A"
    else
        echo "N/A"
    fi
}

# Function to log attempts
log_attempt() {
    local timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    local type=$1
    local user=$2
    local ip=$3
    local status=$4
    local used_key_hash=$5
    local auth_method=$6  # NEW: Added auth_method parameter

    if [ "$type" = "SSH" ]; then
        if [ "$status" = "SUCCESS" ] && [ "$auth_method" = "publickey" ]; then
            matched_hash=$(match_key_hash "$user" "$used_key_hash")
            echo "[$timestamp] $type - User: $user, IP: $ip, Status: $status, AuthMethod: publickey, UsedKeyHash: $matched_hash" >> "$LOG_FILE"
        elif [ "$status" = "SUCCESS" ] && [ "$auth_method" = "password" ]; then  # NEW: Password auth success
            echo "[$timestamp] $type - User: $user, IP: $ip, Status: $status, AuthMethod: password" >> "$LOG_FILE"
        else
            key_hashes=$(get_key_hashes "$user" | awk '{print $2}' | tr '\n' '|' | sed 's/|$//')
            echo "[$timestamp] $type - User: $user, IP: $ip, Status: $status, AuthMethod: $auth_method, PossibleKeyHashes: $key_hashes" >> "$LOG_FILE"
        fi
    else
        echo "[$timestamp] $type - User: $user, IP: $ip, Status: $status" >> "$LOG_FILE"
    fi
}

# Monitor auth log (works for both Ubuntu/Debian and RHEL/CentOS)
if [ -f "/var/log/auth.log" ]; then
    AUTH_LOG="/var/log/auth.log"  # Debian/Ubuntu
else
    AUTH_LOG="/var/log/secure"    # RHEL/CentOS
fi

# Check if script is already running
if pidof -o $$ -x "$0" >/dev/null; then
    echo "Script is already running"
    exit 1
fi

# Tail the auth log and process login attempts
tail -F "$AUTH_LOG" | while read line; do
    # SSH successful login (public key)
    if echo "$line" | grep -q "sshd.*Accepted publickey"; then
        user=$(echo "$line" | grep -o "for [^ ]*" | cut -d' ' -f2)
        ip=$(echo "$line" | grep -o "from [^ ]*" | cut -d' ' -f2)
        key_hash=$(echo "$line" | grep -o "SHA256:[^ ]*" | head -n1 || echo "")
        log_attempt "SSH" "$user" "$ip" "SUCCESS" "$key_hash" "publickey"

    # NEW: SSH successful login (password)
    elif echo "$line" | grep -q "sshd.*Accepted password"; then
        user=$(echo "$line" | grep -o "for [^ ]*" | cut -d' ' -f2)
        ip=$(echo "$line" | grep -o "from [^ ]*" | cut -d' ' -f2)
        log_attempt "SSH" "$user" "$ip" "SUCCESS" "" "password"

    # SSH failed login
    elif echo "$line" | grep -q "sshd.*Failed password"; then
        user=$(echo "$line" | grep -o "for [^ ]*" | cut -d' ' -f2)
        ip=$(echo "$line" | grep -o "from [^ ]*" | cut -d' ' -f2)
        log_attempt "SSH" "$user" "$ip" "FAILED" "" "password"

    # Local login successful (via su)
    elif echo "$line" | grep -q "su.*session opened"; then
        user=$(echo "$line" | grep -o "to [^)]*" | cut -d' ' -f2)
        ip="localhost"
        log_attempt "SU" "$user" "$ip" "SUCCESS" "" ""

    # PAM authentication failure
    elif echo "$line" | grep -q "pam_unix.*authentication failure"; then
        user=$(echo "$line" | grep -o "user=[^ ]*" | cut -d'=' -f2)
        ip="unknown"
        log_attempt "PAM" "$user" "$ip" "FAILED" "" ""
    fi
done

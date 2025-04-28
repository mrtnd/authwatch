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
    for shared_dir in "/shared/ssh_keys" "/opt/ssh/authorized_keys" "/home/jump/.ssh/authorized_keys" "/home/martin/.ssh/authorized_keys"; do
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
    local auth_method=$5
    local auth_detail=$6

    if [ "$type" = "SSH" ]; then
        if [ "$status" = "SUCCESS" ] && [ "$auth_method" = "publickey" ] && [ -n "$auth_detail" ]; then
            matched_hash=$(match_key_hash "$user" "$auth_detail")
            echo "[$timestamp] $type - User: $user, IP: $ip, Status: $status, AuthMethod: $auth_method, KeyHash: $matched_hash" >> "$LOG_FILE"
        elif [ "$auth_method" = "password" ]; then
            echo "[$timestamp] $type - User: $user, IP: $ip, Status: $status, AuthMethod: $auth_method" >> "$LOG_FILE"
        else
            key_hashes=$(get_key_hashes "$user" | awk '{print $2}' | tr '\n' '|' | sed 's/|$//')
            echo "[$timestamp] $type - User: $user, IP: $ip, Status: $status, AuthMethod: $auth_method, PossibleKeyHashes: $key_hashes" >> "$LOG_FILE"
        fi
    else
        echo "[$timestamp] $type - User: $user, IP: $ip, Status: $status, AuthMethod: $auth_method" >> "$LOG_FILE"
    fi
}

# Check if script is already running
if pidof -o $$ -x "$0" >/dev/null; then
    echo "Script is already running"
    exit 1
fi

# Use journalctl to monitor SSH and authentication events
journalctl -u ssh -u systemd-logind --since "now" -f | while read line; do
    # SSH successful publickey login
    if echo "$line" | grep -q "Accepted publickey"; then
        user=$(echo "$line" | grep -o "for [^ ]*" | cut -d' ' -f2)
        ip=$(echo "$line" | grep -o "from [^ ]*" | cut -d' ' -f2)
        key_hash=$(echo "$line" | grep -o "SHA256:[^ ]*" | head -n1 || echo "")
        log_attempt "SSH" "$user" "$ip" "SUCCESS" "publickey" "$key_hash"

    # SSH successful password login
    elif echo "$line" | grep -q "Accepted password"; then
        user=$(echo "$line" | grep -o "for [^ ]*" | cut -d' ' -f2)
        ip=$(echo "$line" | grep -o "from [^ ]*" | cut -d' ' -f2)
        log_attempt "SSH" "$user" "$ip" "SUCCESS" "password" ""

    # SSH failed password login
    elif echo "$line" | grep -q "Failed password"; then
        user=$(echo "$line" | grep -o "for [^ ]*" | cut -d' ' -f2)
        ip=$(echo "$line" | grep -o "from [^ ]*" | cut -d' ' -f2)
        log_attempt "SSH" "$user" "$ip" "FAILED" "password" ""

    # SSH failed publickey login
    elif echo "$line" | grep -q "Failed publickey"; then
        user=$(echo "$line" | grep -o "for [^ ]*" | cut -d' ' -f2)
        ip=$(echo "$line" | grep -o "from [^ ]*" | cut -d' ' -f2)
        log_attempt "SSH" "$user" "$ip" "FAILED" "publickey" ""

    # Local login successful (via systemd-logind)
    elif echo "$line" | grep -q "New session.*of user"; then
        user=$(echo "$line" | grep -o "user [^ ]*" | cut -d' ' -f2)
        ip="localhost"
        log_attempt "LOGIN" "$user" "$ip" "SUCCESS" "session" ""

    # Authentication failure (PAM)
    elif echo "$line" | grep -q "authentication failure"; then
        user=$(echo "$line" | grep -o "user=[^ ]*" | cut -d'=' -f2)
        ip="unknown"
        auth_method=$(echo "$line" | grep -o "rhost=[^ ]*" | cut -d'=' -f2 || echo "unknown")
        log_attempt "PAM" "$user" "$ip" "FAILED" "pam" ""
    fi
done

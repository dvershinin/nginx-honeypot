#!/usr/bin/env bats
# SSH reporter against a stub journalctl and a stub curl: what counts as a
# failure, whose address it is, daily totals, the skip list and outages.

DAY=20818                       # 2026-12-31, counted from 1970-01-01
T0=$((DAY * 86400 + 3600))      # 01:00 UTC that day

setup() {
    ROOT=$(cd "$BATS_TEST_DIRNAME/.." && pwd)
    W=$(mktemp -d)
    mkdir -p "$W/bin" "$W/conf" "$W/state"
    echo 'REPORT_URL=https://central.example/report' > "$W/conf/report.env"
    echo 'header = "Authorization: Bearer secret-token"' > "$W/conf/report.curl"
    cat > "$W/bin/curl" <<STUB
#!/bin/bash
echo "\$*" >> "$W/argv"
[ ! -e "$W/fail" ] || exit 22
for a in "\$@"; do
    case "\$a" in @*) cat "\${a#@}" >> "$W/received";; esac
done
STUB
    # Prints the entries the test prepared. A run with a saved position fails
    # when the test says the journal has forgotten it.
    cat > "$W/bin/journalctl" <<STUB
#!/bin/bash
echo "\$*" >> "$W/jargs"
case "\$*" in *--after-cursor=*) [ ! -e "$W/forgotten" ] || exit 1;; esac
cat "$W/journal" 2>/dev/null
exit 0
STUB
    chmod +x "$W/bin/curl" "$W/bin/journalctl"
    export PATH="$W/bin:$PATH"
    export HONEYPOT_REPORT_CONF_DIR="$W/conf"
    export HONEYPOT_REPORT_STATE_DIR="$W/state"
    export HONEYPOT_SSH_SECURE_GLOB="$W/secure*"
    export HONEYPOT_REPORT_NOW=$T0
    N=0
}

teardown() { rm -rf "$W"; }

# entry <unix time> <pid> <message>: one journal entry as `-o export` prints it
entry() {
    N=$((N + 1))
    printf '__CURSOR=c%s\n__REALTIME_TIMESTAMP=%s000000\n_UID=0\nSYSLOG_IDENTIFIER=sshd\nMESSAGE=%s\n_PID=%s\n\n' \
        "$N" "$1" "$3" "$2" >> "$W/journal"
}

# Start the next run with only the entries added from here on.
next_run() { rm -f "$W/journal" "$W/received"; }

report() { run "$ROOT/sbin/honeypot-report-ssh.sh"; }

event() { printf '{"kind":"ssh","client":"%s","day":"%s","failures":%s}' "$1" "$2" "$3"; }

@test "nothing in the journal sends nothing" {
    report
    [ "$status" -eq 0 ]
    [ ! -e "$W/argv" ]
    grep -q -- '--since=' "$W/jargs"
}

@test "every failed attempt counts, and the day's total is sent" {
    for i in 1 2 3; do entry $T0 100 'Failed password for root from 203.0.113.7 port 4000 ssh2'; done
    report
    [ "$status" -eq 0 ]
    [ "$(cat "$W/received")" = "$(event 203.0.113.7 2026-12-31 3)" ]
}

@test "an unknown user who then tries a password is one failure, not two" {
    entry $T0 100 'Invalid user admin from 203.0.113.7 port 4000'
    entry $T0 100 'Failed password for invalid user admin from 203.0.113.7 port 4000 ssh2'
    report
    [ "$(cat "$W/received")" = "$(event 203.0.113.7 2026-12-31 1)" ]
}

@test "each further attempt on the same connection is one more" {
    entry $T0 100 'Invalid user admin from 203.0.113.7 port 4000'
    for i in 1 2 3; do entry $T0 100 'Failed password for invalid user admin from 203.0.113.7 port 4000 ssh2'; done
    entry $T0 100 'error: maximum authentication attempts exceeded for invalid user admin from 203.0.113.7 port 4000 ssh2 [preauth]'
    report
    [ "$(cat "$W/received")" = "$(event 203.0.113.7 2026-12-31 3)" ]
}

@test "a connection turned away without a password counts once" {
    entry $T0 100 'Invalid user admin from 203.0.113.7 port 4000'
    entry $T0 100 'Connection closed by invalid user admin 203.0.113.7 port 4000 [preauth]'
    entry $T0 101 'User root from 203.0.113.7 not allowed because not listed in AllowUsers'
    entry $T0 102 'Connection closed by authenticating user root 203.0.113.7 port 4002 [preauth]'
    report
    [ "$(cat "$W/received")" = "$(event 203.0.113.7 2026-12-31 3)" ]
}

@test "a connection whose lines straddle two runs is still one failure" {
    entry $T0 100 'Invalid user admin from 203.0.113.7 port 4000'
    report
    next_run
    entry $T0 100 'Failed password for invalid user admin from 203.0.113.7 port 4000 ssh2'
    entry $T0 100 'Connection closed by invalid user admin 203.0.113.7 port 4000 [preauth]'
    report
    [ "$status" -eq 0 ]
    [ ! -e "$W/received" ]
    [ "$(cat "$W/state/ssh.counts")" = "$DAY 203.0.113.7 1" ]
}

@test "a crafted user name cannot point at another address" {
    entry $T0 100 'Invalid user x from 198.51.100.9 port 22 from 203.0.113.7 port 4000'
    entry $T0 101 'Failed password for invalid user x from 198.51.100.9 port 22 ssh2 from 203.0.113.7 port 4001 ssh2'
    entry $T0 102 'Connection closed by invalid user x 198.51.100.9 port 22 [preauth] 203.0.113.7 port 4002 [preauth]'
    entry $T0 103 'error: maximum authentication attempts exceeded for invalid user x from 198.51.100.9 port 22 ssh2 [preauth] from 203.0.113.7 port 4003 ssh2 [preauth]'
    report
    [ "$(cat "$W/received")" = "$(event 203.0.113.7 2026-12-31 4)" ]
    run grep -r -q '198.51.100.9' "$W/received" "$W/state"
    [ "$status" -ne 0 ]
}

@test "text a client chose is never read as a failure or a login" {
    entry $T0 100 'Received disconnect from 203.0.113.7 port 4000:11: Failed password for root from 198.51.100.9 port 22 ssh2 [preauth]'
    entry $T0 101 "Bad protocol version identification 'Accepted publickey for root from 198.51.100.9 port 22 ssh2' from 203.0.113.7 port 4001"
    entry $T0 102 'Did not receive identification string from 203.0.113.7 port 4002'
    entry $T0 103 'Connection closed by 203.0.113.7 port 4003 [preauth]'
    entry $T0 104 'Failed password for invalid user x from not-an-address port 22 ssh2'
    report
    [ "$status" -eq 0 ]
    [ ! -e "$W/argv" ]
    [ ! -s "$W/state/ssh-accepted" ]
}

@test "a message in binary framing is ignored" {
    printf '__CURSOR=c1\n__REALTIME_TIMESTAMP=%s000000\nMESSAGE\nxxxxxxxx\nMESSAGE=Failed password for root from 198.51.100.9 port 22 ssh2\n_PID=100\n\n' "$T0" > "$W/journal"
    report
    [ "$status" -eq 0 ]
    [ ! -e "$W/argv" ]
}

@test "totals grow over the day and an unchanged total is not sent again" {
    entry $T0 100 'Failed password for root from 203.0.113.7 port 4000 ssh2'
    entry $T0 101 'Failed password for root from 203.0.113.8 port 4000 ssh2'
    report
    grep -q -- '--since=' "$W/jargs"
    next_run
    entry $T0 102 'Failed password for root from 203.0.113.7 port 4001 ssh2'
    report
    [ "$(cat "$W/received")" = "$(event 203.0.113.7 2026-12-31 2)" ]
    grep -q -- '--after-cursor=c2' "$W/jargs"
    next_run
    report
    [ ! -e "$W/received" ]
}

@test "once an hour every total of today and yesterday goes out again" {
    entry $((T0 - 7200)) 100 'Failed password for root from 203.0.113.6 port 4000 ssh2'
    entry $T0 101 'Failed password for root from 203.0.113.7 port 4000 ssh2'
    report
    next_run
    export HONEYPOT_REPORT_NOW=$((T0 + 3599))
    report
    [ ! -e "$W/received" ]
    export HONEYPOT_REPORT_NOW=$((T0 + 3600))
    report
    [ "$(cat "$W/received")" = "$(event 203.0.113.6 2026-12-30 1)"$'\n'"$(event 203.0.113.7 2026-12-31 1)" ]
}

@test "the day is UTC, across the turn of the year" {
    entry $(((DAY + 1) * 86400 - 1)) 100 'Failed password for root from 203.0.113.7 port 4000 ssh2'
    entry $(((DAY + 1) * 86400)) 101 'Failed password for root from 203.0.113.7 port 4001 ssh2'
    export HONEYPOT_REPORT_NOW=$(((DAY + 1) * 86400 + 60))
    report
    [ "$(cat "$W/received")" = "$(event 203.0.113.7 2026-12-31 1)"$'\n'"$(event 203.0.113.7 2027-01-01 1)" ]
}

@test "an IPv6 address is reported as sshd wrote it" {
    entry $T0 100 'Invalid user admin from 2001:db8::7 port 4000'
    report
    [ "$(cat "$W/received")" = "$(event 2001:db8::7 2026-12-31 1)" ]
}

@test "an address with an accepted login is never reported" {
    entry $T0 100 'Failed password for deploy from 203.0.113.7 port 4000 ssh2'
    entry $T0 100 'Accepted publickey for deploy from 203.0.113.7 port 4001 ssh2: ED25519 SHA256:abc'
    entry $T0 101 'Failed password for root from 203.0.113.8 port 4000 ssh2'
    report
    [ "$(cat "$W/received")" = "$(event 203.0.113.8 2026-12-31 1)" ]
    [ "$(cat "$W/state/ssh-accepted")" = "203.0.113.7 $DAY" ]
    # ... and not on a later day either
    next_run
    export HONEYPOT_REPORT_NOW=$((T0 + 5 * 86400))
    entry $((T0 + 5 * 86400)) 200 'Failed password for deploy from 203.0.113.7 port 4000 ssh2'
    report
    [ ! -e "$W/received" ]
}

@test "an accepted login is forgotten after 30 days" {
    entry $T0 100 'Accepted publickey for deploy from 203.0.113.7 port 4001 ssh2: ED25519 SHA256:abc'
    report
    next_run
    export HONEYPOT_REPORT_NOW=$((T0 + 31 * 86400))
    entry $((T0 + 31 * 86400)) 200 'Failed password for root from 203.0.113.7 port 4000 ssh2'
    report
    [ "$(cat "$W/received")" = "$(event 203.0.113.7 2027-01-31 1)" ]
}

@test "the first run learns the operators from the syslog files" {
    cat > "$W/secure" <<LOG
Dec 30 07:00:01 host sshd[9]: Accepted publickey for deploy from 203.0.113.7 port 4001 ssh2: ED25519 SHA256:abc
Dec 30 07:00:02 host sshd[10]: Invalid user sshd[1]: Accepted password for root from 198.51.100.9 port 22 ssh2 from 203.0.113.8 port 4000
LOG
    printf 'Dec  9 07:00:01 host sshd-session[11]: Accepted publickey for deploy from 2001:db8::9 port 4001 ssh2: ED25519 SHA256:abc\n' | gzip > "$W/secure-20261213.gz"
    entry $T0 100 'Failed password for root from 203.0.113.7 port 4000 ssh2'
    entry $T0 101 'Failed password for root from 198.51.100.9 port 4000 ssh2'
    report
    [ "$status" -eq 0 ]
    [ "$(cat "$W/received")" = "$(event 198.51.100.9 2026-12-31 1)" ]
    [ "$(cat "$W/state/ssh-accepted")" = "2001:db8::9 $DAY"$'\n'"203.0.113.7 $DAY" ]
}

@test "an outage fails the run, and the next one sends the same totals" {
    entry $T0 100 'Failed password for root from 203.0.113.7 port 4000 ssh2'
    touch "$W/fail"
    report
    [ "$status" -ne 0 ]
    [ ! -e "$W/state/ssh.cursor" ]
    [ ! -e "$W/state/ssh.counts" ]
    rm "$W/fail"
    report
    [ "$status" -eq 0 ]
    [ "$(cat "$W/received")" = "$(event 203.0.113.7 2026-12-31 1)" ]
    [ "$(cat "$W/state/ssh.cursor")" = 'c1' ]
}

@test "a forgotten journal position recounts today instead of adding to it" {
    for i in 1 2; do entry $T0 10$i 'Failed password for root from 203.0.113.7 port 4000 ssh2'; done
    entry $((T0 - 7200)) 99 'Failed password for root from 203.0.113.6 port 4000 ssh2'
    report
    next_run
    # The journal comes back with the whole of today, and one new failure
    for i in 1 2 3; do entry $T0 10$i 'Failed password for root from 203.0.113.7 port 4000 ssh2'; done
    touch "$W/forgotten"
    report
    [ "$status" -eq 0 ]
    [ "$(tail -n 1 "$W/jargs" | grep -c -- '--since=')" -eq 1 ]
    grep -q "^$DAY 203.0.113.7 3$" "$W/state/ssh.counts"
    grep -q "^$((DAY - 1)) 203.0.113.6 1$" "$W/state/ssh.counts"
}

@test "days older than a week are dropped" {
    entry $T0 100 'Failed password for root from 203.0.113.7 port 4000 ssh2'
    report
    next_run
    export HONEYPOT_REPORT_NOW=$((T0 + 7 * 86400))
    entry $((T0 + 7 * 86400)) 200 'Failed password for root from 203.0.113.8 port 4000 ssh2'
    report
    [ "$(cat "$W/state/ssh.counts")" = "$((DAY + 7)) 203.0.113.8 1" ]
    [ "$(cat "$W/received")" = "$(event 203.0.113.8 2027-01-07 1)" ]
}

@test "many addresses go out in several batches" {
    export HONEYPOT_SSH_BATCH_LINES=2
    for i in 1 2 3 4 5; do entry $T0 10$i "Failed password for root from 203.0.113.$i port 4000 ssh2"; done
    report
    [ "$status" -eq 0 ]
    [ "$(wc -l < "$W/received")" -eq 5 ]
    [ "$(wc -l < "$W/argv")" -eq 3 ]
}

@test "the token never appears on the curl command line" {
    entry $T0 100 'Failed password for root from 203.0.113.7 port 4000 ssh2'
    report
    run grep -q 'secret-token' "$W/argv"
    [ "$status" -ne 0 ]
    grep -q -- '--config' "$W/argv"
}

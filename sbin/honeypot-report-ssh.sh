#!/bin/bash
# Report failed SSH logins to the central server: one total per address and UTC
# day. The total is the day's count so far, so sending it again is harmless.
# Run from nginx-honeypot-report-ssh.timer.
#
# What counts as a failure: every "Failed <method> for ..." line, and a
# connection sshd turned away without one (unknown or disallowed user). The
# address is taken from the fixed end of the line, after anything the client
# chose, so a crafted user name cannot point at someone else. Only entries
# logged by root under an sshd name are read.
#
# An address with an accepted login in the last 30 days is never reported, here
# or by honeypot-report.sh: it belongs to an operator.
#
# Config is shared with honeypot-report.sh (report.env, report.curl).
set -euo pipefail
umask 077

CONF_DIR=${HONEYPOT_REPORT_CONF_DIR:-/etc/nginx/honeypot}
STATE_DIR=${HONEYPOT_REPORT_STATE_DIR:-/var/lib/nginx-honeypot}
SECURE_GLOB=${HONEYPOT_SSH_SECURE_GLOB:-/var/log/secure*}
BATCH_LINES=${HONEYPOT_SSH_BATCH_LINES:-1000}
NOW=${HONEYPOT_REPORT_NOW:-$(date +%s)}
SKIP_DAYS=30       # an accepted login keeps an address unreported this long
KEEP_DAYS=6        # the central server refuses days older than a week
RESEND_SECONDS=3600
PID_MEMORY=300     # a connection's lines can straddle two runs

# shellcheck source=/dev/null
. "$CONF_DIR/report.env"

today=$((NOW / 86400))
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

state() {
    [ ! -e "$STATE_DIR/$1" ] || cat "$STATE_DIR/$1"
}

commit() {
    cp "$1" "$STATE_DIR/$2.tmp"
    mv -f "$STATE_DIR/$2.tmp" "$STATE_DIR/$2"
}

# First run: learn the operators from the syslog files, which reach back weeks.
# The sshd tag must be the line's own, not text a client put in a user name.
: > "$work/seed"
if [ ! -e "$STATE_DIR/ssh-accepted" ]; then
    # shellcheck disable=SC2086
    { zcat -f -- $SECURE_GLOB 2>/dev/null || true; } | awk -v day="$today" '
        {
            tag = 0
            for (i = 1; i <= 6 && i <= NF; i++) {
                if ($i ~ /^sshd[-a-z]*[[][0-9]+[]]:$/) { tag = i; break }
            }
            if (tag && $(tag + 1) == "Accepted" && $(tag + 3) == "for" && $(tag + 5) == "from" \
                    && $(tag + 7) == "port" && $(tag + 6) ~ /^[0-9a-fA-F:.]+$/) {
                print $(tag + 6), day
            }
        }' > "$work/seed"
fi

# New entries since the saved position. Without one, or when the journal no
# longer knows it, today is read again from the start and counted afresh.
match=(SYSLOG_IDENTIFIER=sshd SYSLOG_IDENTIFIER=sshd-session SYSLOG_IDENTIFIER=sshd-auth _UID=0)
cursor=$(state ssh.cursor)
recount=0
if [ -z "$cursor" ] || ! journalctl --no-pager --quiet --output=export \
        --after-cursor="$cursor" "${match[@]}" > "$work/journal" 2>/dev/null; then
    recount=1
    journalctl --no-pager --quiet --output=export \
        --since="$(date -d "@$((today * 86400))" '+%Y-%m-%d %H:%M:%S')" "${match[@]}" > "$work/journal"
fi

# One line per finding: A <ip> <day>, F <day> <ip> <count>, P <pid> <credit>
# <time>, C <cursor>. Days are counted from 1970-01-01, UTC.
awk -v now="$NOW" -v memory="$PID_MEMORY" -v recount="$recount" -v pidfile="$STATE_DIR/ssh.pids" '
    function ip_ok(s) {
        return length(s) <= 45 && s ~ /^[0-9a-fA-F:.]+$/ && s ~ /[.:]/
    }
    # The address in the last words of the message, or "" when they differ.
    function tail_ip(re, field,    w) {
        if (!match(msg, re)) {
            return ""
        }
        split(substr(msg, RSTART + 1, RLENGTH - 1), w, " ")
        return ip_ok(w[field]) ? w[field] : ""
    }
    function handle(    day, ip, attempt, w) {
        day = int(ts / 86400000000)
        if (msg ~ /^Accepted [^ ]+ for [^ ]+ from [^ ]+ port [0-9]+ /) {
            split(msg, w, " ")
            if (ip_ok(w[6])) {
                print "A", w[6], day
            }
            return
        }
        ip = ""
        attempt = 0
        if (msg ~ /^Failed [^ ]+ for /) {
            attempt = 1
            ip = tail_ip(" from [^ ]+ port [0-9]+ ssh2$", 2)
        } else if (msg ~ /^Invalid user /) {
            ip = tail_ip(" from [^ ]+ port [0-9]+$", 2)
        } else if (msg ~ /^User [^ ]+ from /) {
            ip = tail_ip(" from [^ ]+ not allowed because [A-Za-z\047 ]+$", 2)
        } else if (msg ~ /^error: maximum authentication attempts exceeded for /) {
            ip = tail_ip(" from [^ ]+ port [0-9]+ ssh2 [[]preauth[]]$", 2)
        } else if (msg ~ /^(Connection closed by|Connection reset by|Disconnected from) (authenticating|invalid) user /) {
            ip = tail_ip(" [^ ]+ port [0-9]+ [[]preauth[]]$", 1)
        }
        if (ip == "") {
            return
        }
        if (pid == "") {
            pid = "?" NR
        }
        # A turned-away connection counts once. The first failed attempt on it
        # is that same failure; every further attempt is one more.
        if (attempt) {
            if (credit[pid]) {
                credit[pid] = 0
            } else {
                add[day " " ip]++
            }
        } else if (!(pid in seen)) {
            add[day " " ip]++
            credit[pid] = 1
        }
        seen[pid] = int(ts / 1000000)
    }
    function flush() {
        if (!binary && msg != "" && ts != "") {
            handle()
        }
        if (cur != "") {
            last = cur
        }
        cur = ts = pid = msg = ""
        binary = 0
    }
    BEGIN {
        # After a recount every connection of today is read again in full.
        while (!recount && (getline line < pidfile) > 0) {
            split(line, w, " ")
            if (w[3] >= now - memory) {
                seen[w[1]] = w[3]
                credit[w[1]] = w[2]
            }
        }
    }
    /^$/ { flush(); next }
    # A value with a line break arrives in binary framing. sshd never logs one.
    /^MESSAGE$/ { binary = 1; next }
    /^__CURSOR=/ { if (cur == "") cur = substr($0, 10); next }
    /^__REALTIME_TIMESTAMP=/ { if (ts == "") ts = substr($0, 22); next }
    /^_PID=/ { if (pid == "") pid = substr($0, 6); next }
    /^MESSAGE=/ { if (msg == "") msg = substr($0, 9); next }
    END {
        flush()
        for (k in add) {
            print "F", k, add[k]
        }
        for (p in seen) {
            if (seen[p] >= now - memory) {
                print "P", p, credit[p] + 0, seen[p]
            }
        }
        if (last != "") {
            print "C " last
        }
    }' "$work/journal" > "$work/parsed"

# The skip list is saved at once, whatever happens to the report below.
{ state ssh-accepted; cat "$work/seed"; awk '$1 == "A" { print $2, $3 }' "$work/parsed"; } \
    | awk -v oldest="$((today - SKIP_DAYS))" '
        $2 >= oldest && (!($1 in day) || $2 > day[$1]) { day[$1] = $2 }
        END { for (ip in day) print ip, day[ip] }' | sort > "$work/accepted"
commit "$work/accepted" ssh-accepted

resend=0
resent=$(state ssh.resent)
if [ -z "$resent" ] || [ $((NOW - resent)) -ge "$RESEND_SECONDS" ]; then
    resend=1
fi

# New totals, and one event for each that changed. Once an hour every total of
# today and yesterday goes out again, so a report the server lost heals.
: > "$work/counts"
: > "$work/events"
{ state ssh.counts | sed 's/^/O /'; grep '^F ' "$work/parsed" || true; } \
    | awk -v today="$today" -v keep="$KEEP_DAYS" -v recount="$recount" -v resend="$resend" \
        -v skipfile="$work/accepted" -v counts="$work/counts" -v events="$work/events" '
    function civil(z,    era, doe, yoe, y, doy, mp, d, m) {
        z += 719468
        era = int(z / 146097)
        doe = z - era * 146097
        yoe = int((doe - int(doe / 1460) + int(doe / 36524) - int(doe / 146096)) / 365)
        y = yoe + era * 400
        doy = doe - (365 * yoe + int(yoe / 4) - int(yoe / 100))
        mp = int((5 * doy + 2) / 153)
        d = doy - int((153 * mp + 2) / 5) + 1
        m = mp < 10 ? mp + 3 : mp - 9
        return sprintf("%04d-%02d-%02d", m <= 2 ? y + 1 : y, m, d)
    }
    BEGIN {
        while ((getline line < skipfile) > 0) {
            split(line, w, " ")
            skip[w[1]] = 1
        }
    }
    $2 < today - keep { next }
    $1 == "O" && !(recount && $2 == today) { total[$2 " " $3] = $4 }
    $1 == "F" { total[$2 " " $3] += $4; changed[$2 " " $3] = 1 }
    END {
        for (k in total) {
            print k, total[k] > counts
            split(k, w, " ")
            if (((k in changed) || (resend && w[1] >= today - 1)) && !(w[2] in skip)) {
                printf "{\"kind\":\"ssh\",\"client\":\"%s\",\"day\":\"%s\",\"failures\":%d}\n", \
                    w[2], civil(w[1]), total[k] > events
            }
        }
    }'

# State moves forward only after the server took every batch: a failed run
# reads the same entries again and sends the same totals.
if [ -s "$work/events" ]; then
    sort "$work/events" > "$work/sorted"
    split -l "$BATCH_LINES" "$work/sorted" "$work/batch."
    for batch in "$work"/batch.*; do
        curl --silent --show-error --fail --max-time 30 \
            --config "$CONF_DIR/report.curl" \
            --header 'Content-Type: application/x-ndjson' \
            --data-binary "@$batch" \
            --output /dev/null \
            "$REPORT_URL"
    done
fi

sort "$work/counts" > "$work/counts.sorted"
commit "$work/counts.sorted" ssh.counts
awk '$1 == "P" { print $2, $3, $4 }' "$work/parsed" > "$work/pids"
commit "$work/pids" ssh.pids
sed -n 's/^C //p' "$work/parsed" > "$work/cursor"
[ ! -s "$work/cursor" ] || commit "$work/cursor" ssh.cursor
if [ "$resend" = 1 ]; then
    echo "$NOW" > "$work/resent"
    commit "$work/resent" ssh.resent
fi

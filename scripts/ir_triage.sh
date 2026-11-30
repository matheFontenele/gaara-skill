#!/usr/bin/env bash
# ir_triage.sh — read-only collection of compromise signals.
#
# It does not kill a process, block the network, delete a file or restart a service.
# All it does is read, aggregate, redact and hash what it finds.
#
# Usage:
#   ./ir_triage.sh
#   ./ir_triage.sh --output /tmp/ir.json
#   ./ir_triage.sh --root /mnt/image --format md
#   ./ir_triage.sh --since 14 --no-live
#
# Exit codes: 0 clean | 1 error | 2 usage | 3 high/critical finding

set -uo pipefail

VERSION="1.0"
TOOL="ir_triage"
ROOT="/"
OUTPUT=""
FORMAT="json"
SINCE_DAYS=7
LIVE="auto"
REDACT="on"
REDACT_REASON=""
WEBROOTS=()
TIMEOUT=15
MAX_WEB_FILES=3000
MAX_ITEMS=25

usage() {
    sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'
    cat <<'EOF'

Options:
  --root DIR       analyzes an alternative tree (mounted image, stopped container)
  --webroot DIR    adds a web directory to scan (repeatable)
  --output FILE    writes the report; also writes FILE.sha256 with the manifest
  --format json|md output (default: json)
  --since DAYS     window of recent files (default: 7)
  --no-live        does not read processes, network or docker
  --redact on|off  secret redaction (default: on); off requires a justification
  --help           this help

Read-only. Requires bash, coreutils, find, grep, awk and python3.
Some signals (process, network, docker) require root; without root, the script
declares the limitation instead of pretending it verified them.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --root) ROOT="${2:-}"; shift 2 ;;
        --webroot) WEBROOTS+=("${2:-}"); shift 2 ;;
        --output) OUTPUT="${2:-}"; shift 2 ;;
        --format) FORMAT="${2:-}"; shift 2 ;;
        --since) SINCE_DAYS="${2:-}"; shift 2 ;;
        --no-live) LIVE="0"; shift ;;
        --redact) REDACT="${2:-}"; shift 2 ;;
        --redact-off-reason) REDACT_REASON="${2:-}"; shift 2 ;;
        --help|-h) usage; exit 0 ;;
        *) echo "error: unknown option: $1" >&2; exit 2 ;;
    esac
done

case "$FORMAT" in json|md) ;; *) echo "error: --format must be json or md" >&2; exit 2 ;; esac
case "$REDACT" in on|off) ;; *) echo "error: --redact must be on or off" >&2; exit 2 ;; esac
if [ "$REDACT" = "off" ] && [ -z "$REDACT_REASON" ]; then
    echo "error: --redact off requires --redact-off-reason" >&2
    exit 2
fi
case "$SINCE_DAYS" in ''|*[!0-9]*) echo "error: --since must be a number of days" >&2; exit 2 ;; esac
[ -d "$ROOT" ] || { echo "error: --root is not a directory: $ROOT" >&2; exit 1; }
[ "$(uname -s 2>/dev/null)" = "Linux" ] || { echo "error: scope is Linux" >&2; exit 2; }

ROOT="$(cd "$ROOT" && pwd)"
if [ "$ROOT" = "/" ]; then R=""; else R="$ROOT"; fi
if [ "$ROOT" != "/" ] && [ "$LIVE" = "auto" ]; then LIVE="0"; fi
[ "$LIVE" = "auto" ] && LIVE="1"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/gaara-ir.XXXXXX")" || exit 1
FINDINGS="$WORK/findings.tsv"
MANIFEST="$WORK/manifest.tsv"
: > "$FINDINGS"
: > "$MANIFEST"
trap 'rm -rf "$WORK"' EXIT

STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
HOST="$(hostname 2>/dev/null || echo unknown)"
[ "$ROOT" != "/" ] && HOST="root:$ROOT"
UID_NOW="$(id -u 2>/dev/null || echo 1)"

clean() { printf '%s' "${1:-}" | tr '\n\r\t' '   ' | tr -d '\037'; }

emit() {
    # 16 fields separated by US (0x1f)
    local sev="$1" conf="$2" cat="$3" title="$4" src="$5" loc="$6" ex="$7"
    local imp="$8" act="$9" cmd="${10}" rb="${11}" tgt="${12}" fp="${13}"
    local nobs="${14}" mit="${15}" stype="${16}"
    printf '%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\n' \
        "$(clean "$sev")" "$(clean "$conf")" "$(clean "$cat")" "$(clean "$title")" \
        "$(clean "$src")" "$(clean "$loc")" "$(clean "$ex")" "$(clean "$imp")" \
        "$(clean "$act")" "$(clean "$cmd")" "$(clean "$rb")" "$(clean "$tgt")" \
        "$(clean "$fp")" "$(clean "$nobs")" "$(clean "$mit")" "$(clean "$stype")" >> "$FINDINGS"
}

hash_file() {
    local path="$1" sum size mtime
    [ -f "$path" ] && [ -r "$path" ] || { printf 'unavailable'; return; }
    sum="$(sha256sum -- "$path" 2>/dev/null | awk '{print $1}')" || sum=""
    [ -n "$sum" ] || { printf 'unavailable'; return; }
    size="$(stat -c '%s' -- "$path" 2>/dev/null || echo '?')"
    mtime="$(date -u -d "@$(stat -c '%Y' -- "$path" 2>/dev/null || echo 0)" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo '?')"
    printf '%s\t%s\t%s\t%s\n' "$path" "$sum" "$size" "$mtime" >> "$MANIFEST"
    printf '%s' "$sum"
}

is_private() {
    case "$1" in
        10.*|127.*|192.168.*|169.254.*|::1|fe80:*|fc00:*|fd00:*) return 0 ;;
        172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 0 ;;
        *) return 1 ;;
    esac
}

# ---------------------------------------------------------------- webshell

scan_webshells() {
    local roots=() f base sev conf note strong double writable suspicious
    if [ ${#WEBROOTS[@]} -gt 0 ]; then
        for candidate in "${WEBROOTS[@]}"; do
            # with --root, an absolute path is interpreted inside the analyzed tree
            if [ -n "$R" ]; then
                case "$candidate" in
                    "$R"/*) ;;
                    /*) candidate="$R$candidate" ;;
                esac
            fi
            [ -d "$candidate" ] && roots+=("$candidate")
        done
    else
        for candidate in "$R/var/www" "$R/srv/www" "$R/usr/share/nginx/html" \
                         "$R"/home/*/public_html "$R"/home/*/www "$R"/home/*/htdocs; do
            [ -d "$candidate" ] && roots+=("$candidate")
        done
    fi
    [ ${#roots[@]} -eq 0 ] && return

    local p1='eval[[:space:]]*\([[:space:]]*(base64_decode|gzinflate|str_rot13|gzuncompress)'
    local p2='(eval|assert|system|shell_exec|passthru|popen|proc_open)[[:space:]]*\([[:space:]]*[$]_(POST|GET|REQUEST|COOKIE)'
    local p3='preg_replace[[:space:]]*\([^;]*/e'
    local p4='create_function[[:space:]]*\('
    local p5='[$]_(POST|GET|REQUEST|COOKIE)[[:space:]]*\[[^]]*\][[:space:]]*\('
    local p6='call_user_func(_array)?[[:space:]]*\([[:space:]]*[$]_(POST|GET|REQUEST|COOKIE)'

    local count=0
    while IFS= read -r f; do
        [ -n "$f" ] || continue
        count=$((count + 1))
        [ "$count" -gt "$MAX_WEB_FILES" ] && break
        case "$f" in *.php|*.phtml|*.phar|*.php3|*.php4|*.php5|*.php7|*.inc|*.php.*) ;; *) continue ;; esac

        strong=0; double=0; writable=0; suspicious=0
        if grep -EIlq -e "$p1" -e "$p2" -e "$p3" -e "$p4" -e "$p5" -e "$p6" -- "$f" 2>/dev/null; then
            strong=1
        fi
        case "$f" in
            *.php.jpg|*.php.jpeg|*.php.png|*.php.gif|*.php.txt|*.php.pdf|*.php.zip|*.phtml.jpg|*.phar.jpg)
                double=1 ;;
        esac
        case "$f" in
            */uploads/*|*/upload/*|*/cache/*|*/sessions/*|*/images/*) writable=1 ;;
        esac
        base="$(basename -- "$f")"
        case "$base" in
            *shell*|*cmd*|*upload*|*wso*|*c99*|*r57*|*b374k*|*alfa*|*pws*|*spy*) suspicious=1 ;;
        esac

        [ "$strong" = 1 ] || [ "$double" = 1 ] || continue
        # isolated eval/obfuscation in third-party code is common: report only if there is
        # a writable context, a recent change, a suspicious name or a double extension.
        if [ "$strong" = 1 ] && [ "$double" = 0 ]; then
            case "$f" in
                */vendor/*|*/node_modules/*)
                    [ "$writable" = 1 ] || [ "$suspicious" = 1 ] || continue ;;
                *)
                    if [ "$writable" = 0 ] && [ "$suspicious" = 0 ]; then
                        [ -n "$(find "$f" -newermt "-${SINCE_DAYS} days" 2>/dev/null)" ] || continue
                    fi ;;
            esac
        fi

        local matched=""
        [ "$strong" = 1 ] && matched="dynamic execution pattern"
        [ "$double" = 1 ] && matched="${matched:+$matched; }double extension"

        if [ "$writable" = 1 ]; then
            sev="critical"; conf="high"
        else
            sev="high"; conf="medium"
        fi
        note="Legacy CMSs and proprietary licensing use eval/obfuscation. Confirm the content and the hash before removing it."
        emit "$sev" "$conf" "detection/upload-webshell" \
            "Possible webshell: $base" "$f" "file; sha256=$(hash_file "$f")" \
            "$matched" \
            "File with dynamic execution reachable by the web server. It may allow remote command execution." \
            "escalate" "" "" "" "$note" "the content was not executed" "T1505.003" "log"
    done < <(timeout 25 find "${roots[@]}" -xdev -type f -size -2M \
                \( -name '*.php' -o -name '*.phtml' -o -name '*.phar' -o -name '*.php.*' -o -name '*.inc' \) \
                2>/dev/null | head -n "$MAX_WEB_FILES")
}

# -------------------------------------------------------------- persistence

scan_persistence() {
    local f line sev
    local re='(curl|wget)[^|;]*\|[[:space:]]*(ba)?sh|/dev/shm/|base64[[:space:]]+-d|/tmp/[A-Za-z0-9._/-]+|python[0-9.]*[[:space:]]+-c|perl[[:space:]]+-e'

    if [ -s "$R/etc/ld.so.preload" ]; then
        while IFS= read -r line; do
            case "$line" in ''|'#'*) continue ;; esac
            emit "critical" "high" "ir/persistence" "ld.so.preload active" \
                "$R/etc/ld.so.preload" "line; sha256=$(hash_file "$R/etc/ld.so.preload")" "$line" \
                "Library preloaded into every process. Classic rootkit/userland hooking mechanism." \
                "escalate" "" "" "" "" "the file alone does not reveal the origin" "T1574.006" "log"
            break
        done < "$R/etc/ld.so.preload"
    fi

    local cron_files=("$R/etc/crontab")
    for d in "$R/etc/cron.d" "$R/etc/cron.hourly" "$R/etc/cron.daily" "$R/etc/cron.weekly" "$R/etc/cron.monthly" "$R/var/spool/cron" "$R/var/spool/cron/crontabs"; do
        [ -d "$d" ] || continue
        while IFS= read -r f; do cron_files+=("$f"); done < <(find "$d" -xdev -type f 2>/dev/null)
    done
    for f in "${cron_files[@]}"; do
        [ -f "$f" ] || continue
        while IFS= read -r line; do
            case "$line" in ''|'#'*) continue ;; esac
            echo "$line" | grep -Eq "$re" || continue
            if echo "$line" | grep -Eq '(curl|wget)[^|;]*\|[[:space:]]*(ba)?sh'; then sev="critical"; else sev="high"; fi
            emit "$sev" "high" "ir/persistence" "Suspicious scheduled task" \
                "$f" "line; sha256=$(hash_file "$f")" "$line" \
                "Periodic command execution with a download or a temporary path. Typical post-compromise persistence." \
                "escalate" "" "" "" "Legitimate automation may use curl; confirm the owner and purpose." "" "T1053.003" "log"
        done < "$f"
    done

    # systemd created/modified within the window
    for d in "$R/etc/systemd/system" "$R/lib/systemd/system"; do
        [ -d "$d" ] || continue
        while IFS= read -r f; do
            grep -Eq 'ExecStart=.*(curl|wget|/tmp/|/dev/shm/|bash -c|python[0-9.]* -c)' "$f" 2>/dev/null || continue
            emit "high" "medium" "ir/persistence" "Suspicious systemd unit" \
                "$f" "file; sha256=$(hash_file "$f")" "$(grep -m1 'ExecStart=' "$f" 2>/dev/null)" \
                "Service that executes from a download or a temporary directory." \
                "escalate" "" "" "" "A unit created by a legitimate package may have the same shape; confirm the package." "" "T1543.002" "log"
        done < <(timeout 10 find "$d" -xdev -type f -name '*.service' -newermt "-${SINCE_DAYS} days" 2>/dev/null)
    done

    # SSH keys
    while IFS= read -r f; do
        [ -s "$f" ] || continue
        emit "medium" "high" "ir/persistence" "SSH key modified within the window" \
            "$f" "file; sha256=$(hash_file "$f")" "$(head -n 1 "$f")" \
            "Public key added or changed recently. It may be the attacker's persistent access." \
            "investigate" "" "" "" "It may be a legitimate key rotation. Confirm with the account owner." "" "T1098.004" "log"
    done < <(timeout 10 find "$R/root/.ssh" "$R/home" "$R/etc/ssh" -xdev -type f \
                \( -name 'authorized_keys' -o -name 'authorized_keys2' \) \
                -newermt "-${SINCE_DAYS} days" 2>/dev/null)
}

# ---------------------------------------------------------------- accounts

scan_accounts() {
    local f="$R/etc/passwd" bad
    [ -f "$f" ] || return
    bad="$(awk -F: '$3==0 && $1!="root" {print $1}' "$f" 2>/dev/null)"
    if [ -n "$bad" ]; then
        emit "critical" "high" "ir/persistence" "Account with UID 0 besides root" \
            "$f" "line; sha256=$(hash_file "$f")" "user(s): $(echo "$bad" | tr '\n' ' ')" \
            "Account with full privilege, possibly created for persistence." \
            "escalate" "" "" "" "" "" "T1136.001" "log"
    fi
    if [ -n "$(find "$f" -newermt "-1 day" 2>/dev/null)" ]; then
        emit "medium" "medium" "ir/persistence" "Account database changed in the last 24h" \
            "$f" "file; sha256=$(hash_file "$f")" "recent mtime" \
            "Account creation, removal or change. Correlate it with an approved change." \
            "investigate" "" "" "" "It may be a legitimate user creation." "" "T1136" "log"
    fi
    local sudoers=("$R/etc/sudoers")
    if [ -d "$R/etc/sudoers.d" ]; then
        while IFS= read -r f; do sudoers+=("$f"); done < <(find "$R/etc/sudoers.d" -xdev -type f 2>/dev/null)
    fi
    for f in "${sudoers[@]}"; do
        [ -f "$f" ] || continue
        grep -Eq 'NOPASSWD' "$f" 2>/dev/null || continue
        emit "medium" "high" "posture/permissions" "passwordless sudo configured" \
            "$f" "line; sha256=$(hash_file "$f")" \
            "$(grep -m1 'NOPASSWD' "$f" 2>/dev/null)" \
            "Privilege escalation without authentication. If the account is compromised, the impact is immediate." \
            "investigate" "" "" "" "It may be legitimate automation; confirm the need." "" "T1548.003" "log"
    done
}

# ------------------------------------------------------------------ temporary

scan_temp_exec() {
    local d f base magic
    for d in "$R/tmp" "$R/var/tmp" "$R/dev/shm"; do
        [ -d "$d" ] || continue
        while IFS= read -r f; do
            base="$(basename -- "$f")"
            case "$base" in
                xmrig|kinsing|kdevtmpfsi|dbused|masscan|zgrab|hydra)
                    emit "high" "high" "detection/cryptomining" "Known binary in a temporary directory" \
                        "$f" "file; sha256=$(hash_file "$f")" "$base" \
                        "Mining/scanning executable in a temporary location. Strong compromise signal." \
                        "escalate" "" "" "" "" "" "T1496" "log" ;;
                *)
                    [ -n "$(find "$f" -newermt "-${SINCE_DAYS} days" 2>/dev/null)" ] || continue
                    # Shared-memory objects and caches also carry the execute bit.
                    # Report only an ELF binary or a script with a shebang.
                    magic="$(head -c 4 "$f" 2>/dev/null | od -An -tx1 | tr -d ' \n')"
                    case "$magic" in 7f454c46|2321*) ;; *) continue ;; esac
                    emit "medium" "medium" "detection/rce-runtime" "Executable in a temporary directory" \
                        "$f" "file; sha256=$(hash_file "$f")" "$base" \
                        "Executable file in /tmp, /var/tmp or /dev/shm. It may be a tool downloaded by the attacker." \
                        "investigate" "" "" "" "Legitimate installer scripts also use /tmp; check the owner and origin." "" "T1105" "log" ;;
            esac
        done < <(timeout 10 find "$d" -xdev -type f -perm /111 -size -20M 2>/dev/null | head -n "$MAX_ITEMS")
    done
}

# ------------------------------------------------------------------ processes

scan_processes() {
    [ "$LIVE" = "1" ] || return
    local pid ppid user etimes comm args pcomm
    while IFS=' ' read -r pid ppid user etimes comm args; do
        [ -n "${pid:-}" ] || continue
        case "$comm" in ir_triage.sh|grep|awk|ps|sed|timeout|find) continue ;; esac
        # AppImage/Chromium mount under /tmp by design; it is not a compromise signal.
        case " $args " in
            *"/tmp/.mount_"*|*"/tmp/.org.chromium."*|*"/tmp/.com.google.Chrome"*) continue ;;
        esac
        local hit="" sev="high" cat="detection/rce-runtime"
        case "$comm" in
            xmrig|kinsing|kdevtmpfsi|dbused) hit="known miner"; sev="high"; cat="detection/cryptomining" ;;
        esac
        if [ -z "$hit" ] && echo " $args " | grep -Eq ' (/tmp/|/var/tmp/|/dev/shm/|memfd:)'; then
            hit="execution from a temporary directory"
        fi
        if [ -z "$hit" ] && echo " $args " | grep -Eq '(bash[[:space:]]+-i|nc[[:space:]]+-e|socat.*EXEC|python[0-9.]*[[:space:]]+-c.*socket|perl[[:space:]]+-e)'; then
            hit="reverse shell or inline execution"
        fi
        [ -n "$hit" ] || continue

        pcomm="$(ps -o comm= -p "$ppid" 2>/dev/null | tr -d ' ')"
        case "$pcomm" in
            apache2|httpd|nginx|php-fpm*|lsphp*)
                sev="critical"; hit="child process of the web server: $hit" ;;
        esac
        emit "$sev" "medium" "$cat" "Suspicious process" "ps" "pid $pid (ppid $ppid)" \
            "$comm $args" \
            "Process with a post-exploitation execution trait. Confirm the binary, owner and origin." \
            "investigate" "" "" "" "A legitimate admin tool may match; validate it with the team." \
            "the process may already have exited" "T1059.004" "command"
    done < <(timeout 10 ps -eo pid=,ppid=,user=,etimes=,comm=,args= 2>/dev/null | head -n 400)
}

# --------------------------------------------------------------------- network

# ------------------------------------------------------------ network helpers

declare -A LISTEN_PORTS=()

load_listen_ports() {
    LISTEN_PORTS=()
    local addr port
    while IFS= read -r addr; do
        [ -n "$addr" ] || continue
        port="${addr##*:}"
        [ -n "$port" ] && LISTEN_PORTS["$port"]=1
    done < <(timeout 10 ss -H -tln 2>/dev/null | awk '{print $4}' | sort -u | head -n 200)
}

conn_direction() {
    # $1 = local address:port from `ss`. A connection whose local port is a
    # listening port is inbound (a client talking to us); everything else is
    # outbound. Without this, every visitor to the site looks like outbound C2.
    local port="${1##*:}"
    if [ -n "${LISTEN_PORTS[$port]:-}" ]; then
        printf 'inbound'
    else
        printf 'outbound'
    fi
}

scan_established_connections() {
    # Reads `ss -H -tunp state established` lines from stdin.
    local line local_addr peer rip dport proc comm pid direction
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        local_addr="$(printf '%s\n' "$line" | awk '{print $4}')"
        direction="$(conn_direction "$local_addr")"
        [ "$direction" = "outbound" ] || continue
        peer="$(printf '%s\n' "$line" | awk '{print $5}')"
        rip="${peer%:*}"; rip="${rip#[}"; rip="${rip%]}"
        dport="${peer##*:}"
        proc="$(printf '%s\n' "$line" | sed -n 's/.*users:((\"\([^\"]*\)\",pid=\([0-9]*\).*/\1 \2/p')"
        comm="${proc%% *}"; pid="${proc##* }"
        [ -n "$comm" ] || comm="unknown"
        case "$dport" in 3333|5555|7777|14444|45700)
            emit "high" "medium" "detection/exfiltration-c2" "Connection to a mining pool port" \
                "ss" "pid ${pid:-?} $comm" "$line" \
                "Established connection to a port used by a mining pool." \
                "investigate" "" "" "" "The port may be coincidental; confirm the destination and the process." "" "T1496" "command" ;;
        esac
        case "$comm" in
            apache2|httpd|nginx|php-fpm*|lsphp*|www-data)
                if ! is_private "$rip"; then
                    emit "critical" "medium" "detection/exfiltration-c2" "Outbound network from the web account" \
                        "ss" "pid ${pid:-?} $comm" "$line" \
                        "Web server with an established connection to a public destination. It may be C2 or exfiltration." \
                        "investigate" "" "" "" "A legitimate integration with an external API produces the same signal; confirm the destination." \
                        "without root, the process may not be attributed" "T1041" "command"
                fi ;;
        esac
    done
}

scan_network() {
    [ "$LIVE" = "1" ] || return
    command -v ss >/dev/null 2>&1 || return

    load_listen_ports
    timeout 10 ss -H -tunp state established 2>/dev/null | head -n 400 | scan_established_connections

    local listen
    listen="$(timeout 10 ss -H -tln 2>/dev/null | awk '$4 ~ /^(0\.0\.0\.0|\*|\[::\]):/ {print $4}' | sort -u | head -n 30)"
    if [ -n "$listen" ]; then
        emit "low" "high" "posture/firewall" "Services listening on every interface" \
            "ss" "ss -tln" "$(echo "$listen" | tr '\n' ' ')" \
            "Services reachable through any interface. Exposure depends on the firewall and the network." \
            "investigate" "" "" "" "It may be intentional (proxy, public app). Confirm with the network topology." "" "T1046" "command"
    fi
}

# -------------------------------------------------------- deleted binary

scan_deleted_binaries() {
    [ "$LIVE" = "1" ] || return
    local link pid target
    local -A seen=()
    for link in /proc/[0-9]*/exe; do
        [ -L "$link" ] || continue
        pid="${link#/proc/}"; pid="${pid%/exe}"
        target="$(readlink "$link" 2>/dev/null)" || continue
        case "$target" in
            *"(deleted)"*)
                [ -n "${seen["$target"]:-}" ] && continue
                seen["$target"]=1
                emit "medium" "high" "ir/evidence-integrity" "Running binary was deleted" \
                    "proc" "pid $pid" "$target" \
                    "Process runs from a file removed from disk. Common after an update without a restart; also used to hide a binary." \
                    "investigate" "" "" "" "A package update without a restart produces the same effect." "" "T1070.004" "command" ;;
        esac
    done
}

# ------------------------------------------------------------------------ logs

scan_logs() {
    local auth="$R/var/log/auth.log" size mtime
    if [ ! -f "$auth" ]; then
        auth="$R/var/log/secure"
    fi
    [ -f "$auth" ] || return
    size="$(stat -c '%s' "$auth" 2>/dev/null || echo 0)"
    if [ "$size" = "0" ]; then
        emit "high" "high" "ir/evidence-integrity" "Authentication log is empty" \
            "$auth" "file; sha256=$(hash_file "$auth")" "0 bytes" \
            "Authentication log with no content. It may be rotation, a service failure or attacker cleanup." \
            "investigate" "" "" "" "Misconfigured rotation produces the same effect." "" "T1070.002" "log"
    elif [ -n "$(find "$auth" -newermt "-${SINCE_DAYS} days" 2>/dev/null)" ]; then
        :
    else
        mtime="$(date -u -d "@$(stat -c '%Y' "$auth")" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null)"
        emit "medium" "medium" "ir/evidence-integrity" "Authentication log has no recent writes" \
            "$auth" "file; sha256=$(hash_file "$auth")" "last modified: ${mtime:-?}" \
            "Log with no write inside the window. It may indicate a stopped service or redirected logging." \
            "investigate" "" "" "" "A host without active SSH does not write auth.log; confirm whether the service exists." "" "T1562.002" "log"
    fi
}

# ---------------------------------------------------------------------- docker

scan_docker() {
    [ "$LIVE" = "1" ] || return
    command -v docker >/dev/null 2>&1 || return
    timeout 5 docker info >/dev/null 2>&1 || return

    local line name privileged pidmode netmode mounts
    while IFS='|' read -r name privileged pidmode netmode mounts; do
        [ -n "$name" ] || continue
        if [ "$privileged" = "true" ] || [ "$pidmode" = "host" ] || [ "$netmode" = "host" ]; then
            emit "high" "high" "posture/docker" "Container with excessive privilege" \
                "docker" "container $name" "privileged=$privileged pid=$pidmode net=$netmode" \
                "Container with expanded access to the host. An exploit in the application becomes a host compromise." \
                "investigate" "" "" "" "It may be a requirement of a specific tool; document and restrict it." "" "T1611" "command"
        fi
        case "$mounts" in
            *"=>/,"*|*"=>/etc,"*|*"=>/root,"*|*"=>/home,"*|*"/var/run/docker.sock"*)
                emit "high" "high" "posture/docker" "Container with a sensitive host mount" \
                    "docker" "container $name" "$mounts" \
                    "Mount of root, configuration, home or the Docker socket. It gives the container control equivalent to the host." \
                    "investigate" "" "" "" "Mounting source code is common; assess exactly what is exposed." "" "T1611" "command" ;;
        esac
    done < <(timeout 15 docker ps -q 2>/dev/null | while read -r id; do
        timeout 5 docker inspect --format '{{.Name}}|{{.HostConfig.Privileged}}|{{.HostConfig.PidMode}}|{{.HostConfig.NetworkMode}}|{{range .Mounts}}{{.Source}}=>{{.Destination}},{{end}}' "$id" 2>/dev/null
    done | head -n 50)

    local ports
    ports="$(timeout 10 docker ps --format '{{.Ports}}' 2>/dev/null | grep -o '0\.0\.0\.0:[0-9]*' | sort -u | head -n 20)"
    if [ -n "$ports" ]; then
        emit "medium" "high" "posture/docker" "Container published on every interface" \
            "docker" "docker ps" "$(echo "$ports" | tr '\n' ' ')" \
            "Container port published on 0.0.0.0. Exposure depends on the host firewall." \
            "investigate" "" "" "" "Intentional publishing is common; confirm whether the port needs to be public." "" "T1046" "command"
    fi
}

# ---------------------------------------------------------------- execution

# Sourced by the tests as a library: definitions are available, but nothing is
# collected and the host is never touched.
if [ "${IR_TRIAGE_LIB:-0}" = "1" ]; then
    return 0 2>/dev/null || exit 0
fi

scan_webshells
scan_persistence
scan_accounts
scan_temp_exec
scan_logs
scan_processes
scan_network
scan_deleted_binaries
scan_docker

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
export SCRIPT_DIR

python3 - "$FINDINGS" "$MANIFEST" "$FORMAT" "$HOST" "$STARTED" "$ROOT" "$SINCE_DAYS" "$UID_NOW" "$OUTPUT" "$VERSION" "$LIVE" "$REDACT" "$REDACT_REASON" <<'PY'
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

findings_path, manifest_path, fmt, host, started, root, since, uid_now, output, version, live, redact_mode, redact_reason = sys.argv[1:14]
script_dir = os.environ.get("SCRIPT_DIR", "")

sys.path.insert(0, script_dir)
try:
    from log_triage import redact, excerpt, sanitize, validate, mark_origin, SEVERITY_RANK, CONFIDENCE_RANK, CATEGORIES
except Exception:  # script moved on its own: minimal redaction
    print("warning: log_triage.py not found; using minimal validation and redaction", file=sys.stderr)
    def sanitize(text):
        return "".join(f"\\x{ord(c):02x}" if ord(c) < 32 or ord(c) == 127 else c for c in text)

    def redact(text):
        text = text.replace("\r", " ").replace("\n", " ")
        text = re.sub(r"(?i)\b(password|passwd|token|secret|api[_-]?key)\s*[=:]\s*\S+", r"\1=[REDACTED]", text)
        text = re.sub(r"(?i)\b(authorization|cookie|set-cookie)\s*:\s*[^\r\n]+", r"\1: [REDACTED]", text)
        text = re.sub(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b", "[EMAIL]", text)
        return sanitize(text)

    def excerpt(text, limit=500):
        safe = redact(text)
        return safe if len(safe) <= limit else safe[: limit - 1] + "…"

    SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    CONFIDENCE_RANK = {"high": 0, "medium": 1, "low": 2}
    CATEGORIES = None

    def validate(result):
        return []

    def mark_origin(items):
        for item in items:
            item.setdefault("origin", "script")

REDACTED = redact_mode != "off"
if not REDACTED:
    print(f"warning: redaction disabled — {redact_reason}", file=sys.stderr)


def safe_excerpt(text: str, limit: int = 500) -> str:
    if REDACTED:
        safe = redact(text)
    else:
        safe = sanitize(text.replace("\r", " ").replace("\n", " "))
    return safe if len(safe) <= limit else safe[: limit - 1] + "…"


NO_APPROVAL = {"none", "monitor", "investigate", "escalate"}

findings = []
with open(findings_path, encoding="utf-8", errors="replace") as handle:
    for line in handle:
        parts = line.rstrip("\n").split("\x1f")
        if len(parts) < 16:
            continue
        sev, conf, cat, title, source, locator, ex, impact, action, command, rollback, target, fp, notobs, mitre, stype = parts[:16]
        rec = {"action": action, "requires_approval": action not in NO_APPROVAL}
        if command:
            rec["command"] = command
        if rollback:
            rec["rollback"] = rollback
        if target:
            rec["target"] = target
        item = {
            "title": title,
            "category": cat,
            "severity": sev,
            "confidence": conf,
            "origin": "script",
            "evidence": [{
                "source": source,
                "locator": locator,
                "excerpt": safe_excerpt(ex),
                "redacted": REDACTED,
                "source_type": stype or "command",
            }],
            "impact": impact,
            "recommendation": rec,
            "not_observed": [x for x in notobs.split(";") if x],
        }
        if mitre:
            item["mitre"] = [x.strip() for x in mitre.split(",") if x.strip()]
        if fp:
            item["false_positive_notes"] = fp
        findings.append(item)

findings.sort(key=lambda f: (SEVERITY_RANK.get(f["severity"], 9), CONFIDENCE_RANK.get(f["confidence"], 9), f["title"]))
for index, item in enumerate(findings, 1):
    item["id"] = f"F-{index:03d}"
mark_origin(findings)

counts = {level: 0 for level in ("critical", "high", "medium", "low")}
for item in findings:
    counts[item["severity"]] = counts.get(item["severity"], 0) + 1
verdict = "incident" if counts["critical"] else "attention" if counts["high"] or counts["medium"] else "stable"

artifacts = []
seen_artifacts = set()
with open(manifest_path, encoding="utf-8", errors="replace") as handle:
    for line in handle:
        parts = line.rstrip("\n").split("\t")
        if len(parts) == 4 and parts[0] not in seen_artifacts:
            seen_artifacts.add(parts[0])
            artifacts.append({"path": parts[0], "sha256": parts[1], "bytes": parts[2], "mtime": parts[3]})

now = datetime.now(timezone.utc)
start = datetime.fromisoformat(started.replace("Z", "+00:00"))
base_sources = ["filesystem", "accounts", "persistence", "logs"]
sources = list(base_sources)
if root == "/" and live == "1":
    sources += ["processes", "network", "docker"]
not_observed = []
if uid_now != "0" and root == "/" and live == "1":
    not_observed.append("without root: process attribution and reading of some paths were limited")
if root != "/":
    not_observed.append("--root mode: processes, network and docker were not assessed")
elif live != "1":
    not_observed.append("--no-live: processes, network and docker were not assessed")

bytes_read = 0
for art in artifacts:
    try:
        bytes_read += int(art["bytes"])
    except (TypeError, ValueError):
        pass

result = {
    "schema_version": "1.4",
    "scan": {
        "id": f"gaara-{start.strftime('%Y%m%d')}-ir",
        "tool": "ir_triage",
        "host": host,
        "started_at": started,
        "finished_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "window": {
            "from": (start - timedelta(days=int(since))).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "to": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
        "sources": sources,
        "limits": {"bytes_read": bytes_read, "lines_read": len(findings), "truncated": False},
        "artifacts": artifacts,
    },
    "findings": findings,
    "summary": {"verdict": verdict, "counts": counts, "correlations": [], "not_observed": not_observed},
}

errors = validate(result)
if errors:
    for error in errors:
        print(f"schema: {error}", file=sys.stderr)
    sys.exit(1)

if fmt == "md":
    lines = [
        f"# Incident triage — {host}",
        "",
        f"**Verdict:** {verdict}",
        f"**Window:** {result['scan']['window']['from']} → {result['scan']['window']['to']}",
        f"**Findings:** " + " · ".join(f"{k} {v}" for k, v in counts.items()),
        f"**Artifacts with hash:** {len(artifacts)}",
        "",
        "## Findings",
        "",
    ]
    if not findings:
        lines += ["No signal above the threshold.", ""]
    label = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW"}
    for item in findings:
        lines += [
            f"### [{label[item['severity']]}] {item['title']} ({item['id']})",
            "",
            f"- **Category:** `{item['category']}`",
            f"- **Confidence:** {item['confidence']}",
        ]
        for ev in item["evidence"]:
            lines.append(f"- **Evidence:** `{ev['source']}` {ev['locator']}: `{ev['excerpt']}`")
        lines += [f"- **Impact:** {item['impact']}",
                  f"- **Recommendation:** {item['recommendation']['action']}"]
        if item.get("false_positive_notes"):
            lines.append(f"- **False positive:** {item['false_positive_notes']}")
        lines.append("")
    if not_observed:
        lines += ["## Limitations", ""] + [f"- {n}" for n in not_observed] + [""]
    if artifacts:
        lines += ["## Artifacts", "", "| File | SHA-256 |", "|---|---|"]
        for art in artifacts[:40]:
            lines.append(f"| `{art['path']}` | `{art['sha256']}` |")
        lines.append("")
    output_text = "\n".join(lines)
else:
    output_text = json.dumps(result, ensure_ascii=False, indent=2)

if output:
    Path(output).write_text(output_text + "\n", encoding="utf-8")
    manifest_out = Path(str(output) + ".sha256")
    manifest_out.write_text(
        "".join(f"{a['sha256']}  {a['path']}\n" for a in artifacts),
        encoding="utf-8",
    )
    print(f"report: {output}", file=sys.stderr)
    print(f"manifest: {manifest_out}", file=sys.stderr)
else:
    print(output_text)

high = counts["critical"] + counts["high"]
sys.exit(3 if high else 0)
PY

status=$?
exit "$status"

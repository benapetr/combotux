#!/bin/bash
# Combotux: read-only Linux compromise triage. Bash 3.2+; no cleanup.
# No set -e: inaccessible files and disappearing processes are normal here.

VERSION=0.1.0
ROOT=
PROC=/proc
RECENT_DAYS=7
DEEP=0
COLOR=auto
FINDINGS=0
HIGH=0
REVIEW=0
INFO=0
GAPS=0
FILES=0
PROCESSES=0
UNITS=0
PKG=none
NOW=0
RED= YELLOW= CYAN= RESET=

usage() {
    cat <<'EOF'
Combotux — read-only Linux compromise triage
Usage: bash combotux.sh [options]
  --days N          Recent-file window in days (default: 7; 1–3650)
  --deep            Also inspect executable regular files throughout /usr
  --color MODE      auto (default), always, never; NO_COLOR disables auto color
  --no-color        Plain output
  --help            Show help
  --version         Show version

Run as root for the fullest visibility. Nothing is cleaned, stopped, or changed.
Exit: 0 = no findings, 1 = findings, 2 = incomplete scan, 64 = usage error.
An incomplete scan takes precedence over findings. Findings are heuristics,
not a malware verdict. Reads may update access times or generate audit logs.
EOF
}

safe_line() {
    # Treat all host-controlled text as data, including terminal escape codes.
    printf '%s' "$*" | LC_ALL=C tr '\000-\037\177-\377' '?'
    printf '\n'
}

finding() {
    local level=$1 rule=$2 color=$CYAN
    shift 2
    FINDINGS=$((FINDINGS + 1))
    case $level in
        HIGH) HIGH=$((HIGH + 1)); color=$RED ;;
        REVIEW) REVIEW=$((REVIEW + 1)); color=$YELLOW ;;
        INFO) INFO=$((INFO + 1)) ;;
    esac
    printf '%s' "$color"
    safe_line "[$level] $rule: $*"
    printf '%s' "$RESET"
}

gap() { GAPS=$((GAPS + 1)); safe_line "[GAP] $*"; }
section() { printf '\n'; safe_line "== $* =="; }

detect_os() {
    local line key value id= version= pretty= like=
    # Never source host configuration, including os-release.
    if [ -r "$ROOT/etc/os-release" ]; then
        while IFS= read -r line || [ -n "$line" ]; do
            key=${line%%=*}; value=${line#*=}
            value=${value#\"}; value=${value%\"}
            value=${value#\'}; value=${value%\'}
            case $key in
                ID) id=$value ;; VERSION_ID) version=$value ;;
                PRETTY_NAME) pretty=$value ;; ID_LIKE) like=$value ;;
            esac
        done < "$ROOT/etc/os-release"
    elif [ -r "$ROOT/etc/redhat-release" ]; then
        IFS= read -r pretty < "$ROOT/etc/redhat-release"
        id=rhel
        version=$(printf '%s\n' "$pretty" | sed -n 's/.*release \([0-9][0-9.]*\).*/\1/p')
    elif [ -r "$ROOT/etc/debian_version" ]; then
        id=debian; IFS= read -r version < "$ROOT/etc/debian_version"
    fi
    safe_line "OS: ${pretty:-${id:-unknown} ${version:-unknown}}"
    case " $id $like " in
        *' debian '*|*' ubuntu '*) PKG=dpkg ;;
        *' rhel '*|*' centos '*|*' rocky '*|*' almalinux '*|*' ol '*|*' scientific '*) PKG=rpm ;;
        *) gap 'Unrecognized OS family; using available package database.'
           if command -v rpm >/dev/null 2>&1; then PKG=rpm
           elif command -v dpkg-query >/dev/null 2>&1; then PKG=dpkg; fi ;;
    esac
    case $PKG in
        rpm) command -v rpm >/dev/null 2>&1 || PKG=none ;;
        dpkg) command -v dpkg-query >/dev/null 2>&1 || PKG=none ;;
    esac
    # A missing/unusable database must never turn every path into "unowned".
    case $PKG in
        rpm) rpm -qa >/dev/null 2>&1 || PKG=none ;;
        dpkg) dpkg-query -W >/dev/null 2>&1 || PKG=none ;;
    esac
    if [ "$PKG" = none ]; then gap 'Package database unavailable; ownership checks skipped.'; fi
    safe_line "Package ownership backend: $PKG"
}

# OWNER_STATUS is owned, unowned, or unknown. Ownership is not integrity.
ownership() {
    local path=$1 output rc alternate
    OWNER_STATUS=unknown; OWNER=
    [ "$PKG" != none ] || return
    case $PKG in
        rpm)
            output=$(rpm -qf -- "$path" 2>&1); rc=$?
            if [ "$rc" -eq 0 ]; then OWNER_STATUS=owned; OWNER=$output
            elif [ "$rc" -eq 1 ] && [[ $output == *'is not owned by any package'* ]]; then OWNER_STATUS=unowned; fi ;;
        dpkg)
            # dpkg-query treats its argument as a glob, even after --.
            case $path in *\**|*\?*|*\[*|*\\*) return ;; esac
            output=$(dpkg-query -S -- "$path" 2>&1); rc=$?
            if [ "$rc" -eq 0 ]; then OWNER_STATUS=owned; OWNER=$output; return; fi
            [ "$rc" -eq 1 ] && [[ $output == *'no path found matching pattern'* ]] || return
            # Account for merged-/usr records without assuming all aliases exist.
            case $path in
                /usr/bin/*|/usr/sbin/*|/usr/lib/*|/usr/lib64/*) alternate=${path#/usr} ;;
                /bin/*|/sbin/*|/lib/*|/lib64/*) alternate=/usr$path ;;
                *) alternate= ;;
            esac
            if [ -n "$alternate" ] && [ "$ROOT$path" -ef "$ROOT$alternate" ]; then
                output=$(dpkg-query -S -- "$alternate" 2>&1); rc=$?
                if [ "$rc" -eq 0 ]; then OWNER_STATUS=owned; OWNER=$output; return; fi
                [ "$rc" -eq 1 ] && [[ $output == *'no path found matching pattern'* ]] || return
            fi
            OWNER_STATUS=unowned ;;
    esac
}

recent() {
    local path=$1 birth mtime ctime stamp
    RECENCY=
    # %W is unsupported on old coreutils; 0 means no birth timestamp.
    birth=$(stat -L -c %W -- "$path" 2>/dev/null)
    case $birth in ''|*[!0-9]*) birth=0 ;; esac
    if [ "$birth" -gt 0 ] 2>/dev/null; then
        stamp=$birth; RECENCY="birth=$birth"
    else
        mtime=$(stat -L -c %Y -- "$path" 2>/dev/null)
        ctime=$(stat -L -c %Z -- "$path" 2>/dev/null)
        case $mtime:$ctime in *[!0-9:]*|:|:*|*:) return 1 ;; esac
        stamp=$mtime; [ "$ctime" -le "$stamp" ] || stamp=$ctime
        RECENCY="mtime=$mtime ctime=$ctime (creation time unavailable)"
    fi
    [ "$stamp" -ge "$((NOW - RECENT_DAYS * 86400))" ]
}

risky_path() {
    case $1 in /tmp/*|/var/tmp/*|/dev/shm/*|/run/shm/*|/dev/*|/run/user/*) return 0 ;; esac
    return 1
}

hash_name() { [[ $1 =~ ^[[:xdigit:]]{12,}$ ]]; }

# Process substitutions do not propagate find's exit status to their caller.
# Carry failure as an impossible (non-absolute) path instead, so it is counted.
walk() {
    find "$@" 2> >(while IFS= read -r diagnostic; do safe_line "$diagnostic" >&2; done) ||
        printf '\001COMBOTUX_FIND_FAILED\000'
}
walk_ok() {
    if [ "$1" = $'\001COMBOTUX_FIND_FAILED' ]; then
        gap 'Directory traversal failed; see find diagnostics above.'
        return 1
    fi
    return 0
}

scan_processes() {
    section 'Processes'
    local dir pid exe clean comm argv0 arg uid state context statline rest flags
    local unreadable=0 gone=0
    for dir in "$PROC"/[0-9]*; do
        [ -d "$dir" ] || continue
        pid=${dir##*/}; [ "$pid" != "$$" ] || continue
        PROCESSES=$((PROCESSES + 1))
        comm=; argv0=; uid='?'; state=
        if [ -r "$dir/status" ]; then
            while read -r arg rest; do
                case $arg in Uid:) uid=${rest%%[[:space:]]*} ;; State:) state=$rest ;; esac
            done < "$dir/status"
        fi
        IFS= read -r comm 2>/dev/null < "$dir/comm"
        exe=$(readlink -- "$dir/exe" 2>/dev/null)
        if [ -z "$exe" ]; then
            [ -d "$dir" ] || { gone=$((gone + 1)); continue; }
            # PF_KTHREAD (0x00200000) is positive kernel-thread evidence.
            statline=$(cat -- "$dir/stat" 2>/dev/null); rest=${statline##*) }
            flags=$(printf '%s\n' "$rest" | awk '{print $7}')
            if [[ $flags =~ ^[0-9]+$ ]] && [ "$((flags & 2097152))" -ne 0 ]; then continue; fi
            case $state in Z*|X*) continue ;; esac
            unreadable=$((unreadable + 1)); continue
        fi
        clean=${exe% (deleted)}
        IFS= read -r -d '' argv0 2>/dev/null < "$dir/cmdline"
        context="pid=$pid uid=$uid comm=$comm argv0=$argv0 exe=$exe"
        case $comm:$argv0 in
            \[*\]*:*|*:\[*\]*) finding HIGH PROC_KERNEL_DISGUISE "$context (userspace executable with bracketed name)" ;;
        esac
        if risky_path "$clean"; then finding HIGH PROC_WRITABLE_PATH "$context"; fi
        case $clean in */.*) finding REVIEW PROC_HIDDEN_PATH "$context" ;; esac
        if hash_name "$comm" || hash_name "${clean##*/}" || hash_name "${argv0##*/}"; then finding REVIEW PROC_HASH_NAME "$context"; fi
        case $exe in
            *' (deleted)') finding REVIEW PROC_DELETED_EXE "$context (also common after upgrades)" ;;
        esac
        case $exe in /memfd:*|memfd:*) finding HIGH PROC_MEMFD "$context" ;; esac
        if recent "$dir/exe"; then finding INFO PROC_RECENT_EXE "$context $RECENCY"; fi
        # Inspect script arguments too: /proc/PID/exe may just be /bin/bash/python.
        # Do not print full arguments, which often contain credentials.
        if [ -r "$dir/cmdline" ]; then
            while IFS= read -r -d '' arg; do
                case $arg in
                    /*)
                        [ "$arg" != "$SELF" ] || continue
                        if risky_path "$arg"; then
                            finding REVIEW PROC_TEMP_ARGUMENT "pid=$pid exe=$exe path argument=$arg (may be data, not code)"
                        fi ;;
                esac
            done < "$dir/cmdline"
        fi
    done
    if [ "$unreadable" -gt 0 ]; then gap "$unreadable live processes had no accessible executable and could not be classified (permissions, hidepid, or races)."; fi
    safe_line "Processes inspected: $PROCESSES; disappeared: $gone"
}

inspect_text() {
    local file=$1 label=$2 matches
    [ -f "$file" ] || return
    if [ ! -r "$file" ]; then gap "Cannot read $label"; return; fi
    # Bounded reads; treat configuration strictly as text. Never source or eval.
    matches=$(set -o pipefail; head -c 262144 -- "$file" 2>/dev/null | awk '
        /^[[:space:]]*([#;]|$)/ {next}
        /\/tmp\/|\/var\/tmp\/|\/dev\/shm\/|\/run\/shm\/|\/run\/user\// {print NR ": temporary-path reference"}
        /curl|wget/ {if ($0 ~ /\|[[:space:]]*(\/bin\/|\/usr\/bin\/)?(ba)?sh([[:space:]]|$)/) print NR ": download piped to shell"}
        /base64/ {if ($0 ~ /(-d|--decode)/) print NR ": base64 decode in persistence configuration"}
        /LD_PRELOAD|LD_AUDIT/ {print NR ": dynamic-loader environment override"}
    ') || gap "Could not fully read configuration: $label"
    [ -z "$matches" ] || finding REVIEW PERSIST_CONTENT "$label: $matches (inspect configuration)"
    local size
    size=$(stat -L -c %s -- "$file" 2>/dev/null)
    if [[ $size =~ ^[0-9]+$ ]] && [ "$size" -gt 262144 ]; then gap "Only first 256 KiB inspected: $label"; fi
}

inspect_unit() {
    local file=$1 path=${1#"$ROOT"} target resolved
    walk_ok "$file" || return
    UNITS=$((UNITS + 1))
    if [ -L "$file" ]; then
        target=$(readlink -- "$file" 2>/dev/null)
        resolved=$(readlink -f -- "$file" 2>/dev/null); resolved=${resolved#"$ROOT"}
        [ "$target" != /dev/null ] && [ "$resolved" != /dev/null ] || return
        if risky_path "$target" || risky_path "$resolved"; then finding HIGH UNIT_LINK_PATH "$path -> $target (resolved=$resolved)"; fi
        if [ ! -f "$file" ]; then finding INFO UNIT_BROKEN_LINK "$path -> $target"; return; fi
    fi
    [ -f "$file" ] || return
    ownership "$path"
    case $OWNER_STATUS in
        unowned) finding REVIEW UNIT_UNOWNED "$path (administrator-created units and enablement links are common)" ;;
        unknown) [ "$PKG" = none ] || gap "Package ownership unknown: $path" ;;
    esac
    if recent "$file"; then finding INFO UNIT_RECENT "$path $RECENCY"; fi
    case $path in *.timer) finding INFO UNIT_TIMER "$path (timer present; not necessarily enabled)" ;; esac
    inspect_text "$file" "$path"
}

scan_units() {
    section 'Systemd units, timers, drop-ins and generators'
    local dir file home name found=0
    # Deduplicate merged-/usr directories using their canonical paths.
    local seen='|' canonical
    for dir in /etc/systemd/system /etc/systemd/user /run/systemd/system \
        /run/systemd/user /run/systemd/transient /run/systemd/generator \
        /run/systemd/generator.early /run/systemd/generator.late \
        /etc/systemd/system.control /run/systemd/system.control \
        /usr/local/lib/systemd/system /usr/local/lib/systemd/user \
        /usr/lib/systemd/system /usr/lib/systemd/user /lib/systemd/system /lib/systemd/user \
        /etc/systemd/system-generators /etc/systemd/user-generators \
        /usr/local/lib/systemd/system-generators /usr/local/lib/systemd/user-generators \
        /usr/lib/systemd/system-generators /usr/lib/systemd/user-generators \
        /lib/systemd/system-generators /lib/systemd/user-generators; do
        [ -d "$ROOT$dir" ] || continue
        canonical=$(readlink -f -- "$ROOT$dir" 2>/dev/null)
        case $seen in *"|$canonical|"*) continue ;; esac
        seen=$seen$canonical'|'; found=1
        while IFS= read -r -d '' file; do inspect_unit "$file"; done < <(
            walk "$ROOT$dir/" \( -type f -o -type l \) -print0
        )
    done
    # passwd supplies nonstandard home locations without invoking NSS/network.
    if [ -r "$ROOT/etc/passwd" ]; then
        while IFS=: read -r name _ _ _ _ home _; do
            case $home in /*) ;; *) continue ;; esac
            for dir in "$ROOT$home/.config/systemd/user" "$ROOT$home/.local/share/systemd/user"; do
                [ -d "$dir" ] || continue
                while IFS= read -r -d '' file; do inspect_unit "$file"; done < <(walk "$dir/" \( -type f -o -type l \) -print0)
            done
        done < "$ROOT/etc/passwd"
    fi
    if [ "$found" -eq 0 ]; then safe_line 'No systemd unit directories found; legacy persistence checks still run.'; fi
    safe_line "Systemd entries inspected: $UNITS"
}

inspect_persistence() {
    local file=$1 path=${1#"$ROOT"}
    walk_ok "$file" || return
    [ -f "$file" ] || return
    ownership "$path"
    case $OWNER_STATUS in
        unowned) finding INFO PERSIST_UNOWNED "$path (local configuration is often unowned)" ;;
        unknown) [ "$PKG" = none ] || gap "Package ownership unknown: $path" ;;
    esac
    if recent "$file"; then finding INFO PERSIST_RECENT "$path $RECENCY"; fi
    inspect_text "$file" "$path"
}

scan_persistence() {
    section 'Cron, legacy startup, shell startup and loader persistence'
    local dir file name home rest
    for dir in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly \
        /var/spool/cron /var/spool/at /var/spool/atjobs /etc/init.d /etc/init /etc/profile.d; do
        [ -d "$ROOT$dir" ] || continue
        while IFS= read -r -d '' file; do inspect_persistence "$file"; done < <(walk "$ROOT$dir/" \( -type f -o -type l \) -print0)
    done
    for file in /etc/crontab /etc/anacrontab /etc/rc.local /etc/rc.d/rc.local /etc/inittab \
        /etc/profile /etc/bash.bashrc /etc/bashrc /etc/environment /etc/ld.so.preload /etc/ssh/sshrc; do
        inspect_persistence "$ROOT$file"
    done
    if [ -f "$ROOT/etc/ld.so.preload" ] && [ -r "$ROOT/etc/ld.so.preload" ]; then
        if head -c 262144 -- "$ROOT/etc/ld.so.preload" | awk '!/^[[:space:]]*(#|$)/ {found=1} END {exit !found}'; then
            finding HIGH LOADER_PRELOAD '/etc/ld.so.preload contains active entries (legitimate instrumentation is possible)'
        fi
    fi
    if [ -r "$ROOT/etc/passwd" ]; then
        while IFS=: read -r name _ _ _ _ home _; do
            case $home in /*) ;; *) continue ;; esac
            for file in .profile .bash_profile .bashrc .zshrc .ssh/rc; do
                inspect_persistence "$ROOT$home/$file"
            done
        done < "$ROOT/etc/passwd"
    fi
}

scan_binaries() {
    section 'Package ownership of executable files in OS paths'
    local dir file path canonical seen='|'
    local dirs=(/usr/bin /usr/sbin /usr/libexec /bin /sbin /usr/local/bin /usr/local/sbin)
    [ "$DEEP" -eq 0 ] || dirs=(/usr /bin /sbin /lib /lib64)
    safe_line 'Ownership queries can take time; package ownership does not verify file contents.'
    for dir in "${dirs[@]}"; do
        [ -d "$ROOT$dir" ] || continue
        canonical=$(readlink -f -- "$ROOT$dir" 2>/dev/null)
        case $seen in *"|$canonical|"*) continue ;; esac
        # In deep mode /usr already includes its merged aliases.
        if [ "$DEEP" -eq 1 ] && [ "$dir" != /usr ]; then
            case $canonical in "$ROOT/usr"/*) continue ;; esac
        fi
        seen=$seen$canonical'|'
        safe_line "Inspecting $dir"
        while IFS= read -r -d '' file; do
            walk_ok "$file" || continue
            [ "$file" != "$SELF" ] || continue
            FILES=$((FILES + 1)); path=${file#"$ROOT"}
            ownership "$path"
            case $OWNER_STATUS in
                unowned)
                    case $path in /usr/local/*) finding INFO BIN_LOCAL_UNOWNED "$path (local installations are common)" ;;
                        *) finding REVIEW BIN_UNOWNED "$path" ;; esac
                    if recent "$file"; then finding REVIEW BIN_UNOWNED_RECENT "$path $RECENCY"; fi ;;
                unknown) [ "$PKG" = none ] || gap "Package ownership unknown: $path" ;;
            esac
        done < <(walk "$ROOT$dir/" -type f \( -perm -100 -o -perm -010 -o -perm -001 \) -print0)
    done
    safe_line "Executable files inspected: $FILES"
}

main() {
    local option
    while [ "$#" -gt 0 ]; do
        option=$1; shift
        case $option in
            --help|-h) usage; return 0 ;;
            --version) printf 'Combotux %s\n' "$VERSION"; return 0 ;;
            --days)
                [ "$#" -gt 0 ] || { usage >&2; return 64; }
                case $1 in ''|*[!0-9]*|0*) printf 'Invalid --days value\n' >&2; return 64 ;; esac
                [ "${#1}" -le 4 ] && [ "$1" -le 3650 ] || { printf 'Invalid --days value\n' >&2; return 64; }
                RECENT_DAYS=$1; shift ;;
            --deep) DEEP=1 ;;
            --no-color) COLOR=never ;;
            --color)
                [ "$#" -gt 0 ] || { usage >&2; return 64; }
                COLOR=$1; shift
                case $COLOR in auto|always|never) ;; *) usage >&2; return 64 ;; esac ;;
            *) safe_line "Unknown option: $option" >&2; return 64 ;;
        esac
    done
    export LC_ALL=C
    # Never use the working directory or a caller-provided PATH for utilities.
    PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH
    if [ "$(uname -s)" != Linux ]; then printf 'Combotux requires Linux.\n' >&2; return 2; fi
    local tool
    for tool in awk cat date find head readlink sed stat tr; do
        command -v "$tool" >/dev/null 2>&1 || { printf 'Missing required utility: %s\n' "$tool" >&2; return 2; }
    done
    stat -c %Y / >/dev/null 2>&1 || { printf 'GNU-compatible stat required.\n' >&2; return 2; }
    if [ "$COLOR" = always ] || { [ "$COLOR" = auto ] && [ -t 1 ] && [ -z "${NO_COLOR+x}" ] && [ "${TERM:-dumb}" != dumb ]; }; then
        RED=$'\033[31m'; YELLOW=$'\033[33m'; CYAN=$'\033[36m'; RESET=$'\033[0m'
    fi
    NOW=$(date +%s)
    SELF=$(readlink -f -- "${BASH_SOURCE[0]}")
    trap 'printf "\nScan interrupted; results incomplete.\n" >&2; exit 2' INT TERM
    printf 'Combotux %s — read-only Linux triage\n' "$VERSION"
    safe_line "Recent window: $RECENT_DAYS days; timestamps are Unix seconds."
    safe_line 'HIGH = priority review; REVIEW = unusual; INFO = context. None proves malware.'
    if [ "$EUID" -ne 0 ]; then gap 'Running without root: process, home and persistence visibility may be limited.'; fi
    detect_os
    if [ -d "$PROC/1" ]; then scan_processes; else gap 'procfs unavailable; process checks skipped.'; fi
    scan_units
    scan_persistence
    scan_binaries
    section 'Summary'
    safe_line "Findings: $FINDINGS (HIGH=$HIGH REVIEW=$REVIEW INFO=$INFO); coverage gaps: $GAPS"
    safe_line "Inspected: $PROCESSES processes, $UNITS systemd entries, $FILES executable files."
    safe_line 'No cleanup performed. Correlate findings with deployment history, logs and trusted evidence.'
    safe_line 'A live host can hide evidence; no findings does not establish that the host is clean.'
    [ "$GAPS" -eq 0 ] || return 2
    [ "$FINDINGS" -eq 0 ] || return 1
    return 0
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then main "$@"; exit $?; fi

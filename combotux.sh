#!/bin/bash
# Combotux: read-only Linux compromise triage. Bash 3.2+; no cleanup.
# No set -e: inaccessible files and disappearing processes are normal here.

VERSION=0.5.0
ROOT=
PROC=/proc
RECENT_DAYS=7
DEEP=0
SCAN_LEVEL=1
VERBOSE=0
SUPPRESSED_INFO=0
COLOR=auto
FINDINGS=0
HIGH=0
REVIEW=0
INFO=0
GAPS=0
FILES=0
PROCESSES=0
UNITS=0
SOCKETS=0
SSH_CONFIGS=0
STAGING_FILES=0
AUTH_LIMIT=200
AUTH_EVENTS=0
AUTH_SOURCES=0
SSH_WORKER=0
USERS_LOADED=0
USER_NAMES=()
USER_HOMES=()
PKG=none
NOW=0
RED= YELLOW= CYAN= RESET=

usage() {
    printf '%s\n' 'Combotux — read-only Linux compromise triage
Usage: bash combotux.sh [options]
  --level N         1/quick (default), 2/standard, 3/full
  -v, --verbose     Show INFO findings at level 1 (always shown at levels 2–3)
  --days N          Recent-file/auth window in days (default: 7; 1–3650)
  --auth-limit N    Maximum displayed auth events and rows per summary (200)
  --deep            Alias for --level 3 (full homes and /usr/library inventory)
  --color MODE      auto (default), always, never; NO_COLOR disables auto color
  --no-color        Plain output
  -h, --host HOST   Scan HOST over SSH (also accepts user@host or SSH aliases)
  -f, --fleet FILE  Scan newline-separated hosts from FILE over SSH, in order
  --sudo            Use noninteractive sudo on SSH targets
  --help            Show help
  --version         Show version

Run as root for the fullest visibility. Nothing is cleaned, stopped, or changed.
Exit: 0 = no findings, 1 = findings, 2 = incomplete scan, 64 = usage error.
An incomplete scan takes precedence over findings. Findings are heuristics,
not a malware verdict. Reads may update access times or generate audit logs.
SSH uses existing keys/config and known host keys, without interactive prompts.
Remote scans stream this script to bash; no remote script file is installed.'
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
    if [ "$level" = INFO ] && [ "$SCAN_LEVEL" -eq 1 ] && [ "$VERBOSE" -eq 0 ]; then
        SUPPRESSED_INFO=$((SUPPRESSED_INFO + 1))
        return 0
    fi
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

load_users() {
    [ "$USERS_LOADED" -eq 0 ] || return
    local name uid home unused
    USER_NAMES[0]=root
    if [ -r "$ROOT/etc/passwd" ]; then
        while IFS=: read -r name unused uid unused unused home unused; do
            [[ $uid =~ ^[0-9]+$ ]] || continue
            [ "${#uid}" -le 10 ] || continue
            # Use decimal indices, including passwd records with leading zeros.
            uid=$((10#$uid))
            USER_NAMES[$uid]=$name; USER_HOMES[$uid]=$home
        done < "$ROOT/etc/passwd"
    fi
    USERS_LOADED=1
}

read_identity() {
    local dir=$1 key rest
    R_COMM= R_ARGV0= R_EXE= R_UID='?' R_PPID='?' R_STATE=
    if [ -r "$dir/status" ]; then
        while read -r key rest; do
            case $key in
                Uid:) R_UID=${rest%%[[:space:]]*} ;;
                PPid:) R_PPID=${rest%%[[:space:]]*} ;;
                State:) R_STATE=$rest ;;
            esac
        done < "$dir/status"
    fi
    IFS= read -r R_COMM 2>/dev/null < "$dir/comm"
    R_EXE=$(readlink -- "$dir/exe" 2>/dev/null)
    IFS= read -r -d '' R_ARGV0 2>/dev/null < "$dir/cmdline"
    R_USER='?'; R_HOME=
    if [[ $R_UID =~ ^[0-9]+$ ]]; then
        R_USER=${USER_NAMES[$((10#$R_UID))]:-unknown}
        R_HOME=${USER_HOMES[$((10#$R_UID))]}
    fi
}

is_interpreter() {
    case $1 in sh|bash|dash|ash|zsh|ksh|perl*|python*|ruby*|php*|node|nodejs|lua*|tclsh*|java) return 0 ;; esac
    return 1
}

assess_identity() {
    local pid=$1 comm=$2 argv0=$3 exe=$4 uid=$5 ppid=$6 emit=$7
    local base=${exe##*/} comm_name argv_name mismatch= name paths parent user deviations level alias_path alias_ok=0
    IDENTITY_SUSPICIOUS=0
    [ -n "$exe" ] || return
    comm_name=${comm%% *}; comm_name=${comm_name%:}
    argv_name=${argv0%% *}; argv_name=${argv_name##*/}; argv_name=${argv_name%:}
    if [ -n "$argv_name" ]; then
        for alias_path in "$argv0" "/usr/bin/$argv_name" "/bin/$argv_name" "/usr/sbin/$argv_name" "/sbin/$argv_name"; do
            case $alias_path in /*)
                if [ "$ROOT$alias_path" -ef "$PROC/$pid/exe" ]; then alias_ok=1; break; fi ;;
            esac
        done
    fi
    if [ -n "$comm_name" ] && [ "$comm_name" != "$base" ] && [ "$comm_name" != "${base:0:15}" ]; then mismatch=comm; fi
    if [ "$alias_ok" -eq 1 ] && { [ "$comm_name" = "$argv_name" ] || [ "$comm_name" = "${argv_name:0:15}" ]; }; then mismatch=; fi
    if [ -n "$argv_name" ] && [ "$argv_name" != "$base" ]; then
        # A normal argv[0] symlink (sh -> dash, python -> python3) is not a disguise.
        [ "$alias_ok" -eq 1 ] || mismatch="$mismatch argv0"
    fi
    if [ -n "$mismatch" ]; then
        IDENTITY_SUSPICIOUS=1
        [ "$emit" -eq 0 ] || finding REVIEW PROC_NAME_MISMATCH \
            "pid=$pid uid=$uid comm=$comm argv0=$argv0 exe=$exe mismatch=$mismatch (titles, aliases and interpreter scripts can explain this)"
    fi
    # Deliberately small baseline. dbus has system/session variants, so only its
    # path is constrained. UID/parent deviations are reviewable policy signals.
    for name in "$comm_name" "$argv_name"; do
        paths=; parent=1; user=0
        case $name in
            systemd-logind) paths=/usr/lib/systemd/systemd-logind:/lib/systemd/systemd-logind ;;
            auditd) paths=/usr/sbin/auditd:/sbin/auditd ;;
            rsyslogd) paths=/usr/sbin/rsyslogd:/sbin/rsyslogd ;;
            redis-server) paths=/usr/bin/redis-server:/usr/sbin/redis-server; user=redis ;;
            dbus-daemon) paths=/usr/bin/dbus-daemon:/bin/dbus-daemon; parent='*'; user='*' ;;
            *) continue ;;
        esac
        deviations=; level=REVIEW
        case :$paths: in *":$exe:"*) ;; *) deviations="exe outside expected paths=$paths"; level=HIGH ;; esac
        if [ "$user" = 0 ] && [ "$uid" != 0 ]; then deviations="$deviations expected_uid=0"
        elif [ "$user" != '*' ] && [ "$user" != 0 ] && [ "$R_USER" != "$user" ]; then deviations="$deviations expected_user=$user"; fi
        if [ "$parent" != '*' ] && [ "$ppid" != "$parent" ]; then deviations="$deviations expected_ppid=$parent"; fi
        if [ -n "$deviations" ]; then
            IDENTITY_SUSPICIOUS=1
            [ "$emit" -eq 0 ] || finding "$level" PROC_DAEMON_IDENTITY \
                "pid=$pid daemon=$name uid=$uid user=$R_USER ppid=$ppid comm=$comm argv0=$argv0 exe=$exe: $deviations (compare local service policy)"
        fi
        [ "$comm_name" != "$argv_name" ] || break
    done
}

socket_table() {
    local file=$1 protocol=$2 little=$3
    awk -v protocol="$protocol" -v little="$little" '
    function hex(s, n,i) {
        s=toupper(s); n=0
        for(i=1;i<=length(s);i++) n=n*16+index("0123456789ABCDEF",substr(s,i,1))-1
        return n
    }
    function normalize(s, out,i,j) {
        s=toupper(s); out=""
        if (!little) return s
        for(i=1;i<=length(s);i+=8) for(j=6;j>=0;j-=2) out=out substr(s,i+j,2)
        return out
    }
    function v4scope(s, a,b,c,d) {
        a=hex(substr(s,1,2)); b=hex(substr(s,3,2)); c=hex(substr(s,5,2)); d=hex(substr(s,7,2))
        if(a==0 && b==0 && c==0 && d==0) return "wildcard"
        if(a==127) return "loopback"
        if(a==0 || a==10 || a>=224 || (a==100 && b>=64 && b<=127) ||
           (a==169 && b==254) || (a==172 && b>=16 && b<=31) ||
           (a==192 && b==168) || (a==192 && b==0 && (c==0 || c==2)) ||
           (a==192 && b==88 && c==99) || (a==198 && (b==18 || b==19)) ||
           (a==198 && b==51 && c==100) || (a==203 && b==0 && c==113)) return "private/special"
        return "public"
    }
    function scope(s) {
        if(length(s)==8) return v4scope(s)
        if(s=="00000000000000000000000000000000") return "wildcard"
        if(s=="00000000000000000000000000000001") return "loopback"
        if(substr(s,1,24)=="00000000000000000000FFFF") return v4scope(substr(s,25))
        if(substr(s,1,1)!="2" && substr(s,1,1)!="3") return "private/special"
        if(substr(s,1,8)=="20010DB8" || substr(s,1,12)=="200100020000" ||
           substr(s,1,7)=="2001001" || substr(s,1,7)=="2001002") return "private/special"
        return "public"
    }
    function address(s, out,i) {
        if(length(s)==8) return hex(substr(s,1,2)) "." hex(substr(s,3,2)) "." hex(substr(s,5,2)) "." hex(substr(s,7,2))
        out="["
        for(i=1;i<=32;i+=4) out=out (i==1?"":":") tolower(substr(s,i,4))
        return out "]"
    }
    NR==1 {if($2!="local_address") bad++; next}
    {
        split($2,l,":"); split($3,r,":")
        width=(protocol ~ /6$/ ? 32 : 8)
        if(length(l[1])!=width || length(r[1])!=width || length(l[2])!=4 || length(r[2])!=4 ||
           l[1] r[1] l[2] r[2] $4 $7 ~ /[^0-9a-fA-F]/ || $8 !~ /^[0-9]+$/ || $10 !~ /^[0-9]+$/) {bad++; next}
        localhex=normalize(l[1]); remotehex=normalize(r[1]); ls=scope(localhex); rs=scope(remotehex)
        state=toupper($4); retries=hex($7); remoteport=hex(r[2])
        if(protocol ~ /^tcp/) relevant=((state=="01" || state=="02") && rs=="public") || (state=="0A" && (ls=="wildcard" || ls=="loopback"))
        else relevant=(remoteport!=0 && rs=="public") || (remoteport==0 && (ls=="wildcard" || ls=="loopback"))
        if(relevant) print protocol "|" $10 "|" state "|" address(localhex) ":" hex(l[2]) "|" address(remotehex) ":" remoteport "|" ls "|" rs "|" retries "|" $8
        total++
    }
    END {if(NR==0) bad++; print "COUNT|" total+0; if(bad) print "BAD|" bad}
    ' "$file"
}

socket_owners() {
    local dir fd link pid missing=0
    for dir in "$PROC"/[0-9]*; do
        [ -d "$dir" ] || continue
        pid=${dir##*/}
        if [ ! -r "$dir/fd" ] || [ ! -x "$dir/fd" ]; then
            [ ! -d "$dir" ] || missing=$((missing + 1))
            continue
        fi
        for fd in "$dir"/fd/*; do
            [ -L "$fd" ] || continue
            link=$(readlink -- "$fd" 2>/dev/null)
            case $link in socket:\[*\])
                link=${link#socket:[}; link=${link%]}
                [[ $link =~ ^[0-9]+$ ]] && printf 'OWNER|%s|%s\n' "$link" "$pid" ;;
            esac
        done
    done
    printf 'FDGAP|%s\n' "$missing"
}

scan_network() {
    section 'Network sockets (procfs snapshot)'
    load_users
    local protocol file rows= part little word
    local kind inode state local_address remote_address local_scope remote_scope retries socket_uid pid
    local context exe base risk ownership_state unmatched=0 unknown_ownership=0 selected=0
    local contexts=() risks=() owner_states=()
    word=$(printf '\001\000' | od -An -tu2 | tr -d '[:space:]')
    case $word in 1) little=1 ;; 256) little=0 ;; *) gap 'Cannot determine procfs address byte order.'; return ;; esac
    for protocol in tcp tcp6 udp udp6; do
        file=$PROC/net/$protocol
        # IPv6 may be disabled or compiled out; IPv4 TCP/UDP are expected.
        if [ ! -e "$file" ] && [[ $protocol == *6 ]]; then continue; fi
        if [ ! -r "$file" ]; then gap "Cannot read socket table: $file"; continue; fi
        part=$(socket_table "$file" "$protocol" "$little") || { gap "Cannot parse socket table: $file"; continue; }
        rows="$rows$part"$'\n'
    done
    while IFS='|' read -r kind inode state local_address remote_address local_scope remote_scope retries socket_uid pid; do
        case $kind in
            COUNT) SOCKETS=$((SOCKETS + inode)); continue ;;
            BAD) gap "$inode malformed socket-table records skipped."; continue ;;
            FDGAP) [ "$inode" -eq 0 ] || gap "Cannot enumerate fd directories for $inode live processes; socket attribution limited."; continue ;;
            tcp|tcp6|udp|udp6) ;; *) continue ;;
        esac
        selected=$((selected + 1))
        if [ "$pid" = '?' ]; then
            context="pid=? uid=$socket_uid exe=? ownership=unknown"; risk=0; ownership_state=unknown
            unmatched=$((unmatched + 1))
        else
            if [ -z "${contexts[$pid]}" ]; then
                read_identity "$PROC/$pid"; exe=${R_EXE% (deleted)}; base=${exe##*/}
                assess_identity "$pid" "$R_COMM" "$R_ARGV0" "$exe" "$R_UID" "$R_PPID" 0
                risk=$IDENTITY_SUSPICIOUS
                case $R_COMM:$R_ARGV0 in \[*\]*:*|*:\[*\]*) risk=1 ;; esac
                risky_path "$exe" && risk=1
                case $exe in */.*|/memfd:*|memfd:*) risk=1 ;; esac
                if [ -n "$exe" ]; then ownership "$exe"; else OWNER_STATUS=unknown; fi
                owner_states[$pid]=$OWNER_STATUS
                [ "$OWNER_STATUS" != unowned ] || risk=1
                if [ "$base" = ssh ] || is_interpreter "$base"; then risk=1; fi
                contexts[$pid]="pid=$pid uid=$R_UID user=$R_USER comm=$R_COMM exe=$R_EXE ownership=$OWNER_STATUS"
                risks[$pid]=$risk
                if [ "$OWNER_STATUS" = unknown ] && [ "$PKG" != none ]; then unknown_ownership=$((unknown_ownership + 1)); fi
            fi
            context=${contexts[$pid]}; risk=${risks[$pid]}; ownership_state=${owner_states[$pid]}
        fi
        context="$kind local=$local_address peer=$remote_address inode=$inode $context"
        if [ "$kind" = tcp ] || [ "$kind" = tcp6 ]; then
            case $state in
                01)
                    if [ "$risk" -eq 1 ]; then finding HIGH NET_PUBLIC_PEER "$context (established public peer; possibly outbound; direction unconfirmed)"
                    else finding REVIEW NET_PUBLIC_PEER "$context (established public peer; possibly outbound; direction unconfirmed)"; fi ;;
                02) finding REVIEW NET_SYN_SENT "$context retransmits=$retries (SYN-SENT; single snapshot, firewall blocking is not established)" ;;
                0A)
                    if [ "$risk" -eq 1 ]; then finding REVIEW NET_SUSPICIOUS_LISTENER "$context scope=$local_scope (listener with unusual identity, executable or ownership)"
                    elif [ "$pid" = '?' ] || [ "$ownership_state" = unknown ]; then finding INFO NET_LISTENER_UNATTRIBUTED "$context scope=$local_scope (listener ownership not established)"; fi ;;
            esac
        elif [ "$remote_scope" = public ]; then
            finding REVIEW NET_UDP_PUBLIC "$context (UDP public peer; no TCP-style establishment or direction inferred)"
        elif [ "$risk" -eq 1 ]; then
            finding REVIEW NET_SUSPICIOUS_LISTENER "$context scope=$local_scope (UDP bound socket with unusual owner)"
        elif [ "$pid" = '?' ] || [ "$ownership_state" = unknown ]; then
            finding INFO NET_LISTENER_UNATTRIBUTED "$context scope=$local_scope (UDP bound socket ownership not established)"
        fi
    done < <(
        { printf '%s' "$rows"; socket_owners; } | awk -F'|' '
            $1=="OWNER" {if(!seen[$2 SUBSEP $3]++) owners[$2]=owners[$2] " " $3; next}
            $1=="COUNT" || $1=="BAD" || $1=="FDGAP" {print; next}
            NF>=9 {records[++n]=$0; inodes[n]=$2}
            END {for(i=1;i<=n;i++) {
                if(owners[inodes[i]]=="") print records[i] "|?"
                else {count=split(owners[inodes[i]],p," "); for(j=1;j<=count;j++) if(p[j]!="") print records[i] "|" p[j]}
            }}'
    )
    [ "$unmatched" -eq 0 ] || gap "$unmatched selected socket records could not be mapped to a PID (races, permissions or another network namespace)."
    [ "$unknown_ownership" -eq 0 ] || gap "Package ownership unknown for $unknown_ownership network process executables."
    safe_line "Socket records inspected: $SOCKETS; selected socket/owner records: $selected"
    safe_line 'Only the current network namespace is inspected; SYN-SENT/retransmits are a snapshot, not a traffic history.'
}

check_ssh_process() {
    local dir=$1 pid=$2 exe=$3 home=$4 arg opts flag value pending= flags= first=1 destination_seen=0
    [ "${exe##*/}" = ssh ] || return
    [ -r "$dir/cmdline" ] || { gap "Cannot inspect SSH flags: pid=$pid"; return; }
    while IFS= read -r -d '' arg; do
        if [ "$first" -eq 1 ]; then first=0; continue; fi
        if [ -n "$pending" ]; then flag=$pending; value=$arg; pending=
        else
            case $arg in
                --) break ;;
                -?*) opts=${arg#-} ;;
                *) if [ "$destination_seen" -eq 0 ]; then destination_seen=1; continue; else break; fi ;;
            esac
            while [ -n "$opts" ]; do
                flag=${opts:0:1}; opts=${opts:1}; value=
                case $flag in
                    N|A) case " $flags " in *" -$flag "*) ;; *) flags="$flags -$flag" ;; esac ;;
                    B|b|c|D|E|e|F|I|i|J|L|l|m|O|o|P|p|Q|R|S|W|w)
                        if [ -z "$opts" ]; then pending=$flag; else value=$opts; fi
                        opts=; break ;;
                esac
            done
            [ -z "$pending" ] || continue
        fi
        case $flag in
            D|R|L|w) case " $flags " in *" -$flag "*) ;; *) flags="$flags -$flag" ;; esac ;;
            F) if [ "$value" != /etc/ssh/ssh_config ] && { [ -z "$home" ] || [ "$value" != "$home/.ssh/config" ]; }; then
                   case " $flags " in *' -F(non-default) '*) ;; *) flags="$flags -F(non-default)" ;; esac
               fi ;;
            o)
                value=$(printf '%s' "$value" | tr '[:upper:]' '[:lower:]')
                value=${value#"${value%%[![:space:]]*}"}
                value=${value%%=*}; value=${value%%[[:space:]]*}
                case $value in proxycommand|remoteforward|dynamicforward|localforward|localcommand|forwardagent)
                    case " $flags " in *" -o$value "*) ;; *) flags="$flags -o$value" ;; esac ;;
                esac ;;
        esac
    done < "$dir/cmdline"
    [ -z "$flags" ] || finding REVIEW SSH_PROCESS_FLAGS "pid=$pid exe=$exe flags=${flags# } (values redacted; legitimate tunnels/agent forwarding are common)"
}

ssh_config_records() {
    local file=$1 kind=$2
    # A small lexer, not a shell: quotes/backslashes are read as data. Include
    # operands are the only arbitrary values returned; commands are redacted.
    head -c 262144 -- "$file" 2>/dev/null | awk -v kind="$kind" '
    function tokenize(s, a, i,c,q,esc,n,word,active) {
        for(i in a) delete a[i]
        n=0; word=""; q=""; esc=0; active=0
        for(i=1;i<=length(s);i++) {
            c=substr(s,i,1)
            if(esc) {word=word c; esc=0; active=1; continue}
            if(c=="\\") {esc=1; continue}
            if(q!="") {if(c==q) q=""; else word=word c; active=1; continue}
            if(c=="\"" || c==sprintf("%c",39)) {q=c; active=1; continue}
            if(c=="#") break
            if(c ~ /[[:space:]]/ || ((n==0 || (n==1 && !active)) && c=="=")) {
                if(active) {a[++n]=word; word=""; active=0}
                continue
            }
            word=word c; active=1
        }
        if(q!="" || esc) return -1
        if(active) a[++n]=word
        return n
    }
    {
        n=tokenize($0,t); if(n<0) {print "ERROR|" NR "|unterminated quote or continuation"; next}
        if(n==0) next
        key=tolower(t[1])
        # Also accept Keyword = value with whitespace around the equals sign.
        start=2; if(t[start]=="=") start++
        if(key=="include") {
            if(n<start) print "ERROR|" NR "|Include without a path"
            for(i=start;i<=n;i++) {
                if(t[i] ~ /\|/) print "ERROR|" NR "|unsupported delimiter in Include path"
                else print "INCLUDE|" NR "|" t[i]
            }
        } else if(kind=="client" && (key=="remoteforward" || key=="dynamicforward" || key=="localforward" || key=="proxycommand" || key=="localcommand" || key=="forwardagent")) {
            if(n<start) {print "ERROR|" NR "|directive without a value"; next}
            print "DIRECTIVE|" NR "|" key "|values redacted"
        } else if(kind=="server" && (key=="authorizedkeysfile" || key=="authorizedkeyscommand" || key=="match" || key=="permitrootlogin" || key=="gatewayports")) {
            if(n<start) {print "ERROR|" NR "|directive without a value"; next}
            value="values redacted"
            v=tolower(t[start])
            if(key=="permitrootlogin" && (v=="yes" || v=="no" || v=="prohibit-password" || v=="without-password" || v=="forced-commands-only")) value=v
            if(key=="gatewayports" && (v=="yes" || v=="no" || v=="clientspecified")) value=v
            print "DIRECTIVE|" NR "|" key "|" value
        }
    }'
}

inspect_ssh_config() {
    local file=$1 kind=$2 home=$3 depth=$4 canonical signature previous records type line key value
    local pattern include base size rule level=REVIEW label=${1#"$ROOT"}
    [ -f "$file" ] || return
    [ -r "$file" ] || { gap "Cannot read SSH configuration: $label"; return; }
    [ "$depth" -lt 16 ] || { gap "SSH Include depth limit reached: $label"; return; }
    canonical=$(readlink -f -- "$file" 2>/dev/null)
    [ -n "$canonical" ] || { gap "Cannot resolve SSH configuration: $label"; return; }
    for previous in "${SSH_STACK[@]}"; do
        [ "$previous" != "$canonical" ] || { gap "SSH Include cycle: $label"; return; }
    done
    signature=$kind:$home:$canonical
    for previous in "${SSH_VISITED[@]}"; do [ "$previous" != "$signature" ] || return; done
    SSH_VISITED[${#SSH_VISITED[@]}]=$signature
    SSH_STACK[$depth]=$canonical
    SSH_CONFIGS=$((SSH_CONFIGS + 1))
    size=$(stat -L -c %s -- "$file" 2>/dev/null)
    if [[ $size =~ ^[0-9]+$ ]] && [ "$size" -gt 262144 ]; then gap "Only first 256 KiB of SSH configuration inspected: $label"; fi
    records=$(set -o pipefail; ssh_config_records "$file" "$kind") || gap "Could not fully read SSH configuration: $label"
    while IFS='|' read -r type line key value; do
        case $type in
            ERROR) gap "$label:$line: $key" ;;
            DIRECTIVE)
                level=REVIEW
                case $key in match) level=INFO ;; permitrootlogin|gatewayports) [ "$value" != no ] || level=INFO ;; esac
                rule=SSH_CLIENT_CONFIG; [ "$kind" != server ] || rule=SSH_SERVER_CONFIG
                finding "$level" "$rule" "$label:$line directive=$key $value (textual configuration; compare baseline and Match/Host context)" ;;
            INCLUDE)
                pattern=$key
                # Shell, environment, and OpenSSH %-tokens are never evaluated.
                # A delimiter in an operand cannot be represented in this parser.
                case $pattern in *'%'*|*'$'*|*'`'*|*'|'*|'') gap "Unresolved SSH Include operand at $label:$line"; continue ;; esac
                if [ -n "$value" ]; then gap "Unsupported SSH Include operand at $label:$line"; continue; fi
                base=/etc/ssh
                [ -z "$home" ] || base=$home/.ssh
                case $pattern in
                    '~/'*)
                        if [ -z "$home" ]; then gap "Unresolved home in SSH Include at $label:$line"; continue; fi
                        pattern=$home/${pattern#\~/} ;;
                    '~'*) gap "Named-home SSH Include requires manual review at $label:$line"; continue ;;
                    /*) ;;
                    *) pattern=$base/$pattern ;;
                esac
                pattern=$ROOT$pattern
                # Empty IFS preserves spaces; pathname expansion alone expands
                # globs. Never eval an Include or run ssh/sshd to parse config.
                local IFS=
                for include in $pattern; do
                    [ -f "$include" ] || continue
                    inspect_ssh_config "$include" "$kind" "$home" "$((depth + 1))"
                done
                IFS=$' \t\n'
                # No matches is valid OpenSSH behavior, and is not a scan gap.
                ;;
        esac
    done < <(printf '%s\n' "$records")
    unset 'SSH_STACK[depth]'
}

scan_ssh_configs() {
    section 'SSH client and server configuration'
    local SSH_VISITED=() SSH_STACK=() file directory name home unused
    # Inspect matching files/drop-in directories as inventory even when not
    # currently included. Reports deliberately make no effective-policy claim.
    for file in "$ROOT"/etc/ssh/ssh_config* "$ROOT"/etc/ssh/sshd_config*; do
        local kind=client
        case ${file##*/} in sshd_config*) kind=server ;; esac
        if [ -d "$file" ]; then
            directory=$file
            while IFS= read -r -d '' file; do
                walk_ok "$file" || continue
                inspect_ssh_config "$file" "$kind" '' 0
            done < <(walk "$directory/" \( -type f -o -type l \) -print0)
        else inspect_ssh_config "$file" "$kind" '' 0; fi
    done
    if [ -r "$ROOT/etc/passwd" ]; then
        while IFS=: read -r name unused unused unused unused home unused; do
            case $home in /*) inspect_ssh_config "$ROOT$home/.ssh/config" client "$home" 0 ;; esac
        done < "$ROOT/etc/passwd"
    fi
    safe_line "SSH configuration files inspected: $SSH_CONFIGS; includes are followed statically without executing commands."
}

scan_processes() {
    section 'Processes'
    load_users
    local dir pid exe clean comm argv0 arg uid state context statline rest flags ppid
    local unreadable=0 gone=0
    for dir in "$PROC"/[0-9]*; do
        [ -d "$dir" ] || continue
        pid=${dir##*/}; [ "$pid" != "$$" ] || continue
        PROCESSES=$((PROCESSES + 1))
        read_identity "$dir"
        comm=$R_COMM; argv0=$R_ARGV0; exe=$R_EXE; uid=$R_UID; state=$R_STATE; ppid=$R_PPID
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
        context="pid=$pid uid=$uid user=$R_USER ppid=$ppid comm=$comm argv0=$argv0 exe=$exe"
        assess_identity "$pid" "$comm" "$argv0" "$clean" "$uid" "$ppid" 1
        check_ssh_process "$dir" "$pid" "$clean" "$R_HOME"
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
        if [ "$SCAN_LEVEL" -ge 2 ] && recent "$dir/exe"; then finding INFO PROC_RECENT_EXE "$context $RECENCY"; fi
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
    local file=$1 path=${1#"$ROOT"} target resolved query_ownership=1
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
    # Quick mode still checks linked content/targets, without querying every
    # enablement alias. Standalone local links retain provenance checks.
    if [ "$SCAN_LEVEL" -eq 1 ] && [ -L "$file" ]; then
        case $path in *.wants/*|*.requires/*|*.upholds/*) query_ownership=0 ;; esac
    fi
    if [ "$query_ownership" -eq 1 ]; then
        ownership "$path"
        case $OWNER_STATUS in
            unowned) finding REVIEW UNIT_UNOWNED "$path (administrator-created units and enablement links are common)" ;;
            unknown) [ "$PKG" = none ] || gap "Package ownership unknown: $path" ;;
        esac
    fi
    if [ "$SCAN_LEVEL" -ge 2 ] && recent "$file"; then finding INFO UNIT_RECENT "$path $RECENCY"; fi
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
        if [ "$SCAN_LEVEL" -eq 1 ]; then
            case $dir in /usr/lib/*|/lib/*) continue ;; esac
        fi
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
    if [ "$SCAN_LEVEL" -ge 2 ]; then
        ownership "$path"
        case $OWNER_STATUS in
            unowned) finding INFO PERSIST_UNOWNED "$path (local configuration is often unowned)" ;;
            unknown) [ "$PKG" = none ] || gap "Package ownership unknown: $path" ;;
        esac
        if recent "$file"; then finding INFO PERSIST_RECENT "$path $RECENCY"; fi
    fi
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

standard_ssh_entry() {
    local file=$1 name=${1##*/} counterpart
    # These are filename conventions, not a content or trust allowlist.
    [ ! -d "$file" ] || return 1
    case $name in
        authorized_keys*|known_hosts*|config) return 0 ;;
        id_*.pub) counterpart=${file%.pub} ;;
        id_*) counterpart=$file.pub ;;
        *) return 1 ;;
    esac
    [ -f "$counterpart" ] || [ -L "$counterpart" ]
}

inspect_staging_entry() {
    local file=$1 location=$2 path=${1#"$ROOT"} relative=$3
    local flags= mode magic level=INFO in_ssh=0 ssh_relative
    walk_ok "$file" || return
    if [ -n "$SELF" ] && [ "$file" -ef "$SELF" ]; then return; fi
    case $relative in .*|*/.*) flags=hidden ;; esac
    case $path in */.ssh/*)
        in_ssh=1; ssh_relative=${path#*/.ssh/}
        if [[ $ssh_relative == */* ]] || ! standard_ssh_entry "$file"; then
            finding REVIEW SSH_NONSTANDARD_ENTRY "$path (unexpected SSH entry or unpaired id_* key; review filename and purpose)"
        fi ;;
    esac
    # Do not open symlinks, directories, sockets, devices or named pipes.
    if [ -L "$file" ]; then
        if [ -n "$flags" ] || [ "$in_ssh" -eq 1 ]; then
            finding INFO STAGING_SYMLINK "$path location=$location (symlink; target content not inspected)"
        fi
        return
    fi
    [ -f "$file" ] || return
    STAGING_FILES=$((STAGING_FILES + 1))
    mode=$(stat -c %a -- "$file" 2>/dev/null)
    if [[ $mode =~ ^[0-7]{1,4}$ ]]; then
        if [ "$((8#$mode & 0111))" -ne 0 ]; then flags="$flags executable"; level=REVIEW; fi
    else gap "Cannot read staging file mode: $path"; mode=unknown; fi
    if [ -r "$file" ]; then
        magic=$(set -o pipefail; od -An -tx1 -N4 -- "$file" 2>/dev/null | tr -d '[:space:]') ||
            gap "Cannot read staging file header: $path"
        case $magic in
            7f454c46*)
                flags="$flags ELF"; level=REVIEW
                if [ "$location" = temporary ] || [ "$in_ssh" -eq 1 ] || [[ $flags == hidden* ]]; then level=HIGH; fi ;;
            2321*) flags="$flags shebang"; level=REVIEW ;;
        esac
    else gap "Cannot read staging file header: $path"; fi
    [ -z "$flags" ] || finding "$level" STAGING_FILE "$path location=$location mode=$mode indicators=${flags# } (file evidence; not proof of malware)"
}

scan_staging_files() {
    section 'Staging and home file sweep'
    local dirs=() homes=(/root)
    local dir file name home unused canonical previous skip location relative
    local visited=()
    if [ "$SCAN_LEVEL" -ge 2 ]; then dirs=(/tmp /var/tmp /dev/shm /run/shm); fi
    if [ "$SCAN_LEVEL" -ge 3 ]; then dirs[${#dirs[@]}]=/home; fi
    # Discover ordinary home locations without recursively walking their trees.
    for home in "$ROOT"/home/* "$ROOT"/home/.[!.]* "$ROOT"/home/..?*; do
        [ -d "$home" ] || continue
        homes[${#homes[@]}]=${home#"$ROOT"}
    done
    if [ -r "$ROOT/etc/passwd" ]; then
        while IFS=: read -r name unused unused unused unused home unused; do
            case $home in /*) homes[${#homes[@]}]=$home ;; esac
        done < "$ROOT/etc/passwd"
    else gap 'Local passwd file unavailable; custom home directories cannot be enumerated.'; fi
    for home in "${homes[@]}"; do
        case $home in /|/proc|/proc/*|/sys|/sys/*|/dev|/run) continue ;; esac
        if [ "$SCAN_LEVEL" -ge 3 ]; then dirs[${#dirs[@]}]=$home
        else dirs[${#dirs[@]}]=$home/.ssh; fi
    done
    for dir in "${dirs[@]}"; do
        [ -d "$ROOT$dir" ] || continue
        canonical=$(readlink -f -- "$ROOT$dir" 2>/dev/null)
        if [ -z "$canonical" ]; then gap "Cannot resolve sweep directory: $dir"; continue; fi
        # Service accounts commonly use / or a virtual filesystem as a placeholder
        # home. Never turn those into a recursive filesystem or procfs scan.
        [ "$canonical" != "${ROOT:-/}" ] || continue
        case ${canonical#"$ROOT"} in /|/proc|/proc/*|/sys|/sys/*|/dev|/run) continue ;; esac
        skip=0
        for previous in "${visited[@]}"; do
            case $canonical/ in "$previous/"*) skip=1; break ;; esac
        done
        [ "$skip" -eq 0 ] || continue
        visited[${#visited[@]}]=$canonical
        location=home
        case $dir in /tmp|/var/tmp|/dev/shm|/run/shm) location=temporary ;; esac
        case $dir in */.ssh) location=ssh ;; esac
        safe_line "Sweeping $dir ($location)"
        while IFS= read -r -d '' file; do
            relative=${file#"$ROOT$dir/"}
            inspect_staging_entry "$file" "$location" "$relative"
        done < <(walk "$ROOT$dir/" -print0)
    done
    safe_line "Staging/home regular files inspected: $STAGING_FILES (first four bytes only; symlink targets not opened)."
    if [ "$SCAN_LEVEL" -lt 3 ]; then safe_line 'Recursive home sweep omitted by scan level; use --level 3 to include general home files.'; fi
    safe_line 'Home enumeration uses /home, /root and local passwd homes; / and virtual filesystem placeholder homes are excluded.'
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

# Normalized authentication records use a fixed, escaped field format. Commands
# and raw log messages are deliberately never included. No awk system() calls.
auth_parse() {
    local mode=$1 source=$2 anchor=$3 offset=$4
    awk -v mode="$mode" -v source="$source" -v anchor="$anchor" -v offset="$offset" \
        -v now="$NOW" -v days="$RECENT_DAYS" '
    function clean(s) {gsub(/[|[:cntrl:]]/,"?",s); return substr(s,1,512)}
    function trim(s) {sub(/^[[:space:]]+/,"",s); sub(/[[:space:]]+$/,"",s); return s}
    function leap(y) {return y%4==0 && (y%100!=0 || y%400==0)}
    function epoch(y,m,d,h,mi,s,zone, i,n) {
        if(y<1970 || y>2200 || m<1 || m>12 || d<1 || d>md[m]+(m==2 && leap(y)) || h>23 || mi>59 || s>60) return -1
        n=365*(y-1970)+int((y-1)/4)-492-int((y-1)/100)+19+int((y-1)/400)-4
        for(i=1;i<m;i++) n+=md[i]+(i==2 && leap(y))
        return (n+d-1)*86400+h*3600+mi*60+s-zone
    }
    function year(t, y) {if(t<0 || t>=7258118400) return 1970; y=1970+int(t/31556952); while(epoch(y+1,1,1,0,0,0,0)<=t) y++; while(epoch(y,1,1,0,0,0,0)>t) y--; return y}
    function timestamp(s, a,y,m,z,t,rest,sign) {
        quality="explicit"
        if(s ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9][T ]/) {
            if(substr(s,12,8) !~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/) return -1
            y=substr(s,1,4)+0; m=substr(s,6,2)+0
            rest=substr(s,20); sub(/^[.,][0-9]+/,"",rest); z=0
            if(rest ~ /^[+-][0-9][0-9]:?[0-9][0-9]$/) {
                sign=(substr(rest,1,1)=="-"?-1:1); gsub(/:/,"",rest)
                if(substr(rest,2,2)+0>23 || substr(rest,4,2)+0>59) return -1
                z=sign*(substr(rest,2,2)*3600+substr(rest,4,2)*60)
            } else if(rest=="") {quality="timezone-inferred"; z=offset}
            else if(rest!="Z" && rest!="z") return -1
            return epoch(y,m,substr(s,9,2)+0,substr(s,12,2)+0,substr(s,15,2)+0,substr(s,18,2)+0,z)
        }
        split(s,a,/[[:space:]]+/)
        # Old utmpdump uses ctime; RFC3164 logs omit the year entirely.
        if(a[1] in months) {if(a[3] !~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/) return -1; m=months[a[1]]; split(a[3],clock,":"); y=year(anchor); quality="year/timezone-inferred"; z=offset
            t=epoch(y,m,a[2]+0,clock[1]+0,clock[2]+0,clock[3]+0,z)
            if(t>anchor+86400) t=epoch(y-1,m,a[2]+0,clock[1]+0,clock[2]+0,clock[3]+0,z)
            return t
        }
        if(a[2] in months) {if(a[4] !~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/) return -1; split(a[4],clock,":"); return epoch(a[5]+0,months[a[2]],a[3]+0,clock[1]+0,clock[2]+0,clock[3]+0,0)}
        return -1
    }
    function emit(t,k,u,ip,fp,method,pid,tty,host, q) {
        if(t<0) {bad++; return}
        if(t>now+300) {future++; return}
        if(t<now-days*86400) return
        q=(quality==""?"explicit":quality)
        printf "%.0f|%s|%s|%s|%s|%s|%s|%s|%s:%d|%s|%s\n", t,k,clean(u==""?"?":u),clean(ip==""?"-":ip),clean(fp==""?"-":fp),clean(method==""?"-":method),clean(pid==""?"-":pid),clean(tty==""?"-":tty),clean(source),NR,q,clean(host)
    }
    BEGIN {
        split("31 28 31 30 31 30 31 31 30 31 30 31",md," ")
        split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec",mon," "); for(i=1;i<=12;i++) months[mon[i]]=i
    }
    mode=="wtmp" || mode=="btmp" {
        n=0; rest=$0
        while(match(rest,/\[[^]]*\]/)) {v[++n]=trim(substr(rest,RSTART+1,RLENGTH-2)); rest=substr(rest,RSTART+RLENGTH)}
        if(n!=8) {if($0!="") bad++; next}
        if(v[1]!=7 && v[1]!=8 && mode!="btmp") next
        if(mode=="btmp" && v[1]!=6 && v[1]!=7) next
        t=timestamp(v[8]); ip=v[7]
        if(ip=="0.0.0.0" || ip=="::" || ip=="") ip=v[6]
        kind=(mode=="btmp"?"BTMP_FAILURE":(v[1]==7?"WTMP_LOGIN":"WTMP_LOGOUT"))
        emit(t,kind,v[4],ip,"","database",v[2]+0,v[5],"local-database"); next
    }
    mode=="text" {
        # Recognize the program, not just a message substring from any service.
        app=""; pid=""; host=""; pos=0; ts=""
        for(i=1;i<=NF;i++) if($i ~ /^(sshd(-session|-auth)?|sudo|su|login)(\[[0-9]+\])?:?$/) {
            app=$i; pos=i; host=$(i-1)
            if(app ~ /\[/) {pid=app; sub(/^[^[]*\[/,"",pid); sub(/\].*$/,"",pid)}
            sub(/[:\[].*$/,"",app); break
        }
        if(!pos) next
        if($1 ~ /^<[0-9]+>1$/) {
            ts=$2; host=$3; app=$4; pid=($5=="-"?"":$5); pos=7
            if($7!="-") {while(pos<=NF && $pos !~ /\]$/) pos++; if(pos>NF) {bad++; next}}
        }
        msg=""; for(i=pos+1;i<=NF;i++) msg=msg (i==pos+1?"":" ") $i
        kind=""; u=""; ip=""; fp=""; method=""; tty=""
        n=split(msg,a,/[[:space:]]+/)
        if(app ~ /^sshd/ && (a[1]=="Accepted" || a[1]=="Failed")) {
            kind=(a[1]=="Accepted"?"SSH_ACCEPT":"SSH_FAILURE"); method=a[2]
            for(i=3;i<=n;i++) {
                if(a[i]=="for") {j=i+1; if(a[j]=="invalid" && a[j+1]=="user") j+=2; u=a[j]}
                if(a[i]=="from") ip=a[i+1]
                if(a[i] ~ /^SHA256:[A-Za-z0-9+\/_=-]+$/ || a[i] ~ /^MD5:[[:xdigit:]:]+$/) {if(fp=="") fp=a[i]}
                if(length(a[i])==47 && a[i] ~ /^[[:xdigit:]][[:xdigit:]](:[[:xdigit:]][[:xdigit:]])+$/ && fp=="") fp="MD5:" a[i]
            }
        } else if(app ~ /^sshd/ && a[1]=="Invalid" && a[2]=="user") {
            kind="SSH_INVALID"; u=a[3]; if(a[4]=="from") ip=a[5]
        } else if(msg ~ /session (opened|closed) for user /) {
            kind=(msg ~ /session opened/?"SESSION_OPEN":"SESSION_CLOSE"); method=app
            for(i=1;i<n;i++) if(a[i]=="user") {u=a[i+1]; sub(/\(.*/,"",u); break}
        } else if(msg ~ /authentication failure/) {
            kind="PAM_FAILURE"; method=app
            for(i=1;i<=n;i++) {if(a[i] ~ /^user=/) u=substr(a[i],6); if(a[i] ~ /^rhost=/) ip=substr(a[i],7); if(a[i] ~ /^tty=/) tty=substr(a[i],5)}
        } else if(app=="sudo" && msg ~ /COMMAND=/) {
            kind="SUDO"; u=a[1]; method="sudo"
            for(i=1;i<=n;i++) {if(a[i] ~ /^TTY=/) tty=substr(a[i],5); if(a[i] ~ /^USER=/) method="sudo->" substr(a[i],6)}
        }
        if(kind=="") next
        if(ts!="") t=timestamp(ts)
        else if($1 ~ /^[0-9][0-9][0-9][0-9]-/) t=timestamp($1)
        else t=timestamp($1 " " $2 " " $3)
        emit(t,kind,u,ip,fp,method,pid,tty,host)
    }
    END {
        if(bad) print "-1|GAP|" clean(source) ": " bad " unparsed authentication records/timestamps"
        if(future) print "-1|GAP|" clean(source) ": " future " future-dated authentication records excluded"
    }'
}

auth_stream() {
    case $1 in
        *.gz) command -v gzip >/dev/null 2>&1 || return 127; gzip -cd -- "$1" 2>/dev/null ;;
        *) cat -- "$1" 2>/dev/null ;;
    esac
}

auth_lastlog() {
    local file=$1 label=$2 uid name unused bytes=4 size=292 endian word arch
    arch=$(uname -m)
    case $arch in
        x86_64|i?86) ;;
        aarch64|aarch64_be) bytes=8; size=296 ;;
        *) printf '%s\n' "-1|GAP|$label: unsupported native lastlog layout ($arch)"; return ;;
    esac
    word=$(printf '\001\000' | od -An -tu2 | tr -d '[:space:]')
    case $word in 1) endian=little ;; 256) endian=big ;; *) return 1 ;; esac
    [ -r "$ROOT/etc/passwd" ] || return 1
    (
        set -o pipefail
        if [[ $file == *.gz ]]; then
            # Compressed sparse files cannot be seeked. Bound expanded input;
            # gzip SIGPIPE or a partial record records incomplete coverage.
            auth_stream "$file" | head -c 67108864 | od -An -v -tu1
        else
            while IFS=: read -r name unused uid unused unused unused unused; do
                [[ $uid =~ ^[0-9]+$ ]] && [ "${#uid}" -le 10 ] || continue
                printf 'USER %s\n' "$uid"
                dd if="$file" bs="$size" skip="$((10#$uid))" count=1 2>/dev/null | od -An -v -tu1 || exit 1
            done < "$ROOT/etc/passwd"
        fi
    ) | awk -v width="$bytes" -v size="$size" -v endian="$endian" -v source="$label" \
        -v passwd="$ROOT/etc/passwd" -v now="$NOW" -v days="$RECENT_DAYS" '
        function clean(s) {gsub(/[|[:cntrl:]]/,"?",s); return s}
        function text(start,len, s,i,b) {s=""; for(i=start;i<start+len;i++) {b=record[i]; if(b==0) break; s=s (b>=32 && b<127 && b!=124?sprintf("%c",b):"?")} return s}
        function output( t,i,peer) {
            if(!(uid in users)) return
            t=0
            if(endian=="little") for(i=width;i>=1;i--) t=t*256+record[i]
            else for(i=1;i<=width;i++) t=t*256+record[i]
            if(t==0) return
            if(t>now+300) {bad++; return}
            if(t<now-days*86400) return
            peer=text(width+33,256); if(peer=="") peer="-"
            printf "%.0f|LASTLOG|%s|%s|-|database|-|%s|%s:uid=%d|explicit|local-database\n",t,clean(users[uid]),peer,text(width+1,32),source,uid
        }
        BEGIN {while((getline line < passwd)>0) {split(line,p,":"); if(p[3] ~ /^[0-9]+$/) users[p[3]+0]=p[1]} close(passwd); uid=0; n=0}
        /^USER / {if(n) bad++; uid=$2+0; n=0; targeted=1; next}
        {for(i=1;i<=NF;i++) {record[++n]=$i+0; if(n==size) {output(); n=0; if(!targeted) uid++}}}
        END {if(n) bad++; if(bad) print "-1|GAP|" source ": " bad " partial or invalid lastlog records"}
    '
    local statuses=("${PIPESTATUS[@]}")
    [ "${statuses[0]}" -eq 0 ] && [ "${statuses[1]}" -eq 0 ]
}

auth_collect() {
    local file label base family mode anchor zone sign hour minute offset previous duplicate
    local seen=() families='|'
    for file in "$ROOT"/var/log/wtmp* "$ROOT"/var/log/btmp* "$ROOT"/var/log/lastlog* \
        "$ROOT"/var/log/secure* "$ROOT"/var/log/auth.log*; do
        [ -f "$file" ] || continue
        duplicate=0
        for previous in "${seen[@]}"; do if [ "$file" -ef "$previous" ]; then duplicate=1; break; fi; done
        [ "$duplicate" -eq 0 ] || continue
        seen[${#seen[@]}]=$file
        label=$(printf '%s' "${file#"$ROOT"}" | tr '\000-\037\177-\377|\\' '?')
        base=${file##*/}
        case $base in wtmp*) family=wtmp; mode=wtmp ;; btmp*) family=btmp; mode=btmp ;;
            lastlog*) family=lastlog; mode=lastlog ;; *) family=auth; mode=text ;; esac
        families=$families$family'|'
        printf '%s\n' "-1|SOURCE|$label"
        if [ ! -r "$file" ]; then printf '%s\n' "-1|GAP|Cannot read $label"; continue; fi
        case $base in *.xz|*.bz2|*.zst|*.db|*.sqlite*|lastlog2*)
            printf '%s\n' "-1|GAP|Unsupported authentication compression/database: $label"; continue ;;
        esac
        anchor=$(stat -L -c %Y -- "$file" 2>/dev/null)
        case $anchor in ''|*[!0-9]*) anchor=$NOW ;; esac
        zone=$(date -d "@$anchor" +%z 2>/dev/null) || zone=$(date +%z)
        offset=0
        if [[ $zone =~ ^[+-][0-9]{4}$ ]]; then
            sign=1; [ "${zone:0:1}" != '-' ] || sign=-1
            hour=${zone:1:2}; minute=${zone:3:2}; offset=$((sign * (10#$hour * 3600 + 10#$minute * 60)))
        fi
        if [ "$mode" = lastlog ]; then
            (set -o pipefail; auth_lastlog "$file" "$label") || printf '%s\n' "-1|GAP|Cannot fully decode $label (lastlog read, gzip or expanded-size limit)"
        elif [ "$mode" = text ]; then
            (set -o pipefail; auth_stream "$file" | auth_parse text "$label" "$anchor" "$offset") || printf '%s\n' "-1|GAP|Cannot fully read/decompress $label"
        elif command -v utmpdump >/dev/null 2>&1; then
            (set -o pipefail; auth_stream "$file" | TZ=UTC utmpdump 2>/dev/null | auth_parse "$mode" "$label" "$anchor" 0) || printf '%s\n' "-1|GAP|Cannot fully decode $label with utmpdump/gzip"
        else printf '%s\n' "-1|GAP|utmpdump unavailable; cannot decode $label"; fi
    done
    for family in wtmp btmp lastlog auth; do
        case $families in *"|$family|"*) ;; *) printf '%s\n' "-1|GAP|No $family authentication source found (may be disabled or journal/database-only)" ;; esac
    done
}

auth_sort_records() {
    # Stable bottom-up merge sort, using awk arrays only. External sort may
    # spill to disk even when no output file is requested.
    awk -F'|' '
    {line[++n]=$0; stamp[n]=$1+0; order[n]=n}
    END {
        for(width=1;width<n;width*=2) {
            for(start=1;start<=n;start+=2*width) {
                middle=start+width; end=start+2*width
                if(middle>n+1) middle=n+1
                if(end>n+1) end=n+1
                left=start; right=middle
                for(out=start;out<end;out++) {
                    if(left<middle && (right>=end || stamp[order[left]]<=stamp[order[right]])) merged[out]=order[left++]
                    else merged[out]=order[right++]
                }
            }
            for(i=1;i<=n;i++) order[i]=merged[i]
        }
        for(i=1;i<=n;i++) print line[order[i]]
    }'
}

scan_login_auth() {
    section 'Recent logins and authentication correlation'
    local kind message event_epoch human
    while IFS='|' read -r kind message; do
        case $kind in
            GAP) gap "$message" ;;
            SOURCE) AUTH_SOURCES=$((AUTH_SOURCES + 1)); safe_line "Auth source: $message" ;;
            EVENT)
                event_epoch=${message#epoch=}; event_epoch=${event_epoch%% *}
                human=$(date -u -d "@$event_epoch" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null)
                finding INFO AUTH_EVENT "$message utc=${human:-unavailable}" ;;
            CORRELATION) finding INFO AUTH_CORRELATION "$message" ;;
            KEY) finding INFO AUTH_KEY "$message" ;;
            TOTAL) AUTH_EVENTS=$message ;;
            NOTE) safe_line "$message" ;;
        esac
    done < <(
        set -o pipefail
        auth_collect | auth_sort_records | awk -F'|' -v limit="$AUTH_LIMIT" '
        $1==-1 {print $2 "|" $3; next}
        NF>=11 {
            # Only identical normalized evidence is deduplicated across copies.
            # Database and auth-log records stay distinct observations.
            signature=$1 FS $2 FS $3 FS $4 FS $5 FS $6 FS $7 FS $8 FS $11
            location=$9; sub(/:[0-9]+$/,"",location)
            if(signature in seen && seen[signature]!=location) {duplicates++; next}
            seen[signature]=location
            t=$1; k=$2; user=$3; ip=$4; fp=$5; method=$6; pid=$7; tty=$8
            pkey=$11 FS pid
            if(k=="SSH_ACCEPT" && pid!="-") {pu[pkey]=user; pi[pkey]=ip; pt[pkey]=t}
            if((k=="SESSION_OPEN" || k=="SESSION_CLOSE") && method ~ /^sshd/ && pid!="-" && pu[pkey]==user && t>=pt[pkey] && t-pt[pkey]<=86400) ip=pi[pkey] "(PID-correlated)"
            total++; ring[(total-1)%limit]="epoch=" t " event=" k " user=" user " peer=" ip " method=" method " fingerprint=" fp " pid=" pid " tty=" tty " host=" $11 " source=" $9 " time=" $10
            if(k=="SSH_ACCEPT" || k=="SSH_FAILURE" || k=="PAM_FAILURE" || k=="WTMP_LOGIN" || k=="BTMP_FAILURE" || k=="LASTLOG") {
                group=user FS $4
                if(!(group in groups)) order[++ng]=group
                groups[group]=1; count[group FS k]++; gu[group]=user; gi[group]=$4
                if(!(group in first)) first[group]=t; latest[group]=t
            }
            if(fp!="-") {
                if(!(fp in keys)) keyorder[++nk]=fp
                keys[fp]++; if(!keyusers[fp FS user]++) {ku[fp]++; if(ku[fp]<=10) users[fp]=users[fp] (users[fp]==""?"":",") user}
                if(!keyips[fp FS ip]++) {ki[fp]++; if(ki[fp]<=10) ips[fp]=ips[fp] (ips[fp]==""?"":",") ip}
            }
        }
        END {
            start=(total>limit?total-limit:0)
            # Display newest first; summaries still cover all parsed recent data.
            for(i=total-1;i>=start;i--) print "EVENT|" ring[i%limit]
            for(i=1;i<=ng && i<=limit;i++) {
                g=order[i]
                print "CORRELATION|user=" gu[g] " peer=" gi[g] " ssh_accepted=" count[g FS "SSH_ACCEPT"]+0 " ssh_failed=" count[g FS "SSH_FAILURE"]+0 " pam_failed=" count[g FS "PAM_FAILURE"]+0 " wtmp_logins=" count[g FS "WTMP_LOGIN"]+0 " btmp_failures=" count[g FS "BTMP_FAILURE"]+0 " lastlog_records=" count[g FS "LASTLOG"]+0 " first_epoch=" first[g] " latest_epoch=" latest[g]
            }
            for(i=1;i<=nk && i<=limit;i++) {f=keyorder[i]; print "KEY|fingerprint=" f " observations=" keys[f] " users=" users[f] " user_count=" ku[f] " peers=" ips[f] " peer_count=" ki[f] " (lists capped at 10)"}
            print "TOTAL|" total
            print "NOTE|Recent authentication observations: " total "; duplicate observations suppressed: " duplicates+0 "; groups=" ng+0 "; fingerprints=" nk+0
            if(total>limit || ng>limit || nk>limit) print "NOTE|Auth display capped at " limit " events/rows per summary; totals cover all parsed recent records. Use --auth-limit to show more."
        }' || printf 'GAP|Authentication correlation pipeline failed; results may be incomplete.\n'
    )
    safe_line 'Auth timestamps are Unix seconds; yearless syslog times use an inferred year/timezone. Correlation is evidence, not proof of compromise.'
}

valid_target() {
    local host=$1 user
    case $host in
        *@*) user=${host%%@*}; host=${host#*@}
             [[ $user =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$ ]] || return 1 ;;
    esac
    [[ $host =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.:-]*$ ]] ||
        { [[ $host == *:* ]] && [[ $host =~ ^[a-fA-F0-9:]+$ ]]; }
}

init_color() {
    RED= YELLOW= CYAN= RESET=
    if [ "$COLOR" = always ] || { [ "$COLOR" = auto ] && [ -t 1 ] && [ -z "${NO_COLOR+x}" ] && [ "${TERM:-dumb}" != dumb ]; }; then
        RED=$'\033[31m'; YELLOW=$'\033[33m'; CYAN=$'\033[36m'; RESET=$'\033[0m'
    fi
}

ssh_supports_update_host_keys() {
    # -V exits before connecting or loading user config. Parse the option first;
    # old clients without this feature reject it and cannot update host keys.
    ssh -F /dev/null -o UpdateHostKeys=no -V </dev/null >/dev/null 2>&1
}

run_remote() {
    local mode=$1 input=$2 use_sudo=$3 source=${BASH_SOURCE[0]} host line
    local hosts=() codes=() command color=never rc result i
    local clean=0 findings=0 incomplete=0 failed=0 overall=0
    local ssh_options=()
    command -v ssh >/dev/null 2>&1 || { printf 'Missing required utility: ssh\n' >&2; return 2; }
    if [ ! -f "$source" ] || [ ! -r "$source" ]; then
        printf 'SSH mode requires running a readable local script file.\n' >&2
        return 2
    fi
    if [ "$mode" = host ]; then
        hosts=("$input")
    else
        if [ ! -f "$input" ] || [ ! -r "$input" ]; then
            safe_line "Cannot read fleet file: $input" >&2; return 64
        fi
        # Read and validate everything before connecting. SSH gets script stdin,
        # never the host list, so it cannot consume the next host's line.
        while IFS= read -r line || [ -n "$line" ]; do
            host=${line#"${line%%[![:space:]]*}"}
            host=${host%"${host##*[![:space:]]}"}
            case $host in ''|\#*) continue ;; esac
            hosts[${#hosts[@]}]=$host
        done < "$input"
    fi
    if [ "${#hosts[@]}" -eq 0 ]; then printf 'No hosts specified.\n' >&2; return 64; fi
    for host in "${hosts[@]}"; do
        valid_target "$host" || { safe_line "Invalid SSH target: $host" >&2; return 64; }
    done
    if ssh_supports_update_host_keys; then ssh_options=(-o UpdateHostKeys=no); fi
    # Resolve auto color on the controller; remote stdout has no terminal.
    [ -z "$RED" ] || color=always
    # Only validated numeric/enumerated values enter this remote shell command.
    # Targets are passed separately to ssh, never interpolated into shell code.
    # Reserve 20/21/22 for completed scanner invocations. In particular, sudo's
    # exit 1 must not be mistaken for a scan that successfully found issues.
    # bash -s also handles large scripts on older Bash versions where sourcing
    # a pipe can stop after a short read. Worker exit mapping is in our footer.
    command="bash -s -- --ssh-worker --days $RECENT_DAYS --color $color --level $SCAN_LEVEL"
    [ "$AUTH_LIMIT" -eq 200 ] || command="$command --auth-limit $AUTH_LIMIT"
    [ "$VERBOSE" -eq 0 ] || command="$command --verbose"
    [ "$use_sudo" -eq 0 ] || command="sudo -n $command"
    trap 'printf "\nSSH scan interrupted; results incomplete.\n" >&2; exit 2' INT TERM
    for host in "${hosts[@]}"; do
        section "SSH host: $host"
        ssh -T -a -x -o BatchMode=yes -o StrictHostKeyChecking=yes \
            -o CheckHostIP=no -o ControlMaster=no -o ControlPath=none \
            -o ClearAllForwardings=yes -o PermitLocalCommand=no -o Tunnel=no \
            "${ssh_options[@]}" \
            -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=3 \
            -- "$host" "$command" < "$source"
        rc=$?; codes[${#codes[@]}]=$rc
        case $rc in
            20) clean=$((clean + 1)) ;;
            21) findings=$((findings + 1)); [ "$overall" -ne 0 ] || overall=1 ;;
            22) incomplete=$((incomplete + 1)); overall=2 ;;
            *) failed=$((failed + 1)); overall=2 ;;
        esac
        safe_line "SSH host finished: $host (transport exit=$rc)"
    done
    section 'SSH summary'
    for ((i=0; i<${#hosts[@]}; i++)); do
        case ${codes[$i]} in
            20) result='completed without findings (scan exit=0)' ;;
            21) result='findings present (scan exit=1)' ;;
            22) result='incomplete scan (scan exit=2)' ;;
            255) result='SSH connection/authentication failure' ;;
            *) result='remote command or transport failure' ;;
        esac
        safe_line "${hosts[$i]}: $result (transport exit=${codes[$i]})"
    done
    safe_line "Hosts: ${#hosts[@]}; without findings=$clean findings=$findings incomplete=$incomplete failed=$failed"
    return "$overall"
}

main() {
    local option mode= input= use_sudo=0
    while [ "$#" -gt 0 ]; do
        option=$1; shift
        case $option in
            --help) usage; return 0 ;;
            --version) printf 'Combotux %s\n' "$VERSION"; return 0 ;;
            -h|--host|-f|--fleet)
                [ "$#" -gt 0 ] && [ -n "$1" ] || { usage >&2; return 64; }
                [ -z "$mode" ] || { printf 'Specify exactly one --host or --fleet option.\n' >&2; return 64; }
                case $option in -h|--host) mode=host ;; *) mode=fleet ;; esac
                input=$1; shift ;;
            --sudo) use_sudo=1 ;;
            --level)
                [ "$#" -gt 0 ] || { usage >&2; return 64; }
                case $1 in
                    1|quick) SCAN_LEVEL=1 ;; 2|standard) SCAN_LEVEL=2 ;; 3|full) SCAN_LEVEL=3 ;;
                    *) printf 'Invalid --level (use 1/quick, 2/standard, or 3/full).\n' >&2; return 64 ;;
                esac
                shift ;;
            -v|--verbose) VERBOSE=1 ;;
            --auth-limit)
                [ "$#" -gt 0 ] || { usage >&2; return 64; }
                case $1 in ''|*[!0-9]*|0*) printf 'Invalid --auth-limit value\n' >&2; return 64 ;; esac
                [ "${#1}" -le 5 ] && [ "$1" -le 10000 ] || { printf 'Invalid --auth-limit value\n' >&2; return 64; }
                AUTH_LIMIT=$1; shift ;;
            --days)
                [ "$#" -gt 0 ] || { usage >&2; return 64; }
                case $1 in ''|*[!0-9]*|0*) printf 'Invalid --days value\n' >&2; return 64 ;; esac
                [ "${#1}" -le 4 ] && [ "$1" -le 3650 ] || { printf 'Invalid --days value\n' >&2; return 64; }
                RECENT_DAYS=$1; shift ;;
            --deep) SCAN_LEVEL=3 ;;
            --no-color) COLOR=never ;;
            --color)
                [ "$#" -gt 0 ] || { usage >&2; return 64; }
                COLOR=$1; shift
                case $COLOR in auto|always|never) ;; *) usage >&2; return 64 ;; esac ;;
            *) safe_line "Unknown option: $option" >&2; return 64 ;;
        esac
    done
    DEEP=0; [ "$SCAN_LEVEL" -lt 3 ] || DEEP=1
    export LC_ALL=C
    # Never use the working directory or a caller-provided PATH for utilities.
    PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH
    init_color
    if [ -n "$mode" ]; then run_remote "$mode" "$input" "$use_sudo"; return $?; fi
    if [ "$use_sudo" -ne 0 ]; then printf '%s\n' '--sudo requires --host or --fleet.' >&2; return 64; fi
    if [ "$(uname -s)" != Linux ]; then printf 'Combotux requires Linux.\n' >&2; return 2; fi
    local tool
    for tool in awk cat date dd find head od readlink sed stat tr; do
        command -v "$tool" >/dev/null 2>&1 || { printf 'Missing required utility: %s\n' "$tool" >&2; return 2; }
    done
    stat -c %Y / >/dev/null 2>&1 || { printf 'GNU-compatible stat required.\n' >&2; return 2; }
    NOW=$(date +%s)
    SELF=
    [ ! -f "${BASH_SOURCE[0]}" ] || SELF=$(readlink -f -- "${BASH_SOURCE[0]}")
    trap 'printf "\nScan interrupted; results incomplete.\n" >&2; exit 2' INT TERM
    printf 'Combotux %s — read-only Linux triage\n' "$VERSION"
    case $SCAN_LEVEL in
        1) safe_line 'Scan level: 1 (quick); local/runtime units and SSH files; no auth history, temporary/general home sweep or OS executable inventory.' ;;
        2) safe_line 'Scan level: 2 (standard); adds auth history, vendor units, temporary files and focused executable inventory; no general home sweep.' ;;
        3) safe_line 'Scan level: 3 (full); includes recursive homes and the /usr/library executable inventory.' ;;
    esac
    safe_line "Recent window: $RECENT_DAYS days; timestamps are Unix seconds."
    safe_line 'HIGH = priority review; REVIEW = unusual; INFO = context. None proves malware.'
    if [ "$EUID" -ne 0 ]; then gap 'Running without root: process, home and persistence visibility may be limited.'; fi
    detect_os
    if [ -d "$PROC/1" ]; then scan_processes; else gap 'procfs unavailable; process checks skipped.'; fi
    scan_network
    scan_ssh_configs
    if [ "$SCAN_LEVEL" -ge 2 ]; then scan_login_auth; fi
    scan_units
    scan_persistence
    scan_staging_files
    if [ "$SCAN_LEVEL" -ge 2 ]; then scan_binaries; fi
    section 'Summary'
    safe_line "Findings: $FINDINGS (HIGH=$HIGH REVIEW=$REVIEW INFO=$INFO); coverage gaps: $GAPS"
    if [ "$SUPPRESSED_INFO" -gt 0 ]; then safe_line "INFO lines hidden: $SUPPRESSED_INFO; use --verbose to display them. Counts and exit status include these findings."; fi
    safe_line "Inspected: $PROCESSES processes, $SOCKETS socket records, $SSH_CONFIGS SSH configs, $AUTH_SOURCES auth sources ($AUTH_EVENTS recent observations), $UNITS systemd entries, $STAGING_FILES staging/home files, $FILES executable files."
    safe_line 'No cleanup performed. Correlate findings with deployment history, logs and trusted evidence.'
    safe_line 'A live host can hide evidence; no findings does not establish that the host is clean.'
    [ "$GAPS" -eq 0 ] || return 2
    [ "$FINDINGS" -eq 0 ] || return 1
    return 0
}

# Execute entry point (also when streamed through SSH stdin).
if [ "${BASH_SOURCE[0]}" = "$0" ] || [ -z "${BASH_SOURCE[0]}" ]; then
    if [ "${1:-}" = --ssh-worker ]; then SSH_WORKER=1; shift; fi
    main "$@"
    result=$?
    if [ "$SSH_WORKER" -eq 1 ]; then
        case $result in 0|1|2) exit "$((20 + result))" ;; *) exit 70 ;; esac
    fi
    exit "$result"
fi

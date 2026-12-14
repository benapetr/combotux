# Combotux

Combotux is a single-file, read-only Linux compromise triage script inspired by
tools such as ComboFix. It gives experienced administrators evidence to review.
It does not kill processes, delete files, disable services, install packages,
or perform automatic cleanup. It scans the local machine by default and can
optionally scan specified hosts over SSH.

**Unless explicitly instructed otherwise, Combotux performs read-only checks.
It does not change system configuration, services, other processes, or scanned
file contents, and it leaves no persistent scan data on disk.** Reports are sent
to stdout/stderr; saving a report through shell redirection is an explicit choice.
Combotux creates no report files, caches, downloaded payloads, or installed agents.

This describes Combotux's own actions, not a guarantee of zero changes anywhere
on a live system. Reads can update access times, and the OS, audit system,
SSH/sudo, configured helpers, or package-query libraries can record activity or
maintain their own bookkeeping. Those effects cannot be ruled out by a shell
scanner. A scan is therefore not guaranteed to leave no forensic traces or to
leave the underlying disk byte-for-byte unchanged.

```sh
sudo bash ./combotux.sh
sudo bash ./combotux.sh --level 2 --days 14
bash ./combotux.sh --help
```

## Scan levels

The default is **level 1 (quick)**. It avoids recursive home/temporary sweeps,
auth-history decoding, and the OS executable inventory. Ordinary scripts in
home repositories, such as `91-roll_to_timestamp.sh` or
`78-add_tns_alias_for_source_db.sh`, are inspected only at level 3.

| Check | 1 / quick (default) | 2 / standard | 3 / full |
| --- | --- | --- | --- |
| Process identity, suspicious paths, deleted/memfd executables, SSH flags | Yes | Yes | Yes |
| Network sockets and owning-process identity/package checks | Yes | Yes | Yes |
| SSH client/server configuration | Yes | Yes | Yes |
| Local/runtime systemd units and per-user units | Yes | Yes | Yes |
| Vendor systemd directories | Enabled/local-link targets only | Inventory | Inventory |
| Unit ownership | Local entries except enablement links | All inspected entries | All inspected entries |
| Cron, startup and loader persistence content | Yes | Yes | Yes |
| Process/unit/persistence recency and persistence ownership | No | Yes | Yes |
| Files under discovered homes' `~/.ssh` | Yes | Yes | Yes |
| Recursive `/tmp`, `/var/tmp`, `/dev/shm`, `/run/shm` sweep | No | Yes | Yes |
| Login/auth logs and binary databases, including rotations/gzip | No | Yes | Yes |
| Executable ownership inventory | No | Focused OS executable paths | Throughout `/usr` and OS library paths |
| Recursive general home and service-account home sweep | No | No | Yes |
| INFO finding lines | With `--verbose` | Shown | Shown |

```sh
sudo bash ./combotux.sh                       # Quick, quieter routine scan
sudo bash ./combotux.sh --level standard      # More evidence and inventory
sudo bash ./combotux.sh --level full          # Includes all home files
sudo bash ./combotux.sh --verbose             # Quick checks with INFO detail
bash ./combotux.sh -f hosts.txt --level 2
```

`--level` accepts `1`, `2`, `3`, `quick`, `standard`, or `full`. `--deep` is
retained as an alias for `--level 3`; if scope options are repeated, the last one
wins. Level 3 includes the previous broad `--deep` executable inventory.
`--verbose` (or `-v`) changes level-1 output, without enabling heavier checks.
HIGH, REVIEW, and GAP lines are always shown. Hidden INFO findings remain in
the counts and exit status; the summary tells you how many were hidden.

The banner identifies the selected scope. Checks omitted by that level are
intentional scope choices and do not count as coverage gaps. A successful quick
scan says nothing about files or logs it did not inspect. Levels describe
relative intensity, not a time limit: busy socket tables, large persistence
trees, slow package databases and remote storage can still make a scan slow.

## Scanning over SSH

Use the same script from a central jump host:

```sh
bash ./combotux.sh -h root@server.example.org
bash ./combotux.sh --host admin@server.example.org --sudo --days 14
bash ./combotux.sh -f hosts.txt
bash ./combotux.sh --fleet hosts.txt --sudo --level 2 --no-color > fleet-report.txt
```

`-h` selects a host; use `--help` for help. `--host` and `--fleet` are mutually
exclusive. `--sudo` is valid only in SSH mode and runs the target scanner through
`sudo -n`, requiring an already configured noninteractive sudo policy. Without
it, the scan runs as the SSH login user; use `root@host` or configure `User` in
SSH config when appropriate. Non-root remote scans report limited coverage.

`hosts.txt` contains one destination per line:

```text
# Production hosts
root@web01.example.org
root@db01.example.org
backup-alias
```

Blank lines and full-line comments are ignored, surrounding whitespace is
trimmed, and CRLF files and missing final newlines are accepted. Destinations may
be DNS names, IPv4 addresses, unbracketed IPv6 addresses, or simple SSH aliases,
optionally prefixed with `user@`. Hosts run sequentially in file order; duplicate
entries are scanned again. The entire list is validated before connecting.

SSH uses your existing configuration for identities, users, ports, and jump
hosts. Configure nonstandard ports with `Port` in `~/.ssh/config`; do not append
`:port` to a destination. Authentication is noninteractive, so set up SSH keys or
an agent first. Host keys must already be trusted in your known-hosts files.
Combotux does not disable host-key verification or automatically accept new keys.
It disables host-key/IP-entry updates, SSH control-master sockets, configured
LocalCommand execution, and optional forwarding on its direct SSH connection.
Older clients without UpdateHostKeys support omit that unsupported option.
Configured proxy/jump and authentication helpers can have their own side effects.
The connection timeout is 10 seconds, with server keepalives for dead connections;
there is no overall timeout for a running scan.

The controller streams its local script to Bash on each target through SSH stdin,
without installing a script or writing a temporary script file remotely. Only
scan settings (level, verbosity, `--days`, `--auth-limit`, and resolved color) are forwarded;
SSH targets never receive the fleet list. The controller may run on macOS or
Linux with Bash and OpenSSH; target hosts must meet the Linux requirements below.
SSH mode requires running a readable local script file.

Each host gets a labeled report, followed by a fleet summary that distinguishes
findings, incomplete scans, and SSH/remote-command failures. A failed host does
not stop subsequent scans. The overall exit status is 2 if any host fails or is
incomplete, otherwise 1 if any host reports findings, otherwise 0. A missing,
empty, or invalid fleet list returns 64. Remote scan completion uses distinct
transport statuses internally, so a failed sudo invocation cannot be confused
with the scanner's "findings present" status.

Color is enabled on terminals by default. Use `--no-color`, `--color always`, or
`NO_COLOR=1` to control it. Redirect stdout to save a report; traversal diagnostics
go to stderr. Paths and process names have control characters escaped as `?` to
prevent terminal escape injection. Command arguments beyond argv[0] are not
printed except absolute paths in temporary locations; reports may still contain
sensitive names and paths.

## Compatibility

The implementation targets Enterprise Linux 6–10 and Debian 10–13, with
best-effort detection of their derivatives. It uses Bash 3.2-compatible syntax,
procfs, GNU-compatible coreutils, find, awk, sed, and an existing RPM or dpkg
database. No Python, systemd, network connection, or additional agent is required
on the scanned machine. EL 6 has a release-file fallback and legacy startup
checks; systemd is inspected as files without requiring a running manager.

This is an initial implementation, not a certified distro support matrix. Local
validation uses offline fixtures on macOS with Bash 3.2 and Bash 5; actual
distribution smoke tests are still required before production rollout. Containers
can exercise userspace compatibility but cannot validate every kernel, init
system, filesystem, or procfs restriction.

Run the target scan with root privileges for broad visibility. Without root, the report marks
coverage incomplete. Missing package databases and observable traversal failures
also count as coverage gaps. All findings are still printed in an incomplete scan.

## Checks

| Area | Evidence reported |
| --- | --- |
| Process identity | Bracketed userspace names resembling kernel threads; hex names; comm/argv[0]/executable mismatches; daemon path, user and parent profiles |
| Process executable | Execution from temporary/device locations; hidden path components; deleted executables; memfd executables; recent executable timestamps |
| Interpreted processes | Absolute temporary-path arguments, labeled as possible data rather than assumed executable code |
| Network | TCP/UDP IPv4/IPv6 socket tables, inode-to-PID attribution, public peers, SYN-SENT/retransmits, and unusual owners of wildcard/loopback listeners |
| SSH processes | Tunnel, proxy and agent-forwarding options, with values redacted |
| SSH configuration | Client forwarding/proxy directives and server authentication, Match, root-login and gateway directives, including statically followed Include files |
| Staged files | Hidden paths, ELF magic, shebangs and any execute bit throughout temporary directories and local homes; unexpected SSH filenames and unpaired keys |
| Login/auth history | Recent wtmp/btmp/lastlog records and plain/gzip auth-log rotations; users, source peers, fingerprints, sessions and user/IP summaries |
| Systemd | System and user units, timers, drop-ins, enablement links, transient/generated units, generators, and standard per-user unit directories from local passwd homes |
| Unit provenance | RPM/dpkg ownership, recent timestamps, timer presence, suspicious link targets and configuration references |
| Other persistence | Cron and at spools, SysV init scripts, Upstart jobs, rc.local, inittab, shell startup files, SSH rc files and loader configuration |
| Persistence content | Temporary path references, simple download-to-shell pipelines, base64 decode usage and loader environment overrides |
| OS executable paths | Package-unowned regular files with any execute bit in `/usr/bin`, `/usr/sbin`, `/usr/libexec`, `/bin`, `/sbin`, `/usr/local/bin` and `/usr/local/sbin` |
| Full scan (level 3 / --deep) | Extends executable ownership scanning throughout `/usr`, `/lib` and `/lib64` as well as `/bin` and `/sbin`, deduplicating merged directory aliases |

Legitimate kernel threads are excluded using the `PF_KTHREAD` flag in procfs.
An empty command line alone is not treated as proof of a kernel thread. Processes
without an accessible executable are counted as coverage gaps unless positively
identified as kernel threads or zombies. The scanner's own PID and script path
are excluded from the applicable process/file checks.

Package queries account for Debian merged-/usr aliases. Query failures are kept
separate from explicit "not owned" responses. Locally installed programs and
administrator-created units are common; unowned files do not establish compromise.
Package ownership does **not** check file integrity, vendor provenance, or whether
an installed package is part of the base OS. Package-owned malware and modified
package-owned files require additional investigation. Per-file ownership queries
can make large or deep scans slow.

Recent-file checks default to seven days. They use birth time when available;
otherwise they use the newer of mtime and ctime and explicitly label the fallback.
**ctime is metadata change time, not creation time.** Timestamps are reported as
Unix seconds, may reflect package upgrades, and are not trusted evidence by
themselves. Symlink timestamp checks examine the target. An old binary updated
in place on a filesystem with birth time retains its old birth time.

Persistence content is scanned as text, with a 256 KiB limit per file; truncation
is reported as a coverage gap. No configuration is sourced and no discovered
executable is run. Masked systemd links to `/dev/null` are recognized. Timer
presence is reported without assuming the timer is enabled or active.

## Login and authentication history

Levels 2 and 3 inventory `/var/log/wtmp*`, `btmp*`, `lastlog*`, `secure*`, and
`auth.log*`, including numbered/date rotations and `.gz` files. The recent window
is controlled by `--days` (seven days by default). Reports show newest observations
first, with UTC timestamps, epoch seconds, users, recorded source IPs/hostnames,
SSH authentication methods and key fingerprints, PIDs, terminals, and source
file/line or lastlog UID. Fields absent from the source remain unknown; no DNS
lookups are performed.

```sh
sudo bash ./combotux.sh --level 2 --days 14 --auth-limit 500
bash ./combotux.sh --fleet hosts.txt --sudo --level 2 --days 3 --auth-limit 100
```

`--auth-limit` accepts 1–10000 and defaults to 200 displayed events and rows in
each summary. All parsed recent observations still contribute to totals and
correlation when display is capped. INFO findings are evidence for review, not
an automatic assessment that a successful or failed login was malicious.
Setting `--days` or `--auth-limit` does not enable auth history at level 1;
select level 2 or 3 for this section.

`AUTH_EVENT` includes recognized SSH successes, failures and invalid-user
attempts; PAM authentication failures and opened/closed sessions; sudo activity;
wtmp logins/logouts; btmp failures; and lastlog entries. SHA256 fingerprints and
modern/legacy MD5 formats are extracted when actually present. Command strings,
sudo command arguments, raw log messages, and public/private key contents are
not printed. Not every authentication message carries a fingerprint.

`AUTH_CORRELATION` groups literal user/source-peer observations, keeping SSH-log
success/failure, PAM failure, wtmp login, btmp failure and lastlog counts separate.
They are overlapping evidence sources, **not counts of distinct login attempts**.
Identical observations in different source files are suppressed as duplicate
evidence; repeated records within one file are retained. The source hostname is
shown on individual observations, which also helps with forwarded logs.

SSHD session messages can inherit a peer from a preceding accepted event with
the same logged hostname, PID and user within 24 hours; inherited peers are
labeled `PID-correlated`. This is a bounded heuristic, not a definitive session
identifier. PID reuse, missing rotations and longer sessions can prevent or
confuse correlation. `AUTH_KEY` summarizes fingerprint observations across users
and peers, listing up to ten of each plus counts. Shared automation keys can
legitimately appear under multiple users.

The parser recognizes common RFC3339/ISO timestamps, RFC3164 yearless syslog,
RFC5424 headers, and old/new `utmpdump` timestamps. Yearless records infer the
year from file mtime with rollover handling and use the target timezone offset
at that mtime. Inference is labeled in the report; copied/tampered mtimes,
timezone changes, and DST transitions can affect the window boundary and UTC
conversion. Other unrecognized timestamp forms on recognized events are gaps.
Unrelated/unrecognized message types are not a complete audit trail.

wtmp/btmp decoding uses an **existing `utmpdump`**, from util-linux or older
sysvinit tools. It runs only in dump mode and reads a stream, including gzip
input; it never uses reverse/write mode. Missing decoders or gzip, failed reads,
corrupt compressed input and absent source families produce coverage gaps.
Rotated binary files must match the target's native ABI; decoder/version limits
can truncate stored fields or omit damaged records.

Classic lastlog is a sparse, UID-indexed database, normally not rotated.
Uncompressed files are read one record per current local passwd UID using
seeks, without expanding holes or copying the database. Native Linux glibc
x86/x86_64 (292-byte) and AArch64 (296-byte) layouts are supported; other
architectures are explicitly reported as gaps. Deleted/NSS-only accounts are not
enumerated, and names reflect current UID assignments. Gzip lastlog rotations
are streamed once with a 64 MiB expanded-input bound; truncation/decompression
failures report incomplete coverage. Lastlog records show each account's latest
recorded login, not a history of all its sessions.

No decompressed log/database files are created. Authentication ordering uses a
stable merge sort in awk memory, with no external sort or disk-spill fallback.
Large inputs therefore require enough RAM; processing failures report a coverage
gap. Internal text streams use pipes rather than here-strings/documents that
older Bash versions can back with temporary files. This feature does not
query journald, lastlog2/wtmpdb SQLite backends, remote collectors or external
identity providers. Missing classic sources on newer/journal-only installations
are reported as coverage limitations, not evidence that no logins occurred.
Logs and login databases can be incomplete or altered on a compromised host.

## Staging and home file sweep

Every level sweeps discovered homes' `~/.ssh` directories. Level 2 adds recursive
`/tmp`, `/var/tmp`, `/dev/shm`, and `/run/shm` sweeps. Level 3 also recursively
sweeps `/home`, `/root`, and additional absolute homes in local `/etc/passwd`.
It checks files on disk regardless of whether a process is running from them.
Symlink aliases and homes already covered by an earlier directory are skipped.
Service-account placeholder homes `/`, `/proc`, `/sys`, `/dev`, and `/run` are
excluded, including paths inside procfs/sysfs. User homes provided only by NSS
outside `/home` or `/root` are not discovered.

`STAGING_FILE` reports one or more indicators for each matching regular file:

- A dotfile name or a hidden parent within the sweep directory.
- The first four bytes are ELF magic (`7f 45 4c 46`), even without execute bits.
- The file begins with `#!`, even without execute bits.
- Any owner, group, or other execute bit is set.

Hidden data alone is INFO. Code/execute indicators are REVIEW; ELF magic in a
temporary location, hidden path, or SSH directory raises priority to HIGH.
These are inspection cues, not a malware verdict. Normal home configuration,
caches, developer environments and temporary installer payloads can produce
many legitimate findings. Magic bytes alone do not validate a complete ELF file.

`SSH_NONSTANDARD_ENTRY` reviews entries inside `.ssh` directories encountered
by the sweep. The filename conventions are `authorized_keys*`, `known_hosts*`,
`config`, or matching `id_*` and `id_*.pub` files. Unpaired private/public keys,
arbitrary `.pub` files, dotfiles such as `.sd`/`.id_l`/`.id_r`, and subdirectories
are reported. Nested entries below unexpected subdirectories are reported too.
Other legitimate names such as `rc`, certificate files, and custom key names
require administrator review. Conventional names still undergo the same regular
file checks; they do not suppress ELF, shebang or execute-bit indicators.

Only four content bytes per regular file are read. File contents, key material,
and script bodies are never printed. Symlink targets are not opened for content;
hidden/SSH symlinks are reported separately as `STAGING_SYMLINK`. Directories,
devices, sockets and FIFOs are never opened as file payloads. Symlinked directory
entries are not followed, although an explicitly selected sweep root can itself
be a symlink. Unreadable headers, unavailable mode metadata and traversal errors
produce coverage gaps. The scanner's own script inode is excluded.

The level-3 recursive sweep can be expensive on large homes and service-account data
directories. It has no age/depth filter and crosses nested mounts. `--days` only
controls the existing recency checks; it does not exclude old staged files.
Directory enumeration, metadata, and content reads are live snapshots, so file
replacement races remain possible.

## Network and identity evidence

Combotux reads `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp` and, when present,
`/proc/net/udp6`. It matches socket inodes against `/proc/PID/fd` links. It does
not invoke `ss`, `netstat`, DNS lookups, packet capture, or active network probes.
Address decoding supports native little/big endian layouts and IPv4-mapped IPv6.
Shared sockets list each visible owning PID, without repeating duplicate file
descriptors within a PID.

- `NET_PUBLIC_PEER` reports established TCP connections with a public peer.
  SSH, interpreter, unowned executable and unusual-identity owners raise the
  priority to HIGH. Other owners produce REVIEW findings. This includes ordinary
  administration and application traffic.
- `NET_SYN_SENT` reports public-peer connection attempts and the snapshot's
  retransmit count, including zero. Retransmits can suggest repeated attempts;
  one snapshot does not establish a periodic beacon or prove firewall blocking.
- `NET_SUSPICIOUS_LISTENER` reports wildcard/loopback TCP listeners or UDP bound
  sockets owned by unowned executables, SSH, interpreters, suspicious paths, or
  processes that deviate from their identity profile.
- `NET_UDP_PUBLIC` reports UDP sockets with a public remote endpoint, without
  implying TCP-style establishment.

Procfs does not reliably establish which side initiated an established TCP
connection. These findings say **possibly outbound, direction unconfirmed**;
inbound client connections also appear. Remote forwarding listeners on another
machine cannot be observed from the local socket table. SSH process flags can
still reveal the local request to establish a reverse tunnel.

Public-address classification conservatively excludes common private, loopback,
link-local, shared-address, documentation, benchmarking, multicast and reserved
ranges. It is an address heuristic, not a routing lookup or a complete IANA
special-purpose registry. Private-peer traffic is not exhaustively assessed.
Only the current network namespace is inspected. Missing tables, malformed
records, inaccessible fd directories, failed ownership queries and selected
sockets without an attributable PID produce coverage gaps. Unattributed listeners
are reported separately; unknown ownership is never treated as proven unowned.

`PROC_NAME_MISMATCH` compares comm and argv[0] with the executable basename,
allowing Linux comm truncation and verified executable aliases in standard paths.
Process-title changes, interpreter scripts and nonstandard aliases can still
produce legitimate findings. `PROC_DAEMON_IDENTITY` uses this initial baseline:

| Claimed daemon | Expected executable paths | Expected user | Expected parent |
| --- | --- | --- | --- |
| systemd-logind | `/usr/lib/systemd/systemd-logind`, `/lib/systemd/systemd-logind` | UID 0 | PID 1 |
| auditd | `/usr/sbin/auditd`, `/sbin/auditd` | UID 0 | PID 1 |
| rsyslogd | `/usr/sbin/rsyslogd`, `/sbin/rsyslogd` | UID 0 | PID 1 |
| redis-server | `/usr/bin/redis-server`, `/usr/sbin/redis-server` | redis | PID 1 |
| dbus-daemon | `/usr/bin/dbus-daemon`, `/bin/dbus-daemon` | Any (system/session variants) | Any |

Path deviations are HIGH; user/parent deviations are REVIEW. Different service
users, privilege dropping, alternate supervisors, containers, and legitimate
daemon children can deviate from this baseline. User names come from local
`/etc/passwd`; external NSS accounts are not resolved. A forked package-owned
Redis process can be reviewed because of its unexpected parent even when its
executable and display name match.

## SSH inspection

`SSH_PROCESS_FLAGS` recognizes `-D`, `-R`, `-L`, `-w`, `-N`, non-default `-F`,
`ProxyCommand` and forwarding directives supplied through `-o`. It also reports
`-A`/agent-forwarding configuration. Clustered and attached options, and options
after the destination, are recognized. Parsing stops at the remote command.
The finding prints option names only, without destinations, command strings,
configuration-file values or a complete argument list.

Client configuration inspection covers local passwd homes' `~/.ssh/config` and
`/etc/ssh/ssh_config*`. It reports RemoteForward, DynamicForward, LocalForward,
ProxyCommand, LocalCommand and ForwardAgent. Server inspection covers
`/etc/ssh/sshd_config*` and reports AuthorizedKeysFile, AuthorizedKeysCommand,
Match, PermitRootLogin and GatewayPorts. Includes outside these directories are
followed too. Reports identify file/line and directive; command values are
redacted. Recognized PermitRootLogin and GatewayPorts enum values are shown.

Include parsing handles relative paths, multiple operands, quotes, globs and
ordinary per-user `~/` paths. It detects cycles and limits recursion to 16 files
per chain. Unresolved environment/percent tokens, named-user tilde expansion,
unsupported continuations and truncation are recorded as coverage gaps. Include
globs with no matches are valid. Matching configuration backups and drop-in
directories are inventoried even if not active.

These are **textual directives present**, not an evaluation of effective SSH
policy or evidence that a setting changed. Compare with a trusted baseline and
the surrounding Host/Match context. The scanner never invokes ssh/sshd to
evaluate discovered configuration, never executes Match/ProxyCommand/LocalCommand
content, and does not inspect private keys or authorized-key contents. Alternate
configuration paths selected by running ssh/sshd processes require manual review.

## Reading the report

- **HIGH**: prioritize investigation, such as a bracketed userspace process or an
  executable running from `/dev/shm`.
- **REVIEW**: unusual evidence with frequent legitimate explanations.
- **INFO**: context, including recent executables, timers, and local installations.
- **GAP**: a check could not cover part of the host.

The report ends with counts of findings, inspected objects, and coverage gaps.
Rules have stable identifiers such as `PROC_KERNEL_DISGUISE`, `UNIT_UNOWNED`, and
`BIN_UNOWNED` so future checks can be added without making the report ambiguous.

| Exit status | Meaning |
| --- | --- |
| 0 | Selected scan scope completed without findings or recorded gaps |
| 1 | Findings present, with no recorded gaps |
| 2 | Scan incomplete, interrupted, or prerequisites unavailable; takes precedence over findings |
| 64 | Invalid command-line arguments |

An INFO finding also produces status 1. A clean host can have many findings.
This includes INFO findings hidden by the level-1 output policy.
An exit status of 0 does not establish that a host is clean.

## Scope and limitations

This tool is a heuristic starting point, not a rootkit detector or forensic
acquisition system. A compromised kernel, utilities, package database, procfs, or
mount namespace can conceal evidence. Processes and files can change during the
scan. Containers only expose their visible namespaces. Custom systemd unit
search paths, NSS-only homes, custom XDG directories, runtime per-user unit
directories, arbitrary interpreted/relative script arguments, and non-executable
shared libraries are not exhaustively covered. Executable scanning checks regular
files, rather than following arbitrary symlinks throughout the filesystem.
Configuration pattern checks are intentionally simple and can miss obfuscation,
multiline constructions, and other persistence mechanisms.
Network/process snapshots are not atomic; PID reuse and short-lived sockets can
affect attribution. Socket ownership does not establish which process originally
created an inherited or passed file descriptor.

The read-only contract at the start of this README applies to all current checks,
including SSH/fleet mode. Ordinary filesystem metadata, SSH/sudo login records,
audit records, and helper/library bookkeeping remain possible. For high-assurance
investigations, corroborate with trusted tooling or offline evidence rather than
assuming a live scan leaves the system byte-for-byte unchanged.

## Development

The distributed tool is just `combotux.sh`. Tests use Python's standard library
and isolated fixtures; they do not scan host persistence directories or connect
to real SSH hosts. SSH tests capture the script payload, execute its wrapper
locally with a harmless version request, and simulate scan and transport statuses.

```sh
bash -n combotux.sh
python3 -m unittest discover -s tests -v
COMBOTUX_TEST_BASH=/bin/bash python3 -m unittest discover -s tests -v
```

Add new checks as functions, emit evidence using `finding LEVEL RULE_ID message`,
and record visibility failures with `gap message`. Keep host-controlled strings
as data, use NUL-delimited paths, and avoid features absent from older Bash and
GNU tools. Add a fixture that verifies both a suspicious case and its legitimate
counterpart when applicable.
Keep the read-only default: do not introduce filesystem writes, persistent scan
artifacts, disk-backed temporary processing, or remediation without an explicit
request and a separately documented mode. Existing fixture checks compare file
contents, modes, mtimes, directory entries and a dedicated temporary directory.

Technical references:
[systemd unit load paths](https://www.freedesktop.org/software/systemd/man/247/systemd.unit.html),
[GNU file timestamps](https://www.gnu.org/software/coreutils/manual/html_node/File-timestamps.html),
[Linux proc_pid_exe](https://man7.org/linux/man-pages/man5/proc_pid_exe.5.html),
[kernel proc TCP format](https://docs.kernel.org/5.19/networking/proc_net_tcp.html),
[SSH options](https://man.openbsd.org/ssh.1),
[SSH client configuration](https://man.openbsd.org/ssh_config.5), and
[SSH server configuration](https://man.openbsd.org/sshd_config.5),
[utmpdump](https://manpages.debian.org/unstable/util-linux/utmpdump.1.en.html), and
[classic lastlog](https://www.man7.org/linux/man-pages/man8/lastlog.8.html).

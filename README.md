# Combotux

Combotux is a single-file, read-only Linux compromise triage script inspired by
tools such as ComboFix. It gives experienced administrators evidence to review.
It does not kill processes, delete files, disable services, install packages,
or perform automatic cleanup. It scans the local machine by default and can
optionally scan specified hosts over SSH.

```sh
sudo bash ./combotux.sh
sudo bash ./combotux.sh --days 14 --deep
bash ./combotux.sh --help
```

## Scanning over SSH

Use the same script from a central jump host:

```sh
bash ./combotux.sh -h root@server.example.org
bash ./combotux.sh --host admin@server.example.org --sudo --days 14
bash ./combotux.sh -f hosts.txt
bash ./combotux.sh --fleet hosts.txt --sudo --deep --no-color > fleet-report.txt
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
The connection timeout is 10 seconds, with server keepalives for dead connections;
there is no overall timeout for a running scan.

The controller streams its local script to Bash on each target through SSH stdin,
without installing a script or writing a temporary script file remotely. Only
scan settings (`--days`, `--deep`, and the resolved color setting) are forwarded;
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
| Process identity | Bracketed userspace names resembling kernel threads; hex names of at least 12 characters in comm, argv[0], or executable basename |
| Process executable | Execution from temporary/device locations; hidden path components; deleted executables; memfd executables; recent executable timestamps |
| Interpreted processes | Absolute temporary-path arguments, labeled as possible data rather than assumed executable code |
| Systemd | System and user units, timers, drop-ins, enablement links, transient/generated units, generators, and standard per-user unit directories from local passwd homes |
| Unit provenance | RPM/dpkg ownership, recent timestamps, timer presence, suspicious link targets and configuration references |
| Other persistence | Cron and at spools, SysV init scripts, Upstart jobs, rc.local, inittab, shell startup files, SSH rc files and loader configuration |
| Persistence content | Temporary path references, simple download-to-shell pipelines, base64 decode usage and loader environment overrides |
| OS executable paths | Package-unowned regular files with any execute bit in `/usr/bin`, `/usr/sbin`, `/usr/libexec`, `/bin`, `/sbin`, `/usr/local/bin` and `/usr/local/sbin` |
| Deep scan | Extends executable ownership scanning throughout `/usr`, `/lib` and `/lib64` as well as `/bin` and `/sbin`, deduplicating merged directory aliases |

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
| 0 | Scan completed without findings or recorded gaps |
| 1 | Findings present, with no recorded gaps |
| 2 | Scan incomplete, interrupted, or prerequisites unavailable; takes precedence over findings |
| 64 | Invalid command-line arguments |

An INFO finding also produces status 1. A clean host can have many findings.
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

"Read-only" means Combotux issues inspection commands and does not intentionally
change configuration or remediate the host. Reads may update access times and
produce audit records. For high-assurance investigations, corroborate with logs,
trusted package manifests, trusted tooling, or offline evidence.
SSH mode also produces ordinary SSH and optional sudo login/audit records.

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

Technical references:
[systemd unit load paths](https://www.freedesktop.org/software/systemd/man/247/systemd.unit.html),
[GNU file timestamps](https://www.gnu.org/software/coreutils/manual/html_node/File-timestamps.html),
and [Linux proc_pid_exe](https://man7.org/linux/man-pages/man5/proc_pid_exe.5.html).

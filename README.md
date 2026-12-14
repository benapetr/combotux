# Combotux

Combotux is a single-file, read-only Linux compromise triage script inspired by
tools such as ComboFix. It gives experienced administrators evidence to review.
It does not kill processes, delete files, disable services, install packages,
contact external services, or perform automatic cleanup.

```sh
sudo bash ./combotux.sh
sudo bash ./combotux.sh --days 14 --deep
bash ./combotux.sh --help
```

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

Run with root privileges for broad visibility. Without root, the report marks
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

## Development

The distributed tool is just `combotux.sh`. Tests use Python's standard library
and isolated fixtures; they do not scan host persistence directories.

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

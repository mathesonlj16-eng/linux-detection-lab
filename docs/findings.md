# Findings: what was caught, what was missed, and why

Run of 2026-12-19, auditd plus the eBPF sensor. Numbers come from `results/results.json`.

## Headline

| | |
|---|---|
| Techniques | 44 across 12 ATT&CK v20 tactics |
| Caught / partial / hunting-only / missed | 38 / 2 / 1 / 3 |
| Tests that raised an alert | 59 of 65 (+2 caught under another technique) |
| ...from auditd + Sigma alone | 56 of 65 |
| ...only the eBPF sensor could see | 3 |
| Evasion variants detected | 9 of 11 |
| Alert-level false positives on the benign baseline | 0 (4 low-severity hunting hits) |
| Intrusion chain | 14 alert-level rules fired, covering all 6 stages |
| Telemetry | 20,430 audit records in 4,691 events, plus 15 eBPF events, about 3 minutes per run |

## Command-line rules alone would have caught about half

34 of the 64 rules look only at process creation (program name and command
line). On their own they detect **34 of 65** tests. Rules on file and kernel
telemetry (audit watches on credential and persistence paths, the chmod mode,
explicit timestamps, connect() calls, PAM and CONFIG_CHANGE records, the audit
daemon's own shutdown record) detect 22 tests that no command-line rule caught,
taking auditd's total to 56. The eBPF sensor adds 3 more (below), for 59.

| Variant | Command-line rule | File/kernel rule |
|---|---|---|
| Read /etc/shadow with shell builtins | no process names the file | **caught**: shadow read by unexpected process |
| Read /etc/shadow from inside Python | same | **caught** |
| Write an /etc/cron.d entry from Python | no `crontab`, no `echo` | **caught**: cron configuration written |
| Remove one audit watch instead of all rules | caught | **caught**: kernel CONFIG_CHANGE remove_rule |
| Miner renamed `kthreadd` in a hidden /tmp folder | name rule misses | **caught**: pool-port connection, plus "system name running from /tmp" |
| Guess 8 SSH passwords | only `sshpass` (low) | **caught**: 8 failed PAM logins for one account in a minute |

Lesson: put detections on the thing being protected (the file, the setting, the
kernel or PAM event), not on the tool an attacker happened to use.

## auditd's blind spots, and the eBPF sensor that closed them

With auditd alone, three attacks left no usable trace:

| Test | Why auditd misses it | eBPF hook that catches it |
|---|---|---|
| T1070.003 `history -c` | A shell builtin: no process, no file change, no syscall. | uprobe on bash's `clear_history` function |
| T1574.006 `LD_PRELOAD=/tmp/x.so ls` | auditd never records environment variables; only the system-wide `/etc/ld.so.preload` file is caught. | execve tracepoint that scans the new program's environment |
| T1003.007 Python script reading `/proc/<pid>/mem` | Harmless script name, nothing on the command line mentions /proc, and procfs cannot take an audit watch. | openat tracepoint for `/proc/<pid>/mem` (plus process_vm_readv) |

The sensor is a short bpftrace script (`config/ebpf/lab_sensor.bt`, built by
`lab/ebpf_sensor.py`). Each event carries `task->sessionid`, the same audit
session id auditd records, so eBPF hits are attributed to tests exactly like
audit hits. All three blind spots now raise alerts, which took the lab from 56
to 59 of 65 tests. Falco's package servers were not reachable from the build
machine, so the sensor is hand-written; it uses the same kernel hooks Falco and
Tetragon are built on.

Two engineering limits worth knowing: the eBPF verifier rejects a program that
checks more than about 16 environment slots, so the scan is split across four
execve probes (64 variables in all); and kprobes were not available in this VM,
so everything uses tracepoints and uprobes.

The first CI run on GitHub's hosted runners (kernel 7.0) missed two of the three
eBPF-only detections. A short probe self-test showed why: the per-syscall
tracepoints (`syscalls:sys_enter_openat` and friends) fired for the runner's own
daemons but skipped almost every event from the job's processes, so `dd` and
`python3` opening `/proc/<pid>/mem` were never seen. The raw
`sys_enter` tracepoint saw every one of them. The sensor now hooks the raw
tracepoint and reads the syscall number and argument registers itself (x86-64
only), and the GitHub run catches the same 59 of 65 as the local one. Side
benefit: the sensor now attaches in about a second instead of 90.

## Still missed

| Test | Why | Could it be fixed? |
|---|---|---|
| T1082, T1033, T1049 single discovery commands (`uname`, `w`, `ss`) | Deliberate. Admins run these all day; a rule on any one is noise. | Covered only as part of a burst (below). |

The **discovery burst** correlation (4+ distinct discovery tools in one session
within 2 minutes) never fires on a single Atomic test, because each runs only one
to three tools. It fires on the intrusion chain, which is the case it is for, and
on the benign baseline, because an admin's health check looks exactly like
reconnaissance. It stays at low severity as a hunting signal.

## Partial or caught under another technique

- **T1105 Ingress Tool Transfer**: the curl download into /tmp alerted. The
  Python `urllib` variant has no curl process; only a low "interpreter opened a
  network connection" hit maps to T1105. Running the download alerted under T1059.004.
- **T1095 reverse shells**: bash `/dev/tcp` and mkfifo + netcat both raised
  high alerts. The Python socket version was caught by the pty.spawn rule, which
  maps to T1059.006, not T1095.
- **T1140 base64 decode**: alone it is low severity because admins decode config
  values (the baseline does). The high-severity "decoded straight into a shell"
  correlation caught the dangerous form in the T1059.004 obfuscated-script test.

## Lessons from building it

- **A sensor that works on one kernel can go quiet on another.** The eBPF
  sensor passed every local test, then silently missed events on GitHub's
  runners. The CI run caught it, which is the point of running the lab
  somewhere other than the machine it was built on.

- **Check that the attack actually ran.** The first kernel module test printed
  `insmod: not found` and exited 0 because the Atomic ends with `exit 0`. It
  showed as "missed" when nothing had happened. After installing kmod it ran
  and was caught by two rules.
- **Program name and command name can differ.** `pkill` runs as the `pgrep`
  binary, so a rule on `Image|endswith: /pkill` never matched. The rule now also
  matches the command line.
- **"Success" is not always success.** netcat connects non-blocking, so the
  kernel reports EINPROGRESS (exit -115), not success. A rule that required a
  successful connect missed every netcat reverse shell. The normalizer now
  reports these as `in_progress`.
- **SSH remote commands do not log in the way you expect.** `ssh host cmd`
  produced USER_START (session opened) but no successful USER_LOGIN record, and
  the remote side ran in a brand-new audit session.
- **Killing the sensor still leaves a trace.** After `pkill auditd`, the audit
  daemon's own DAEMON_END record names the sender's login uid, and the pkill
  command's own exec record was written before the signal landed. An early version of the runner restarted auditd before the old
  one had exited, and everything after that test was lost. That is the risk an
  attacker relies on.

## Found by the intrusion chain, then fixed

The first chain run searched for keys with `find /home /root -name 'id_*'`. The
key search rule matched only literal names like `id_rsa`, so the wildcard form
slipped past it while the atomic test (`-name id_rsa`) passed. The rule now also
matches `-name` patterns starting with `id_` or `*.pem/*.key/*.ppk`, and the
chain's key search alerts at T+0.02 s. Single-test coverage overstates real coverage.

## Tuning log

| Run | Change | Effect |
|---|---|---|
| 1 | Port sweep correlation grouped by Session + ProcessId | Never fired: the bash `/dev/tcp` loop forks a new PID per port. |
| 2 | Group by Session + Image | Fires on the sweep. |
| 1 | "Shell spawned by a non-shell program" | Fired on the baseline: GNU tar runs its compressor via `/bin/sh -c gzip`. One alert-level false positive. |
| 2 | Filter tar's compressor helper | Baseline alert-level false positives 1 → 0; no detection lost. |
| 3 | Key search rule also matches `id_*` globs | Intrusion chain gap closed. |
| 3 | pkill rule matches the command line, not only the binary | Kill-auditd test caught by two rules instead of one. |
| 3 | netcat connections reported as `in_progress` | mkfifo + netcat reverse shell caught by the network rule. |
| 3 | SSH session rule uses USER_START | Lateral movement login now visible for hunting. |
| 3 | Runner waits for the killed auditd to exit before restarting it | No more lost telemetry after the audit-daemon test. |
| 4 | eBPF sensor added for the three blind spots | 56 → 59 of 65 tests alert. |
| 4 | LD_PRELOAD rule split: libraries outside system folders are high, system-folder preloads are low | The first version raised a high alert on the baseline: this machine's own tar and curl wrappers preload sandbox libraries from /usr/local/lib. Alert-level false positives back to 0. |

## Limits of this lab

- Network tests use loopback listeners. In production the network rules would
  also need allow-lists for internal destinations.
- Watches cover root's home and system paths. Per-user paths (every user's
  `~/.ssh`, shell startup files) need a watch per home directory.
- Syscalls on a file descriptor (`futimens`, `fchmod`) carry no path in the audit
  record; the normalizer still emits the event, but the target file is unknown.
- The runner's own audit policy reloads fire "audit rules removed" outside any
  test. In production, planned reloads by configuration management need the
  same allow-listing.
- One run on one host. Results repeat exactly between runs, but say nothing
  about scale or performance.

- The eBPF history hook covers bash only. zsh, dash and other shells would each
  need their own uprobe.

## Next steps

1. Run Falco or Tetragon with their stock rules on a machine that can reach
   their package servers, and compare them with the hand-written sensor.
2. Ship the normalized events to Elastic or Splunk and convert the same Sigma
   rules with those backends, to show the rules are portable.
3. Run SSH lateral movement between two lab VMs instead of loopback, so the
   source and target hosts produce separate logs to correlate.
4. Add container escape techniques (T1611) in a nested container.

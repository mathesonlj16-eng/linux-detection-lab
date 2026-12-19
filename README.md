# Linux Detection Lab: Atomic Red Team vs auditd, eBPF and Sigma

[![detection-ci](https://github.com/mathesonlj16-eng/linux-detection-lab/actions/workflows/detection-ci.yml/badge.svg)](https://github.com/mathesonlj16-eng/linux-detection-lab/actions/workflows/detection-ci.yml)

A reproducible purple-team lab. It runs real attack simulations on a Linux host,
records them with the kernel audit system and an eBPF sensor, detects them with
Sigma rules, and
measures which MITRE ATT&CK techniques are caught, partly caught, or missed, and
why.

**Latest run (2026-12-19, ATT&CK v20.1):** 44 techniques across 12 tactics,
65 tests (Atomic Red Team plus lab-written tests in the same format, 11 of them
evasion variants), 64 Sigma rules. 38 techniques caught, 2 partial, 1
hunting-only, 3 missed; 59 of 65 tests raised an alert (56 from auditd alone,
3 more only the eBPF sensor could see); 0 alert-level false positives on a
benign admin/developer baseline.
Full results: [`results/coverage.md`](results/coverage.md), heatmap
[`results/coverage.png`](results/coverage.png), interactive report
[`results/report.html`](results/report.html), ATT&CK Navigator layer
[`results/navigator_layer.json`](results/navigator_layer.json).

![coverage](results/coverage.png)

## How it works

```
 Atomic Red Team tests ──► each test runs in its own kernel audit session (ses=N)
        │
        ▼
 auditd (45 rules: execve, file watches, chmod/xattr/utimensat, connect, modules)
 + loopback sshd for the SSH tests (logins get their own audit session)
 + eBPF sensor (bpftrace): env vars at exec, /proc/<pid>/mem reads, bash history -c
        │  /var/log/audit/audit.log
        ▼
 lab/normalize.py + lab/ebpf_sensor.py ──► SQLite tables
        │   process_creation · file_event · network_connection · auditd · ebpf_event
        ▼
 rules/sigma/*.yml ── pySigma SQLite backend ──► SQL (incl. correlation rules)
        │
        ▼
 lab/report.py ── score per test & technique ──► coverage.md, report.html,
                                                 navigator_layer.json, coverage.png
```

Things that make it more than a rule dump:

- **Real kernel telemetry.** auditd runs in the lab VM itself, not a replay of
  sample logs. The normalizer rebuilds auditd's multi-record events (SYSCALL +
  EXECVE + CWD + PATH + SOCKADDR), decodes hex fields, resolves relative paths,
  works out the file operation from open() flags, the new mode from chmod(),
  whether utimensat() set explicit times, and the IP/port from the raw sockaddr.
- **Ground truth from audit sessions, not timestamps.** The runner writes to
  `/proc/self/loginuid` before each test, so the kernel gives the test a fresh
  audit session id that every child process inherits. Every detection is tied
  to the exact test that caused it. Two cases need more: an SSH login a test
  makes gets a new session (linked back by when it first appears), and failed
  logins happen before any session exists (attributed by the test's time
  window, which is safe because tests run one at a time while the runner idles).
- **Correlation rules.** A port sweep (25+ ports from one program in a minute),
  SSH password guessing (5+ failed logins per account and address), a burst of
  discovery commands, and "base64 decoded straight into a shell" (temporal
  correlation of two harmless-looking processes) run as Sigma correlation rules
  compiled to SQL.
- **Real attacker tradecraft, safely.** SSH lateral movement with a stolen key,
  password guessing, three styles of reverse shell, reading another process's
  memory through /proc, a cryptominer beacon, killing the audit daemon, and
  loading a kernel module, all against loopback-only listeners and throwaway
  accounts.
- **Evasion variants.** Several techniques are also run a second way (reading
  /etc/shadow with shell builtins or from Python, writing a cron file from
  Python, removing one audit watch instead of all rules) to show where a rule
  keyed on a program name breaks.
- **False-positive measurement.** A benign baseline of ordinary admin and
  developer work (git, tar backups, `cp -p`, decoding a config secret, health
  checks) runs in its own session; anything firing there is a false positive.
- **An end-to-end intrusion chain** (recon → credential theft → tool download →
  cron persistence → staging → exfiltration → covering tracks) in one session,
  reported as a detection timeline.
- **A second sensor where auditd is blind.** auditd cannot see environment
  variables, reads of another process's memory through /proc, or shell
  builtins. A small eBPF sensor written in bpftrace hooks exactly those (execve,
  openat and process_vm_readv on the raw syscall-entry tracepoint, and a uprobe
  on bash's `clear_history`) and tags each event with the kernel audit session, so both
  sensors are scored the same way. It closed all three blind spots. Falco's
  package servers were not reachable from the build machine, which is why the
  sensor is hand-written; the hooks are the same ones Falco and Tetragon use.
- **Current ATT&CK.** Mapped to ATT&CK v20.1, including the split of Defense
  Evasion into Stealth and Defense Impairment (T1070.002 → T1685.006,
  T1562.012 → T1685.004), validated against the pinned ATT&CK STIX data.

## Run it

Use a **disposable** Ubuntu 24.04 VM or container with kernel auditing and eBPF
(a Docker container usually cannot load audit rules; a VM, or Firecracker/LXD
with audit and BPF access, works). The kernel needs BTF for the eBPF sensor;
`--no-ebpf` runs with auditd only. The simulations really do add users, cron and at jobs, a
setuid file and an `/etc/ld.so.preload` entry, kill and restart auditd, and run a
loopback sshd, then clean up and restore a snapshot of `/etc` and root's
dotfiles.

```bash
sudo ./setup.sh                          # auditd, Python deps, pinned Atomic Red Team + ATT&CK data
sudo .venv/bin/python lab/run_lab.py     # ~3 minutes; writes results/
sudo .venv/bin/python lab/run_lab.py --only T1003.008-cat-shadow,T1046-devtcp-scan
.venv/bin/python lab/run_lab.py --rescore  # re-run rules against the last capture (rule development loop)
.venv/bin/python -I lab/check_rules.py   # pySigma validators, offline ATT&CK data
```

`--rescore` is the detection-engineering loop: edit a rule, re-score against the
saved `results/events.db` in seconds, no need to re-run the attacks.

## Continuous testing (detection-as-code)

`.github/workflows/detection-ci.yml` runs on every push and pull request:

1. **rules**: validates every Sigma rule with pySigma (including ATT&CK v20
   tags), re-scores the rules against the telemetry saved in `results/`, and
   runs the coverage gate. Takes seconds; no attacks run.
2. **live-lab**: boots a fresh GitHub VM, runs `setup.sh`, then all 65 attack
   simulations with auditd and the eBPF sensor, and runs the gate on the fresh
   results. The reports are kept as a build artifact. On GitHub's runners it
   catches the same 59 of 65 as the local run.

The gate (`lab/coverage_gate.py`) fails the build if any test listed in
`ci/coverage-baseline.json` no longer raises an alert, or if the benign baseline
starts raising alerts. Deleting the shred rule, for example, fails it with
`T1070.004-shred: missed`. After a deliberate improvement, record the new
baseline with `python lab/coverage_gate.py --write-baseline`.

## Layout

| Path | What it is |
|---|---|
| `config/audit/lab.rules` | auditd policy (execve, credential/persistence watches, chmod/xattr/utimensat, connect) |
| `config/sshd_lab.conf` | loopback-only sshd for the lateral movement and password guessing tests |
| `simulations/plan.yaml` | which Atomic Red Team tests run, with argument overrides and variants |
| `simulations/custom/` | lab tests in Atomic Red Team format, for things that need localhost-only targets |
| `simulations/payloads/` | small lab payloads (a /proc memory scanner) |
| `simulations/baseline.sh` | benign workload for false-positive measurement |
| `simulations/intrusion_chain.sh` | end-to-end intrusion in one session |
| `rules/sigma/` | 64 Sigma rules (34 process, 13 file, 8 audit-record, 5 network, 4 eBPF), by tactic |
| `lab/normalize.py` | auditd → Sigma-style SQLite tables |
| `lab/ebpf_sensor.py` | builds, runs and parses the bpftrace sensor (`config/ebpf/lab_sensor.bt`) |
| `lab/detect.py` | Sigma → SQL (pySigma SQLite backend) → matches |
| `lab/run_lab.py` | orchestration: snapshot, sessions, simulations, restore, scoring |
| `lab/report.py` | scoring and report writers |
| `lab/coverage_gate.py`, `ci/coverage-baseline.json` | coverage regression gate used by CI |
| `.github/workflows/detection-ci.yml` | rule validation, re-scoring and a live attack run on every change |
| `docs/findings.md` | what was missed and why, and what tuning changed |
| `WRITEUP.md` | project summary, resume bullets, LinkedIn draft |

## Scoring

Per test: **Detected** (an alert-level rule, medium or above, mapped to the
test's technique fired), **Detected (other technique)**, **Hunting only** (only
low/informational rules fired), **Missed**. Per technique: **Caught** (all tests
detected), **Partial**, **Hunting only**, **Missed**. The Navigator layer score
is the percentage of a technique's tests that raised an alert.

## Credits and licences

Simulations come from [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
(MIT, Red Canary), pinned to commit `a0e3f9bc69`. Technique data from
[MITRE ATT&CK](https://attack.mitre.org/) v20.1 (© The MITRE Corporation, used
under the ATT&CK terms of use). Rules are written for this lab in the
[Sigma](https://github.com/SigmaHQ/sigma-specification) format and compiled with
[pySigma](https://github.com/SigmaHQ/pySigma) and its SQLite backend.

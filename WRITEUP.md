# Linux Detection Lab: write-up

## One-paragraph summary

I built a reproducible detection engineering lab that attacks a Linux host and
measures what my detections catch. It runs 65 attack simulations (Atomic Red
Team plus tests I wrote in the same format) covering 44 MITRE ATT&CK v20
techniques across 12 tactics, including SSH lateral movement, password guessing,
reverse shells, process memory scraping, a cryptominer beacon and killing the
audit daemon. Two sensors record everything: the kernel audit system (auditd)
and an eBPF sensor I wrote in bpftrace for what auditd cannot see. A Python
normalizer rebuilds the raw records into Sigma-style tables, and 64 Sigma rules
I wrote, including correlation rules, are compiled to SQL with pySigma.
Each simulation runs in its own kernel audit session, so every alert is tied to
the attack that caused it. Result: 59 of 65 tests raised an alert (56 from
auditd alone, 3 that only eBPF could see), 38 of 44 techniques were fully
caught, and a benign admin baseline raised no alerts. The only remaining misses
are single discovery commands, left alone on purpose.

## What I'd point an interviewer at

1. **Telemetry beats tool names.** Command-line rules alone caught 34 of 65
   tests. Rules on file, kernel and PAM telemetry caught 22 more. Reading
   /etc/shadow from Python, writing a cron file from Python, or running a miner
   renamed `kthreadd` slips past every command-line rule and is still caught.
2. **Knowing a sensor's limits, then closing them.** `history -c` (a shell
   builtin), `LD_PRELOAD` set inline (auditd never records environment
   variables) and a Python script reading /proc/<pid>/mem (procfs cannot be
   watched) are invisible to auditd. I wrote an eBPF sensor with a uprobe on
   bash and raw syscall-entry hooks that catches all three, tagged with the same
   audit session id so both sensors are scored the same way. Its first version
   raised a false alarm on the platform's own legitimate preloads, which I tuned out.
3. **Verifying the attack ran.** One test printed `insmod: not found` and exited
   0, so it looked like a detection miss when nothing had happened.
4. **Engineering details that broke real rules.** `pkill` runs as the `pgrep`
   binary; netcat's non-blocking connect is reported as "in progress", not
   success; SSH remote commands open a new audit session; failed logins happen
   before any session exists. Each one silently broke a rule until I found it.
5. **Single tests overstate coverage.** An end-to-end intrusion used
   `find -name 'id_*'` and slipped past a key-search rule that the atomic test
   had passed. I fixed it, and documented the change in a tuning log.
6. **Detection-as-code.** A GitHub workflow validates every rule, re-scores
   the rules against saved telemetry and replays all 65 attacks on a fresh VM on
   every change; a coverage gate fails the build if a detection regresses.
7. **Current framework.** Mapped to ATT&CK v20.1, which split Defense Evasion
   into Stealth and Defense Impairment, validated against the pinned STIX data.

## Resume bullets (pick two or three)

- Built a Linux detection engineering lab that runs 65 attack simulations across
  44 MITRE ATT&CK techniques (including SSH lateral movement, brute force and
  reverse shells) and scores 64 custom Sigma rules against auditd and eBPF
  telemetry; 59 of 65 attacks alerted with zero alert-level false positives on a
  benign baseline.
- Wrote an eBPF sensor in bpftrace (raw syscall tracepoint and a bash uprobe) that
  closed all three of auditd's blind spots in the lab: inline LD_PRELOAD, /proc
  memory scraping and in-memory history clearing.
- Wrote a Python normalizer that rebuilds multi-record Linux audit events into
  Sigma process, file, network and audit tables, and tied every alert to its
  attack using per-simulation kernel audit sessions.
- Showed that command-line rules alone caught 34 of 65 attacks while file,
  kernel and PAM telemetry raised coverage to 56, and documented each remaining
  gap with its root cause.
- Set up detection-as-code CI in GitHub Actions: every rule change is validated,
  re-scored and tested against live attacks on a fresh VM, with a gate that
  fails the build when coverage regresses. The first GitHub run exposed a kernel
  difference that silenced two eBPF detections; I traced it with a probe
  self-test and moved the sensor to the raw syscall tracepoint.
- Wrote Sigma correlation rules (SSH password guessing, port sweep,
  decode-then-execute, discovery burst) compiled to SQL with pySigma, and
  produced an ATT&CK Navigator coverage layer.

## Skills it demonstrates

Detection engineering, Sigma (detection and correlation rules), Linux auditd and
PAM auditing, eBPF (bpftrace tracepoints and uprobes), MITRE ATT&CK v20 mapping and Navigator layers, Atomic Red Team /
purple teaming, false-positive tuning, Python, SQL, reproducible lab design.

## LinkedIn post draft

> I wanted to know how much of a real attack my own detection rules would
> actually catch, so I built a lab to measure it.
>
> It runs 65 attack simulations on a Linux machine, from SSH lateral movement
> and password guessing to reverse shells and killing the audit daemon. The
> kernel's audit system and a small eBPF sensor I wrote record them, and 64
> Sigma rules I wrote check the results. Every simulation runs in its own audit session, so each alert traces
> back to the exact attack that caused it.
>
> Results: 59 of 65 attacks raised an alert, 38 of 44 ATT&CK techniques were
> fully covered, and ordinary admin work set off no alerts.
>
> The most useful lesson: rules that only look at command lines caught 34 of 65.
> Watching the files, kernel events and logins the attacker was after caught 22
> more. A cryptominer renamed to look like a kernel thread fools a name check,
> but it still has to talk to a mining pool.
>
> The audit system alone had three blind spots, like an LD_PRELOAD set on a
> single command, which it has no way to see. The eBPF sensor closed all three.
>
> Mapped to the new ATT&CK v20, including the Stealth and Defense Impairment
> tactics. Coverage map below.
>
> #DetectionEngineering #BlueTeam #MITREATTACK #Sigma #eBPF #Linux

Attach `results/coverage.png` and link https://github.com/mathesonlj16-eng/linux-detection-lab.

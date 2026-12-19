# Detection lab coverage results

Run 2026-12-19 · MITRE ATT&CK v20.1 · Atomic Red Team `a0e3f9bc69` · 20,430 audit records in 4,691 events

## Summary

| | Count |
|---|---|
| Techniques simulated | 44 across 12 tactics |
| Caught (every test raised an alert) | 38 |
| Partial (some tests raised an alert) | 2 |
| Hunting only (low-severity signal, no alert) | 1 |
| Missed | 3 |
| Tests detected / run | 59 / 65 (+2 caught by a rule for another technique) |
| Evasion variants detected | 9 / 11 |
| Sigma rules | 64 (1 never fired) |
| Rules firing on the benign baseline | 4 (0 at alert level) |

## Coverage by technique

| Tactic | Technique | Status | Tests detected | Tests |
|---|---|---|---|---|
| Execution | T1059.004 Command and Scripting Interpreter: Unix Shell | ✓ Caught | 3/3 | `T1059.004-tmp-script`, `T1059.004-awk-shell`, `T1059.004-base64-to-bash` |
| Execution | T1059.006 Command and Scripting Interpreter: Python | ✓ Caught | 1/1 | `T1059.006-pty-spawn` |
| Persistence | T1037.004 Boot or Logon Initialization Scripts: RC Scripts | ✓ Caught | 1/1 | `T1037.004-rc-local` |
| Persistence | T1053.002 Scheduled Task/Job: At | ✓ Caught | 1/1 | `T1053.002-at-job` |
| Persistence | T1053.003 Scheduled Task/Job: Cron | ✓ Caught | 3/3 | `T1053.003-crontab`, `T1053.003-cron-d`, `T1053.003-python-cron-d` |
| Persistence | T1098.004 Account Manipulation: SSH Authorized Keys | ✓ Caught | 1/1 | `T1098.004-rewrite-keys` |
| Persistence | T1098.007 Account Manipulation: Additional Local or Domain Groups | ✓ Caught | 1/1 | `T1098.007-usermod-sudo` |
| Persistence | T1136.001 Create Account: Local Account | ✓ Caught | 1/1 | `T1136.001-useradd` |
| Persistence | T1543.002 Create or Modify System Process: Systemd Service | ✓ Caught | 1/1 | `T1543.002-unit-file` |
| Persistence | T1546.004 Event Triggered Execution: Unix Shell Configuration Modification | ✓ Caught | 2/2 | `T1546.004-bashrc`, `T1546.004-etc-profile` |
| Persistence | T1547.006 Boot or Logon Autostart Execution: Kernel Modules and Extensions | ✓ Caught | 1/1 | `T1547.006-insmod-from-tmp` |
| Privilege Escalation | T1548.001 Abuse Elevation Control Mechanism: Setuid and Setgid | ✓ Caught | 2/2 | `T1548.001-chmod-setuid`, `T1548.001-setcap` |
| Privilege Escalation | T1548.003 Abuse Elevation Control Mechanism: Sudo and Sudo Caching | ✓ Caught | 1/1 | `T1548.003-tty-tickets` |
| Stealth | T1036.003 Masquerading: Rename Legitimate Utilities | ✓ Caught | 1/1 | `T1036.003-fake-crond` |
| Stealth | T1036.005 Masquerading: Match Legitimate Resource Name or Location | ✓ Caught | 1/1 | `T1036.005-dot-dot-dot-dir` |
| Stealth | T1070.003 Indicator Removal: Clear Command History | ✓ Caught | 3/3 | `T1070.003-rm-history`, `T1070.003-ln-devnull`, `T1070.003-history-c` |
| Stealth | T1070.004 Indicator Removal: File Deletion | ✓ Caught | 1/1 | `T1070.004-shred` |
| Stealth | T1070.006 Indicator Removal: Timestomp | ✓ Caught | 2/2 | `T1070.006-touch-t`, `T1070.006-touch-reference` |
| Stealth | T1140 Deobfuscate/Decode Files or Information | ~ Hunting only | 0/1 | `T1140-base64-d` |
| Stealth | T1564.001 Hide Artifacts: Hidden Files and Directories | ✓ Caught | 1/1 | `T1564.001-hidden-dir` |
| Stealth | T1574.006 Hijack Execution Flow: Dynamic Linker Hijacking | ✓ Caught | 2/2 | `T1574.006-ld-so-preload`, `T1574.006-ld-preload-env` |
| Defense Impairment | T1222.002 File and Directory Permissions Modification: Linux and Mac File and Directory Permissions Modification | ✓ Caught | 1/1 | `T1222.002-chattr-remove-immutable` |
| Defense Impairment | T1685 Disable or Modify Tools | ✓ Caught | 1/1 | `T1685-kill-auditd` |
| Defense Impairment | T1685.004 Disable or Modify Tools: Disable or Modify Linux Audit System Log | ✓ Caught | 3/3 | `T1685.004-delete-all-rules`, `T1685.004-disable-auditing`, `T1685.004-remove-one-watch` |
| Defense Impairment | T1685.006 Disable or Modify Tools: Clear Linux or Mac System Logs | ✓ Caught | 2/2 | `T1685.006-overwrite-wtmp`, `T1685.006-truncate-btmp-lastlog` |
| Credential Access | T1003.007 OS Credential Dumping: Proc Filesystem | ✓ Caught | 2/2 | `T1003.007-dd-proc-mem`, `T1003.007-python-script` |
| Credential Access | T1003.008 OS Credential Dumping: /etc/passwd and /etc/shadow | ✓ Caught | 3/3 | `T1003.008-cat-shadow`, `T1003.008-shell-builtins`, `T1003.008-python-read` |
| Credential Access | T1110.001 Brute Force: Password Guessing | ✓ Caught | 1/1 | `T1110.001-ssh-guessing` |
| Credential Access | T1552.001 Unsecured Credentials: Credentials In Files | ✓ Caught | 1/1 | `T1552.001-grep-passwords` |
| Credential Access | T1552.003 Unsecured Credentials: Bash History | ✓ Caught | 1/1 | `T1552.003-grep-history` |
| Credential Access | T1552.004 Unsecured Credentials: Private Keys | ✓ Caught | 2/2 | `T1552.004-find-keys`, `T1552.004-copy-keys` |
| Discovery | T1033 System Owner/User Discovery | ✗ Missed | 0/1 | `T1033-users-w-who` |
| Discovery | T1046 Network Service Discovery | ✓ Caught | 1/1 | `T1046-devtcp-scan` |
| Discovery | T1049 System Network Connections Discovery | ✗ Missed | 0/1 | `T1049-ss` |
| Discovery | T1082 System Information Discovery | ✗ Missed | 0/1 | `T1082-os-info` |
| Discovery | T1087.001 Account Discovery: Local Account | ✓ Caught | 1/1 | `T1087.001-uid0` |
| Discovery | T1518.001 Software Discovery: Security Software Discovery | ✓ Caught | 1/1 | `T1518.001-ps-grep` |
| Lateral Movement | T1021.004 Remote Services: SSH | ✓ Caught | 1/1 | `T1021.004-ssh-stolen-key` |
| Collection | T1560.001 Archive Collected Data: Archive via Utility | ✓ Caught | 1/1 | `T1560.001-tar-home` |
| Command and Control | T1095 Non-Application Layer Protocol | ◐ Partial | 2/3 | `T1095-bash-devtcp-revshell`, `T1095-mkfifo-nc-revshell`, `T1095-python-revshell` |
| Command and Control | T1105 Ingress Tool Transfer | ◐ Partial | 1/2 | `T1105-curl-download-run`, `T1105-python-download` |
| Exfiltration | T1048.003 Exfiltration Over Alternative Protocol: Unencrypted Non-C2 Protocol | ✓ Caught | 1/1 | `T1048.003-curl-post` |
| Impact | T1485 Data Destruction | ✓ Caught | 1/1 | `T1485-dd-overwrite` |
| Impact | T1496.001 Resource Hijacking: Compute Hijacking | ✓ Caught | 2/2 | `T1496.001-xmrig-beacon`, `T1496.001-renamed-miner` |

## Sensor comparison

auditd with Sigma rules alone raised an alert on **56 of 65** tests. The eBPF sensor (4 rules, 15 events) caught **3** more that auditd cannot see, for 59 in total.

| Test | auditd + Sigma | eBPF sensor |
|---|---|---|
| `T1070.003-history-c` | no alert | Bash History Cleared in Memory (eBPF) |
| `T1574.006-ld-preload-env` | no alert | LD_PRELOAD or LD_AUDIT Pointing Outside System Library Folders (eBPF) |
| `T1003.007-dd-proc-mem` | alert | Another Process Memory Opened or Read (eBPF) |
| `T1003.007-python-script` | no alert | Another Process Memory Opened or Read (eBPF) |
| `T1560.001-tar-home` | alert | LD_PRELOAD of a System Library (eBPF) |
| `T1105-curl-download-run` | alert | LD_PRELOAD of a System Library (eBPF) |
| `T1048.003-curl-post` | alert | LD_PRELOAD of a System Library (eBPF) |

## Every test

| Test | Variant | Outcome | Rules that fired (level) |
|---|---|---|---|
| `T1059.004-awk-shell` |  | Detected | Shell Spawned by a Non-Shell Program (GTFOBins Pattern) (medium) |
| `T1059.004-base64-to-bash` |  | Detected | Base64 Decoded Straight into a Shell (high); Base64 Decoding on the Command Line (low) |
| `T1059.004-tmp-script` |  | Detected | Program Executed from a World-Writable Directory (medium) |
| `T1059.006-pty-spawn` |  | Detected | Python pty.spawn Shell (high) |
| `T1037.004-rc-local` |  | Detected | RC Boot Script Written (high); Base64 Decoding on the Command Line (low) |
| `T1053.002-at-job` |  | Detected | At Job Scheduled (medium); Cron Configuration Written (medium) |
| `T1053.003-cron-d` |  | Detected | Cron Configuration Written (medium) |
| `T1053.003-crontab` |  | Detected | Cron Configuration Written (medium); Crontab Replaced from a File or Editor (low) |
| `T1053.003-python-cron-d` | yes | Detected | Cron Configuration Written (medium) |
| `T1098.004-rewrite-keys` |  | Detected | SSH authorized_keys Modified (medium) |
| `T1098.007-usermod-sudo` |  | Detected | Account Added to a Privileged Group (high); Account Added to a Group (shadow utilities) (low); File Timestamps Set to Explicit Values (low) |
| `T1136.001-useradd` |  | Detected | Local Account Created (medium); File Timestamps Set to Explicit Values (low) |
| `T1543.002-unit-file` |  | Detected | Systemd Unit File Written (medium) |
| `T1546.004-bashrc` |  | Detected | Shell Startup File Modified (medium) |
| `T1546.004-etc-profile` |  | Detected | Shell Startup File Modified (medium) |
| `T1547.006-insmod-from-tmp` |  | Detected | Kernel Module Load Syscall (medium); Kernel Module Loaded from Outside the Module Tree (high) |
| `T1548.001-chmod-setuid` |  | Detected | Setuid or Setgid Bit Set (high) |
| `T1548.001-setcap` |  | Detected | Dangerous File Capability Granted (high) |
| `T1548.003-tty-tickets` |  | Detected | Sudoers Modified (high) |
| `T1036.003-fake-crond` |  | Detected | System Process Name Running from a Temp Directory (high); Program Executed from a World-Writable Directory (medium) |
| `T1036.005-dot-dot-dot-dir` |  | Detected | Execution from a Deceptively Named Directory (high) |
| `T1070.003-history-c` | yes | Detected | Bash History Cleared in Memory (eBPF) (medium) |
| `T1070.003-ln-devnull` |  | Detected | Shell History File Deleted, Truncated or Linked Away (high) |
| `T1070.003-rm-history` |  | Detected | Shell History File Deleted, Truncated or Linked Away (high) |
| `T1070.004-shred` |  | Detected | File Securely Deleted with shred (medium) |
| `T1070.006-touch-reference` |  | Detected | File Timestamp Set Explicitly with touch (medium); File Timestamps Set to Explicit Values (low) |
| `T1070.006-touch-t` |  | Detected | File Timestamp Set Explicitly with touch (medium); File Timestamps Set to Explicit Values (low) |
| `T1140-base64-d` |  | Hunting only | Base64 Decoding on the Command Line (low) |
| `T1564.001-hidden-dir` |  | Detected | Hidden Directory Created in a Temp Location (medium) |
| `T1574.006-ld-preload-env` | yes | Detected | LD_PRELOAD or LD_AUDIT Pointing Outside System Library Folders (eBPF) (high) |
| `T1574.006-ld-so-preload` |  | Detected | Dynamic Linker Preload File Written (critical) |
| `T1222.002-chattr-remove-immutable` |  | Detected | Immutable or Append-Only Attribute Changed (medium) |
| `T1685-kill-auditd` |  | Detected | Audit Daemon Stopped (critical); Security or Logging Agent Killed (high); Security Tool Enumeration (medium) |
| `T1685.004-delete-all-rules` |  | Detected | Audit Rules Removed (high); auditctl Used to Delete Rules or Disable Auditing (high) |
| `T1685.004-disable-auditing` |  | Detected | Kernel Auditing Disabled (critical); auditctl Used to Delete Rules or Disable Auditing (high) |
| `T1685.004-remove-one-watch` | yes | Detected | Audit Rules Removed (high); auditctl Used to Delete Rules or Disable Auditing (high) |
| `T1685.006-overwrite-wtmp` |  | Detected | Login Records Modified Outside the Login Stack (high) |
| `T1685.006-truncate-btmp-lastlog` | yes | Detected | Login Records Modified Outside the Login Stack (high) |
| `T1003.007-dd-proc-mem` |  | Detected | Another Process Memory Opened or Read (eBPF) (high); Process Memory Read Through /proc (high); Program Executed from a World-Writable Directory (medium) |
| `T1003.007-python-script` | yes | Detected | Another Process Memory Opened or Read (eBPF) (high) |
| `T1003.008-cat-shadow` |  | Detected | Shadow File Named on Command Line (high); Shadow File Read by Unexpected Process (high) |
| `T1003.008-python-read` | yes | Detected | Shadow File Read by Unexpected Process (high) |
| `T1003.008-shell-builtins` | yes | Detected | Shadow File Read by Unexpected Process (high) |
| `T1110.001-ssh-guessing` |  | Detected | Repeated Failed Logins for One Account (high); Password Passed to SSH on the Command Line (low); SSH Used to Run a Remote Command (medium) |
| `T1552.001-grep-passwords` |  | Detected | Recursive Search for Passwords in Files (medium) |
| `T1552.003-grep-history` |  | Detected | Shell History Read for Secrets (medium) |
| `T1552.004-copy-keys` |  | Detected | Search for SSH or TLS Private Keys (medium) |
| `T1552.004-find-keys` |  | Detected | Search for SSH or TLS Private Keys (medium); Shell Spawned by a Non-Shell Program (GTFOBins Pattern) (medium) |
| `T1033-users-w-who` |  | Missed | none |
| `T1046-devtcp-scan` |  | Detected | Port Sweep from a Single Process (high); Script Interpreter Opened a Network Connection (low) |
| `T1049-ss` |  | Missed | none |
| `T1082-os-info` |  | Missed | none |
| `T1087.001-uid0` |  | Detected | Search for UID 0 Accounts (medium) |
| `T1518.001-ps-grep` |  | Detected | Security Tool Enumeration (medium) |
| `T1021.004-ssh-stolen-key` |  | Detected | SSH Used to Run a Remote Command (medium); SSH Session Opened (low) |
| `T1560.001-tar-home` |  | Detected | Archive Created from Home, Root or Credential Paths (medium); LD_PRELOAD of a System Library (eBPF) (low) |
| `T1095-bash-devtcp-revshell` |  | Detected | Interactive Shell Redirected to a TCP Socket (high); Shell Process Opened a TCP Connection (high); Script Interpreter Opened a Network Connection (low) |
| `T1095-mkfifo-nc-revshell` |  | Detected | Named Pipe Wired to Netcat (high); Netcat-Style Tool Connected Out (medium) |
| `T1095-python-revshell` | yes | Detected (other technique) | Python pty.spawn Shell (high); Script Interpreter Opened a Network Connection (low) |
| `T1105-curl-download-run` |  | Detected | File Downloaded into a Temp Directory (medium); Program Executed from a World-Writable Directory (medium); LD_PRELOAD of a System Library (eBPF) (low) |
| `T1105-python-download` | yes | Detected (other technique) | Script Interpreter Opened a Network Connection (low); Program Executed from a World-Writable Directory (medium) |
| `T1048.003-curl-post` |  | Detected | File Uploaded with curl or wget (medium); LD_PRELOAD of a System Library (eBPF) (low) |
| `T1485-dd-overwrite` |  | Detected | File Overwritten with dd from /dev/zero or /dev/urandom (high); Shell History File Deleted, Truncated or Linked Away (high) |
| `T1496.001-renamed-miner` | yes | Detected | Connection to a Common Mining Pool Port (medium); Hidden Directory Created in a Temp Location (medium); Program Executed from a World-Writable Directory (medium); System Process Name Running from a Temp Directory (high) |
| `T1496.001-xmrig-beacon` |  | Detected | Connection to a Common Mining Pool Port (medium); Cryptominer Process (high); Program Executed from a World-Writable Directory (medium) |

## Intrusion chain timeline

simulations/intrusion_chain.sh runs a short end-to-end intrusion (recon, credential theft, tool download, cron persistence, staging, exfiltration, covering tracks) in one session. Rules in the order they first fired:

| T+ (s) | Rule | Level | Techniques |
|---|---|---|---|
| 0.00 | Burst of Host Discovery Commands | low | T1033, T1049, T1057, T1082 |
| 0.00 | Security Tool Enumeration | medium | T1518.001 |
| 0.02 | Search for SSH or TLS Private Keys | medium | T1552.004 |
| 0.27 | Shadow File Named on Command Line | high | T1003.008 |
| 0.27 | Hidden Directory Created in a Temp Location | medium | T1564.001 |
| 0.28 | File Downloaded into a Temp Directory | medium | T1105 |
| 0.28 | Shadow File Read by Unexpected Process | high | T1003.008 |
| 0.28 | LD_PRELOAD of a System Library (eBPF) | low | T1574.006 |
| 0.29 | Program Executed from a World-Writable Directory | medium | T1059.004 |
| 0.29 | Cron Configuration Written | medium | T1053.003 |
| 0.30 | Archive Created from Home, Root or Credential Paths | medium | T1560.001 |
| 0.31 | File Uploaded with curl or wget | medium | T1048.003 |
| 0.32 | auditctl Used to Delete Rules or Disable Auditing | high | T1685.004 |
| 0.32 | Audit Rules Removed | high | T1685.004 |
| 0.35 | Shell History File Deleted, Truncated or Linked Away | high | T1070.003 |
| 0.35 | File Timestamp Set Explicitly with touch | medium | T1070.006 |
| 0.35 | File Timestamps Set to Explicit Values | low | T1070.006 |

## Benign baseline: rules that fired

The baseline (simulations/baseline.sh) is ordinary admin and developer work. Anything here is a false positive.

| Rule | Level | Events |
|---|---|---|
| Base64 Decoding on the Command Line | low | 1 |
| Burst of Host Discovery Commands | low | 3 |
| File Timestamps Set to Explicit Values | low | 1 |
| LD_PRELOAD of a System Library (eBPF) | low | 3 |

## Rules

| Rule | Level | Kind | Techniques | Test sessions hit | Baseline hit |
|---|---|---|---|---|---|
| Archive Created from Home, Root or Credential Paths | medium | detection | T1560.001 | 1 |  |
| File Downloaded into a Temp Directory | medium | detection | T1105 | 1 |  |
| Named Pipe Wired to Netcat | high | detection | T1059.004, T1095 | 1 |  |
| Script Interpreter Opened a Network Connection | low | detection | T1059, T1105 | 4 |  |
| Netcat-Style Tool Connected Out | medium | detection | T1095 | 1 |  |
| Shell Process Opened a TCP Connection | high | detection | T1095 | 1 |  |
| Interactive Shell Redirected to a TCP Socket | high | detection | T1059.004, T1095 | 1 |  |
| Recursive Search for Passwords in Files | medium | detection | T1552.001 | 1 |  |
| Password Passed to SSH on the Command Line | low | detection | T1110.001, T1552.001 | 1 |  |
| Search for SSH or TLS Private Keys | medium | detection | T1552.004 | 2 |  |
| Process Memory Read Through /proc | high | detection | T1003.007 | 1 |  |
| Another Process Memory Opened or Read (eBPF) | high | detection | T1003.007 | 2 |  |
| Shadow File Named on Command Line | high | detection | T1003.008 | 1 |  |
| Shadow File Read by Unexpected Process | high | detection | T1003.008 | 3 |  |
| Shell History Read for Secrets | medium | detection | T1552.003 | 1 |  |
| Repeated Failed Logins for One Account | high | correlation | T1110.001 | 1 |  |
| auditctl Used to Delete Rules or Disable Auditing | high | detection | T1685.004 | 3 |  |
| Audit Daemon Stopped | critical | detection | T1685 | 1 |  |
| Audit Rules Removed | high | detection | T1685.004 | 2 |  |
| Kernel Auditing Disabled | critical | detection | T1685.004 | 1 |  |
| Immutable or Append-Only Attribute Changed | medium | detection | T1222.002 | 1 |  |
| Login Records Modified Outside the Login Stack | high | detection | T1685.006 | 2 |  |
| Security or Logging Agent Killed | high | detection | T1685 | 1 |  |
| Burst of Host Discovery Commands | low | correlation | T1033, T1049, T1057, T1082 | 0 | yes |
| Port Sweep from a Single Process | high | correlation | T1046 | 1 |  |
| Search for UID 0 Accounts | medium | detection | T1087.001 | 1 |  |
| Security Tool Enumeration | medium | detection | T1518.001 | 2 |  |
| Base64 Decoded Straight into a Shell | high | correlation | T1059.004, T1140 | 1 |  |
| Program Executed from a World-Writable Directory | medium | detection | T1059.004 | 7 |  |
| Python pty.spawn Shell | high | detection | T1059.006 | 2 |  |
| Shell Spawned by a Non-Shell Program (GTFOBins Pattern) | medium | detection | T1059.004 | 2 |  |
| File Uploaded with curl or wget | medium | detection | T1048.003 | 1 |  |
| Cryptominer Process | high | detection | T1496.001 | 1 |  |
| File Overwritten with dd from /dev/zero or /dev/urandom | high | detection | T1485 | 1 |  |
| Connection to a Common Mining Pool Port | medium | detection | T1496.001 | 2 |  |
| SSH Session Opened | low | detection | T1021.004 | 1 |  |
| SSH Used to Run a Remote Command | medium | detection | T1021.004 | 2 |  |
| At Job Scheduled | medium | detection | T1053.002 | 1 |  |
| SSH authorized_keys Modified | medium | detection | T1098.004 | 1 |  |
| Cron Configuration Written | medium | detection | T1053.003 | 4 |  |
| Crontab Replaced from a File or Editor | low | detection | T1053.003 | 1 |  |
| Account Added to a Group (shadow utilities) | low | detection | T1098.007 | 1 |  |
| Kernel Module Loaded from Outside the Module Tree | high | detection | T1547.006 | 1 |  |
| Kernel Module Load Syscall | medium | detection | T1547.006 | 1 |  |
| Local Account Created | medium | detection | T1136.001 | 1 |  |
| RC Boot Script Written | high | detection | T1037.004 | 1 |  |
| Shell Startup File Modified | medium | detection | T1546.004 | 2 |  |
| Systemd Unit File Written | medium | detection | T1543.002 | 1 |  |
| Account Added to a Privileged Group | high | detection | T1098.007 | 1 |  |
| Dangerous File Capability Granted | high | detection | T1548.001 | 1 |  |
| Setuid or Setgid Bit Set | high | detection | T1548.001 | 1 |  |
| Sudoers Modified | high | detection | T1548.003 | 1 |  |
| Base64 Decoding on the Command Line | low | detection | T1140 | 3 | yes |
| Bash History Cleared in Memory (eBPF) | medium | detection | T1070.003 | 1 |  |
| Execution from a Deceptively Named Directory | high | detection | T1036.005, T1564.001 | 1 |  |
| File Securely Deleted with shred | medium | detection | T1070.004 | 1 |  |
| Hidden Directory Created in a Temp Location | medium | detection | T1564.001 | 2 |  |
| LD_PRELOAD or LD_AUDIT Pointing Outside System Library Folders (eBPF) | high | detection | T1574.006 | 1 |  |
| LD_PRELOAD of a System Library (eBPF) | low | detection | T1574.006 | 3 | yes |
| Dynamic Linker Preload File Written | critical | detection | T1574.006 | 1 |  |
| Shell History File Deleted, Truncated or Linked Away | high | detection | T1070.003 | 3 |  |
| System Process Name Running from a Temp Directory | high | detection | T1036.003, T1036.004 | 2 |  |
| File Timestamp Set Explicitly with touch | medium | detection | T1070.006 | 2 |  |
| File Timestamps Set to Explicit Values | low | detection | T1070.006 | 4 | yes |

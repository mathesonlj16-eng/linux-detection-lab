#!/bin/bash
# One-time setup for the detection lab. Run as root on a DISPOSABLE Ubuntu
# 24.04 VM or container that has kernel auditing available (CONFIG_AUDIT=y and
# permission to load audit rules). The simulations add users, cron jobs and
# setuid files on this machine (and clean them up), so never run it on a host
# you care about.
set -euo pipefail
cd "$(dirname "$0")"
ART_COMMIT=a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6      # Atomic Red Team
ATTACK_COMMIT=a8db2f52eb933c9c99060c123e088b3326d3a607   # mitre-attack/attack-stix-data (ATT&CK v20.1)

[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }

apt-get update -q
DEBIAN_FRONTEND=noninteractive apt-get install -y -q auditd audispd-plugins sqlite3 iproute2 ed busybox \
  cron rsync libcap2-bin procps gcc curl git python3-venv sudo \
  openssh-server openssh-client sshpass at e2fsprogs kmod netcat-openbsd bpftrace

# Enriched log format (adds syscall and user names) and room for a full run
sed -i 's/^log_format = .*/log_format = ENRICHED/; s/^max_log_file = .*/max_log_file = 64/' /etc/audit/auditd.conf
if ! pgrep -x auditd >/dev/null; then
  if [ -d /run/systemd/system ]; then systemctl restart auditd; else mkdir -p /var/log/audit; auditd; fi
fi
auditctl -R config/audit/lab.rules >/dev/null
echo "auditd running; $(auditctl -l | wc -l) audit rules loaded"

python3 -m venv .venv
.venv/bin/pip install -q -r requirements.txt

mkdir -p vendor
# fetch_pinned DIR URL COMMIT SPARSE_ARGS...: sparse, shallow checkout of one
# pinned commit, retried because a dropped connection to GitHub is common.
fetch_pinned() {
  local dir=$1 url=$2 commit=$3; shift 3
  for attempt in 1 2 3 4; do
    if [ ! -d "$dir/.git" ]; then
      rm -rf "$dir"
      git clone -q --filter=blob:none --sparse --no-checkout "$url" "$dir" || { sleep $((attempt * 5)); continue; }
      git -C "$dir" sparse-checkout set "$@" || { rm -rf "$dir"; sleep $((attempt * 5)); continue; }
    fi
    git -C "$dir" fetch -q --depth 1 origin "$commit" 2>/dev/null || true
    git -C "$dir" checkout -q "$commit" && return 0
    echo "fetch of $url failed (attempt $attempt), retrying" >&2
    rm -rf "$dir"; sleep $((attempt * 5))
  done
  echo "could not fetch $url at $commit" >&2; return 1
}
fetch_pinned vendor/art https://github.com/redcanaryco/atomic-red-team "$ART_COMMIT" atomics
fetch_pinned vendor/attack https://github.com/mitre-attack/attack-stix-data "$ATTACK_COMMIT" \
  --no-cone /enterprise-attack/enterprise-attack.json

.venv/bin/python -I lab/check_rules.py
echo "setup done. Run: sudo .venv/bin/python lab/run_lab.py"

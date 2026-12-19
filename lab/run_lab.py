"""Run the detection lab end to end.

  1. load the audit policy and snapshot the files the simulations will touch
  2. create harmless fixtures (fake keys, history, victim files) and start a
     localhost-only HTTP server for the C2/exfiltration tests
  3. run every test in simulations/plan.yaml in its own kernel audit session
  4. run a benign baseline workload in its own session
  5. restore the snapshot, normalize the audit log, run the Sigma rules,
     score each test, and write the reports

Must run as root inside a disposable container or VM: the simulations really
do add users, cron jobs and setuid files (and clean them up afterwards).
"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import threading
import time

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lab"))
import detect  # noqa: E402
import ebpf_sensor  # noqa: E402
import normalize  # noqa: E402
import report  # noqa: E402

AUDIT_LOG = "/var/log/audit/audit.log"
AUDIT_RULES = os.path.join(ROOT, "config/audit/lab.rules")
ART_DIR = os.path.join(ROOT, "vendor/art/atomics")
CUSTOM_DIR = os.path.join(ROOT, "simulations/custom")
WORKDIR = "/tmp/lab-work"
HTTP_PORT = 8765
SNAPSHOT = "/var/tmp/detection-lab-snapshot.tgz"
PROTECTED = [
    "/etc", "/root/.bashrc", "/root/.profile", "/root/.bash_profile", "/root/.bash_history",
    "/root/.ssh", "/var/spool/cron", "/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog",
]
CLEAN_ENV = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME": "/root", "USER": "root", "LOGNAME": "root", "SHELL": "/bin/bash", "LANG": "C.UTF-8",
}


# --------------------------------------------------------------------------- sessions
def run_in_session(command: str, shell: str = "sh", timeout: int = 90, cwd: str = WORKDIR):
    """Run `command` in a brand-new kernel audit session and return (ses, rc, out).

    Writing to /proc/self/loginuid makes the kernel assign a fresh audit
    session id; every descendant process inherits it, so every audit record the
    command produces carries ses=<that id>.
    """
    r, w = os.pipe()

    def _new_session():
        os.close(r)
        with open("/proc/self/loginuid", "w") as fh:
            fh.write("0")
        with open("/proc/self/sessionid") as fh:
            os.write(w, fh.read().strip().encode())
        os.close(w)

    proc = subprocess.Popen([shell, "-c", command], cwd=cwd, env=CLEAN_ENV, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, preexec_fn=_new_session,
                            pass_fds=(w,), start_new_session=True)
    os.close(w)
    ses = os.read(r, 64).decode()
    os.close(r)
    try:
        out, _ = proc.communicate(timeout=timeout)
        rc = proc.returncode
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, 9)
        out, _ = proc.communicate()
        rc = "timeout"
    text = out.decode("utf-8", "replace")[-4000:]
    # never keep password hashes from dumped shadow files in the saved results
    text = re.sub(r"\$(y|1|2[abxy]?|5|6|7|gy)\$[^:\s]+", "<redacted-hash>", text)
    return ses, rc, text


# --------------------------------------------------------------------------- tests
def substitute(text: str, args: dict) -> str:
    text = text.replace("PathToAtomicsFolder", ART_DIR)
    return re.sub(r"#\{(\w+)\}", lambda m: str(args.get(m.group(1), m.group(0))), text)


def load_test(tech: str, spec: dict) -> dict:
    if spec["source"] == "art":
        data = yaml.safe_load(open(os.path.join(ART_DIR, tech, f"{tech}.yaml")))
        test = next(t for t in data["atomic_tests"] if t.get("auto_generated_guid") == spec["guid"])
    else:
        data = yaml.safe_load(open(os.path.join(CUSTOM_DIR, f"{tech}.yaml")))
        test = next(t for t in data["atomic_tests"] if t["name"] == spec["test"])
    args = {k: v.get("default") for k, v in (test.get("input_arguments") or {}).items()}
    args.update(spec.get("args") or {})
    args.setdefault("lab_root", ROOT)
    ex = test["executor"]
    cleanup = spec.get("cleanup", ex.get("cleanup_command") or "")
    deps = [(substitute(d.get("prereq_command", ""), args), substitute(d.get("get_prereq_command", ""), args))
            for d in test.get("dependencies") or []]
    return {
        "name": test["name"], "guid": test.get("auto_generated_guid", ""),
        "shell": spec.get("shell") or ("bash" if ex["name"] == "bash" else "sh"),
        "command": substitute(ex["command"], args), "cleanup": substitute(cleanup, args),
        "deps": deps, "prereq": substitute(spec.get("prereq", ""), args),
        "timeout": int(spec.get("timeout", 90)),
    }


# --------------------------------------------------------------------------- environment
class LabHTTP(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = b"#!/bin/sh\necho lab payload ran > /tmp/lab-payload-ran\n" if self.path == "/payload.sh" else b"ok\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.send_response(204)
        self.end_headers()

    def log_message(self, *a):
        pass


def start_http():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", HTTP_PORT), LabHTTP)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


FIXTURES = r"""
mkdir -p /root/.ssh /home/labvictim/.ssh /home/labvictim/Documents
printf 'ssh-ed25519 AAAAC3NzaLABONLYnotarealkey lab@detection-lab\n' > /root/.ssh/authorized_keys
printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\nLAB CANARY - NOT A REAL KEY\n-----END OPENSSH PRIVATE KEY-----\n' > /home/labvictim/.ssh/id_rsa
chmod 600 /home/labvictim/.ssh/id_rsa
printf 'quarterly numbers: fake lab data\n' > /home/labvictim/Documents/report.txt
printf 'ls -la\nssh admin@10.0.0.5\nmysql -u root -pNotARealPassword\n' > /root/.bash_history
printf 'application log line\n%.0s' $(seq 1 50) > /var/log/lab-victim.log
mkdir -p /home/labvictim/app
printf '[database]\nhost = 10.0.0.12\ndb_password = NotARealPassword\n' > /home/labvictim/app/config.ini
useradd -m -s /bin/bash labops
echo 'labops:Lab-Only-Not-Real-9f3c' | chpasswd
rm -f /root/.ssh/lab_ed25519 /root/.ssh/lab_ed25519.pub
ssh-keygen -q -t ed25519 -N '' -C lab-lateral-movement -f /root/.ssh/lab_ed25519
install -d -m 700 -o labops -g labops /home/labops/.ssh
install -m 600 -o labops -g labops /root/.ssh/lab_ed25519.pub /home/labops/.ssh/authorized_keys
"""


def snapshot():
    existing = [p for p in PROTECTED if os.path.exists(p)]
    with tarfile.open(SNAPSHOT, "w:gz") as tar:
        for p in existing:
            tar.add(p)
    listing = set()
    for p in PROTECTED:
        if os.path.isdir(p):
            for d, dirs, files in os.walk(p):
                listing.update(os.path.join(d, x) for x in dirs + files)
        listing.add(p)
    return listing


def restore(listing: set):
    """Remove files the simulations created under protected paths, then put the originals back."""
    for p in PROTECTED:
        if os.path.isdir(p):
            for d, dirs, files in os.walk(p, topdown=False):
                for x in files + dirs:
                    full = os.path.join(d, x)
                    if full not in listing:
                        if os.path.isdir(full) and not os.path.islink(full):
                            shutil.rmtree(full, ignore_errors=True)
                        else:
                            os.unlink(full)
        elif p not in listing and os.path.lexists(p):
            os.unlink(p)
    with tarfile.open(SNAPSHOT) as tar:
        tar.extractall("/", filter="fully_trusted")
    subprocess.run(["userdel", "-r", "labops"], capture_output=True)
    for extra in ("/home/labvictim", "/home/labops", "/var/log/lab-victim.log", "/var/tmp/.hidden-directory",
                  "/root/...", "/tmp/data.tar.gz"):
        if os.path.isdir(extra):
            shutil.rmtree(extra, ignore_errors=True)
        elif os.path.lexists(extra):
            os.unlink(extra)
    subprocess.run(["userdel", "evil_user"], capture_output=True)


def start_services():
    """Loopback-only sshd for the SSH tests, and atd for the at(1) test."""
    subprocess.run(["ssh-keygen", "-A"], capture_output=True)
    os.makedirs("/run/sshd", exist_ok=True)
    subprocess.run(["/usr/sbin/sshd", "-f", os.path.join(ROOT, "config/sshd_lab.conf")], check=True)
    if subprocess.run(["pgrep", "-x", "atd"], capture_output=True).returncode != 0:
        subprocess.run(["atd"], capture_output=True)


def stop_services():
    subprocess.run(["pkill", "-F", "/run/sshd-lab.pid"], capture_output=True)


def _audit_daemon_pid() -> int:
    out = subprocess.run(["auditctl", "-s"], capture_output=True, text=True).stdout
    m = re.search(r"^pid (\d+)", out, re.M)
    return int(m.group(1)) if m else 0


def ensure_auditd():
    """Make sure auditd is registered with the kernel, rules are loaded and auditing is on.

    After a test kills auditd the old process can take a moment to exit, so
    wait for it to go, then start a fresh one and wait until the kernel sees it.
    """
    if os.geteuid() != 0:
        sys.exit("run as root")
    pid = _audit_daemon_pid()
    if pid == 0 or not os.path.exists(f"/proc/{pid}"):
        for _ in range(50):
            if subprocess.run(["pgrep", "-x", "auditd"], capture_output=True).returncode != 0:
                break
            time.sleep(0.1)
        os.makedirs("/var/log/audit", exist_ok=True)
        subprocess.run(["auditd"], check=True)
        for _ in range(50):
            if _audit_daemon_pid():
                break
            time.sleep(0.1)
        else:
            sys.exit("auditd did not register with the kernel")
    subprocess.run(["auditctl", "-R", AUDIT_RULES], check=True, capture_output=True)
    subprocess.run(["auditctl", "-e", "1"], check=True, capture_output=True)


# --------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", help="comma-separated test ids to run")
    ap.add_argument("--out", default=os.path.join(ROOT, "results"))
    ap.add_argument("--no-ebpf", action="store_true", help="run with auditd only")
    ap.add_argument("--rescore", action="store_true",
                    help="skip the simulations; re-run rules against the last run's events.db")
    opts = ap.parse_args()
    os.makedirs(opts.out, exist_ok=True)
    plan = yaml.safe_load(open(os.path.join(ROOT, "simulations/plan.yaml")))
    db_path = os.path.join(opts.out, "events.db")
    runlog_path = os.path.join(opts.out, "run_log.json")

    if not opts.rescore:
        ensure_auditd()
        os.makedirs(WORKDIR, exist_ok=True)
        listing = snapshot()
        ebpf_log = os.path.join(opts.out, "ebpf_events.log")
        ebpf_proc = None
        if shutil.which("bpftrace") and not opts.no_ebpf:
            try:
                ebpf_proc = ebpf_sensor.start(ebpf_log, timeout=120)
                print("eBPF sensor attached")
            except RuntimeError as exc:
                print(f"eBPF sensor not started: {exc}")
        srv = start_http()
        start_services()
        runlog = {"started": time.time(), "art_commit": plan.get("art_commit"), "tests": [], "baseline": None}
        if os.path.getsize(AUDIT_LOG) > 2 * 1024 * 1024:
            # start on a fresh log file so auditd cannot rotate it away mid-run
            subprocess.run(["pkill", "-USR1", "-x", "auditd"])
            time.sleep(1)
        log_inode = os.stat(AUDIT_LOG).st_ino
        offset = os.path.getsize(AUDIT_LOG)
        try:
            ses, rc, out = run_in_session(FIXTURES)
            runlog["fixtures_session"] = ses
            only = set(opts.only.split(",")) if opts.only else None
            for tech in plan["techniques"]:
                for spec in tech["tests"]:
                    if only and spec["id"] not in only:
                        continue
                    t = load_test(tech["technique"], spec)
                    entry = {"id": spec["id"], "technique": tech["technique"], "technique_name": tech["name"],
                             "tactic": tech["tactic"], "source": spec["source"], "guid": t["guid"],
                             "test_name": t["name"], "variant": bool(spec.get("variant")),
                             "command": t["command"], "setup_sessions": []}
                    for pre, get in t["deps"]:
                        s, rc, _ = run_in_session(pre, t["shell"])
                        entry["setup_sessions"].append(s)
                        if rc != 0 and get:
                            s, _, _ = run_in_session(get, t["shell"])
                            entry["setup_sessions"].append(s)
                    if t["prereq"]:
                        s, _, _ = run_in_session(t["prereq"], t["shell"])
                        entry["setup_sessions"].append(s)
                    entry["start"] = time.time()
                    entry["session"], entry["exit"], entry["output"] = run_in_session(t["command"], t["shell"],
                                                                                         timeout=t["timeout"])
                    entry["end"] = time.time()
                    time.sleep(1.0)  # idle settle time: late records (sshd, auditd) land inside the window
                    if t["cleanup"]:
                        s, _, _ = run_in_session(t["cleanup"], t["shell"], cwd=ROOT)
                        entry["cleanup_session"] = s
                    if tech["technique"].startswith("T1685"):  # never leave the sensor blind
                        ensure_auditd()
                    print(f"  ran {spec['id']:<34} session={entry['session']:<4} exit={entry['exit']}", flush=True)
                    runlog["tests"].append(entry)
            run_in_session("printf 'ls\\n' > /root/.bash_history")
            t0 = time.time()
            ses, rc, out = run_in_session(f"bash {os.path.join(ROOT, 'simulations/intrusion_chain.sh')}", "bash")
            runlog["chain"] = {"session": ses, "exit": rc, "output": out, "start": t0, "end": time.time()}
            time.sleep(1.0)
            run_in_session(f"rm -rf /tmp/.cache-x /etc/cron.d/sysupdate; auditctl -R {AUDIT_RULES} >/dev/null")
            print(f"  ran intrusion chain                    session={ses:<4} exit={rc}")
            t0 = time.time()
            ses, rc, out = run_in_session(f"bash {os.path.join(ROOT, 'simulations/baseline.sh')}", "bash")
            runlog["baseline"] = {"session": ses, "exit": rc, "output": out, "start": t0, "end": time.time()}
            time.sleep(1.0)
            print(f"  ran baseline                           session={ses:<4} exit={rc}")
            time.sleep(2)
        finally:
            srv.shutdown()
            stop_services()
            ebpf_sensor.stop(ebpf_proc)
            restore(listing)
            subprocess.run(["auditctl", "-R", AUDIT_RULES], capture_output=True)
        runlog["finished"] = time.time()
        if os.stat(AUDIT_LOG).st_ino != log_inode:
            sys.exit("auditd rotated its log during the run; raise max_log_file in /etc/audit/auditd.conf and re-run")
        with open(AUDIT_LOG, errors="replace") as fh:
            fh.seek(offset)
            counts = normalize.Normalizer(db_path).ingest(fh)
        runlog["telemetry"] = counts
        runlog["ebpf_events"] = ebpf_sensor.ingest(ebpf_log, db_path) if ebpf_proc else None
        # when each audit session first appears: lets the scorer attribute new
        # login sessions (an SSH login made by a test) to the test that made them
        import sqlite3
        db = sqlite3.connect(db_path)
        runlog["session_first_seen"] = {ses: float(t) for ses, t in db.execute(
            'SELECT "Session", MIN(CAST("EventTime" AS REAL)) FROM auditd GROUP BY "Session"')}
        db.close()
        json.dump(runlog, open(runlog_path, "w"), indent=2)
        print(f"normalized {counts['records']} audit records into {counts['events']} events")

    runlog = json.load(open(runlog_path))
    matches, rules = detect.run_rules(db_path, os.path.join(ROOT, "rules/sigma"))
    results = report.score(plan, runlog, matches, rules)
    report.write_all(results, opts.out)
    s = results["summary"]
    print(f"techniques: {s['techniques_caught']} caught, {s['techniques_partial']} partial, "
          f"{s['techniques_missed']} missed of {s['techniques']}; tests detected {s['tests_detected']}/{s['tests']}; "
          f"baseline false positives: {s['baseline_false_positive_rules']}")


if __name__ == "__main__":
    main()

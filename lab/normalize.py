"""Normalize raw Linux auditd logs into Sigma-style tables in SQLite.

auditd writes one line per *record*, and several records make up one *event*
(SYSCALL + EXECVE + CWD + PATH... sharing a serial number). Sigma rules for
Linux are written against a few log sources, so this module rebuilds events
and emits four tables:

  auditd              one row per raw record, with event context copied on
                      (Sigma: product=linux, service=auditd)
  process_creation    one row per successful execve
                      (Image, CommandLine, ParentImage, User, CurrentDirectory)
  file_event          one row per file touched by a watched or audited syscall
                      (TargetFilename, Operation, NewMode, ExplicitTimes)
  network_connection  one row per IPv4/IPv6 connect()
                      (DestinationIp, DestinationPort, Success)

Every row carries Session (the kernel audit session id, `ses=`). The lab runner
starts each simulation in a fresh audit session, so detections can be traced
back to the simulation that caused them without guessing from timestamps.
"""

from __future__ import annotations

import os
import re
import sqlite3
import struct
import sys
import time
from collections import OrderedDict

LINE_RE = re.compile(r"^type=(\S+) msg=audit\((\d+\.\d+):(\d+)\):\s?(.*)$")
KV_RE = re.compile(r'([A-Za-z0-9_\[\]]+)=("(?:[^"\\]|\\.)*"|\S*)')
HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")

# Fields auditd treats as untrusted strings: quoted when plain, hex when not.
HEX_FIELDS = {"name", "cwd", "comm", "exe", "proctitle", "path", "data", "old", "new", "acct"}

UNSET = "4294967295"

PROC_COLS = [
    "timestamp", "EventTime", "EventId", "Session", "Auid", "Uid", "Euid", "User", "ProcessId",
    "ParentProcessId", "Image", "OriginalArgv0", "CommandLine", "CurrentDirectory",
    "ParentImage", "ParentCommandLine", "Comm",
]
FILE_COLS = [
    "timestamp", "EventTime", "EventId", "Session", "Auid", "Uid", "User", "ProcessId", "Image", "Comm",
    "Key", "Syscall", "Operation", "TargetFilename", "NewMode", "ExplicitTimes", "Success",
]
NET_COLS = [
    "timestamp", "EventTime", "EventId", "Session", "Auid", "Uid", "User", "ProcessId", "Image", "Comm",
    "Key", "Initiated", "Family", "DestinationIp", "DestinationPort", "Success",
]
AUDITD_COLS = [
    "timestamp", "EventTime", "EventId", "Session", "type", "key", "SYSCALL", "success", "exe", "comm",
    "uid", "auid", "pid", "ppid", "argc", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7",
    "a8", "a9", "name", "nametype", "mode", "cwd", "proctitle", "op", "acct", "res", "addr",
    "hostname", "terminal", "audit_enabled", "raw",
]

O_ACCMODE = 0o3
O_CREAT = 0o100
O_TRUNC = 0o1000
O_APPEND = 0o2000


def _decode(field: str, value: str) -> str:
    if value.startswith('"') and value.endswith('"') and len(value) >= 2:
        return value[1:-1]
    if value in ("(null)", "(none)", "?"):
        return value
    if (field in HEX_FIELDS or re.fullmatch(r"a\d+(\[\d+\])?", field)) and HEX_RE.match(value) \
            and len(value) % 2 == 0:
        try:
            return bytes.fromhex(value).decode("utf-8", "replace").replace("\x00", " ").strip()
        except ValueError:
            return value
    return value


def parse_record(line: str):
    m = LINE_RE.match(line.rstrip("\n"))
    if not m:
        return None
    rtype, ts, serial, rest = m.groups()
    raw_part, _, enriched = rest.partition("\x1d")
    fields: dict[str, str] = {}
    # user-space records (ADD_USER, USER_ACCT, ...) nest their payload in msg='...'
    inner = re.search(r"msg='([^']*)'", raw_part)
    if inner:
        raw_part = raw_part[:inner.start()] + inner.group(1) + raw_part[inner.end():]
    # user-space "op" values can contain spaces ("op=adding user to group acct=...")
    op_text = re.search(r"\bop=(.+?)\s(?=(?:acct|exe|id|grantors|hostname|addr|terminal|res|audit_enabled|old|auid|uid|ses|key|list)=)", raw_part)
    for k, v in KV_RE.findall(raw_part):
        # EXECVE args keep their raw hex/quoted form until decoded below
        fields[k] = _decode(k, v) if rtype != "EXECVE" or not k.startswith("a") else v
    if op_text and inner:
        fields["op"] = op_text.group(1).strip('"')
    enr = {k: v.strip('"') for k, v in KV_RE.findall(enriched)}
    return rtype, float(ts), int(serial), fields, enr, line.rstrip("\n")


def _execve_args(fields: dict[str, str]) -> list[str]:
    argc = int(fields.get("argc", "0") or 0)
    args = []
    for i in range(argc):
        if f"a{i}" in fields:
            args.append(_decode(f"a{i}", fields[f"a{i}"]))
        elif f"a{i}_len" in fields:  # long argument split over several fields
            parts, j = [], 0
            while f"a{i}[{j}]" in fields:
                parts.append(fields[f"a{i}[{j}]"])
                j += 1
            joined = "".join(p.strip('"') for p in parts)
            args.append(_decode(f"a{i}", joined))
    return args


def _sockaddr(hexstr: str):
    try:
        b = bytes.fromhex(hexstr)
    except ValueError:
        return None
    if len(b) < 2:
        return None
    family = struct.unpack("<H", b[:2])[0]
    if family == 2 and len(b) >= 8:
        port = struct.unpack(">H", b[2:4])[0]
        return "ipv4", ".".join(str(x) for x in b[4:8]), port
    if family == 10 and len(b) >= 24:
        port = struct.unpack(">H", b[2:4])[0]
        addr = b[8:24]
        groups = [f"{addr[i] << 8 | addr[i + 1]:x}" for i in range(0, 16, 2)]
        return "ipv6", ":".join(groups), port
    return None


FILE_SYSCALLS = {
    "open", "openat", "openat2", "creat", "truncate", "ftruncate", "unlink", "unlinkat", "rmdir",
    "rename", "renameat", "renameat2", "chmod", "fchmod", "fchmodat", "chown", "fchown", "fchownat",
    "lchown", "setxattr", "lsetxattr", "fsetxattr", "utimensat", "utimes", "futimesat", "utime",
    "link", "linkat", "symlink", "symlinkat", "mknod", "mknodat", "mkdir", "mkdirat",
}


def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ts)) + f".{int(ts * 1000) % 1000:03d}"


def _resolve(name: str, cwd: str) -> str:
    if not name or name.startswith("/"):
        return os.path.normpath(name) if name else name
    return os.path.normpath(os.path.join(cwd or "/", name))


def _file_operation(syscall: str, sc: dict, path_rec: dict):
    nametype = path_rec.get("nametype", "")
    if syscall in ("unlink", "unlinkat", "rmdir"):
        return "delete"
    if syscall in ("rename", "renameat", "renameat2"):
        return "rename_to" if nametype == "CREATE" else "rename_from"
    if syscall in ("chmod", "fchmod", "fchmodat"):
        return "chmod"
    if syscall in ("chown", "fchown", "fchownat", "lchown"):
        return "chown"
    if syscall in ("setxattr", "lsetxattr", "fsetxattr"):
        return "setxattr"
    if syscall in ("utimensat", "utimes", "futimesat", "utime"):
        return "set_time"
    if syscall in ("link", "linkat", "symlink", "symlinkat"):
        return "link"
    if syscall in ("truncate", "ftruncate"):
        return "truncate"
    if syscall in ("open", "openat", "openat2", "creat"):
        if nametype == "CREATE":
            return "create"
        flags_arg = sc.get("a1") if syscall == "open" else sc.get("a2")
        try:
            flags = int(flags_arg or "0", 16)
        except ValueError:
            flags = 0
        if flags & O_TRUNC or syscall == "creat":
            return "truncate"
        if flags & O_APPEND:
            return "append"
        if flags & O_ACCMODE or flags & O_CREAT:
            return "write"
        return "read"
    if syscall in ("mknod", "mknodat", "mkdir", "mkdirat"):
        return "create"
    return syscall or "other"


class Normalizer:
    def __init__(self, db_path: str):
        if os.path.exists(db_path):
            os.remove(db_path)
        self.db = sqlite3.connect(db_path)
        for table, cols in (("process_creation", PROC_COLS), ("file_event", FILE_COLS),
                            ("network_connection", NET_COLS), ("auditd", AUDITD_COLS)):
            coldefs = ", ".join(f'"{c}" TEXT COLLATE NOCASE' for c in cols)
            self.db.execute(f"CREATE TABLE {table} ({coldefs})")
        self.procs: dict[str, tuple[str, str]] = {}  # pid -> (image, cmdline), latest exec
        self.counts = {"events": 0, "records": 0}

    def _insert(self, table: str, cols: list[str], row: dict):
        vals = [None if row.get(c) is None else str(row.get(c)) for c in cols]
        q = ", ".join("?" for _ in cols)
        self.db.execute(f"INSERT INTO {table} VALUES ({q})", vals)

    def handle_event(self, ts: float, serial: int, records: list):
        self.counts["events"] += 1
        by_type: dict[str, list] = {}
        for rtype, fields, enr, raw in records:
            by_type.setdefault(rtype, []).append((fields, enr, raw))

        sc, sc_enr = ({}, {})
        if "SYSCALL" in by_type:
            sc, sc_enr, _ = by_type["SYSCALL"][0]
        syscall = sc_enr.get("SYSCALL", sc.get("syscall", ""))
        cwd = by_type["CWD"][0][0].get("cwd", "") if "CWD" in by_type else ""
        session = sc.get("ses")
        if session is None:  # user-space records (ADD_USER, CONFIG_CHANGE, ...) carry ses too
            for _, (fields, _, _) in ((t, r[0]) for t, r in by_type.items()):
                if "ses" in fields:
                    session = fields["ses"]
                    break
        iso = _iso(ts)
        base = {
            "timestamp": iso, "EventTime": f"{ts:.3f}", "EventId": serial, "Session": session,
            "Auid": sc.get("auid"), "Uid": sc.get("uid"), "Euid": sc.get("euid"),
            "User": sc_enr.get("UID"), "ProcessId": sc.get("pid"), "Image": sc.get("exe"),
            "Comm": sc.get("comm"), "Key": sc.get("key"), "Syscall": syscall,
        }
        success = sc.get("success")

        # auditd table: every raw record, with event context copied on
        execve_args = _execve_args(by_type["EXECVE"][0][0]) if "EXECVE" in by_type else []
        for rtype, fields, enr, raw in records:
            self.counts["records"] += 1
            row = {
                "timestamp": iso, "EventTime": f"{ts:.3f}", "EventId": serial, "Session": session or fields.get("ses"),
                "type": rtype, "key": sc.get("key", fields.get("key")), "SYSCALL": syscall,
                "success": success, "exe": sc.get("exe", fields.get("exe")),
                "comm": sc.get("comm", fields.get("comm")), "uid": sc.get("uid", fields.get("uid")),
                "auid": sc.get("auid", fields.get("auid")), "pid": sc.get("pid", fields.get("pid")),
                "ppid": sc.get("ppid"), "name": fields.get("name"), "nametype": fields.get("nametype"),
                "mode": fields.get("mode"), "cwd": cwd or None, "proctitle": fields.get("proctitle"),
                "op": fields.get("op"), "acct": fields.get("acct"), "res": fields.get("res"),
                "addr": fields.get("addr"), "hostname": fields.get("hostname"), "terminal": fields.get("terminal"),
                "audit_enabled": fields.get("audit_enabled"),
                "argc": fields.get("argc"), "raw": raw,
            }
            if rtype == "EXECVE":
                for i, a in enumerate(execve_args[:10]):
                    row[f"a{i}"] = a
            elif rtype == "SYSCALL":
                for i in range(4):
                    row[f"a{i}"] = fields.get(f"a{i}")
            self._insert("auditd", AUDITD_COLS, row)

        if not sc:
            return

        # process_creation
        if syscall in ("execve", "execveat") and success == "yes":
            cmdline = " ".join(execve_args)
            parent = self.procs.get(sc.get("ppid", ""), ("", ""))
            self._insert("process_creation", PROC_COLS, {
                **base, "ParentProcessId": sc.get("ppid"), "OriginalArgv0": execve_args[0] if execve_args else "",
                "CommandLine": cmdline, "CurrentDirectory": cwd,
                "ParentImage": parent[0] or None, "ParentCommandLine": parent[1] or None,
            })
            self.procs[sc.get("pid", "")] = (sc.get("exe", ""), cmdline)
            return

        # network_connection
        if syscall == "connect" and "SOCKADDR" in by_type:
            addr = _sockaddr(by_type["SOCKADDR"][0][0].get("saddr", ""))
            if addr:
                self._insert("network_connection", NET_COLS, {
                    **base, "Initiated": "true", "Family": addr[0], "DestinationIp": addr[1],
                    "DestinationPort": addr[2],
                    # non-blocking connect() returns EINPROGRESS (-115): neither success nor failure yet
                    "Success": "in_progress" if sc.get("exit") == "-115" else success,
                })
            return

        # file_event: only syscalls that act on files (not execve path lookups,
        # not auditctl's own netlink traffic)
        if syscall not in FILE_SYSCALLS:
            return
        fd_only = syscall in ("fchmod", "utimensat", "futimesat", "fsetxattr", "fchown", "ftruncate")
        if "PATH" not in by_type and not fd_only:
            return
        new_mode = None
        if syscall in ("chmod", "fchmod", "fchmodat"):
            arg = sc.get("a2") if syscall == "fchmodat" else sc.get("a1")
            try:
                new_mode = format(int(arg, 16) & 0o7777, "04o")
            except (TypeError, ValueError):
                pass
        explicit_times = None
        if syscall == "utimensat":
            explicit_times = "false" if sc.get("a2") in ("0", None) else "true"
        elif syscall in ("utimes", "futimesat"):
            explicit_times = "false" if sc.get("a1") in ("0", None) else "true"
        seen = set()
        paths = [f for f, _, _ in by_type.get("PATH", [])]
        # CREATE records first, so a rename over an existing file reads as rename_to
        paths.sort(key=lambda f: 0 if f.get("nametype") == "CREATE" else 1)
        if not paths and fd_only:
            # by-descriptor syscall: the kernel records no path, but the act is still visible
            self._insert("file_event", FILE_COLS, {
                **base, "Operation": _file_operation(syscall, sc, {}), "TargetFilename": None,
                "NewMode": new_mode, "ExplicitTimes": explicit_times, "Success": success,
            })
            return
        for fields in paths:
            if fields.get("nametype") == "PARENT":
                continue
            target = _resolve(fields.get("name", ""), cwd)
            if not target or target in seen or fields.get("name") in ("(null)",):
                continue
            seen.add(target)
            self._insert("file_event", FILE_COLS, {
                **base, "Operation": _file_operation(syscall, sc, fields), "TargetFilename": target,
                "NewMode": new_mode, "ExplicitTimes": explicit_times, "Success": success,
            })

    def ingest(self, lines):
        pending: "OrderedDict[tuple, list]" = OrderedDict()
        for line in lines:
            rec = parse_record(line)
            if not rec:
                continue
            rtype, ts, serial, fields, enr, raw = rec
            key = (ts, serial)
            if rtype == "EOE":
                if key in pending:
                    self.handle_event(ts, serial, pending.pop(key))
                continue
            pending.setdefault(key, []).append((rtype, fields, enr, raw))
            # single-record user-space events have no EOE; flush stale events
            while len(pending) > 64:
                (ots, oserial), recs = pending.popitem(last=False)
                self.handle_event(ots, oserial, recs)
        for (ts, serial), recs in pending.items():
            self.handle_event(ts, serial, recs)
        for table in ("process_creation", "file_event", "network_connection", "auditd"):
            self.db.execute(f'CREATE INDEX idx_{table}_ses ON {table}("Session")')
        self.db.commit()
        return self.counts


def main(argv):
    if len(argv) < 3:
        print("usage: normalize.py AUDIT_LOG DB [START_OFFSET]", file=sys.stderr)
        return 2
    log, db = argv[1], argv[2]
    offset = int(argv[3]) if len(argv) > 3 else 0
    with open(log, "r", errors="replace") as fh:
        fh.seek(offset)
        counts = Normalizer(db).ingest(fh)
    print(counts)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

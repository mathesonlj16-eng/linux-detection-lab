"""Run Sigma rules against the normalized audit data.

Each rule file is converted to SQL with pySigma's SQLite backend, choosing the
table from the rule's log source, and executed against events.db. Plain rules
return matching rows; correlation rules (for example "25 distinct ports from
one process within a minute") return alerts with their group keys. Both carry
the audit Session, which ties every hit back to the simulation that caused it.

A rule file holds either one detection rule, or one correlation rule plus the
base rule(s) it references.
"""

from __future__ import annotations

import glob
import json
import os
import re
import sqlite3
import sys
import warnings

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.rule import SigmaRule
from sigma.correlations import SigmaCorrelationRule

TABLE_FOR_CATEGORY = {
    "process_creation": "process_creation",
    "file_event": "file_event",
    "network_connection": "network_connection",
}


def _regexp(pattern, value):
    if value is None:
        return 0
    return 1 if re.search(pattern, str(value)) else 0


def table_for(rule: SigmaRule) -> str | None:
    ls = rule.logsource
    if ls.product not in (None, "linux"):
        return None
    if ls.service == "auditd":
        return "auditd"
    if ls.service == "ebpf":
        return "ebpf_event"
    return TABLE_FOR_CATEGORY.get(ls.category)


def load_rule_file(path: str):
    coll = SigmaCollection.load_ruleset([path])
    coll.resolve_rule_references()
    detections = [r for r in coll if isinstance(r, SigmaRule)]
    correlations = [r for r in coll if isinstance(r, SigmaCorrelationRule)]
    head = correlations[0] if correlations else detections[0]
    table = table_for(detections[0])
    return coll, head, table


def rule_meta(rule, path: str, table: str | None) -> dict:
    tags = [str(t) for t in (rule.tags or [])]
    if isinstance(rule, SigmaCorrelationRule) and not tags:
        for ref in rule.rules:
            tags += [str(t) for t in (ref.rule.tags or [])]
    techniques = sorted({t.split(".", 1)[1].upper() for t in tags
                         if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)})
    return {
        "id": str(rule.id), "title": rule.title, "level": str(rule.level.name.lower()) if rule.level else "",
        "status": str(rule.status.name.lower()) if rule.status else "",
        "description": (rule.description or "").strip(), "techniques": techniques,
        "kind": "correlation" if isinstance(rule, SigmaCorrelationRule) else "detection",
        "logsource": table, "file": os.path.relpath(path, os.path.dirname(os.path.dirname(path))),
        "falsepositives": [str(f) for f in (rule.falsepositives or [])],
    }


def run_rules(db_path: str, rules_dir: str):
    db = sqlite3.connect(db_path)
    db.row_factory = sqlite3.Row
    db.create_function("REGEXP", 2, _regexp, deterministic=True)
    matches, rules = [], []
    for path in sorted(glob.glob(os.path.join(rules_dir, "**", "*.yml"), recursive=True)):
        coll, head, table = load_rule_file(path)
        meta = rule_meta(head, path, table)
        rules.append(meta)
        if table is None:
            meta["error"] = "no table for this log source"
            continue
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            queries = sqliteBackend(table=table).convert(coll)
        meta["sql"] = queries
        for q in queries:
            for row in db.execute(q):
                keys = row.keys()
                if "group_keys" in keys:  # correlation alert
                    group = json.loads(row["group_keys"])
                    # correlations not grouped by Session (e.g. failed logins per account,
                    # which happen before any session exists) are attributed by time
                    matches.append({"rule_id": meta["id"], "session": str(group.get("Session", "4294967295")),
                                    "time": float(row["occurrence_time"]),
                                    "evidence": f"{row['metric_name']}={row['metric_value']} "
                                                f"over {row['event_count']} events, group {group}"})
                else:
                    sample = {k: row[k] for k in keys if row[k] not in (None, "")
                              and k not in ("timestamp", "raw", "EventId", "Auid", "Euid")}
                    matches.append({"rule_id": meta["id"], "session": str(row["Session"]),
                                    "time": float(row["EventTime"]),
                                    "evidence": json.dumps(sample)[:600]})
    return matches, rules


if __name__ == "__main__":
    m, r = run_rules(sys.argv[1], sys.argv[2])
    by_rule = {}
    for x in m:
        by_rule.setdefault(x["rule_id"], set()).add(x["session"])
    for rule in r:
        print(f"{rule['title'][:60]:<62} {rule.get('error', '')} sessions={sorted(by_rule.get(rule['id'], []))}")

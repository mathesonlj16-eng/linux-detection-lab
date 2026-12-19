"""Score detections per simulation and write the coverage reports.

Scoring, per test (one test = one audit session):
  detected        an alert-level rule (medium/high/critical) mapped to the
                  test's ATT&CK technique fired
  detected_other  an alert-level rule fired, but it is mapped to a different
                  technique (the activity was caught, the label was not)
  hunting         only low/informational rules fired: visible to a threat
                  hunter, would not page anyone
  missed          nothing fired

Per technique:
  caught   every test detected
  partial  at least one test detected (or detected_other)
  hunting  only hunting-level visibility
  missed   no rule fired for any test

Outputs (in results/): results.json, coverage.md, navigator_layer.json,
report.html, coverage.png
"""

from __future__ import annotations

import html
import json
import os
import time
from collections import defaultdict

ALERT_LEVELS = {"medium", "high", "critical"}
STATUS_COLORS = {"caught": "#0aac23", "partial": "#fbb315", "hunting": "#f18a59", "missed": "#dc3c3d"}
STATUS_LABEL = {"caught": "Caught", "partial": "Partial", "hunting": "Hunting only", "missed": "Missed"}
STATUS_ICON = {"caught": "✓", "partial": "◐", "hunting": "~", "missed": "✗"}
TEST_LABEL = {"detected": "Detected", "detected_other": "Detected (other technique)",
              "hunting": "Hunting only", "missed": "Missed"}
TACTIC_ORDER = ["execution", "persistence", "privilege-escalation", "stealth", "defense-impairment",
                "credential-access", "discovery", "lateral-movement", "collection", "command-and-control", "exfiltration",
                "impact"]
TACTIC_NAME = {"execution": "Execution", "persistence": "Persistence", "privilege-escalation": "Privilege Escalation",
               "stealth": "Stealth", "defense-impairment": "Defense Impairment",
               "credential-access": "Credential Access", "discovery": "Discovery", "lateral-movement": "Lateral Movement",
               "collection": "Collection",
               "command-and-control": "Command and Control", "exfiltration": "Exfiltration", "impact": "Impact"}


def _same_technique(rule_tech: str, test_tech: str) -> bool:
    if rule_tech == test_tech:
        return True
    # a rule tagged with a parent technique counts for its sub-techniques
    return "." not in rule_tech and test_tech.split(".")[0] == rule_tech


UNSET_SESSION = "4294967295"


def attribute(runlog: dict, matches: list):
    """Decide which simulation each rule hit belongs to.

    1. The hit's audit session is the session a test (or the baseline/chain) ran in.
    2. The hit is in a session that first appeared while a test was running, and
       the runner did not create it: a login the test caused (an SSH session).
    3. The hit has no session (sshd before login, the kernel, the audit daemon)
       and happened while a test was running. Tests run one at a time and the
       runner is idle while they do, so the window is unambiguous.
    Everything else (runner setup, cleanup, snapshot restore) is not scored.
    """
    owners, windows, runner_sessions = {}, [], set()
    items = [(t["id"], t) for t in runlog["tests"]]
    for name in ("baseline", "chain"):
        if runlog.get(name):
            items.append((name, runlog[name]))
    for owner, t in items:
        owners[t["session"]] = owner
        if "start" in t:
            windows.append((t["start"], t["end"] + 1.0, owner))
        runner_sessions.update(t.get("setup_sessions", []))
        if t.get("cleanup_session"):
            runner_sessions.add(t["cleanup_session"])
    if runlog.get("fixtures_session"):
        runner_sessions.add(runlog["fixtures_session"])
    first_seen = runlog.get("session_first_seen", {})

    def in_window(ts):
        return next((o for a, b, o in windows if a <= ts <= b), None)

    hits = defaultdict(lambda: defaultdict(list))
    for m in matches:
        ses = m["session"]
        owner = owners.get(ses)
        if owner is None and ses == UNSET_SESSION and m.get("time") is not None:
            owner = in_window(m["time"])
        elif owner is None and ses not in runner_sessions and ses in first_seen:
            owner = in_window(first_seen[ses])
        if owner:
            m["owner"] = owner
            hits[owner][m["rule_id"]].append(m["evidence"])
    return hits


def score(plan: dict, runlog: dict, matches: list, rules: list) -> dict:
    rule_by_id = {r["id"]: r for r in rules}
    hits = attribute(runlog, matches)  # owner ("test id" / "baseline" / "chain") -> rule_id -> evidence

    tests = []
    for t in runlog["tests"]:
        fired = []
        for rid, ev in hits.get(t["id"], {}).items():
            r = rule_by_id[rid]
            fired.append({"rule_id": rid, "title": r["title"], "level": r["level"], "techniques": r["techniques"],
                          "kind": r["kind"], "events": len(ev), "sample": ev[0],
                          "sensor": "ebpf" if r.get("logsource") == "ebpf_event" else "auditd",
                          "maps_to_test": any(_same_technique(x, t["technique"]) for x in r["techniques"])})
        fired.sort(key=lambda f: (not f["maps_to_test"], f["level"] not in ALERT_LEVELS, f["title"]))
        alert = [f for f in fired if f["level"] in ALERT_LEVELS]
        if any(f["maps_to_test"] for f in alert):
            outcome = "detected"
        elif alert:
            outcome = "detected_other"
        elif fired:
            outcome = "hunting"
        else:
            outcome = "missed"
        detected_by = sorted({f["sensor"] for f in alert if f["maps_to_test"]})
        tests.append({k: t[k] for k in ("id", "technique", "technique_name", "tactic", "source", "guid",
                                         "test_name", "variant", "command", "session", "exit")}
                     | {"outcome": outcome, "detected_by": detected_by, "rules_fired": fired})

    techniques = []
    for tech in plan["techniques"]:
        tt = [x for x in tests if x["technique"] == tech["technique"]]
        if not tt:
            continue
        outcomes = [x["outcome"] for x in tt]
        if all(o == "detected" for o in outcomes):
            status = "caught"
        elif any(o in ("detected", "detected_other") for o in outcomes):
            status = "partial"
        elif any(o == "hunting" for o in outcomes):
            status = "hunting"
        else:
            status = "missed"
        techniques.append({"technique": tech["technique"], "name": tech["name"], "tactic": tech["tactic"],
                           "status": status, "tests": [x["id"] for x in tt],
                           "detected_tests": sum(o == "detected" for o in outcomes)})

    baseline = runlog.get("baseline") or {}
    fp = []
    for rid, ev in hits.get("baseline", {}).items():
        r = rule_by_id[rid]
        fp.append({"rule_id": rid, "title": r["title"], "level": r["level"], "events": len(ev), "sample": ev[0]})
    fp.sort(key=lambda f: (f["level"] not in ALERT_LEVELS, f["title"]))

    first = {}
    for m in matches:
        if m.get("owner") == "chain":
            cur = first.setdefault(m["rule_id"], {"time": m["time"], "events": 0, "sample": m["evidence"]})
            cur["events"] += 1
            if m["time"] < cur["time"]:
                cur.update(time=m["time"], sample=m["evidence"])
    t0 = min((v["time"] for v in first.values()), default=0)
    chain = sorted(({"rule_id": rid, "title": rule_by_id[rid]["title"], "level": rule_by_id[rid]["level"],
                     "techniques": rule_by_id[rid]["techniques"], "t_plus": round(v["time"] - t0, 2),
                     "events": v["events"], "sample": v["sample"]} for rid, v in first.items()),
                   key=lambda x: x["t_plus"])

    test_ids = {t["id"] for t in tests}
    rule_stats = []
    for r in rules:
        owners = [o for o in hits if r["id"] in hits[o]]
        rule_stats.append({"id": r["id"], "title": r["title"], "level": r["level"], "kind": r["kind"],
                           "techniques": r["techniques"], "file": r["file"],
                           "test_sessions_hit": len([o for o in owners if o in test_ids]),
                           "baseline_hit": "baseline" in owners})

    count = lambda key, val, items: sum(1 for i in items if i[key] == val)  # noqa: E731
    summary = {
        "techniques": len(techniques),
        "techniques_caught": count("status", "caught", techniques),
        "techniques_partial": count("status", "partial", techniques),
        "techniques_hunting": count("status", "hunting", techniques),
        "techniques_missed": count("status", "missed", techniques),
        "tactics": len({t["tactic"] for t in techniques}),
        "tests": len(tests),
        "tests_detected": count("outcome", "detected", tests),
        "tests_detected_other": count("outcome", "detected_other", tests),
        "tests_hunting": count("outcome", "hunting", tests),
        "tests_missed": count("outcome", "missed", tests),
        "variants": sum(1 for t in tests if t["variant"]),
        "variants_detected": sum(1 for t in tests if t["variant"] and t["outcome"] == "detected"),
        "rules": len(rules),
        "rules_never_fired": sum(1 for r in rule_stats if r["test_sessions_hit"] == 0),
        "baseline_false_positive_rules": len(fp),
        "baseline_alert_false_positives": sum(1 for f in fp if f["level"] in ALERT_LEVELS),
        "audit_records": runlog.get("telemetry", {}).get("records"),
        "audit_events": runlog.get("telemetry", {}).get("events"),
        "attack_version": plan.get("attack_version"),
        "art_commit": plan.get("art_commit"),
        "run_date": time.strftime("%Y-%m-%d", time.gmtime(runlog.get("started", time.time()))),
    }
    summary["ebpf_events"] = runlog.get("ebpf_events")
    summary["tests_detected_by_auditd"] = sum(1 for t in tests if "auditd" in t["detected_by"])
    summary["tests_detected_only_by_ebpf"] = sum(1 for t in tests if t["detected_by"] == ["ebpf"])
    summary["rules_ebpf"] = sum(1 for r in rules if r.get("logsource") == "ebpf_event")
    summary["chain_rules_fired"] = len(chain)
    summary["chain_alerts"] = sum(1 for c in chain if c["level"] in ALERT_LEVELS)
    return {"summary": summary, "techniques": techniques, "tests": tests, "baseline_false_positives": fp,
            "chain": chain, "rules": rule_stats}


# --------------------------------------------------------------------------- writers
def _tactic_sorted(techniques):
    return sorted(techniques, key=lambda t: (TACTIC_ORDER.index(t["tactic"]), t["technique"]))


def write_markdown(res: dict, path: str):
    s = res["summary"]
    tests_by_id = {t["id"]: t for t in res["tests"]}
    lines = [
        "# Detection lab coverage results", "",
        f"Run {s['run_date']} · MITRE ATT&CK v{s['attack_version']} · Atomic Red Team `{s['art_commit'][:10]}` · "
        f"{s['audit_records']:,} audit records in {s['audit_events']:,} events", "",
        "## Summary", "",
        "| | Count |", "|---|---|",
        f"| Techniques simulated | {s['techniques']} across {s['tactics']} tactics |",
        f"| Caught (every test raised an alert) | {s['techniques_caught']} |",
        f"| Partial (some tests raised an alert) | {s['techniques_partial']} |",
        f"| Hunting only (low-severity signal, no alert) | {s['techniques_hunting']} |",
        f"| Missed | {s['techniques_missed']} |",
        f"| Tests detected / run | {s['tests_detected']} / {s['tests']} "
        f"(+{s['tests_detected_other']} caught by a rule for another technique) |",
        f"| Evasion variants detected | {s['variants_detected']} / {s['variants']} |",
        f"| Sigma rules | {s['rules']} ({s['rules_never_fired']} never fired) |",
        f"| Rules firing on the benign baseline | {s['baseline_false_positive_rules']} "
        f"({s['baseline_alert_false_positives']} at alert level) |", "",
        "## Coverage by technique", "",
        "| Tactic | Technique | Status | Tests detected | Tests |", "|---|---|---|---|---|",
    ]
    for t in _tactic_sorted(res["techniques"]):
        lines.append(f"| {TACTIC_NAME[t['tactic']]} | {t['technique']} {t['name']} | "
                     f"{STATUS_ICON[t['status']]} {STATUS_LABEL[t['status']]} | {t['detected_tests']}/{len(t['tests'])} | "
                     + ", ".join(f"`{x}`" for x in t["tests"]) + " |")
    lines += ["", "## Sensor comparison", "",
              f"auditd with Sigma rules alone raised an alert on **{s['tests_detected_by_auditd']} of {s['tests']}** tests. "
              f"The eBPF sensor ({s['rules_ebpf']} rules, {s.get('ebpf_events') or 0} events) caught "
              f"**{s['tests_detected_only_by_ebpf']}** more that auditd cannot see, for {s['tests_detected']} in total.", "",
              "| Test | auditd + Sigma | eBPF sensor |", "|---|---|---|"]
    for t in sorted(res["tests"], key=lambda x: (TACTIC_ORDER.index(x["tactic"]), x["id"])):
        eb = [f["title"] for f in t["rules_fired"] if f["sensor"] == "ebpf"]
        if eb:
            au = "alert" if "auditd" in t["detected_by"] else "no alert"
            lines.append(f"| `{t['id']}` | {au} | {'; '.join(eb)} |")
    lines += ["", "## Every test", "",
              "| Test | Variant | Outcome | Rules that fired (level) |", "|---|---|---|---|"]
    for t in sorted(res["tests"], key=lambda x: (TACTIC_ORDER.index(x["tactic"]), x["id"])):
        fired = "; ".join(f"{f['title']} ({f['level']})" for f in t["rules_fired"]) or "none"
        lines.append(f"| `{t['id']}` | {'yes' if t['variant'] else ''} | {TEST_LABEL[t['outcome']]} | {fired} |")
    lines += ["", "## Intrusion chain timeline", "",
              "simulations/intrusion_chain.sh runs a short end-to-end intrusion (recon, credential theft, tool "
              "download, cron persistence, staging, exfiltration, covering tracks) in one session. "
              "Rules in the order they first fired:", "",
              "| T+ (s) | Rule | Level | Techniques |", "|---|---|---|---|"]
    lines += [f"| {c['t_plus']:.2f} | {c['title']} | {c['level']} | {', '.join(c['techniques'])} |"
              for c in res.get("chain", [])]
    lines += ["", "## Benign baseline: rules that fired", "",
              "The baseline (simulations/baseline.sh) is ordinary admin and developer work. "
              "Anything here is a false positive.", ""]
    if res["baseline_false_positives"]:
        lines += ["| Rule | Level | Events |", "|---|---|---|"]
        lines += [f"| {f['title']} | {f['level']} | {f['events']} |" for f in res["baseline_false_positives"]]
    else:
        lines.append("None.")
    lines += ["", "## Rules", "", "| Rule | Level | Kind | Techniques | Test sessions hit | Baseline hit |",
              "|---|---|---|---|---|---|"]
    for r in sorted(res["rules"], key=lambda x: x["file"]):
        lines.append(f"| {r['title']} | {r['level']} | {r['kind']} | {', '.join(r['techniques'])} | "
                     f"{r['test_sessions_hit']} | {'yes' if r['baseline_hit'] else ''} |")
    open(path, "w").write("\n".join(lines) + "\n")
    _ = tests_by_id


def write_navigator(res: dict, path: str):
    s = res["summary"]
    entries, parents = [], set()
    for t in res["techniques"]:
        tests = [x for x in res["tests"] if x["technique"] == t["technique"]]
        comment = "; ".join(f"{x['id']}: {TEST_LABEL[x['outcome']]}" for x in tests)
        entries.append({
            "techniqueID": t["technique"], "tactic": t["tactic"], "color": STATUS_COLORS[t["status"]],
            "score": round(100 * t["detected_tests"] / len(tests)), "comment": comment, "enabled": True,
            "metadata": [{"name": "status", "value": STATUS_LABEL[t["status"]]}],
            "showSubtechniques": False,
        })
        if "." in t["technique"]:
            parents.add((t["technique"].split(".")[0], t["tactic"]))
    for p, tactic in sorted(parents):
        entries.append({"techniqueID": p, "tactic": tactic, "showSubtechniques": True, "enabled": True})
    layer = {
        "name": "Linux detection lab coverage",
        "versions": {"attack": str(s["attack_version"]).split(".")[0], "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": (f"auditd + Sigma detection coverage against Atomic Red Team simulations, run {s['run_date']}. "
                        f"Score = % of tests for the technique that raised an alert."),
        "filters": {"platforms": ["Linux"]},
        "sorting": 0,
        "layout": {"layout": "side", "showID": True, "showName": True, "expandedSubtechniques": "annotated"},
        "hideDisabled": False,
        "techniques": entries,
        "gradient": {"colors": [STATUS_COLORS["missed"], STATUS_COLORS["partial"], STATUS_COLORS["caught"]],
                     "minValue": 0, "maxValue": 100},
        "legendItems": [{"label": STATUS_LABEL[k], "color": v} for k, v in STATUS_COLORS.items()],
        "showTacticRowBackground": False,
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
    }
    json.dump(layer, open(path, "w"), indent=2)


def write_html(res: dict, path: str):
    s = res["summary"]
    e = html.escape
    by_tactic = defaultdict(list)
    for t in _tactic_sorted(res["techniques"]):
        by_tactic[t["tactic"]].append(t)
    tests_by_tech = defaultdict(list)
    for t in res["tests"]:
        tests_by_tech[t["technique"]].append(t)

    cols = []
    for tactic in TACTIC_ORDER:
        if tactic not in by_tactic:
            continue
        cells = []
        for t in by_tactic[tactic]:
            tip = "\n".join(f"{x['id']}: {TEST_LABEL[x['outcome']]}" +
                            (f" ({', '.join(f['title'] for f in x['rules_fired'][:2])})" if x["rules_fired"] else "")
                            for x in tests_by_tech[t["technique"]])
            cells.append(
                f'<a class="cell s-{t["status"]}" href="#{e(t["technique"])}" title="{e(tip)}">'
                f'<span class="icon">{STATUS_ICON[t["status"]]}</span>'
                f'<span class="tid">{e(t["technique"])}</span><span class="tname">{e(t["name"].split(": ")[-1])}</span>'
                f'<span class="frac">{t["detected_tests"]}/{len(t["tests"])}</span></a>')
        cols.append(f'<div class="col"><h3>{TACTIC_NAME[tactic]}</h3>{"".join(cells)}</div>')

    rows = []
    for t in sorted(res["tests"], key=lambda x: (TACTIC_ORDER.index(x["tactic"]), x["id"])):
        fired = "".join(f'<li><b>{e(f["title"])}</b> <span class="lvl">{e(f["level"])}</span>'
                        f'{"" if f["maps_to_test"] else " <i>(other technique)</i>"}</li>' for f in t["rules_fired"])
        rows.append(
            f'<tr id="{e(t["technique"])}"><td><code>{e(t["id"])}</code>{" <span class=var>variant</span>" if t["variant"] else ""}'
            f'<div class="sub">{e(t["test_name"])}</div></td>'
            f'<td class="o-{t["outcome"]}">{TEST_LABEL[t["outcome"]]}</td>'
            f'<td><ul>{fired or "<li>none</li>"}</ul></td></tr>')

    fps = "".join(f'<li><b>{e(f["title"])}</b> <span class="lvl">{e(f["level"])}</span></li>'
                  for f in res["baseline_false_positives"]) or "<li>none</li>"
    chain_rows = "".join(f'<tr><td>T+{c["t_plus"]:.2f}s</td><td><b>{e(c["title"])}</b></td>'
                         f'<td class="lvl">{e(c["level"])}</td><td>{e(", ".join(c["techniques"]))}</td></tr>'
                         for c in res.get("chain", [])) or "<tr><td>none</td></tr>"
    legend = "".join(f'<span class="lg"><span class="sw s-{k}">{STATUS_ICON[k]}</span>{STATUS_LABEL[k]}</span>'
                     for k in STATUS_COLORS)
    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Linux detection lab coverage</title>
<style>
:root {{ --bg:#ffffff; --fg:#0b0b0b; --muted:#5c5c5c; --line:#e7e7e7; --panel:#f6f6f6; }}
@media (prefers-color-scheme: dark) {{ :root {{ --bg:#191919; --fg:#f2f2f2; --muted:#a8a8a8; --line:#303030; --panel:#222; }} }}
body {{ background:var(--bg); color:var(--fg); font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif; margin:24px; }}
h1 {{ font-size:22px; margin:0 0 4px }} h2 {{ font-size:17px; margin:28px 0 10px }} h3 {{ font-size:12px; text-transform:uppercase; letter-spacing:.04em; color:var(--muted); margin:0 0 8px; min-height:30px }}
.meta {{ color:var(--muted) }}
.kpis {{ display:flex; gap:12px; flex-wrap:wrap; margin:16px 0 }}
.kpi {{ background:var(--panel); border-radius:8px; padding:10px 14px; min-width:120px }}
.kpi b {{ display:block; font-size:24px }}
.matrix {{ display:flex; gap:8px; overflow-x:auto; padding-bottom:6px }}
.col {{ min-width:128px; flex:1 }}
.cell {{ display:block; border-radius:6px; padding:6px 8px; margin-bottom:6px; color:#fff; text-decoration:none; position:relative }}
.cell .tid {{ font-weight:600; font-size:12px; display:block }} .cell .tname {{ font-size:12px; display:block; padding-right:18px }}
.cell .icon {{ position:absolute; right:8px; top:5px; font-weight:700 }} .cell .frac {{ font-size:11px; opacity:.9 }}
.s-caught {{ background:#0aac23 }} .s-partial {{ background:#fbb315; color:#0b0b0b }} .s-hunting {{ background:#f18a59 }} .s-missed {{ background:#dc3c3d }}
.lg {{ margin-right:14px; white-space:nowrap }} .sw {{ display:inline-block; width:18px; height:18px; border-radius:4px; text-align:center; color:#fff; font-size:12px; margin-right:5px; vertical-align:-3px }}
.sw.s-partial {{ color:#0b0b0b }}
table {{ border-collapse:collapse; width:100% }} td {{ border-top:1px solid var(--line); padding:6px 8px; vertical-align:top }}
td ul {{ margin:0; padding-left:16px }} .sub {{ color:var(--muted); font-size:12px }} .lvl {{ color:var(--muted); font-size:12px }}
.var {{ font-size:11px; border:1px solid var(--line); border-radius:4px; padding:0 4px; color:var(--muted) }}
.o-detected {{ color:#0aac23; font-weight:600 }} .o-missed {{ color:#dc3c3d; font-weight:600 }} .o-hunting, .o-detected_other {{ font-weight:600 }}
</style></head><body>
<h1>Linux detection lab: ATT&amp;CK coverage</h1>
<div class="meta">Run {s['run_date']} · real kernel audit telemetry (auditd) and an eBPF sensor (bpftrace) · {s['rules']} Sigma rules · Atomic Red Team simulations · MITRE ATT&amp;CK v{s['attack_version']}</div>
<div class="kpis">
<div class="kpi"><b>{s['techniques']}</b>techniques, {s['tactics']} tactics</div>
<div class="kpi"><b>{s['techniques_caught']}</b>caught</div>
<div class="kpi"><b>{s['techniques_partial'] + s['techniques_hunting']}</b>partial or hunting only</div>
<div class="kpi"><b>{s['techniques_missed']}</b>missed</div>
<div class="kpi"><b>{s['tests_detected']}/{s['tests']}</b>tests raised an alert</div>
<div class="kpi"><b>{s['baseline_alert_false_positives']}</b>alert-level false positives on the benign baseline</div>
<div class="kpi"><b>{s['tests_detected_by_auditd']} + {s['tests_detected_only_by_ebpf']}</b>tests caught by auditd, plus by eBPF only</div>
</div>
<div style="margin:6px 0 12px">{legend}</div>
<div class="matrix">{''.join(cols)}</div>
<h2>Every test</h2>
<table>{''.join(rows)}</table>
<h2>Intrusion chain timeline</h2>
<p class="meta">One session: recon, credential theft, tool download, cron persistence, staging, exfiltration, covering tracks.</p>
<table>{chain_rows}</table>
<h2>Rules that fired on the benign baseline</h2><ul>{fps}</ul>
</body></html>"""
    open(path, "w").write(doc)


def write_png(res: dict, path: str):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        from matplotlib.patches import FancyBboxPatch
    except ImportError:
        return
    s = res["summary"]
    by_tactic = defaultdict(list)
    for t in _tactic_sorted(res["techniques"]):
        by_tactic[t["tactic"]].append(t)
    tactics = [t for t in TACTIC_ORDER if t in by_tactic]
    rows = max(len(v) for v in by_tactic.values())
    cw, ch, gap = 1.0, 0.56, 0.06
    fig_w, fig_h = len(tactics) * 1.45 + 0.4, rows * 0.62 + 2.3
    fig, ax = plt.subplots(figsize=(fig_w, fig_h), dpi=200)
    ax.set_xlim(-0.05, len(tactics) * (cw + gap))
    ax.set_ylim(-(rows * (ch + gap)) - 0.1, 1.55)
    ax.axis("off")
    ax.text(0, 1.38, "Linux detection lab: MITRE ATT&CK coverage", fontsize=13, fontweight="bold", color="#0b0b0b")
    ax.text(0, 1.12, f"{s['techniques']} techniques · {s['tests']} attack tests · {s['rules']} Sigma rules on auditd + eBPF "
            f"· {s['tests_detected']}/{s['tests']} tests alerted · {s['baseline_alert_false_positives']} alert-level false "
            f"positives on benign baseline", fontsize=6.5, color="#5c5c5c")
    lx = 0
    for k, c in STATUS_COLORS.items():
        ax.add_patch(FancyBboxPatch((lx, 0.78), 0.13, 0.15, boxstyle="round,pad=0,rounding_size=0.03", fc=c, ec="none"))
        ax.text(lx + 0.065, 0.855, STATUS_ICON[k], fontsize=5.5, ha="center", va="center",
                color="#0b0b0b" if k == "partial" else "#ffffff", fontweight="bold")
        ax.text(lx + 0.18, 0.855, STATUS_LABEL[k], fontsize=6.5, va="center", color="#0b0b0b")
        lx += 0.9
    for i, tactic in enumerate(tactics):
        x = i * (cw + gap)
        ax.text(x, 0.4, TACTIC_NAME[tactic].replace(" ", "\n", 1) if len(TACTIC_NAME[tactic]) > 12 else TACTIC_NAME[tactic],
                fontsize=6.3, fontweight="bold", color="#5c5c5c", va="bottom")
        for j, t in enumerate(by_tactic[tactic]):
            y = -(j + 1) * (ch + gap) + gap
            c = STATUS_COLORS[t["status"]]
            ink = "#0b0b0b" if t["status"] == "partial" else "#ffffff"
            ax.add_patch(FancyBboxPatch((x, y), cw, ch, boxstyle="round,pad=0,rounding_size=0.05", fc=c, ec="none"))
            name = t["name"].split(": ")[-1]
            if len(name) > 22:
                name = name[:21] + "…"
            ax.text(x + 0.06, y + ch - 0.12, f"{t['technique']}", fontsize=6.2, fontweight="bold", color=ink, va="top")
            ax.text(x + cw - 0.06, y + ch - 0.12, f"{STATUS_ICON[t['status']]} {t['detected_tests']}/{len(t['tests'])}",
                    fontsize=5.6, color=ink, va="top", ha="right")
            ax.text(x + 0.06, y + 0.1, name, fontsize=5.2, color=ink, va="bottom")
    fig.savefig(path, bbox_inches="tight", facecolor="#ffffff")
    plt.close(fig)


def write_all(res: dict, out: str):
    json.dump(res, open(os.path.join(out, "results.json"), "w"), indent=2)
    write_markdown(res, os.path.join(out, "coverage.md"))
    write_navigator(res, os.path.join(out, "navigator_layer.json"))
    write_html(res, os.path.join(out, "report.html"))
    write_png(res, os.path.join(out, "coverage.png"))

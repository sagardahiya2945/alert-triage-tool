#!/usr/bin/env python3
"""
triage.py -- Alert Triage Tool: turn a noisy pile of security alerts into
a short, prioritised incident queue a SOC analyst can actually work.

The pipeline mirrors what a tier-1/tier-2 analyst does by hand:

  1. SUPPRESS   known false-positive patterns (vuln scanners, deployment
                accounts, backup jobs) using editable rules -- suppressed
                alerts are logged with the reason, never silently dropped.
  2. DEDUP      collapse exact-repeat alerts (same rule / host / user /
                indicators) into one alert with an occurrence count and
                first/last-seen times. SIEMs re-fire the same alert every
                few minutes; an analyst should see it once.
  3. GROUP      chain the remaining alerts into incidents: alerts on the
                same host (or user) within a time window belong to one
                incident, even across MITRE ATT&CK tactics -- that is how
                a kill chain actually unfolds on one machine.
  4. SCORE      every incident 0-100 with a transparent, published
                ruleset (base severity, asset criticality, known-bad IoC
                match, ATT&CK tactic weight, alert volume). Every point
                is explained in the output -- no black-box scores.
  5. QUEUE      emit a prioritised queue (P1-P4) as Markdown for humans
                and JSON for tooling.

Usage:
    python3 triage.py samples/alerts.json
    python3 triage.py samples/alerts.json --format json -o queue.json
    python3 triage.py alerts.csv --window 2

Only Python's standard library is used. All reference data (assets, IoCs,
suppression rules) lives in editable JSON files under data/.
"""

import argparse
import csv
import io
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

# --------------------------------------------------------------------------
# Scoring model (published in the README -- keep the two in sync)
# --------------------------------------------------------------------------

BASE_SEVERITY_POINTS = {"critical": 60, "high": 45, "medium": 30,
                        "low": 15, "info": 5}
UNKNOWN_SEVERITY_POINTS = 10

ASSET_CRITICALITY_POINTS = {"critical": 20, "high": 12, "medium": 6, "low": 2}

IOC_MATCH_POINTS = 20

# Later kill-chain stages imply more attacker progress, so they weigh more.
TACTIC_POINTS = {
    "reconnaissance": 2,
    "resource-development": 2,
    "initial-access": 8,
    "execution": 8,
    "persistence": 10,
    "privilege-escalation": 10,
    "defense-evasion": 8,
    "credential-access": 10,
    "discovery": 4,
    "lateral-movement": 10,
    "collection": 8,
    "command-and-control": 12,
    "exfiltration": 15,
    "impact": 15,
}

# ATT&CK tactic IDs (TAxxxx) accepted as aliases for the tactic names.
TACTIC_ID_ALIASES = {
    "TA0043": "reconnaissance", "TA0042": "resource-development",
    "TA0001": "initial-access", "TA0002": "execution",
    "TA0003": "persistence", "TA0004": "privilege-escalation",
    "TA0005": "defense-evasion", "TA0006": "credential-access",
    "TA0007": "discovery", "TA0008": "lateral-movement",
    "TA0009": "collection", "TA0011": "command-and-control",
    "TA0010": "exfiltration", "TA0040": "impact",
}


def frequency_points(raw_count):
    """Volume bonus: a rule that fired 50 times is not 50 separate problems,
    but it is a stronger signal than one that fired once."""
    if raw_count >= 20:
        return 10
    if raw_count >= 10:
        return 6
    if raw_count >= 5:
        return 3
    return 0


def priority_for_score(score):
    if score >= 75:
        return "P1"
    if score >= 55:
        return "P2"
    if score >= 35:
        return "P3"
    return "P4"


# --------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------

ALERT_FIELDS = ("alert_id", "timestamp", "source", "rule", "host", "user",
                "src_ip", "dst_ip", "domain", "file_hash",
                "mitre_tactic", "mitre_technique", "severity", "description")


def parse_timestamp(value):
    """Parse an ISO-8601 timestamp into an aware datetime (UTC assumed)."""
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def normalise_alert(raw):
    """Coerce a raw dict into the canonical alert shape."""
    alert = {field: str(raw.get(field, "") or "").strip() for field in ALERT_FIELDS}
    alert["severity"] = alert["severity"].lower() or "low"
    alert["dt"] = parse_timestamp(alert["timestamp"])
    return alert


def load_alerts(path):
    """Load alerts from a .json file (list of objects) or a .csv file."""
    path = Path(path)
    if path.suffix.lower() == ".csv":
        with path.open(newline="", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
    else:
        with path.open(encoding="utf-8") as fh:
            rows = json.load(fh)
    return [normalise_alert(r) for r in rows]


def load_json_file(path):
    with Path(path).open(encoding="utf-8") as fh:
        return json.load(fh)


# --------------------------------------------------------------------------
# Stage 1 -- suppression of known false positives
# --------------------------------------------------------------------------

def _rule_matches(rule, alert):
    """All conditions in a suppression rule's `match` block must hold (AND).
    `<field>_contains` does a case-insensitive substring test; any other key
    is an exact, case-insensitive field comparison."""
    for key, expected in rule.get("match", {}).items():
        if key.endswith("_contains"):
            field = key[: -len("_contains")]
            if str(expected).lower() not in alert.get(field, "").lower():
                return False
        else:
            if alert.get(key, "").lower() != str(expected).lower():
                return False
    return True


def apply_suppressions(alerts, suppression_rules):
    """Split alerts into (kept, suppressed). Each suppressed entry records
    which rule fired and why -- suppression must be auditable."""
    kept, suppressed = [], []
    for alert in alerts:
        hit = next((r for r in suppression_rules if _rule_matches(r, alert)), None)
        if hit:
            suppressed.append({
                "alert_id": alert["alert_id"],
                "timestamp": alert["timestamp"],
                "rule": alert["rule"],
                "host": alert["host"],
                "user": alert["user"],
                "suppression_id": hit.get("id", ""),
                "suppression_name": hit.get("name", ""),
                "reason": hit.get("reason", ""),
            })
        else:
            kept.append(alert)
    return kept, suppressed


# --------------------------------------------------------------------------
# Stage 2 -- deduplication
# --------------------------------------------------------------------------

DEDUP_FIELDS = ("rule", "host", "user", "src_ip", "dst_ip", "domain",
                "file_hash", "mitre_technique")


def dedup_signature(alert):
    return tuple(alert[f].lower() for f in DEDUP_FIELDS)


def deduplicate(alerts):
    """Collapse alerts with identical signatures. The survivor keeps the
    earliest timestamp and gains `count` + `last_seen`."""
    by_sig = {}
    order = []
    for alert in sorted(alerts, key=lambda a: a["dt"]):
        sig = dedup_signature(alert)
        if sig not in by_sig:
            survivor = dict(alert)
            survivor["count"] = 1
            survivor["last_seen"] = alert["timestamp"]
            survivor["alert_ids"] = [alert["alert_id"]]
            by_sig[sig] = survivor
            order.append(sig)
        else:
            survivor = by_sig[sig]
            survivor["count"] += 1
            survivor["last_seen"] = alert["timestamp"]
            survivor["alert_ids"].append(alert["alert_id"])
    return [by_sig[sig] for sig in order]


# --------------------------------------------------------------------------
# Stage 3 -- grouping into incidents
# --------------------------------------------------------------------------

def alert_entity(alert):
    """The thing an alert is *about*: host first, then user, then source IP."""
    return alert["host"] or alert["user"] or alert["src_ip"] or "unknown"


def group_incidents(alerts, window_hours=4):
    """Chain alerts per entity: within one entity, a gap longer than the
    window between consecutive alerts starts a new incident."""
    window_seconds = window_hours * 3600
    by_entity = {}
    for alert in alerts:
        by_entity.setdefault(alert_entity(alert), []).append(alert)

    incidents = []
    for entity, group in by_entity.items():
        group.sort(key=lambda a: a["dt"])
        current = [group[0]]
        for prev, cur in zip(group, group[1:]):
            if (cur["dt"] - prev["dt"]).total_seconds() > window_seconds:
                incidents.append((entity, current))
                current = [cur]
            else:
                current.append(cur)
        incidents.append((entity, current))
    return incidents


# --------------------------------------------------------------------------
# Stage 4 -- scoring
# --------------------------------------------------------------------------

def normalise_tactic(value):
    text = str(value or "").strip()
    if text.upper() in TACTIC_ID_ALIASES:
        return TACTIC_ID_ALIASES[text.upper()]
    return text.lower().replace(" ", "-").replace("_", "-")


def ioc_matches(alert, iocs):
    """Return the list of this alert's indicators found in the IoC list."""
    hits = []
    ips = {i.lower() for i in iocs.get("ips", [])}
    domains = {d.lower() for d in iocs.get("domains", [])}
    hashes = {h.lower() for h in iocs.get("hashes", [])}
    for ip in (alert["src_ip"], alert["dst_ip"]):
        if ip and ip.lower() in ips:
            hits.append(f"IP {ip}")
    if alert["domain"] and alert["domain"].lower() in domains:
        hits.append(f"domain {alert['domain']}")
    if alert["file_hash"] and alert["file_hash"].lower() in hashes:
        hits.append(f"sha256 {alert['file_hash'][:16]}…")
    return hits


def score_incident(entity, members, assets, iocs):
    """Score one incident 0-100. Returns (score, breakdown) where breakdown
    explains every point -- an analyst must be able to defend the number."""
    breakdown = []

    worst = max(members, key=lambda a: BASE_SEVERITY_POINTS.get(a["severity"], 0))
    base = BASE_SEVERITY_POINTS.get(worst["severity"], UNKNOWN_SEVERITY_POINTS)
    breakdown.append({"factor": "Base severity",
                      "points": base,
                      "detail": f"highest alert severity: {worst['severity']}"})

    asset = assets.get(entity, {})
    crit = str(asset.get("criticality", "")).lower()
    if crit in ASSET_CRITICALITY_POINTS:
        breakdown.append({"factor": "Asset criticality",
                          "points": ASSET_CRITICALITY_POINTS[crit],
                          "detail": f"{entity} asset criticality: {crit}"})
    else:
        breakdown.append({"factor": "Asset criticality", "points": 0,
                          "detail": f"{entity} not in asset inventory"})

    hits = []
    for member in members:
        hits.extend(ioc_matches(member, iocs))
    if hits:
        breakdown.append({"factor": "Known-bad IoC match",
                          "points": IOC_MATCH_POINTS,
                          "detail": "; ".join(sorted(set(hits)))})
    else:
        breakdown.append({"factor": "Known-bad IoC match", "points": 0,
                          "detail": "no indicator matches the IoC list"})

    tactic_scores = [(TACTIC_POINTS.get(normalise_tactic(m["mitre_tactic"]), 0),
                      normalise_tactic(m["mitre_tactic"])) for m in members]
    tactic_pts, tactic_name = max(tactic_scores)
    breakdown.append({"factor": "MITRE ATT&CK tactic",
                      "points": tactic_pts,
                      "detail": f"highest-weighted tactic: {tactic_name or 'n/a'}"})

    raw_count = sum(m["count"] for m in members)
    freq = frequency_points(raw_count)
    breakdown.append({"factor": "Alert volume",
                      "points": freq,
                      "detail": f"{raw_count} raw alert(s) in this incident"})

    score = max(0, min(100, sum(b["points"] for b in breakdown)))
    return score, breakdown


def build_incident(entity, members, assets, iocs):
    score, breakdown = score_incident(entity, members, assets, iocs)
    members = sorted(members, key=lambda a: a["dt"])
    return {
        "entity": entity,
        "asset": assets.get(entity, {}),
        "score": score,
        "priority": priority_for_score(score),
        "score_breakdown": breakdown,
        "first_seen": members[0]["timestamp"],
        "last_seen": max(m["last_seen"] for m in members),
        "raw_alert_count": sum(m["count"] for m in members),
        "unique_alert_count": len(members),
        "users": sorted({m["user"] for m in members if m["user"]}),
        "tactics": sorted({normalise_tactic(m["mitre_tactic"])
                           for m in members if m["mitre_tactic"]}),
        "techniques": sorted({m["mitre_technique"]
                              for m in members if m["mitre_technique"]}),
        "rules": sorted({m["rule"] for m in members}),
        "alerts": [{
            "alert_id": m["alert_id"],
            "timestamp": m["timestamp"],
            "last_seen": m["last_seen"],
            "count": m["count"],
            "source": m["source"],
            "rule": m["rule"],
            "user": m["user"],
            "src_ip": m["src_ip"],
            "dst_ip": m["dst_ip"],
            "domain": m["domain"],
            "mitre_tactic": normalise_tactic(m["mitre_tactic"]),
            "mitre_technique": m["mitre_technique"],
            "severity": m["severity"],
            "description": m["description"],
        } for m in members],
    }


# --------------------------------------------------------------------------
# Pipeline
# --------------------------------------------------------------------------

def triage(alerts, assets, iocs, suppression_rules, window_hours=4):
    kept, suppressed = apply_suppressions(alerts, suppression_rules)
    unique = deduplicate(kept)
    grouped = group_incidents(unique, window_hours)
    incidents = [build_incident(entity, members, assets, iocs)
                 for entity, members in grouped]
    incidents.sort(key=lambda i: (-i["score"], i["first_seen"]))
    for idx, incident in enumerate(incidents, start=1):
        incident["incident_id"] = f"INC-{idx:03d}"

    summary = {
        "alerts_ingested": len(alerts),
        "alerts_suppressed": len(suppressed),
        "duplicates_collapsed": len(kept) - len(unique),
        "unique_alerts": len(unique),
        "incidents_created": len(incidents),
        "by_priority": {p: sum(1 for i in incidents if i["priority"] == p)
                        for p in ("P1", "P2", "P3", "P4")},
    }
    return {"summary": summary, "incidents": incidents, "suppressed": suppressed}


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------

def render_json(result):
    return json.dumps(result, indent=2)


def render_markdown(result):
    s = result["summary"]
    out = io.StringIO()
    w = out.write
    w("# Incident Queue — Alert Triage Report\n\n")
    w("## Summary\n\n")
    w(f"- Alerts ingested: **{s['alerts_ingested']}**\n")
    w(f"- Suppressed as known false positives: **{s['alerts_suppressed']}**\n")
    w(f"- Duplicates collapsed: **{s['duplicates_collapsed']}**\n")
    w(f"- Unique alerts after dedup: **{s['unique_alerts']}**\n")
    w(f"- Incidents created: **{s['incidents_created']}** "
      f"(P1: {s['by_priority']['P1']}, P2: {s['by_priority']['P2']}, "
      f"P3: {s['by_priority']['P3']}, P4: {s['by_priority']['P4']})\n\n")

    w("## Prioritised queue\n\n")
    w("| Priority | Score | Incident | Entity | Alerts (raw/unique) | "
      "Window (UTC) | Top scoring factors |\n")
    w("|---|---|---|---|---|---|---|\n")
    for inc in result["incidents"]:
        top = sorted(inc["score_breakdown"], key=lambda b: -b["points"])[:2]
        top_text = "; ".join(f"{b['factor']} +{b['points']}"
                             for b in top if b["points"] > 0)
        w(f"| {inc['priority']} | {inc['score']} | {inc['incident_id']} | "
          f"{inc['entity']} | {inc['raw_alert_count']}/{inc['unique_alert_count']} | "
          f"{inc['first_seen']} → {inc['last_seen']} | {top_text} |\n")
    w("\n")

    for inc in result["incidents"]:
        w(f"## {inc['incident_id']} — {inc['entity']} "
          f"({inc['priority']}, score {inc['score']}/100)\n\n")
        if inc["asset"]:
            w(f"- Asset: {inc['asset'].get('type', 'unknown')} · "
              f"criticality **{inc['asset'].get('criticality', '?')}** · "
              f"owner {inc['asset'].get('owner', '?')}\n")
        w(f"- Window: {inc['first_seen']} → {inc['last_seen']} (UTC)\n")
        w(f"- Users involved: {', '.join(inc['users']) or '—'}\n")
        w(f"- MITRE ATT&CK tactics: {', '.join(inc['tactics']) or '—'}\n")
        w(f"- Techniques: {', '.join(inc['techniques']) or '—'}\n\n")
        w("**Score breakdown**\n\n")
        w("| Factor | Points | Why |\n|---|---|---|\n")
        for b in inc["score_breakdown"]:
            w(f"| {b['factor']} | +{b['points']} | {b['detail']} |\n")
        w("\n**Alerts in this incident**\n\n")
        w("| Time (UTC) | Rule | User | Source IP | Dest IP / Domain | "
          "Tactic | Technique | Severity | × |\n")
        w("|---|---|---|---|---|---|---|---|---|\n")
        for a in inc["alerts"]:
            dest = a["dst_ip"] or a["domain"] or "—"
            w(f"| {a['timestamp']} | {a['rule']} | {a['user'] or '—'} | "
              f"{a['src_ip'] or '—'} | {dest} | {a['mitre_tactic'] or '—'} | "
              f"{a['mitre_technique'] or '—'} | {a['severity']} | {a['count']} |\n")
        w("\n")

    if result["suppressed"]:
        w("## Suppressed alerts (known false positives)\n\n")
        w("| Time (UTC) | Alert | Rule | Host | Suppression | Reason |\n")
        w("|---|---|---|---|---|---|\n")
        for sup in result["suppressed"]:
            w(f"| {sup['timestamp']} | {sup['alert_id']} | {sup['rule']} | "
              f"{sup['host']} | {sup['suppression_id']} "
              f"{sup['suppression_name']} | {sup['reason']} |\n")
        w("\n")
    return out.getvalue()


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Triage security alerts into a prioritised incident queue.")
    parser.add_argument("input", help="alert file (.json or .csv)")
    parser.add_argument("--format", choices=("md", "json"), default="md",
                        help="output format (default: md)")
    parser.add_argument("-o", "--output",
                        help="write output to this file instead of stdout")
    parser.add_argument("--window", type=float, default=4,
                        help="grouping window in hours (default: 4)")
    parser.add_argument("--assets", default=str(BASE_DIR / "data" / "assets.json"))
    parser.add_argument("--iocs", default=str(BASE_DIR / "data" / "iocs.json"))
    parser.add_argument("--suppressions",
                        default=str(BASE_DIR / "data" / "suppression_rules.json"))
    args = parser.parse_args(argv)

    alerts = load_alerts(args.input)
    assets = load_json_file(args.assets)
    iocs = load_json_file(args.iocs)
    suppression_rules = load_json_file(args.suppressions)

    result = triage(alerts, assets, iocs, suppression_rules,
                    window_hours=args.window)
    text = render_json(result) if args.format == "json" else render_markdown(result)

    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
        s = result["summary"]
        print(f"Wrote {args.output}: {s['alerts_ingested']} alerts -> "
              f"{s['incidents_created']} incidents "
              f"({s['alerts_suppressed']} suppressed, "
              f"{s['duplicates_collapsed']} duplicates collapsed)",
              file=sys.stderr)
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())

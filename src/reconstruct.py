#!/usr/bin/env python3
import argparse
import json
from datetime import datetime
from pathlib import Path


def parse_ts(ts_str: str) -> datetime:
    return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))


def classify_phase(ev: dict) -> str:
    action = (ev.get("action") or "").lower()
    detail = (ev.get("detail") or "").lower()
    bytes_out = int(ev.get("bytes_out") or 0)
    if action == "login_success" and ("new asn" in detail or "185.220." in (ev.get("src_ip") or "")):
        return "Initial Access"
    if action in ("outbound_ssh", "sudo_exec"):
        return "Internal Pivot / PrivEsc"
    if action == "persistence_write" or "cron" in detail:
        return "Persistence"
    if bytes_out >= 5_000_000 or "upload" in action or "exfil" in detail:
        return "Exfiltration / Impact"
    return "Baseline / Context"


def reconstruct_timeline(events: list[dict]) -> list[dict]:
    ordered = sorted(events, key=lambda e: parse_ts(e["ts"]))
    timeline = []
    for idx, ev in enumerate(ordered, start=1):
        timeline.append({"step": idx, "ts": ev["ts"], "phase": classify_phase(ev), "source": ev.get("source"), "host": ev.get("host"), "user": ev.get("user"), "src_ip": ev.get("src_ip"), "action": ev.get("action"), "bytes_out": int(ev.get("bytes_out") or 0), "detail": ev.get("detail")})
    return timeline


def build_markdown_report(timeline: list[dict]) -> str:
    suspicious = [t for t in timeline if t["phase"] != "Baseline / Context"]
    hosts = sorted({t["host"] for t in suspicious if t.get("host")})
    users = sorted({t["user"] for t in suspicious if t.get("user")})
    total_exfil_mb = sum(t["bytes_out"] for t in suspicious) / (1024 * 1024)
    out_lines = ["# Incident Reconstruction & Root Cause Report", "", "## 1. Executive Summary", f"- **Impacted Users:** {', '.join(users) if users else 'None'}", f"- **Impacted Hosts:** {', '.join(hosts) if hosts else 'None'}", f"- **Observed Outbound Staging/Exfiltration:** {total_exfil_mb:.2f} MB", f"- **Correlated Attack Chain Steps:** {len(suspicious)}", "", "## 2. Unified UTC Timeline", "| Step | Timestamp (UTC) | Phase | Source | Host | User | Action | Detail |", "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for item in timeline:
        out_lines.append(f"| {item['step']} | {item['ts']} | {item['phase']} | {item['source']} | {item['host']} | {item['user']} | {item['action']} | {item['detail']} |")
    out_lines.extend(["", "## 3. Containment & Root Cause Recommendations", "- **Containment:** Revoke active sessions for compromised user accounts, isolate impacted hosts, disable unauthorized cron persistence, and block/monitor anomalous external egress destinations.", "- **Root Cause & Control Gaps:** Enforce phishing-resistant MFA / anomaly gating on foreign-ASN logins after failure bursts, restrict lateral SSH/service-account privilege escalation, and alert on non-standard cron writes and large outbound transfers."])
    return "\n".join(out_lines) + "\n"


def main() -> None:
    p = argparse.ArgumentParser(description="Reconstruct unified DFIR timeline and report.")
    p.add_argument("logs", type=Path, help="Path to multi-source incident JSON logs")
    p.add_argument("--out", type=Path, default=Path("reports/incident_report.md"))
    args = p.parse_args()
    events = json.loads(args.logs.read_text(encoding="utf-8"))
    timeline = reconstruct_timeline(events)
    report = build_markdown_report(timeline)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(report, encoding="utf-8")
    for t in timeline:
        print(f"{t['step']}. [{t['ts']}] [{t['phase']}] {t['source']}/{t['host']} user={t['user']} -> {t['detail']}")
    print(f"\n[+] Report written to {args.out}")


if __name__ == "__main__":
    main()

import csv
import io
import time
from collections import Counter
from typing import Any, Dict, List

from database import NetShieldDB

PERIOD_SECONDS = {
    "daily": 86400,
    "weekly": 7 * 86400,
    "monthly": 30 * 86400,
}


def build_report_summary(db: NetShieldDB, period: str = "daily") -> Dict[str, Any]:
    period_key = period.lower() if period.lower() in PERIOD_SECONDS else "daily"
    since_ts = time.time() - PERIOD_SECONDS[period_key]

    alerts = [a for a in db.list_alerts(limit=500) if float(a.get("created_at", 0)) >= since_ts]
    incidents = [i for i in db.list_incidents(limit=200) if float(i.get("created_ts", 0)) >= since_ts]
    history = db.get_traffic_history(since_ts=since_ts, limit=1000)

    by_attack = Counter(a["attack_type"] for a in alerts)
    by_severity = Counter(a["severity"] for a in alerts)
    by_protocol = Counter(a["protocol"] for a in alerts)
    by_source = Counter(a["src_ip"] for a in alerts)
    by_mitre = Counter(a["mitre_id"] for a in alerts if a.get("mitre_id"))

    total_normal = sum(int(h.get("normal_count", 0)) for h in history)
    total_threat = sum(int(h.get("threat_count", 0)) for h in history)
    total_bytes = sum(int(h.get("total_bytes", 0)) for h in history)
    avg_risk = round(sum(int(a.get("risk_score", 0)) for a in alerts) / len(alerts), 1) if alerts else 0.0

    return {
        "period": period_key,
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "total_normal_flows": total_normal,
        "total_threat_flows": total_threat,
        "total_alerts": len(alerts),
        "total_incidents": len(incidents),
        "open_incidents": sum(1 for i in incidents if i["status"] in ("open", "investigating")),
        "resolved_incidents": sum(1 for i in incidents if i["status"] in ("resolved", "closed")),
        "bandwidth_mb": round(total_bytes / (1024 * 1024), 2),
        "avg_risk_score": avg_risk,
        "attack_classification": dict(by_attack.most_common(10)),
        "severity_breakdown": dict(by_severity),
        "protocol_distribution": dict(by_protocol),
        "top_suspicious_ips": [{"ip": ip, "count": cnt} for ip, cnt in by_source.most_common(10)],
        "mitre_techniques": [{"id": mid, "count": cnt} for mid, cnt in by_mitre.most_common(10)],
        "recent_incidents": incidents[:10],
    }


def generate_alerts_csv(alerts: List[Dict[str, Any]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    header = [
        "id", "timestamp", "severity", "risk_score", "status", "attack_type",
        "detection_source", "mitre_id", "src_ip", "src_port", "dst_ip", "dst_port",
        "protocol", "app_protocol", "direction", "confidence", "duplicate_count", "reason",
    ]
    writer.writerow(header)
    for a in alerts:
        writer.writerow([a.get(k, "") for k in header])
    return buf.getvalue()


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def generate_report_pdf(summary: Dict[str, Any]) -> bytes:
    """Minimal zero-dependency valid PDF generator for NetShield security reports."""
    lines = [
        f"NetShield AI-IDS Security Report ({summary['period'].upper()})",
        f"Generated: {summary['generated_at']}",
        "-" * 72,
        f"Total Normal Flows   : {summary['total_normal_flows']}",
        f"Total Threat Flows   : {summary['total_threat_flows']}",
        f"Total Alerts         : {summary['total_alerts']}",
        f"Total Incidents      : {summary['total_incidents']} (Open: {summary['open_incidents']}, Resolved: {summary['resolved_incidents']})",
        f"Bandwidth Utilized   : {summary['bandwidth_mb']} MB",
        f"Average Risk Score   : {summary['avg_risk_score']} / 100",
        "",
        "Attack Classification:",
    ]
    for k, v in (summary["attack_classification"] or {"None": 0}).items():
        lines.append(f"  - {k}: {v}")

    lines.append("")
    lines.append("Severity Breakdown:")
    for k, v in (summary["severity_breakdown"] or {"None": 0}).items():
        lines.append(f"  - {k}: {v}")

    lines.append("")
    lines.append("Top Suspicious Source IPs:")
    if summary["top_suspicious_ips"]:
        for item in summary["top_suspicious_ips"][:8]:
            lines.append(f"  - {item['ip']}: {item['count']} alerts")
    else:
        lines.append("  - None recorded")

    lines.append("")
    lines.append("MITRE ATT&CK Techniques:")
    if summary["mitre_techniques"]:
        for item in summary["mitre_techniques"][:8]:
            lines.append(f"  - {item['id']}: {item['count']} hits")
    else:
        lines.append("  - None mapped yet")

    # Build content stream
    y = 760
    cmds = ["BT", "/F1 16 Tf", f"50 {y} Td", f"({_pdf_escape(lines[0])}) Tj", "/F1 10 Tf"]
    y -= 20
    cmds.append("0 -20 Td")
    for line in lines[1:]:
        if y < 50:
            break
        cmds.append(f"({_pdf_escape(line)}) Tj")
        cmds.append("0 -14 Td")
        y -= 14
    cmds.append("ET")
    stream = "\n".join(cmds).encode("latin-1", errors="replace")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 5 0 R >>\nendobj\n",
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n",
        f"5 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"\nendstream\nendobj\n",
    ]

    pdf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(pdf))
        pdf.extend(obj)
    xref_pos = len(pdf)
    pdf.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    pdf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        pdf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    pdf.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(pdf)

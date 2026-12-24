import ipaddress
import json
import time
import urllib.parse
import urllib.request
from typing import Any, Dict

MITRE_MAP: Dict[str, Dict[str, str]] = {
    "Normal": {"id": "", "tactic": "Benign", "name": "Normal Traffic"},
    "PortScan": {"id": "T1046", "tactic": "Discovery", "name": "Network Service Discovery"},
    "SYNFlood": {"id": "T1498.001", "tactic": "Impact", "name": "Direct Network Flood"},
    "DDoS": {"id": "T1498", "tactic": "Impact", "name": "Network Denial of Service"},
    "BruteForce": {"id": "T1110", "tactic": "Credential Access", "name": "Brute Force"},
    "ARPSpoofing": {"id": "T1557.002", "tactic": "Credential Access", "name": "ARP Cache Poisoning"},
    "DNSAnomaly": {"id": "T1071.004", "tactic": "Command and Control", "name": "DNS Tunneling / Anomaly"},
    "SuspiciousConnection": {"id": "T1071", "tactic": "Command and Control", "name": "Application Layer Protocol"},
    "DataExfiltration": {"id": "T1041", "tactic": "Exfiltration", "name": "Exfiltration Over C2 Channel"},
    "Anomaly": {"id": "T1200", "tactic": "Discovery / Anomaly", "name": "Behavioral Outlier"},
}

OUI_VENDORS: Dict[str, str] = {
    "00:1A:2B": "Ayecom / Gateway",
    "00:1B:44": "SanDisk / Embedded",
    "00:50:56": "VMware Inc.",
    "08:00:27": "Oracle VirtualBox",
    "3C:22:FB": "Apple Inc.",
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Trading",
    "D4:3D:7E": "Micro-Star / Workstation",
    "F4:5C:89": "Apple Inc.",
    "48:2C:A0": "Xiaomi / IoT",
    "A4:2B:B0": "TP-Link Technologies",
    "C8:3A:35": "Tenda / Router",
    "34:97:F6": "ASUSTek Computer",
    "00:15:5D": "Microsoft Hyper-V",
    "2C:F0:5D": "Dell Inc.",
    "70:85:C2": "Intel Corporate",
    "94:DE:80": "Giga-Byte Technology",
}

KNOWN_MALICIOUS_IPS: Dict[str, Dict[str, Any]] = {
    "185.220.101.4": {"score": 92, "country": "DE", "org": "Tor Exit Relay Cluster", "tags": ["tor-exit", "scanner", "brute-force"]},
    "45.134.26.78": {"score": 88, "country": "NL", "org": "Bulletproof Hosting AS", "tags": ["ddos-source", "c2"]},
    "103.214.12.90": {"score": 79, "country": "SG", "org": "Cloud VPS Range", "tags": ["port-scan", "recon"]},
    "91.240.118.17": {"score": 94, "country": "RU", "org": "Suspicious Hosting Network", "tags": ["botnet", "exfil-sink", "ssh-brute"]},
    "192.168.1.99": {"score": 72, "country": "LAN", "org": "Internal Network Host", "tags": ["insider-risk", "lateral-scan"]},
}

KNOWN_MALICIOUS_DOMAINS: Dict[str, Dict[str, Any]] = {
    "c2-update.example-bad.net": {"score": 95, "org": "Suspicious C2", "tags": ["c2", "exfiltration"]},
    "fastflux-dns.xyz": {"score": 86, "org": "Dynamic DNS Abuse", "tags": ["dga", "dns-tunnel"]},
}


def lookup_vendor(mac: str) -> str:
    if not mac:
        return "Unknown"
    prefix = mac.upper().replace("-", ":")[:8]
    return OUI_VENDORS.get(prefix, "Generic Network Device")


def get_mitre_info(attack_type: str) -> Dict[str, str]:
    return MITRE_MAP.get(attack_type, {"id": "T1071", "tactic": "Unknown", "name": attack_type})


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _query_abuseipdb(ip: str, api_key: str) -> Dict[str, Any] | None:
    try:
        url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={urllib.parse.quote(ip)}&maxAgeInDays=90"
        req = urllib.request.Request(url, headers={"Key": api_key, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=4) as resp:
            payload = json.loads(resp.read().decode()).get("data", {})
        score = int(payload.get("abuseConfidenceScore", 0))
        return {
            "indicator": ip,
            "indicator_type": "ip",
            "reputation": "malicious" if score >= 60 else ("suspicious" if score >= 25 else "clean"),
            "score": score,
            "country": payload.get("countryCode") or "Unknown",
            "org": payload.get("isp") or payload.get("domain") or "Unknown",
            "tags": ["abuseipdb", f"reports:{payload.get('totalReports', 0)}"],
            "source": "abuseipdb",
            "summary": f"AbuseIPDB confidence {score}% across {payload.get('totalReports', 0)} reports.",
            "checked_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
    except Exception:
        return None


def _query_virustotal(indicator: str, indicator_type: str, api_key: str) -> Dict[str, Any] | None:
    try:
        endpoint = "ip_addresses" if indicator_type == "ip" else "domains"
        url = f"https://www.virustotal.com/api/v3/{endpoint}/{urllib.parse.quote(indicator)}"
        req = urllib.request.Request(url, headers={"x-apikey": api_key, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=4) as resp:
            attrs = json.loads(resp.read().decode()).get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        mal = int(stats.get("malicious", 0))
        susp = int(stats.get("suspicious", 0))
        total = max(sum(int(v) for v in stats.values()), 1)
        score = min(100, int(((mal * 1.0 + susp * 0.5) / total) * 200))
        return {
            "indicator": indicator,
            "indicator_type": indicator_type,
            "reputation": "malicious" if mal >= 3 else ("suspicious" if (mal + susp) >= 1 else "clean"),
            "score": score,
            "country": attrs.get("country") or "Unknown",
            "org": attrs.get("as_owner") or attrs.get("registrar") or "Unknown",
            "tags": ["virustotal", f"malicious:{mal}", f"suspicious:{susp}"],
            "source": "virustotal",
            "summary": f"VirusTotal flagged by {mal} malicious and {susp} suspicious engines.",
            "checked_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
    except Exception:
        return None


def lookup_indicator(indicator: str, settings: Dict[str, Any] | None = None) -> Dict[str, Any]:
    indicator = indicator.strip()
    is_ip = _is_ip(indicator)
    indicator_type = "ip" if is_ip else "domain"
    settings = settings or {}

    if is_ip and settings.get("abuseipdb_api_key"):
        live = _query_abuseipdb(indicator, str(settings["abuseipdb_api_key"]))
        if live:
            return live

    if settings.get("virustotal_api_key"):
        live = _query_virustotal(indicator, indicator_type, str(settings["virustotal_api_key"]))
        if live:
            return live

    now_str = time.strftime("%Y-%m-%d %H:%M:%S")
    if is_ip:
        if indicator in KNOWN_MALICIOUS_IPS:
            info = KNOWN_MALICIOUS_IPS[indicator]
            score = info["score"]
            return {
                "indicator": indicator,
                "indicator_type": "ip",
                "reputation": "malicious" if score >= 75 else "suspicious",
                "score": score,
                "country": info["country"],
                "org": info["org"],
                "tags": info["tags"],
                "source": "local_intel",
                "summary": f"Matched local threat feed ({', '.join(info['tags'])}).",
                "checked_at": now_str,
            }
        ip_obj = ipaddress.ip_address(indicator)
        if ip_obj.is_private:
            return {
                "indicator": indicator,
                "indicator_type": "ip",
                "reputation": "clean",
                "score": 5,
                "country": "LAN",
                "org": "Private RFC1918 Network",
                "tags": ["internal", "rfc1918"],
                "source": "local_heuristic",
                "summary": "Private internal IP address. Monitor for lateral movement if flagged.",
                "checked_at": now_str,
            }
        return {
            "indicator": indicator,
            "indicator_type": "ip",
            "reputation": "clean",
            "score": 12,
            "country": "US",
            "org": "Public Autonomous System",
            "tags": ["public", "unlisted"],
            "source": "local_heuristic",
            "summary": "Not present in local threat feeds. Configure AbuseIPDB/VirusTotal API keys in Settings for live checks.",
            "checked_at": now_str,
        }

    low = indicator.lower()
    if low in KNOWN_MALICIOUS_DOMAINS:
        info = KNOWN_MALICIOUS_DOMAINS[low]
        return {
            "indicator": indicator,
            "indicator_type": "domain",
            "reputation": "malicious",
            "score": info["score"],
            "country": "Unknown",
            "org": info["org"],
            "tags": info["tags"],
            "source": "local_intel",
            "summary": f"Matched local malicious domain feed ({', '.join(info['tags'])}).",
            "checked_at": now_str,
        }
    suspicious_tlds = (".xyz", ".top", ".tk", ".zip", ".click", ".gq")
    score = 52 if low.endswith(suspicious_tlds) or len(low) > 38 else 10
    return {
        "indicator": indicator,
        "indicator_type": "domain",
        "reputation": "suspicious" if score >= 45 else "clean",
        "score": score,
        "country": "Global",
        "org": "DNS Heuristic",
        "tags": ["heuristic-tld"] if score >= 45 else ["unlisted"],
        "source": "local_heuristic",
        "summary": "Suspicious TLD/length pattern." if score >= 45 else "No malicious indicators found in local heuristics.",
        "checked_at": now_str,
    }

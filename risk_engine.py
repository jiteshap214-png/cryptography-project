"""
Cybersecurity Risk Assessment Engine for Nmap Scan Data
Aggregates port exposure, service version CVEs, cleartext protocol risks, and NSE
findings into quantitative risk scores, posture grades, and prioritized remediation plans.
"""

import datetime
from typing import Any, Dict, List

from .nmap_xml_parser import parse_nmap_xml
from .vuln_catalog import analyze_port_and_service


SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFORMATIONAL": 0}


def compute_risk_level(risk_score: int, critical_count: int) -> str:
    """Classify overall cybersecurity risk level."""
    if critical_count > 0 or risk_score >= 75:
        return "CRITICAL"
    if risk_score >= 50:
        return "HIGH"
    if risk_score >= 25:
        return "MODERATE"
    return "LOW"


def compute_posture_grade(posture_score: int) -> str:
    """Convert security posture score (0-100) into letter grade."""
    if posture_score >= 95:
        return "A+"
    if posture_score >= 85:
        return "A"
    if posture_score >= 70:
        return "B"
    if posture_score >= 55:
        return "C"
    if posture_score >= 40:
        return "D"
    return "F"


def _assess_single_host(host: Dict[str, Any]) -> Dict[str, Any]:
    """Compute findings and 4-dimension risk metrics for a single scanned host."""
    host_findings: List[Dict[str, Any]] = []
    open_ports = host.get("open_ports", [])

    for port_info in open_ports:
        port_findings = analyze_port_and_service(port_info)
        for pf in port_findings:
            pf_copy = dict(pf)
            pf_copy["host"] = host.get("display_name", host.get("ip", "Unknown"))
            pf_copy["host_ip"] = host.get("ip", "")
            host_findings.append(pf_copy)

    # Deduplicate by finding_id
    seen = set()
    unique_findings: List[Dict[str, Any]] = []
    for f in host_findings:
        fid = f["finding_id"]
        if fid not in seen:
            seen.add(fid)
            unique_findings.append(f)

    unique_findings.sort(
        key=lambda x: (SEVERITY_ORDER.get(x["severity"], 0), x.get("cvss_score", 0.0)),
        reverse=True,
    )

    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFORMATIONAL": 0}
    max_cvss = 0.0
    cleartext_hits = 0
    vuln_hits = 0
    segmentation_hits = 0

    for item in unique_findings:
        sev = item.get("severity", "LOW").upper()
        if sev in sev_counts:
            sev_counts[sev] += 1
        cvss = float(item.get("cvss_score", 0.0))
        if cvss > max_cvss:
            max_cvss = cvss

        cat = item.get("category", "")
        if "Cleartext" in cat or "Cryptographic" in cat:
            cleartext_hits += 1
        if "Vulnerable" in cat or "CVE" in cat:
            vuln_hits += 1
        if "Database" in cat or "Remote Administration" in cat or "Container" in cat or "File Sharing" in cat:
            segmentation_hits += 1

    # Dimension Risk Scores (0 = safe, 100 = severe exposure)
    open_count = len(open_ports)
    # 1. Attack Surface Exposure
    surface_risk = min(100, open_count * 10 + sev_counts["HIGH"] * 8 + sev_counts["MEDIUM"] * 4)
    if open_count == 1 and open_ports[0]["port"] == 443:
        surface_risk = 8

    # 2. Service & CVE Vulnerability Risk
    vuln_risk = min(100, int(round(max_cvss * 8.5 + vuln_hits * 12)))

    # 3. Encryption & Cleartext Risk
    crypto_risk = min(100, cleartext_hits * 30)

    # 4. Network Segmentation & Admin/DB Exposure Risk
    seg_risk = min(100, segmentation_hits * 28 + sev_counts["CRITICAL"] * 12)

    # Weighted Composite Risk Score (0-100)
    composite_risk = int(round(
        0.25 * surface_risk +
        0.35 * vuln_risk +
        0.20 * crypto_risk +
        0.20 * seg_risk
    ))
    composite_risk = max(0, min(100, composite_risk))

    # Boost floor if critical findings exist
    if sev_counts["CRITICAL"] > 0 and composite_risk < 70:
        composite_risk = min(100, 70 + sev_counts["CRITICAL"] * 5)

    posture_score = max(0, 100 - composite_risk)
    risk_level = compute_risk_level(composite_risk, sev_counts["CRITICAL"])
    grade = compute_posture_grade(posture_score)

    return {
        "ip": host.get("ip", ""),
        "hostname": host.get("hostname", ""),
        "display_name": host.get("display_name", ""),
        "state": host.get("state", "up"),
        "mac_address": host.get("mac_address", ""),
        "mac_vendor": host.get("mac_vendor", ""),
        "top_os": host.get("top_os", "Unidentified OS"),
        "os_matches": host.get("os_matches", []),
        "open_port_count": open_count,
        "filtered_count": host.get("filtered_count", 0),
        "closed_count": host.get("closed_count", 0),
        "ports": host.get("ports", []),
        "open_ports": open_ports,
        "risk_score": composite_risk,
        "posture_score": posture_score,
        "grade": grade,
        "risk_level": risk_level,
        "max_cvss": round(max_cvss, 1),
        "severity_counts": sev_counts,
        "dimensions": {
            "attack_surface": surface_risk,
            "vulnerability_cvss": vuln_risk,
            "cleartext_crypto": crypto_risk,
            "segmentation_access": seg_risk,
        },
        "findings": unique_findings,
    }


def assess_nmap_xml(xml_content: str, source_label: str = "Nmap XML Upload") -> Dict[str, Any]:
    """
    Parse an Nmap XML report and execute comprehensive cybersecurity risk assessment.
    """
    parsed = parse_nmap_xml(xml_content)
    assessed_hosts = [_assess_single_host(h) for h in parsed["hosts"]]

    # Aggregate multi-host metrics
    all_findings: List[Dict[str, Any]] = []
    total_open_ports = 0
    agg_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFORMATIONAL": 0}
    max_cvss = 0.0

    for ah in assessed_hosts:
        total_open_ports += ah["open_port_count"]
        if ah["max_cvss"] > max_cvss:
            max_cvss = ah["max_cvss"]
        for k, v in ah["severity_counts"].items():
            agg_sev[k] += v
        all_findings.extend(ah["findings"])

    all_findings.sort(
        key=lambda x: (SEVERITY_ORDER.get(x["severity"], 0), x.get("cvss_score", 0.0)),
        reverse=True,
    )

    host_count = len(assessed_hosts)
    avg_risk = sum(h["risk_score"] for h in assessed_hosts) / host_count
    peak_risk = max(h["risk_score"] for h in assessed_hosts)
    # Blend peak and average risk so one critical host isn't masked in multi-host scans
    overall_risk_score = int(round(0.6 * peak_risk + 0.4 * avg_risk))
    if agg_sev["CRITICAL"] > 0 and overall_risk_score < 75:
        overall_risk_score = min(100, 75 + min(20, agg_sev["CRITICAL"] * 3))
    overall_risk_score = max(0, min(100, overall_risk_score))

    posture_score = max(0, 100 - overall_risk_score)
    risk_level = compute_risk_level(overall_risk_score, agg_sev["CRITICAL"])
    grade = compute_posture_grade(posture_score)

    # Aggregate 4 Risk Dimensions (peak-weighted)
    def _agg_dim(key: str) -> int:
        vals = [h["dimensions"][key] for h in assessed_hosts]
        return int(round(0.6 * max(vals) + 0.4 * (sum(vals) / len(vals))))

    dimensions = [
        {"axis": "Attack Surface Exposure", "risk": _agg_dim("attack_surface")},
        {"axis": "CVE & Version Risk", "risk": _agg_dim("vulnerability_cvss")},
        {"axis": "Cleartext & Crypto", "risk": _agg_dim("cleartext_crypto")},
        {"axis": "Segmentation & Admin", "risk": _agg_dim("segmentation_access")},
    ]

    # Target summary label
    if host_count == 1:
        target_summary = assessed_hosts[0]["display_name"]
    else:
        target_summary = f"{host_count} Hosts ({assessed_hosts[0]['ip']} ...)"

    # Executive Summary
    if risk_level in ("CRITICAL", "HIGH"):
        exec_summary = (
            f"Nmap cybersecurity risk assessment of {target_summary} identified {total_open_ports} open port(s) "
            f"across {host_count} host(s), yielding an Overall Risk Score of {overall_risk_score}/100 ({risk_level} RISK, "
            f"Posture Grade {grade}). Peak CVSS v3.1 score is {max_cvss}. Immediate remediation is required for "
            f"{agg_sev['CRITICAL']} Critical and {agg_sev['HIGH']} High severity exposures."
        )
    elif risk_level == "MODERATE":
        exec_summary = (
            f"Assessment of {target_summary} detected {total_open_ports} open port(s) with Moderate Risk "
            f"({overall_risk_score}/100, Posture Grade {grade}). Address exposed non-essential ports and enforce "
            f"transport encryption to achieve hardened baseline compliance."
        )
    else:
        exec_summary = (
            f"Assessment of {target_summary} demonstrates a strong, minimal attack surface ({total_open_ports} open port(s), "
            f"Risk Score {overall_risk_score}/100, Posture Grade {grade}). Only hardened essential services are exposed."
        )

    return {
        "target": target_summary,
        "source": source_label,
        "timestamp": datetime.datetime.utcnow().isoformat(),
        "scan_meta": parsed["scan_meta"],
        "elapsed": parsed["elapsed"],
        "scan_summary": parsed["summary"],
        "host_count": host_count,
        "total_open_ports": total_open_ports,
        "risk_score": overall_risk_score,
        "posture_score": posture_score,
        "grade": grade,
        "risk_level": risk_level,
        "max_cvss": round(max_cvss, 1),
        "severity_counts": agg_sev,
        "dimensions": dimensions,
        "executive_summary": exec_summary,
        "hosts": assessed_hosts,
        "findings": all_findings,
    }

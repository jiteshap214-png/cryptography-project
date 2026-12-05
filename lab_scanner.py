"""
Safe Authorized Local/Private-Network Port Audit & URL Service Assessment
- Accepts IPv4 addresses, hostnames, and full URLs (http:// or https://).
- Loopback / RFC1918 private lab targets: executes Nmap CLI (if installed) or
  built-in Python TCP connect + banner audit across common ports (plus any explicit URL port).
- Public URLs / domains: performs a safe single-endpoint HTTP/TLS & declared-port
  service assessment (without multi-port scanning external networks) and emits
  Nmap-compatible XML for unified cybersecurity risk scoring.
"""

import ipaddress
import os
import re
import shutil
import socket
import ssl
import subprocess
import time
import urllib.request
from urllib.parse import urlparse
from xml.sax.saxutils import escape
from typing import Any, Dict, List, Optional, Tuple


COMMON_AUDIT_PORTS: List[Tuple[int, str]] = [
    (21, "ftp"),
    (22, "ssh"),
    (23, "telnet"),
    (25, "smtp"),
    (53, "domain"),
    (80, "http"),
    (110, "pop3"),
    (111, "rpcbind"),
    (135, "msrpc"),
    (139, "netbios-ssn"),
    (143, "imap"),
    (443, "https"),
    (445, "microsoft-ds"),
    (1433, "ms-sql-s"),
    (2049, "nfs"),
    (2375, "docker"),
    (3306, "mysql"),
    (3389, "ms-wbt-server"),
    (5432, "postgresql"),
    (5900, "vnc"),
    (6379, "redis"),
    (8080, "http-proxy"),
    (8443, "https-alt"),
    (9200, "wap-wsp"),
    (27017, "mongod"),
]

VALID_HOST_RE = re.compile(r"^[a-zA-Z0-9.\-]+$")


def find_nmap_binary() -> Optional[str]:
    """Locate installed Nmap executable on Windows/Linux/macOS without shell calls."""
    on_path = shutil.which("nmap")
    if on_path:
        return on_path
    candidates = [
        r"C:\Program Files (x86)\Nmap\nmap.exe",
        r"C:\Program Files\Nmap\nmap.exe",
        "/usr/bin/nmap",
        "/usr/local/bin/nmap",
    ]
    for path in candidates:
        if os.path.isfile(path):
            return path
    return None


def parse_target_input(raw_target: str) -> Dict[str, Any]:
    """
    Parse an IP address, hostname, or URL (e.g. https://example.com:8443/app)
    into normalized host, scheme, explicit port, and URL flag.
    """
    cleaned = (raw_target or "").strip()
    if not cleaned:
        raise ValueError("Target IP, hostname, or URL is required.")

    is_url = "://" in cleaned or "/" in cleaned or ":" in cleaned
    if "://" in cleaned:
        parsed = urlparse(cleaned)
    elif "/" in cleaned or ":" in cleaned:
        parsed = urlparse(f"http://{cleaned}")
    else:
        parsed = None

    if parsed is not None:
        hostname = (parsed.hostname or "").strip()
        scheme = (parsed.scheme or "http").lower()
        try:
            explicit_port = parsed.port
        except ValueError as exc:
            raise ValueError(f"Invalid port in URL '{cleaned}'.") from exc
    else:
        hostname = cleaned
        scheme = ""
        explicit_port = None

    if not hostname or not VALID_HOST_RE.match(hostname):
        raise ValueError("Invalid target format. Provide a valid IPv4 address, hostname, or URL.")

    is_ip = False
    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        is_ip = False

    return {
        "raw": cleaned,
        "hostname": hostname,
        "scheme": scheme,
        "explicit_port": explicit_port,
        "is_url": is_url,
        "is_ip": is_ip,
    }


def validate_authorized_lab_target(target: str) -> str:
    """
    Validate that the target resolves to a loopback or RFC1918 private lab address.
    Public IP addresses are blocked from active multi-port probing.
    """
    info = parse_target_input(target)
    hostname = info["hostname"]

    try:
        resolved_ip = socket.gethostbyname(hostname)
        ip_obj = ipaddress.ip_address(resolved_ip)
    except Exception as exc:
        raise ValueError(f"Could not resolve target '{hostname}': {exc}") from exc

    if not (ip_obj.is_loopback or ip_obj.is_private):
        raise ValueError(
            f"Active multi-port scanning is restricted to loopback and RFC1918 private lab IP ranges "
            f"(resolved {resolved_ip}). For external hosts, upload an authorized `nmap -sV -oX report.xml` "
            f"file or provide a full http(s):// URL for single-endpoint web service assessment."
        )

    return resolved_ip


def _probe_port_banner(ip: str, port: int, timeout: float = 0.35) -> Optional[str]:
    """Perform a single safe TCP connect check and passive banner read."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        if sock.connect_ex((ip, port)) != 0:
            return None
        banner = ""
        try:
            sock.settimeout(0.3)
            data = sock.recv(256)
            if data:
                banner = data.decode("utf-8", errors="ignore").strip().splitlines()[0][:80]
        except Exception:
            pass
        return banner
    except Exception:
        return None
    finally:
        sock.close()


def _python_fallback_scan_to_xml(target_host: str, resolved_ip: str, ports: List[Tuple[int, str]]) -> str:
    """Run safe Python TCP connect audit and emit standard Nmap-compatible XML."""
    start_ts = time.time()
    open_entries = []

    for port, default_svc in ports:
        banner = _probe_port_banner(resolved_ip, port)
        if banner is not None:
            product = ""
            version = ""
            if banner.startswith("SSH-"):
                product = "OpenSSH"
                parts = banner.split("-")
                if len(parts) >= 3:
                    version = parts[2].split()[0]
            elif "HTTP/" in banner:
                product = "HTTP Service"
            open_entries.append({
                "port": port,
                "service": default_svc,
                "product": product,
                "version": version,
                "extrainfo": banner if not product else "",
            })

    elapsed = round(time.time() - start_ts, 2)
    ports_xml = []
    for entry in open_entries:
        svc_attrs = f'name="{escape(entry["service"])}"'
        if entry["product"]:
            svc_attrs += f' product="{escape(entry["product"])}"'
        if entry["version"]:
            svc_attrs += f' version="{escape(entry["version"])}"'
        if entry["extrainfo"]:
            svc_attrs += f' extrainfo="{escape(entry["extrainfo"])}"'
        ports_xml.append(
            f'      <port protocol="tcp" portid="{entry["port"]}">'
            f'<state state="open" reason="syn-ack"/>'
            f'<service {svc_attrs}/></port>'
        )

    closed_count = max(0, len(ports) - len(open_entries))
    hostname_xml = (
        f'<hostname name="{escape(target_host)}" type="user"/>' if target_host != resolved_ip else ""
    )

    return f"""<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="python-socket-audit" args="tcp-connect --top-ports {len(ports)} {escape(target_host)}" startstr="{time.ctime()}" version="1.0" xmloutputversion="1.05">
  <host>
    <status state="up" reason="tcp-connect-probe"/>
    <address addr="{escape(resolved_ip)}" addrtype="ipv4"/>
    <hostnames>{hostname_xml}</hostnames>
    <ports>
      <extraports state="closed" count="{closed_count}"/>
{chr(10).join(ports_xml)}
    </ports>
  </host>
  <runstats>
    <finished elapsed="{elapsed}" summary="Built-in TCP Audit completed: 1 IP address (1 host up) scanned in {elapsed} seconds"/>
  </runstats>
</nmaprun>"""


def _assess_public_url_endpoint(info: Dict[str, Any]) -> Dict[str, str]:
    """
    Safely inspect a single public URL endpoint (HTTP headers / TLS version / declared port)
    without multi-port scanning external networks, returning Nmap-compatible XML.
    """
    hostname = info["hostname"]
    scheme = info["scheme"] or "https"
    port = info["explicit_port"] or (443 if scheme == "https" else 80)
    target_url = info["raw"] if "://" in info["raw"] else f"{scheme}://{hostname}"
    start_ts = time.time()

    try:
        resolved_ip = socket.gethostbyname(hostname)
    except Exception:
        resolved_ip = hostname

    server_banner = ""
    product = ""
    version = ""
    notes: List[str] = []

    try:
        req = urllib.request.Request(target_url, method="HEAD", headers={"User-Agent": "NmapRiskSOC-Auditor/1.0"})
        ctx = ssl.create_default_context() if scheme == "https" else None
        with urllib.request.urlopen(req, timeout=3.5, context=ctx) as resp:
            srv = resp.headers.get("Server", "")
            if srv:
                server_banner = srv
                parts = srv.split("/", 1)
                product = parts[0].strip()
                if len(parts) > 1:
                    version = parts[1].split()[0].strip()
            notes.append(f"HTTP {resp.status} reachable")
            if not resp.headers.get("Strict-Transport-Security") and scheme == "https":
                notes.append("HSTS header missing")
    except Exception as exc:
        notes.append(f"Endpoint probe offline/restricted ({type(exc).__name__}); assessed declared URL service profile")

    svc_name = "https" if (scheme == "https" or port == 443) else ("http-proxy" if port in (8080, 8000, 3000) else "http")
    tunnel_attr = ' tunnel="ssl"' if scheme == "https" else ""
    svc_attrs = f'name="{escape(svc_name)}"{tunnel_attr}'
    if product:
        svc_attrs += f' product="{escape(product)}"'
    if version:
        svc_attrs += f' version="{escape(version)}"'
    if server_banner:
        svc_attrs += f' extrainfo="{escape(server_banner)}"'

    elapsed = round(time.time() - start_ts, 2)
    note_text = "; ".join(notes)
    xml_out = f"""<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="url-service-audit" args="url-endpoint-audit {escape(target_url)}" startstr="{time.ctime()}" version="1.0" xmloutputversion="1.05">
  <host>
    <status state="up" reason="url-endpoint-check"/>
    <address addr="{escape(resolved_ip)}" addrtype="ipv4"/>
    <hostnames><hostname name="{escape(hostname)}" type="user"/></hostnames>
    <ports>
      <port protocol="tcp" portid="{port}">
        <state state="open" reason="url-endpoint"/>
        <service {svc_attrs}/>
        <script id="http-service-audit" output="{escape(note_text)}"/>
      </port>
    </ports>
  </host>
  <runstats>
    <finished elapsed="{elapsed}" summary="URL Service Audit completed for {escape(target_url)} in {elapsed} seconds"/>
  </runstats>
</nmaprun>"""

    return {
        "engine": "URL Service & Port Endpoint Auditor (Nmap XML Compatible)",
        "resolved_ip": resolved_ip,
        "xml": xml_out,
    }


def run_authorized_lab_scan(target: str, profile: str = "standard") -> Dict[str, str]:
    """
    Execute an authorized private-lab port audit (IP, hostname, or local URL)
    or a safe single-endpoint URL service assessment for external URLs.
    """
    info = parse_target_input(target)
    hostname = info["hostname"]
    explicit_port = info["explicit_port"]

    # Check whether target resolves to loopback/private lab IP
    is_private_or_loopback = False
    resolved_ip = None
    try:
        resolved_ip = socket.gethostbyname(hostname)
        ip_obj = ipaddress.ip_address(resolved_ip)
        is_private_or_loopback = ip_obj.is_loopback or ip_obj.is_private
    except Exception:
        is_private_or_loopback = False

    # Public raw IP (without URL) remains blocked from multi-port scanning
    if info["is_ip"] and not info["is_url"] and not is_private_or_loopback:
        validate_authorized_lab_target(target)

    # Public URL or domain name: perform safe single-endpoint URL service audit
    if not is_private_or_loopback:
        if info["is_url"] or not info["is_ip"]:
            return _assess_public_url_endpoint(info)
        validate_authorized_lab_target(target)

    nmap_bin = find_nmap_binary()
    if nmap_bin:
        args = [nmap_bin, "-sT", "-Pn", "-oX", "-"]
        if explicit_port:
            args.extend(["-p", f"21,22,80,443,3306,8080,{explicit_port}", "-sV", "-T4"])
        elif profile == "quick":
            args.extend(["--top-ports", "20", "-T4"])
        elif profile == "service":
            args.extend(["-sV", "--top-ports", "50", "-T4"])
        else:
            args.extend(["-sV", "--top-ports", "25", "-T4"])
        args.append(resolved_ip)

        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=45,
            shell=False,
        )
        if proc.returncode == 0 and "<nmaprun" in proc.stdout:
            return {
                "engine": f"Nmap CLI ({nmap_bin})",
                "resolved_ip": resolved_ip,
                "xml": proc.stdout,
            }

    # Python TCP Connect Audit Fallback
    ports = list(COMMON_AUDIT_PORTS[:15] if profile == "quick" else COMMON_AUDIT_PORTS)
    if explicit_port and all(p != explicit_port for p, _ in ports):
        svc_hint = "https" if info["scheme"] == "https" else "http"
        ports.append((explicit_port, svc_hint))

    xml_output = _python_fallback_scan_to_xml(hostname, resolved_ip, ports)
    return {
        "engine": "Built-in Python TCP Connect & Banner Auditor (Nmap XML Compatible)",
        "resolved_ip": resolved_ip,
        "xml": xml_output,
    }

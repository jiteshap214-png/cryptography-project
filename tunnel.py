"""
Instant Public HTTPS Tunnel for Nmap Cybersecurity Risk Assessment Web App
Exposes local port 8090 via OpenSSH localhost.run for quick live demos.
"""

import os
import re
import subprocess
import sys
import time

PUBLIC_URL_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "public_url.txt")


def start_tunnel(local_port: int = 8090) -> None:
    print(f"[*] Starting public HTTPS tunnel to http://127.0.0.1:{local_port} ...")
    cmd = [
        "ssh",
        "-T",
        "-o", "StrictHostKeyChecking=no",
        "-o", "ServerAliveInterval=30",
        "-R", f"80:127.0.0.1:{local_port}",
        "nokey@localhost.run",
    ]

    while True:
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            for line in proc.stdout:
                line_str = line.strip()
                match = re.search(r"https://[a-zA-Z0-9\-\.]+\.lhr\.life", line_str)
                if match:
                    public_url = match.group(0)
                    with open(PUBLIC_URL_FILE, "w", encoding="utf-8") as f:
                        f.write(public_url)
                    print("\n" + "=" * 72)
                    print("  PUBLIC HTTPS DEMO URL READY")
                    print("=" * 72)
                    print(f"\n  {public_url}\n")
                    print("=" * 72 + "\n")
                    sys.stdout.flush()
            proc.wait()
            print("[!] Tunnel closed. Reconnecting in 3 seconds...")
            time.sleep(3)
        except KeyboardInterrupt:
            print("\n[*] Tunnel stopped.")
            break
        except Exception as exc:
            print(f"[!] Tunnel error: {exc}. Retrying in 5 seconds...")
            time.sleep(5)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8090
    start_tunnel(port)

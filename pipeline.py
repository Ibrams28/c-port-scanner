import json
import subprocess
import sys
from pathlib import Path

BASE_DIR = Path.home()
SCANNER_BIN = BASE_DIR / "c-port-scanner" / "c-port-scanner"
WEBSEC_SCRIPT = BASE_DIR / "websec-auditor" / "main.py"

def run_pipeline(target: str, start_port: int = 1, end_port: int = 1024):
    scan_json = BASE_DIR / "c-port-scanner" / f"scan_{target}.json"
    urls_txt = BASE_DIR / "c-port-scanner" / f"urls_{target}.txt"
    audit_report = BASE_DIR / "c-port-scanner" / f"audit_{target}.json"

    print(f"\n[1/3] Scan réseau bas niveau (C) sur {target} (ports {start_port}-{end_port})...")
    subprocess.run(
        [str(SCANNER_BIN), "-t", target, "-s", str(start_port), "-e", str(end_port), "-T", "100", "-w", "500", "-o", str(scan_json)],
        check=True
    )

    with open(scan_json, "r", encoding="utf-8") as f:
        data = json.load(f)

    web_urls = []
    for item in data.get("open_ports", []):
        port = item["port"]
        service = item.get("service", "").lower()
        banner = item.get("banner", "")
        if "http" in service or "HTTP/" in banner or port in (80, 443, 8000, 8080, 8443):
            scheme = "https" if (port in (443, 8443) or "https" in service) else "http"
            web_urls.append(f"{scheme}://{target}:{port}")

    if not web_urls:
        print("[2/3] Aucun service web ouvert détecté. Fin du pipeline.")
        return

    with open(urls_txt, "w", encoding="utf-8") as f:
        f.write("\n".join(web_urls) + "\n")

    print(f"[2/3] {len(web_urls)} service(s) web détecté(s) -> {web_urls}")
    print(f"[3/3] Lancement de l'audit applicatif (Python)...")
    subprocess.run(
        [sys.executable, str(WEBSEC_SCRIPT), "-f", str(urls_txt), "-o", str(audit_report)],
        check=False
    )
    print(f"\n[OK] Pipeline terminé. Rapport d'audit sauvegardé dans : {audit_report}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 pipeline.py <cible> [port_debut] [port_fin]")
        sys.exit(1)
    target_arg = sys.argv[1]
    start_arg = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    end_arg = int(sys.argv[3]) if len(sys.argv) > 3 else 1024
    run_pipeline(target_arg, start_arg, end_arg)

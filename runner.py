"""Main scan runner. Every scan passes the scope gate before anything runs."""
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from scope import check_target

RESULTS_DIR = Path("results")
NUCLEI_TIMEOUT_SECONDS = 600  # hard stop so a scan can't run forever


def run_nuclei(host: str) -> list[dict]:
    """Run Nuclei against one host and return its findings as a list."""
    cmd = [
        "nuclei",
        "-u", f"https://{host}",
        "-jsonl",
        "-severity", "low,medium,high,critical",
        "-rate-limit", "10",
        "-silent",
    ]
    proc = subprocess.run(
        cmd, capture_output=True, text=True, timeout=NUCLEI_TIMEOUT_SECONDS
    )
    findings = []
    for line in proc.stdout.splitlines():
        if line.strip():
            findings.append(json.loads(line))
    return findings


def summarize(host: str, findings: list[dict]) -> str:
    """Turn raw findings into a short plain-language report."""
    lines = [f"Security scan for {host}",
             f"Run at {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC", ""]
    if not findings:
        lines.append("No issues found by the checks run.")
        return "\n".join(lines)

    for level in ["critical", "high", "medium", "low"]:
        for f in findings:
            info = f.get("info", {})
            if info.get("severity") != level:
                continue
            lines.append(f"[{level.upper()}] {info.get('name', 'Unnamed finding')}")
            lines.append(f"  Where: {f.get('matched-at', '')}")
            if info.get("description"):
                lines.append(f"  What it means: {info['description']}")
            lines.append("")
    return "\n".join(lines)


def scan(target: str) -> Path:
    """Gate check, scan, save raw and readable reports."""
    host = check_target(target)  # raises if not allowlisted
    findings = run_nuclei(host)

    RESULTS_DIR.mkdir(exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    base = RESULTS_DIR / f"{host}-{stamp}"

    base.with_suffix(".json").write_text(json.dumps(findings, indent=2))
    report_path = base.with_suffix(".txt")
    report_path.write_text(summarize(host, findings))
    return report_path


if __name__ == "__main__":
    import sys
    print(scan(sys.argv[1]))

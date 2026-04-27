"""
cve_scanner.py  --  SecureGate dependency vulnerability scanner

Parses requirements.txt, package.json, and go.mod files, then queries
OSV.dev for known CVEs against each pinned version. OSV is free to use
and doesn't need an API key, which keeps setup simple.

CVSS scores come back from the OSV response. Anything >= 7.0 is treated
as HIGH or CRITICAL and will trip the gate. You can adjust that threshold
in gate_policy.rego (or the Python fallback in gate.py).
"""

import json
import re
import sys
import time
import argparse
import urllib.request
import urllib.error
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import List, Dict, Optional, Tuple
import os


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class Dependency:
    name:        str
    version:     str
    ecosystem:   str   # "PyPI", "npm", "Go"
    source_file: str


@dataclass
class CVEFinding:
    dep_name:      str
    dep_version:   str
    cve_id:        str
    aliases:       List[str]
    severity:      str           # CRITICAL / HIGH / MEDIUM / LOW
    cvss_score:    float
    summary:       str
    fixed_version: Optional[str]
    source_file:   str
    remediation:   str


# ---------------------------------------------------------------------------
# Dependency file parsers
# ---------------------------------------------------------------------------

def parse_requirements_txt(path: Path) -> List[Dependency]:
    deps = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # Only handle pinned versions (==) -- ranges can't be looked up precisely.
        m = re.match(r"^([A-Za-z0-9_\-\.]+)\s*(?:==|===)\s*([^\s;,]+)", line)
        if m:
            deps.append(Dependency(
                name=m.group(1).lower().replace("_", "-"),
                version=m.group(2),
                ecosystem="PyPI",
                source_file=str(path),
            ))
    return deps


def parse_package_json(path: Path) -> List[Dependency]:
    deps = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return deps
    for section in ("dependencies", "devDependencies"):
        for name, version_spec in data.get(section, {}).items():
            # Strip semver range operators so we get a bare version number.
            version = re.sub(r"^[\^~>=<]", "", version_spec.split(" ")[0]).strip()
            if re.match(r"^\d", version):
                deps.append(Dependency(
                    name=name,
                    version=version,
                    ecosystem="npm",
                    source_file=str(path),
                ))
    return deps


def parse_go_mod(path: Path) -> List[Dependency]:
    deps = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        m = re.match(r"^([a-z0-9.\-/]+)\s+v([0-9][^\s]+)", line)
        if m:
            deps.append(Dependency(
                name=m.group(1),
                version=m.group(2),
                ecosystem="Go",
                source_file=str(path),
            ))
    return deps


PARSERS: Dict[str, callable] = {
    "requirements.txt": parse_requirements_txt,
    "package.json":     parse_package_json,
    "go.mod":           parse_go_mod,
}

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}


def discover_dependency_files(target: Path) -> List[Path]:
    found = []
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in files:
            if fname in PARSERS:
                found.append(Path(root) / fname)
    return found


def collect_dependencies(target: Path) -> List[Dependency]:
    all_deps = []
    for dep_file in discover_dependency_files(target):
        parser = PARSERS.get(dep_file.name)
        if parser:
            try:
                all_deps.extend(parser(dep_file))
            except Exception as exc:
                print(f"  [WARN] Could not parse {dep_file}: {exc}", file=sys.stderr)
    return all_deps


# ---------------------------------------------------------------------------
# OSV.dev API
# ---------------------------------------------------------------------------

OSV_API = "https://api.osv.dev/v1/query"


def query_osv(dep: Dependency, timeout: int = 8) -> List[dict]:
    """
    POST to OSV.dev for a specific package version.
    Returns an empty list on any network failure so the pipeline doesn't
    die just because OSV is temporarily unreachable.
    """
    payload = json.dumps({
        "version": dep.version,
        "package": {"name": dep.name, "ecosystem": dep.ecosystem},
    }).encode("utf-8")

    req = urllib.request.Request(
        OSV_API,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read())
            return data.get("vulns", [])
    except (urllib.error.URLError, Exception):
        return []


def extract_cvss_score(vuln: dict) -> Tuple[float, str]:
    """
    Pull the highest CVSS base score out of the OSV response and map it
    to a severity label. Falls back to the database_specific severity
    field when no numeric score is present.
    """
    best = 0.0
    for entry in vuln.get("severity", []):
        m = re.search(r"(\d+\.\d+)$", entry.get("score", ""))
        if m:
            score = float(m.group(1))
            if score > best:
                best = score

    if best == 0.0:
        # Some advisories only carry a text severity with no CVSS vector.
        label_map = {"CRITICAL": 9.0, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 2.0}
        db_sev = vuln.get("database_specific", {}).get("severity", "")
        best = label_map.get(db_sev, 0.0)

    if best >= 9.0:
        severity = "CRITICAL"
    elif best >= 7.0:
        severity = "HIGH"
    elif best >= 4.0:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return round(best, 1), severity


def extract_fixed_version(vuln: dict, dep: Dependency) -> Optional[str]:
    """Walk the affected ranges and return the first 'fixed' event we find."""
    for affected in vuln.get("affected", []):
        pkg = affected.get("package", {})
        if pkg.get("name", "").lower() == dep.name.lower():
            for rng in affected.get("ranges", []):
                for evt in rng.get("events", []):
                    if "fixed" in evt:
                        return evt["fixed"]
    return None


def build_remediation(dep: Dependency, fixed_version: Optional[str]) -> str:
    if not fixed_version:
        return f"Check the OSV advisory and upgrade {dep.name} from {dep.version} to a patched version."
    if dep.ecosystem == "PyPI":
        return f"Upgrade: pip install {dep.name}=={fixed_version}  (or update requirements.txt)"
    if dep.ecosystem == "npm":
        return f"Run: npm install {dep.name}@{fixed_version}"
    if dep.ecosystem == "Go":
        return f"Run: go get {dep.name}@v{fixed_version}"
    return f"Upgrade {dep.name} to {fixed_version}"


# ---------------------------------------------------------------------------
# Main scan
# ---------------------------------------------------------------------------

SEVERITY_BLOCK_THRESHOLD = {"CRITICAL", "HIGH"}


def scan_cves(target: Path, offline: bool = False) -> List[CVEFinding]:
    deps = collect_dependencies(target)
    if not deps:
        print("[INFO] No dependency files found.", file=sys.stderr)
        return []

    unique_sources = len(set(d.source_file for d in deps))
    print(f"[INFO] {len(deps)} dependencies across {unique_sources} file(s)", file=sys.stderr)

    findings: List[CVEFinding] = []
    seen: set = set()

    for dep in deps:
        vulns = [] if offline else query_osv(dep)
        if not offline:
            time.sleep(0.1)  # avoid hammering the API

        for vuln in vulns:
            osv_id  = vuln.get("id", "UNKNOWN")
            aliases = [a for a in vuln.get("aliases", []) if a.startswith("CVE-")]
            display_id = aliases[0] if aliases else osv_id

            key = (dep.name, dep.version, display_id)
            if key in seen:
                continue
            seen.add(key)

            cvss_score, severity = extract_cvss_score(vuln)
            fixed   = extract_fixed_version(vuln, dep)
            summary = vuln.get("summary", "No summary available.")[:200]

            findings.append(CVEFinding(
                dep_name=dep.name,
                dep_version=dep.version,
                cve_id=display_id,
                aliases=[osv_id] + aliases,
                severity=severity,
                cvss_score=cvss_score,
                summary=summary,
                fixed_version=fixed,
                source_file=dep.source_file,
                remediation=build_remediation(dep, fixed),
            ))

    sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    findings.sort(key=lambda f: (-sev_rank.get(f.severity, 0), -f.cvss_score))
    return findings


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def print_cve_findings(findings: List[CVEFinding], fmt: str = "text") -> None:
    if fmt == "json":
        print(json.dumps([asdict(f) for f in findings], indent=2))
        return

    n_crit = sum(1 for f in findings if f.severity == "CRITICAL")
    n_high = sum(1 for f in findings if f.severity == "HIGH")

    print("\n" + "-" * 60)
    print("  SECUREGATE -- CVE / DEPENDENCY SCAN")
    print("-" * 60)

    if not findings:
        print("  [PASS] No known vulnerabilities found.\n")
        return

    print(f"  Total: {len(findings)}   CRITICAL: {n_crit}   HIGH: {n_high}")
    print("-" * 60 + "\n")

    for f in findings:
        label = f"[{f.severity}]"
        print(f"  {label}  {f.cve_id}  --  {f.dep_name}@{f.dep_version}  (CVSS: {f.cvss_score})")
        print(f"    Source   : {f.source_file}")
        print(f"    Summary  : {f.summary}")
        if f.fixed_version:
            print(f"    Fixed in : {f.fixed_version}")
        print(f"    Fix      : {f.remediation}")
        print()


def has_blocking_cves(findings: List[CVEFinding]) -> bool:
    return any(f.severity in SEVERITY_BLOCK_THRESHOLD for f in findings)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="SecureGate CVE scanner -- checks dependencies against OSV.dev",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  python cve_scanner.py --target .
  python cve_scanner.py --target . --format json
  python cve_scanner.py --target . --offline   # skips network, for unit tests

exit code: 0 = clean (or only MEDIUM/LOW), 1 = CRITICAL or HIGH CVEs found
        """,
    )
    parser.add_argument("--target",  default=".", help="Directory to scan")
    parser.add_argument("--format",  choices=["text", "json"], default="text")
    parser.add_argument("--offline", action="store_true", help="Skip OSV.dev calls")
    args = parser.parse_args()

    target   = Path(args.target).resolve()
    findings = scan_cves(target, offline=args.offline)
    print_cve_findings(findings, fmt=args.format)

    sys.exit(1 if has_blocking_cves(findings) else 0)


if __name__ == "__main__":
    main()

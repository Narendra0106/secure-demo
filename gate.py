"""
gate.py  --  SecureGate orchestrator

Ties together the secrets scan and the CVE scan, runs the result through
the OPA policy (or the Python fallback when opa isn't installed), posts a
PR comment, opens a Jira ticket if the gate blocks, and exits with a
non-zero code so CI fails cleanly.

Typical usage inside GitHub Actions:
    python gate.py --target . --pr-number $PR_NUMBER --repo $GITHUB_REPO

Required env vars (add to repository secrets):
    GITHUB_TOKEN      PR comment posting
    JIRA_URL          https://your-org.atlassian.net
    JIRA_USER         your Jira account email
    JIRA_API_TOKEN    Jira API token (not your password)
    JIRA_PROJECT_KEY  project key, e.g. SEC
"""

import argparse
import base64
import json
import os
import subprocess
import sys
import urllib.request
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

sys.path.insert(0, str(Path(__file__).parent / "scanner"))

from scanner.secrets_scanner import scan_directory, has_blocking_findings, SecretFinding
from scanner.cve_scanner import scan_cves, has_blocking_cves, CVEFinding


# ---------------------------------------------------------------------------
# Policy evaluation
# ---------------------------------------------------------------------------

def evaluate_policy_python(secret_findings: List[SecretFinding], cve_findings: List[CVEFinding]) -> dict:
    """
    Python fallback for when the opa binary is not available.
    Mirrors the logic in gate_policy.rego so the behaviour is consistent
    regardless of how the gate runs.
    """
    blocking_secrets = [f for f in secret_findings if f.severity in ("CRITICAL", "HIGH")]
    blocking_cves    = [f for f in cve_findings    if f.severity in ("CRITICAL", "HIGH") and f.cvss_score >= 7.0]

    reasons = []
    if blocking_secrets:
        n_crit = sum(1 for f in blocking_secrets if f.severity == "CRITICAL")
        n_high = sum(1 for f in blocking_secrets if f.severity == "HIGH")
        reasons.append(f"Secrets: {n_crit} CRITICAL, {n_high} HIGH found in source")
    if blocking_cves:
        n_crit = sum(1 for f in blocking_cves if f.severity == "CRITICAL")
        n_high = sum(1 for f in blocking_cves if f.severity == "HIGH")
        reasons.append(f"CVEs: {n_crit} CRITICAL, {n_high} HIGH (CVSS >= 7.0)")

    total = len(blocking_secrets) + len(blocking_cves)
    if total:
        return {
            "decision": "BLOCK",
            "reasons": reasons,
            "blocking_secrets": [f.rule_id for f in blocking_secrets],
            "blocking_cves":    [f.cve_id  for f in blocking_cves],
            "summary": f"PR blocked -- {total} issue(s) must be fixed before merge.",
        }
    return {
        "decision": "PASS",
        "reasons": [],
        "blocking_secrets": [],
        "blocking_cves": [],
        "summary": "All checks passed.",
    }


def evaluate_policy_opa(scan_input: dict, policy_path: Path) -> Optional[dict]:
    """Call the opa binary if it exists. Returns None if opa is not installed."""
    try:
        result = subprocess.run(
            ["opa", "eval", "-I", "-d", str(policy_path), "data.securegate.gate"],
            input=json.dumps(scan_input),
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode == 0:
            data = json.loads(result.stdout)
            return data["result"][0]["expressions"][0]["value"]
    except (FileNotFoundError, subprocess.TimeoutExpired, KeyError, json.JSONDecodeError):
        pass
    return None


# ---------------------------------------------------------------------------
# PR comment builder
# ---------------------------------------------------------------------------

SEVERITY_LABEL = {
    "CRITICAL": "[CRITICAL]",
    "HIGH":     "[HIGH]",
    "MEDIUM":   "[MEDIUM]",
    "LOW":      "[LOW]",
}


def build_pr_comment(gate: dict, secrets: List[SecretFinding], cves: List[CVEFinding]) -> str:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    status = "BLOCKED" if gate["decision"] == "BLOCK" else "PASSED"

    lines = [
        f"## SecureGate scan result: {status}",
        f"Completed at {ts}",
        "",
    ]

    if gate["decision"] == "BLOCK":
        lines.append("Merge is blocked until the following are resolved:\n")
        for r in gate["reasons"]:
            lines.append(f"- {r}")
        lines.append("")

    blocking_secret_ids = set(gate.get("blocking_secrets", []))
    if secrets:
        lines.append("### Secrets detected\n")
        lines.append("| Severity | Rule | File | Line | Fix |")
        lines.append("|----------|------|------|------|-----|")
        for f in secrets:
            label  = SEVERITY_LABEL.get(f.severity, f.severity)
            marker = " <- blocking" if f.rule_id in blocking_secret_ids else ""
            fname  = Path(f.file_path).name
            lines.append(
                f"| {label}{marker} | {f.rule_name} | `{fname}` | {f.line_number} | {f.remediation[:80]}... |"
            )
        lines.append("")

    blocking_cve_ids = set(gate.get("blocking_cves", []))
    if cves:
        lines.append("### Vulnerable dependencies\n")
        lines.append("| Severity | CVE | Package | Version | CVSS | Fix |")
        lines.append("|----------|-----|---------|---------|------|-----|")
        for f in cves:
            label  = SEVERITY_LABEL.get(f.severity, f.severity)
            marker = " <- blocking" if f.cve_id in blocking_cve_ids else ""
            fix    = f"Upgrade to {f.fixed_version}" if f.fixed_version else "See advisory"
            lines.append(
                f"| {label}{marker} | [{f.cve_id}](https://osv.dev/vulnerability/{f.cve_id}) "
                f"| `{f.dep_name}` | {f.dep_version} | {f.cvss_score} | {fix} |"
            )
        lines.append("")

    lines.append("---")
    if gate["decision"] == "PASS":
        lines.append("No blocking issues. PR is clear to merge.")
    else:
        lines.append(
            "See the [SecureGate remediation guide](https://wiki.intuit.com/securegate) "
            "or ask in #security-help if you need a hand fixing these."
        )
        lines.append("")
        lines.append("A Jira ticket has been opened and assigned to you with the SLA timer running.")

    return "\n".join(lines)


def post_github_pr_comment(repo: str, pr_number: int, body: str) -> bool:
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        print("[WARN] GITHUB_TOKEN not set, skipping PR comment", file=sys.stderr)
        return False

    url     = f"https://api.github.com/repos/{repo}/issues/{pr_number}/comments"
    payload = json.dumps({"body": body}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Authorization":        f"Bearer {token}",
            "Accept":               "application/vnd.github+json",
            "Content-Type":         "application/json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            if resp.status in (200, 201):
                print("[INFO] PR comment posted", file=sys.stderr)
                return True
    except urllib.error.HTTPError as exc:
        print(f"[WARN] PR comment failed: {exc.code} {exc.reason}", file=sys.stderr)
    return False


# ---------------------------------------------------------------------------
# Jira ticket
# ---------------------------------------------------------------------------

def create_jira_ticket(
    gate: dict,
    secrets: List[SecretFinding],
    cves: List[CVEFinding],
    repo: str,
    pr_number: int,
) -> Optional[str]:
    jira_url     = os.environ.get("JIRA_URL")
    jira_user    = os.environ.get("JIRA_USER")
    jira_token   = os.environ.get("JIRA_API_TOKEN")
    jira_project = os.environ.get("JIRA_PROJECT_KEY", "SEC")

    if not all([jira_url, jira_user, jira_token]):
        print("[INFO] Jira env vars missing, skipping ticket", file=sys.stderr)
        return None

    summary = f"[SecureGate] PR #{pr_number} blocked in {repo}"

    desc_lines = [
        f"SecureGate blocked PR #{pr_number} in {repo}.",
        "",
        f"Decision: {gate['decision']}",
        "",
        "Reasons:",
        *[f"- {r}" for r in gate["reasons"]],
        "",
        "Fix all CRITICAL/HIGH findings and re-run the pipeline.",
        "",
        "SLA: CRITICAL = 24 hours, HIGH = 72 hours",
    ]
    if secrets:
        desc_lines += ["", "Secrets:"]
        for f in secrets[:5]:
            desc_lines.append(f"- [{f.severity}] {f.rule_name} in {Path(f.file_path).name}:{f.line_number}")
    if cves:
        desc_lines += ["", "CVEs:"]
        for f in cves[:5]:
            desc_lines.append(f"- [{f.severity}] {f.cve_id} -- {f.dep_name}@{f.dep_version} (CVSS {f.cvss_score})")

    is_critical = any("CRITICAL" in r for r in gate["reasons"])
    payload = json.dumps({
        "fields": {
            "project":     {"key": jira_project},
            "summary":     summary,
            "description": "\n".join(desc_lines),
            "issuetype":   {"name": "Bug"},
            "priority":    {"name": "Critical" if is_critical else "High"},
            "labels":      ["securegate", "security-gate", "automated"],
        }
    }).encode("utf-8")

    auth = base64.b64encode(f"{jira_user}:{jira_token}".encode()).decode()
    req = urllib.request.Request(
        f"{jira_url.rstrip('/')}/rest/api/2/issue",
        data=payload,
        headers={
            "Authorization": f"Basic {auth}",
            "Content-Type":  "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            result     = json.loads(resp.read())
            ticket_key = result.get("key", "N/A")
            print(f"[INFO] Jira ticket: {jira_url}/browse/{ticket_key}", file=sys.stderr)
            return ticket_key
    except urllib.error.HTTPError as exc:
        print(f"[WARN] Jira ticket creation failed: {exc.code}", file=sys.stderr)
    return None


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="SecureGate CI/CD security gate")
    parser.add_argument("--target",       default=".",  help="Directory to scan")
    parser.add_argument("--changed-files", nargs="*",   help="Scan only these files (PR diff mode)")
    parser.add_argument("--pr-number",    type=int,     help="PR number for GitHub comment")
    parser.add_argument("--repo",                       help="GitHub repo in owner/name format")
    parser.add_argument("--offline",      action="store_true", help="Skip live OSV.dev lookups")
    parser.add_argument("--format",       choices=["text", "json"], default="text")
    args = parser.parse_args()

    target      = Path(args.target).resolve()
    policy_path = Path(__file__).parent.parent / "policy" / "gate_policy.rego"

    print("\n[SecureGate] Starting scan...\n", file=sys.stderr)

    print("[1/3] Secrets scan", file=sys.stderr)
    secret_findings = scan_directory(target, changed_files=args.changed_files)

    print("[2/3] CVE / dependency scan", file=sys.stderr)
    cve_findings = scan_cves(target, offline=args.offline)

    print("[3/3] Evaluating policy", file=sys.stderr)
    scan_input = {
        "secrets": {"findings": [vars(f) for f in secret_findings]},
        "cves":    {"findings": [vars(f) for f in cve_findings]},
    }
    gate = evaluate_policy_opa(scan_input, policy_path) or evaluate_policy_python(secret_findings, cve_findings)

    if args.format == "json":
        print(json.dumps({
            "gate":    gate,
            "secrets": [vars(f) for f in secret_findings],
            "cves":    [vars(f) for f in cve_findings],
        }, indent=2))
    else:
        print("\n" + "-" * 60)
        print(f"  SECUREGATE DECISION: {gate['decision']}")
        print("-" * 60)
        print(f"  {gate['summary']}")
        if gate["reasons"]:
            print()
            for r in gate["reasons"]:
                print(f"  [BLOCK] {r}")
        print()

        from scanner.secrets_scanner import print_findings
        from scanner.cve_scanner import print_cve_findings
        print_findings(secret_findings)
        print_cve_findings(cve_findings)

    if args.pr_number and args.repo and gate["decision"] == "BLOCK":
        comment = build_pr_comment(gate, secret_findings, cve_findings)
        post_github_pr_comment(args.repo, args.pr_number, comment)
        create_jira_ticket(gate, secret_findings, cve_findings, args.repo, args.pr_number)

    sys.exit(1 if gate["decision"] == "BLOCK" else 0)


if __name__ == "__main__":
    main()

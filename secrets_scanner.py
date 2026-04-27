"""
secrets_scanner.py  --  SecureGate secrets detection engine

Scans a directory (or a specific list of changed files in PR diff mode)
for hardcoded secrets using regex patterns and Shannon entropy scoring.
High-entropy matches are more likely to be real secrets; low-entropy
matches against generic patterns get dropped to reduce false positives.

Ten rules are built in, covering the credentials types we see committed
most often: AWS keys, GitHub tokens, Stripe keys, private key PEM blocks,
Slack webhooks, SendGrid keys, Google API keys, and hardcoded passwords.
"""

import re
import math
import json
import os
import sys
import argparse
from dataclasses import dataclass, field, asdict
from typing import List, Optional
from pathlib import Path


# ---------------------------------------------------------------------------
# Detection rules
# ---------------------------------------------------------------------------

SECRET_RULES = [
    {
        "id": "AWS_ACCESS_KEY",
        "name": "AWS Access Key ID",
        "severity": "CRITICAL",
        "regex": r"(?<![A-Z0-9])(AKIA[0-9A-Z]{16})(?![A-Z0-9])",
        "remediation": (
            "Rotate this key in the AWS IAM console immediately. "
            "Replace with environment variable injection or AWS Secrets Manager."
        ),
        "references": ["https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html"],
    },
    {
        "id": "AWS_SECRET_KEY",
        "name": "AWS Secret Access Key",
        "severity": "CRITICAL",
        "regex": r"(?i)aws[_\-\s]?secret[_\-\s]?access[_\-\s]?key[\"'\s]*[:=][\"'\s]*([A-Za-z0-9/+]{40})",
        "remediation": (
            "Rotate the IAM key pair immediately. "
            "Store the secret in AWS Secrets Manager and pull it at runtime."
        ),
        "references": [],
    },
    {
        "id": "GITHUB_TOKEN",
        "name": "GitHub Personal Access Token",
        "severity": "HIGH",
        "regex": r"(gh[pousr]_[A-Za-z0-9]{36,255})",
        "remediation": (
            "Revoke the token under GitHub Settings -> Developer Settings -> Personal Access Tokens. "
            "For CI pipelines use the automatically provisioned GITHUB_TOKEN secret."
        ),
        "references": [
            "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/"
            "managing-your-personal-access-tokens"
        ],
    },
    {
        "id": "GENERIC_API_KEY",
        "name": "Generic API Key / Secret",
        "severity": "HIGH",
        "regex": (
            r"(?i)(?:api[_\-]?key|api[_\-]?secret|client[_\-]?secret|"
            r"access[_\-]?token|auth[_\-]?token)"
            r"[\"'\s]*[:=][\"'\s]*([A-Za-z0-9\-_]{20,})"
        ),
        "remediation": (
            "Move this value to your secrets manager (Vault, AWS Secrets Manager, etc.) "
            "and reference it through an environment variable at runtime."
        ),
        "references": [],
    },
    {
        "id": "PRIVATE_KEY_HEADER",
        "name": "Private Key (PEM block)",
        "severity": "CRITICAL",
        "regex": r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",
        "remediation": (
            "Private keys must never be committed. "
            "Rotate immediately and use a certificate manager going forward."
        ),
        "references": [],
    },
    {
        "id": "SLACK_WEBHOOK",
        "name": "Slack Incoming Webhook URL",
        "severity": "HIGH",
        "regex": r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+",
        "remediation": (
            "Revoke the webhook in Slack workspace settings. "
            "Store the URL in an environment variable."
        ),
        "references": [],
    },
    {
        "id": "STRIPE_KEY",
        "name": "Stripe Live Secret Key",
        "severity": "CRITICAL",
        "regex": r"(sk_live_[A-Za-z0-9]{24,})",
        "remediation": (
            "Roll this key in Stripe Dashboard -> Developers -> API Keys. "
            "Never put live keys in source. Use environment variables or Vault."
        ),
        "references": ["https://stripe.com/docs/keys"],
    },
    {
        "id": "GOOGLE_API_KEY",
        "name": "Google API Key",
        "severity": "HIGH",
        "regex": r"AIza[0-9A-Za-z\-_]{35}",
        "remediation": (
            "Restrict or regenerate the key in GCP Console -> APIs & Services -> Credentials. "
            "Prefer service accounts with workload identity over API keys."
        ),
        "references": [],
    },
    {
        "id": "SENDGRID_API_KEY",
        "name": "SendGrid API Key",
        "severity": "HIGH",
        "regex": r"SG\.[A-Za-z0-9\-_]{22,}\.[A-Za-z0-9\-_]{43,}",
        "remediation": "Revoke and regenerate in SendGrid Settings -> API Keys.",
        "references": [],
    },
    {
        "id": "HARDCODED_PASSWORD",
        "name": "Hardcoded Password",
        "severity": "HIGH",
        "regex": r"(?i)password[\"'\s]*[:=][\"'\s]*(?![\*\$\{])([A-Za-z0-9@!#\$%^&*()\-_+=]{8,})",
        "remediation": (
            "Passwords should never appear in source. "
            "Use secrets injection at runtime via Vault, AWS Secrets Manager, or Kubernetes secrets."
        ),
        "references": [],
    },
]

# Skip binary and generated files -- they won't have secrets we care about
# and they produce a lot of noise.
SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".pdf",
    ".zip", ".tar", ".gz", ".jar", ".class", ".pyc",
    ".exe", ".dll", ".so", ".dylib",
    ".lock",
}

SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv",
    "dist", "build", ".mypy_cache", ".pytest_cache",
}


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class SecretFinding:
    rule_id:               str
    rule_name:             str
    severity:              str
    file_path:             str
    line_number:           int
    line_content:          str            # redacted copy of the line
    matched_value_preview: str            # first 6 chars + ***
    remediation:           str
    references:            List[str] = field(default_factory=list)
    entropy_score:         Optional[float] = None


# ---------------------------------------------------------------------------
# Entropy helpers
# ---------------------------------------------------------------------------

def shannon_entropy(value: str) -> float:
    """
    Standard Shannon entropy calculation.
    Real secrets tend to score above 3.5; dictionary words and placeholders
    score much lower, which helps cut false positives on generic patterns.
    """
    if not value:
        return 0.0
    freq   = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(value)
    return round(
        -sum((count / length) * math.log2(count / length) for count in freq.values()),
        3,
    )


HIGH_ENTROPY_THRESHOLD = 3.5


def is_likely_placeholder(value: str) -> bool:
    """
    Catch the obvious test values that trip up regex-only scanners.
    Not exhaustive, but covers the common ones we see in demo repos.
    """
    known_placeholders = {
        "your_api_key_here", "changeme", "replace_me", "xxxx", "example",
        "test", "dummy", "placeholder", "none", "null", "secret",
        "password123", "admin", "abc123",
    }
    return value.lower() in known_placeholders or len(set(value)) <= 3


# ---------------------------------------------------------------------------
# Core scanner
# ---------------------------------------------------------------------------

def redact_line(line: str, start: int, end: int) -> str:
    return (line[:start] + "[REDACTED]" + line[end:]).strip()


def scan_file(file_path: Path) -> List[SecretFinding]:
    findings: List[SecretFinding] = []

    if file_path.suffix.lower() in SKIP_EXTENSIONS:
        return findings

    try:
        content = file_path.read_text(encoding="utf-8", errors="ignore")
    except (PermissionError, OSError):
        return findings

    lines = content.splitlines()

    for rule in SECRET_RULES:
        pattern = re.compile(rule["regex"])
        for line_no, line in enumerate(lines, start=1):
            for match in pattern.finditer(line):
                # Prefer the first capturing group when one exists,
                # otherwise fall back to the full match.
                secret_value = (
                    match.group(1)
                    if match.lastindex and match.lastindex >= 1
                    else match.group(0)
                )

                if is_likely_placeholder(secret_value):
                    continue

                entropy = shannon_entropy(secret_value)

                # Generic patterns need a high-entropy match to be worth reporting.
                if rule["id"] in ("GENERIC_API_KEY", "HARDCODED_PASSWORD") and entropy < HIGH_ENTROPY_THRESHOLD:
                    continue

                preview  = secret_value[:6] + "***" if len(secret_value) > 6 else "***"
                redacted = redact_line(line, match.start(), match.end())

                findings.append(SecretFinding(
                    rule_id=rule["id"],
                    rule_name=rule["name"],
                    severity=rule["severity"],
                    file_path=str(file_path),
                    line_number=line_no,
                    line_content=redacted,
                    matched_value_preview=preview,
                    remediation=rule["remediation"],
                    references=rule.get("references", []),
                    entropy_score=entropy,
                ))

    return findings


def scan_directory(target: Path, changed_files: Optional[List[str]] = None) -> List[SecretFinding]:
    """
    Scan a full directory tree, or just the files listed in changed_files
    when running in PR diff mode. Skips vendor/build directories.
    """
    if changed_files:
        files_to_scan = [Path(f) for f in changed_files if Path(f).exists()]
    else:
        files_to_scan = []
        for root, dirs, files in os.walk(target):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for fname in files:
                files_to_scan.append(Path(root) / fname)

    all_findings: List[SecretFinding] = []
    for fpath in files_to_scan:
        all_findings.extend(scan_file(fpath))

    return all_findings


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def severity_rank(sev: str) -> int:
    return {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(sev, 9)


def print_findings(findings: List[SecretFinding], fmt: str = "text") -> None:
    findings = sorted(findings, key=lambda f: (severity_rank(f.severity), f.file_path, f.line_number))

    if fmt == "json":
        print(json.dumps([asdict(f) for f in findings], indent=2))
        return

    if not findings:
        print("\n  [PASS] No secrets detected.\n")
        return

    n_crit = sum(1 for f in findings if f.severity == "CRITICAL")
    n_high = sum(1 for f in findings if f.severity == "HIGH")

    print("\n" + "-" * 60)
    print("  SECUREGATE -- SECRETS SCAN")
    print("-" * 60)
    print(f"  Total: {len(findings)}   CRITICAL: {n_crit}   HIGH: {n_high}")
    print("-" * 60 + "\n")

    for f in findings:
        label = f"[{f.severity}]"
        print(f"  {label}  {f.rule_name}  (rule: {f.rule_id})")
        print(f"    File     : {f.file_path}")
        print(f"    Line     : {f.line_number}")
        print(f"    Context  : {f.line_content}")
        print(f"    Preview  : {f.matched_value_preview}")
        if f.entropy_score is not None:
            print(f"    Entropy  : {f.entropy_score}")
        print(f"    Fix      : {f.remediation}")
        if f.references:
            print(f"    Docs     : {f.references[0]}")
        print()


def has_blocking_findings(findings: List[SecretFinding]) -> bool:
    return any(f.severity in ("CRITICAL", "HIGH") for f in findings)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="SecureGate secrets scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  python secrets_scanner.py --target ./my-repo
  python secrets_scanner.py --target . --changed-files src/config.py
  python secrets_scanner.py --target ./src --format json

exit code: 0 = clean, 1 = CRITICAL or HIGH findings
        """,
    )
    parser.add_argument("--target",        default=".",  help="Directory to scan")
    parser.add_argument("--changed-files", nargs="*",   help="Scan only these files")
    parser.add_argument("--format",        choices=["text", "json"], default="text")
    parser.add_argument("--fail-on-findings", action="store_true", default=True)
    args = parser.parse_args()

    target = Path(args.target).resolve()
    if not target.exists():
        print(f"ERROR: path does not exist: {target}", file=sys.stderr)
        sys.exit(2)

    findings = scan_directory(target, changed_files=args.changed_files)
    print_findings(findings, fmt=args.format)

    if args.fail_on_findings and has_blocking_findings(findings):
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()

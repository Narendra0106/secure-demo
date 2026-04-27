# SecureGate — OPA Gate Policy
# Evaluates scan results and makes a final PASS / BLOCK / WARN decision.
# Run with: opa eval -i scan_results.json -d gate_policy.rego "data.securegate.gate"

package securegate

import future.keywords.if
import future.keywords.in

# ─── Configuration (override per repo via policy data) ────────────────────

default block_on_critical_secrets := true
default block_on_high_secrets := true
default block_on_critical_cves := true
default block_on_high_cves := true
default cvss_block_threshold := 7.0   # block if CVSS >= this
default max_allowed_high_cves := 0    # zero tolerance by default

# ─── Secret gate ──────────────────────────────────────────────────────────

secret_findings := input.secrets.findings
cve_findings    := input.cves.findings

critical_secrets := [f | f := secret_findings[_]; f.severity == "CRITICAL"]
high_secrets     := [f | f := secret_findings[_]; f.severity == "HIGH"]

blocking_secrets := critical_secrets if {
    block_on_critical_secrets == true
    count(critical_secrets) > 0
} else := high_secrets if {
    block_on_high_secrets == true
    count(high_secrets) > 0
} else := []

# ─── CVE gate ─────────────────────────────────────────────────────────────

critical_cves := [f | f := cve_findings[_]; f.severity == "CRITICAL"]
high_cves     := [f | f := cve_findings[_]; f.severity == "HIGH"; f.cvss_score >= cvss_block_threshold]

blocking_cves := critical_cves if {
    block_on_critical_cves == true
    count(critical_cves) > 0
} else := high_cves if {
    block_on_high_cves == true
    count(high_cves) > max_allowed_high_cves
} else := []

# ─── Final gate decision ──────────────────────────────────────────────────

gate := {
    "decision": "BLOCK",
    "reasons": reasons,
    "blocking_secrets": [s.rule_id | s := blocking_secrets[_]],
    "blocking_cves":    [c.cve_id | c := blocking_cves[_]],
    "summary": summary,
} if {
    count(blocking_secrets) + count(blocking_cves) > 0
    reasons := array.concat(
        [sprintf("SECRETS: %d CRITICAL, %d HIGH severity secret(s) detected", [count(critical_secrets), count(high_secrets)])
         | count(blocking_secrets) > 0],
        [sprintf("CVEs: %d CRITICAL, %d HIGH severity CVE(s) with CVSS >= %.1f", [count(critical_cves), count(high_cves), cvss_block_threshold])
         | count(blocking_cves) > 0],
    )
    summary := sprintf("PR BLOCKED — %d blocking issue(s) require remediation before merge.", [count(blocking_secrets) + count(blocking_cves)])
} else := {
    "decision": "PASS",
    "reasons": [],
    "blocking_secrets": [],
    "blocking_cves": [],
    "summary": "All security gates passed. PR is cleared for merge.",
}

# SecureGate

A CI/CD security gate that blocks pull requests when secrets or vulnerable
dependencies are detected. It posts a plain-English comment on the PR
explaining what was found and how to fix it, then opens a Jira ticket
with the SLA clock running.

---

## Why this exists

Security scanners generate a lot of noise. When a PR check fails with a
red X and no context, developers ignore it or wait for the security team
to triage. Secrets sit in commit history for weeks. Known-bad library
versions ship to production.

SecureGate tries to fix the handoff problem. When it blocks a PR it tells
the developer exactly which file, which line, what the problem is, and
what to do about it -- in the PR comment, not in a separate dashboard
they have to go find.

---

## What it checks

**Secrets** -- regex + Shannon entropy detection across changed files.
Ten rules covering AWS keys, GitHub tokens, Stripe live keys, private key
PEM blocks, Slack webhooks, SendGrid keys, Google API keys, and hardcoded
passwords.

**Dependencies** -- parses requirements.txt, package.json, and go.mod,
then queries OSV.dev for known CVEs against each pinned version. No API
key needed. Blocks on CVSS >= 7.0 (configurable).

The gate decision (PASS / BLOCK) is evaluated by an OPA policy. If the
`opa` binary isn't available in your CI image, a Python fallback runs the
same logic.

---

## Setup

You need Python 3.9 or later. No third-party packages -- the whole thing
runs on stdlib.

```bash
git clone https://github.com/your-org/securegate
cd securegate
```

OPA is optional. If you want to use it:
https://www.openpolicyagent.org/docs/latest/#1-download-opa

---

## Running locally

```bash
# Scan a directory
python gate.py --target /path/to/your/repo

# Scan only the files changed in this PR
python gate.py --target . --changed-files src/config.py requirements.txt

# Run the secrets scanner on its own
python scanner/secrets_scanner.py --target ./src

# Run the CVE scanner on its own
python scanner/cve_scanner.py --target .

# Get JSON output instead of the text report
python gate.py --target . --format json
```

To see the gate block on purpose, run it against the demo files:

```bash
python gate.py --target ./demo
```

It should block on the fake AWS key, GitHub token, Stripe key, and the
CVEs in requirements_demo.txt.

---

## GitHub Actions

Copy `.github/workflows/securegate.yml` into your repo. Add these secrets
in your repository settings:

- `JIRA_URL` -- your Jira instance, e.g. https://your-org.atlassian.net
- `JIRA_USER` -- Jira account email
- `JIRA_API_TOKEN` -- Jira API token (not your Jira password)
- `JIRA_PROJECT_KEY` -- project key to file tickets under, e.g. SEC

`GITHUB_TOKEN` is automatically available inside Actions, no setup needed.

---

## How the pieces fit together

```
PR opened
    |
    +-- secrets_scanner.py    regex + entropy across changed files
    |
    +-- cve_scanner.py        parse deps, query OSV.dev, score by CVSS
    |
    v
gate.py  (orchestrator)
    |
    v
gate_policy.rego  (OPA)  ->  PASS or BLOCK
    |
    +-- PR comment (GitHub API)
    +-- Jira ticket (if blocked)
    |
    v
exit 0 (pass) or exit 1 (block)
```

---

## Detection rules

| Rule ID | Catches | Severity |
|---------|---------|----------|
| AWS_ACCESS_KEY | AKIA* access key IDs | CRITICAL |
| AWS_SECRET_KEY | AWS secret access keys | CRITICAL |
| PRIVATE_KEY_HEADER | PEM private key blocks | CRITICAL |
| STRIPE_KEY | Stripe live secret keys | CRITICAL |
| GITHUB_TOKEN | GitHub PATs (ghp_, gho_, etc.) | HIGH |
| GENERIC_API_KEY | Generic api_key / api_secret patterns | HIGH |
| GOOGLE_API_KEY | Google AIza* keys | HIGH |
| SENDGRID_API_KEY | SendGrid SG.* keys | HIGH |
| SLACK_WEBHOOK | Slack webhook URLs | HIGH |
| HARDCODED_PASSWORD | password= with high-entropy value | HIGH |

CVE coverage depends on what OSV.dev knows about. PyPI and npm are well
covered. Go is decent. Maven is not yet supported.

---

## Known gaps

- No SAST (SQL injection, XSS, etc.) -- planned for V2 with Semgrep.
- Regex rules have false positives in repos with a lot of test fixtures.
  The entropy threshold helps but isn't perfect -- you may need to tune
  it for your codebase.
- OSV.dev only has data on package versions that use exact pins. Version
  ranges can't be looked up precisely, so they're skipped.
- All scans run synchronously. On a large monorepo this adds CI latency.
  Async scan mode is on the roadmap.
- No monorepo path filtering -- it scans everything under --target.

---

## Roadmap

- Semgrep SAST integration
- DAST trigger in post-merge pipeline
- Unified findings dashboard (SAST + SCA + Secrets)
- EPSS-weighted prioritization
- Prompt injection detection (AI security module)
- Per-team security posture scoring

---

## Author

Narendra Bandarupalli  
Staff Product Security Engineer  
info.narenk@gmail.com  
https://linkedin.com/in/narendrabandarupalli

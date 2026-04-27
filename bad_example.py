# bad_example.py
#
# Demo file for SecureGate.
# Contains intentionally fake credentials so you can watch the gate block.
# None of these are real -- they follow the format of real secrets
# closely enough that the scanner picks them up.

import os
import boto3

# ----------------------------------------------------------------
# WRONG: AWS credentials hardcoded in source.
# SecureGate will flag both of these as CRITICAL and block the PR.
# ----------------------------------------------------------------

AWS_ACCESS_KEY_ID     = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

# ----------------------------------------------------------------
# WRONG: GitHub token committed to the repo.
# If this were real, anyone with read access could impersonate you.
# ----------------------------------------------------------------

GITHUB_TOKEN = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ1234567890"

# ----------------------------------------------------------------
# WRONG: Stripe live key.
# A leaked live key means someone can charge cards or issue refunds.
# ----------------------------------------------------------------

STRIPE_SECRET_KEY = "sk_live_51NbJcKHuBzYxQMExample1234567890abcdef"

# ----------------------------------------------------------------
# WRONG: Hardcoded database password.
# ----------------------------------------------------------------

DB_PASSWORD = "password=Sup3rS3cr3tPa$$w0rd!"


# ----------------------------------------------------------------
# RIGHT: Pull everything from the environment at runtime.
# In local dev these come from a .env file (not checked in).
# In CI/prod they come from Vault or AWS Secrets Manager.
# ----------------------------------------------------------------

aws_key_id     = os.environ.get("AWS_ACCESS_KEY_ID")
aws_secret_key = os.environ.get("AWS_SECRET_ACCESS_KEY")
github_token   = os.environ.get("GITHUB_TOKEN")
stripe_key     = os.environ.get("STRIPE_SECRET_KEY")
db_password    = os.environ.get("DB_PASSWORD")

# If you need to pull a secret programmatically rather than injecting
# it as an env var, AWS Secrets Manager is a reasonable choice:
#
#   import boto3
#   secret = boto3.client("secretsmanager").get_secret_value(SecretId="prod/myapp/db")

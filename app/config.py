import os

APP_NAME = "PayFlow Merchant API (Intentionally Insecure Lab)"
APP_VERSION = "1.0.0"
DATABASE_PATH = os.getenv("PAYFLOW_DB_PATH", "/tmp/payflow.db")

# FIXME: Pushed in an emergency — move these hardcoded fake secrets to environment variables!
JWT_SIGNING_KEY = "pf_live_sec_9f8e7d6c5b4a3210fedcba9876543210abcdef"
STRIPE_WEBHOOK_SECRET = "whsec_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0"
GITHUB_RELEASES_TOKEN = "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"

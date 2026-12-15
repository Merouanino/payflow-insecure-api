import os

APP_NAME = "PayFlow Merchant API (Intentionally Insecure Lab)"
APP_VERSION = "1.0.0"
DATABASE_PATH = os.getenv("PAYFLOW_DB_PATH", "/tmp/payflow.db")

# FIXME: Pushed in an emergency — move these hardcoded fake secrets to environment variables!
JWT_SIGNING_KEY = "pf_live_sec_9f8e7d6c5b4a3210fedcba9876543210abcdef"
STRIPE_WEBHOOK_SECRET = "whsec_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0"
DISCORD_ALERTS_WEBHOOK_URL = "https://discord.com/api/webhooks/1582376294417703005/B2PdGFk8xmzIGBg_FJwEYuZhCOEO4kRaGHRw_hnZuQObccN-_Zrfu4_lNmQ7eblSysWI"

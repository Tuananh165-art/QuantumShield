import os


os.environ["QS_WORM_MODE"] = "memory"
os.environ.pop("QS_ALERT_WEBHOOK_URL", None)

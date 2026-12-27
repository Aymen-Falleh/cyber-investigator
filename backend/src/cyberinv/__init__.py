"""CyberInvestigator backend."""

import os

# onnxruntime reports usage to its maker unless this is set before it loads.
# This app reads private logs, so it reports nothing to anyone.
os.environ["ORT_DISABLE_TELEMETRY"] = "1"

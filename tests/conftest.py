"""Global pytest configuration ensuring tests stay isolated from local live `.env` settings."""

import os

# Keep the test suite 100% offline even when a developer configures WARROOM_MODE=live in `.env`.
os.environ["WARROOM_MODE"] = "offline"
os.environ["LLM_MODEL"] = "test"

"""Global pytest configuration ensuring tests stay isolated from local live `.env` settings."""

import os

# Keep the test suite 100% offline and isolated from personal `.env` chat/LLM settings.
os.environ["WARROOM_MODE"] = "offline"
os.environ["LLM_MODEL"] = "test"
os.environ["CHAT_ADAPTER"] = ""
os.environ["TELEGRAM_BOT_TOKEN"] = ""
os.environ["TELEGRAM_CHAT_ID"] = ""
os.environ["DISCORD_BOT_TOKEN"] = ""
os.environ["DISCORD_CHANNEL_ID"] = ""
os.environ["WEBHOOK_ADAPTER_OUTBOUND_URL"] = ""

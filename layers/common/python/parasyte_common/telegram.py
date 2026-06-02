"""Telegram delivery helper.

Ported verbatim from the original monolith so the outgoing messages are
byte-for-byte identical. Uses only the standard library (``urllib``) so the
shared layer needs no third-party dependencies.
"""
from __future__ import annotations

import json
import os
import urllib.parse
import urllib.request
from typing import Optional


def send_telegram(
    message: str,
    token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> bool:
    """Send a Telegram message using only built-in urllib -- no dependencies.

    Falls back to the ``TELEGRAM_TOKEN`` / ``TELEGRAM_CHAT_ID`` environment
    variables when arguments are not supplied. Returns ``True`` on success.
    """
    token = token if token is not None else os.environ.get("TELEGRAM_TOKEN", "")
    chat_id = chat_id if chat_id is not None else os.environ.get("TELEGRAM_CHAT_ID", "")

    if not token or not chat_id:
        print("Telegram not configured")
        return False
    try:
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        data = urllib.parse.urlencode(
            {
                "chat_id": chat_id,
                "text": message,
                "parse_mode": "HTML",
            }
        ).encode("utf-8")
        req = urllib.request.Request(url, data=data, method="POST")
        with urllib.request.urlopen(req, timeout=10) as resp:
            result = json.loads(resp.read())
            if result.get("ok"):
                print("Telegram sent")
                return True
            print(f"Telegram error: {result}")
            return False
    except Exception as e:  # noqa: BLE001 - preserve original best-effort behavior
        print(f"Telegram failed: {e}")
        return False

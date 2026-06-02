"""Date helpers shared by the cost scanner and report generator.

The billing window / forecast-window logic is extracted unchanged from the
original monolith so Cost Explorer is queried with identical time periods.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

REPORT_TS_FORMAT = "%Y-%m-%d_%H-%M-%S"


def utc_now() -> datetime:
    """Current UTC time (single source of truth for testability)."""
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.isoformat()


def billing_window(now: datetime) -> Tuple[str, str]:
    """Return (start, end) for the current-month cost query.

    Mirrors the original: start = first of month; end = today, unless it is the
    1st of the month, in which case Cost Explorer needs a non-empty range so we
    use tomorrow.
    """
    month_start = now.replace(day=1).strftime("%Y-%m-%d")
    today = now.strftime("%Y-%m-%d")
    end_date = (now + timedelta(days=1)).strftime("%Y-%m-%d") if now.day == 1 else today
    return month_start, end_date


def forecast_window(now: datetime) -> Optional[Tuple[str, str]]:
    """Return (tomorrow, month_end) for the forecast query, or None if there is
    no remaining window (i.e. we are at/after the month-end boundary used by the
    original logic)."""
    tomorrow = (now + timedelta(days=1)).strftime("%Y-%m-%d")
    month_end = now.replace(
        day=28 if now.month == 2 else 30 if now.month in [4, 6, 9, 11] else 31
    ).strftime("%Y-%m-%d")
    if tomorrow < month_end:
        return tomorrow, month_end
    return None


def report_timestamp(now: datetime) -> str:
    """S3 key timestamp, e.g. ``2026-06-01_07-00-00``."""
    return now.strftime(REPORT_TS_FORMAT)

"""telegram_notifier Lambda handler.

Subscribed to the notifications SNS topic. Renders the daily report into the
exact Telegram message the original monolith sent and delivers it. Also accepts
a direct invocation payload (the report_generator envelope) for local testing.

Idempotency (optional): when ``IDEMPOTENCY_TABLE`` is set, deliveries are keyed
on ``report_key`` so an SNS redelivery of the same report does not double-send.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any, Dict

from aws_lambda_powertools import Logger
from aws_lambda_powertools.utilities.typing import LambdaContext

from parasyte_common import schemas, telegram

logger = Logger(service="telegram_notifier")

_TABLE = os.environ.get("IDEMPOTENCY_TABLE")
_idem_config = None
_persistence = None
if _TABLE:
    from aws_lambda_powertools.utilities.idempotency import (
        DynamoDBPersistenceLayer,
        IdempotencyConfig,
        idempotent_function,
    )

    _persistence = DynamoDBPersistenceLayer(table_name=_TABLE)
    _idem_config = IdempotencyConfig(event_key_jmespath="report_key")


def _deliver(payload: Dict[str, Any]) -> Dict[str, Any]:
    report = payload["report"]
    bucket = payload["bucket"]
    report_key = payload["report_key"]

    now = datetime.now(timezone.utc)
    message = schemas.build_telegram_message(report, bucket, report_key, now)
    sent = telegram.send_telegram(message)

    high = report.get("summary", {}).get("high_severity", 0)
    logger.info("Notification delivered", extra={"report_key": report_key, "sent": sent, "high": high})
    return {"sent": sent, "report_key": report_key}


# Wrap with idempotency only when a persistence table is configured.
if _TABLE:
    _deliver = idempotent_function(
        data_keyword_argument="payload",
        persistence_store=_persistence,
        config=_idem_config,
    )(_deliver)


def _extract_payload(event: Dict[str, Any]) -> Dict[str, Any]:
    """Unwrap an SNS event, or accept a direct envelope (testing/local)."""
    if isinstance(event, dict) and "Records" in event:
        return json.loads(event["Records"][0]["Sns"]["Message"])
    return event


@logger.inject_lambda_context(log_event=True)
def handler(event: Dict[str, Any], context: LambdaContext) -> Dict[str, Any]:
    if _idem_config is not None:
        _idem_config.register_lambda_context(context)
    payload = _extract_payload(event)
    return _deliver(payload=payload)

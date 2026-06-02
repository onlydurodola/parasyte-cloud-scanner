"""parasyte_common — shared code bundled as a Lambda Layer (mounted at /opt/python).

Re-exported here so functions can simply ``from parasyte_common import ...``.
The layer is intentionally dependency-free (standard library only) so it stays
small and fast to publish; per-function extras (powertools, pydantic) live in
each function's own requirements.txt.
"""
from parasyte_common import dates, schemas, telegram  # noqa: F401

__all__ = ["dates", "schemas", "telegram"]

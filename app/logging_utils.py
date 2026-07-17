"""Shared logging setup, replacing the removed `orso.logging` module.

Adds an AUDIT level (above ERROR) so structured audit events can be emitted
via `logger.audit(payload)`, matching the call sites that previously relied
on orso's logger.
"""

import json
import logging
import os
from functools import lru_cache

AUDIT = 80
logging.addLevelName(AUDIT, "AUDIT")

_LOG_NAME = "opteryx.auth"


def _audit(self: logging.Logger, message, *args, **kwargs):
    if isinstance(message, dict):
        message = json.dumps(message)
    if self.isEnabledFor(AUDIT):
        self._log(AUDIT, message, args, stacklevel=2, **kwargs)


if not hasattr(logging.Logger, "audit"):
    logging.Logger.audit = _audit


def set_log_name(name: str) -> None:
    """Set the name used by `get_logger`."""
    global _LOG_NAME
    _LOG_NAME = name
    get_logger.cache_clear()


# Cached so repeat calls return the configured logger rather than resetting its
# level -- callers adjust the level after the first get_logger() and expect it to stick.
@lru_cache(1)
def get_logger() -> logging.Logger:
    logger = logging.getLogger(_LOG_NAME)
    logger.setLevel(int(os.environ.get("LOGGING_LEVEL", logging.INFO)))
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter("%(asctime)s | %(levelname)-8s | %(name)s | %(message)s")
        )
        logger.addHandler(handler)
    return logger

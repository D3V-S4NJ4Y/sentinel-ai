"""
SENTINEL-AI Core Module
========================
Provides foundational services: configuration management, structured logging,
async event bus, and custom exception hierarchy.
"""

from sentinel_ai.core.config import SentinelConfig, load_config
from sentinel_ai.core.logger import get_logger, setup_logging
from sentinel_ai.core.events import EventBus, SentinelEvent, EventType
from sentinel_ai.core.exceptions import SentinelBaseError

__all__ = [
    "SentinelConfig",
    "load_config",
    "get_logger",
    "setup_logging",
    "EventBus",
    "SentinelEvent",
    "EventType",
    "SentinelBaseError",
]

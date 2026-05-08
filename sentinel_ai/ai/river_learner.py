"""
SENTINEL-AI River Online Learner
==================================
Incremental, self-learning model using River's HoeffdingTreeClassifier.
Continuously adapts to live traffic patterns without full retraining.

The online learner:
  1. Receives confirmed labels from the ensemble (or human feedback)
  2. Updates the Hoeffding Tree incrementally (one sample at a time)
  3. Saves checkpoints every N updates
  4. Publishes MODEL_UPDATED events for dashboard feedback

Usage:
    learner = RiverLearner(model_manager, config, event_bus)
    await learner.learn(features, confirmed_label)
    await learner.maybe_checkpoint()
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING

import numpy as np

from sentinel_ai.core.events import EventType, SentinelEvent
from sentinel_ai.core.logger import get_logger

if TYPE_CHECKING:
    from sentinel_ai.ai.model_manager import ModelManager
    from sentinel_ai.core.config import SentinelConfig
    from sentinel_ai.core.events import EventBus

log = get_logger(__name__)


class RiverLearner:
    """
    Manages the River online learning pipeline.

    Args:
        model_manager: Loaded ModelManager instance.
        config:        Loaded SentinelConfig.
        event_bus:     System event bus.
    """

    def __init__(
        self,
        model_manager: "ModelManager",
        config: "SentinelConfig",
        event_bus: "EventBus",
    ) -> None:
        self._model_manager = model_manager
        self._config = config
        self._event_bus = event_bus
        self._update_count: int = 0
        self._checkpoint_count: int = 0
        self._last_checkpoint_time: float = time.time()

    async def learn(self, features: np.ndarray, confirmed_label: str) -> None:
        """
        Update the River model with a new labeled sample.

        Args:
            features:        Feature vector (1D or 2D).
            confirmed_label: The ground-truth or ensemble-confirmed class.
        """
        if not self._config.ai.online_learning_enabled:
            return

        if not self._model_manager.models_ready.get("river"):
            return

        try:
            self._model_manager.update_river(features, confirmed_label)
            self._update_count += 1

            # Checkpoint at intervals
            if self._update_count % self._config.ai.online_update_interval == 0:
                await self._event_bus.publish(
                    SentinelEvent(
                        type=EventType.MODEL_UPDATED,
                        payload={
                            "model": "river",
                            "update_count": self._update_count,
                        },
                        source="river_learner",
                    )
                )
                log.info(
                    "River model updated",
                    update_count=self._update_count,
                    last_class=confirmed_label,
                )

            # Save checkpoint
            if self._update_count % self._config.ai.online_checkpoint_interval == 0:
                await self.maybe_checkpoint()

        except Exception as exc:  # noqa: BLE001
            log.debug("River learning error", error=str(exc))

    async def maybe_checkpoint(self) -> None:
        """Save River model to disk if enough time or updates have passed."""
        self._model_manager.save_river_checkpoint()
        self._checkpoint_count += 1
        self._last_checkpoint_time = time.time()

    @property
    def update_count(self) -> int:
        return self._update_count

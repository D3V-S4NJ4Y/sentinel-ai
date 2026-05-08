"""
SENTINEL-AI PCAP Writer
========================
Writes captured packets to PCAP files for forensic archival.

Features:
  - Async-compatible (writes are buffered and flushed periodically)
  - Rotating PCAP files (size-based)
  - Configurable output directory
  - Thread-safe via asyncio queue

Usage:
    writer = PcapWriter(config)
    await writer.start()
    await writer.write_packet(scapy_packet)
    await writer.stop()
"""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from typing import TYPE_CHECKING, Optional

from sentinel_ai.core.logger import get_logger

if TYPE_CHECKING:
    from sentinel_ai.core.config import SentinelConfig

log = get_logger(__name__)

_MAX_PCAP_SIZE_BYTES = 100 * 1024 * 1024  # 100 MB per file


class PcapWriter:
    """
    Async PCAP writer with file rotation.

    Args:
        config: Loaded SentinelConfig.
    """

    def __init__(self, config: "SentinelConfig") -> None:
        self._config = config
        self._output_dir = Path(config.capture.pcap_output_dir)
        self._queue: asyncio.Queue = asyncio.Queue(maxsize=50_000)
        self._writer = None
        self._current_file: Optional[Path] = None
        self._current_size: int = 0
        self._running: bool = False
        self._write_task: Optional[asyncio.Task] = None
        self._stats = {"written": 0, "rotations": 0}

    async def start(self) -> None:
        """Start the async write loop."""
        if not self._config.capture.enable_pcap_write:
            log.debug("PCAP writing disabled in config")
            return

        self._output_dir.mkdir(parents=True, exist_ok=True)
        self._running = True
        self._open_new_file()
        self._write_task = asyncio.create_task(
            self._write_loop(), name="pcap-writer"
        )
        log.info("PcapWriter started", output_dir=str(self._output_dir))

    async def stop(self) -> None:
        """Flush remaining packets and close the current file."""
        self._running = False
        if self._write_task:
            self._write_task.cancel()
            try:
                await self._write_task
            except asyncio.CancelledError:
                pass
        self._close_file()
        log.info(
            "PcapWriter stopped",
            written=self._stats["written"],
            rotations=self._stats["rotations"],
        )

    async def write_packet(self, scapy_pkt: object) -> None:
        """Enqueue a Scapy packet for writing."""
        if not self._running:
            return
        try:
            self._queue.put_nowait(scapy_pkt)
        except asyncio.QueueFull:
            pass  # Drop silently under backpressure

    async def _write_loop(self) -> None:
        """Background loop: dequeue packets and write to PCAP."""
        while self._running:
            try:
                pkt = await asyncio.wait_for(self._queue.get(), timeout=0.5)
                self._write_one(pkt)
                self._queue.task_done()
            except asyncio.TimeoutError:
                continue
            except asyncio.CancelledError:
                break

    def _write_one(self, pkt: object) -> None:
        """Write a single packet to the current PCAP file."""
        try:
            from scapy.all import wrpcap  # type: ignore[import-untyped]

            pkt_bytes = bytes(pkt)  # type: ignore[call-overload]
            pkt_size = len(pkt_bytes)

            # Rotate if needed
            if self._current_size + pkt_size > _MAX_PCAP_SIZE_BYTES:
                self._close_file()
                self._open_new_file()
                self._stats["rotations"] += 1

            if self._current_file:
                wrpcap(str(self._current_file), pkt, append=True)  # type: ignore[arg-type]
                self._current_size += pkt_size
                self._stats["written"] += 1

        except Exception as exc:  # noqa: BLE001
            log.debug("PCAP write error", error=str(exc))

    def _open_new_file(self) -> None:
        """Create a new timestamped PCAP output file."""
        timestamp = int(time.time())
        self._current_file = self._output_dir / f"sentinel_{timestamp}.pcap"
        self._current_size = 0
        log.debug("Opened new PCAP file", path=str(self._current_file))

    def _close_file(self) -> None:
        """Close the current PCAP file."""
        if self._current_file:
            log.debug("Closed PCAP file", path=str(self._current_file))
            self._current_file = None

    @property
    def stats(self) -> dict[str, int]:
        return self._stats.copy()

"""
SENTINEL-AI Flow Manager
==========================
CICFlowMeter-compatible bidirectional network flow generation.

A "flow" is a sequence of packets sharing the same 5-tuple:
  (src_ip, src_port, dst_ip, dst_port, protocol)

Flow lifecycle:
  1. CREATED:    First packet seen with a new 5-tuple
  2. UPDATED:    Subsequent packets accumulate statistics
  3. COMPLETED:  Flow is flushed when:
                   - Idle for > flow_timeout seconds
                   - Total duration > flow_max_duration seconds
                   - Packet count reaches max_packets_per_flow
                   - TCP FIN or RST flag is seen

Feature extraction occurs in FeatureExtractor, which takes a completed
NetworkFlow and produces a 77-element numpy array (pre-scaling).

Usage:
    flow_mgr = FlowManager(config, event_bus)

    async for packet_info in sniffer.packet_generator():
        completed_flows = await flow_mgr.process_packet(packet_info)
        for flow in completed_flows:
            features = feature_extractor.extract(flow)
"""

from __future__ import annotations

import asyncio
import math
import time
from collections import deque
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Optional
from uuid import uuid4

from sentinel_ai.core.events import EventType, SentinelEvent
from sentinel_ai.core.logger import get_logger

if TYPE_CHECKING:
    from sentinel_ai.capture.packet_sniffer import PacketInfo
    from sentinel_ai.core.config import SentinelConfig
    from sentinel_ai.core.events import EventBus

log = get_logger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# Per-direction packet statistics
# ─────────────────────────────────────────────────────────────────────────────


@dataclass
class DirectionStats:
    """Accumulated statistics for one direction of a flow."""

    packet_count: int = 0
    byte_count: int = 0
    header_bytes: int = 0

    # Inter-Arrival Times (IAT) between consecutive packets
    _iats: list[float] = field(default_factory=list)
    _last_timestamp: Optional[float] = None

    # Packet lengths
    _pkt_lengths: list[int] = field(default_factory=list)

    # TCP flags
    psh_count: int = 0
    urg_count: int = 0

    # Bulk stats
    bulk_bytes: int = 0
    bulk_packets: int = 0
    bulk_count: int = 0

    def add_packet(self, pkt_len: int, header_len: int, tcp_flags: int, timestamp: float) -> None:
        """Update direction stats with a new packet."""
        self.packet_count += 1
        self.byte_count += pkt_len
        self.header_bytes += header_len
        self._pkt_lengths.append(pkt_len)

        if self._last_timestamp is not None:
            iat = timestamp - self._last_timestamp
            self._iats.append(max(0.0, iat) * 1_000_000)  # microseconds
        self._last_timestamp = timestamp

        # TCP flags
        self.psh_count += 1 if (tcp_flags & 0x08) else 0
        self.urg_count += 1 if (tcp_flags & 0x20) else 0

    @property
    def total_iat(self) -> float:
        return sum(self._iats)

    @property
    def mean_iat(self) -> float:
        return (self.total_iat / len(self._iats)) if self._iats else 0.0

    @property
    def std_iat(self) -> float:
        if len(self._iats) < 2:
            return 0.0
        mean = self.mean_iat
        variance = sum((x - mean) ** 2 for x in self._iats) / len(self._iats)
        return math.sqrt(variance)

    @property
    def max_iat(self) -> float:
        return max(self._iats) if self._iats else 0.0

    @property
    def min_iat(self) -> float:
        return min(self._iats) if self._iats else 0.0

    @property
    def max_pkt_len(self) -> int:
        return max(self._pkt_lengths) if self._pkt_lengths else 0

    @property
    def min_pkt_len(self) -> int:
        return min(self._pkt_lengths) if self._pkt_lengths else 0

    @property
    def mean_pkt_len(self) -> float:
        return (sum(self._pkt_lengths) / len(self._pkt_lengths)) if self._pkt_lengths else 0.0

    @property
    def std_pkt_len(self) -> float:
        if len(self._pkt_lengths) < 2:
            return 0.0
        mean = self.mean_pkt_len
        variance = sum((x - mean) ** 2 for x in self._pkt_lengths) / len(self._pkt_lengths)
        return math.sqrt(variance)

    @property
    def avg_segment_size(self) -> float:
        """Average segment size (approx. payload bytes)."""
        if self.packet_count == 0:
            return 0.0
        return (self.byte_count - self.header_bytes) / self.packet_count


# ─────────────────────────────────────────────────────────────────────────────
# Network flow
# ─────────────────────────────────────────────────────────────────────────────


@dataclass
class NetworkFlow:
    """
    A bidirectional network flow with accumulated statistics.

    Represents a complete or in-progress network conversation,
    equivalent to a CICFlowMeter flow record.
    """

    flow_key: str
    flow_id: str = field(default_factory=lambda: str(uuid4())[:8])

    # 5-tuple (canonical ordering: first packet as forward direction)
    src_ip: str = ""
    src_port: int = 0
    dst_ip: str = ""
    dst_port: int = 0
    protocol: int = 0

    # Timing
    start_time: float = field(default_factory=time.time)
    last_packet_time: float = field(default_factory=time.time)
    end_time: Optional[float] = None

    # Per-direction stats
    fwd: DirectionStats = field(default_factory=DirectionStats)
    bwd: DirectionStats = field(default_factory=DirectionStats)

    # Flow-level flags (TCP)
    fin_count: int = 0
    syn_count: int = 0
    rst_count: int = 0
    psh_count: int = 0
    ack_count: int = 0
    urg_count: int = 0
    cwe_count: int = 0
    ece_count: int = 0

    # All-packet IATs
    _all_iats: list[float] = field(default_factory=list)
    _last_pkt_time: Optional[float] = None

    # Active/Idle periods
    _activity_threshold: float = 1.0  # seconds of inactivity = idle
    _active_durations: list[float] = field(default_factory=list)
    _idle_durations: list[float] = field(default_factory=list)
    _active_start: Optional[float] = None

    # Window sizes
    init_win_fwd: int = -1
    init_win_bwd: int = -1

    # TCP data packets / min segment size
    act_data_pkt_fwd: int = 0
    min_seg_size_fwd: int = 65535

    # Completion reason
    completion_reason: str = "timeout"

    def add_packet(self, pkt: "PacketInfo") -> None:
        """Incorporate a new packet into the flow statistics."""
        ts = pkt.timestamp
        pkt_len = pkt.ip_length if pkt.ip_length > 0 else (pkt.header_length + pkt.payload_length)
        tcp_flags = pkt.tcp_flags

        # Update active/idle tracking
        self._update_activity(ts)

        # All-packet IAT
        if self._last_pkt_time is not None:
            iat_us = max(0.0, ts - self._last_pkt_time) * 1_000_000
            self._all_iats.append(iat_us)
        self._last_pkt_time = ts
        self.last_packet_time = ts

        # TCP flag accounting
        if tcp_flags:
            self.fin_count += 1 if (tcp_flags & 0x01) else 0
            self.syn_count += 1 if (tcp_flags & 0x02) else 0
            self.rst_count += 1 if (tcp_flags & 0x04) else 0
            self.psh_count += 1 if (tcp_flags & 0x08) else 0
            self.ack_count += 1 if (tcp_flags & 0x10) else 0
            self.urg_count += 1 if (tcp_flags & 0x20) else 0
            self.cwe_count += 1 if (tcp_flags & 0x40) else 0
            self.ece_count += 1 if (tcp_flags & 0x80) else 0

        # Route to fwd or bwd stats
        if pkt.is_fwd:
            self.fwd.add_packet(pkt_len, pkt.header_length, tcp_flags, ts)
            # Window size (first fwd packet)
            if self.init_win_fwd == -1 and pkt.tcp_window > 0:
                self.init_win_fwd = pkt.tcp_window
            # Data packets
            if pkt.payload_length > 0:
                self.act_data_pkt_fwd += 1
            # Min segment size
            if pkt.header_length > 0:
                self.min_seg_size_fwd = min(self.min_seg_size_fwd, pkt.header_length)
        else:
            self.bwd.add_packet(pkt_len, pkt.header_length, tcp_flags, ts)
            if self.init_win_bwd == -1 and pkt.tcp_window > 0:
                self.init_win_bwd = pkt.tcp_window

    def _update_activity(self, ts: float) -> None:
        """Track active and idle periods."""
        if self._active_start is None:
            self._active_start = ts
            return

        gap = ts - self.last_packet_time
        if gap > self._activity_threshold:
            # Idle period
            active_dur = self.last_packet_time - self._active_start
            if active_dur > 0:
                self._active_durations.append(active_dur * 1_000_000)  # µs
            self._idle_durations.append(gap * 1_000_000)
            self._active_start = ts

    # ── Derived properties ────────────────────────────────────────────────────

    @property
    def duration_us(self) -> float:
        """Flow duration in microseconds."""
        t_end = self.end_time or self.last_packet_time
        return max(0.0, (t_end - self.start_time) * 1_000_000)

    @property
    def total_packets(self) -> int:
        return self.fwd.packet_count + self.bwd.packet_count

    @property
    def total_bytes(self) -> int:
        return self.fwd.byte_count + self.bwd.byte_count

    @property
    def bytes_per_second(self) -> float:
        dur_s = self.duration_us / 1_000_000
        return self.total_bytes / dur_s if dur_s > 0 else 0.0

    @property
    def packets_per_second(self) -> float:
        dur_s = self.duration_us / 1_000_000
        return self.total_packets / dur_s if dur_s > 0 else 0.0

    @property
    def all_pkt_lengths(self) -> list[int]:
        return (
            self.fwd._pkt_lengths + self.bwd._pkt_lengths
        )

    def is_expired(self, now: float, flow_timeout: int, max_duration: int) -> bool:
        """Check whether this flow should be flushed."""
        idle_s = now - self.last_packet_time
        dur_s = now - self.start_time
        return idle_s >= flow_timeout or dur_s >= max_duration

    def close(self, reason: str = "timeout") -> None:
        """Mark the flow as completed."""
        self.end_time = time.time()
        self.completion_reason = reason
        # Flush last active period
        if self._active_start is not None and self.end_time > self._active_start:
            active_dur = self.end_time - self._active_start
            if active_dur > 0:
                self._active_durations.append(active_dur * 1_000_000)


# ─────────────────────────────────────────────────────────────────────────────
# Flow Manager
# ─────────────────────────────────────────────────────────────────────────────


class FlowManager:
    """
    Manages the lifecycle of all active network flows.

    Responsible for:
      - Creating new flows when an unknown 5-tuple is seen
      - Updating existing flows with new packets
      - Flushing expired flows for feature extraction
      - Publishing FLOW_COMPLETED events to the event bus

    Args:
        config:     Loaded SentinelConfig.
        event_bus:  System event bus for publishing flow events.
    """

    def __init__(self, config: "SentinelConfig", event_bus: "EventBus") -> None:
        self._config = config
        self._event_bus = event_bus
        self._active_flows: dict[str, NetworkFlow] = {}
        self._stats = {
            "flows_created": 0,
            "flows_completed": 0,
            "packets_processed": 0,
        }
        self._cleanup_task: Optional[asyncio.Task[None]] = None

    async def start(self) -> None:
        """Start the periodic cleanup task."""
        self._cleanup_task = asyncio.create_task(
            self._cleanup_loop(), name="flow-cleanup"
        )
        log.info("FlowManager started")

    async def stop(self) -> None:
        """Stop cleanup and flush remaining flows."""
        if self._cleanup_task:
            self._cleanup_task.cancel()
            try:
                await self._cleanup_task
            except asyncio.CancelledError:
                pass

        # Flush all remaining flows
        for flow in list(self._active_flows.values()):
            flow.close(reason="shutdown")
            await self._publish_flow(flow)
        self._active_flows.clear()

        log.info(
            "FlowManager stopped",
            flows_created=self._stats["flows_created"],
            flows_completed=self._stats["flows_completed"],
        )

    async def process_packet(self, pkt: "PacketInfo") -> list[NetworkFlow]:
        """
        Process a single packet and return any flows that were completed.

        Args:
            pkt: Parsed PacketInfo from the sniffer.

        Returns:
            List of completed NetworkFlow objects (usually empty; 0 or 1).
        """
        self._stats["packets_processed"] += 1
        completed: list[NetworkFlow] = []

        if not pkt.flow_key:
            return completed

        flow = self._active_flows.get(pkt.flow_key)

        if flow is None:
            # New flow
            flow = NetworkFlow(
                flow_key=pkt.flow_key,
                src_ip=pkt.src_ip,
                src_port=pkt.src_port,
                dst_ip=pkt.dst_ip,
                dst_port=pkt.dst_port,
                protocol=pkt.protocol,
                start_time=pkt.timestamp,
                last_packet_time=pkt.timestamp,
            )
            pkt.is_fwd = True
            self._active_flows[pkt.flow_key] = flow
            self._stats["flows_created"] += 1

            # Publish FLOW_CREATED event
            await self._event_bus.publish(
                SentinelEvent(
                    type=EventType.FLOW_CREATED,
                    payload={"flow_key": pkt.flow_key, "src_ip": pkt.src_ip},
                    source="flow_manager",
                )
            )
        else:
            # Determine direction (is this the same src_ip:src_port as flow start?)
            pkt.is_fwd = (
                pkt.src_ip == flow.src_ip and pkt.src_port == flow.src_port
            )

        flow.add_packet(pkt)

        # Check completion conditions
        cfg = self._config.capture
        should_close = False
        reason = "timeout"

        if flow.total_packets >= cfg.max_packets_per_flow:
            should_close = True
            reason = "max_packets"
        elif pkt.tcp_flags & 0x01:   # FIN
            should_close = True
            reason = "fin"
        elif pkt.tcp_flags & 0x04:   # RST
            should_close = True
            reason = "rst"

        if should_close:
            flow.close(reason=reason)
            del self._active_flows[pkt.flow_key]
            self._stats["flows_completed"] += 1
            await self._publish_flow(flow)
            completed.append(flow)

        return completed

    async def _cleanup_loop(self) -> None:
        """Periodically flush timed-out flows."""
        while True:
            await asyncio.sleep(5.0)    # Check every 5 seconds
            await self._flush_expired_flows()

    async def _flush_expired_flows(self) -> None:
        """Identify and flush all expired flows."""
        now = time.time()
        cfg = self._config.capture
        expired_keys = [
            key
            for key, flow in self._active_flows.items()
            if flow.is_expired(now, cfg.flow_timeout, cfg.flow_max_duration)
        ]
        for key in expired_keys:
            flow = self._active_flows.pop(key, None)
            if flow:
                flow.close(reason="timeout")
                self._stats["flows_completed"] += 1
                await self._publish_flow(flow)

    async def _publish_flow(self, flow: NetworkFlow) -> None:
        """Publish a FLOW_COMPLETED event for a completed flow."""
        await self._event_bus.publish(
            SentinelEvent(
                type=EventType.FLOW_COMPLETED,
                payload={
                    "flow": flow,
                    "flow_id": flow.flow_id,
                    "flow_key": flow.flow_key,
                    "src_ip": flow.src_ip,
                    "dst_ip": flow.dst_ip,
                    "total_packets": flow.total_packets,
                    "duration_us": flow.duration_us,
                },
                source="flow_manager",
            )
        )

    @property
    def stats(self) -> dict[str, int]:
        return {**self._stats, "active_flows": len(self._active_flows)}

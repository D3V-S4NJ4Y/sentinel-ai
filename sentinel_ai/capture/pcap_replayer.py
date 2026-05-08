"""
SENTINEL-AI PCAP Replayer
===========================
Replays a PCAP file through the full pipeline as if it were live traffic.
Ideal for testing, benchmarking, and demo mode without a live network.

Features:
  - Configurable replay speed (1x, 10x, realtime)
  - Progress reporting
  - Loops infinitely in demo mode

Usage:
    replayer = PcapReplayer(config, event_bus)
    await replayer.replay("tests/fixtures/sample.pcap", speed=10.0)
"""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from typing import TYPE_CHECKING, Optional

from sentinel_ai.capture.packet_sniffer import PacketInfo, _make_flow_key
from sentinel_ai.core.exceptions import PcapFileError
from sentinel_ai.core.logger import get_logger

if TYPE_CHECKING:
    from sentinel_ai.core.config import SentinelConfig
    from sentinel_ai.core.events import EventBus

log = get_logger(__name__)


class PcapReplayer:
    """
    Replays a PCAP file by feeding PacketInfo objects into the async pipeline.

    Args:
        config:     Loaded SentinelConfig.
        event_bus:  System event bus.
    """

    def __init__(self, config: "SentinelConfig", event_bus: "EventBus") -> None:
        self._config = config
        self._event_bus = event_bus
        self._running: bool = False
        self._stats: dict[str, int] = {"replayed": 0, "skipped": 0}

    async def replay(
        self,
        pcap_path: str | Path,
        speed: float = 1.0,
        loop: bool = False,
        max_packets: Optional[int] = None,
        packet_callback: Optional[object] = None,
    ) -> None:
        """
        Replay all packets from a PCAP file.

        Args:
            pcap_path:        Path to the PCAP file.
            speed:            Replay speed multiplier (1.0 = realtime, 0 = as fast as possible).
            loop:             If True, replay the file indefinitely.
            max_packets:      Maximum number of packets to replay (None = all).
            packet_callback:  Async callable(PacketInfo) invoked for each packet.
        """
        pcap_path = Path(pcap_path)
        if not pcap_path.exists():
            raise PcapFileError(str(pcap_path), "File not found")

        log.info(
            "Starting PCAP replay",
            path=str(pcap_path),
            speed=f"{speed}x",
            loop=loop,
        )

        self._running = True
        iteration = 0

        try:
            while self._running:
                iteration += 1
                log.debug("PCAP replay iteration", iteration=iteration)
                await self._replay_once(
                    pcap_path, speed, max_packets, packet_callback
                )
                if not loop:
                    break

        finally:
            self._running = False
            log.info(
                "PCAP replay complete",
                packets_replayed=self._stats["replayed"],
                packets_skipped=self._stats["skipped"],
            )

    async def _replay_once(
        self,
        pcap_path: Path,
        speed: float,
        max_packets: Optional[int],
        callback: Optional[object],
    ) -> None:
        """Single pass through the PCAP file."""
        try:
            from scapy.all import rdpcap  # type: ignore[import-untyped]
        except ImportError:
            raise PcapFileError(str(pcap_path), "Scapy not installed")

        try:
            packets = rdpcap(str(pcap_path))
        except Exception as exc:
            raise PcapFileError(str(pcap_path), str(exc)) from exc

        prev_ts: Optional[float] = None
        replay_start = time.monotonic()
        first_pkt_ts: Optional[float] = None

        for i, pkt in enumerate(packets):
            if not self._running:
                break
            if max_packets and i >= max_packets:
                break

            pkt_info = self._parse_scapy_packet(pkt)
            if pkt_info is None:
                self._stats["skipped"] += 1
                continue

            # Timing: simulate real-time or faster replay
            if speed > 0 and first_pkt_ts is not None:
                elapsed_replay = time.monotonic() - replay_start
                elapsed_pcap = (pkt_info.timestamp - first_pkt_ts) / speed
                sleep_for = elapsed_pcap - elapsed_replay
                if sleep_for > 0:
                    await asyncio.sleep(sleep_for)
            elif first_pkt_ts is None:
                first_pkt_ts = pkt_info.timestamp
                replay_start = time.monotonic()

            self._stats["replayed"] += 1

            if callback is not None:
                await callback(pkt_info)  # type: ignore[operator]

            # Yield control periodically
            if i % 100 == 0:
                await asyncio.sleep(0)

    def _parse_scapy_packet(self, pkt: object) -> Optional[PacketInfo]:
        """Parse a single Scapy packet into PacketInfo."""
        try:
            from scapy.layers.inet import IP, TCP, UDP, ICMP  # type: ignore[import-untyped]

            if IP not in pkt:  # type: ignore[operator]
                return None

            ip = pkt[IP]  # type: ignore[index]
            info = PacketInfo(
                timestamp=float(pkt.time),  # type: ignore[attr-defined]
                src_ip=ip.src,
                dst_ip=ip.dst,
                protocol=ip.proto,
                ip_flags=int(ip.flags),
                ip_ttl=ip.ttl,
                ip_length=ip.len,
                header_length=ip.ihl * 4,
            )

            if TCP in pkt:  # type: ignore[operator]
                tcp = pkt[TCP]  # type: ignore[index]
                info.src_port = tcp.sport
                info.dst_port = tcp.dport
                info.tcp_flags = int(tcp.flags)
                info.tcp_window = tcp.window
                info.payload_length = len(tcp.payload)
                info.header_length += tcp.dataofs * 4
            elif UDP in pkt:  # type: ignore[operator]
                udp = pkt[UDP]  # type: ignore[index]
                info.src_port = udp.sport
                info.dst_port = udp.dport
                info.payload_length = udp.len - 8
                info.header_length += 8

            info.flow_key = _make_flow_key(
                info.src_ip, info.src_port,
                info.dst_ip, info.dst_port,
                info.protocol,
            )
            return info

        except Exception:  # noqa: BLE001
            return None

    def stop(self) -> None:
        """Signal the replayer to stop after the current packet."""
        self._running = False

    @property
    def stats(self) -> dict[str, int]:
        return self._stats.copy()

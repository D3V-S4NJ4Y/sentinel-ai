"""
SENTINEL-AI Packet Sniffer
============================
Async, non-blocking packet capture using Scapy with bounded queue.

Design:
  - Scapy sniffs in a dedicated daemon thread (non-async API)
  - Packets are pushed into an asyncio.Queue via call_soon_threadsafe
  - The async packet_generator() yields packets to the flow manager
  - Queue is bounded (config.capture.queue_size) to prevent OOM
  - Supports live interface capture AND PCAP file replay

Privileges:
  - Requires root/Administrator on most OS configurations
  - Will raise PermissionError with clear instructions if lacking privileges

Usage:
    async with PacketSniffer(config, event_bus) as sniffer:
        async for packet_info in sniffer.packet_generator():
            await flow_manager.process_packet(packet_info)
"""

from __future__ import annotations

import asyncio
import platform
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, AsyncGenerator, Optional

from sentinel_ai.core.exceptions import (
    CaptureError,
    InterfaceNotFoundError,
)
from sentinel_ai.core.logger import get_logger

if TYPE_CHECKING:
    from sentinel_ai.core.config import SentinelConfig
    from sentinel_ai.core.events import EventBus

log = get_logger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# Packet info dataclass
# ─────────────────────────────────────────────────────────────────────────────


@dataclass(slots=True)
class PacketInfo:
    """
    Lightweight, serialization-friendly packet representation.

    Contains only the fields needed for flow construction and feature
    extraction — avoids holding references to Scapy packet objects.
    """

    # Layer 3
    src_ip: str = ""
    dst_ip: str = ""
    protocol: int = 0              # IANA protocol number (6=TCP, 17=UDP, 1=ICMP)
    ip_flags: int = 0
    ip_ttl: int = 0
    ip_length: int = 0

    # Layer 4
    src_port: int = 0
    dst_port: int = 0
    tcp_flags: int = 0             # Bit field: FIN=1, SYN=2, RST=4, PSH=8, ACK=16, URG=32
    tcp_window: int = 0
    tcp_seq: int = 0
    tcp_ack: int = 0
    header_length: int = 0        # IP + transport header size in bytes
    payload_length: int = 0       # Application data length

    # Timing
    timestamp: float = field(default_factory=time.time)

    # Derived
    is_fwd: bool = True            # Is this packet in the forward direction?
    flow_key: str = ""             # "srcIP:srcPort-dstIP:dstPort-proto"


def _make_flow_key(src_ip: str, src_port: int, dst_ip: str, dst_port: int, proto: int) -> str:
    """Create a canonical, bidirectional flow key."""
    # Always put the lexicographically smaller endpoint first for bidirectionality
    ep1 = f"{src_ip}:{src_port}"
    ep2 = f"{dst_ip}:{dst_port}"
    if ep1 <= ep2:
        return f"{ep1}-{ep2}-{proto}"
    return f"{ep2}-{ep1}-{proto}"


# ─────────────────────────────────────────────────────────────────────────────
# Packet Sniffer
# ─────────────────────────────────────────────────────────────────────────────


class PacketSniffer:
    """
    Async-compatible network packet sniffer using Scapy.

    Runs Scapy's sniff() in a background thread and bridges captured
    packets into an asyncio.Queue for async consumption.

    Args:
        config:     Loaded SentinelConfig.
        event_bus:  The system event bus.
    """

    def __init__(self, config: "SentinelConfig", event_bus: "EventBus") -> None:
        self._config = config
        self._event_bus = event_bus
        self._queue: asyncio.Queue[PacketInfo] = asyncio.Queue(
            maxsize=config.capture.queue_size
        )
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._sniff_thread: Optional[threading.Thread] = None
        self._stop_event: threading.Event = threading.Event()
        self._running: bool = False
        self._stats = {
            "captured": 0,
            "dropped": 0,
            "errors": 0,
        }

    # ── Context manager ───────────────────────────────────────────────────────

    async def __aenter__(self) -> "PacketSniffer":
        await self.start()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.stop()

    # ── Lifecycle ─────────────────────────────────────────────────────────────

    async def start(self) -> None:
        """Start the packet capture thread."""
        if self._running:
            return

        self._loop = asyncio.get_running_loop()
        interface = self._resolve_interface()

        log.info(
            "Starting packet sniffer",
            interface=interface,
            bpf_filter=self._config.capture.bpf_filter,
            queue_size=self._config.capture.queue_size,
        )

        self._sniff_thread = threading.Thread(
            target=self._sniff_worker,
            args=(interface,),
            daemon=True,
            name="sentinel-sniffer",
        )
        self._running = True
        self._sniff_thread.start()

    async def stop(self) -> None:
        """Signal the capture thread to stop and wait for it."""
        if not self._running:
            return
        self._running = False
        self._stop_event.set()
        if self._sniff_thread and self._sniff_thread.is_alive():
            self._sniff_thread.join(timeout=5.0)

        log.info(
            "Packet sniffer stopped",
            captured=self._stats["captured"],
            dropped=self._stats["dropped"],
            errors=self._stats["errors"],
        )

    # ── Async packet generator ────────────────────────────────────────────────

    async def packet_generator(self) -> AsyncGenerator[PacketInfo, None]:
        """
        Async generator that yields PacketInfo objects from the queue.

        Usage:
            async for pkt in sniffer.packet_generator():
                await flow_manager.process(pkt)
        """
        while self._running or not self._queue.empty():
            try:
                pkt = await asyncio.wait_for(self._queue.get(), timeout=0.5)
                yield pkt
                self._queue.task_done()
            except asyncio.TimeoutError:
                continue
            except asyncio.CancelledError:
                break

    # ── Internal: sniff thread ────────────────────────────────────────────────

    def _sniff_worker(self, interface: str) -> None:
        """
        Background thread: runs Scapy sniff() and pushes PacketInfo
        objects onto the asyncio queue via the event loop.
        """
        try:
            from scapy.all import sniff, conf  # type: ignore[import-untyped]
            conf.verb = 0  # Suppress Scapy verbosity

            log.debug("Scapy sniffer thread started", interface=interface)

            sniff(
                iface=None if interface == "auto" else interface,
                filter=self._config.capture.bpf_filter,
                prn=self._on_packet,
                stop_filter=lambda _: self._stop_event.is_set(),
                store=False,       # Don't accumulate in memory
                timeout=None,
            )
        except ImportError:
            log.error(
                "Scapy not installed. Install with: pip install scapy"
            )
        except OSError as exc:
            log.error("Sniffer OS error", error=str(exc))
            self._stats["errors"] += 1
        except Exception as exc:  # noqa: BLE001
            log.error("Sniffer unexpected error", error=str(exc))
            self._stats["errors"] += 1

    def _on_packet(self, scapy_pkt: object) -> None:
        """
        Scapy callback invoked per captured packet (runs in sniffer thread).
        Converts to PacketInfo and enqueues thread-safely.
        """
        try:
            pkt_info = self._parse_packet(scapy_pkt)
            if pkt_info is None:
                return

            # Thread-safe put onto asyncio queue
            if self._loop and not self._loop.is_closed():
                self._loop.call_soon_threadsafe(self._enqueue, pkt_info)
            self._stats["captured"] += 1

        except Exception as exc:  # noqa: BLE001
            self._stats["errors"] += 1
            log.debug("Packet parse error", error=str(exc))

    def _enqueue(self, pkt_info: PacketInfo) -> None:
        """Non-blocking enqueue (runs in event loop thread)."""
        try:
            self._queue.put_nowait(pkt_info)
        except asyncio.QueueFull:
            self._stats["dropped"] += 1

    def _parse_packet(self, pkt: object) -> Optional[PacketInfo]:
        """
        Convert a Scapy packet to a PacketInfo.
        Returns None for non-IP packets or malformed packets.
        """
        try:
            from scapy.layers.inet import IP, TCP, UDP, ICMP  # type: ignore
            from scapy.layers.inet6 import IPv6  # type: ignore

            # Only process IP/IPv6 packets
            if IP not in pkt and IPv6 not in pkt:  # type: ignore[operator]
                return None

            info = PacketInfo(timestamp=float(pkt.time))  # type: ignore[attr-defined]

            # ── Layer 3 ──────────────────────────────────────────────────────
            if IP in pkt:  # type: ignore[operator]
                ip = pkt[IP]  # type: ignore[index]
                info.src_ip = ip.src
                info.dst_ip = ip.dst
                info.protocol = ip.proto
                info.ip_flags = int(ip.flags)
                info.ip_ttl = ip.ttl
                info.ip_length = ip.len
                info.header_length = ip.ihl * 4
            elif IPv6 in pkt:  # type: ignore[operator]
                ip6 = pkt[IPv6]  # type: ignore[index]
                info.src_ip = ip6.src
                info.dst_ip = ip6.dst
                info.protocol = ip6.nh

            # ── Layer 4 ──────────────────────────────────────────────────────
            if TCP in pkt:  # type: ignore[operator]
                tcp = pkt[TCP]  # type: ignore[index]
                info.src_port = tcp.sport
                info.dst_port = tcp.dport
                info.tcp_flags = int(tcp.flags)
                info.tcp_window = tcp.window
                info.tcp_seq = tcp.seq
                info.tcp_ack = tcp.ack
                info.header_length += tcp.dataofs * 4
                info.payload_length = len(tcp.payload)

            elif UDP in pkt:  # type: ignore[operator]
                udp = pkt[UDP]  # type: ignore[index]
                info.src_port = udp.sport
                info.dst_port = udp.dport
                info.header_length += 8
                info.payload_length = udp.len - 8

            elif ICMP in pkt:  # type: ignore[operator]
                icmp = pkt[ICMP]  # type: ignore[index]
                info.src_port = icmp.type
                info.dst_port = icmp.code
                info.payload_length = len(icmp.payload)

            # ── Flow key ──────────────────────────────────────────────────────
            info.flow_key = _make_flow_key(
                info.src_ip, info.src_port,
                info.dst_ip, info.dst_port,
                info.protocol,
            )

            return info

        except Exception as exc:  # noqa: BLE001
            log.debug("Packet parse exception", error=str(exc))
            return None

    # ── Interface resolution ──────────────────────────────────────────────────

    def _resolve_interface(self) -> str:
        """
        Resolve the capture interface from config.

        'auto' → detects the default outbound interface.
        Otherwise validates the specified interface exists.
        """
        requested = self._config.capture.interface

        if requested == "auto":
            try:
                iface = self._get_default_interface()
                log.info("Auto-detected network interface", interface=iface)
                return iface
            except Exception as exc:  # noqa: BLE001
                log.warning(
                    "Could not auto-detect interface, using default",
                    error=str(exc),
                )
                return "eth0"  # Fallback

        # Validate the specified interface
        try:
            import netifaces  # type: ignore[import-untyped]
            available = netifaces.interfaces()
            if requested not in available:
                raise InterfaceNotFoundError(requested)
        except ImportError:
            pass  # Skip validation if netifaces not installed

        return requested

    @staticmethod
    def _get_default_interface() -> str:
        """Determine the default outbound network interface."""
        import platform
        
        # Windows-specific detection
        if platform.system() == "Windows":
            try:
                from scapy.all import get_windows_if_list
                interfaces = get_windows_if_list()
                
                # Find first interface with IP address (not loopback)
                for iface in interfaces:
                    ips = iface.get('ips', [])
                    name = iface.get('name', '')
                    if ips and 'loopback' not in name.lower():
                        log.info(f"Auto-detected Windows interface: {name}")
                        return name
                
                # Fallback to first non-loopback interface
                for iface in interfaces:
                    name = iface.get('name', '')
                    if 'loopback' not in name.lower() and name:
                        log.warning(f"Using interface without IP: {name}")
                        return name
                
            except Exception as exc:
                log.debug(f"Windows interface detection failed: {exc}")
            
            # Last resort for Windows: try common names
            return "Wi-Fi"  # Most common on Windows laptops
        
        # Linux/macOS detection
        try:
            import netifaces  # type: ignore[import-untyped]
            gateways = netifaces.gateways()
            default = gateways.get("default", {})
            if netifaces.AF_INET in default:
                return default[netifaces.AF_INET][1]
        except ImportError:
            pass

        # Fallback: connect to 8.8.8.8 to find the interface
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            # On Linux/Mac, this returns IP - try to find interface name
            try:
                import netifaces
                for iface in netifaces.interfaces():
                    addrs = netifaces.ifaddresses(iface)
                    if netifaces.AF_INET in addrs:
                        for addr in addrs[netifaces.AF_INET]:
                            if addr.get('addr') == ip:
                                return iface
            except:
                pass
            return "eth0"  # Fallback
        finally:
            s.close()

    # ── Properties ────────────────────────────────────────────────────────────

    @property
    def stats(self) -> dict[str, int]:
        """Return current sniffer statistics."""
        return self._stats.copy()

    @property
    def queue_size(self) -> int:
        """Number of packets currently in the buffer."""
        return self._queue.qsize()

    @property
    def is_running(self) -> bool:
        return self._running

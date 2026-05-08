"""
SENTINEL-AI Protocol Parser
=============================
Protocol-specific packet parsing helpers for identifying and
classifying application-layer patterns.

Used to:
  - Detect HTTP/HTTPS vs raw TCP patterns
  - Identify DNS query targets
  - Extract SMB/FTP/SSH signatures for context enrichment
  - Flag suspicious application-layer patterns
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from sentinel_ai.core.constants import WELL_KNOWN_PORTS
from sentinel_ai.core.logger import get_logger

log = get_logger(__name__)


@dataclass
class ProtocolInfo:
    """Enriched protocol information for a packet/flow."""
    protocol_name: str = "UNKNOWN"
    service_name: str = "UNKNOWN"
    is_encrypted: bool = False
    is_well_known_port: bool = False
    direction: str = ""       # "inbound" | "outbound"
    flags_summary: str = ""   # e.g., "SYN", "SYN+ACK", "RST"


def parse_protocol(
    src_port: int,
    dst_port: int,
    protocol_num: int,
    tcp_flags: int = 0,
) -> ProtocolInfo:
    """
    Determine protocol and service information from port numbers.

    Args:
        src_port:     Source port (0–65535).
        dst_port:     Destination port (0–65535).
        protocol_num: IANA protocol number (6=TCP, 17=UDP, etc.).
        tcp_flags:    TCP flags byte (0 for non-TCP protocols).

    Returns:
        A ProtocolInfo with service classification.
    """
    proto_names = {6: "TCP", 17: "UDP", 1: "ICMP", 41: "IPv6", 47: "GRE"}
    proto_name = proto_names.get(protocol_num, f"PROTO_{protocol_num}")

    # Service detection (destination port takes priority)
    service = WELL_KNOWN_PORTS.get(dst_port) or WELL_KNOWN_PORTS.get(src_port) or "UNKNOWN"
    is_well_known = dst_port in WELL_KNOWN_PORTS or src_port in WELL_KNOWN_PORTS

    # Encrypted services
    encrypted_services = {"HTTPS", "SMTPS", "IMAPS", "POP3S", "HTTPS-Alt"}
    is_encrypted = service in encrypted_services

    # TCP flags summary
    flags_summary = _summarize_tcp_flags(tcp_flags)

    return ProtocolInfo(
        protocol_name=proto_name,
        service_name=service,
        is_encrypted=is_encrypted,
        is_well_known_port=is_well_known,
        flags_summary=flags_summary,
    )


def detect_scan_pattern(
    dst_port: int,
    tcp_flags: int,
    payload_length: int,
) -> Optional[str]:
    """
    Detect common port scanning patterns from a single packet.

    Returns:
        Scan type string if detected, None otherwise.
    """
    # SYN scan: SYN flag only, no ACK
    if tcp_flags == 0x02:   # SYN
        return "syn_scan"

    # NULL scan: no flags at all
    if tcp_flags == 0x00:
        return "null_scan"

    # XMAS scan: FIN+PSH+URG
    if tcp_flags & 0x29 == 0x29:
        return "xmas_scan"

    # FIN scan: only FIN
    if tcp_flags == 0x01:
        return "fin_scan"

    # ACK scan
    if tcp_flags == 0x10:
        return "ack_scan"

    return None


def _summarize_tcp_flags(flags: int) -> str:
    """Convert a TCP flags integer to a human-readable string."""
    if flags == 0:
        return ""
    flag_names = []
    if flags & 0x01: flag_names.append("FIN")
    if flags & 0x02: flag_names.append("SYN")
    if flags & 0x04: flag_names.append("RST")
    if flags & 0x08: flag_names.append("PSH")
    if flags & 0x10: flag_names.append("ACK")
    if flags & 0x20: flag_names.append("URG")
    if flags & 0x40: flag_names.append("CWR")
    if flags & 0x80: flag_names.append("ECE")
    return "+".join(flag_names)


def classify_traffic_by_port(dst_port: int) -> str:
    """
    Classify traffic type based on destination port.

    Returns:
        Traffic category string (e.g., "web", "database", "admin", etc.)
    """
    web_ports = {80, 443, 8080, 8443, 8000, 8888}
    db_ports = {1433, 1521, 3306, 5432, 27017, 6379}
    admin_ports = {22, 23, 3389, 5900}
    email_ports = {25, 110, 143, 465, 587, 993, 995}
    dns_ports = {53}
    file_ports = {20, 21, 445, 139}

    if dst_port in web_ports:
        return "web"
    if dst_port in db_ports:
        return "database"
    if dst_port in admin_ports:
        return "admin/remote"
    if dst_port in email_ports:
        return "email"
    if dst_port in dns_ports:
        return "dns"
    if dst_port in file_ports:
        return "file_transfer"
    if dst_port < 1024:
        return "system"
    if 1024 <= dst_port <= 49151:
        return "registered"
    return "ephemeral"

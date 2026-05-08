"""
SENTINEL-AI Analytics Module
==============================
Real-time traffic analytics and threat intelligence reporting.

Provides:
  - TrafficAnalyzer: rolling window statistics (packets/sec, flows/sec)
  - ThreatIntelligence: per-IP / per-attack-type aggregation
  - ReportGenerator: export JSON/CSV threat reports

Usage:
    analyzer = TrafficAnalyzer()
    analyzer.record_packet(src_ip, dst_ip, protocol, size)
    stats = analyzer.get_stats()

    intel = ThreatIntelligence()
    intel.record_threat(prediction_result, threat_score)
    top_attackers = intel.top_ips(n=10)
"""

from __future__ import annotations

import csv
import json
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from sentinel_ai.ai.ensemble_predictor import PredictionResult


# ─────────────────────────────────────────────────────────────────────────────
# Traffic Analyzer
# ─────────────────────────────────────────────────────────────────────────────


@dataclass
class TrafficStats:
    """Rolling window traffic statistics snapshot."""
    packets_per_sec: float = 0.0
    flows_per_sec: float = 0.0
    bytes_per_sec: float = 0.0
    threats_per_min: float = 0.0
    top_src_ips: list[tuple[str, int]] = field(default_factory=list)
    top_dst_ports: list[tuple[int, int]] = field(default_factory=list)
    protocol_breakdown: dict[str, int] = field(default_factory=dict)
    window_seconds: int = 60


class TrafficAnalyzer:
    """
    Rolling-window traffic statistics analyzer.

    Maintains time-bucketed counters for packets, bytes, flows,
    and produces per-second rates over a configurable window.

    Args:
        window_seconds: Rolling window duration (default 60s).
    """

    def __init__(self, window_seconds: int = 60) -> None:
        self._window = window_seconds
        # Deques of (timestamp, value) tuples
        self._packets: deque[tuple[float, int]] = deque()
        self._bytes: deque[tuple[float, int]] = deque()
        self._flows: deque[tuple[float, int]] = deque()
        self._threats: deque[tuple[float, int]] = deque()

        # Counters
        self._src_ip_counts: defaultdict[str, int] = defaultdict(int)
        self._dst_port_counts: defaultdict[int, int] = defaultdict(int)
        self._protocol_counts: defaultdict[str, int] = defaultdict(int)

        self._total_packets: int = 0
        self._total_bytes: int = 0
        self._total_flows: int = 0
        self._total_threats: int = 0

    def record_packet(
        self,
        src_ip: str,
        dst_port: int,
        protocol: str,
        size_bytes: int,
    ) -> None:
        """Record a single packet observation."""
        now = time.time()
        self._packets.append((now, 1))
        self._bytes.append((now, size_bytes))
        self._src_ip_counts[src_ip] += 1
        self._dst_port_counts[dst_port] += 1
        self._protocol_counts[protocol] += 1
        self._total_packets += 1
        self._total_bytes += size_bytes
        self._prune()

    def record_flow(self) -> None:
        """Record a completed flow."""
        self._flows.append((time.time(), 1))
        self._total_flows += 1

    def record_threat(self) -> None:
        """Record a detected threat."""
        self._threats.append((time.time(), 1))
        self._total_threats += 1

    def get_stats(self) -> TrafficStats:
        """Compute current rolling-window statistics."""
        self._prune()
        now = time.time()
        window_start = now - self._window

        pps = sum(v for ts, v in self._packets if ts >= window_start) / self._window
        bps = sum(v for ts, v in self._bytes if ts >= window_start) / self._window
        fps = sum(v for ts, v in self._flows if ts >= window_start) / self._window
        tpm = sum(v for ts, v in self._threats if ts >= window_start) / (self._window / 60)

        top_ips = sorted(
            self._src_ip_counts.items(), key=lambda x: x[1], reverse=True
        )[:10]
        top_ports = sorted(
            self._dst_port_counts.items(), key=lambda x: x[1], reverse=True
        )[:10]

        return TrafficStats(
            packets_per_sec=round(pps, 2),
            bytes_per_sec=round(bps, 2),
            flows_per_sec=round(fps, 3),
            threats_per_min=round(tpm, 2),
            top_src_ips=top_ips,
            top_dst_ports=top_ports,
            protocol_breakdown=dict(self._protocol_counts),
            window_seconds=self._window,
        )

    def _prune(self) -> None:
        """Remove entries older than the window."""
        cutoff = time.time() - self._window * 2
        for q in (self._packets, self._bytes, self._flows, self._threats):
            while q and q[0][0] < cutoff:
                q.popleft()

    @property
    def totals(self) -> dict[str, int]:
        return {
            "packets": self._total_packets,
            "bytes": self._total_bytes,
            "flows": self._total_flows,
            "threats": self._total_threats,
        }


# ─────────────────────────────────────────────────────────────────────────────
# Threat Intelligence
# ─────────────────────────────────────────────────────────────────────────────


@dataclass
class IPThreatProfile:
    """Aggregated threat profile for a single source IP."""
    ip: str
    total_threats: int = 0
    max_score: float = 0.0
    avg_score: float = 0.0
    attack_types: defaultdict = field(default_factory=lambda: defaultdict(int))
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    is_blocked: bool = False

    def update(self, attack_type: str, score: float) -> None:
        self.total_threats += 1
        self.max_score = max(self.max_score, score)
        self.avg_score = (
            (self.avg_score * (self.total_threats - 1) + score) / self.total_threats
        )
        self.attack_types[attack_type] += 1
        self.last_seen = time.time()

    def primary_attack_type(self) -> str:
        if not self.attack_types:
            return "unknown"
        return max(self.attack_types, key=self.attack_types.get)  # type: ignore


class ThreatIntelligence:
    """
    Per-IP and per-attack-type threat intelligence aggregator.

    Tracks attack history and produces ranked threat actor lists.
    """

    def __init__(self) -> None:
        self._ip_profiles: dict[str, IPThreatProfile] = {}
        self._attack_counts: defaultdict[str, int] = defaultdict(int)
        self._total_threats: int = 0
        self._hourly_threats: deque[tuple[float, str, float]] = deque(maxlen=10000)

    def record_threat(
        self,
        result: "PredictionResult",
        threat_score: float,
    ) -> None:
        """Record a threat detection event."""
        ip = result.src_ip
        attack = result.predicted_class

        if ip not in self._ip_profiles:
            self._ip_profiles[ip] = IPThreatProfile(ip=ip)

        self._ip_profiles[ip].update(attack, threat_score)
        self._attack_counts[attack] += 1
        self._total_threats += 1
        self._hourly_threats.append((time.time(), attack, threat_score))

    def top_ips(self, n: int = 10) -> list[IPThreatProfile]:
        """Return top N IPs by threat count."""
        sorted_profiles = sorted(
            self._ip_profiles.values(),
            key=lambda p: p.total_threats,
            reverse=True,
        )
        return sorted_profiles[:n]

    def attack_distribution(self) -> dict[str, int]:
        """Return count of each attack type detected."""
        return dict(self._attack_counts)

    def threats_last_hour(self) -> int:
        """Count threats in the last 60 minutes."""
        cutoff = time.time() - 3600
        return sum(1 for ts, _, _ in self._hourly_threats if ts >= cutoff)

    def get_ip_profile(self, ip: str) -> IPThreatProfile | None:
        return self._ip_profiles.get(ip)

    @property
    def total_threats(self) -> int:
        return self._total_threats


# ─────────────────────────────────────────────────────────────────────────────
# Report Generator
# ─────────────────────────────────────────────────────────────────────────────


class ReportGenerator:
    """
    Generates threat reports in JSON and CSV formats.

    Args:
        output_dir: Directory to save reports.
    """

    def __init__(self, output_dir: str | Path = "logs/reports") -> None:
        self._output_dir = Path(output_dir)
        self._output_dir.mkdir(parents=True, exist_ok=True)

    def generate_threat_report(
        self,
        intel: ThreatIntelligence,
        traffic: TrafficAnalyzer,
    ) -> Path:
        """Generate a JSON threat intelligence report."""
        timestamp = time.strftime("%Y%m%d_%H%M%S")
        path = self._output_dir / f"threat_report_{timestamp}.json"

        report: dict[str, Any] = {
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "summary": {
                "total_threats": intel.total_threats,
                "threats_last_hour": intel.threats_last_hour(),
                "unique_attackers": len(intel._ip_profiles),
                "traffic_totals": traffic.totals,
            },
            "attack_distribution": intel.attack_distribution(),
            "top_attackers": [
                {
                    "ip": p.ip,
                    "total_threats": p.total_threats,
                    "max_score": round(p.max_score, 2),
                    "avg_score": round(p.avg_score, 2),
                    "primary_attack": p.primary_attack_type(),
                    "is_blocked": p.is_blocked,
                }
                for p in intel.top_ips(n=20)
            ],
            "traffic_stats": {
                "packets_per_sec": traffic.get_stats().packets_per_sec,
                "bytes_per_sec": traffic.get_stats().bytes_per_sec,
                "flows_per_sec": traffic.get_stats().flows_per_sec,
            },
        }

        with path.open("w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

        return path

    def generate_incident_csv(
        self,
        incidents: list[dict[str, Any]],
    ) -> Path:
        """Export incident list as a CSV file."""
        timestamp = time.strftime("%Y%m%d_%H%M%S")
        path = self._output_dir / f"incidents_{timestamp}.csv"

        if not incidents:
            path.touch()
            return path

        fieldnames = list(incidents[0].keys())
        with path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(incidents)

        return path

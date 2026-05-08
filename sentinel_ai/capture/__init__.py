"""
SENTINEL-AI Capture Module
===========================
Async packet capture, CICFlowMeter-style flow generation,
65-feature extraction, PCAP replay and writing.
"""

from sentinel_ai.capture.packet_sniffer import PacketSniffer
from sentinel_ai.capture.flow_manager import FlowManager, NetworkFlow
from sentinel_ai.capture.feature_extractor import FeatureExtractor
from sentinel_ai.capture.pcap_replayer import PcapReplayer
from sentinel_ai.capture.pcap_writer import PcapWriter

__all__ = [
    "PacketSniffer",
    "FlowManager",
    "NetworkFlow",
    "FeatureExtractor",
    "PcapReplayer",
    "PcapWriter",
]

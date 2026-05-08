"""
SENTINEL-AI System Constants
==============================
Central registry of all system-wide constants, enumerations, and mappings.
"""

from __future__ import annotations

# ─────────────────────────────────────────────────────────────────────────────
# Attack Classes (must match label_encoder.pkl order)
# ─────────────────────────────────────────────────────────────────────────────

ATTACK_CLASSES: list[str] = [
    "benign",
    "bot",
    "bruteforce",
    "ddos",
    "dos",
    "heartbleed",
    "portscan",
    "webattack",
]

NUM_CLASSES: int = len(ATTACK_CLASSES)

# Mapping: class index → class name
IDX_TO_CLASS: dict[int, str] = {i: cls for i, cls in enumerate(ATTACK_CLASSES)}

# Mapping: class name → class index
CLASS_TO_IDX: dict[str, int] = {cls: i for i, cls in enumerate(ATTACK_CLASSES)}

# ─────────────────────────────────────────────────────────────────────────────
# Threat Severity Colors (for Rich/Textual rendering)
# ─────────────────────────────────────────────────────────────────────────────

# Maps attack class → (severity_label, rich_style, emoji)
ATTACK_SEVERITY: dict[str, tuple[str, str, str]] = {
    "benign":     ("INFO",     "dim green",       "✅"),
    "bot":        ("HIGH",     "bold red",        "🤖"),
    "bruteforce": ("HIGH",     "bold red",        "🔨"),
    "ddos":       ("CRITICAL", "bold bright_red", "💥"),
    "dos":        ("HIGH",     "bold red",        "🔴"),
    "heartbleed": ("CRITICAL", "bold bright_red", "❤️‍🩹"),
    "portscan":   ("MEDIUM",   "yellow",          "🔍"),
    "webattack":  ("HIGH",     "bold orange3",    "🌐"),
}

# ─────────────────────────────────────────────────────────────────────────────
# Feature extraction constants (CICIDS2017)
# ─────────────────────────────────────────────────────────────────────────────

# Raw features from CICIDS2017 (77 features after stripping identifiers)
CICIDS_FEATURE_NAMES: list[str] = [
    "Destination_Port", "Flow_Duration", "Total_Fwd_Packets",
    "Total_Backward_Packets", "Total_Length_of_Fwd_Packets",
    "Total_Length_of_Bwd_Packets", "Fwd_Packet_Length_Max",
    "Fwd_Packet_Length_Min", "Fwd_Packet_Length_Mean",
    "Fwd_Packet_Length_Std", "Bwd_Packet_Length_Max",
    "Bwd_Packet_Length_Min", "Bwd_Packet_Length_Mean",
    "Bwd_Packet_Length_Std", "Flow_Bytes/s", "Flow_Packets/s",
    "Flow_IAT_Mean", "Flow_IAT_Std", "Flow_IAT_Max", "Flow_IAT_Min",
    "Fwd_IAT_Total", "Fwd_IAT_Mean", "Fwd_IAT_Std", "Fwd_IAT_Max",
    "Fwd_IAT_Min", "Bwd_IAT_Total", "Bwd_IAT_Mean", "Bwd_IAT_Std",
    "Bwd_IAT_Max", "Bwd_IAT_Min", "Fwd_PSH_Flags", "Bwd_PSH_Flags",
    "Fwd_URG_Flags", "Bwd_URG_Flags", "Fwd_Header_Length",
    "Bwd_Header_Length", "Fwd_Packets/s", "Bwd_Packets/s",
    "Min_Packet_Length", "Max_Packet_Length", "Packet_Length_Mean",
    "Packet_Length_Std", "Packet_Length_Variance", "FIN_Flag_Count",
    "SYN_Flag_Count", "RST_Flag_Count", "PSH_Flag_Count",
    "ACK_Flag_Count", "URG_Flag_Count", "CWE_Flag_Count",
    "ECE_Flag_Count", "Down/Up_Ratio", "Average_Packet_Size",
    "Avg_Fwd_Segment_Size", "Avg_Bwd_Segment_Size",
    "Fwd_Header_Length.1", "Fwd_Avg_Bytes/Bulk", "Fwd_Avg_Packets/Bulk",
    "Fwd_Avg_Bulk_Rate", "Bwd_Avg_Bytes/Bulk", "Bwd_Avg_Packets/Bulk",
    "Bwd_Avg_Bulk_Rate", "Subflow_Fwd_Packets", "Subflow_Fwd_Bytes",
    "Subflow_Bwd_Packets", "Subflow_Bwd_Bytes", "Init_Win_bytes_forward",
    "Init_Win_bytes_backward", "act_data_pkt_fwd", "min_seg_size_forward",
    "Active_Mean", "Active_Std", "Active_Max", "Active_Min",
    "Idle_Mean", "Idle_Std", "Idle_Max", "Idle_Min",
]

# Number of selected features after VarianceThreshold (matches training)
NUM_SELECTED_FEATURES: int = 65

# ─────────────────────────────────────────────────────────────────────────────
# Network protocol constants
# ─────────────────────────────────────────────────────────────────────────────

PROTOCOL_MAP: dict[int, str] = {
    1:   "ICMP",
    6:   "TCP",
    17:  "UDP",
    41:  "IPv6",
    47:  "GRE",
    50:  "ESP",
    51:  "AH",
    89:  "OSPF",
    132: "SCTP",
}

# Well-known port → service name
WELL_KNOWN_PORTS: dict[int, str] = {
    20:   "FTP-Data",
    21:   "FTP",
    22:   "SSH",
    23:   "Telnet",
    25:   "SMTP",
    53:   "DNS",
    67:   "DHCP",
    68:   "DHCP",
    80:   "HTTP",
    110:  "POP3",
    143:  "IMAP",
    194:  "IRC",
    443:  "HTTPS",
    445:  "SMB",
    465:  "SMTPS",
    587:  "SMTP/TLS",
    993:  "IMAPS",
    995:  "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
}

# ─────────────────────────────────────────────────────────────────────────────
# Scoring
# ─────────────────────────────────────────────────────────────────────────────

# Base threat scores per attack class (before confidence weighting)
BASE_THREAT_SCORES: dict[str, float] = {
    "benign":     0.0,
    "bot":        8.5,
    "bruteforce": 7.5,
    "ddos":       9.5,
    "dos":        9.0,
    "heartbleed": 10.0,
    "portscan":   5.0,
    "webattack":  7.0,
}

# ─────────────────────────────────────────────────────────────────────────────
# Version info
# ─────────────────────────────────────────────────────────────────────────────

VERSION = "1.0.0"
APP_NAME = "SENTINEL-AI"
APP_DESCRIPTION = "Enterprise AI Self-Learning Cyber Defense System"

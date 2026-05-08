#!/usr/bin/env python3
"""
Aggressive Port Scanner - Designed to Trigger SENTINEL-AI Detection
====================================================================
This scanner uses patterns similar to CICIDS2017 training data.
"""

import socket
import time
import sys
from concurrent.futures import ThreadPoolExecutor
from scapy.all import IP, TCP, sr1, send

_BANNER = """
\033[1;91m
  ██████╗ ███████╗██████╗      ████████╗███████╗ █████╗ ███╗   ███╗
  ██╔══██╗██╔════╝██╔══██╗        ██╔══╝██╔════╝██╔══██╗████╗ ████║
  ██████╔╝█████╗  ██║  ██║        ██║   █████╗  ███████║██╔████╔██║
  ██╔══██╗██╔══╝  ██║  ██║        ██║   ██╔══╝  ██╔══██║██║╚██╔╝██║
  ██║  ██║███████╗██████╔╝        ██║   ███████╗██║  ██║██║ ╚═╝ ██║
  ╚═╝  ╚═╝╚══════╝╚═════╝         ╚═╝   ╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝
\033[0m
\033[1;93m  ⚠  AUTHORIZED LAB USE ONLY — SENTINEL-AI Red Team Simulator\033[0m
"""

def aggressive_syn_scan(target: str, port_range: tuple = (1, 1024), threads: int = 50):
    """
    Aggressive SYN scan that mimics attack patterns.
    
    Characteristics that trigger detection:
    - High packet rate (50+ concurrent threads)
    - Many failed connections (closed ports)
    - Rapid sequential scanning
    - No proper TCP handshake completion
    """
    print(f"🔥 AGGRESSIVE PORT SCAN: {target}")
    print(f"   Ports: {port_range[0]}-{port_range[1]}")
    print(f"   Threads: {threads}")
    print(f"   Pattern: Rapid SYN flood\n")
    
    open_ports = []
    start_time = time.time()
    
    def scan_port(port):
        try:
            # Send SYN packet (half-open scan)
            pkt = IP(dst=target)/TCP(dport=port, flags="S")
            # Suppress Scapy warnings
            import warnings
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                resp = sr1(pkt, timeout=0.5, verbose=0)
            
            if resp and resp.haslayer(TCP):
                if resp[TCP].flags == 0x12:  # SYN-ACK
                    # Send RST to close (don't complete handshake)
                    with warnings.catch_warnings():
                        warnings.simplefilter("ignore")
                        send(IP(dst=target)/TCP(dport=port, flags="R"), verbose=0)
                    print(f"  ✓ OPEN: port {port}")
                    return port
        except Exception:
            pass
        return None
    
    # Rapid concurrent scanning (reduced threads to avoid Windows pipe issues)
    max_workers = min(threads, 50)  # Cap at 50 to avoid Scapy threading issues on Windows
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        results = executor.map(scan_port, range(port_range[0], port_range[1] + 1))
        open_ports = [p for p in results if p is not None]
    
    elapsed = time.time() - start_time
    print(f"\n✅ Scan complete in {elapsed:.1f}s")
    print(f"   Open ports: {len(open_ports)}")
    print(f"   Scan rate: {(port_range[1] - port_range[0]) / elapsed:.0f} ports/sec")
    print(f"\n🚨 This should trigger SENTINEL-AI detection!")
    
    return open_ports


def tcp_connect_flood(target: str, port: int = 80, count: int = 100):
    """
    Rapid connection attempts to a single port (DoS pattern).
    """
    print(f"🔥 TCP CONNECT FLOOD: {target}:{port}")
    print(f"   Connections: {count}\n")
    
    start_time = time.time()
    
    for i in range(count):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5)
            sock.connect((target, port))
            sock.close()
            if i % 10 == 0:
                print(f"  → {i} connections sent...")
        except Exception:
            pass
    
    elapsed = time.time() - start_time
    print(f"\n✅ Flood complete in {elapsed:.1f}s")
    print(f"   Rate: {count / elapsed:.0f} conn/sec")
    print(f"\n🚨 This should trigger SENTINEL-AI detection!")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python aggressive_portscan.py <target_ip> [mode]")
        print("Modes: scan (default), flood")
        sys.exit(1)
    
    target = sys.argv[1]
    mode = sys.argv[2] if len(sys.argv) > 2 else "scan"
    
    # Print banner
    print(_BANNER)
    
    print("\n\033[1;91m⚠️  WARNING: AGGRESSIVE ATTACK SIMULATION\033[0m")
    print(f"\033[1mTarget:\033[0m \033[96m{target}\033[0m")
    print(f"\033[1mScenario:\033[0m \033[93m{mode.upper()}\033[0m")
    print(f"\033[1mStarted:\033[0m {time.strftime('%Y-%m-%d %H:%M:%S')}")
    print("\033[93mEnsure you have WRITTEN AUTHORIZATION!\033[0m\n")
    
    confirm = input("Type 'I AUTHORIZE THIS' to continue: ")
    if confirm != "I AUTHORIZE THIS":
        print("\033[90mAborted.\033[0m")
        sys.exit(0)
    
    print("\n" + "="*60 + "\n")
    
    if mode == "flood":
        tcp_connect_flood(target, port=135, count=200)
    else:
        aggressive_syn_scan(target, port_range=(1, 1024), threads=100)
    
    print("\n" + "="*60)
    print("Check SENTINEL-AI dashboard for threat detection!")

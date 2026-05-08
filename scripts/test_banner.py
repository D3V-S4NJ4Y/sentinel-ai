#!/usr/bin/env python3
"""
Test script to preview the RED TEAM banner
"""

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

print(_BANNER)
print("\033[1mTarget:\033[0m \033[96m10.48.6.56\033[0m")
print("\033[1mScenario:\033[0m \033[93mAGGRESSIVE PORTSCAN\033[0m")
print("\033[1mStarted:\033[0m 2026-05-09 00:45:00")
print()
print("\033[92m✅ Banner test complete!\033[0m")

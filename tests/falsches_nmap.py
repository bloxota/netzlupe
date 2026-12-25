# SPDX-License-Identifier: GPL-3.0-only
"""Spielt Nmap in den Tests: python falsches_nmap.py <verhalten> <xml-ziel> <beispiel oder Meldung>"""
import shutil
import sys
import time

verhalten, ziel, extra = sys.argv[1:]
print("Starting Nmap (nur ein Test)", flush=True)
print("Stats: 0:00:02 elapsed; 0 hosts completed (1 up), 1 undergoing SYN Stealth Scan", flush=True)
print("SYN Stealth Scan Timing: About 45.50% done; ETC: 12:00 (0:00:01 remaining)", flush=True)
if verhalten == "lang":
    time.sleep(60)
elif verhalten == "fehler":
    sys.exit(extra)  # schreibt den Text nach stderr und endet mit Code 1
else:
    shutil.copy(extra, ziel)

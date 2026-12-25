# SPDX-License-Identifier: GPL-3.0-only
"""Liest aus der Skriptliste von Nmap, welche NSE-Skripte es gibt."""

import logging
import re
from pathlib import Path

EINTRAG = re.compile(r'filename = "([\w.-]+)\.nse", categories = \{([^}]*)\}')


def alle_skripte(nmap: str | None) -> dict[str, set[str]]:
    """Skriptname -> Kategorien. Leer, wenn die Liste nicht zu finden ist."""
    if nmap is None:
        return {}
    ordner = Path(nmap).resolve().parent
    # Windows: neben nmap.exe. Linux und macOS: ../share/nmap
    for liste in (ordner / "scripts/script.db", ordner.parent / "share/nmap/scripts/script.db"):
        try:
            text = liste.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        gefunden = {name: set(re.findall(r'"([^"]+)"', arten)) for name, arten in EINTRAG.findall(text)}
        return dict(sorted(gefunden.items()))
    logging.warning("Skriptliste von Nmap nicht gefunden: %s", ordner)
    return {}

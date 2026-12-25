# SPDX-License-Identifier: GPL-3.0-only
"""Baut Links: Suchen nach Schwachstellen und Webseiten von Geräten. Geöffnet wird erst per Klick."""

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import quote

from netzlupe.daten import lade
from netzlupe.ergebnis import Geraet, Port


@dataclass(frozen=True)
class Suchlink:
    titel: str
    url: str


def begriffe(port: Port, geraet: Geraet) -> tuple[str, str]:
    """Nur Programmname und Version. IP-Adressen und Gerätenamen fliegen raus."""
    programm = port.programm
    for privat in (geraet.ip, geraet.name):
        if privat and privat.lower() != programm.lower():
            programm = re.sub(re.escape(privat), " ", programm, flags=re.IGNORECASE)
    programm = re.sub(r"\b\d{1,3}(\.\d{1,3}){3}\b", " ", programm)
    programm = " ".join(re.sub(r"[^\w.+/-]", " ", programm).split())[:60]
    # "8.9p1 Ubuntu 3ubuntu0.1" -> "8.9p1"
    treffer = re.match(r"[\w.+-]{1,30}", port.version)
    version = treffer[0] if treffer else ""
    return programm, "" if version in (geraet.ip, geraet.name) else version


def links(programm: str, version: str, profi: bool) -> list[Suchlink]:
    daten = lade("suche")
    werte = {"programm": quote(programm, safe=""), "beides": quote(f"{programm} {version}", safe="")}
    ergebnis = [Suchlink(s["titel"], s["url"].format(**werte))
                for s in daten["seiten"] if profi or not s["nur_profi"]]
    hersteller = next((h for h in daten["hersteller"] if h["programm"] in programm.lower()), None)
    if hersteller:
        ergebnis.append(Suchlink(hersteller["titel"], hersteller["url"]))
    else:
        ersatz = daten["hersteller_unbekannt"]
        ergebnis.append(Suchlink(ersatz["titel"], ersatz["url"].format(**werte)))
    return ergebnis


def webadresse(ip: str, port: Port) -> str:
    """Die Adresse der Webseite hinter einer Tür, oder nichts. Nutzt nur IP und Portnummer."""
    if port.zustand != "open" or port.dienst not in ("http", "http-proxy", "http-alt", "https", "https-alt"):
        return ""
    try:
        adresse = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    if adresse.version == 6 and adresse.is_link_local:  # das öffnen Browser nicht
        return ""
    schema = "https" if port.dienst.startswith("https") else "http"
    return f"{schema}://{f'[{adresse}]' if adresse.version == 6 else adresse}:{port.nummer}/"

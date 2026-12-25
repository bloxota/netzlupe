# SPDX-License-Identifier: GPL-3.0-only
"""Ordnet Ergebnisse in drei Stufen ein. Das Wissen dazu steht in dienste.json."""

import re
from collections import Counter

from netzlupe.daten import lade, t
from netzlupe.ergebnis import Geraet, Port, Scan

STUFEN = ("normal", "anschauen", "hilfe")  # von harmlos bis wichtig


def dienst_info(port: Port) -> dict:
    """Sucht die Erklärung. Hat Nmap den Dienst wirklich erkannt, zählt sein Name,
    sonst nur die Portnummer."""
    dienste = lade("dienste")
    nach_name = [d for d in dienste if port.dienst in d["namen"]]
    nach_nummer = [d for d in dienste if f"{port.nummer}/{port.protokoll}" in d["ports"]]
    if port.erkannt and port.dienst:
        treffer = nach_name
    else:
        treffer = nach_nummer or nach_name
    return treffer[0] if treffer else t("dienst_unbekannt")


def haeufige_tueren(geraete: list[Geraet], hoechstens: int = 12) -> list[tuple[str, int]]:
    """Welche Türen stehen bei wie vielen Geräten offen? Häufigste zuerst."""
    anzahl, namen = Counter(), {}
    for port in (p for g in geraete for p in g.ports if p.zustand == "open"):
        tuer = (port.nummer, port.protokoll)
        anzahl[tuer] += 1
        namen.setdefault(tuer, dienst_info(port)["titel"])
    reihe = sorted(anzahl, key=lambda tuer: (-anzahl[tuer], tuer))[:hoechstens]
    return [(f"{nummer}/{protokoll} · {namen[nummer, protokoll]}", anzahl[nummer, protokoll]) for nummer, protokoll in reihe]


def gemeldete_luecken(skripte: list[str]) -> list[str]:
    """Namen der Skripte, die eine Schwachstelle melden. So schreiben es alle Schwachstellen-Skripte mit Nmaps Vorlage."""
    return [s.split(":")[0] for s in skripte if re.search(r"^\s*State: (LIKELY )?VULNERABLE", s, re.MULTILINE)]


def _alle_luecken(geraet: Geraet) -> list[str]:
    return gemeldete_luecken([*geraet.skripte, *(s for p in geraet.ports for s in p.skripte)])


def stufe_geraet(geraet: Geraet) -> str:
    if _alle_luecken(geraet):
        return "hilfe"
    return max((dienst_info(p)["stufe"] for p in geraet.ports), key=STUFEN.index, default="normal")


def grund_geraet(geraet: Geraet, ports_geprueft: bool) -> str:
    if not ports_geprueft:
        return t("grund_nicht_geprueft")
    if luecken := _alle_luecken(geraet):
        return t("grund_luecke", skripte=", ".join(dict.fromkeys(luecken)))
    if not geraet.ports:
        return t("grund_keine_ports")
    stufe = stufe_geraet(geraet)
    namen = {dienst_info(p)["titel"]: None for p in geraet.ports if dienst_info(p)["stufe"] == stufe}
    return t(f"grund_{stufe}", dienste=", ".join(namen))


def fazit(scan: Scan) -> str:
    """Das Ergebnis in ein, zwei Sätzen. Behauptet nie, dass alles sicher ist."""
    anzahl = len(scan.geraete)
    if anzahl == 0:
        return t("fazit_nichts")
    text = t("fazit_ein_geraet") if anzahl == 1 else t("fazit_geraete", anzahl=anzahl)
    if not scan.ports_geprueft:
        return f"{text} {t('fazit_ohne_ports')}"
    stufen = [stufe_geraet(g) for g in scan.geraete]
    saetze = [text]
    for stufe in ("hilfe", "anschauen"):
        if zahl := stufen.count(stufe):
            saetze.append(t(f"fazit_{stufe}_eins") if zahl == 1 else t(f"fazit_{stufe}", anzahl=zahl))
    if len(saetze) == 1:
        saetze.append(t("fazit_unauffaellig"))
    return " ".join(saetze)


def naechster_schritt(scan: Scan) -> str:
    """Ein Satz, der sagt, womit man jetzt am besten weitermacht."""
    if not scan.geraete:
        art = "nichts"
    elif not scan.ports_geprueft:
        art = "geraete"
    elif any(stufe_geraet(g) != "normal" for g in scan.geraete):
        art = "wichtig"
    else:
        art = "normal" if any(g.ports for g in scan.geraete) else "keine_ports"
    return t("naechster_schritt")[art]

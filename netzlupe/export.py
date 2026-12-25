# SPDX-License-Identifier: GPL-3.0-only
"""Gibt Ergebnisse weiter: als CSV-Tabelle oder als einfachen Text."""

import csv

from netzlupe.bewertung import dienst_info, fazit, grund_geraet, stufe_geraet
from netzlupe.daten import t
from netzlupe.ergebnis import Scan


def entschaerfe(text: str) -> str:
    """Excel und Co. führen Zellen mit diesen Anfängen als Formel aus.
    Ein Apostroph davor macht daraus reinen Text."""
    return f"'{text}" if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r")) else text


def schreibe_csv(scan: Scan, pfad: str) -> None:
    zeilen = []
    for g in scan.geraete:
        geraet = [g.ip, g.name, g.hersteller, g.system, str(g.system_prozent or "")]
        for p in g.ports:
            info = dienst_info(p)
            zeilen.append([*geraet, f"{p.nummer}/{p.protokoll}", p.zustand, info["titel"],
                           p.programm, p.version, t("stufen")[info["stufe"]]])
        if not g.ports:
            zeilen.append([*geraet, *[""] * 6])
    # utf-8-sig und Semikolon: So öffnet ein deutsches Excel die Datei richtig
    with open(pfad, "w", encoding="utf-8-sig", newline="") as datei:
        tabelle = csv.writer(datei, delimiter=";")
        tabelle.writerow(t("spalten_csv"))
        tabelle.writerows([entschaerfe(zelle) for zelle in zeile] for zeile in zeilen)


def als_nachricht(scan: Scan) -> str:
    """Das Ergebnis als einfacher Text, zum Beispiel für jemanden, der helfen soll."""
    zeilen = [fazit(scan)]
    for g in scan.geraete:
        zeilen += ["", f"{g.name or t('ohne_namen')} ({g.ip})"]
        if scan.ports_geprueft:
            zeilen.append(f"{t('stufen')[stufe_geraet(g)]}: {grund_geraet(g, True)}")
        for p in g.ports:
            programm = " ".join(f"{p.programm} {p.version}".split())
            zeilen.append(f"- {p.nummer}/{p.protokoll}: {dienst_info(p)['titel']}" + (f", {programm}" if programm else ""))
    return "\n".join(zeilen)

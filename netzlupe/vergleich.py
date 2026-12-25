# SPDX-License-Identifier: GPL-3.0-only
"""Vergleicht zwei Ergebnisse: Was ist neu, was ist weg, was hat sich geändert?"""

from netzlupe.bewertung import dienst_info
from netzlupe.daten import t
from netzlupe.ergebnis import Geraet, Port, Scan


def vergleiche(alt: Scan, neu: Scan) -> list[tuple[str, str]]:
    """Abschnitte aus Überschrift und Text, fertig zum Anzeigen."""
    texte = t("vergleich")
    frueher, jetzt = {g.ip: g for g in alt.geraete}, {g.ip: g for g in neu.geraete}
    dazu, weg, anders = [], [], []
    for ip in jetzt.keys() & frueher.keys():
        a, b = _tueren(frueher[ip]), _tueren(jetzt[ip])
        name = _name(jetzt[ip])
        # Eine Tür zählt nur, wenn beide Prüfungen sie angeschaut haben
        dazu += [texte["tuer"].format(tuer=_tuer(b[k]), geraet=name) for k in b.keys() - a.keys() if _geprueft(alt, k)]
        weg += [texte["tuer"].format(tuer=_tuer(a[k]), geraet=name) for k in a.keys() - b.keys() if _geprueft(neu, k)]
        for k in a.keys() & b.keys():
            vorher, nachher = _programm(a[k]), _programm(b[k])
            if vorher and nachher and vorher != nachher:
                anders.append(texte["programm"].format(tuer=_tuer(b[k]), geraet=name, alt=vorher, neu=nachher))
    abschnitte = [
        (texte["geraete_neu"], [_name(jetzt[ip]) for ip in jetzt.keys() - frueher.keys()]),
        (texte["geraete_weg"], [_name(frueher[ip]) for ip in frueher.keys() - jetzt.keys()]),
        (texte["tueren_neu"], dazu), (texte["tueren_weg"], weg), (texte["anders"], anders),
    ]
    ergebnis = [(titel, "\n".join(f"• {z}" for z in sorted(zeilen))) for titel, zeilen in abschnitte if zeilen]
    return [*(ergebnis or [("", texte["gleich"])]), (texte["hinweis_titel"], texte["hinweis"])]


def _tueren(g: Geraet) -> dict[tuple[str, int], Port]:
    return {(p.protokoll, p.nummer): p for p in g.ports if p.zustand == "open"}


def _geprueft(scan: Scan, tuer: tuple[str, int]) -> bool:
    return tuer[1] in scan.geprueft.get(tuer[0], ())


def _name(g: Geraet) -> str:
    return f"{g.name} ({g.ip})" if g.name else g.ip


def _tuer(p: Port) -> str:
    return f"{p.nummer}/{p.protokoll} – {dienst_info(p)['titel']}"


def _programm(p: Port) -> str:
    return f"{p.programm} {p.version}".strip() if p.erkannt else ""

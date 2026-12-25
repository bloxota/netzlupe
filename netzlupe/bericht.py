# SPDX-License-Identifier: GPL-3.0-only
"""Schreibt das Ergebnis als Bericht: eine einzelne HTML-Datei ohne Skripte und ohne Links ins Internet."""

import re
from html import escape

from netzlupe.bewertung import dienst_info, fazit, grund_geraet, stufe_geraet
from netzlupe.daten import t
from netzlupe.ergebnis import Geraet, Port, Scan

STIL = """body{font:16px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#1c2733}
table{border-collapse:collapse;width:100%}th,td{border:1px solid #c5ced8;padding:.4rem .6rem;text-align:left;vertical-align:top}
th{background:#eef2f6}pre{background:#f4f6f8;padding:.7rem;white-space:pre-wrap;overflow-wrap:anywhere}
h2{margin-top:2.2rem;border-bottom:2px solid #c5ced8}td,h2{overflow-wrap:anywhere}"""


def befehl_ohne_ordner(befehl: str) -> str:
    """Nmap schreibt den ganzen Pfad der XML-Datei mit. Darin steckt der Benutzername, der gehört nicht in den Bericht."""
    befehl = re.sub(r'^("[^"]*nmap(\.exe)?"|.*?nmap(\.exe)?)(?=\s)', "nmap", befehl, flags=re.IGNORECASE)
    befehl = re.sub(r'-oX\s+("[^"]*"|\S.*?\.xml)', "-oX ergebnis.xml", befehl)
    return "" if re.search(r"[\\/](users|home)[\\/]", befehl, re.IGNORECASE) else befehl


def als_html(scan: Scan, notizen: dict[str, str]) -> str:
    """Alles aus dem Scan läuft durch escape(), damit fremde Texte im Browser nur Text bleiben."""
    texte = t("bericht")
    kopf = [(texte["zeit"], scan.start), (texte["befehl"], "; ".join(filter(None, map(befehl_ohne_ordner, scan.befehl.splitlines()))))]
    teile = [f"<h1>{escape(texte['titel'])}</h1>", f"<p><strong>{escape(fazit(scan))}</strong></p>",
             *(f"<p>{escape(titel)}: <code>{escape(wert)}</code></p>" for titel, wert in kopf if wert),
             *(_geraet(g, scan.ports_geprueft, notizen.get(g.ip, "")) for g in scan.geraete),
             f"<h2>{escape(texte['notizen'])}</h2><p>{escape(texte['hinweis'])}</p>"]
    return ('<!DOCTYPE html>\n<html lang="de"><head><meta charset="utf-8">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
            f"<title>{escape(texte['titel'])}</title><style>{STIL}</style></head><body>\n" + "\n".join(teile) + "\n</body></html>\n")


def _geraet(g: Geraet, ports_geprueft: bool, notiz: str) -> str:
    texte = t("bericht")
    system = f"{g.system} ({g.system_prozent} %)" if g.system else ""
    daten = " · ".join(escape(teil) for teil in (g.ip, g.hersteller, system) if teil)
    teile = [f"<h2>{escape(g.name or t('ohne_namen'))}</h2><p>{daten}</p>"]
    if notiz:
        teile.append(f"<pre>{escape(t('notiz')['anzeige'].format(text=notiz))}</pre>")
    if ports_geprueft:
        teile.append(f"<p>{escape(t('stufen')[stufe_geraet(g)])}: {escape(grund_geraet(g, True))}</p>")
    if g.ports:
        spalten = "".join(f"<th>{escape(s)}</th>" for s in texte["spalten"])
        teile.append(f"<table><tr>{spalten}</tr>{''.join(_port(p) for p in g.ports)}</table>")
    ausgaben = [*g.skripte, *(f"{p.nummer}/{p.protokoll} {s}" for p in g.ports for s in p.skripte)]
    if ausgaben:
        teile.append(f"<h3>{escape(texte['skripte'])}</h3>" + "".join(f"<pre>{escape(a)}</pre>" for a in ausgaben))
    return "\n".join(teile)


def _port(p: Port) -> str:
    info = dienst_info(p)
    tuer = f"{p.nummer}/{p.protokoll}"
    zellen = (tuer if p.zustand == "open" else t("vielleicht_offen", port=tuer),
              info["titel"] + ("" if p.erkannt else "?"), f"{p.programm} {p.version}".strip(),
              f"{t('stufen')[info['stufe']]}: {info['grund']}", " ".join(info["tun"]))
    return "<tr>" + "".join(f"<td>{escape(z)}</td>" for z in zellen) + "</tr>"

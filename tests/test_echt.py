# SPDX-License-Identifier: GPL-3.0-only
"""Echte Scans mit dem installierten Nmap, nur gegen localhost."""
import re
import subprocess

import pytest

from netzlupe import scanner
from netzlupe.befehl import AUTOMATIK, MIT_WERT, Auftrag, baue, folge, lies_befehle, profi_argumente, teile_extra
from netzlupe.daten import lade, t
from netzlupe.ergebnis import lies_xml
from netzlupe.skripte import alle_skripte

NMAP = scanner.finde_nmap()
pytestmark = [pytest.mark.echt, pytest.mark.skipif(NMAP is None, reason="Nmap ist nicht installiert")]


@pytest.mark.parametrize("profil", lade("profile"), ids=lambda p: p["id"])
def test_profil_gegen_localhost(app, warte, profil):
    auftrag = Auftrag(profil["argumente"], ["127.0.0.1"])
    if auftrag.braucht_rechte and not scanner.darf_rohpakete():
        pytest.skip("Rechte oder Npcap fehlen")
    s = scanner.Scanner()
    ende = []
    s.beendet.connect(lambda *werte: ende.append(werte))
    s.starte(NMAP, baue(auftrag, s.xml_datei))
    warte(lambda: ende, 240)
    assert ende[0][0] == "fertig", ende
    scan = lies_xml(s.xml_datei)
    assert scan.geraete[0].ip == "127.0.0.1"
    assert scan.ports_geprueft == (profil["id"] != "geraete")


PROFI = {p["titel"]: p["werte"] for p in lade("profi_profile")}
STANDARD = {"ipv6": False, "ports": "top1000", "eigene_ports": "", "art": "-sT", "tempo": 3, "ohne_ping": False,
            "version": False, "intensitaet": 7, "system": False, "route": False, "skripte": [], "extra": []}


def scanne(warte, werte, ziel):
    return scanne_auftrag(warte, Auftrag(profi_argumente({**STANDARD, **werte}), [ziel]))


def scanne_auftrag(warte, auftrag):
    if auftrag.braucht_rechte and not scanner.darf_rohpakete():
        pytest.skip("Rechte oder Npcap fehlen")
    s = scanner.Scanner()
    ende, zeilen = [], []
    s.beendet.connect(lambda *w: ende.append(w))
    s.ausgabe.connect(zeilen.append)
    s.starte(NMAP, baue(auftrag, s.xml_datei))
    warte(lambda: ende, 280)
    assert ende[0][0] == "fertig", (ende, zeilen)
    return lies_xml(s.xml_datei)


@pytest.mark.parametrize("nummer", range(len(PROFI)), ids=lambda n: f"profi{n}")
def test_profi_profil(app, warte, nummer):
    werte = list(PROFI.values())[nummer]
    scan = scanne(warte, werte, "127.0.0.1")
    assert scan.geraete[0].ip == "127.0.0.1"


def test_ipv6(app, warte):
    scan = scanne(warte, {"ipv6": True, "ports": "top100"}, "::1")
    assert scan.geraete[0].ip == "::1"


@pytest.mark.parametrize("skripte", [["safe"], ["discovery"], ["version"]], ids=lambda s: s[0])
def test_skript_kategorien(app, warte, skripte):
    scan = scanne(warte, {"ports": "eigene", "eigene_ports": "135,445", "skripte": skripte}, "127.0.0.1")
    assert scan.geraete[0].ip == "127.0.0.1"


def test_einzelnes_skript(app, warte):
    werte = {"ports": "eigene", "eigene_ports": "135,445", "einzeln": ["smb-vuln-ms17-010", "ssl-poodle", "skypev2-version", "smb-protocols"]}
    assert scanne(warte, werte, "127.0.0.1").ports_geprueft


def test_beispiele_aus_der_anleitung(app, warte):
    extra, erlaubt = teile_extra(" ".join(t("weitere_beispiele")))
    assert erlaubt and scanne(warte, {"extra": extra}, "127.0.0.1").geraete[0].ip == "127.0.0.1"


def _nmap(*argumente):
    return subprocess.run([NMAP, *argumente], capture_output=True, text=True, timeout=30)


def test_nachschlagewerk_ist_vollstaendig(app):
    """Jede Option aus der Hilfe des installierten Nmap muss erklärt sein."""
    hilfe = _nmap("--help").stdout.split("EXAMPLES:")[0]
    hilfe = "\n".join(zeile for zeile in hilfe.splitlines() if "Ex:" not in zeile)
    fehlt = set()
    for gruppe in re.findall(r"(?:^|[\s;/])(--?[A-Za-z0-9][\w-]*(?:/-{0,2}[A-Za-z][\w-]*)*)", hilfe):
        erste, *weitere = gruppe.split("/")
        strich = "--" if erste.startswith("--") else "-"
        fehlt |= {o for o in (erste, *(w if w.startswith("-") else strich + w for w in weitere))
                  if o not in lade("optionen")}
    assert fehlt <= {"-T", "-vv", "-dd"}  # -T0 bis -T5 sind einzeln erklärt


def test_optionen_mit_wert_stimmen(app):
    """Das installierte Nmap sagt selbst, welchen Optionen ein Wert fehlt. Ohne Ziel scannt es nichts."""
    for option in [o for o in lade("optionen") if o.startswith("-") and " " not in o and o != "--script-updatedb"]:
        lauf = _nmap(option)
        assert ("requires an argument" in lauf.stdout + lauf.stderr) == (option in MIT_WERT), option


def test_getippter_befehl_laeuft(app, warte):
    [(argumente, ziele)], fehler, _ = lies_befehle("nmap -sTV -p 135,445 -T 4 --max_retries 2 --script 'smb-protocols' 127.0.0.1")
    assert not fehler
    assert scanne_auftrag(warte, Auftrag(argumente, ziele)).geraete[0].ip == "127.0.0.1"


def test_nmap_kennt_alle_beispiele(app):
    """Mit -V am Ende liest Nmap nur die Optionen und zeigt dann seine Version. Es scannt nichts."""
    for kategorie in lade("befehle"):
        for eintrag in kategorie["befehle"]:
            teile = eintrag.get("beispiel", "").split()[1:]
            if teile and not {"-iL", "--excludefile", "--resume", "-h"} & set(teile):
                lauf = _nmap(*teile, "-V")
                assert "Nmap version" in lauf.stdout, (eintrag["beispiel"], lauf.stderr)


def test_automatik_gegen_localhost(app, warte, tmp_path):
    skripte = alle_skripte(NMAP)
    assert all("safe" in skripte[name] and not skripte[name] & t("skripte_risiken").keys() for name in AUTOMATIK)
    erster = Auftrag(["-sT", "-F", "-T4"], ["127.0.0.1"], automatik=True)
    scan = scanne_auftrag(warte, erster)
    zweiter = folge(erster, scan)
    if zweiter is None:
        pytest.skip("Auf diesem Computer ist keine häufige Tür offen")
    genauer = scanne_auftrag(warte, zweiter)
    assert {p.nummer for p in genauer.geraete[0].ports} <= {p.nummer for p in scan.geraete[0].ports}

# SPDX-License-Identifier: GPL-3.0-only
"""Befehlsbau, Zielprüfung, XML-Einlesen, Einschätzung und Texte."""
import ast
import logging
import re
from pathlib import Path

import pytest
from PySide6.QtNetwork import QHostAddress, QNetworkAddressEntry

from netzlupe import bewertung, daten, scanner, ziele
from netzlupe.befehl import Auftrag, baue
from netzlupe.ergebnis import ErgebnisFehler, Geraet, Port, Scan, lies_xml
from netzlupe.ziele import netz_aus, pruefe_einfach

NETZE = [netz_aus("192.168.178.20", 24, "WLAN")]


def test_befehl_ist_eine_liste():
    assert baue(Auftrag(["-F"], ["192.168.178.1"]), "C:/mein ordner/x.xml") == [
        "-F", "--stats-every", "2s", "-oX", "C:/mein ordner/x.xml", "192.168.178.1"]


@pytest.mark.parametrize("ziel", ["", "-iL", "--script=x"])
def test_befehl_lehnt_optionen_als_ziel_ab(ziel):
    with pytest.raises(ValueError):
        baue(Auftrag(["-F"], [ziel]), "x.xml")


@pytest.mark.parametrize("text, ziel, hinweis", [
    ("192.168.178.1", "192.168.178.1", "ziel_geraet"),
    ("  192.168.178.1 ", "192.168.178.1", "ziel_geraet"),
    ("192.168.178.0/24", "192.168.178.0/24", "ziel_netz"),
    ("192.168.178.77/28", "192.168.178.64/28", "ziel_netz"),
    ("localhost", "127.0.0.1", "ziel_ich"),
    ("", None, "ziel_leer"),
    ("192.168.178", None, "ziel_unlesbar"),
    ("192.168.178.1 -iL x", None, "ziel_unlesbar"),
    ("--script=vuln", None, "ziel_unlesbar"),
    ("192.168.178.1;calc", None, "ziel_unlesbar"),
    ("8.8.8.8", None, "ziel_fremd"),
    ("192.168.1.1", None, "ziel_fremd"),
    ("192.168.0.0/16", None, "ziel_fremd"),
    ("0.0.0.0/0", None, "ziel_fremd"),
    ("fe80::1", None, "ziel_fremd"),
])
def test_ziele(text, ziel, hinweis):
    ergebnis = pruefe_einfach(text, NETZE)
    assert (ergebnis.ziel, ergebnis.hinweis) == (ziel, hinweis)


def test_ziel_ohne_netz_und_zu_gross():
    assert pruefe_einfach("192.168.178.1", []).hinweis == "ziel_kein_netz"
    gross = netz_aus("10.1.2.3", 8, "LAN")
    assert gross.vorschlag == "10.1.2.0/24"
    assert pruefe_einfach("10.0.0.0/8", [gross]).hinweis == "ziel_zu_gross"


@pytest.mark.parametrize("ip, prefix", [("8.8.8.8", 24), ("127.0.0.1", 8), ("169.254.1.1", 16), ("10.0.0.1", 32)])
def test_kein_heimnetz(ip, prefix):
    assert netz_aus(ip, prefix, "x") is None


def test_xml_einlesen(beispiele):
    scan = lies_xml(str(beispiele / "heimnetz.xml"))
    router, telnet, _ = scan.geraete
    assert scan.ports_geprueft and len(scan.geraete) == 3
    assert (router.ip, router.name, router.hersteller) == ("192.168.178.1", "fritz.box", "AVM")
    assert (router.system, router.system_prozent) == ("Linux 5.4", 96)
    assert [(p.nummer, p.dienst, p.programm, p.version, p.erkannt) for p in router.ports] == [
        (53, "domain", "", "", False), (443, "https", "nginx", "1.24.0", True)]
    assert telnet.ports[1].zustand == "open|filtered"


def test_punkt_ist_kein_name(tmp_path):
    datei = tmp_path / "x.xml"
    datei.write_text('<nmaprun><host><status state="up"/><address addr="192.168.178.4" addrtype="ipv4"/>'
                     '<hostnames><hostname name="." type="PTR"/></hostnames></host></nmaprun>', encoding="utf-8")
    assert lies_xml(str(datei)).geraete[0].name == ""


@pytest.mark.parametrize("datei", ["defekt.xml", "bombe.xml", "anderes.xml", "gibtsnicht.xml"])
def test_schlechtes_xml(beispiele, datei):
    with pytest.raises(ErgebnisFehler):
        lies_xml(str(beispiele / datei))


def test_fazit(beispiele):
    text = bewertung.fazit(lies_xml(str(beispiele / "heimnetz.xml")))
    assert text == ("3 Geräte gefunden. Bei einem solltest du jemanden um Hilfe bitten. "
                    "Bei einem solltest du genauer hinschauen.")
    assert "Kein Gerät" in bewertung.fazit(lies_xml(str(beispiele / "nichts.xml")))
    assert daten.t("profi_ohne_ping") in bewertung.naechster_schritt(lies_xml(str(beispiele / "nichts.xml")))
    assert "noch nicht geprüft" in bewertung.fazit(lies_xml(str(beispiele / "nur_geraete.xml")))


def test_nie_alles_sicher():
    ohne = bewertung.fazit(Scan([Geraet("192.168.178.1")], True))
    assert "nicht alles" in ohne and "sicher" not in ohne


def test_erkannter_dienst_zaehlt_mehr_als_portnummer():
    assert "SSH" in bewertung.dienst_info(Port(80, "tcp", "open", "ssh", erkannt=True))["titel"]
    assert "HTTP" in bewertung.dienst_info(Port(80, "tcp", "open", "ssh"))["titel"]
    assert bewertung.dienst_info(Port(12345, "tcp", "open"))["titel"] == "Unbekannter Dienst"


def test_texte_vollstaendig():
    for dienst in [*daten.lade("dienste"), daten.t("dienst_unbekannt")]:
        assert {"titel", "was", "normal", "achten", "tun", "stufe", "grund"} <= dienst.keys()
        assert dienst["stufe"] in bewertung.STUFEN
    for profil in daten.lade("profile"):
        assert {"titel", "satz", "dauer_geraet", "dauer_netz", "argumente"} <= profil.keys()
    for schluessel in ("ziel_leer", "ziel_ich", "ziel_unlesbar", "ziel_kein_netz", "ziel_fremd",
                       "ziel_zu_gross", "ziel_geraet", "ziel_netz"):
        assert daten.t(schluessel)
    for _, schluessel in scanner.FEHLER:
        assert schluessel in daten.t("hinweise")


def test_kaputte_textdatei(tmp_path, monkeypatch):
    (tmp_path / "kaputt.json").write_text("{", encoding="utf-8")
    monkeypatch.setattr(daten, "TEXTE", tmp_path)
    with pytest.raises(daten.TextFehler):
        daten.lade("kaputt")


def test_kein_schreibrecht(tmp_path, monkeypatch):
    (tmp_path / "datei").write_text("x")
    monkeypatch.setattr(daten, "ordner", lambda: tmp_path / "datei" / "unter")
    try:
        assert daten.starte_log() is False
    finally:
        logging.disable(logging.NOTSET)


@pytest.mark.parametrize("meldung, schluessel", [
    ("You requested a scan type which requires root privileges.\nQUITTING!", "keine_adminrechte"),
    ("dnet: Failed to open device eth0", "npcap_problem"),
    ('Failed to resolve "gibtsnicht".', "ziel_nicht_gefunden"),
    ("irgendwas", "nmap_fehler"),
])
def test_fehler_zuordnen(meldung, schluessel):
    assert scanner.fehler_schluessel(meldung) == schluessel


def test_nmap_nie_aus_dem_aktuellen_ordner(tmp_path, monkeypatch):
    name = "nmap.exe" if scanner.WINDOWS else "nmap"
    (tmp_path / name).write_text("x")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(scanner.os, "get_exec_path", lambda: [".", ""])
    gefunden = scanner.finde_nmap()
    assert gefunden is None or str(tmp_path) not in gefunden


def test_vpn_steht_hinter_dem_heimnetz(monkeypatch):
    class Karte:
        def __init__(self, name, ip):
            self._name, self._ip = name, ip

        def flags(self):
            return ziele.QNetworkInterface.InterfaceFlag.IsRunning

        def humanReadableName(self):
            return self._name

        def addressEntries(self):
            eintrag = QNetworkAddressEntry()
            eintrag.setIp(QHostAddress(self._ip))
            eintrag.setPrefixLength(24)
            return [eintrag]

    karten = [Karte("OpenVPN Data Channel Offload", "10.9.0.2"), Karte("WLAN", "192.168.178.20")]
    monkeypatch.setattr(ziele.QNetworkInterface, "allInterfaces", lambda: karten)
    assert [n.adapter for n in ziele.eigene_netze()] == ["WLAN", "OpenVPN Data Channel Offload"]


def test_keine_festen_texte_im_code():
    """Alles, was Menschen lesen, steht in den JSON-Dateien. Ausnahmen: Fehler und Meldungen für die Logdatei."""
    fest = []
    for datei in (Path(__file__).parents[1] / "netzlupe").glob("*.py"):
        baum = ast.parse(datei.read_text(encoding="utf-8"))
        erlaubt = set()
        for n in ast.walk(baum):
            log = isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and getattr(n.func.value, "id", "") == "logging"
            doku = isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)
            if log or doku or isinstance(n, ast.Raise):
                erlaubt |= {id(teil) for teil in ast.walk(n)}
        fest += [f"{datei.name}:{n.lineno}: {n.value}" for n in ast.walk(baum)
                 if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in erlaubt
                 and n.value != "Gerät"  # ein Schlüssel im Lexikon
                 and re.search(r"[äöüßÄÖÜ„]|[a-z]{3,} (der|die|das|ist|nicht|auf|und|ein|eine) ", n.value)]
    assert not fest, fest

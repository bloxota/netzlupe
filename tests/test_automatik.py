# SPDX-License-Identifier: GPL-3.0-only
"""Der zweite Schritt der Automatik und das Zusammenführen von Ergebnissen."""
import pytest

from netzlupe import bericht
from netzlupe.befehl import AUTOMATIK_HOECHSTENS, Auftrag, folge
from netzlupe.ergebnis import ErgebnisFehler, Geraet, Port, Scan, lies_xml, verbinde

HOST = """<host><status state="{status}"/><address addr="{ip}" addrtype="ipv4"/>{rest}<ports>{ports}</ports></host>"""
PORT = """<port protocol="tcp" portid="{0}"><state state="{1}"/><service name="{2}" product="{3}" method="{4}"/>{5}</port>"""


def xml(befehl, dienste, *hosts):
    return f'<nmaprun args="{befehl}" startstr="{befehl.split()[1]}"><scaninfo type="syn" protocol="tcp" services="{dienste}"/>{"".join(hosts)}</nmaprun>'.encode()


def host(ip, *ports, status="up", rest=""):
    return HOST.format(ip=ip, status=status, rest=rest, ports="".join(PORT.format(*p) for p in ports))


def lies(tmp_path, inhalt):
    datei = tmp_path / "x.xml"
    datei.write_bytes(inhalt)
    return lies_xml(str(datei))


def scan(*ports, ip="10.0.0.5"):
    return Scan([Geraet(ip, ports=[Port(n, art, zustand) for n, art, zustand in ports])], True)


def test_folge_nimmt_nur_offene_tueren():
    auftrag = folge(Auftrag(["-sS", "-p-", "-T4"], ["10.0.0.0/24"]),
                    scan((80, "tcp", "open"), (22, "tcp", "open"), (53, "udp", "open"), (67, "udp", "open|filtered")))
    assert auftrag.argumente[:7] == ["-sS", "-sU", "-p", "T:22,80;U:53".replace(";", ","), "-Pn", "-sV", "-O"]
    assert auftrag.ziele == ["10.0.0.5"] and auftrag.argumente[-1] == "-T4" and not auftrag.automatik


def test_folge_ohne_besondere_rechte():
    auftrag = folge(Auftrag(["-6", "-sT", "-F"], ["fe80::1%12"]), scan((22, "tcp", "open"), ip="fe80::1"))
    assert auftrag.argumente[:2] == ["-6", "-sT"] and "-O" not in auftrag.argumente and not auftrag.braucht_rechte
    assert auftrag.ziele == ["fe80::1%12"]


@pytest.mark.parametrize("ziel, erwartet", [("lab.thm", "lab.thm"), ("lab.thm/24", "10.0.0.5"), ("10.0.0.1-9", "10.0.0.5")])
def test_folge_behaelt_namen(ziel, erwartet):
    assert folge(Auftrag(["-sT"], [ziel]), scan((80, "tcp", "open"))).ziele == [erwartet]


def test_folge_ohne_oder_mit_zu_vielen_tueren():
    auftrag = Auftrag(["-sT"], ["10.0.0.5"])
    assert folge(auftrag, Scan([], True)) is None
    assert folge(auftrag, scan((53, "udp", "open|filtered"))) is None
    assert folge(auftrag, scan(*((n, "tcp", "open") for n in range(AUTOMATIK_HOECHSTENS + 1)))) is None


def test_verbinde(tmp_path):
    alt = xml("nmap a", "1-100", host("10.0.0.1", (22, "open", "ssh", "", "table", ""), (80, "open", "http", "nginx", "probed", '<script id="alt" output="1"/>'),
                                      (90, "open", "x", "", "table", ""), rest='<hostnames><hostname name="lab"/></hostnames>'),
              host("10.0.0.2", (21, "open", "ftp", "", "table", "")), host("10.0.0.3", (25, "open", "smtp", "", "table", "")))
    neu = xml("nmap b", "22,80,443", host("10.0.0.1", (22, "open", "ssh", "OpenSSH", "probed", ""), (80, "open", "http", "", "table", '<script id="neu" output="2"/>'),
                                          (90, "filtered", "x", "", "table", "")), host("10.0.0.3", status="down"))
    ergebnis = lies(tmp_path, verbinde(alt, neu))
    geraete = {g.ip: g for g in ergebnis.geraete}
    assert set(geraete) == {"10.0.0.1", "10.0.0.2", "10.0.0.3"} and geraete["10.0.0.1"].name == "lab"
    ports = {p.nummer: p for p in geraete["10.0.0.1"].ports}
    assert set(ports) == {22, 80, 90} and ports[22].programm == "OpenSSH" and ports[80].programm == "nginx"
    assert ports[80].skripte == ["neu: 2", "alt: 1"]
    assert ergebnis.geprueft["tcp"] == {*range(1, 101), 443}
    assert ergebnis.befehl.splitlines() == ["nmap a", "nmap b"] and ergebnis.start == "a"
    drei = lies(tmp_path, verbinde(verbinde(alt, neu), xml("nmap c", "1")))
    assert len(drei.befehl.splitlines()) == 3 and len(drei.geraete) == 3


@pytest.mark.parametrize("kaputt", [b"", b"<nmaprun>", b"<html/>"])
def test_verbinde_mit_kaputter_datei(kaputt):
    with pytest.raises(ErgebnisFehler):
        verbinde(xml("nmap x", "1"), kaputt)


def test_bericht_nennt_alle_befehle_ohne_ordner(tmp_path):
    pfad = r"C:\Users\Max\scan.xml"
    beide = verbinde(xml(f"nmap -oX {pfad} 10.0.0.1", "1"), xml(f"nmap -sV -oX {pfad} 10.0.0.1", "1"))
    text = bericht.als_html(lies(tmp_path, beide), {})
    assert "nmap -oX ergebnis.xml 10.0.0.1; nmap -sV -oX ergebnis.xml 10.0.0.1" in text and "Max" not in text

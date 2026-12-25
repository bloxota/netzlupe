# SPDX-License-Identifier: GPL-3.0-only
"""Profi-Ziele, Profi-Befehle, Suchlinks und CSV-Export."""
import csv
from urllib.parse import parse_qs, urlsplit

import pytest

from netzlupe.bericht import als_html, befehl_ohne_ordner
from netzlupe.vergleich import vergleiche

from netzlupe.bewertung import naechster_schritt
from netzlupe.befehl import Auftrag, baue, erklaere, lies_befehle, ports_gueltig, profi_argumente, teile_extra
from netzlupe.skripte import alle_skripte
from netzlupe.ergebnis import Geraet, Port, Scan, lies_xml
from netzlupe.export import entschaerfe, schreibe_csv
from netzlupe.suche import begriffe, links, webadresse
from netzlupe.ziele import pruefe_profi

WERTE = {"ipv6": False, "ports": "top1000", "eigene_ports": "", "art": "-sT", "tempo": "3", "ohne_ping": False,
         "version": False, "intensitaet": 7, "system": False, "route": False, "skripte": [], "extra": []}


@pytest.mark.parametrize("text, oeffentlich", [
    ("192.168.178.1", False), ("10.10.0.0/16", False), ("192.168.1-3.1-50", False), ("10.0.0.*", False),
    ("fe80::1%eth0", False), ("fd00::/64", False), ("localhost", False), ("fritz.box", False), ("kiste.thm", False),
    ("192.168.178.1 192.168.178.2", False),
    ("8.8.8.8", True), ("0x8080808", True), ("172.16-40.0.1", True), ("scanme.nmap.org", True), ("2001:4860:4860::8888", True),
    ("192.168.178.1 example.com", True), ("evil-fritz.box", True),
])
def test_profi_ziele(text, oeffentlich):
    p = pruefe_profi(text)
    assert p.ziele == text.split() and p.oeffentlich is oeffentlich


@pytest.mark.parametrize("text", ["", "-iL", "192.168.178.1 --script=x", "1.2.3", "1.2.3.999", "a;b", "a|b", "$(x)",
                                  "192.168.178.9-1", "-5.1.1.1", "fe80::1%a;b", "a" * 300, "9" * 5000])
def test_profi_lehnt_ab(text):
    assert pruefe_profi(text).ziele == []


def test_profi_mischt_ipv4_und_ipv6_nicht():
    assert pruefe_profi("192.168.178.1 fe80::1").hinweis == "profi_gemischt"
    assert pruefe_profi("fe80::1").ipv6


@pytest.mark.parametrize("aenderung, erwartet", [
    ({}, ["-sT", "-T3"]),
    ({"ports": "top100", "art": "-sS -sU"}, ["-sS", "-sU", "-F", "-T3"]),
    ({"ports": "alle", "art": "-sS"}, ["-sS", "-p-", "-T3"]),
    ({"ports": "eigene", "eigene_ports": "22,80"}, ["-sT", "-p", "22,80", "-T3"]),
    ({"ports": "keine", "version": True, "system": True}, ["-sn", "-T3"]),
    ({"ohne_ping": True, "ipv6": True}, ["-6", "-sT", "-Pn", "-T3"]),
    ({"version": True, "intensitaet": 9}, ["-sT", "-sV", "--version-intensity", "9", "-T3"]),
    ({"skripte": ["version"]}, ["-sT", "-sV", "--version-intensity", "7", "-T3"]),
    ({"system": True, "route": True, "extra": ["--reason"]}, ["-sT", "-O", "--traceroute", "-T3", "--reason"]),
    ({"skripte": ["default", "vuln"]},
     ["-sT", "--script", "(default or vuln) and not (dos or exploit or brute or external or broadcast)", "-T3"]),
])
def test_profi_argumente(aenderung, erwartet):
    assert profi_argumente({**WERTE, **aenderung}) == erwartet


def test_ports():
    assert all(map(ports_gueltig, ("22", "1-65535", "T:80,U:53", "22,80,8000-8100")))
    assert not any(map(ports_gueltig, ("", "70000", "80-22", "abc", "22,", "22 -oX x", "٣")))


def test_extra():
    assert teile_extra('--reason --script "a and b"') == (["--reason", "--script", "a and b"], True)
    for gesperrt in ("-oX x", "-oXx", "--oX x", "-oA x", "--resume x"):
        assert teile_extra(gesperrt)[1] is False
    assert teile_extra("-oN x.txt --resolve-all")[1] is True


def test_suchbegriffe_ohne_private_daten():
    geraet = Geraet("192.168.178.5", "omas-pc.fritz.box")
    port = Port(22, "tcp", "open", "ssh", "OpenSSH auf 192.168.178.5 omas-pc.fritz.box & <x>", "8.9p1 Ubuntu 3")
    assert begriffe(port, geraet) == ("OpenSSH auf x", "8.9p1")


def test_suchlinks_sind_kodiert():
    gefunden = links("Böses & Co?#/", "1.0", profi=True)
    nvd = urlsplit(gefunden[0].url)
    assert nvd.netloc == "nvd.nist.gov" and parse_qs(nvd.query)["keyword"] == ["Böses & Co?#/ 1.0"]
    assert all(link.url.startswith("https://") and " " not in link.url for link in gefunden)
    assert any("exploit-db" in link.url for link in gefunden)
    assert not any("exploit-db" in link.url for link in links("nginx", "1.0", profi=False))
    cisa = next(link.url for link in gefunden if "cisa.gov" in link.url)
    # Ohne die übrigen Formularfelder lehnt CISA die Suche ab (403)
    assert "field_date_added_wrapper=all" in cisa and "items_per_page=20" in cisa
    assert links("nginx", "1.0", False)[-1].url == "https://nginx.org/en/security_advisories.html"


@pytest.mark.parametrize("text", ["=1+1", "+1", "-1", "@x", "\t=1", "  =1"])
def test_formeln_entschaerfen(text):
    assert entschaerfe(text) == "'" + text


def test_csv(tmp_path, beispiele):
    scan = lies_xml(str(beispiele / "heimnetz.xml"))
    scan.geraete.append(Geraet("192.168.178.7", "=BOESE()"))
    schreibe_csv(scan, str(tmp_path / "x.csv"))
    with open(tmp_path / "x.csv", encoding="utf-8-sig", newline="") as datei:
        zeilen = list(csv.reader(datei, delimiter=";"))
    assert len(zeilen) == 1 + 5 + 1 and len({len(z) for z in zeilen}) == 1
    assert zeilen[2][5:10] == ["443/tcp", "open", "Verschlüsselte Webseite (HTTPS)", "nginx", "1.24.0"]
    assert zeilen[-1][1] == "'=BOESE()"


def test_leerer_scan_als_csv(tmp_path):
    schreibe_csv(Scan([], True), str(tmp_path / "x.csv"))
    assert len((tmp_path / "x.csv").read_text(encoding="utf-8-sig").splitlines()) == 1


def test_einzelne_skripte_im_befehl():
    nur_einzeln = profi_argumente({**WERTE, "einzeln": ["ssl-poodle", "smb-vuln-ms17-010"]})
    assert nur_einzeln[nur_einzeln.index("--script") + 1] == "ssl-poodle,smb-vuln-ms17-010"
    beides = profi_argumente({**WERTE, "skripte": ["vuln"], "einzeln": ["http-slowloris-check"]})
    assert beides[beides.index("--script") + 1].endswith("broadcast),http-slowloris-check")


@pytest.mark.parametrize("ordner", ["scripts", "../share/nmap/scripts"])
def test_skriptliste_lesen(tmp_path, ordner):
    nmap = tmp_path / "bin" / "nmap"
    db = nmap.parent / ordner / "script.db"
    nmap.parent.mkdir()
    db.parent.mkdir(parents=True)
    db.write_text('Entry { filename = "b-dos.nse", categories = { "dos", "vuln", } }\n'
                  'Entry { filename = "a-gut.nse", categories = { "safe", "vuln", } }\n'
                  'Entry { filename = "titel.nse", categories = { "default", } }\nkaputt', encoding="utf-8")
    assert alle_skripte(str(nmap)) == {"a-gut": {"safe", "vuln"}, "b-dos": {"dos", "vuln"}, "titel": {"default"}}


def test_skriptliste_fehlt(tmp_path):
    assert alle_skripte(None) == alle_skripte(str(tmp_path / "nmap")) == {}


def test_beliebte_schalter():
    argumente = profi_argumente({**WERTE, "offen": True, "grund": True, "turbo": True})
    assert argumente == ["-sT", "--open", "--reason", "--min-rate", "1000", "-T3"]


def test_befehl_erklaeren():
    texte = {"unbekannt": "?", "ziel": "Z", "-p": "Ports", "--min-rate": "Tempo", "-sS": "SYN"}
    erklaert = erklaere(["-sS", "-p", "80", "--min-rate=5", "--neu", "x"], ["10.0.0.1", "10.0.0.2"], texte)
    assert erklaert == [("-sS", "SYN"), ("-p 80", "Ports"), ("--min-rate=5", "Tempo"), ("--neu x", "?"), ("10.0.0.1 10.0.0.2", "Z")]


@pytest.mark.parametrize("ip, dienst, zustand, url", [
    ("192.168.0.1", "http", "open", "http://192.168.0.1:80/"),
    ("fd00::1", "https", "open", "https://[fd00::1]:80/"),
    ("fe80::1", "http", "open", ""),
    ("192.168.0.1", "ssh", "open", ""),
    ("192.168.0.1", "http", "open|filtered", ""),
    ("böse.example/?", "http", "open", "")])
def test_webadresse(ip, dienst, zustand, url):
    assert webadresse(ip, Port(80, "tcp", zustand, dienst)) == url


def test_naechster_schritt():
    def text(ports, geprueft=True):
        return naechster_schritt(Scan([Geraet("10.0.0.1", ports=ports)], geprueft))
    texte = [naechster_schritt(Scan([], True)), text([], False), text([]),
             text([Port(80, "tcp", "open", "http")]), text([Port(23, "tcp", "open", "telnet")])]
    assert len(set(texte)) == 5


@pytest.mark.parametrize("text", ["--resume x", "--resu x", "-oX x", "--oA x"])
def test_app_eigene_optionen_sind_gesperrt(text):
    assert not teile_extra(text)[1] and teile_extra("--resolve-all")[1]


def _scan(*ports, geprueft=range(1, 1001), ip="192.168.178.5"):
    return Scan([Geraet(ip, ports=[Port(n, "tcp", "open", programm=prog, version=v, erkannt=bool(prog)) for n, prog, v in ports])],
                True, {"tcp": set(geprueft)})


def test_vergleich_findet_unterschiede():
    text = str(vergleiche(_scan((22, "OpenSSH", "8.0"), (23, "", "")), _scan((22, "OpenSSH", "9.0"), (80, "", ""))))
    assert "vorher OpenSSH 8.0, jetzt OpenSSH 9.0" in text
    assert text.index("jetzt offen") < text.index("80/tcp") < text.index("nicht mehr offen") < text.index("23/tcp")


def test_vergleich_behauptet_nichts_ueber_ungepruefte_tueren():
    """Port 8443 war früher offen, wurde jetzt aber gar nicht angeschaut."""
    alt, neu = _scan((8443, "", ""), geprueft=range(1, 65536)), _scan()
    assert "8443" not in str(vergleiche(alt, neu)) and "keinen Unterschied" in str(vergleiche(alt, neu))
    assert "8443" not in str(vergleiche(neu, alt))
    assert "192.168.178.9" in str(vergleiche(alt, _scan(ip="192.168.178.9")))


def test_bericht_zeigt_fremden_text_nur_als_text():
    boese = "<script>alert(1)</script>"
    g = Geraet("192.168.178.5", name=boese, hersteller=boese, system=boese, skripte=[boese],
               ports=[Port(80, "tcp", "open", "http", boese, boese, True, [boese])])
    html = als_html(Scan([g], True, start=boese, befehl=f"nmap {boese} x"), {g.ip: boese})
    assert "<script" not in html and html.count("&lt;script&gt;") >= 9


@pytest.mark.parametrize("befehl", [
    r'"C:\\Program Files (x86)\\Nmap\\nmap.exe" -F -oX C:\\Users\\Kim\\scan.xml 192.168.178.5',
    r'"C:\\Program Files (x86)\\Nmap\\nmap.exe" -F -oX "C:\\Users\\Kim Muster\\scan.xml" 192.168.178.5',
    r"C:\\Program Files (x86)\\Nmap\\nmap.exe -F -oX C:\\Users\\Kim Muster\\scan.xml 192.168.178.5",
    "/usr/bin/nmap -F -oX /home/kim/scan.xml 192.168.178.5"])
def test_bericht_ohne_benutzername(befehl):
    assert befehl_ohne_ordner(befehl) == "nmap -F -oX ergebnis.xml 192.168.178.5"
    assert befehl_ohne_ordner(r"nmap -iL C:\\Users\\Kim\\ziele.txt") == ""


@pytest.mark.parametrize("text, argumente, ziele", [
    ("nmap -sV -T4 10.0.0.1", ["-sV", "-T4"], ["10.0.0.1"]),
    ("sudo nmap -sCV -p- --min-rate 1000 10.0.0.1 -oN scan.txt", ["-sCV", "-p-", "--min-rate", "1000", "-oN", "scan.txt"], ["10.0.0.1"]),
    ("-p 80 10.0.0.1 10.0.0.2", ["-p", "80"], ["10.0.0.1", "10.0.0.2"]),
    ("nmap 10.0.0.1 -T 4 -script=vuln --max_retries 2", ["-T4", "--script=vuln", "--max-retries", "2"], ["10.0.0.1"]),
    ("nmap --script 'http-* and not dos' kiste.thm", ["--script", "http-* and not dos"], ["kiste.thm"]),
    (r'nmap -iL "C:\meine ziele\a.txt"', ["-iL", r"C:\meine ziele\a.txt"], []),
    ("nmap -p80,443 -PS22 -vv -O2 -Dx 10.0.0.1", ["-p80,443", "-PS22", "-vv", "-O2", "-Dx"], ["10.0.0.1"])])
def test_getippter_befehl(text, argumente, ziele):
    assert lies_befehle(text) == ([(argumente, ziele)], "", "")


@pytest.mark.parametrize("text, hinweis, option", [
    ("", "eigener_leer", ""), ("nmap ", "eigener_leer", ""), ("nmap -p", "eigener_wert_fehlt", "-p"),
    ("nmap --scrpt vuln 10.0.0.1", "eigener_unbekannt", "--scrpt"), ("nmap 'x", "eigener_anfuehrung", ""),
    ("nmap -oX a.xml 10.0.0.1", "profi_extra_gesperrt", ""), ("nmap --resume a", "profi_extra_gesperrt", ""),
    ("nmap 10.0.0.1; calc", "eigener_nur_nmap", ""), ("calc; nmap 10.0.0.1", "eigener_nur_nmap", ""), (";;", "eigener_leer", "")])
def test_getippter_befehl_mit_fehler(text, hinweis, option):
    assert lies_befehle(text) == ([], hinweis, option)


def test_rechte_und_ziele_aus_datei():
    assert Auftrag(["-sSV"], ["x"]).braucht_rechte and not Auftrag(["-sCV", "-sT"], ["x"]).braucht_rechte
    assert baue(Auftrag(["-iL", "z.txt"], [], True), "e.xml")[-1] == "e.xml"
    with pytest.raises(ValueError):
        baue(Auftrag(["-sV"], []), "e.xml")


def test_mehrere_befehle():
    assert lies_befehle("nmap -F 10.0.0.1;sudo nmap -sU --script 'a;b' 10.0.0.2 ;") == (
        [(["-F"], ["10.0.0.1"]), (["-sU", "--script", "a;b"], ["10.0.0.2"])], "", "")

# SPDX-License-Identifier: GPL-3.0-only
"""Startet das Fenster mit einem falschen Nmap und prüft den ganzen Ablauf."""
import sys
from pathlib import Path

import pytest
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QWidget
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel, QPushButton

from netzlupe import befehl, bewertung, daten, dialoge, fenster, grafik, lokal, profi, scanner, verlauf
from netzlupe.daten import t
from netzlupe.dialoge import Einfuehrung, Lexikon, SchwachstellenSuche
from netzlupe.ergebnis import Geraet, Port, Scan
from netzlupe.nachschlagen import Nachschlagewerk
from netzlupe.quiz import Quiz
from netzlupe.ziele import netz_aus

FALSCH = str(Path(__file__).parent / "falsches_nmap.py")


@pytest.fixture
def neues_fenster(app, monkeypatch, beispiele):
    offen = []

    def _neu(verhalten="gut", beispiel="heimnetz.xml", nmap=sys.executable):
        extra = str(beispiele / beispiel) if verhalten == "gut" else beispiel
        monkeypatch.setattr(scanner, "finde_nmap", lambda: nmap)
        monkeypatch.setattr(scanner, "npcap_fehlt", lambda: False)
        monkeypatch.setattr(fenster, "eigene_netze", lambda: [netz_aus("192.168.178.20", 24, "WLAN")])
        monkeypatch.setattr(befehl, "baue", lambda auftrag, xml: [FALSCH, verhalten, xml, extra])
        f = fenster.Fenster()
        f.show()
        offen.append(f)
        return f

    yield _neu
    for f in offen:
        f.close()


def lauf(f, warte):
    f.los.click()
    assert f.scanner.laeuft
    warte(lambda: not f.scanner.laeuft and not f.halt.isVisible())


def details(f):
    return "\n".join(feld.text() for feld in f.ergebnis.details.widget().findChildren(QLabel))


def spalte(f, nummer):
    modell = f.ergebnis.geraete.model()
    return [modell.index(zeile, nummer).data() for zeile in range(modell.rowCount())]


def test_scan_laeuft_durch(neues_fenster, warte):
    f = neues_fenster()
    prozente = []
    f.scanner.fortschritt.connect(prozente.append)
    assert "192.168.178.0/24" in f.einfach.ziel.currentText()
    lauf(f, warte)
    assert prozente == [45]
    assert f.hinweis.isHidden()
    assert f.ergebnis.fazit.text().startswith("3 Geräte gefunden")
    assert f.einfach.pruefung().ziel == "192.168.178.0/24"


def test_wichtiges_steht_oben(neues_fenster, warte):
    f = neues_fenster()
    lauf(f, warte)
    assert spalte(f, 0) == [t("stufen")[s] for s in ("hilfe", "anschauen", "normal")]
    assert spalte(f, 2) == ["192.168.178.20", "192.168.178.9", "192.168.178.1"]
    assert "Telnet" in details(f) and "Vermutung" in details(f)


def test_genauer_pruefen_stellt_ziel_und_pruefung_ein(neues_fenster, warte):
    f = neues_fenster()
    lauf(f, warte)
    f.ergebnis.geraete.selectRow(1)
    f.ergebnis.knopf_genauer.click()
    assert "-sV" in f.einfach.auftrag().argumente
    assert f.einfach.pruefung().ziel == "192.168.178.9"


def test_scantexte_sind_reiner_text(neues_fenster, warte):
    f = neues_fenster()
    lauf(f, warte)
    assert "<b>boese</b>" in spalte(f, 1)[0]
    assert all(feld.textFormat() == Qt.TextFormat.PlainText for feld in f.findChildren(QLabel) if feld.text())


def test_schmales_fenster_zeigt_alle_knoepfe(neues_fenster, warte):
    f = neues_fenster()
    f.resize(655, 690)
    fenster.QGuiApplication.processEvents()
    for knopf in f.einfach.knoepfe.buttons():
        assert knopf.height() >= knopf.fontMetrics().height() + 16


def test_fenster_passt_auf_den_bildschirm(neues_fenster):
    f = neues_fenster()
    platz = f.screen().availableSize()
    assert f.height() <= max(platz.height(), f.minimumSizeHint().height())


@pytest.mark.parametrize("profi", [False, True])
def test_fenster_laesst_sich_klein_ziehen(neues_fenster, warte, profi):
    f = neues_fenster()
    if profi:
        f.umschalter.click()
        f.profi.ziel.setText("192.168.178.1")
    for _ in range(2):  # beim Einrichten und mit Ergebnis
        f.resize(420, 300)
        fenster.QGuiApplication.processEvents()
        assert (f.width(), f.height()) == (420, 300)
        if f.los.isVisible():  # ganz im Bild, ohne zu rollen
            unten = f.los.mapTo(f, f.los.rect().bottomRight())
            assert f.rect().contains(unten)
            lauf(f, warte)


def test_filter(neues_fenster, warte):
    f = neues_fenster()
    lauf(f, warte)
    f.ergebnis.suche.setText("FRITZ")
    assert spalte(f, 1) == ["fritz.box"]


def test_stopp(neues_fenster, warte):
    f = neues_fenster("lang")
    f.los.click()
    warte(lambda: f.balken.value() == 45)
    f.halt.click()
    warte(lambda: not f.scanner.laeuft, 5)
    assert f.hinweis.text.text() == t("hinweise")["abgebrochen"]
    assert f.los.isEnabled()


def test_prozent_gilt_fuer_den_aktuellen_schritt(neues_fenster, warte):
    f = neues_fenster("lang")
    f.los.click()
    warte(lambda: f.balken.value() == 45)
    assert "Offene Türen suchen: 45 %" in f._status.text() and not f.balken.isTextVisible()
    f.scanner.schritt.emit("SYN Stealth Scan")  # derselbe Schritt: die Zahl bleibt
    assert "45 %" in f._status.text()
    f.scanner.schritt.emit("Service Scan")  # neuer Schritt: keine alte Zahl zeigen
    assert "Programme erkennen" in f._status.text() and "%" not in f._status.text()
    assert f.balken.maximum() == 0
    f.scanner.fortschritt.emit(33)
    assert "Programme erkennen: 33 %" in f._status.text() and f.balken.value() == 33
    f.scanner.schritt.emit("Etwas Unbekanntes")
    assert t("schritt_start") in f._status.text()


def test_schliessen_beendet_nmap(neues_fenster, warte):
    f = neues_fenster("lang")
    f.los.click()
    warte(lambda: f.balken.value() == 45)
    f.close()
    assert not f.scanner.laeuft


@pytest.mark.parametrize("verhalten, beispiel, schluessel", [
    ("gut", "defekt.xml", "xml_defekt"),
    ("fehler", "requires root privileges", "keine_adminrechte"),
    ("fehler", "Failed to open device", "npcap_problem"),
    ("fehler", "kaputt", "nmap_fehler"),
])
def test_fehler_als_ruhiger_hinweis(neues_fenster, warte, verhalten, beispiel, schluessel):
    f = neues_fenster(verhalten, beispiel)
    lauf(f, warte)
    anfang = t("hinweise")[schluessel].split("{")[0]
    assert f.hinweis.isVisible() and f.hinweis.text.text().startswith(anfang)


def test_nichts_gefunden(neues_fenster, warte):
    f = neues_fenster(beispiel="nichts.xml")
    lauf(f, warte)
    assert f.ergebnis.fazit.text() == t("fazit_nichts")


def test_nmap_fehlt_und_kommt_dazu(neues_fenster, monkeypatch):
    f = neues_fenster(nmap=None)
    assert f.hinweis.isVisible() and not f.los.isEnabled()
    monkeypatch.setattr(scanner, "finde_nmap", lambda: sys.executable)
    f.pruefe_umgebung()
    assert f.hinweis.isHidden() and f.los.isEnabled()


def test_nmap_verschwindet(neues_fenster, warte):
    f = neues_fenster(nmap=str(Path(FALSCH).parent / "gibtsnicht.exe"))
    f.los.click()
    warte(lambda: f.hinweis.isVisible())
    assert f.los.isEnabled()


def test_start_nur_mit_gutem_ziel(neues_fenster):
    f = neues_fenster()
    for text, frei in [("8.8.8.0/24", False), ("quatsch", False), ("192.168.178.5", True)]:
        f.einfach.ziel.setEditText(text)
        assert f.los.isEnabled() is frei


def test_fehlende_rechte_vor_dem_start(neues_fenster, monkeypatch):
    f = neues_fenster()
    monkeypatch.setattr(scanner, "darf_rohpakete", lambda: False)
    f.einfach.knoepfe.button(4).click()
    f.los.click()
    assert f.hinweis.isVisible() and not f.scanner.laeuft


def test_einfuehrung_und_lexikon(app):
    e = Einfuehrung()
    for _ in t("einfuehrung_seiten"):
        e._weiter.click()
    assert e.result() == Einfuehrung.DialogCode.Accepted
    lexikon = Lexikon()
    lexikon._zeige("Port")
    assert "Tür an einem Haus" in lexikon._text.text()


def test_profi_zeigt_befehl_und_ausgabe(neues_fenster, warte):
    f = neues_fenster()
    f.umschalter.click()
    assert f.profi.isVisible() and f.befehl.isVisible() and not f.los.isEnabled()
    f.profi.ziel.setText("10.10.0.0/24")
    assert f.los.isEnabled() and f.befehl.toPlainText()
    lauf(f, warte)
    assert "Starting Nmap" in f.ausgabe.toPlainText()


def test_profi_oeffentliches_ziel_braucht_erlaubnis(neues_fenster, monkeypatch):
    f = neues_fenster()
    f.umschalter.click()
    gefragt = []
    monkeypatch.setattr(f, "_frage_erlaubnis", lambda ziele: gefragt.append(ziele) or False)
    f.profi.ziel.setText("scanme.nmap.org")
    f.los.click()
    assert gefragt == [["scanme.nmap.org"]] and not f.scanner.laeuft


def test_profi_felder(neues_fenster):
    f = neues_fenster()
    p = f.profi
    p.ziel.setText("192.168.178.1")
    p.skripte["version"].setChecked(True)
    p.skripte["vuln"].setChecked(True)
    argumente = p.auftrag().argumente
    assert "-sV" in argumente and "(vuln) and not (dos or exploit or brute or external or broadcast)" in argumente
    p.extra.setText("-oX woanders.xml")
    assert p.auftrag() is None and p.hinweis.text() == t("profi_extra_gesperrt")
    p.extra.setText("-iL ziele.txt")
    assert p.auftrag().erlaubnis_noetig
    p.extra.setText("scanme.nmap.org")
    assert p.auftrag().erlaubnis_noetig
    p.extra.clear()
    p.ports.setCurrentIndex(p.ports.findData("eigene"))
    p.eigene_ports.setText("70000")
    assert p.auftrag() is None
    p.eigene_ports.setText("22, 80")
    assert "22,80" in p.auftrag().argumente


def test_profi_profile_sind_gueltig(neues_fenster):
    f = neues_fenster()
    f.profi.ziel.setText("192.168.178.1")
    for nummer in range(f.profi.profil.count()):
        f.profi.setze(f.profi.profil.itemData(nummer))
        assert f.profi.auftrag() is not None
        assert min(feld.currentIndex() for feld in (f.profi.ports, f.profi.art, f.profi.tempo)) >= 0


def test_speichern_oeffnen_csv(neues_fenster, warte, tmp_path, monkeypatch, beispiele):
    f = neues_fenster()
    lauf(f, warte)
    dialog = fenster.QFileDialog
    monkeypatch.setattr(dialog, "getSaveFileName", lambda *a: (str(tmp_path / "x.xml"), ""))
    f.ergebnis.aktion_speichern.trigger()
    assert (tmp_path / "x.xml").read_bytes() == (beispiele / "heimnetz.xml").read_bytes()
    monkeypatch.setattr(dialog, "getSaveFileName", lambda *a: (str(tmp_path / "x.csv"), ""))
    f.ergebnis.aktion_csv.trigger()
    assert "fritz.box" in (tmp_path / "x.csv").read_text(encoding="utf-8-sig")
    monkeypatch.setattr(dialog, "getSaveFileName", lambda *a: (str(tmp_path / "gibtsnicht" / "x.csv"), ""))
    f.ergebnis.aktion_csv.trigger()
    assert f.hinweis.text.text() == t("hinweise")["speichern_fehler"]
    monkeypatch.setattr(dialog, "getOpenFileName", lambda *a: (str(beispiele / "nur_geraete.xml"), ""))
    f.oeffnen.trigger()
    assert f.ergebnis.fazit.text().startswith("1 Gerät")
    monkeypatch.setattr(dialog, "getOpenFileName", lambda *a: (str(beispiele / "defekt.xml"), ""))
    f.oeffnen.trigger()
    assert f.hinweis.isVisible() and f.ergebnis.fazit.text().startswith("1 Gerät")


def test_schwachstellen_suche(neues_fenster, warte, monkeypatch):
    f = neues_fenster()
    lauf(f, warte)
    assert not f.ergebnis.knopf_suche.isVisible()  # Telnet ohne Version
    f.ergebnis.geraete.selectRow(1)
    assert f.ergebnis.knopf_suche.isVisible()
    geoeffnet = []
    monkeypatch.setattr(dialoge.QDesktopServices, "openUrl", lambda url: geoeffnet.append(url.toString()) or False)
    d = SchwachstellenSuche(f.ergebnis._port, f.ergebnis._geraet, False)
    assert geoeffnet == []  # erst ein Klick geht ins Internet
    d.findChildren(QPushButton)[0].click()
    assert "nvd.nist.gov" in geoeffnet[0] and "192.168" not in geoeffnet[0]
    assert d._status.text() == t("suche_kein_browser")


@pytest.fixture
def wie_linux(monkeypatch):
    """Stellt Linux und macOS ohne Adminrechte nach."""
    monkeypatch.setattr(scanner, "WINDOWS", False)
    monkeypatch.setattr(scanner.os, "geteuid", lambda: 1000, raising=False)


def test_linux_ohne_root_zeigt_befehl(neues_fenster, wie_linux):
    f = neues_fenster()
    f.umschalter.click()
    f.profi.ziel.setText("192.168.178.1")
    f.profi.system.setChecked(True)
    f.los.click()
    assert not f.scanner.laeuft
    assert "sudo " in f.hinweis.text.text() and "ergebnis.xml" in f.hinweis.text.text()


def test_linux_stopp_und_sofort_neu(neues_fenster, wie_linux, warte):
    f = neues_fenster("lang")
    f.los.click()
    warte(lambda: f.balken.value() == 45)
    f.halt.click()
    warte(lambda: not f.scanner.laeuft, 6)
    f.los.click()
    assert f.scanner.laeuft and not f.scanner._notaus.isActive()


def test_linux_findet_nmap(wie_linux, tmp_path, monkeypatch):
    (tmp_path / "nmap").write_text("x")
    monkeypatch.setattr(scanner.os, "get_exec_path", lambda: [str(tmp_path)])
    assert scanner.finde_nmap() is not None
    assert scanner.npcap_fehlt() is False and scanner.darf_rohpakete() is False


def test_skript_ausgabe_wird_gezeigt(neues_fenster, tmp_path):
    datei = tmp_path / "skript.xml"
    datei.write_text('<nmaprun><scaninfo/><host><status state="up"/><address addr="192.168.178.4" addrtype="ipv4"/><ports>'
                     '<port protocol="tcp" portid="80"><state state="open"/><service name="http" method="table"/>'
                     '<script id="http-title" output="Meine Seite"/></port></ports>'
                     '<hostscript><script id="smb-os" output="Test"/></hostscript></host></nmaprun>', encoding="utf-8")
    f = neues_fenster()
    f.lade_ergebnis(str(datei))
    assert "http-title: Meine Seite" in details(f) and "smb-os: Test" in details(f)


def test_zwei_seiten(neues_fenster, warte):
    f = neues_fenster()
    assert f.einfach.isVisible() and not f.ergebnis.isVisible() and not f.zurueck.isVisible()
    lauf(f, warte)
    assert f.ergebnis.isVisible() and not f.einfach.isVisible() and not f.los.isVisible()
    f.ergebnis.knopf_neu.click()
    assert f.einfach.isVisible() and f.los.isVisible() and not f.ergebnis.isVisible()
    f.zurueck.click()
    assert f.ergebnis.isVisible() and not f.los.isVisible()
    f.ergebnis.knopf_genauer.click()
    assert f.los.isVisible() and f.einfach.pruefung().ziel == "192.168.178.20"


def test_profi_sieht_ausgabe_live_und_bei_fehlern(neues_fenster, warte):
    f = neues_fenster("fehler", "kaputt")
    f.umschalter.click()
    f.profi.ziel.setText("192.168.178.1")
    f.los.click()
    assert f.ausgabe.isVisible() and f.halt.isVisible()
    warte(lambda: f.hinweis.isVisible())
    assert f.ausgabe.isVisible() and "kaputt" in f.ausgabe.toPlainText()
    f._ecke.click()
    assert f.profi.isVisible() and f.los.isVisible()


def test_farbwechsel_behaelt_ergebnis(neues_fenster, warte):
    f = neues_fenster()
    lauf(f, warte)
    f._faerbe()
    assert len(spalte(f, 0)) == 3 and "Telnet" in details(f)


def test_skripte_einzeln_auswaehlen(neues_fenster, monkeypatch):
    f = neues_fenster()
    p = f.profi
    assert not p.knopf_skripte.isEnabled()  # keine Skriptliste neben dem falschen Nmap
    p._alle_skripte = {"a-gut": {"vuln"}, "b-dos": {"vuln", "dos"}}
    p.knopf_skripte.setEnabled(True)
    p.ziel.setText("192.168.178.1")

    def waehle(*namen):
        def exec_(dialog):
            assert dialog.liste.count() == 2 and "⚠" in dialog.liste.item(1).text()
            dialog._waehle_ohne_warnung()
            assert dialog.gewaehlt() == ["a-gut"]  # Riskantes nie auf einen Schlag
            dialog.setze(set(namen))
            return True
        monkeypatch.setattr(dialoge.SkriptAuswahl, "exec", exec_)
        p.knopf_skripte.click()

    waehle("a-gut")
    assert "a-gut" in p.auftrag().argumente and p.hinweis.text() == t("profi_gut")
    waehle("a-gut", "b-dos")
    assert "a-gut,b-dos" in p.auftrag().argumente and p.hinweis.text() == t("profi_riskant")
    assert "(2)" in p.knopf_skripte.text()
    p.ziel.setText("8.8.8.8")
    assert p.auftrag().erlaubnis_noetig and p.hinweis.text() == t("profi_oeffentlich_riskant")


def test_skripte_filtern(app):
    dialog = dialoge.SkriptAuswahl({"a-dos": {"vuln", "dos"}, "b-gut": {"vuln"}, "c-pass": {"brute"}, "d-gut": {"safe"}}, ["d-gut"])

    def sichtbar():
        return [dialog.liste.item(n).text().split()[0] for n in range(4) if not dialog.liste.item(n).isHidden()]

    dialog.art.setCurrentIndex(dialog.art.findData("vuln"))
    assert sichtbar() == ["a-dos", "b-gut"]
    dialog._waehle_ohne_warnung()  # nur Sichtbares, die alte Wahl bleibt
    assert dialog.gewaehlt() == ["b-gut", "d-gut"]
    dialog.suche.setText("DOS")
    assert sichtbar() == ["a-dos"]
    dialog.art.setCurrentIndex(0)
    dialog.suche.setText("pass")
    assert sichtbar() == ["c-pass"] and "⚠" in dialog.liste.item(2).text()


def test_alle_profile_sind_ganz_erklaert(neues_fenster, monkeypatch):
    f = neues_fenster()
    f.umschalter.click()
    assert not f.erklaeren.isEnabled()
    f.profi.ziel.setText("192.168.178.1")
    monkeypatch.undo()  # das echte baue() benutzen
    gezeigt = []
    monkeypatch.setattr(fenster.QDialog, "exec", lambda dialog: gezeigt.append(
        "\n".join(feld.text() for feld in dialog.findChildren(QLabel))))
    for nummer in range(f.profi.profil.count()):
        f.profi.profil.setCurrentIndex(nummer)
        f.profi._nimm_profil()
        assert f.profi._profil_text.text()
        f.erklaeren.click()
        assert "192.168.178.1" in gezeigt[-1] and "kennt sie nicht" not in gezeigt[-1]
    assert len(gezeigt) == f.profi.profil.count()


def test_jedes_profi_feld_hat_einen_tipp(neues_fenster):
    p = neues_fenster().profi
    for auswahl in (p.profil, p.ports, p.art, p.tempo):
        assert all(auswahl.itemData(n, Qt.ItemDataRole.ToolTipRole) for n in range(auswahl.count()))
    felder = [p.ziel, p.profil, p.ports, p.eigene_ports, p.art, p.tempo, p.version, p.intensitaet, p.system, p.route,
              p.ohne_ping, p.offen, p.grund, p.turbo, p.extra, p.knopf_skripte, *p.skripte.values()]
    assert all(feld.toolTip() for feld in felder)
    assert max(len(zeile) for feld in felder for zeile in feld.toolTip().splitlines()) <= 70


def test_anleitung_erklaert_alles(neues_fenster, monkeypatch):
    f = neues_fenster()
    gezeigt = []
    monkeypatch.setattr(fenster.QDialog, "exec", lambda dialog: gezeigt.append(
        "\n".join(feld.text() for feld in dialog.findChildren(QLabel))))
    f._zeige_anleitung()
    for stichwort in ("Übungslab 1", "Traceroute", "-sU", "discovery", "vuln", "--exclude-ports 80", "So gehst du vor", "Apache JMeter"):
        assert stichwort in gezeigt[0]


def test_einfache_pruefungen_sind_erklaert(neues_fenster):
    f = neues_fenster()
    assert f.einfach.ziel.toolTip()
    for knopf, profil in zip(f.einfach.knoepfe.buttons(), daten.lade("profile"), strict=True):
        knopf.click()
        assert profil["satz"] in f.einfach._satz.text() and profil["erwartung"] in f.einfach._satz.text()
        assert knopf.toolTip() and f.einfach.auftrag().argumente == profil["argumente"]
        assert not f.einfach.auftrag().erlaubnis_noetig


def test_ergebnis_hilft_weiter(neues_fenster, warte, monkeypatch):
    f = neues_fenster()
    lauf(f, warte)
    assert f.ergebnis.schritt.text() == t("naechster_schritt")["wichtig"]
    assert not f.ergebnis.knopf_webseite.isVisible()  # Telnet ist keine Webseite
    geoeffnet, kopiert = [], []
    monkeypatch.setattr(fenster.QDesktopServices, "openUrl", lambda url: bool(geoeffnet.append(url.toString())))
    f.ergebnis.geraete.selectRow(2)  # der Router
    zeilen = f.ergebnis.ports.model()
    f.ergebnis.ports.selectRow(next(z for z in range(zeilen.rowCount()) if zeilen.index(z, 1).data() == "443/tcp"))
    assert f.ergebnis.knopf_webseite.isVisible()
    f.ergebnis.knopf_webseite.click()
    assert geoeffnet == ["https://192.168.178.1:443/"] and geoeffnet[0] in f.hinweis.text.text()

    class Ablage:  # die echte Zwischenablage bleibt in Ruhe
        setText = staticmethod(kopiert.append)
    monkeypatch.setattr(fenster.QGuiApplication, "clipboard", lambda: Ablage)
    f.ergebnis.aktion_kopieren.trigger()
    assert "192.168.178.20" in kopiert[0] and "Telnet" in kopiert[0] and "nginx 1.24.0" in kopiert[0]
    assert f.hinweis.text.text() == t("hinweise")["kopiert"]


def test_haus_zeigt_tueren(neues_fenster, warte):
    f = neues_fenster()
    lauf(f, warte)
    e = f.ergebnis
    assert e.haus.isVisible() and not e.ports.isVisible() and len(e.haus.tueren) == 2
    gewaehlt = [tuer.accessibleName() for tuer in e.haus.tueren if tuer.isChecked()]
    assert len(gewaehlt) == 1 and "Telnet" in gewaehlt[0]  # das Wichtigste zuerst
    andere = next(tuer for tuer in e.haus.tueren if not tuer.isChecked())
    andere.click()
    assert andere.isChecked() and "5353" in details(f) and t("abschnitte")["beispiel"] in details(f)
    f.umschalter.click()  # Profis sehen die Tabelle
    f._zeige_ergebnisseite()
    assert e.ports.isVisible() and not e.haus.isVisible()


def test_viele_tueren_kommen_in_die_tabelle(neues_fenster):
    f = neues_fenster()
    ports = [Port(n, "tcp", "open") for n in range(1, 8)]
    f.ergebnis.zeige(Scan([Geraet("192.168.178.5", ports=ports)], True), set())
    f._zeige_ergebnisseite()
    assert f.ergebnis.ports.isVisible() and not f.ergebnis.haus.isVisible()


def test_einfache_ansicht_zeigt_programm_und_erklaert_woerter(neues_fenster, warte):
    f = neues_fenster()
    lauf(f, warte)
    assert t("woerter") in details(f) and "• Telnet:" in details(f)
    f.ergebnis.geraete.selectRow(2)
    f.ergebnis.haus.tueren[1].click()
    assert t("programm") in details(f) and "nginx 1.24.0" in details(f)


def test_nachschlagewerk(app):
    n = Nachschlagewerk()
    texte, offen = [], [n.baum.topLevelItem(i) for i in range(n.baum.topLevelItemCount())]
    while offen:
        zeile = offen.pop()
        offen += [zeile.child(i) for i in range(zeile.childCount())]
        n.baum.setCurrentItem(zeile)
        texte.append("\n".join(feld.text() for feld in n.details.widget().findChildren(QLabel)))
    assert len(texte) > 150 and not [text for text in texte if "kennt sie nicht" in text]
    n.suche.setText("--badsum")
    sichtbar = [i for i in range(n.baum.topLevelItemCount()) if not n.baum.topLevelItem(i).isHidden()]
    assert len(sichtbar) == 1


def test_nachschlagewerk_alles_aufklappen(app):
    n = Nachschlagewerk()
    aeste = [n.baum.topLevelItem(i) for i in range(n.baum.topLevelItemCount())]
    aeste += [a.child(i) for a in aeste for i in range(a.childCount()) if a.child(i).childCount()]
    n.alles.click()
    assert all(a.isExpanded() for a in aeste) and n.alles.text() == t("alles_zu")
    n.suche.setText("--badsum")
    n.suche.clear()
    assert all(a.isExpanded() for a in aeste)  # bleibt auch nach dem Suchen offen
    n.alles.click()
    assert not any(a.isExpanded() for a in aeste) and n.alles.text() == t("alles_auf")


def test_vpn_heisst_nicht_mein_netz(neues_fenster):
    f = neues_fenster()
    f.einfach.setze_ziele([netz_aus("192.168.178.20", 24, "WLAN"), netz_aus("10.9.0.2", 24, "OpenVPN")], [])
    eintraege = [f.einfach.ziel.itemText(n) for n in range(f.einfach.ziel.count())]
    assert eintraege[0].startswith("Mein ganzes Netz") and eintraege[1].startswith("VPN")


def test_boeses_geraet_kann_nichts_ausloesen(neues_fenster, tmp_path):
    """Ein Gerät im Netz bestimmt seinen Namen und seine Antworten selbst."""
    boese = "&lt;img src='http://x.invalid/a'&gt;&lt;a href='file:///c:/x'&gt;klick&lt;/a&gt;=cmd|calc!A1" + "A" * 5000
    datei = tmp_path / "boese.xml"
    datei.write_text(f"""<nmaprun><scaninfo/><host><status state="up"/><address addr="192.168.178.9" addrtype="ipv4"/>
<hostnames><hostname name="{boese}"/></hostnames><ports><port protocol="tcp" portid="80"><state state="open"/>
<service name="http" product="{boese}" version="{boese}" method="probed"/><script id="x" output="{boese}"/></port></ports>
</host></nmaprun>""", encoding="utf-8")
    f = neues_fenster()
    f.lade_ergebnis(str(datei))
    assert f._scan.geraete[0].ports[0].nummer == 80
    for feld in f.ergebnis.findChildren(QLabel):
        assert "<img" not in feld.text() or feld.textFormat() == Qt.TextFormat.PlainText
    assert not any("<img" in w.toolTip() for w in f.findChildren(QWidget))


@pytest.mark.parametrize("inhalt", ['<?xml version="1.0" encoding="quatsch"?><nmaprun/>', "<a>" * 50_000, "", "\x00"])
def test_boese_datei_stuerzt_nicht_ab(neues_fenster, tmp_path, inhalt):
    datei = tmp_path / "boese.xml"
    datei.write_text(inhalt, encoding="utf-8")
    f = neues_fenster()
    f.lade_ergebnis(str(datei))
    assert not f.hinweis.isHidden()


def test_frage_bis_zum_ergebnis(neues_fenster, warte, beispiele):
    f = neues_fenster()
    for i, profil in enumerate(daten.lade("profile")):
        f.einfach.knoepfe.button(i).click()
        assert profil["erwartung"] in f.einfach._satz.text()
    for i, profil in enumerate(daten.lade("profi_profile")):
        f.profi.profil.setCurrentIndex(i)
        f.profi._nimm_profil()
        assert all(profil[key] in f.profi._profil_text.text() for key in ("frage", "erklaerung", "erwartung"))
    f.einfach.knoepfe.button(3).click()
    lauf(f, warte)
    text = f.ergebnis.frage.text()
    frage = f.einfach._profil()["frage"]
    assert frage in text and "nginx" in text
    assert "Offene Türen: 4" in text and "Vielleicht offen: 1" in text
    for datei, erwartet in (("nichts.xml", "keine Einträge"), ("nur_geraete.xml", "nicht sagen"),
                            ("heimnetz.xml", "Offene Türen")):
        f.lade_ergebnis(str(beispiele / datei))
        text = f.ergebnis.frage.text()
        assert "unbekannt" in text and erwartet in text and frage not in text


def test_auswahl_bleibt_beim_wechsel(neues_fenster, beispiele, app):
    f = neues_fenster()
    f.lade_ergebnis(str(beispiele / "heimnetz.xml"))
    f.profi.ziel.setText("Beispiel")
    ziel = f.einfach.ziel.currentText()
    e = f.ergebnis
    e.suche.setText("FRITZ")
    e.haus.tueren[1].click()
    assert not app.activeModalWidget()
    e.gross.click()
    dialog = e.findChild(dialoge.Lesefenster)
    assert dialog.isVisible() and "443" in dialog.windowTitle()
    QTest.keyClick(dialog, Qt.Key.Key_Escape)
    assert not dialog.isVisible()
    for knopf in (f.umschalter, f.zu_einfach):
        knopf.click()
        app.processEvents()
        assert e.isVisible() and not f.los.isVisible()
        assert e._geraet.name == "fritz.box" and e._port.nummer == 443
        assert e.suche.text() == "FRITZ" and f.profi.ziel.text() == "Beispiel"
        assert f.einfach.ziel.currentText() == ziel
    assert e.haus.tueren[1].isChecked()
    e.suche.setText("kein Treffer")
    assert not e.details.isVisible()
    e.suche.clear()
    assert e.details.isVisible()


def test_lernen_mit_tastatur(neues_fenster, beispiele, app):
    f = neues_fenster()
    f.lade_ergebnis(str(beispiele / "heimnetz.xml"))
    e = f.ergebnis
    e.knopf_woerter.click()
    for knopf in [*e.begriffe, e.haus, e.haus.tueren[1]]:
        assert knopf.toolTip()
        knopf.setFocus(Qt.FocusReason.TabFocusReason)
        QTest.keyClick(knopf, Qt.Key.Key_Return)
        app.processEvents()
        assert not app.activeModalWidget()
        if knopf in e.begriffe:
            assert knopf.text() in e.hilfetext.text() and e.hilfetext.isVisible()
    assert "gefiltert" in details(f) and "Vermutung" in details(f)
    lexikon = Lexikon(f)
    lexikon.show()
    lexikon._filtere("IP-Adresse")
    QTest.keyClick(lexikon._liste, Qt.Key.Key_Return)
    assert not app.activeModalWidget()
    assert lexikon._titel.text() == "IP-Adresse"
    lexikon.gross.click()
    dialog = app.activeModalWidget()
    assert dialog.windowTitle() == "IP-Adresse"
    dialog.reject()
    lexikon.close()


def test_schrift_und_teiler(neues_fenster, beispiele, app):
    f = neues_fenster()
    f.lade_ergebnis(str(beispiele / "heimnetz.xml"))
    f.umschalter.click()
    e = f.ergebnis
    f.resize(1600, 1100)
    app.processEvents()
    assert e._teiler.orientation() == Qt.Orientation.Horizontal
    assert e.portteiler.handle(1).isVisible()
    vorher = e.ports.height()
    e.portteiler.moveSplitter(vorher + 40, 1)
    assert e.ports.height() > vorher
    f.resize(420, 300)
    app.processEvents()
    assert e._teiler.orientation() == Qt.Orientation.Vertical
    basis = e.frage.font().pointSizeF()
    for _ in range(4):
        f.plus.trigger()
    app.processEvents()
    assert e.frage.font().pointSizeF() == 2 * basis and not f.plus.isEnabled()
    assert (f.width(), f.height()) == (420, 300)
    f.minus.trigger()
    assert e.frage.font().pointSizeF() < 2 * basis


def test_portzustand_und_filter(neues_fenster, beispiele):
    f = neues_fenster()
    f.lade_ergebnis(str(beispiele / "heimnetz.xml"))
    e = f.ergebnis
    assert "offen" in e.haus.tueren[0].text() and "unklar" in e.haus.tueren[1].text()
    f.umschalter.click()
    e.zustandsfilter.setCurrentIndex(2)
    assert e.ports.model().rowCount() == 1 and e._port.nummer == 5353
    assert e.ports.model().index(0, 2).data() == "unklar"
    e.geraete.selectRow(2)
    assert not e.ports.model().rowCount() and e._port is None
    assert "Keine passende" in details(f) and not e.knopf_webseite.isVisible()
    f.zu_einfach.click()
    assert e._port and e.haus.isVisible()
    f.umschalter.click()
    assert not e.ports.model().rowCount()
    e.zustandsfilter.setCurrentIndex(1)
    assert e.ports.model().rowCount() == 2 and e._port


def test_rad_scrollt_seite_statt_option(neues_fenster, app):
    from PySide6.QtCore import QPoint
    from PySide6.QtGui import QWheelEvent

    f = neues_fenster()
    f.resize(470, 370)
    for profi in (False, True):
        f.umschalter.setChecked(profi)
        p = f.profi
        p.version.setChecked(True)
        app.processEvents()
        felder = [p.profil, p.art, p.ports, p.tempo, p.intensitaet] if profi else [f.einfach.ziel]
        for feld in felder:
            feld.setFocus()
            app.processEvents()
            wert = feld.value if feld is p.intensitaet else feld.currentIndex
            vorher = wert()
            balken = f._rollfeld.verticalScrollBar()
            assert balken.maximum() > 0
            for pixel in (0, -30):
                balken.setValue(0)
                pos = feld.rect().center()
                rad = QWheelEvent(pos, feld.mapToGlobal(pos), QPoint(0, pixel), QPoint(0, -120),
                                  Qt.MouseButton.NoButton, Qt.KeyboardModifier.NoModifier,
                                  Qt.ScrollPhase.ScrollUpdate if pixel else Qt.ScrollPhase.NoScrollPhase, False)
                app.sendEvent(feld, rad)
                assert wert() == vorher
                assert balken.value() > 0
    p.profil.setCurrentIndex(0)
    QTest.keyClick(p.profil, Qt.Key.Key_Down)
    assert p.profil.currentIndex() == 1


def test_lokale_diagnose_ohne_scan(neues_fenster, monkeypatch, warte):
    import threading
    from netzlupe import lokal

    f = neues_fenster(nmap=None)
    d = f.einfach.diagnose
    aufrufe = []

    def beispiel():
        aufrufe.append(threading.current_thread())
        return [lokal.Bindung("127.0.0.2", 8000, 5, "Lernspiel.exe"),
                lokal.Bindung("::1", 8000, 5, "Lernspiel.exe"),
                lokal.Bindung("0.0.0.0", 9000, 12, "Musik.exe"),
                lokal.Bindung("::", 9000, 12, "Musik.exe")]

    monkeypatch.setattr(lokal, "lies_bindungen", beispiel)
    monkeypatch.setattr(f.scanner, "starte", lambda *_: pytest.fail("Keine Netzwerkprüfung"))
    f.einfach.lokal.click()
    assert d.isVisible() and not f.los.isVisible() and f.einfach.auftrag() is None
    assert not aufrufe
    d.start.setEnabled(True)  # fiktive Windows-Tabelle auch auf anderen Systemen
    d.start.click()
    warte(lambda: d.start.isEnabled())
    assert len(aufrufe) == 1 and aufrufe[0] != threading.current_thread()
    assert d.liste.rowCount() == 4
    d.nur_lokal.click()
    assert d.liste.rowCount() == 2 and d.liste.item(1, 0).text() == "Lernspiel.exe"
    assert len(aufrufe) == 1 and not f.scanner.laeuft
    d._empfange(None)
    assert not d.liste.rowCount() and "nicht gelesen" in d.status.text()
    f.einfach.lokal.click()
    assert f.los.isVisible() and not f.los.isEnabled()


def test_kacheln_brechen_um(neues_fenster, app):
    f = neues_fenster()
    f.resize(420, 400)
    f.einfach.mehr.click()
    app.processEvents()
    knoepfe = f.einfach.knoepfe.buttons()
    assert all("\n" in k.text() for k in knoepfe)
    assert len({k.x() for k in knoepfe}) == 1
    f.resize(1800, 940)
    app.processEvents()
    assert len({k.x() for k in knoepfe}) == 3
    for knopf in knoepfe:
        knopf.click()
        assert not f.scanner.laeuft


def test_fiktive_windows_tabellen():
    import struct
    from netzlupe.lokal import _zeilen, Bindung

    for ipv6, adresse, port_offset, pid_offset in ((False, "127.0.0.1", 8, 20), (True, "::1", 20, 52)):
        zeile = bytearray(pid_offset + 4)
        zeile[port_offset - 1 if not ipv6 else 15] = 1
        if not ipv6:
            zeile[4] = 127
        struct.pack_into(">H", zeile, port_offset, 4242)
        struct.pack_into("<I", zeile, pid_offset, 123)
        assert list(_zeilen(struct.pack("<I", 1) + zeile, ipv6)) == [(adresse, 4242, 123)]
    assert Bindung("::ffff:127.0.0.1", 1, 1, "Beispiel").loopback


def test_domain_und_ip_in_der_einfachen_ansicht(neues_fenster, monkeypatch):
    f = neues_fenster()
    e, gestartet = f.einfach, []
    monkeypatch.setattr(f.scanner, "starte", lambda _, argumente: gestartet.append(argumente))
    monkeypatch.setattr(befehl, "baue", lambda auftrag, _: [*auftrag.argumente, *auftrag.ziele])
    for eingabe, ziel, fragt in (("beispiel.example", "beispiel.example", True), ("8.8.8.8", "8.8.8.8", True),
                                 ("https://Drucker.example:8443/status?seite=1#test", "drucker.example", True),
                                 ("https://192.168.178.42/einstellungen", "192.168.178.42", False),
                                 ("10.10.20.30", "10.10.20.30", False), ("2001:4860::1", "2001:4860::1", True)):
        e.ziel.setEditText(eingabe)
        auftrag = e.auftrag()
        assert auftrag.ziele == [ziel] and auftrag.erlaubnis_noetig is fragt and f.los.isEnabled(), eingabe
        assert ("-6" in auftrag.argumente) is (":" in ziel) and ziel in f.schritt3.text()
    assert not gestartet
    monkeypatch.setattr(f, "_frage_erlaubnis", lambda ziele: False)
    f.los.click()
    assert not gestartet
    monkeypatch.setattr(f, "_frage_erlaubnis", lambda ziele: True)
    f.los.click()
    assert gestartet[0][-1] == "2001:4860::1"


def test_kein_mehrdeutiges_ziel(neues_fenster):
    f = neues_fenster()
    for eingabe in ("https://name@drucker.example/", "https://[::1", "https://drucker.example:99999/", "https://-Pn/",
                    "https://a.example\\@b.example", "-Pn", "a.example b.example", "10.0.0.0/8", "quatsch", "224.0.0.1",
                    "0.0.0.0", "255.255.255.255", "https://drucker.example/ mit Leerzeichen", "file:///ordner", "a.example;calc"):
        f.einfach.ziel.setEditText(eingabe)
        assert not f.einfach.auftrag() and not f.los.isEnabled(), eingabe


def test_standard_ist_uebersichtlich(neues_fenster, beispiele):
    f = neues_fenster()
    kacheln = f.einfach.knoepfe.buttons()
    assert [k.isVisible() for k in kacheln] == [True] * 6 + [False] * (len(kacheln) - 6)
    f.einfach.mehr.click()
    assert all(k.isVisible() for k in kacheln)
    kacheln[-1].click()
    f.einfach.mehr.click()
    assert kacheln[-1].isVisible() and not kacheln[-2].isVisible()  # die gewählte Kachel bleibt zu sehen
    f.lade_ergebnis(str(beispiele / "heimnetz.xml"))
    assert not any(k.isVisible() for k in f.ergebnis.begriffe) and not f.tipp.isVisible()


def test_pc_adressen_und_selbsttest(neues_fenster, monkeypatch, warte):
    from ipaddress import ip_address
    from netzlupe import lokal
    from PySide6.QtNetwork import QAbstractSocket

    f = neues_fenster(nmap=None)
    d = f.einfach.diagnose
    monkeypatch.setattr(lokal, "aktive_adressen", lambda: [("Beispiel", ip_address("192.0.2.3")),
                                                          ("Test", ip_address("fe80::1"))])
    f.einfach.lokal.click()
    assert not d.test.server.isListening() and not d.netztext.isVisible()
    d.adressen.click()
    assert "192.0.2.3" in d.netztext.text() and "direkt verbundenen" in d.netztext.text()
    assert "Keine aktive" in lokal.adressbericht([])
    for _ in range(2):
        d.verbindung.click()
        assert d.test.server.serverAddress().toString() == "127.0.0.1"
        assert d.test.server.serverPort() > 0
        warte(lambda: d.verbindung.isEnabled(), 4)
        assert d.testtext.text().startswith("Ja.")
        assert not d.test.server.isListening() and not d.test.frist.isActive()
        assert d.test.client.state() == QAbstractSocket.SocketState.UnconnectedState
        assert not f.scanner.laeuft


def test_profi_uebernimmt_offene_tueren(neues_fenster, beispiele):
    f = neues_fenster()
    f.umschalter.setChecked(True)
    f.lade_ergebnis(str(beispiele / "heimnetz.xml"))
    g = next(g for g in f._scan.geraete if any(p.zustand == "open" and p.protokoll == "tcp" for p in g.ports))
    f._pruefe_genauer(g.ip)
    assert f.profi.ziel.text() == g.ip and f.profi.ports.currentData() == "eigene"
    assert f.profi.eigene_ports.text() == ",".join(str(p.nummer) for p in g.ports if p.zustand == "open" and p.protokoll == "tcp")
    assert f.los.isEnabled()


def test_vergleichen_und_bericht_im_fenster(neues_fenster, beispiele, tmp_path, monkeypatch):
    f = neues_fenster()
    assert not f.vergleichen.isEnabled()
    f.lade_ergebnis(str(beispiele / "heimnetz.xml"))
    monkeypatch.setattr(fenster.QFileDialog, "getOpenFileName", lambda *_: (str(beispiele / "nichts.xml"), ""))
    f.vergleichen.trigger()
    dialog = f.findChildren(dialoge.Lesefenster)[-1]
    assert any("nur im aktuellen Ergebnis" in q.text() for q in dialog.findChildren(QLabel))
    dialog.reject()
    monkeypatch.setattr(fenster.QFileDialog, "getOpenFileName", lambda *_: (str(beispiele / "defekt.xml"), ""))
    f.vergleichen.trigger()
    assert not f.hinweis.isHidden() and f._scan.geraete
    ziel = tmp_path / "bericht.html"
    monkeypatch.setattr(fenster.QFileDialog, "getSaveFileName", lambda *_: (str(ziel), ""))
    f.ergebnis.aktion_bericht.trigger()
    assert "192.168.178.1" in ziel.read_text(encoding="utf-8")


def test_lieblingsziele(neues_fenster):
    f = neues_fenster()
    e = f.einfach
    e.ziel.setEditText("uebung.example")
    assert e.stern.text() == "☆"
    e.stern.click()
    assert e.stern.text() == "★" and e.ziel.findText("★ uebung.example") > 0
    neu = neues_fenster().einfach  # bleibt nach einem Neustart
    neu.ziel.setCurrentIndex(neu.ziel.findText("★ uebung.example"))
    assert neu.auftrag().ziele == ["uebung.example"] and neu.auftrag().erlaubnis_noetig
    neu.stern.click()
    assert neu.stern.text() == "☆" and neu.ziel.findText("★ uebung.example") < 0 and not daten.lieblinge()
    neu.ziel.setEditText("-iL x")
    assert not neu.stern.isEnabled()
    for kaputt in ("kein json", "5", '{"a": 1}'):
        daten.einstellungen().setValue("lieblinge", kaputt)
        assert daten.lieblinge() == []


def test_restzeit(neues_fenster, warte):
    f = neues_fenster("lang")
    f.los.click()
    warte(lambda: f.balken.value() == 45)
    assert "45 %, noch unter einer Minute" in f._status.text()
    f._setze_rest(130)
    f._setze_fortschritt(50)
    assert "noch etwa 2 Min." in f._status.text()


def test_gemeldete_luecke_steht_oben(neues_fenster):
    f = neues_fenster()
    ports = [Port(445, "tcp", "open", "microsoft-ds")]
    geraete = [Geraet("192.168.178.5", ports=list(ports), skripte=["smb-vuln-x: \n  VULNERABLE:\n  Titel\n    State: VULNERABLE\n"]),
               Geraet("192.168.178.4", ports=list(ports), skripte=["smb-vuln-x: \n    State: NOT VULNERABLE\n"])]
    f._scan = Scan(geraete, True)
    f.ergebnis.zeige(f._scan, set())
    f._zeige_ergebnisseite()
    assert f.ergebnis._geraet.ip == "192.168.178.5" and "Mögliche Schwachstelle" in details(f)
    assert "kein Beweis" in details(f) and "Um Hilfe bitten: 1" in f.ergebnis.ampel.accessibleName()
    f.ergebnis.geraete.selectRow(1)
    assert "Mögliche Schwachstelle" not in details(f)
    f.grab()  # zeichnet auch die Grafik


def test_verlauf(neues_fenster, warte, beispiele):
    f = neues_fenster()
    lauf(f, warte)
    f.lade_ergebnis(str(beispiele / "nichts.xml"))  # geöffnete Dateien kommen nicht in den Verlauf
    eintrag, = verlauf.eintraege()
    assert eintrag["titel"] == "Wer ist im WLAN?" and "3 Geräte" in eintrag["fazit"]
    f.verlauf.trigger()
    dialog = f.findChildren(verlauf.Verlauf)[-1]
    assert dialog.knopf_vergleich.isEnabled()
    dialog.knopf_oeffnen.click()
    assert len(f._scan.geraete) == 3 and "Welche Geräte" in f.ergebnis.frage.text()
    f.verlauf.trigger()
    dialog = f.findChildren(verlauf.Verlauf)[-1]
    dialog.knopf_vergleich.click()
    assert any("keinen Unterschied" in q.text() for q in f.findChildren(dialoge.Lesefenster)[-1].findChildren(QLabel))
    dialog._loesche()
    assert not verlauf.eintraege() and not list(verlauf.ordner().glob("*.xml")) and dialog.leer.isVisibleTo(dialog)
    dialog.an.click()
    lauf(f, warte)
    assert not verlauf.eintraege()


def test_verlauf_grenzen(app, tmp_path):
    for nummer in range(verlauf.HOECHSTENS + 3):
        assert verlauf.merke(b"<x/>", f"Nr. {nummer}", "ziel", "fazit", "frage", 1, None)
    assert len(verlauf.eintraege()) == len(list(verlauf.ordner().glob("*.xml"))) == verlauf.HOECHSTENS
    assert verlauf.eintraege()[0]["titel"] == f"Nr. {verlauf.HOECHSTENS + 2}"
    fremd = tmp_path / "fremd.xml"
    fremd.write_text("wichtig")
    boese = {**verlauf.eintraege()[0], "datei": "../../fremd.xml"}
    (verlauf.ordner() / "liste.json").write_text(__import__("json").dumps([boese, 5, {}]), encoding="utf-8")
    assert verlauf.eintraege() == []
    verlauf.loesche("../../fremd.xml")
    assert fremd.exists()
    (verlauf.ordner() / "liste.json").write_text("kaputt")
    assert verlauf.eintraege() == []


def test_verlauf_ohne_schreibrecht(neues_fenster, warte):
    f = neues_fenster()
    daten.ordner().mkdir(parents=True, exist_ok=True)
    verlauf.ordner().write_text("hier liegt schon eine Datei")
    lauf(f, warte)
    assert len(f._scan.geraete) == 3 and "nicht im Verlauf" in f.hinweis.text.text()


def test_eigene_profile(neues_fenster, monkeypatch):
    f = neues_fenster()
    p = f.profi
    p.ziel.setText("192.168.178.5")
    p.ports.setCurrentIndex(p.ports.findData("eigene"))
    p.eigene_ports.setText("22,80")
    p.version.setChecked(True)
    p.extra.setText("-n")
    p._einzeln = ["http-title"]
    befehl_vorher = p.auftrag().argumente
    monkeypatch.setattr(profi.QInputDialog, "getText", lambda *_: ("  Mein Test ", True))
    p.knopf_merken.click()
    p.knopf_merken.click()  # gleicher Name ersetzt
    assert [x["titel"] for x in daten.eigene_profile()] == ["Mein Test"]
    neu = neues_fenster().profi  # bleibt nach einem Neustart
    neu.ziel.setText("192.168.178.5")
    assert neu.auftrag().argumente != befehl_vorher
    neu.profil.setCurrentIndex(neu.profil.findText("★ Mein Test"))
    neu._nimm_profil()
    assert neu.auftrag().argumente == befehl_vorher and not neu.knopf_vergessen.isHidden()
    neu.knopf_vergessen.click()
    assert not daten.eigene_profile() and neu.profil.findText("★ Mein Test") < 0 and neu.knopf_vergessen.isHidden()
    for kaputt in ("kein json", '{"a": 1}', '[5, {"titel": "x"}, {"titel": "x", "werte": {"tempo": "schnell"}}, {"titel": "x", "werte": {"einzeln": [1]}}]'):
        (daten.ordner() / "eigene_profile.json").write_text(kaputt)
        assert daten.eigene_profile() == []


def test_netzwerkkarte(neues_fenster, beispiele, app):
    f = neues_fenster()
    f.lade_ergebnis(str(beispiele / "heimnetz.xml"))
    f.ergebnis.knopf_karte.click()
    fenster_karte = f.findChildren(grafik.Grafikfenster)[-1]
    karte = fenster_karte.findChild(grafik.Netzkarte)
    assert fenster_karte.reiter.count() == 3
    app.processEvents()
    fenster_karte.grab()
    ziel = next(i for i, g in enumerate(f._scan.geraete) if g.name == "fritz.box")
    QTest.mouseClick(karte, Qt.MouseButton.LeftButton, pos=karte._orte()[ziel].toPoint())
    assert f.ergebnis._geraet.name == "fritz.box" and not fenster_karte.isVisible()
    for anzahl in (1, 8, 9, 48, 60):
        viele = grafik.Netzkarte([("✓", "x" * 80, "192.168.178.1", "#1b7f3b")] * anzahl, "Netz")
        viele.resize(viele.minimumSize())
        assert len(viele._orte()) == min(anzahl, 48) and all(viele.rect().contains(o.toPoint()) for o in viele._orte())
    f.lade_ergebnis(str(beispiele / "nichts.xml"))
    assert not f.ergebnis.knopf_karte.isVisible()


def test_ack_scan_zeigt_die_ausgabe(neues_fenster, warte):
    f = neues_fenster()
    f.umschalter.setChecked(True)
    f.profi.ziel.setText("192.168.178.5")
    f.profi.art.setCurrentIndex(f.profi.art.findData("-sA"))
    lauf(f, warte)
    assert f.reiter.currentIndex() == 1 and "unfiltered" in f.hinweis.text.text()


def test_befehl_in_der_einfachen_ansicht(neues_fenster, monkeypatch):
    f = neues_fenster()
    monkeypatch.setattr(befehl, "baue", lambda auftrag, _: [*auftrag.argumente, *auftrag.ziele])
    assert not f.befehl.isVisible()  # am Anfang bleibt es ruhig
    f.einfach.befehl.click()
    f.einfach.ziel.setEditText("192.168.178.5")
    f.einfach.knoepfe.button(1).click()
    assert f.befehl.isVisible() and "-F" in f.befehl.toPlainText() and "192.168.178.5" in f.befehl.toPlainText()
    for nummer, profil in enumerate(f.einfach._profile):  # jeder Teil jeder Prüfung ist erklärt
        f.einfach.knoepfe.button(nummer).click()
        auftrag = f.einfach.auftrag()
        teile = befehl.erklaere(auftrag.argumente, auftrag.ziele, daten.lade("optionen"))
        assert all(text and text != daten.lade("optionen").get("unbekannt") for _, text in teile), profil["id"]
    gezeigt = []
    monkeypatch.setattr(f, "_zeige_text", lambda titel, abschnitte: gezeigt.append(abschnitte))
    f.erklaeren.click()
    assert gezeigt
    f.einfach.lokal.click()
    assert not f.befehl.isVisible()
    f.einfach.lokal.click()
    assert f.befehl.isVisible() and neues_fenster().befehl.isVisible()  # bleibt nach einem Neustart
    f.einfach.befehl.click()
    assert not f.befehl.isVisible()


def test_grafik_haeufige_tueren(app):
    web, rechner = Port(80, "tcp", "open", "http"), Port(445, "tcp", "open", "microsoft-ds")
    geraete = [Geraet("10.0.0.1", ports=[web, rechner]), Geraet("10.0.0.2", ports=[web, Port(22, "tcp", "open|filtered")])]
    tueren = bewertung.haeufige_tueren(geraete)
    assert [(text.split(" ")[0], wert) for text, wert in tueren] == [("80/tcp", 2), ("445/tcp", 1)]
    balken = grafik.Balken(tueren)
    balken.grab()
    assert "80/tcp" in balken.accessibleName() and bewertung.haeufige_tueren([]) == []


def test_linie_im_verlauf(app):
    for titel, ziel, geraete, tueren in (("A", "x", 1, 3), ("A", "x", 1, 0), ("A", "y", 1, 9), ("B", "x", 5, None), ("A", "x", 1, 4)):
        assert verlauf.merke(b"<x/>", titel, ziel, "fazit", "frage", geraete, tueren)
    neueste = verlauf.eintraege()[0]
    assert [wert for _, wert in verlauf.zahlen(neueste)] == [3, 0, 4]  # andere Ziele und Prüfungen zählen nicht
    dialog = verlauf.Verlauf(False)
    dialog.show()
    assert dialog.linie.isVisible() and "Offene Türen" in dialog.linientext.text()
    dialog.liste.setCurrentRow(1)  # nur ein Ergebnis: keine Linie
    assert not dialog.linie.isVisible() and not dialog.linientext.isVisible()
    dialog.liste.setCurrentRow(0)
    dialog.grab()
    for werte in ([0, 0], list(range(30))):
        dialog.linie.zeige([("heute", w) for w in werte])
        dialog.linie.grab()
        assert all(dialog.linie.rect().contains(o.toPoint()) for o in dialog.linie._orte())
    dialog.close()


def test_ergebnis_zeigt_seinen_befehl_auch_in_profi(neues_fenster, warte, beispiele, monkeypatch):
    f = neues_fenster()
    lauf(f, warte)  # in der einfachen Ansicht scannen, dann umschalten
    f.umschalter.click()
    assert not f.profi.ziel.text() and f.befehl.isVisible()
    assert f.befehl.toPlainText() == "nmap -sV -O 192.168.178.0/24"
    gezeigt = []
    monkeypatch.setattr(f, "_zeige_text", lambda titel, abschnitte: gezeigt.append(abschnitte))
    f.erklaeren.click()
    assert [teil for teil, _ in gezeigt[0]] == ["-sV", "-O", "192.168.178.0/24"]
    f.reiter.setCurrentIndex(1)  # zur originalen Ausgabe gehört der Befehl, der wirklich lief
    assert str(FALSCH) in f.befehl.toPlainText()
    f._zeige_einrichten()  # neue Prüfung: das Formular ist noch leer
    assert not f.befehl.toPlainText() and not f.erklaeren.isEnabled()
    f.zurueck.click()
    assert "-sV" in f.befehl.toPlainText()
    f.lade_ergebnis(str(beispiele / "nur_geraete.xml"))
    assert f.befehl.toPlainText() == "nmap -sn 192.168.178.0/30"
    f.lade_ergebnis(str(beispiele / "nichts.xml"))  # in dieser Datei steht kein Befehl
    assert not f.befehl.toPlainText() and not f.erklaeren.isEnabled()


def test_befehl_aus_ergebnisdatei_zerlegen():
    zeile = r'"C:\\Program Files (x86)\\Nmap\\nmap.exe" -sV --script "(default) and not (dos)" -oX C:\\Temp\\scan.xml router 10.0.0.1'
    teile = befehl.zerlege(zeile)
    assert teile[0] == r"C:\Program Files (x86)\Nmap\nmap.exe" and "(default) and not (dos)" in teile
    assert befehl.trenne_ziele(teile[1:])[1] == ["router", "10.0.0.1"]
    assert befehl.trenne_ziele(["-p", "80", "10.0.0.1"]) == (["-p", "80"], ["10.0.0.1"])
    assert befehl.trenne_ziele(["-F"]) == (["-F"], []) and befehl.trenne_ziele([]) == ([], [])


def test_quiz(app):
    fragen = daten.lade("quiz")
    assert all(len(set(f["antworten"])) == 3 and f["frage"] and f["erklaerung"] for f in fragen)
    q = Quiz()
    q.show()
    for nummer in range(len(fragen)):  # einmal falsch, sonst richtig
        knopf = next(k for k in q.antworten if (k.text() == q.richtig) == (nummer > 0))
        knopf.click()
        assert not any(k.isEnabled() for k in q.antworten) and any(k.text() == f"✓  {q.richtig}" for k in q.antworten)
        assert ("Richtig!" in q._erklaerung.text()) == (nummer > 0)
        q.weiter.click()
    assert f"{len(fragen) - 1} von {len(fragen)}" in q._frage.text()
    q.weiter.click()
    assert q.punkte == 0 and q.antworten[0].isVisible()
    q.close()


def test_notizen(neues_fenster, beispiele, monkeypatch):
    f = neues_fenster()
    f.lade_ergebnis(str(beispiele / "heimnetz.xml"))
    e = f.ergebnis
    ip = e._geraet.ip
    assert e._notiz.isHidden()
    antwort = ["<b>Fernseher</b> im Keller", True]
    monkeypatch.setattr("netzlupe.ergebnisansicht.QInputDialog.getMultiLineText", lambda *_: tuple(antwort))
    e.knopf_notiz.click()
    assert e._notiz.isVisible() and "<b>Fernseher</b>" in e._notiz.text() and e._notiz.textFormat() == Qt.TextFormat.PlainText
    e.geraete.selectRow(1)
    assert e._notiz.isHidden()  # gehört nur zu dem einen Gerät
    e.geraete.selectRow(0)
    assert e._geraet.ip == ip and e._notiz.isVisible()
    antwort[1] = False  # Abbrechen ändert nichts
    antwort[0] = ""
    e.knopf_notiz.click()
    assert daten.notizen()
    antwort[1] = True  # leer löscht
    e.knopf_notiz.click()
    assert not daten.notizen() and e._notiz.isHidden()
    datei = daten.ordner() / "notizen.json"
    for kaputt in ("kein json", "[1]", '{"a": 1}'):
        datei.write_text(kaputt)
        assert daten.notizen() == {}
    datei.unlink()
    datei.mkdir()
    antwort[0] = "x"
    e.knopf_notiz.click()
    assert "nicht speichern" in e._notiz.text()


@pytest.mark.parametrize("art, erwartet", [("-sS", "22,80"), ("-sU", "53"), ("-sS -sU", "T:22,80,U:53")])
def test_genauer_pruefen_mit_tcp_und_udp(neues_fenster, art, erwartet):
    p = neues_fenster().profi
    p.art.setCurrentIndex(p.art.findData(art))
    p.pruefe_genauer("192.168.178.5", [Port(22, "tcp", "open"), Port(80, "tcp", "open"), Port(53, "udp", "open")])
    assert p.eigene_ports.text() == erwartet and p.auftrag().braucht_rechte
    assert p.auftrag().argumente[:len(art.split())] == art.split()


def test_eigener_befehl(neues_fenster, warte, monkeypatch):
    f = neues_fenster()
    f.umschalter.click()
    p = f.profi
    p.ziel.setText("192.168.178.5")
    p.eigen.click()
    assert p.eigener.isVisible() and not p.ziel.isVisible()
    assert p.eigener.text().startswith("nmap ") and p.eigener.text().endswith("192.168.178.5") and f.los.isEnabled()
    for text in ("nmap -sV", "nmap 192.168.178.5 | calc", "nmap 192.168.178.5; calc", "nmap 192.168.178.5 && calc", "calc -sV"):
        p.eigener.setText(text)  # nie läuft etwas anderes als Nmap
        erlaubt = p.auftrag()
        assert erlaubt is None or text.startswith("calc") and erlaubt.ziele == ["calc"], text
    gefragt = []
    monkeypatch.setattr(f, "_frage_erlaubnis", lambda ziele: gefragt.append(ziele))
    for text in ("nmap -sV 8.8.8.8", "nmap -iL ziele.txt", "nmap -iR 5", "nmap --exclude 10.0.0.1 example.com"):
        p.eigener.setText(text)
        f.los.click()
        assert gefragt.pop() and not f.scanner.laeuft
    monkeypatch.setattr(p, "_alle_skripte", {"http-dos": {"dos", "vuln"}, "http-title": {"default", "safe"}})
    for skript, riskant in (("vuln", True), ("http-*", True), ("all", True), ("http-title", False), ("safe", False)):
        p.eigener.setText(f"nmap --script {skript} 192.168.178.5")
        assert ("⚠" in p.hinweis.text()) == riskant, skript
        p.eigener.setText(f"nmap --script={skript} 192.168.178.5")
        assert ("⚠" in p.hinweis.text()) == riskant, skript
    p.eigener.setText("nmap -sV -p 80 192.168.178.5")
    QTest.keyClick(p.eigener, Qt.Key.Key_Return)
    assert f.scanner.laeuft
    warte(lambda: not f.scanner.laeuft and not f.halt.isVisible())
    assert f._scan.geraete and f._pruefart == t("eigener_titel")
    p.pruefe_genauer("192.168.178.5", [])
    assert not p.eigen.isChecked() and p.ziel.text() == "192.168.178.5"


def _tippe(f, text):
    if not f.umschalter.isChecked():
        f.umschalter.click()
    f.profi.eigen.setChecked(True)
    f.profi.eigener.setText(text)


def test_mehrere_befehle_nacheinander(neues_fenster, warte):
    f = neues_fenster()
    _tippe(f, "nmap -F 192.168.178.5; nmap -sV 192.168.178.6")
    assert len(f.befehl.toPlainText().splitlines()) == 2
    vorher = len(verlauf.eintraege())
    f.los.click()
    assert f._status.text().startswith("Befehl 1 von 2")
    warte(lambda: not f._beschaeftigt)
    assert verlauf.eintraege()[0]["ziele"] == "192.168.178.5 192.168.178.6"
    assert len(verlauf.eintraege()) == vorher + 1 and "gemeinsames Ergebnis" in f.hinweis.text.text()
    assert len(f.befehl.toPlainText().splitlines()) == 2  # beide Befehle gehören zum Ergebnis
    assert f.profi.isEnabled() and not f.halt.isVisible()


def test_fehler_beendet_die_reihe(neues_fenster, warte):
    f = neues_fenster("fehler", "kaputt")
    _tippe(f, "nmap 192.168.178.5; nmap 192.168.178.6")
    f.los.click()
    warte(lambda: not f._beschaeftigt)
    assert f._nummer == 0 and f.profi.isEnabled() and f.hinweis.isVisible()


def test_wiederholen(neues_fenster, warte, monkeypatch, beispiele):
    f = neues_fenster()
    _tippe(f, "nmap 192.168.178.0/24")
    f.profi.wiederholen.setCurrentIndex(f.profi.wiederholen.findData(5))
    f.los.click()
    warte(lambda: not f.scanner.laeuft and f._pause.isActive())
    assert 290_000 < f._pause.remainingTime() <= 300_000
    assert f.halt.isVisible() and "Runde 1" in f._status.text() and not f.profi.isEnabled() and not f.los.isVisible()
    anzahl = len(verlauf.eintraege())
    f._pause.start(0)  # Runde 2: alles gleich
    warte(lambda: f._runde == 3)
    assert f.hinweis.isHidden() and len(verlauf.eintraege()) == anzahl
    monkeypatch.setattr(befehl, "baue", lambda auftrag, xml: [FALSCH, "gut", xml, str(beispiele / "nur_geraete.xml")])
    f._pause.start(0)  # Runde 3: andere Geräte
    warte(lambda: f._runde == 4)
    assert "geändert" in f.hinweis.text.text() and len(verlauf.eintraege()) == anzahl + 1
    f.halt.click()
    assert not f._beschaeftigt and f.profi.isEnabled() and not f.halt.isVisible()
    f.los.click()
    warte(lambda: not f.scanner.laeuft and f._pause.isActive())
    f.close()
    assert not f._beschaeftigt  # nach dem Schließen startet nichts mehr


def test_zwei_fenster_scannen_gleichzeitig(neues_fenster, warte):
    f = neues_fenster("lang")
    _tippe(f, "nmap 192.168.178.5")
    f._oeffne_fenster()
    g = f._weitere[0]
    _tippe(g, "nmap 192.168.178.6")
    f.los.click()
    g.los.click()
    assert f.scanner.laeuft and g.scanner.laeuft and f.scanner.xml_datei != g.scanner.xml_datei
    f.halt.click()
    warte(lambda: not f.scanner.laeuft)
    assert g.scanner.laeuft
    g.close()
    assert not g.scanner.laeuft


def test_schalter_zeigt_die_ansicht(neues_fenster):
    f = neues_fenster()
    assert f.zu_einfach.isChecked() and not f.umschalter.isChecked()
    for _ in range(2):  # noch ein Klick auf das aktive Feld ändert nichts
        f.umschalter.click()
        assert f.umschalter.isChecked() and not f.zu_einfach.isChecked() and f.profi.isVisible()
    f.zu_einfach.click()
    assert f.zu_einfach.isChecked() and f.einfach.isVisible() and not f.profi.isVisible()


NETZ = """<nmaprun args="nmap x"><scaninfo type="connect" protocol="tcp" services="22,80"/>{}</nmaprun>"""
RECHNER = """<host><status state="up"/><address addr="10.0.0.{0}" addrtype="ipv4"/><ports><port protocol="tcp" portid="{1}">
<state state="open"/><service name="{2}" product="{3}" method="probed"/></port></ports>
<trace><hop ttl="1" ipaddr="10.0.0.254"/><hop ttl="3" ipaddr="10.0.0.{0}"/></trace></host>"""


def test_suche_dienste_und_weg(neues_fenster, tmp_path):
    datei = tmp_path / "netz.xml"
    datei.write_text(NETZ.format("".join(RECHNER.format(*r) for r in (
        (1, 22, "ssh", "OpenSSH"), (2, 80, "http", "Apache httpd"), (3, 80, "http", "nginx"), (4, 22, "ssh", "Dropbear")))), encoding="utf-8")
    f = neues_fenster()
    f.umschalter.click()
    f.lade_ergebnis(str(datei))
    e = f.ergebnis
    for wort, anzahl in (("apache", 1), ("ssh", 2), ("80/tcp", 2), ("10.0.0.4", 1), ("telnet", 0), ("", 4)):
        e.suche.setText(wort)
        assert e.geraete.model().rowCount() == anzahl, wort
    assert e._weg.isVisible() and "10.0.0.254 → unbekannt → 10.0.0." in e._weg.text()
    e._zeige_karte()
    fenster_karte = f.findChildren(grafik.Grafikfenster)[-1]
    liste = fenster_karte.findChild(grafik.Dienstliste)
    assert liste.topLevelItemCount() == 2 and "2×" in liste.topLevelItem(0).text(0)
    zeile = next(liste.topLevelItem(i).child(n) for i in range(2) for n in range(2) if "nginx" in liste.topLevelItem(i).child(n).text(0))
    liste.itemActivated.emit(zeile, 0)
    assert e._geraet.ip == "10.0.0.3" and not fenster_karte.isVisible()
    f.zu_einfach.click()
    assert not e._weg.isVisible()


def test_kopieren(neues_fenster, beispiele):
    f = neues_fenster()
    f.lade_ergebnis(str(beispiele / "heimnetz.xml"))
    e = f.ergebnis
    e._waehle_geraet(next(g for g in f._scan.geraete if g.name == "fritz.box"))
    ablage = fenster.QGuiApplication.clipboard()
    ablage.clear()

    def kopiere(name):
        e.kopiermenue.aboutToShow.emit()
        next(a for a in e.kopiermenue.actions() if a.text() == t("kopie")[name]).trigger()
        return ablage.text()

    assert kopiere("adresse") == "192.168.178.1"
    assert e.knopf_kopieren.text() == "Kopiert ✓"
    assert kopiere("tueren") == ",".join(str(p.nummer) for p in e._geraet.ports if p.zustand == "open")
    assert kopiere("tuer").startswith("Tür ") and t("abschnitte")["tun"] in ablage.text()
    text = kopiere("geraet")
    assert "fritz.box (192.168.178.1)" in text and "boese" not in text
    QTest.keyClick(e.geraete, Qt.Key.Key_C, Qt.KeyboardModifier.ControlModifier)
    assert "fritz.box\t192.168.178.1" in ablage.text()
    f.lade_ergebnis(str(beispiele / "nur_geraete.xml"))
    e.kopiermenue.aboutToShow.emit()
    assert [a.text() for a in e.kopiermenue.actions()] == [t("kopie")["adresse"], t("kopie")["geraet"]]


def _automatik(f, monkeypatch, beispiele, zweites="gut"):
    """Der erste Schritt findet Geräte mit Türen, der zweite liefert, was der Test vorgibt."""
    auftraege = []

    def baue(auftrag, xml):
        if auftrag not in auftraege:
            auftraege.append(auftrag)
        verhalten = "gut" if auftrag.automatik else zweites
        return [FALSCH, verhalten, xml, str(beispiele / "heimnetz.xml") if verhalten == "gut" else "kaputt"]

    monkeypatch.setattr(befehl, "baue", baue)
    f.umschalter.click()
    f.profi.profil.setCurrentIndex(f.profi.profil.findText("Automatisch: Übungsmaschine prüfen"))
    f.profi._nimm_profil()
    f.profi.ziel.setText("192.168.178.20")
    auftraege.clear()
    return auftraege


def test_automatik(neues_fenster, warte, monkeypatch, beispiele):
    f = neues_fenster()
    auftraege = _automatik(f, monkeypatch, beispiele)
    assert f.profi.automatik.isChecked() and len(f.befehl.toPlainText().splitlines()) == 1
    f.los.click()
    assert f._status.text().startswith("Befehl 1 von 2")
    warte(lambda: not f._beschaeftigt)
    erster, zweiter = [a for a in auftraege if a.ziele]
    assert erster.automatik and "-p-" in erster.argumente
    assert not zweiter.automatik and "-sV" in zweiter.argumente and "T:" in zweiter.argumente[zweiter.argumente.index("-p") + 1]
    assert len(verlauf.eintraege()) == 1 and verlauf.eintraege()[0]["ziele"] == "192.168.178.20"
    assert f.hinweis.isHidden() and f.ergebnis.isVisible() and len(f.befehl.toPlainText().splitlines()) == 2
    f.ergebnis.knopf_genauer.click()
    assert not f.profi.automatik.isChecked()


def test_automatik_behaelt_den_ersten_schritt(neues_fenster, warte, monkeypatch, beispiele):
    f = neues_fenster()
    _automatik(f, monkeypatch, beispiele, "fehler")
    f.los.click()
    warte(lambda: not f._beschaeftigt)
    assert f.hinweis.isVisible() and len(f._scan.geraete) == 3 and len(verlauf.eintraege()) == 1


def test_automatik_ohne_offene_tuer(neues_fenster, warte, monkeypatch, beispiele):
    f = neues_fenster()
    _automatik(f, monkeypatch, beispiele)
    monkeypatch.setattr(befehl, "folge", lambda auftrag, scan: None)
    f.los.click()
    warte(lambda: not f._beschaeftigt)
    assert f._reihe[0].automatik and len(f._reihe) == 1 and "ersten Schritt" in f.hinweis.text.text()


def test_linux_automatik_mit_connect(neues_fenster, wie_linux, warte, monkeypatch, beispiele):
    f = neues_fenster()
    auftraege = _automatik(f, monkeypatch, beispiele)
    f.los.click()
    assert not f.scanner.laeuft and "Connect" in f.hinweis.text.text()
    f.profi.art.setCurrentIndex(f.profi.art.findData("-sT"))
    auftraege.clear()
    f.los.click()
    warte(lambda: not f._beschaeftigt)
    assert not auftraege[-1].automatik and not any(a.braucht_rechte for a in auftraege) and len(f._reihe) == 2


def test_schrift_auf_dem_mac(neues_fenster, monkeypatch):
    f = neues_fenster()
    assert "font-size: 10.5pt" in f.styleSheet()
    monkeypatch.setattr(scanner, "MAC", True)
    f._faerbe()
    assert "font-size: 14pt" in f.styleSheet()


def test_dieser_pc_ohne_windows(app, monkeypatch):
    monkeypatch.setattr(lokal.sys, "platform", "linux")
    ansicht = next(k for k in vars(lokal).values() if isinstance(k, type) and issubclass(k, QWidget) and k.__module__ == lokal.__name__)()
    assert not ansicht.start.isEnabled() and ansicht.verbindung.isEnabled()
    assert ansicht.status.text() == daten.lade("lokal")["nur_windows"]

# SPDX-License-Identifier: GPL-3.0-only
"""Das Hauptfenster verbindet Ansichten, Scanner und Ergebnisse."""

import logging
import re
import shlex
import subprocess
from datetime import datetime, timedelta
from pathlib import Path

from PySide6.QtCore import QPoint, Qt, QTimer, QUrl
from PySide6.QtGui import QActionGroup, QDesktopServices, QGuiApplication
from PySide6.QtWidgets import (QApplication, QButtonGroup, QDialog, QFileDialog, QFrame, QGridLayout, QHBoxLayout, QMainWindow, QMenu,
                               QMessageBox, QPlainTextEdit, QProgressBar, QPushButton, QScrollArea, QTabWidget,
                               QVBoxLayout, QWidget)

from netzlupe import befehl, daten, scanner, verlauf
from netzlupe.bericht import als_html
from netzlupe.bewertung import fazit
from netzlupe.daten import t
from netzlupe.dialoge import Einfuehrung, Lesefenster, Lexikon, SchwachstellenSuche, textfeld
from netzlupe.einfach import EinfacheAnsicht
from netzlupe.ergebnis import ErgebnisFehler, Scan, lies_xml, verbinde
from netzlupe.ergebnisansicht import Details, ErgebnisAnsicht
from netzlupe.export import als_nachricht, schreibe_csv
from netzlupe.nachschlagen import Nachschlagewerk
from netzlupe.profi import ProfiAnsicht
from netzlupe.vergleich import vergleiche
from netzlupe.quiz import Quiz
from netzlupe.ziele import eigene_netze

FARBEN = {"system": Qt.ColorScheme.Unknown, "hell": Qt.ColorScheme.Light, "dunkel": Qt.ColorScheme.Dark}


def als_text(teile: list[str]) -> str:
    """Schreibt die Argumentliste so, wie man sie im Terminal tippen würde. Nur zum Anzeigen."""
    return subprocess.list2cmdline(teile) if scanner.WINDOWS else shlex.join(teile)


class Hinweis(QFrame):
    """Ruhiger Hinweis im Fenster statt eines Popups."""

    def __init__(self, nochmal, nach_oben):
        super().__init__()
        self._nach_oben = nach_oben  # damit der Hinweis auch im kleinen Fenster zu sehen ist
        self.setObjectName("hinweis")
        self.text = textfeld()
        self.text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self._nochmal = QPushButton(t("nochmal_pruefen"))
        self._nochmal.clicked.connect(nochmal)
        zu = QPushButton(t("schliessen"))
        zu.clicked.connect(self.hide)
        aufbau = QHBoxLayout(self)
        aufbau.addWidget(self.text, 1)
        aufbau.addWidget(self._nochmal)
        aufbau.addWidget(zu)
        self.hide()

    def zeige(self, schluessel: str, befehl_text: str = "") -> None:
        text = t("hinweise")[schluessel].replace("{log}", str(daten.ordner() / "netzlupe.log"))
        self.text.setText(text.replace("{befehl}", befehl_text))
        self._nochmal.setVisible(schluessel in ("nmap_fehlt", "npcap_fehlt"))
        self.show()
        self._nach_oben()


class Fenster(QMainWindow):
    def __init__(self):
        super().__init__()
        darf_schreiben = daten.starte_log()
        self._einstellungen = daten.einstellungen()
        self._nmap: str | None = None
        self._scan = Scan([], False)
        self._rest = ""  # geschätzte Restzeit für den laufenden Schritt
        self._lauf: list[str] = []  # der zuletzt gestartete Befehl, er gehört zur originalen Ausgabe
        self._reihe: list[befehl.Auftrag] = []  # Befehle, die nacheinander laufen
        self._gesamt = b""  # das gemeinsame XML der Reihe bis hierher, noch nicht im Verlauf
        self._vorher: Scan | None = None  # das Ergebnis der letzten Runde
        self._nummer = self._runde = self._minuten = 0  # Minuten bis zur nächsten Runde, 0: nur einmal
        self._vorher: dict[int, Scan] = {}  # Ergebnisse der letzten Runde
        self._aenderungen: list[str] = []
        self._pause = QTimer(self, singleShot=True)  # läuft vor dem nächsten Befehl und zwischen zwei Runden
        self._pause.timeout.connect(self._starte_scan)
        self._weitere: list[Fenster] = []
        self._xml = b""  # das aktuelle Ergebnis, so wie Nmap es geschrieben hat
        self.setWindowTitle(t("titel"))
        platz = self.screen().availableSize()
        self.resize(min(1120, int(platz.width() * 0.85)), min(760, int(platz.height() * 0.82)))
        self.zoom = 100
        self._stil = (Path(__file__).parent / "stil.qss").read_text(encoding="utf-8")

        self.hinweis = Hinweis(self.pruefe_umgebung, lambda: self._rollfeld.verticalScrollBar().setValue(0))
        self.einfach = EinfacheAnsicht()
        self.profi = ProfiAnsicht()
        self.ergebnis = ErgebnisAnsicht()
        self.scanner = scanner.Scanner(self)
        self.ausgabe = QPlainTextEdit(readOnly=True, maximumBlockCount=20_000)
        self.ausgabe.setObjectName("ausgabe")
        self.reiter = QTabWidget()
        self.reiter.hide()
        self.reiter.addTab(self.ergebnis, t("tabs")[0])
        self.reiter.addTab(self.ausgabe, t("tabs")[1])
        neu = QPushButton(t("neue_pruefung"))
        neu.clicked.connect(self._zeige_einrichten)
        self.reiter.currentChanged.connect(lambda _: self._zeige_befehl())
        self.reiter.setCornerWidget(neu)
        neu.setObjectName("ecke")
        self._ecke = neu

        self.tipp = textfeld(t("leer_text"))
        self.regel = textfeld(t("regel"))
        self.regel.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.schritt3 = textfeld(t("schritt3"), "schritt")

        # Nur die Mitte rollt. Kopfzeile, Befehl und Los bleiben auch im kleinen Fenster sichtbar
        mitte = QWidget()
        rollend = QVBoxLayout(mitte)
        rollend.setContentsMargins(0, 0, 0, 0)
        rollend.setSpacing(12)
        for feld in (self.hinweis, self.einfach, self.profi, self.tipp):
            rollend.addWidget(feld)
        rollend.addWidget(self.regel, 1)
        rollend.addWidget(self.reiter, 1)
        self._rollfeld = QScrollArea(widgetResizable=True)
        self._rollfeld.setObjectName("flaeche")
        self._rollfeld.setWidget(mitte)

        alles = QWidget()
        aufbau = self._rahmen = QVBoxLayout(alles)
        aufbau.setContentsMargins(24, 16, 24, 16)
        aufbau.setSpacing(10)
        aufbau.addLayout(self._kopfzeile())
        aufbau.addWidget(self._rollfeld, 1)
        aufbau.addWidget(self._befehlszeile())
        aufbau.addWidget(self.schritt3)
        aufbau.addLayout(self._startzeile())
        self.setCentralWidget(alles)
        self.setMinimumSize(360, 260)

        self.profi.fertig_getippt.connect(self.starte)
        for ansicht in (self.einfach, self.profi):
            ansicht.geaendert.connect(self._aktualisiere)
        self.ergebnis.bericht.connect(self._speichere_bericht)
        self.ergebnis.genauer.connect(self._pruefe_genauer)
        self.ergebnis.neu.connect(self._zeige_einrichten)
        self.ergebnis.schwachstellen.connect(self._suche_schwachstellen)
        self.ergebnis.speichern.connect(self._speichere_xml)
        self.ergebnis.csv.connect(self._speichere_csv)
        self.ergebnis.kopieren.connect(self._kopiere)
        self.ergebnis.webseite.connect(self._oeffne_webseite)
        self.scanner.ausgabe.connect(self.ausgabe.appendPlainText)
        self.scanner.schritt.connect(self._setze_schritt)
        self.scanner.rest.connect(self._setze_rest)
        self.scanner.fortschritt.connect(self._setze_fortschritt)
        self.scanner.beendet.connect(self._beendet)

        self._wechsle_ansicht(self.umschalter.isChecked())
        self._faerbe()
        self.pruefe_umgebung()
        if not darf_schreiben and self.hinweis.isHidden():
            self.hinweis.zeige("kein_schreibrecht")

    # ---- Aufbau ----

    def _kopfzeile(self) -> QGridLayout:
        # Zwei Felder nebeneinander, das aktive ist blau. So sieht man immer, wo man ist
        self.umschalter = QPushButton(t("profi"), checkable=True, toolTip=t("profi_tipp"))
        self.umschalter.setObjectName("rechts")
        self.zu_einfach = QPushButton(t("einfach"), checkable=True, toolTip=t("einfach_tipp"))
        self.zu_einfach.setObjectName("links")
        self._schalter = QWidget()
        nebeneinander = QHBoxLayout(self._schalter)
        nebeneinander.setContentsMargins(0, 0, 0, 0)
        nebeneinander.setSpacing(0)
        ansichten = QButtonGroup(self)  # genau eines ist immer aktiv
        for knopf in (self.zu_einfach, self.umschalter):
            knopf.setProperty("kopf", True)
            ansichten.addButton(knopf)
            nebeneinander.addWidget(knopf)
        (self.umschalter if self._einstellungen.value("ansicht") == "profi" else self.zu_einfach).setChecked(True)
        self.umschalter.toggled.connect(self._wechsle_ansicht)
        lexikon = QPushButton(t("lexikon"))
        lexikon.clicked.connect(lambda: Lexikon(self).exec())
        mehr, menue = QPushButton(t("mehr")), QMenu(self)
        mehr.setMenu(menue)
        self.oeffnen = menue.addAction(t("oeffnen"), self._oeffne)
        self.verlauf = menue.addAction(t("verlauf")["titel"], self._zeige_verlauf)
        self.vergleichen = menue.addAction(t("vergleich")["knopf"], self._waehle_vergleich)
        self.vergleichen.setEnabled(False)  # erst mit einem Ergebnis
        menue.addAction(t("zweites_fenster"), self._oeffne_fenster)
        menue.addAction(t("einfuehrung"), lambda: Einfuehrung(self).exec())
        menue.addAction(t("quiz")["titel"], lambda: Quiz(self).exec())
        menue.addAction(t("anleitung"), self._zeige_anleitung)
        menue.addAction(t("nachschlagen"), lambda: Nachschlagewerk(self).exec())
        menue.addAction(t("verstehen")["titel"], lambda: Lesefenster(self, t("verstehen")["titel"], t("verstehen")["abschnitte"]).open())
        menue.addSeparator()
        self.plus = menue.addAction(t("schrift_groesser"), "Ctrl++", lambda: self._zoom(25))
        self.minus = menue.addAction(t("schrift_kleiner"), "Ctrl+-", lambda: self._zoom(-25))
        farben, gruppe = menue.addMenu(t("darstellung")), QActionGroup(self)
        gewaehlt = self._einstellungen.value("darstellung", "system")
        for name, text in t("darstellungen").items():
            aktion = farben.addAction(text)
            aktion.setCheckable(True)
            aktion.setChecked(name == gewaehlt)
            aktion.triggered.connect(lambda _=False, n=name: self._setze_farben(n))
            gruppe.addAction(aktion)
        QGuiApplication.styleHints().setColorScheme(FARBEN.get(gewaehlt, FARBEN["system"]))
        # Kurz warten, bis Qt die neuen Farben kennt
        QGuiApplication.styleHints().colorSchemeChanged.connect(lambda _: QTimer.singleShot(0, self._faerbe))
        self._titel = textfeld(t("titel"), "titel")
        self._kopf = QGridLayout()
        self._knoepfe = [self._schalter, lexikon, mehr]
        for knopf in (lexikon, mehr):
            knopf.setProperty("kopf", True)
        return self._kopf

    def _zoom(self, delta):
        self.zoom = min(200, max(100, self.zoom + delta))
        self._faerbe()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if hasattr(self, "_kopf"):
            self._ordne()

    def _ordne(self):
        breite = self.width() - 70
        eng = breite < 480 * self.zoom / 100
        self._titel.setVisible(not eng)
        self._kopf.addWidget(self._titel, 0, 0)
        self._kopf.setColumnStretch(0, 0 if eng else 1)
        zwei_zeilen = breite < 300 * self.zoom / 100
        for i, knopf in enumerate(self._knoepfe):
            self._kopf.addWidget(knopf, i // 2 if zwei_zeilen else 0, (i % 2 if zwei_zeilen else i) + 1)
        # Bei wenig Höhe scrollt die Zusammenfassung mit dem Inhalt.
        kompakt = self.height() < 15 * self.schritt3.fontMetrics().height()
        if kompakt and self.schritt3.parentWidget() is self.centralWidget():
            self.einfach.netz.layout().addWidget(self.schritt3)
            self.schritt3.setVisible(not self.scanner.laeuft)
        elif not kompakt and self.schritt3.parentWidget() is self.einfach.netz:
            self._rahmen.insertWidget(self._rahmen.count() - 1, self.schritt3)
            self.schritt3.setVisible(not self.einfach.isHidden() and not self.einfach.lokal.isChecked()
                                     and not self.scanner.laeuft)
        self.einfach.ordne(breite)
        self.profi.ordne(breite)
        self.ergebnis.ordne(breite)
        self.befehl.setFixedHeight(self.befehl.fontMetrics().height() * 2 + 14)

    def _befehlszeile(self) -> QWidget:
        self.befehl = QPlainTextEdit(readOnly=True)
        self.befehl.setPlaceholderText(t("befehl_leer"))
        self.befehl.setObjectName("ausgabe")
        self.befehl.setAccessibleName(t("befehl"))
        self.erklaeren = QPushButton(t("befehl_erklaeren"))
        self.erklaeren.clicked.connect(self._erklaere_befehl)
        self._befehlsleiste = QWidget()
        zeile = QHBoxLayout(self._befehlsleiste)
        zeile.setContentsMargins(0, 0, 0, 0)
        zeile.addWidget(self.befehl, 1)
        zeile.addWidget(self.erklaeren)
        return self._befehlsleiste

    def _startzeile(self) -> QHBoxLayout:
        self.los = QPushButton(t("start"))
        self.los.setObjectName("wichtig")
        self.los.clicked.connect(self.starte)
        self.halt = QPushButton(t("stopp"))
        self.halt.clicked.connect(self._stoppe)
        self.balken = QProgressBar(textVisible=False)  # die Zahl steht gut lesbar daneben
        self.zurueck = QPushButton(t("zurueck"))
        self.zurueck.clicked.connect(lambda: self._zeige_ergebnisseite())
        self._status = textfeld()
        zeile = QHBoxLayout()
        for feld in (self.los, self.halt, self.balken):
            zeile.addWidget(feld)
        zeile.addWidget(self._status, 1)
        zeile.addWidget(self.zurueck)
        return zeile

    def _setze_farben(self, name: str) -> None:
        self._einstellungen.setValue("darstellung", name)
        QGuiApplication.styleHints().setColorScheme(FARBEN[name])

    def _faerbe(self) -> None:
        """Liest die Farben für hell oder dunkel neu ein."""
        self.setStyleSheet("")
        faktor = self.zoom / 100 * (4 / 3 if scanner.MAC else 1)  # ein Punkt ist auf dem Mac kleiner: 72 statt 96 je Zoll
        stil = re.sub(r"([0-9.]+)pt", lambda m: f"{float(m[1]) * faktor:g}pt", self._stil)
        self.setStyleSheet(stil)
        self.minus.setEnabled(self.zoom > 100)
        self.plus.setEnabled(self.zoom < 200)
        self._ordne()
        self.ergebnis.zeichne_neu()

    # ---- Ansichten ----

    def _ansicht(self) -> EinfacheAnsicht | ProfiAnsicht:
        return self.profi if self.umschalter.isChecked() else self.einfach

    def _wechsle_ansicht(self, profi: bool) -> None:
        self._einstellungen.setValue("ansicht", "profi" if profi else "einfach")
        if self.reiter.isHidden():
            self._zeige_einrichten()
        else:
            self._zeige_ergebnisseite()
        self.reiter.tabBar().setVisible(profi)
        self.ergebnis.setze_profi(profi)
        self._aktualisiere()

    def _zeige_einrichten(self) -> None:
        """Seite 1: Was und wie prüfen?"""
        for feld in (self.reiter, self.einfach, self.profi):  # erst alles weg, sonst wächst das Fenster
            feld.hide()
        self._ansicht().show()
        self._zeige_startzeile(True)
        self._aktualisiere()

    def _zeige_ergebnisseite(self, reiter: int = 0) -> None:
        """Seite 2: Die Ergebnisse bekommen den ganzen Platz."""
        for feld in (self.einfach, self.profi, self.tipp, self.regel):
            feld.hide()
        self._zeige_startzeile(False)
        self.reiter.show()
        self._befehlsleiste.setVisible(self.umschalter.isChecked())
        self.reiter.setCurrentIndex(reiter)
        self._zeige_befehl()

    def _zeige_startzeile(self, an: bool) -> None:
        laeuft = self._beschaeftigt
        self.los.setVisible(an and not laeuft)
        self.halt.setVisible(laeuft)
        self.balken.setVisible(self.scanner.laeuft)
        self._status.setVisible(laeuft)
        self.schritt3.setVisible(an and not laeuft and not self.umschalter.isChecked())
        self._ecke.setVisible(not laeuft and self.umschalter.isChecked())
        self.ergebnis.knopf_neu.setVisible(not self.umschalter.isChecked())
        self.zurueck.setVisible(an and not laeuft and bool(self._xml))

    def _pruefe_genauer(self, ip: str) -> None:
        """Stellt alles passend ein. Los drückt der Mensch."""
        self._beende_reihe()
        if self.umschalter.isChecked():
            self.profi.pruefe_genauer(ip, next((g.ports for g in self._scan.geraete if g.ip == ip), []))
        else:
            self.einfach.pruefe_genauer(ip)
        self._zeige_einrichten()

    def _aktualisiere(self) -> None:
        """Gibt den Start erst frei, wenn alles passt, und zeigt den genauen Befehl."""
        einfach = not self.umschalter.isChecked()
        lokal = einfach and self.einfach.lokal.isChecked()
        self._befehlsleiste.setVisible(not einfach or self.reiter.isHidden() and not lokal and self.einfach.befehl.isChecked())
        if self.reiter.isHidden():
            self.regel.setVisible(not lokal)
            self.los.setVisible(not lokal and not self._beschaeftigt)
            self.schritt3.setVisible(einfach and not lokal and not self._beschaeftigt)
        # Der Tipp für den Anfang verschwindet nach dem ersten Ergebnis
        self.tipp.setVisible(self.reiter.isHidden() and einfach and not lokal and not self._xml)
        auftrag = self._ansicht().auftrag()
        self.schritt3.setText(t("schritt3_bereit", ziel=auftrag.ziele[0], frage=self.einfach._profil()["kachel"])
                              if auftrag else t("schritt3_warten"))
        self.los.setEnabled(self._nmap is not None and not self._beschaeftigt and auftrag is not None)
        self._zeige_befehl()

    def _aktuelle_befehle(self) -> list[list[str]]:
        """Beim Einrichten die Befehle aus dem Formular, beim Ergebnis der Befehl, mit dem es entstanden ist."""
        if self.scanner.laeuft or not self.reiter.isHidden() and self.reiter.currentIndex() == 1 and self._lauf:
            return [self._lauf]
        if not self.reiter.isHidden():
            return [befehl.zerlege(zeile) for zeile in self._scan.befehl.splitlines()]
        return [[self._nmap or "nmap", *befehl.baue(a, self.scanner.xml_datei)] for a in self._auftraege()]

    def _auftraege(self) -> list[befehl.Auftrag]:
        if self.umschalter.isChecked():
            return self.profi.auftraege()
        auftrag = self.einfach.auftrag()
        return [auftrag] if auftrag else []

    def _zeige_befehl(self) -> None:
        befehle = self._aktuelle_befehle()
        self.befehl.setPlaceholderText(t("befehl_leer" if self.reiter.isHidden() else "befehl_fehlt"))
        self.befehl.setPlainText("\n".join(map(als_text, befehle)))
        self.erklaeren.setEnabled(bool(befehle))

    def _erklaere_befehl(self) -> None:
        texte = daten.lade("optionen")
        self._zeige_text(t("befehl_titel"), [teil for zeile in self._aktuelle_befehle()
                                            for teil in befehl.erklaere(*befehl.trenne_ziele(zeile[1:]), texte)])

    def _zeige_anleitung(self) -> None:
        """Baut die Anleitung aus denselben Texten, die auch als Tipps an den Feldern stehen."""
        def liste(paare):
            return "\n\n".join(f"• {name}: {text}" for name, text in paare)

        optionen, titel = daten.lade("optionen"), t("anleitung_titel")
        self._zeige_text(t("anleitung"), [
            (titel["schritte"], t("anleitung_schritte")),
            (titel["profile"], liste((p["titel"], p["erklaerung"]) for p in daten.lade("profi_profile"))),
            (titel["felder"], liste((t("anleitung_felder")[name], text) for name, text in t("profi_hilfe").items())),
            (titel["arten"], liste((art, optionen[art]) for art in t("profi_arten"))),
            (titel["skripte"], liste(t("skripte_arten").items())),
            (titel["weitere"], t("anleitung_weitere") + "\n\n" + liste(
                (beispiel, optionen[beispiel.split()[0]]) for beispiel in t("weitere_beispiele"))),
            (titel["last"], t("anleitung_last"))])

    def _zeige_text(self, titel: str, abschnitte: list[tuple[str, str]]) -> None:
        dialog, details = QDialog(self), Details()
        dialog.setWindowTitle(titel)
        dialog.resize(760, 540)
        details.zeige(titel, "", abschnitte)
        QVBoxLayout(dialog).addWidget(details)
        dialog.exec()

    def _befehl_text(self, auftrag: befehl.Auftrag, xml_datei: str) -> str:
        return als_text([self._nmap or "nmap", *befehl.baue(auftrag, xml_datei)])

    def zeige_einfuehrung_beim_ersten_mal(self) -> None:
        if not self._einstellungen.contains("einfuehrung_gesehen"):
            self._einstellungen.setValue("einfuehrung_gesehen", 1)
            Einfuehrung(self).exec()

    def pruefe_umgebung(self) -> None:
        """Schaut nach Nmap, Npcap und dem eigenen Netz. Sendet nichts."""
        self.hinweis.hide()
        self._nmap = scanner.finde_nmap()
        self.profi.setze_nmap(self._nmap)
        self.einfach.setze_ziele(eigene_netze(), self._scan.geraete)
        self._aktualisiere()
        if self._nmap is None:
            self.hinweis.zeige("nmap_fehlt")
        elif scanner.npcap_fehlt():
            self.hinweis.zeige("npcap_fehlt")

    # ---- Scannen ----

    @property
    def _beschaeftigt(self) -> bool:
        return self.scanner.laeuft or self._pause.isActive()

    def starte(self) -> None:
        """Prüft alles einmal für die ganze Reihe und beginnt mit dem ersten Befehl."""
        reihe = self._auftraege()
        if not reihe or self._nmap is None or self._beschaeftigt:
            return
        ohne_rechte = [a for a in reihe if a.braucht_rechte] if not scanner.darf_rohpakete() else []
        if ohne_rechte:
            if scanner.WINDOWS:
                self.hinweis.zeige("npcap_fehlt")
            else:
                self.hinweis.zeige("keine_adminrechte", "sudo " + self._befehl_text(ohne_rechte[0], "ergebnis.xml"))
            return
        fragen = [ziel for a in reihe if a.erlaubnis_noetig for ziel in self._ziele_von(a)]
        if fragen and not self._frage_erlaubnis(fragen):
            return
        if self.umschalter.isChecked():
            eigen = self.profi.eigen.isChecked()
            self._pruefart = t("eigener_titel") if eigen else self.profi.profil.currentText()
            self._prueffrage = t("eigener_frage") if eigen else t("profi_frage", profil=self._pruefart)
            self._minuten = self.profi.wiederholen.currentData()
        else:
            profil = self.einfach._profil()
            self._pruefart = profil["kachel"]
            self._prueffrage = f"{profil['frage']}  {profil['rueckblick']}"
            self._minuten = 0
        self._reihe, self._nummer, self._runde, self._vorher, self._aenderungen = reihe, 0, 1, None, []
        self._gesamt = b""
        self._geprueft = " ".join(dict.fromkeys(ziel for a in reihe for ziel in self._ziele_von(a)))
        self._starte_scan()

    @staticmethod
    def _ziele_von(auftrag: befehl.Auftrag) -> list[str]:
        return [*auftrag.ziele, *([t("ziele_aus_option")] if auftrag.ziele_aus_option else [])]

    def _starte_scan(self) -> None:
        """Startet den nächsten Befehl der Reihe."""
        self.hinweis.hide()
        self.ausgabe.clear()
        argumente = befehl.baue(self._reihe[self._nummer], self.scanner.xml_datei)
        self._lauf = [self._nmap, *argumente]
        self.scanner.starte(self._nmap, argumente)
        if self.scanner.laeuft:  # sonst hat _beendet den Fehler schon gezeigt
            self._setze_laeuft(True)

    def _stoppe(self) -> None:
        if self.scanner.laeuft:
            self.scanner.stoppe()
        else:
            self._beende_reihe()
            self.hinweis.zeige("wiederholen_aus")

    def _beende_reihe(self) -> None:
        if self._pause.isActive():
            self._pause.stop()
            self._sperre(False)
            self._zeige_startzeile(self.reiter.isHidden())

    def _oeffne_fenster(self) -> None:
        """Jedes Fenster hat sein eigenes Nmap. So laufen Prüfungen gleichzeitig."""
        neu = Fenster()
        neu.move(self.pos() + QPoint(40, 40))
        neu.show()
        self._weitere.append(neu)  # sonst räumt Python das Fenster gleich wieder weg

    def _frage_erlaubnis(self, ziele: list[str]) -> bool:
        frage = QMessageBox(self)
        frage.setWindowTitle(t("erlaubnis_titel"))
        frage.setTextFormat(Qt.TextFormat.PlainText)
        frage.setText(t("erlaubnis_text", ziele="\n".join(ziele[:10])))
        ja = frage.addButton(t("erlaubnis_ja"), QMessageBox.ButtonRole.AcceptRole)
        nein = frage.addButton(t("erlaubnis_nein"), QMessageBox.ButtonRole.RejectRole)
        frage.setDefaultButton(nein)
        frage.exec()
        return frage.clickedButton() is ja

    def _setze_laeuft(self, laeuft: bool) -> None:
        self._schritt = self._rest = ""
        self._setze_schritt("")
        self._sperre(laeuft)
        if laeuft and self.umschalter.isChecked():
            self._zeige_ergebnisseite(1)  # Profis sehen die Ausgabe live
        else:
            self._zeige_einrichten()

    def _sperre(self, an: bool) -> None:
        for feld in (self.einfach, self.profi, self._schalter, self.oeffnen, self.verlauf):
            feld.setEnabled(not an)
        self.vergleichen.setEnabled(not an and bool(self._xml))

    def _setze_schritt(self, nmap_name: str) -> None:
        """Bei jedem neuen Schritt bewegt sich der Balken nur, bis Nmap eine Prozentzahl nennt."""
        schritt = next((text for teil, text in t("schritte").items() if teil in nmap_name), t("schritt_start"))
        alle = max(len(self._reihe), 1 + any(a.automatik for a in self._reihe))  # der zweite Schritt steht anfangs noch nicht fest
        if alle > 1:
            schritt = t("stelle", nummer=self._nummer + 1, alle=alle) + schritt
        if schritt != self._schritt:
            self._schritt, self._rest = schritt, ""
            self.balken.setRange(0, 0)
            self._status.setText(t("laeuft", schritt=schritt))

    def _setze_rest(self, sekunden: int) -> None:
        if sekunden < 0:
            self._rest = ""
        elif sekunden < 60:
            self._rest = t("rest_kurz")
        else:
            self._rest = t("rest_minuten", minuten=round(sekunden / 60))

    def _setze_fortschritt(self, prozent: int) -> None:
        self.balken.setRange(0, 100)
        self.balken.setValue(prozent)
        self._status.setText(t("laeuft", schritt=t("schritt_prozent", schritt=self._schritt, prozent=prozent) + self._rest))

    def _beendet(self, zustand: str, meldung: str) -> None:
        self._setze_laeuft(False)
        self._aktualisiere()
        if zustand == "abgebrochen":
            self.hinweis.zeige("abgebrochen")
        elif zustand == "fehler":
            text = self._befehl_text(self._reihe[self._nummer], "ergebnis.xml")
            self.hinweis.zeige(scanner.fehler_schluessel(meldung), text)
            if self.umschalter.isChecked():
                self._zeige_ergebnisseite(1)  # die Meldung von Nmap steht in der Ausgabe
        elif not Path(self.scanner.xml_datei).exists():
            self.hinweis.zeige("nur_text")  # z. B. bei der Zusatzoption --version
            self._zeige_ergebnisseite(1)
        else:
            self._fuege_zusammen()
            if self.lade_ergebnis(self.scanner.xml_datei, self._prueffrage):
                self._werte_aus()
        if not self._beschaeftigt and self._vorher is None:
            self._merke()  # was vor einem Abbruch oder Fehler schon fertig war

    def _fuege_zusammen(self) -> None:
        """Mehrere Befehle ergeben am Ende ein gemeinsames Ergebnis."""
        datei = Path(self.scanner.xml_datei)
        try:
            if self._gesamt:
                datei.write_bytes(verbinde(self._gesamt, datei.read_bytes()))
        except (ErgebnisFehler, OSError) as fehler:  # eine kaputte Datei meldet gleich lade_ergebnis
            logging.error("Zusammenführen: %s", fehler)

    def _merke(self) -> None:
        if self._gesamt and not verlauf.merke(self._gesamt, self._pruefart, self._geprueft, fazit(self._scan), self._prueffrage,
                                              len(self._scan.geraete), self._offene_tueren()):
            self.hinweis.zeige("verlauf_fehler")
        self._gesamt = b""

    def _werte_aus(self) -> None:
        """Merkt sich das Ergebnis und macht mit dem nächsten Befehl oder der nächsten Runde weiter."""
        auftrag = self._reihe[self._nummer]
        self._gesamt = self._xml
        if auftrag.automatik:  # in jeder Runde neu, denn es können andere Türen offen sein
            weiter = befehl.folge(auftrag, self._scan)
            self._reihe = [auftrag, weiter] if weiter else [auftrag]
        self._nummer = (self._nummer + 1) % len(self._reihe)
        if self._nummer:
            self._warte(0, t("gleich_weiter"))
            return
        alt, self._vorher = self._vorher, self._scan
        neues = "\n".join(f"{titel}\n{text}" for titel, text in vergleiche(alt, self._scan)[:-1] if titel) if alt else ""
        if neues:
            self._aenderungen = [f"{datetime.now():%H:%M}\n{neues}", *self._aenderungen][:10]
            QApplication.alert(self)
        # Beim Wiederholen kommt nur in den Verlauf, was neu ist. Sonst wäre er bald voll
        if neues or not alt:
            self._merke()
        self._gesamt = b""
        if "-sA" in auftrag.argumente:  # ein ACK-Scan findet keine offenen Türen, seine Antwort steht nur in der Ausgabe
            self.hinweis.zeige("ack")
            self._zeige_ergebnisseite(1)
        if self._aenderungen:
            self.hinweis.zeige("neues", "\n\n".join(self._aenderungen))
        elif auftrag.automatik:
            self.hinweis.zeige("automatik_ende")
        elif len(self._reihe) > 1 and not self._reihe[0].automatik:
            self.hinweis.zeige("reihe_fertig")
        if self._minuten:
            zeit = datetime.now() + timedelta(minutes=self._minuten)
            self._warte(self._minuten, t("wartet", runde=self._runde, zeit=f"{zeit:%H:%M}"))
            self._runde += 1

    def _warte(self, minuten: int, text: str) -> None:
        self._pause.start(minuten * 60_000)
        self._sperre(True)
        self._status.setText(text)
        self._zeige_startzeile(False)

    # ---- Ergebnisse ----

    def _offene_tueren(self) -> int | None:
        if not self._scan.ports_geprueft:
            return None
        return sum(p.zustand == "open" for g in self._scan.geraete for p in g.ports)

    def lade_ergebnis(self, pfad: str, frage: str = "") -> bool:
        try:
            scan = lies_xml(pfad)
            self._xml = Path(pfad).read_bytes()
        except (ErgebnisFehler, OSError) as fehler:
            logging.error("XML nicht lesbar: %s", fehler)
            self.hinweis.zeige("xml_defekt")
            return False
        self._scan = scan
        self.vergleichen.setEnabled(True)
        netze = eigene_netze()
        self.einfach.setze_ziele(netze, scan.geraete)
        self.ergebnis.zeige(scan, {"127.0.0.1", *(n.ip for n in netze)}, frage)
        self._zeige_ergebnisseite()
        return True

    def _suche_schwachstellen(self, port, geraet) -> None:
        SchwachstellenSuche(port, geraet, self.umschalter.isChecked(), self).exec()

    def _oeffne_webseite(self, url: str) -> None:
        if not QDesktopServices.openUrl(QUrl(url, QUrl.ParsingMode.StrictMode)):
            self.hinweis.zeige("kein_browser", url)

    def _kopiere(self) -> None:
        QGuiApplication.clipboard().setText(als_nachricht(self._scan))
        self.hinweis.zeige("kopiert")

    def _oeffne(self) -> None:
        pfad, _ = QFileDialog.getOpenFileName(self, t("oeffnen"), "", t("dateiart_xml"))
        if pfad:
            self.hinweis.hide()
            self.lade_ergebnis(pfad)

    def _zeige_verlauf(self) -> None:
        dialog = verlauf.Verlauf(bool(self._xml), self)
        dialog.oeffnen.connect(self._oeffne_verlauf)
        dialog.vergleichen.connect(self._vergleiche)
        dialog.open()

    def _oeffne_verlauf(self, pfad: str, frage: str) -> None:
        self.hinweis.hide()
        self.lade_ergebnis(pfad, frage)

    def _waehle_vergleich(self) -> None:
        pfad, _ = QFileDialog.getOpenFileName(self, t("vergleich")["knopf"], "", t("dateiart_xml"))
        if pfad:
            self._vergleiche(pfad)

    def _vergleiche(self, pfad: str) -> None:
        try:
            alt = lies_xml(pfad)
        except ErgebnisFehler as fehler:
            logging.error("XML nicht lesbar: %s", fehler)
            self.hinweis.zeige("xml_defekt")
            return
        Lesefenster(self, t("vergleich")["titel"], vergleiche(alt, self._scan)).open()

    def _speichere_bericht(self) -> None:
        self._speichere("netzlupe-bericht.html", t("dateiart_html"),
                        lambda pfad: Path(pfad).write_text(als_html(self._scan, daten.notizen()), encoding="utf-8"))

    def _speichere_xml(self) -> None:
        self._speichere("netzlupe.xml", t("dateiart_xml"), lambda pfad: Path(pfad).write_bytes(self._xml))

    def _speichere_csv(self) -> None:
        self._speichere("netzlupe.csv", t("dateiart_csv"), lambda pfad: schreibe_csv(self._scan, pfad))

    def _speichere(self, name: str, art: str, schreibe) -> None:
        pfad, _ = QFileDialog.getSaveFileName(self, t("speichern"), name, art)
        if not pfad:
            return
        try:
            schreibe(pfad)
            self.hinweis.zeige("gespeichert")
        except OSError as fehler:
            logging.error("Speichern: %s", fehler)
            self.hinweis.zeige("speichern_fehler")

    def closeEvent(self, ereignis) -> None:
        self._pause.stop()
        self.scanner.beende_sofort()
        for dialog in self.findChildren(Lesefenster):
            dialog.reject()
        super().closeEvent(ereignis)

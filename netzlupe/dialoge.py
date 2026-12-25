# SPDX-License-Identifier: GPL-3.0-only
"""Kleine Fenster: Einführung, Lexikon, Skript-Auswahl und Schwachstellen-Suche."""

from textwrap import fill

from PySide6.QtCore import QCoreApplication, QEvent, Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (QToolTip, QWidget, QComboBox, QSpinBox, QDialog, QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem,
                               QPushButton, QScrollArea, QVBoxLayout)

from netzlupe.daten import lade, t
from netzlupe.ergebnis import Geraet, Port
from netzlupe.suche import begriffe, links


def textfeld(text: str = "", art: str = "") -> QLabel:
    """Ein Textfeld, das nur reinen Text zeigt. HTML aus Scans bleibt so wirkungslos."""
    feld = QLabel(text)
    feld.setTextFormat(Qt.TextFormat.PlainText)
    feld.setWordWrap(True)
    feld.setObjectName(art)  # für das Aussehen in stil.qss
    return feld


def tipp(text: str) -> str:
    """Bricht Hinweise um, sonst werden sie eine sehr lange Zeile."""
    return fill(text, 70, break_on_hyphens=False)


def _rolle_seite(feld, event):
    """Rad und Touchpad gehören der Seite, auch wenn ein Feld den Fokus hat."""
    parent = feld.parentWidget()
    while parent is not None:
        if isinstance(parent, QScrollArea):
            QCoreApplication.sendEvent(parent.viewport(), event.clone())
            event.accept()
            return
        parent = parent.parentWidget()
    event.ignore()


class Auswahl(QComboBox):
    def wheelEvent(self, event):
        if self.view().isVisible():
            super().wheelEvent(event)
        else:
            _rolle_seite(self, event)


class Zahl(QSpinBox):
    def wheelEvent(self, event):
        _rolle_seite(self, event)


class Einfuehrung(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle(t("einfuehrung"))
        self.setMinimumSize(460, 280)
        self._seiten = t("einfuehrung_seiten")
        self._nummer = 0
        self._titel = textfeld(art="ueberschrift")
        self._text = textfeld()
        self._stand = textfeld(art="leise")
        self._weiter = QPushButton()
        self._weiter.setObjectName("wichtig")
        self._weiter.setDefault(True)
        self._weiter.clicked.connect(self._naechste)
        weg = QPushButton(t("ueberspringen"))
        weg.setAutoDefault(False)
        weg.clicked.connect(self.reject)
        unten = QHBoxLayout()
        unten.addWidget(self._stand, 1)
        unten.addWidget(weg)
        unten.addWidget(self._weiter)
        aufbau = QVBoxLayout(self)
        aufbau.setContentsMargins(24, 24, 24, 24)
        aufbau.setSpacing(16)
        aufbau.addWidget(self._titel)
        aufbau.addWidget(self._text)
        aufbau.addStretch()
        aufbau.addLayout(unten)
        self._zeige()

    def _zeige(self) -> None:
        titel, text = self._seiten[self._nummer]
        letzte = self._nummer == len(self._seiten) - 1
        self._titel.setText(titel)
        self._text.setText(text)
        self._stand.setText(f"{self._nummer + 1} / {len(self._seiten)}")
        self._weiter.setText(t("fertig") if letzte else t("weiter"))

    def _naechste(self) -> None:
        if self._nummer == len(self._seiten) - 1:
            self.accept()
        else:
            self._nummer += 1
            self._zeige()


class Lernknopf(QPushButton):
    """Der kurze Hinweis ist auch ohne Maus erreichbar."""

    def __init__(self, titel, hinweis):
        super().__init__(titel)
        self.setToolTip(tipp(hinweis))
        self.setAccessibleDescription(hinweis)
        self.setAutoDefault(False)

    def focusInEvent(self, event):
        super().focusInEvent(event)
        if event.reason() != Qt.FocusReason.MouseFocusReason:
            QToolTip.showText(self.mapToGlobal(self.rect().bottomLeft()), self.toolTip(), self)

    def focusOutEvent(self, event):
        QToolTip.hideText()
        super().focusOutEvent(event)

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            self.click()
        else:
            super().keyPressEvent(event)


class Lesefenster(QDialog):
    def __init__(self, parent, titel, abschnitte):
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.setWindowTitle(titel)
        self.resize(min(820, parent.window().width()), min(680, parent.window().height()))
        self.inhalt = QWidget()
        seite = QVBoxLayout(self.inhalt)
        seite.setContentsMargins(22, 18, 22, 18)
        seite.addWidget(textfeld(titel, "titel"))
        for kopf, text in abschnitte:
            if kopf:
                seite.addSpacing(8)
                seite.addWidget(textfeld(kopf, "ueberschrift"))
            feld = textfeld(text, "lesetext")
            feld.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            seite.addWidget(feld)
        seite.addStretch()
        rollen = QScrollArea(widgetResizable=True)
        rollen.setWidget(self.inhalt)
        aufbau = QVBoxLayout(self)
        aufbau.addWidget(rollen)
        ende = Lernknopf(t("zurueck_esc"), t("zurueck_esc_tipp"))
        ende.clicked.connect(self.reject)
        aufbau.addWidget(ende)
        rollen.setFocus()


def wortfenster(parent, wort):
    teile = [(t("wort_bedeutung"), dict(lade("lexikon"))[wort])]
    if beispiel := lade("beispiele").get(wort):
        teile.append((t("wort_beispiel"), beispiel))
    Lesefenster(parent, wort, teile).open()


class Lexikon(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle(t("lexikon"))
        self.resize(620, 400)
        self._eintraege = dict(lade("lexikon"))
        suche = QLineEdit(placeholderText=t("lexikon_suche"), clearButtonEnabled=True)
        suche.textChanged.connect(self._filtere)
        self._liste = QListWidget()
        self._liste.addItems(self._eintraege)
        for i, text in enumerate(self._eintraege.values()):
            self._liste.item(i).setToolTip(tipp(text))
        self._liste.installEventFilter(self)
        self._liste.currentTextChanged.connect(self._zeige)
        self._titel = textfeld(art="ueberschrift")
        self._text = textfeld()
        links, rechts = QVBoxLayout(), QVBoxLayout()
        links.addWidget(suche)
        links.addWidget(self._liste)
        rechts.addWidget(self._titel)
        rechts.addWidget(self._text)
        rechts.addStretch()
        gross = self.gross = Lernknopf(t("gross"), t("gross_tipp"))
        gross.clicked.connect(lambda: wortfenster(self, self._liste.currentItem().text()))
        rechts.addWidget(gross)
        aufbau = QHBoxLayout(self)
        aufbau.setContentsMargins(20, 20, 20, 20)
        aufbau.setSpacing(20)
        aufbau.addLayout(links, 2)
        inhalt = QWidget()
        inhalt.setLayout(rechts)
        rollen = QScrollArea(widgetResizable=True)
        rollen.setWidget(inhalt)
        aufbau.addWidget(rollen, 3)
        self._liste.setCurrentRow(0)

    def eventFilter(self, objekt, event):
        if event.type() == QEvent.Type.KeyPress and event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            if objekt.currentItem() and not objekt.currentItem().isHidden():
                self._zeige(objekt.currentItem().text())
            return True
        return super().eventFilter(objekt, event)

    def _filtere(self, suchwort: str) -> None:
        erster = -1
        for zeile in range(self._liste.count()):
            eintrag = self._liste.item(zeile)
            eintrag.setHidden(suchwort.casefold() not in eintrag.text().casefold())
            if erster < 0 and not eintrag.isHidden():
                erster = zeile
        self._liste.setCurrentRow(erster)
        self.gross.setEnabled(erster >= 0)
        if erster < 0:
            self._zeige("")

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.layout().setDirection(QHBoxLayout.Direction.TopToBottom if self.width() < 30 * self.fontMetrics().height()
                                   else QHBoxLayout.Direction.LeftToRight)

    def _zeige(self, wort: str) -> None:
        self._titel.setText(wort)
        text = self._eintraege.get(wort, t("wort_fehlt"))
        if beispiel := lade("beispiele").get(wort):
            text += "\n\n" + beispiel
        self._text.setText(text)


class SkriptAuswahl(QDialog):
    """Alle NSE-Skripte von Nmap zum Ankreuzen, riskante mit Warnung."""

    def __init__(self, skripte: dict[str, set[str]], gewaehlt: list[str], parent=None):
        super().__init__(parent)
        self.setWindowTitle(t("skripte_titel"))
        self.resize(760, 520)
        self._skripte = skripte
        self.suche = QLineEdit(placeholderText=t("skripte_suche"), clearButtonEnabled=True)
        self.suche.textChanged.connect(self._filtere)
        self.art = Auswahl()
        self.art.addItem(t("skripte_arten_alle", anzahl=len(skripte)), "")
        for art in sorted(set().union(*skripte.values())):
            anzahl = sum(art in arten for arten in skripte.values())
            self.art.addItem(f"{art} ({anzahl}): {t('skripte_arten').get(art, '')}".rstrip(": "), art)
        self.art.currentIndexChanged.connect(self._filtere)
        self.liste = QListWidget()
        for name, arten in skripte.items():
            warnungen = [text for art, text in t("skripte_risiken").items() if art in arten]
            zeile = QListWidgetItem(name + (f"   ⚠ {', '.join(warnungen)}" if warnungen else ""), self.liste)
            zeile.setData(Qt.ItemDataRole.UserRole, name)
            zeile.setCheckState(Qt.CheckState.Checked if name in gewaehlt else Qt.CheckState.Unchecked)
        self._stand = textfeld()
        self.liste.itemChanged.connect(self._zaehle)
        unten = QHBoxLayout()
        unten.addWidget(self._stand, 1)
        for text, aktion in ((t("skripte_alle"), self._waehle_ohne_warnung),
                             (t("skripte_keine"), lambda: self.setze(set())), (t("skripte_ok"), self.accept)):
            knopf = QPushButton(text)
            knopf.setAutoDefault(False)
            knopf.clicked.connect(lambda _=False, a=aktion: a())
            unten.addWidget(knopf)
        knopf.setObjectName("wichtig")
        aufbau = QVBoxLayout(self)
        aufbau.setContentsMargins(20, 20, 20, 20)
        aufbau.setSpacing(12)
        aufbau.addWidget(textfeld(t("skripte_hilfe")))
        aufbau.addWidget(self.art)
        aufbau.addWidget(self.suche)
        aufbau.addWidget(self.liste)
        aufbau.addLayout(unten)
        self._zaehle()

    def _zeilen(self) -> list[QListWidgetItem]:
        return [self.liste.item(nummer) for nummer in range(self.liste.count())]

    def gewaehlt(self) -> list[str]:
        return [z.data(Qt.ItemDataRole.UserRole) for z in self._zeilen() if z.checkState() == Qt.CheckState.Checked]

    def setze(self, namen: set[str]) -> None:
        self.liste.blockSignals(True)  # erst am Ende einmal zählen
        for zeile in self._zeilen():
            an = zeile.data(Qt.ItemDataRole.UserRole) in namen
            zeile.setCheckState(Qt.CheckState.Checked if an else Qt.CheckState.Unchecked)
        self.liste.blockSignals(False)
        self.liste.viewport().update()
        self._zaehle()

    def _waehle_ohne_warnung(self) -> None:
        """Kreuzt zusätzlich an, was gerade zu sehen ist und keine Warnung hat."""
        sichtbar = {z.data(Qt.ItemDataRole.UserRole) for z in self._zeilen() if not z.isHidden()}
        self.setze(set(self.gewaehlt()) | {n for n in sichtbar if not self._skripte[n] & t("skripte_risiken").keys()})

    def _filtere(self) -> None:
        wort, art = self.suche.text().strip().lower(), self.art.currentData()
        for zeile in self._zeilen():
            passt = not art or art in self._skripte[zeile.data(Qt.ItemDataRole.UserRole)]
            zeile.setHidden(not passt or wort not in zeile.text().lower())

    def _zaehle(self) -> None:
        self._stand.setText(t("skripte_stand", anzahl=len(self.gewaehlt()), alle=self.liste.count()))


class SchwachstellenSuche(QDialog):
    """Zeigt erst, was gesucht wird. Ins Internet geht es nur per Klick, im Browser."""

    def __init__(self, port: Port, geraet: Geraet, profi: bool, parent=None):
        super().__init__(parent)
        self.setWindowTitle(t("schwachstellen"))
        self.resize(900, 640)
        programm, version = begriffe(port, geraet)
        links_seite = QVBoxLayout()
        links_seite.setSpacing(8)
        links_seite.addWidget(textfeld(t("suche_was", programm=programm, version=version)))
        for link in links(programm, version, profi):
            knopf = QPushButton(link.titel)
            knopf.setAutoDefault(False)
            knopf.clicked.connect(lambda _=False, url=link.url: self._oeffne(url))
            adresse = QLineEdit(link.url, readOnly=True)
            adresse.setCursorPosition(0)
            links_seite.addWidget(knopf)
            links_seite.addWidget(adresse)
        self._status = textfeld(t("suche_oeffnen"))
        links_seite.addWidget(self._status)
        links_seite.addStretch()
        hilfe = textfeld(t("suche_hilfe"), "hilfe")
        hilfe.setAlignment(Qt.AlignmentFlag.AlignTop)
        rollfeld = QScrollArea(widgetResizable=True)
        rollfeld.setWidget(hilfe)
        aufbau = QHBoxLayout(self)
        aufbau.setContentsMargins(20, 20, 20, 20)
        aufbau.setSpacing(20)
        aufbau.addLayout(links_seite, 1)
        aufbau.addWidget(rollfeld, 1)

    def _oeffne(self, url: str) -> None:
        geoeffnet = QDesktopServices.openUrl(QUrl(url, QUrl.ParsingMode.StrictMode))
        self._status.setText(t("suche_oeffnen") if geoeffnet else t("suche_kein_browser"))

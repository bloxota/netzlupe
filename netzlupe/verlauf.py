# SPDX-License-Identifier: GPL-3.0-only
"""Der Verlauf: merkt sich die letzten Ergebnisse im eigenen Ordner, nur auf diesem Computer."""

import json
import logging
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QCheckBox, QDialog, QHBoxLayout, QListWidget, QListWidgetItem, QPushButton, QVBoxLayout

from netzlupe import daten
from netzlupe.daten import t
from netzlupe.dialoge import textfeld, tipp
from netzlupe.grafik import Linie

HOECHSTENS = 30
FELDER = ("datei", "zeit", "titel", "ziele", "fazit", "frage", "geraete", "tueren")  # die Zahlen sind Text, "" heißt: nicht geprüft


def ordner() -> Path:
    return daten.ordner() / "verlauf"


def ist_an() -> bool:
    return daten.einstellungen().value("verlauf") != "aus"


def eintraege() -> list[dict[str, str]]:
    """Neueste zuerst. Kaputte oder fehlende Dateien werden übergangen."""
    try:
        liste = json.loads((ordner() / "liste.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(liste, list):
        return []
    return [e for e in liste if isinstance(e, dict) and all(isinstance(e.get(f), str) for f in FELDER)
            and Path(e["datei"]).name == e["datei"] and (ordner() / e["datei"]).is_file()]


def merke(xml: bytes, titel: str, ziele: str, fazit: str, frage: str,
          geraete: int, tueren: int | None) -> bool:
    """Speichert ein Ergebnis. False, wenn wir nicht schreiben dürfen."""
    if not ist_an():
        return True
    jetzt = datetime.now()
    neu = {"datei": f"{jetzt:%Y-%m-%d_%H%M%S_%f}.xml", "zeit": f"{jetzt:%d.%m.%Y, %H:%M}",
           "titel": titel, "ziele": ziele, "fazit": fazit, "frage": frage,
           "geraete": str(geraete), "tueren": "" if tueren is None else str(tueren)}
    try:
        ordner().mkdir(parents=True, exist_ok=True)
        (ordner() / neu["datei"]).write_bytes(xml)
        alle = [neu, *eintraege()]
        _schreibe(alle[:HOECHSTENS])
        for alt in alle[HOECHSTENS:]:
            (ordner() / alt["datei"]).unlink(missing_ok=True)
    except OSError as fehler:
        logging.error("Verlauf: %s", fehler)
        return False
    return True


def zahlen(eintrag: dict[str, str]) -> list[tuple[str, int]]:
    """Gleiche Prüfung, gleiches Ziel: Wie viele Türen oder Geräte waren es damals? Älteste zuerst."""
    was = "tueren" if eintrag["tueren"] else "geraete"
    return [(e["zeit"], int(e[was])) for e in reversed(eintraege())
            if (e["titel"], e["ziele"]) == (eintrag["titel"], eintrag["ziele"]) and e[was].isdecimal()]


def loesche(datei: str) -> None:
    try:
        _schreibe([e for e in eintraege() if e["datei"] != datei])
        (ordner() / Path(datei).name).unlink(missing_ok=True)
    except OSError as fehler:
        logging.error("Verlauf: %s", fehler)


def _schreibe(liste: list[dict[str, str]]) -> None:
    (ordner() / "liste.json").write_text(json.dumps(liste, ensure_ascii=False, indent=1), encoding="utf-8")


class Verlauf(QDialog):
    oeffnen = Signal(str, str)  # Datei und Frage
    vergleichen = Signal(str)

    def __init__(self, vergleich_moeglich: bool, parent=None):
        super().__init__(parent)
        texte = t("verlauf")
        self._vergleich_moeglich = vergleich_moeglich
        self.setWindowTitle(texte["titel"])
        self.resize(680, 580)
        self.liste = QListWidget()
        self.liste.setAccessibleName(texte["titel"])
        self.liste.itemDoubleClicked.connect(lambda _: self._oeffne())
        self.liste.currentRowChanged.connect(lambda _: self._schalte())
        self.linie, self.linientext = Linie(), textfeld()
        self.leer = textfeld(texte["leer"])
        self.knopf_oeffnen = QPushButton(texte["oeffnen"])
        self.knopf_oeffnen.clicked.connect(self._oeffne)
        self.knopf_vergleich = QPushButton(texte["vergleichen"])
        self.knopf_vergleich.setToolTip(tipp(texte["vergleichen_tipp"]))
        self.knopf_vergleich.clicked.connect(self._vergleiche)
        self.knopf_loeschen = QPushButton(texte["loeschen"])
        self.knopf_loeschen.clicked.connect(self._loesche)
        self.an = QCheckBox(texte["an"])
        self.an.setChecked(ist_an())
        self.an.toggled.connect(lambda an: daten.einstellungen().setValue("verlauf", "an" if an else "aus"))
        zeile = QHBoxLayout()
        for knopf in (self.knopf_oeffnen, self.knopf_vergleich, self.knopf_loeschen):
            zeile.addWidget(knopf)
        zeile.addStretch()
        aufbau = QVBoxLayout(self)
        aufbau.setContentsMargins(20, 20, 20, 20)
        for feld in (self.leer, self.liste, self.linientext, self.linie):
            aufbau.addWidget(feld)
        aufbau.addLayout(zeile)
        aufbau.addWidget(self.an)
        aufbau.addWidget(textfeld(texte["hinweis"]))
        self._fuelle()

    def _fuelle(self) -> None:
        self.liste.clear()
        for e in eintraege():
            eintrag = QListWidgetItem(f"{e['zeit']}  ·  {e['titel']}  ·  {e['ziele']}\n{e['fazit']}")
            eintrag.setData(Qt.ItemDataRole.UserRole, e)
            self.liste.addItem(eintrag)
        self.liste.setCurrentRow(0)
        self.leer.setVisible(self.liste.count() == 0)
        self._schalte()

    def _schalte(self) -> None:
        gewaehlt = self.liste.currentItem() is not None
        self.knopf_oeffnen.setEnabled(gewaehlt)
        self.knopf_loeschen.setEnabled(gewaehlt)
        self.knopf_vergleich.setEnabled(gewaehlt and self._vergleich_moeglich)
        self.linie.zeige(zahlen(self._eintrag()) if gewaehlt else [])
        self.linientext.setVisible(not self.linie.isHidden())
        if gewaehlt:
            self.linientext.setText(t("verlauf")["linie_tueren" if self._eintrag()["tueren"] else "linie_geraete"])

    def _eintrag(self) -> dict[str, str]:
        return self.liste.currentItem().data(Qt.ItemDataRole.UserRole)

    def _oeffne(self) -> None:
        self.accept()
        self.oeffnen.emit(str(ordner() / self._eintrag()["datei"]), self._eintrag()["frage"])

    def _vergleiche(self) -> None:
        self.accept()
        self.vergleichen.emit(str(ordner() / self._eintrag()["datei"]))

    def _loesche(self) -> None:
        loesche(self._eintrag()["datei"])
        self._fuelle()

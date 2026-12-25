# SPDX-License-Identifier: GPL-3.0-only
"""Das Nachschlagewerk: alle Nmap-Befehle nach Kategorien, einfach erklärt. Es startet nichts."""

import re

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QDialog, QHBoxLayout, QLineEdit, QPushButton, QSplitter, QTreeWidget, QTreeWidgetItem,
                               QVBoxLayout, QWidget)

from netzlupe.befehl import erklaere
from netzlupe.daten import lade, t
from netzlupe.ergebnisansicht import Details, ErgebnisAnsicht

EINTRAG = Qt.ItemDataRole.UserRole


def zerlege(beispiel: str) -> list[tuple[str, str]]:
    """Erklärt ein Beispiel Stück für Stück: Programm, Optionen und zuletzt das Ziel."""
    programm, *teile = beispiel.split()
    ziele = []
    while teile and re.match(r"\d+\.\d+\.\d+\.|fd00:|fritz\.box", teile[-1]) and not re.fullmatch(
            "--exclude|--dns-servers|-S|-D|-b|-sI", teile[-2] if len(teile) > 1 else ""):
        ziele.insert(0, teile.pop())
    optionen = lade("optionen")
    erklaert = erklaere(teile, ziele, optionen)
    return [(programm, optionen[programm]), *(erklaert if ziele else erklaert[:-1])]


class Nachschlagewerk(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle(t("nachschlagen"))
        self.resize(960, 620)
        self.suche = QLineEdit(placeholderText=t("nachschlagen_suche"), clearButtonEnabled=True)
        self.suche.textChanged.connect(self._filtere)
        self.alles = QPushButton(t("alles_auf"), checkable=True, autoDefault=False)
        self.alles.toggled.connect(self._klappe)
        self.baum = QTreeWidget(headerHidden=True)
        for kategorie in lade("befehle"):
            ast = QTreeWidgetItem(self.baum, [kategorie["titel"]])
            ast.setData(0, EINTRAG, {"name": kategorie["titel"], "text": kategorie["text"]})
            seltene = QTreeWidgetItem([t("fuer_profis")])
            seltene.setData(0, EINTRAG, {"name": t("fuer_profis"), "text": t("fuer_profis_text")})
            for eintrag in kategorie["befehle"]:
                text = eintrag.get("text") or lade("optionen")[eintrag["name"]]
                zeile = QTreeWidgetItem(seltene if "profi" in eintrag else ast, [eintrag["name"]])
                zeile.setData(0, EINTRAG, {**eintrag, "text": text})
            if seltene.childCount():
                ast.addChild(seltene)
        self.details = Details()
        self.baum.currentItemChanged.connect(self._zeige)
        links = QWidget()
        links_aufbau = QVBoxLayout(links)
        links_aufbau.setContentsMargins(0, 0, 6, 0)
        links_aufbau.addWidget(self.suche)
        links_aufbau.addWidget(self.alles)
        links_aufbau.addWidget(self.baum)
        teiler = QSplitter()
        teiler.addWidget(links)
        teiler.addWidget(self.details)
        teiler.setSizes([380, 580])
        teiler.setChildrenCollapsible(False)
        aufbau = QHBoxLayout(self)
        aufbau.setContentsMargins(20, 20, 20, 20)
        aufbau.addWidget(teiler)
        self.baum.topLevelItem(0).setExpanded(True)
        self.baum.setCurrentItem(self.baum.topLevelItem(0).child(0))

    def _zeige(self, zeile: QTreeWidgetItem | None) -> None:
        if zeile is None:
            return
        eintrag = zeile.data(0, EINTRAG)
        abschnitte = [("", eintrag["text"])]
        if beispiel := eintrag.get("beispiel"):
            teile = "\n\n".join(f"{teil}\n{text}" for teil, text in zerlege(beispiel))
            abschnitte += [(t("beispiel"), beispiel), (t("stueck"), teile)]
        self.details.zeige(eintrag["name"], "", [*abschnitte, *ErgebnisAnsicht._woerter(eintrag["text"])])

    def _filtere(self, suchwort: str) -> None:
        wort = suchwort.strip().lower()
        for nummer in range(self.baum.topLevelItemCount()):
            self._filtere_ast(self.baum.topLevelItem(nummer), wort)
        self.baum.topLevelItem(0).setExpanded(True)
        if self.alles.isChecked():
            self.baum.expandAll()

    def _klappe(self, auf: bool) -> None:
        self.alles.setText(t("alles_zu" if auf else "alles_auf"))
        if auf:
            self.baum.expandAll()
        else:
            self.baum.collapseAll()
        self.baum.scrollToItem(self.baum.topLevelItem(0))

    def _filtere_ast(self, ast: QTreeWidgetItem, wort: str) -> bool:
        """Sucht in Namen, Beispielen und Erklärungen, auch in den Unterkategorien."""
        kinder = [ast.child(nummer) for nummer in range(ast.childCount())]
        if kinder:
            passt = any([self._filtere_ast(kind, wort) for kind in kinder])  # die Liste prüft wirklich alle
            ast.setExpanded(bool(wort) and passt)
        else:
            passt = wort in " ".join(ast.data(0, EINTRAG).values()).lower()
        ast.setHidden(not passt)
        return passt

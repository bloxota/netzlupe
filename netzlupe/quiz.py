# SPDX-License-Identifier: GPL-3.0-only
"""Ein kleines Quiz zum Lernen. Die Fragen stehen in quiz.json."""

import random

from PySide6.QtWidgets import QDialog, QHBoxLayout, QPushButton, QVBoxLayout

from netzlupe.daten import lade, t
from netzlupe.dialoge import textfeld


class Quiz(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle(t("quiz")["titel"])
        self.setMinimumSize(520, 400)
        self._stand = textfeld()
        self._frage = textfeld(art="ueberschrift")
        self._erklaerung = textfeld(art="kontext")
        self.antworten = [QPushButton() for _ in range(3)]
        self.weiter = QPushButton()
        self.weiter.setObjectName("wichtig")
        self.weiter.clicked.connect(self._naechste)
        aufbau = QVBoxLayout(self)
        aufbau.setContentsMargins(24, 24, 24, 24)
        aufbau.setSpacing(12)
        aufbau.addWidget(self._stand)
        aufbau.addWidget(self._frage)
        for knopf in self.antworten:
            knopf.setObjectName("kachel")
            knopf.clicked.connect(lambda _=False, k=knopf: self._pruefe(k))
            aufbau.addWidget(knopf)
        aufbau.addWidget(self._erklaerung)
        aufbau.addStretch()
        unten = QHBoxLayout()
        unten.addStretch()
        unten.addWidget(self.weiter)
        aufbau.addLayout(unten)
        self._beginne()

    def _beginne(self) -> None:
        self._fragen = random.sample(lade("quiz"), len(lade("quiz")))
        self._nummer = self.punkte = 0
        self._zeige()

    def _zeige(self) -> None:
        frage = self._fragen[self._nummer]
        self._stand.setText(t("quiz")["stand"].format(nummer=self._nummer + 1, alle=len(self._fragen), punkte=self.punkte))
        self._frage.setText(frage["frage"])
        self.richtig = frage["antworten"][0]  # in der Datei steht die richtige Antwort immer vorn
        for knopf, text in zip(self.antworten, random.sample(frage["antworten"], 3)):
            knopf.setText(text)
            knopf.setEnabled(True)
            knopf.show()
        self._erklaerung.hide()
        self.weiter.hide()
        self.antworten[0].setFocus()

    def _pruefe(self, gewaehlt: QPushButton) -> None:
        stimmt = gewaehlt.text() == self.richtig
        self.punkte += stimmt
        for knopf in self.antworten:
            if knopf.text() == self.richtig:
                knopf.setText(f"✓  {self.richtig}")
            elif knopf is gewaehlt:
                knopf.setText(f"✗  {knopf.text()}")
            knopf.setEnabled(False)
        texte = t("quiz")
        self._erklaerung.setText(f"{texte['richtig' if stimmt else 'falsch']} {self._fragen[self._nummer]['erklaerung']}")
        self._erklaerung.show()
        self.weiter.setText(texte["weiter" if self._nummer < len(self._fragen) - 1 else "ergebnis"])
        self.weiter.show()
        self.weiter.setFocus()

    def _naechste(self) -> None:
        self._nummer += 1
        if self._nummer < len(self._fragen):
            self._zeige()
        elif self._nummer == len(self._fragen):
            self._stand.setText("")
            self._frage.setText(t("quiz")["ende"].format(punkte=self.punkte, alle=len(self._fragen)))
            self._erklaerung.setText(t("quiz")["lob"])
            for knopf in self.antworten:
                knopf.hide()
            self.weiter.setText(t("quiz")["nochmal"])
        else:
            self._beginne()

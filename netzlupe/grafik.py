# SPDX-License-Identifier: GPL-3.0-only
"""Kleine Grafiken für die Ergebnisse."""

from math import cos, pi, sin

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QColor, QPainter, QPainterPath, QPalette, QPen
from PySide6.QtWidgets import (QDialog, QScrollArea, QTabWidget, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget)

from netzlupe.daten import t
from netzlupe.dialoge import textfeld

KARTE_HOECHSTENS = 48  # mehr Geräte lassen sich nicht mehr lesen


class Ampel(QWidget):
    """Ein Balken: So viele Geräte gehören zu jeder Stufe. Symbol und Zahl stehen dabei, nicht nur die Farbe."""

    def __init__(self):
        super().__init__()
        self._teile: list[tuple[str, int, str]] = []  # Aufschrift, Anzahl, Farbe

    def zeige(self, teile: list[tuple[str, int, str]]) -> None:
        self._teile = [teil for teil in teile if teil[1]]
        self.setAccessibleName(", ".join(f"{text}: {anzahl}" for text, anzahl, _ in self._teile))
        self.setToolTip(self.accessibleName())
        self.setFixedHeight(self.fontMetrics().height() + 10)
        self.setVisible(bool(self._teile))
        self.update()

    def paintEvent(self, ereignis) -> None:
        stift = QPainter(self)
        stift.setRenderHint(QPainter.RenderHint.Antialiasing)
        rund = QPainterPath()
        rund.addRoundedRect(QRectF(self.rect()), 8, 8)
        stift.setClipPath(rund)
        gesamt, links = sum(anzahl for _, anzahl, _ in self._teile), 0.0
        for text, anzahl, farbe in self._teile:
            feld = QRectF(links, 0, self.width() * anzahl / gesamt, self.height())
            stift.fillRect(feld, QColor(farbe))
            stift.setPen(Qt.GlobalColor.white if QColor(farbe).lightness() < 128 else Qt.GlobalColor.black)
            lang = f"{text}: {anzahl}"
            passt = stift.fontMetrics().horizontalAdvance(lang) + 12 < feld.width()
            stift.drawText(feld, Qt.AlignmentFlag.AlignCenter, lang if passt else f"{text.split()[0]} {anzahl}")
            links += feld.width()


class Netzkarte(QWidget):
    """In der Mitte dein Netz, außen herum die Geräte. Ein Klick wählt ein Gerät aus."""
    gewaehlt = Signal(int)

    def __init__(self, geraete: list[tuple[str, str, str, str]], mitte: str):
        """Jedes Gerät: Symbol, Name, Adresse und Farbe."""
        super().__init__()
        self._geraete, self._mitte = geraete[:KARTE_HOECHSTENS], mitte
        ringe = len(self._ringe())
        self.setMinimumSize(320 + 330 * ringe, 200 + 230 * ringe)
        self.setMouseTracking(True)
        self.setAccessibleName(", ".join(f"{name} {ip}" for _, name, ip, _ in self._geraete))

    def _ringe(self) -> list[int]:
        """So viele Geräte passen auf jeden Ring: innen 8, dann 16, dann 24."""
        ringe, uebrig = [], len(self._geraete)
        while uebrig > 0:
            ringe.append(min(uebrig, 8 * (len(ringe) + 1)))
            uebrig -= ringe[-1]
        return ringe

    def _orte(self) -> list[QPointF]:
        mitte, ringe, orte = QPointF(self.rect().center()), self._ringe(), []
        for nummer, anzahl in enumerate(ringe, 1):
            breite = (self.width() / 2 - 90) * nummer / len(ringe)
            hoehe = (self.height() / 2 - 55) * nummer / len(ringe)
            for i in range(anzahl):
                winkel = 2 * pi * (i + 0.5 * (nummer % 2)) / anzahl - pi / 2
                orte.append(mitte + QPointF(breite * cos(winkel), hoehe * sin(winkel)))
        return orte

    def _treffer(self, punkt: QPointF) -> int:
        for nummer, ort in enumerate(self._orte()):
            if QRectF(ort.x() - 75, ort.y() - 22, 150, 70).contains(punkt):
                return nummer
        return -1

    def mouseMoveEvent(self, ereignis) -> None:
        nummer = self._treffer(ereignis.position())
        self.setCursor(Qt.CursorShape.PointingHandCursor if nummer >= 0 else Qt.CursorShape.ArrowCursor)

    def mouseReleaseEvent(self, ereignis) -> None:
        if (nummer := self._treffer(ereignis.position())) >= 0:
            self.gewaehlt.emit(nummer)

    def paintEvent(self, ereignis) -> None:
        stift = QPainter(self)
        stift.setRenderHint(QPainter.RenderHint.Antialiasing)
        farben, mitte, orte = self.palette(), QPointF(self.rect().center()), self._orte()
        stift.setPen(QPen(farben.placeholderText().color(), 1.5))
        for ort in orte:
            stift.drawLine(mitte, ort)
        self._kreis(stift, mitte, 44, _blau(self), self._mitte)
        zeile = stift.fontMetrics().height()
        for ort, (symbol, name, ip, farbe) in zip(orte, self._geraete):
            self._kreis(stift, ort, 19, QColor(farbe), symbol)
            kurz = stift.fontMetrics().elidedText(name, Qt.TextElideMode.ElideRight, 146)
            breite = max(stift.fontMetrics().horizontalAdvance(text) for text in (kurz, ip)) + 6
            schild = QRectF(ort.x() - breite / 2, ort.y() + 21, breite, 2 * zeile + 2)
            stift.fillRect(schild, farben.window())  # sonst läuft die Linie durch den Text
            stift.setPen(farben.windowText().color())
            stift.drawText(schild, Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignTop, f"{kurz}\n{ip}")

    @staticmethod
    def _kreis(stift: QPainter, ort: QPointF, radius: int, farbe: QColor, text: str) -> None:
        stift.setPen(Qt.PenStyle.NoPen)
        stift.setBrush(farbe)
        stift.drawEllipse(ort, radius, radius)
        stift.setPen(Qt.GlobalColor.white if farbe.lightness() < 150 else Qt.GlobalColor.black)
        stift.drawText(QRectF(ort.x() - radius, ort.y() - radius, 2 * radius, 2 * radius),
                       Qt.AlignmentFlag.AlignCenter | Qt.TextFlag.TextWordWrap, text)


class Balken(QWidget):
    """Waagerechte Balken: je länger, desto mehr. Die Zahl steht immer dahinter."""

    def __init__(self, zeilen: list[tuple[str, int]]):
        super().__init__()
        self._zeilen = zeilen
        self._hoehe = self.fontMetrics().height() + 18
        self.setMinimumSize(320, self._hoehe * len(zeilen) + 10)
        self.setAccessibleName(", ".join(f"{text}: {wert}" for text, wert in zeilen))

    def paintEvent(self, ereignis) -> None:
        stift = QPainter(self)
        stift.setRenderHint(QPainter.RenderHint.Antialiasing)
        mass, rand = stift.fontMetrics(), 50  # rechts bleibt Platz für die Zahl
        links = min(max(mass.horizontalAdvance(text) for text, _ in self._zeilen) + 14, self.width() // 2)
        groesster = max(wert for _, wert in self._zeilen)
        for nummer, (text, wert) in enumerate(self._zeilen):
            oben = 5 + nummer * self._hoehe
            balken = QRectF(links, oben + 5, (self.width() - links - rand) * wert / groesster, self._hoehe - 10)
            stift.setPen(Qt.PenStyle.NoPen)
            stift.setBrush(_blau(self))
            stift.drawRoundedRect(balken, 4, 4)
            stift.setPen(self.palette().windowText().color())
            mitte = Qt.AlignmentFlag.AlignVCenter
            stift.drawText(QRectF(0, oben, links - 10, self._hoehe), mitte, mass.elidedText(text, Qt.TextElideMode.ElideRight, links - 10))
            stift.drawText(QRectF(balken.right() + 8, oben, rand, self._hoehe), mitte, str(wert))


class Linie(QWidget):
    """Eine Linie von früher (links) nach heute (rechts). Die Skala beginnt immer bei 0."""

    def __init__(self):
        super().__init__()
        self._punkte: list[tuple[str, int]] = []  # Zeit und Zahl
        self.setFixedHeight(130)

    def zeige(self, punkte: list[tuple[str, int]]) -> None:
        self._punkte = punkte
        self.setAccessibleName(", ".join(f"{zeit}: {wert}" for zeit, wert in punkte))
        self.setVisible(len(punkte) > 1)  # ein einzelner Punkt zeigt noch keinen Verlauf
        self.update()

    def _orte(self) -> list[QPointF]:
        groesster = max(1, *(wert for _, wert in self._punkte))
        schritt = (self.width() - 60) / (len(self._punkte) - 1)
        unten, platz = self.height() - 28, self.height() - 56
        return [QPointF(30 + i * schritt, unten - platz * wert / groesster) for i, (_, wert) in enumerate(self._punkte)]

    def paintEvent(self, ereignis) -> None:
        stift, orte = QPainter(self), self._orte()
        stift.setRenderHint(QPainter.RenderHint.Antialiasing)
        unten = self.height() - 28
        stift.setPen(QPen(self.palette().mid().color(), 1))
        stift.drawLine(30, unten, self.width() - 30, unten)
        stift.setPen(QPen(_blau(self), 2))
        stift.drawPolyline(orte)
        stift.setBrush(_blau(self))
        for ort in orte:
            stift.drawEllipse(ort, 4, 4)
        stift.setPen(self.palette().windowText().color())
        for i, (ort, (_, wert)) in enumerate(zip(orte, self._punkte)):
            if len(orte) <= 12 or i in (0, len(orte) - 1):  # sonst kleben die Zahlen aneinander
                stift.drawText(QRectF(ort.x() - 25, ort.y() - 26, 50, 20), Qt.AlignmentFlag.AlignCenter, str(wert))
        zeile = QRectF(8, unten + 4, self.width() - 16, 24)
        stift.drawText(zeile, Qt.AlignmentFlag.AlignLeft, self._punkte[0][0])
        stift.drawText(zeile, Qt.AlignmentFlag.AlignRight, self._punkte[-1][0])


def _blau(feld: QWidget) -> QColor:
    """Die Farbe der App. Ohne „Active“ wäre sie grau, sobald ein anderes Fenster vorn ist."""
    return feld.palette().color(QPalette.ColorGroup.Active, QPalette.ColorRole.Highlight)


class Dienstliste(QTreeWidget):
    """Alle Dienste und darunter die Geräte, die sie anbieten. Der häufigste steht oben."""
    gewaehlt = Signal(int)

    def __init__(self, dienste: dict[str, list[tuple[int, str]]]):
        super().__init__(headerHidden=True)
        for dienst, geraete in sorted(dienste.items(), key=lambda d: (-len(d[1]), d[0].lower())):
            ast = QTreeWidgetItem(self, [t("dienste_zeile", dienst=dienst, anzahl=len(geraete))])
            for nummer, text in geraete:
                QTreeWidgetItem(ast, [text]).setData(0, Qt.ItemDataRole.UserRole, nummer)
        self.expandAll()
        self.itemActivated.connect(self._melde)

    def _melde(self, zeile: QTreeWidgetItem) -> None:
        if (nummer := zeile.data(0, Qt.ItemDataRole.UserRole)) is not None:
            self.gewaehlt.emit(nummer)


class Grafikfenster(QDialog):
    """Ein Reiter je Grafik, darüber jeweils ein kurzer Satz."""

    def __init__(self, titel: str, seiten: list[tuple[str, str, QWidget]], parent=None):
        super().__init__(parent)
        self.setWindowTitle(titel)
        self.resize(min(900, parent.window().width()), min(680, parent.window().height()))
        self.reiter = QTabWidget()
        for name, text, grafik in seiten:
            rollen = QScrollArea(widgetResizable=True)
            rollen.setObjectName("flaeche")
            rollen.setWidget(grafik)
            seite = QWidget()
            aufbau = QVBoxLayout(seite)
            aufbau.addWidget(textfeld(text))
            aufbau.addWidget(rollen, 1)
            self.reiter.addTab(seite, name)
            if isinstance(grafik, (Netzkarte, Dienstliste)):
                grafik.gewaehlt.connect(lambda _: self.accept())
        QVBoxLayout(self).addWidget(self.reiter)

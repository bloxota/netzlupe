# SPDX-License-Identifier: GPL-3.0-only
"""Die Ergebnisseite: links die Geräte, rechts alles zum gewählten Gerät."""

import ipaddress
import re

from PySide6.QtCore import QPoint, QSortFilterProxyModel, QTimer, Qt, Signal
from PySide6.QtGui import QColor, QGuiApplication, QKeySequence, QPainter, QPalette, QStandardItem, QStandardItemModel
from PySide6.QtWidgets import (QAbstractItemView, QGridLayout, QHBoxLayout, QHeaderView, QInputDialog, QLineEdit, QMenu, QPushButton,
                               QScrollArea, QToolTip, QSplitter, QTableView, QVBoxLayout, QWidget)

from netzlupe.bewertung import STUFEN, dienst_info, fazit, gemeldete_luecken, grund_geraet, haeufige_tueren, naechster_schritt, stufe_geraet
from netzlupe.daten import lade, merke_notiz, notizen, t
from netzlupe.dialoge import Auswahl, Lernknopf, Lesefenster, textfeld, tipp
from netzlupe.ergebnis import Geraet, Port, Scan
from netzlupe.export import als_nachricht
from netzlupe.grafik import KARTE_HOECHSTENS, Ampel, Balken, Dienstliste, Grafikfenster, Netzkarte
from netzlupe.suche import webadresse

TUEREN = 6  # so viele passen in das gezeichnete Haus, sonst kommt die Tabelle
SORTIERUNG = Qt.ItemDataRole.UserRole
# Farbe ist nur eine Zugabe, Symbol und Text stehen immer dabei
FARBEN_HELL = {"normal": "#1b7f3b", "anschauen": "#9a5b00", "hilfe": "#c62828"}
FARBEN_DUNKEL = {"normal": "#6fd08c", "anschauen": "#ffb74d", "hilfe": "#ff8a80"}


def farbe(stufe: str) -> str | None:
    dunkel = QGuiApplication.palette().base().color().lightness() < 128
    return (FARBEN_DUNKEL if dunkel else FARBEN_HELL).get(stufe)


def ip_zahl(ip: str) -> str:
    """Mit führenden Nullen, damit 192.168.0.9 vor 192.168.0.10 steht."""
    return f"{int(ipaddress.ip_address(ip)):040d}" if ip else ""


class Tabelle(QTableView):
    """Eine sortierbare, filterbare Tabelle, die nur reinen Text zeigt.
    In der ersten Spalte steht immer die Einschätzung."""
    gewaehlt = Signal(int)  # Nummer in der ursprünglichen Liste

    def __init__(self, spalten: list[str]):
        super().__init__()
        self._modell = QStandardItemModel(0, len(spalten), self)
        self._modell.setHorizontalHeaderLabels(spalten)
        self.filter = QSortFilterProxyModel(self, sortRole=SORTIERUNG, filterKeyColumn=-1)
        self.filter.setFilterCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        self.filter.setSourceModel(self._modell)
        self.setModel(self.filter)
        self.setSortingEnabled(True)
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.verticalHeader().hide()
        self.verticalHeader().setDefaultSectionSize(38)
        kopf = self.horizontalHeader()
        kopf.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        kopf.setStretchLastSection(True)
        kopf.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self.selectionModel().currentRowChanged.connect(self._melde)

    def fuelle(self, zeilen: list[tuple[str, list[tuple[str, object]]]]) -> None:
        """Jede Zeile: Stufe und dann Zellen aus sichtbarem Text und Sortierwert."""
        self._modell.setRowCount(0)
        for stufe, zellen in zeilen:
            # Wichtiges zuerst: "hilfe" bekommt die kleinste Zahl
            rang = -STUFEN.index(stufe) if stufe in STUFEN else 1
            reihe = []
            for text, wert in [(t("stufen")[stufe], rang), *zellen]:
                zelle = QStandardItem(text)
                zelle.setData(wert, SORTIERUNG)
                reihe.append(zelle)
            reihe[0].setToolTip(tipp(t("stufen_hilfe")[stufe]))
            if farbe(stufe):
                reihe[0].setForeground(QColor(farbe(stufe)))
            self._modell.appendRow(reihe)
        self.sortByColumn(0, Qt.SortOrder.AscendingOrder)
        if zeilen:
            self.selectRow(0)

    def waehle(self, element, liste) -> bool:
        for i, eintrag in enumerate(liste):
            if eintrag is element:
                index = self.filter.mapFromSource(self._modell.index(i, 0))
                if index.isValid():
                    self.selectRow(index.row())
                    return True
        return False

    def keyPressEvent(self, ereignis) -> None:
        """Strg+C kopiert die ganze Zeile, nicht nur eine Zelle."""
        if ereignis.matches(QKeySequence.StandardKey.Copy) and self.currentIndex().isValid():
            zeile = self.currentIndex().row()
            zellen = [self.filter.index(zeile, n).data() for n in range(self.filter.columnCount()) if not self.isColumnHidden(n)]
            QGuiApplication.clipboard().setText("\t".join(zelle for zelle in zellen if zelle))
        else:
            super().keyPressEvent(ereignis)

    def _melde(self, zeile) -> None:
        if zeile.isValid():
            self.gewaehlt.emit(self.filter.mapToSource(zeile).row())


class Haus(QWidget):
    """Zeichnet ein Gerät als Haus. Jeder offene Port ist eine Tür zum Anklicken."""
    gewaehlt = Signal(int)
    erklaeren = Signal()

    def __init__(self):
        super().__init__()
        self.tueren: list[QPushButton] = []
        self._reihe = QGridLayout(self)
        self._spalten = TUEREN
        self._reihe.setContentsMargins(22, 34, 22, 1)  # Platz für das Dach
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAccessibleName(t("haus_name"))
        self.setToolTip(tipp(dict(lade("lexikon"))["Gerät"]))

    def focusInEvent(self, event):
        super().focusInEvent(event)
        QToolTip.showText(self.mapToGlobal(QPoint(0, 25)), self.toolTip(), self)

    def focusOutEvent(self, event):
        QToolTip.hideText()
        super().focusOutEvent(event)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self.erklaeren.emit()

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Space):
            self.erklaeren.emit()
        else:
            super().keyPressEvent(event)

    def ordne(self, breite):
        self._spalten = max(1, (breite - 50) // max(64, self.fontMetrics().horizontalAdvance("55555") + 22))
        for i, tuer in enumerate(self.tueren):
            self._reihe.addWidget(tuer, i // self._spalten, i % self._spalten)

    def fuelle(self, tueren: list[tuple[str, str, str]]) -> None:
        """Jede Tür: Stufe, Aufschrift und Hinweis."""
        for alt in self.tueren:
            self._reihe.removeWidget(alt)
            alt.hide()
            alt.deleteLater()
        self.tueren = []
        for nummer, (stufe, aufschrift, hinweis) in enumerate(tueren):
            tuer = Lernknopf(f"{t('stufen')[stufe].split()[0]}\n{aufschrift}", hinweis)
            tuer.setCheckable(True)
            tuer.setObjectName("tuer")
            tuer.setStyleSheet(f"color: {farbe(stufe)};")
            tuer.setAccessibleName(hinweis)
            tuer.clicked.connect(lambda _=False, n=nummer: self.gewaehlt.emit(n))
            self._reihe.addWidget(tuer, nummer // self._spalten, nummer % self._spalten)
            self.tueren.append(tuer)

    def waehle(self, nummer: int) -> None:
        for n, tuer in enumerate(self.tueren):
            tuer.setChecked(n == nummer)

    def paintEvent(self, ereignis) -> None:
        stift, breit, unten = QPainter(self), self.width() - 1, self.height() - 1
        stift.setRenderHint(QPainter.RenderHint.Antialiasing)
        stift.setPen(self.palette().placeholderText().color())
        stift.setBrush(self.palette().base())
        stift.drawRect(10, 26, breit - 20, unten - 26)
        stift.setBrush(self.palette().color(QPalette.ColorGroup.Active, QPalette.ColorRole.Highlight))
        stift.drawPolygon([QPoint(0, 26), QPoint(breit // 2, 1), QPoint(breit, 26)])


class Details(QScrollArea):
    """Erklärungen in kurzen Abschnitten mit Überschriften, alles als reiner Text."""

    def __init__(self):
        super().__init__(widgetResizable=True)
        self.setObjectName("details")
        self.setMinimumHeight(145)

    def zeige(self, titel: str, stufe: str, abschnitte: list[tuple[str, str]]) -> None:
        self.titel, self.abschnitte = titel, abschnitte
        inhalt = QWidget()
        aufbau = QVBoxLayout(inhalt)
        aufbau.setContentsMargins(18, 14, 18, 14)
        aufbau.setSpacing(3)
        aufbau.addWidget(textfeld(titel, "ueberschrift"))
        for ueberschrift, text in abschnitte:
            if ueberschrift:
                aufbau.addSpacing(10)
                aufbau.addWidget(textfeld(ueberschrift, "schritt"))
            feld = textfeld(text)
            feld.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            aufbau.addWidget(feld)
        if farbe(stufe):  # die Einschätzung ist immer der erste Abschnitt
            aufbau.itemAt(1).widget().setStyleSheet(f"color: {farbe(stufe)}; font-weight: 600;")
        aufbau.addStretch()
        self.setWidget(inhalt)


class ErgebnisAnsicht(QWidget):
    neu = Signal()
    bericht = Signal()
    genauer = Signal(str)                   # IP-Adresse
    schwachstellen = Signal(object, object)  # Port und Gerät
    speichern = Signal()
    csv = Signal()
    kopieren = Signal()
    webseite = Signal(str)                  # Adresse für den Browser

    def __init__(self, parent=None):
        super().__init__(parent)
        self._scan = Scan([], False)
        self._geraet: Geraet | None = None
        self._port: Port | None = None
        self._eigene_ips: set[str] = set()
        self._profi = False

        self.fazit = textfeld(art="ueberschrift")
        self.knopf_neu = self._knopf("neue_pruefung", self.neu.emit)
        self.knopf_neu.setObjectName("wichtig")
        self.schritt = textfeld()
        self.frage = textfeld(art="kontext")
        self.weitergeben, menue = QPushButton(t("weitergeben")), QMenu(self)
        self.weitergeben.setMenu(menue)
        self.aktion_kopieren = menue.addAction(t("kopieren"), self.kopieren.emit)
        self.aktion_speichern = menue.addAction(t("speichern"), self.speichern.emit)
        self.aktion_bericht = menue.addAction(t("bericht")["knopf"], self.bericht.emit)
        self.aktion_csv = menue.addAction(t("csv"), self.csv.emit)
        oben = self.oben = QHBoxLayout()
        oben.addWidget(self.fazit, 1)
        oben.addWidget(self.weitergeben)
        oben.addWidget(self.knopf_neu)

        self.suche = QLineEdit(placeholderText=t("filter"), clearButtonEnabled=True)
        self.geraete = Tabelle([*t("spalten_geraete"), ""])  # die letzte Spalte ist unsichtbar, sie ist nur zum Suchen da
        self.geraete.setColumnHidden(len(t("spalten_geraete")), True)
        self.geraete.setMinimumHeight(110)
        self.suche.textChanged.connect(self.geraete.filter.setFilterFixedString)
        self.geraete.gewaehlt.connect(self._zeige_geraet)
        links = QWidget()
        links_aufbau = QVBoxLayout(links)
        links_aufbau.setContentsMargins(0, 0, 6, 0)
        links_aufbau.addWidget(self.suche)
        links_aufbau.addWidget(self.geraete)

        self._name = textfeld(art="ueberschrift")
        self._daten = textfeld()
        self.knopf_genauer = self._knopf("genauer", lambda: self.genauer.emit(self._geraet.ip))
        self.knopf_suche = self._knopf("schwachstellen", lambda: self.schwachstellen.emit(self._port, self._geraet))
        self.knopf_webseite = self._knopf("webseite", lambda: self.webseite.emit(self._webadresse()))
        self.ports = Tabelle(t("spalten_ports"))
        self.ports.gewaehlt.connect(self._zeige_port)
        self.ports.filter.setFilterKeyColumn(2)
        self.zustandsfilter = Auswahl()
        self.zustandsfilter.setAccessibleName(t("zustand_filter"))
        for wert, text in t("zustand_filter_werte").items():
            self.zustandsfilter.addItem(text, wert)
        self.zustandsfilter.currentIndexChanged.connect(self._filtere_ports)
        self.haus = Haus()
        self.haus.gewaehlt.connect(self._zeige_port)
        self.haus.erklaeren.connect(lambda: self._erklaere("Gerät"))
        self._haus_text = textfeld()
        hauszeile = self.hauszeile = QHBoxLayout()
        hauszeile.addWidget(self.haus)
        hauszeile.addWidget(self._haus_text, 1)
        self.details = Details()
        aktionen = self.aktionen = QHBoxLayout()
        aktionen.addWidget(self.knopf_genauer)
        aktionen.addWidget(self.knopf_webseite)
        aktionen.addWidget(self.knopf_suche)
        rechts = QWidget()
        rechts_aufbau = QVBoxLayout(rechts)
        rechts_aufbau.setContentsMargins(6, 0, 0, 0)
        self.knopf_kopieren, self.kopiermenue = QPushButton(t("kopie")["knopf"]), QMenu(self)
        self.knopf_kopieren.setMenu(self.kopiermenue)
        self.knopf_kopieren.setToolTip(tipp(t("kopie")["tipp"]))
        self.kopiermenue.aboutToShow.connect(self._fuelle_kopiermenue)
        namenszeile = QHBoxLayout()
        namenszeile.addWidget(self._name, 1)
        namenszeile.addWidget(self.knopf_kopieren, 0, Qt.AlignmentFlag.AlignTop)
        rechts_aufbau.addLayout(namenszeile)
        for feld in (self._name, self._daten):
            feld.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        rechts_aufbau.addWidget(self._daten)
        self._weg = textfeld()
        rechts_aufbau.addWidget(self._weg)
        self._notiz = textfeld()
        rechts_aufbau.addWidget(self._notiz)
        rechts_aufbau.addLayout(aktionen)
        rechts_aufbau.addLayout(hauszeile)
        self.gross = Lernknopf(t("gross"), t("gross_tipp"))
        self.gross.clicked.connect(self._gross)
        self.knopf_notiz = QPushButton(t("notiz")["knopf"])
        self.knopf_notiz.clicked.connect(self._schreibe_notiz)
        aktionen.addWidget(self.gross)
        aktionen.addWidget(self.knopf_notiz)
        aktionen.addStretch()
        rechts_aufbau.addWidget(self.zustandsfilter)
        self.portteiler = QSplitter(Qt.Orientation.Vertical)
        self.portteiler.setChildrenCollapsible(False)
        self.portteiler.addWidget(self.ports)
        self.portteiler.addWidget(self.details)
        self.portteiler.setSizes([170, 350])
        rechts_aufbau.addWidget(self.portteiler, 1)

        self._teiler = QSplitter()
        self._teiler.addWidget(links)
        self._teiler.addWidget(rechts)
        self._rechts = rechts
        self.suche.textChanged.connect(self._filterauswahl)
        self._teiler.setSizes([510, 670])
        self._teiler.setChildrenCollapsible(False)
        self._unten = QWidget()  # füllt den Platz, wenn nichts gefunden wurde
        aufbau = QVBoxLayout(self)
        aufbau.setContentsMargins(0, 8, 0, 0)
        aufbau.setSpacing(12)
        aufbau.addLayout(oben)
        self.ampel = Ampel()
        aufbau.addWidget(self.ampel)
        aufbau.addWidget(self.frage)
        self.knopf_woerter = QPushButton(t("woerter_erklaeren"), checkable=True)
        self.knopf_woerter.setObjectName("leise")
        self.knopf_woerter.toggled.connect(self._zeige_woerter)
        schrittzeile = QHBoxLayout()
        schrittzeile.addWidget(self.schritt, 1)
        self.knopf_karte = self._knopf("karte_knopf", self._zeige_karte)
        self.knopf_karte.setObjectName("leise")
        schrittzeile.addWidget(self.knopf_karte)
        schrittzeile.addWidget(self.knopf_woerter)
        aufbau.addLayout(schrittzeile)
        self.woerter = QGridLayout()
        self.begriffe = []
        lexikon = dict(lade("lexikon"))
        for wort in lade("beispiele"):
            knopf = Lernknopf(wort, lexikon[wort])
            knopf.setObjectName("begriff")
            knopf.clicked.connect(lambda _, w=wort: self._erklaere(w))
            knopf.hide()
            self.begriffe.append(knopf)
        aufbau.addLayout(self.woerter)
        self.hilfetext = textfeld(art="kontext")
        self.hilfetext.hide()
        aufbau.addWidget(self.hilfetext)
        self.ordne(1200)
        aufbau.addWidget(self._teiler, 1)
        aufbau.addWidget(self._unten, 1)

    def ordne(self, breite):
        hoehe = self.fontMetrics().height()
        schmal = breite < 44 * hoehe
        self._teiler.setOrientation(Qt.Orientation.Vertical if schmal else Qt.Orientation.Horizontal)
        for zeile, eng in ((self.oben, breite < 37 * hoehe), (self.aktionen, breite < 45 * hoehe),
                          (self.hauszeile, schmal)):
            zeile.setDirection(QHBoxLayout.Direction.TopToBottom if eng else QHBoxLayout.Direction.LeftToRight)
        self.haus.ordne(breite if schmal else breite // 2)
        for tabelle in (self.geraete, self.ports):
            tabelle.verticalHeader().setDefaultSectionSize(max(38, hoehe + 14))
            tabelle.setMinimumHeight(hoehe * 3 + 54)
        for knopf, name in ((self.knopf_suche, "schwachstellen"), (self.knopf_genauer, "genauer")):
            titel = t(name)
            if knopf.fontMetrics().horizontalAdvance(titel) + 60 > breite:
                titel = titel.replace(" ", "\n", 1)
            knopf.setText(titel)
        # Die letzte, längere Erklärung bekommt bei Bedarf eine eigene Zeile.
        platz = max(k.sizeHint().width() for k in self.begriffe[:-1]) + 10
        spalten = max(1, min(6, breite // platz))
        if sum(k.sizeHint().width() + 10 for k in self.begriffe) < breite:
            spalten = 7
        for i, knopf in enumerate(self.begriffe):
            span = spalten - i % spalten if i == 6 else 1
            self.woerter.addWidget(knopf, i // spalten, i % spalten, 1, span)

    def _zeige_woerter(self, an: bool) -> None:
        for knopf in self.begriffe:
            knopf.setVisible(an)
        self.hilfetext.hide()

    def _zeige_karte(self) -> None:
        geraete = self._scan.geraete
        karte = Netzkarte([(t("stufen")[self._stufe(g)].split()[0] if self._scan.ports_geprueft else "", self._geraete_name(g), g.ip,
                            farbe(self._stufe(g)) or self.palette().mid().color().name()) for g in geraete], t("karte_mitte"))
        karte.gewaehlt.connect(lambda nummer: self._waehle_geraet(geraete[nummer]))
        text = t("karte_text") if len(geraete) <= KARTE_HOECHSTENS else t("karte_viele", anzahl=KARTE_HOECHSTENS, alle=len(geraete))
        seiten = [(t("karte_titel"), text, karte)]
        if tueren := haeufige_tueren(geraete):
            seiten.append((t("tueren_titel"), t("tueren_text"), Balken(tueren)))
            dienste: dict[str, list[tuple[int, str]]] = {}
            for nummer, g in enumerate(geraete):
                for p in g.ports:
                    if p.zustand == "open":
                        text = f"{self._geraete_name(g)}  ·  {g.ip}  ·  {p.nummer}/{p.protokoll}  {p.programm} {p.version}"
                        dienste.setdefault(dienst_info(p)["titel"] + ("" if p.erkannt else "?"), []).append((nummer, text.strip()))
            liste = Dienstliste(dienste)
            liste.gewaehlt.connect(lambda nummer: self._waehle_geraet(geraete[nummer]))
            seiten.append((t("dienste_titel"), t("dienste_text"), liste))
        Grafikfenster(t("karte_knopf"), seiten, self).open()

    def _waehle_geraet(self, g: Geraet) -> None:
        self.suche.clear()  # sonst könnte das Gerät gerade ausgeblendet sein
        self.geraete.waehle(g, self._scan.geraete)

    def _erklaere(self, wort):
        text = f"{wort} · {dict(lade('lexikon'))[wort]}  {lade('beispiele')[wort]}"
        anzeigen = self.hilfetext.isHidden() or self.hilfetext.text() != text
        self.hilfetext.setText(text)
        self.hilfetext.setVisible(anzeigen)

    def _gross(self):
        Lesefenster(self, self.details.titel, self.details.abschnitte).open()

    @staticmethod
    def _knopf(schluessel: str, aktion) -> QPushButton:
        knopf = QPushButton(t(schluessel))
        knopf.clicked.connect(lambda: aktion())
        return knopf

    def setze_profi(self, profi: bool) -> None:
        """Einfach: ein Haus mit Türen. Für Profis: Tabellen mit allen Angaben."""
        self._profi = profi
        for spalte in (3, 4):
            self.geraete.setColumnHidden(spalte, not profi)
        self.zeichne_neu()

    def zeige(self, scan: Scan, eigene_ips: set[str], frage: str = "") -> None:
        self._scan, self._eigene_ips = scan, eigene_ips
        self._geraet = self._port = None
        self.suche.clear()
        self.zustandsfilter.setCurrentIndex(0)
        quelle = frage or t("frage_unbekannt")
        ports = [p for g in scan.geraete for p in g.ports]
        if not scan.geraete:
            befund = t("befund_leer")
        elif not scan.ports_geprueft and not ports:
            befund = t("befund_ohne_tueren")
        else:
            offen = sum(p.zustand == "open" for p in ports)
            unklar = len(ports) - offen
            befund = t("befund_offen", anzahl=offen)
            if unklar:
                befund += " " + t("befund_unklar", anzahl=unklar)
            elif not frage:
                befund += " " + t("befund_grenze")
            if programme := sorted({p.programm for p in ports if p.erkannt and p.programm}):
                befund += " " + t("befund_programme", programme=", ".join(programme[:3]) + (" …" if len(programme) > 3 else "."))
        self.frage.setText(f"{quelle}  {befund}")
        self.knopf_karte.setVisible(len(scan.geraete) > 1)
        self.suche.setVisible(len(scan.geraete) > 3)  # vorher ist die Liste kurz genug
        self.fazit.setText(fazit(scan))
        self.schritt.setText(naechster_schritt(scan))
        self._teiler.setVisible(bool(scan.geraete))
        self._unten.setVisible(not scan.geraete)
        self.zeichne_neu()

    def zeichne_neu(self) -> None:
        """Füllt die Listen, auch nach einem Wechsel zwischen hell und dunkel."""
        geraet, port = self._geraet, self._port
        self._geraet = self._port = None
        stufen = [stufe_geraet(g) for g in self._scan.geraete] if self._scan.ports_geprueft else []
        self.ampel.zeige([(t("stufen")[s], stufen.count(s), farbe(s)) for s in reversed(STUFEN)])
        self._scan.geraete.sort(key=lambda g: ip_zahl(g.ip))  # bei gleicher Stufe nach Adresse
        self.geraete.fuelle([(self._stufe(g), self._geraete_zellen(g)) for g in self._scan.geraete])

        self._filterauswahl()
        if geraet is not None and self.geraete.waehle(geraet, self._scan.geraete):
            self.ports.waehle(port, geraet.ports)

    def _filterauswahl(self):
        sichtbar = self.geraete.filter.rowCount() > 0
        self._rechts.setVisible(sichtbar)
        if sichtbar and not self.geraete.currentIndex().isValid():
            self.geraete.selectRow(0)

    def _stufe(self, g: Geraet) -> str:
        return stufe_geraet(g) if self._scan.ports_geprueft else "offen"

    def _geraete_name(self, g: Geraet) -> str:
        ich = t("ich") if g.ip in self._eigene_ips else ""
        return " – ".join(teil for teil in (ich, g.name) if teil) or t("ohne_namen")

    @staticmethod
    def _system(g: Geraet) -> str:
        return t("system_vermutung", name=g.system, prozent=g.system_prozent) if g.system else ""

    def _geraete_zellen(self, g: Geraet) -> list[tuple[str, object]]:
        name, system = self._geraete_name(g), self._system(g)
        return [(name, name.lower()), (g.ip, ip_zahl(g.ip)),
                (g.hersteller, g.hersteller.lower()), (system, system.lower()), (self._suchtext(g), "")]

    @staticmethod
    def _suchtext(g: Geraet) -> str:
        """Damit die Suche auch Türen, Dienste und Programme findet."""
        return "  ".join(f"{p.nummer}/{p.protokoll} {p.dienst} {dienst_info(p)['titel']} {p.programm} {p.version}" for p in g.ports)

    @staticmethod
    def _wegtext(g: Geraet) -> str:
        """Die Stationen aus Traceroute. Wo Nmap keine Antwort bekam, fehlt eine Nummer."""
        schritte = dict(g.weg)
        return " → ".join(schritte.get(n) or t("weg_unbekannt") for n in range(1, min(max(schritte), 64) + 1)) if schritte else ""

    @staticmethod
    def _port_name(p: Port) -> str:
        port = f"{p.nummer}/{p.protokoll}"
        return port if p.zustand == "open" else t("vielleicht_offen", port=port)

    @staticmethod
    def _zustand(p: Port) -> str:
        return "offen" if p.zustand == "open" else "unklar"

    def _filtere_ports(self):
        wert = self.zustandsfilter.currentData() if self._profi else ""
        self.ports.filter.setFilterFixedString(wert)
        if not self._geraet or not self._geraet.ports:
            return
        if not self.ports.filter.rowCount():
            self._port = None
            self.details.zeige(t("filter_leer"), "", [("", t("filter_leer_tipp"))])
            self._schalte_knoepfe()
        elif not self.ports.waehle(self._port, self._geraet.ports):
            self.ports.selectRow(0)

    def _ports_zellen(self, p: Port) -> list[tuple[str, object]]:
        titel = dienst_info(p)["titel"] + ("" if p.erkannt else "?")
        return [(f"{p.nummer}/{p.protokoll}", p.nummer), (self._zustand(p), p.zustand), (titel, titel.lower()),
                (p.programm, p.programm.lower()), (p.version, p.version)]

    def _tuer_hinweis(self, p: Port) -> str:
        info = dienst_info(p)
        art = "erkannt" if p.erkannt else "vermutet"
        return f"{t('tuer', port=self._port_name(p))}: {info['titel']} ({art}). {t('stufen')[info['stufe']]}"

    def _fuelle_kopiermenue(self) -> None:
        """Zeigt nur, was es bei diesem Gerät gibt."""
        self.kopiermenue.clear()
        g, texte = self._geraet, t("kopie")
        if g is None:
            return
        angebot = {"adresse": g.ip, "tueren": ",".join(str(n) for n in sorted({p.nummer for p in g.ports if p.zustand == "open"}))}
        if self._port:
            angebot["tuer"] = "\n".join([self.details.titel, *(f"{kopf}\n{text}".strip() for kopf, text in self.details.abschnitte)])
        angebot["geraet"] = als_nachricht(Scan([g], self._scan.ports_geprueft))
        for name, text in angebot.items():
            if text:
                self.kopiermenue.addAction(texte[name], lambda text=text: self._kopiere(text))

    def _kopiere(self, text: str) -> None:
        QGuiApplication.clipboard().setText(text)
        self.knopf_kopieren.setText(t("kopie")["fertig"])
        QTimer.singleShot(2000, self, lambda: self.knopf_kopieren.setText(t("kopie")["knopf"]))

    def _zeige_notiz(self) -> None:
        text = notizen().get(self._geraet.ip, "")
        self._notiz.setText(t("notiz")["anzeige"].format(text=text))
        self._notiz.setVisible(bool(text))

    def _schreibe_notiz(self) -> None:
        texte, ip = t("notiz"), self._geraet.ip
        text, ja = QInputDialog.getMultiLineText(self, texte["titel"].format(ip=ip), texte["frage"], notizen().get(ip, ""))
        if ja and merke_notiz(ip, text):
            self._zeige_notiz()
        elif ja:
            self._notiz.setText(texte["fehler"])
            self._notiz.show()

    def _zeige_geraet(self, nummer: int) -> None:
        self.hilfetext.hide()
        g = self._geraet = self._scan.geraete[nummer]
        self._port = None
        self._name.setText(self._geraete_name(g))
        hersteller = t("hersteller", name=g.hersteller) if g.hersteller else ""
        system = t("system", name=self._system(g)) if g.system else ""
        offen = sum(p.zustand == "open" for p in g.ports)
        anzahl = f"{offen} offen, {len(g.ports) - offen} unklar" if g.ports else ""
        self._daten.setText("   ·   ".join(teil for teil in (g.ip, hersteller, system, anzahl) if teil))
        self._zeige_notiz()
        self._weg.setText(t("weg", weg=self._wegtext(g)))
        self._weg.setVisible(self._profi and bool(g.weg))
        haus = not self._profi and 0 < len(g.ports) <= TUEREN
        self.haus.setVisible(haus)
        self._haus_text.setVisible(haus)
        self.haus.fuelle([(dienst_info(p)["stufe"], f"{p.nummer}\n{self._zustand(p)}", self._tuer_hinweis(p))
                          for p in g.ports] if haus else [])
        self.zustandsfilter.setVisible(self._profi and bool(g.ports))
        self.ports.setVisible(bool(g.ports) and not haus)
        self.ports.fuelle([(dienst_info(p)["stufe"], self._ports_zellen(p)) for p in g.ports])
        self._filtere_ports()
        for spalte, bekannt in ((4, any(p.programm for p in g.ports)), (5, any(p.version for p in g.ports))):
            self.ports.setColumnHidden(spalte, not bekannt)
        if not g.ports:
            art = "keine_ports" if self._scan.ports_geprueft else "nicht_geprueft"
            stufe = self._stufe(g)
            self.details.zeige(t(f"titel_{art}"), stufe, [
                ("", t("stufen")[stufe]), ("", grund_geraet(g, self._scan.ports_geprueft)),
                (t("abschnitte")["tun"], self._punkte(t(f"tun_{art}"))), *self._skripte(g.skripte)])
        self._schalte_knoepfe()

    def _zeige_port(self, nummer: int) -> None:
        if self._geraet is None or nummer >= len(self._geraet.ports):
            return
        self.hilfetext.hide()
        p = self._port = self._geraet.ports[nummer]
        info = {**dienst_info(p)}
        info["tun"] = self._punkte(info["tun"])
        self.haus.waehle(nummer)
        if self.haus.tueren:
            self._haus_text.setText(t("haus_text", nummer=p.nummer))
        programm = f"{p.programm} {p.version}".strip()
        zustand = t("tuer_offen") if p.zustand == "open" else t("tuer_unklar")
        luecken = gemeldete_luecken(p.skripte + self._geraet.skripte)
        self.details.zeige(f"{t('tuer', port=self._port_name(p))}: {info['titel']}", info["stufe"], [
            ("", t("stufen")[info["stufe"]]), ("", zustand), ("", info["grund"]),
            *([(t("luecke_titel"), t("grund_luecke", skripte=", ".join(luecken)))] if luecken else []),
            *([(t("programm"), programm)] if programm else []),
            *[(ueberschrift, info[name]) for name, ueberschrift in t("abschnitte").items()],
            (t("woher"), t("erkannt") if p.erkannt else t("geraten")),
            *self._woerter(" ".join(info[name] for name in ("titel", "grund", *t("abschnitte")))),
            *self._skripte(p.skripte + self._geraet.skripte)])
        self._schalte_knoepfe()

    def _webadresse(self) -> str:
        return webadresse(self._geraet.ip, self._port) if self._geraet and self._port else ""

    def _schalte_knoepfe(self) -> None:
        self.knopf_webseite.setVisible(bool(self._webadresse()))
        self.knopf_webseite.setToolTip(tipp(t("webseite_tipp", url=self._webadresse())))
        self.knopf_suche.setVisible(self._port is not None and bool(self._port.programm and self._port.version))

    @staticmethod
    def _punkte(schritte: list[str]) -> str:
        return "\n".join(f"• {schritt}" for schritt in schritte)

    @staticmethod
    def _woerter(text: str) -> list[tuple[str, str]]:
        """Erklärt Fachwörter aus dem Text gleich mit. Die Erklärungen kommen aus dem Lexikon."""
        treffer = [f"• {wort}: {erklaerung}" for wort, erklaerung in lade("lexikon")
                   if any(re.search(rf"\b{re.escape(teil)}s?\b", text) for teil in wort.split(" und "))]
        return [(t("woerter"), "\n".join(treffer))] if treffer else []

    @staticmethod
    def _skripte(skripte: list[str]) -> list[tuple[str, str]]:
        return [(t("skript_ausgabe"), "\n\n".join(skripte))] if skripte else []

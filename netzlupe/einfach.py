# SPDX-License-Identifier: GPL-3.0-only
"""Die einfache Ansicht: Was prüfen? Wie gründlich?"""

from ipaddress import ip_address
from urllib.parse import urlsplit

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QButtonGroup, QGridLayout, QHBoxLayout, QPushButton, QVBoxLayout, QWidget

from netzlupe.befehl import Auftrag
from netzlupe.daten import einstellungen, lade, lieblinge, merke_lieblinge, t
from netzlupe.dialoge import Auswahl, textfeld, tipp
from netzlupe.ergebnis import Geraet
from netzlupe.lokal import LokalePruefung
from netzlupe.ziele import NAME, EigenesNetz, Pruefung, pruefe_einfach, pruefe_profi


def einzelziel(text: str) -> bool:
    """Nur eine einzelne Domain oder Adresse, keine Zielbereiche."""
    try:
        ip = ip_address(text)
        if ip.is_multicast or ip.is_unspecified or text == "255.255.255.255":  # das ist nie ein einzelnes Gerät
            return False
    except ValueError:
        if "." not in text or not NAME.fullmatch(text):
            return False
    return pruefe_profi(text).ziele == [text]


def webhost(text: str) -> str:
    """Liest nur den Host einer eindeutigen HTTP(S)-Adresse, ohne sie aufzurufen."""
    if "\\" in text or any(c.isspace() or not c.isprintable() for c in text):
        return ""
    try:
        url = urlsplit(text)
        if url.scheme not in ("http", "https") or url.username is not None or not url.hostname:
            return ""
        host = url.hostname
        mit_port = f"[{host}]" if ":" in host else host
        if url.port is not None:
            mit_port += f":{url.port}"
        if url.netloc.lower() != mit_port or not einzelziel(host):
            return ""
        return host
    except ValueError:
        return ""


SICHTBAR = 6  # so viele Kacheln sieht man sofort, der Rest klappt auf


class EinfacheAnsicht(QWidget):
    geaendert = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self._netze: list[EigenesNetz] = []
        self._geraete: list[Geraet] = []
        self._vorschlaege: dict[str, str] = {}  # Text in der Liste -> Adresse
        self._profile = lade("profile")

        self.ziel = Auswahl(editable=True, insertPolicy=Auswahl.InsertPolicy.NoInsert)
        self.ziel.setAccessibleName(t("schritt1"))
        self.ziel.setObjectName("ziel")
        self.ziel.setSizeAdjustPolicy(Auswahl.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.ziel.setMinimumContentsLength(4)
        self.ziel.setCompleter(None)
        self.ziel.lineEdit().setPlaceholderText(t("ziel_beispiel"))
        self.ziel.lineEdit().setClearButtonEnabled(True)
        self.ziel.setToolTip(tipp(t("ziel_tipp")))
        self._ziel_hinweis = textfeld()
        self.stern = QPushButton()  # Lieblingsziel merken oder vergessen
        self.stern.setObjectName("stern")
        self.stern.clicked.connect(self._merke)
        self.knoepfe = QButtonGroup(self)
        gitter = self._gitter = QGridLayout()
        for nummer, profil in enumerate(self._profile):
            knopf = QPushButton(profil["titel"], checkable=True)
            knopf.setObjectName("kachel")
            knopf.setAccessibleName(profil["titel"])
            knopf.setToolTip(tipp(f"{profil['satz']} {profil['wann']}"))
            self.knoepfe.addButton(knopf, nummer)
        self.knoepfe.button(0).setChecked(True)
        self.mehr = QPushButton(checkable=True)  # klappt die selteneren Prüfungen auf
        self.mehr.setObjectName("leise")
        self.mehr.toggled.connect(self._klappe)
        self._satz = textfeld(art="kontext")
        self.ziel.editTextChanged.connect(self._aktualisiere)
        self.knoepfe.idToggled.connect(self._aktualisiere)

        rahmen = QVBoxLayout(self)
        rahmen.setContentsMargins(0, 0, 0, 0)
        self.netz = QWidget()
        self.lokal = QPushButton(t("lokal"), checkable=True)
        self.lokal.setObjectName("leise")
        self.lokal.setToolTip(tipp(t("lokal_tipp")))
        self.befehl = QPushButton(checkable=True)  # wer will, sieht den Nmap-Befehl schon hier
        self.befehl.setObjectName("leise")
        self.befehl.setToolTip(tipp(t("befehl_tipp")))
        self.befehl.setChecked(einstellungen().value("befehl_zeigen") == "ja")
        self.befehl.toggled.connect(self._zeige_befehl)
        self.diagnose = LokalePruefung()
        self.diagnose.hide()
        leiste = QHBoxLayout()
        for knopf in (self.befehl, self.lokal):
            leiste.addWidget(knopf)
        leiste.addStretch()
        rahmen.addWidget(self.netz)
        rahmen.addLayout(leiste)
        rahmen.addWidget(self.diagnose)
        self.lokal.toggled.connect(self._lokal)
        aufbau = QVBoxLayout(self.netz)
        aufbau.setContentsMargins(0, 0, 0, 0)
        aufbau.addWidget(textfeld(t("schritt1"), "ueberschrift"))
        zielzeile = QHBoxLayout()
        zielzeile.addWidget(self.ziel, 1)
        zielzeile.addWidget(self.stern)
        aufbau.addLayout(zielzeile)
        aufbau.addWidget(self._ziel_hinweis)
        aufbau.addSpacing(8)
        aufbau.addWidget(textfeld(t("schritt2"), "ueberschrift"))
        aufbau.addLayout(gitter)
        aufbau.addWidget(self.mehr)
        aufbau.addWidget(self._satz)
        self._klappe(False)
        self._zeige_befehl(self.befehl.isChecked())
        self.ordne(1000)
        self._aktualisiere()

    def _klappe(self, auf: bool) -> None:
        for knopf in self.knoepfe.buttons()[SICHTBAR:]:
            knopf.setVisible(auf or knopf.isChecked())
        self.mehr.setText(t("weniger_pruefungen") if auf else t("mehr_pruefungen", anzahl=len(self._profile) - SICHTBAR))

    def _zeige_befehl(self, an: bool) -> None:
        einstellungen().setValue("befehl_zeigen", "ja" if an else "nein")
        self.befehl.setText(t("befehl_verstecken") if an else t("befehl_zeigen"))
        self.geaendert.emit()

    def _lokal(self, an: bool) -> None:
        self.befehl.setVisible(not an)
        self.netz.setVisible(not an)
        self.diagnose.setVisible(an)
        self.lokal.setText(t("lokal_zurueck") if an else t("lokal"))
        self.geaendert.emit()

    def ordne(self, breite: int) -> None:
        """Bricht die Kacheln um und verteilt sie auf ein bis drei Spalten."""
        for knopf, profil in zip(self.knoepfe.buttons(), self._profile):
            zeilen = []
            for text in (f"{profil['bild']}  {profil['kachel']}", profil["kurz"]):
                zeile = ""
                for wort in text.split():
                    neu = (zeile + " " + wort).strip()
                    if zeile and knopf.fontMetrics().horizontalAdvance(neu) + 52 > breite:
                        zeilen.append(zeile)
                        zeile = wort
                    else:
                        zeile = neu
                zeilen.append(zeile)
            knopf.setText("\n".join(zeilen))
        platz = max(k.sizeHint().width() for k in self.knoepfe.buttons()) + 12
        spalten = max(1, min(3, breite // platz))
        for i, knopf in enumerate(self.knoepfe.buttons()):
            self._gitter.addWidget(knopf, i // spalten, i % spalten)

    def pruefung(self) -> Pruefung:
        """Eigenes Netz wie bisher, dazu einzelne fremde Adressen und Domains. Fremde Bereiche nur in Profi."""
        text = self.ziel.currentText().strip()
        text = self._vorschlaege.get(text, text)
        webadresse = "://" in text
        if webadresse and not (text := webhost(text)):
            return Pruefung(None, "ziel_webadresse_unklar")
        eigen = pruefe_einfach(text, self._netze)
        if eigen.ziel or not einzelziel(text):
            return eigen
        profi = pruefe_profi(text)
        hinweis = "ziel_oeffentlich" if profi.oeffentlich else "ziel_anderes_netz"
        return Pruefung(text, hinweis, profi.oeffentlich, profi.ipv6)

    def auftrag(self) -> Auftrag | None:
        if self.lokal.isChecked():
            return None
        pruefung = self.pruefung()
        if not pruefung.ziel:
            return None
        ipv6 = ["-6"] if pruefung.ipv6 else []
        return Auftrag([*ipv6, *self._profil()["argumente"]], [pruefung.ziel], pruefung.oeffentlich)

    def setze_ziele(self, netze: list[EigenesNetz], geraete: list[Geraet]) -> None:
        """Füllt die Liste: eigene Netze, dieser Computer, zuletzt gefundene Geräte."""
        bisher = self.ziel.currentText()
        self._netze, self._geraete = netze, geraete
        self._vorschlaege = {t("ziel_virtuell" if n.virtuell else "ziel_mein_netz", netz=n.vorschlag): n.vorschlag
                            for n in netze}
        self._vorschlaege[t("ziel_dieser_computer")] = "127.0.0.1"
        self._vorschlaege |= {t("ziel_liebling", ziel=ziel): ziel for ziel in lieblinge()}
        for geraet in geraete:
            name = geraet.name or geraet.hersteller or t("ohne_namen")
            self._vorschlaege[t("ziel_gefunden", name=name, ip=geraet.ip)] = geraet.ip
        self.ziel.clear()
        self.ziel.addItems(list(self._vorschlaege))
        if bisher:
            self.ziel.setEditText(bisher)

    def _merke(self) -> None:
        ziel, gemerkt = self.pruefung().ziel, lieblinge()
        merke_lieblinge([z for z in gemerkt if z != ziel] if ziel in gemerkt else [*gemerkt, ziel])
        if self.ziel.currentText() == t("ziel_liebling", ziel=ziel):  # der Eintrag verschwindet gleich aus der Liste
            self.ziel.setEditText(ziel)
        self.setze_ziele(self._netze, self._geraete)

    def pruefe_genauer(self, ip: str) -> None:
        """Stellt Gerät und Prüfung ein. Los drückt der Mensch."""
        self.lokal.setChecked(False)
        self.ziel.setEditText(next((k for k, v in self._vorschlaege.items() if v == ip), ip))
        nummer = next((n for n, p in enumerate(self._profile) if p["id"] == "programme"), 0)
        self.knoepfe.button(nummer).setChecked(True)

    def _profil(self) -> dict:
        return self._profile[self.knoepfe.checkedId()]

    def _aktualisiere(self) -> None:
        if self.knoepfe.checkedId() < 0:  # kurz zwischen zwei Knöpfen
            return
        pruefung, profil = self.pruefung(), self._profil()
        self._ziel_hinweis.setText(t(pruefung.hinweis))
        gemerkt = pruefung.ziel in lieblinge()
        self.stern.setText("★" if gemerkt else "☆")
        self.stern.setEnabled(pruefung.ziel is not None)
        self.stern.setToolTip(t("vergessen") if gemerkt else t("merken"))
        self.stern.setAccessibleName(self.stern.toolTip())
        dauer = "dauer_netz" if pruefung.hinweis == "ziel_netz" else "dauer_geraet"
        self._satz.setText(f"{profil['satz']} {profil[dauer]}\n{profil['erwartung']}")
        self.geaendert.emit()

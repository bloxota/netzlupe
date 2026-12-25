# SPDX-License-Identifier: GPL-3.0-only
"""Die Profi-Ansicht: alle wichtigen Nmap-Optionen auf einen Blick."""

import re
from fnmatch import fnmatch

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (QCheckBox, QGridLayout, QHBoxLayout, QInputDialog, QLineEdit, QPushButton,
                               QVBoxLayout, QWidget)

from netzlupe.befehl import Auftrag, lies_befehle, ports_gueltig, profi_argumente, teile_extra
from netzlupe.daten import eigene_profile, lade, merke_profile, t
from netzlupe.dialoge import Auswahl, Zahl, SkriptAuswahl, textfeld, tipp
from netzlupe.ergebnis import Port
from netzlupe.nachschlagen import Nachschlagewerk
from netzlupe.skripte import alle_skripte
from netzlupe.ziele import ist_oeffentlich, pruefe_profi

TIPP = Qt.ItemDataRole.ToolTipRole
PORT_OPTIONEN = {"top100": "-F", "alle": "-p-", "eigene": "-p", "keine": "-sn"}


class ProfiAnsicht(QWidget):
    geaendert = Signal()
    fertig_getippt = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.ziel = QLineEdit(placeholderText=t("profi_ziel_beispiel"), clearButtonEnabled=True)
        self.profil = Auswahl()
        self.profil.setMaxVisibleItems(16)
        self.knopf_merken = QPushButton(t("profil_speichern"))
        self.knopf_merken.setObjectName("leise")
        self.knopf_merken.setToolTip(tipp(t("profil_speichern_tipp")))
        self.knopf_merken.clicked.connect(self._speichere_profil)
        self.knopf_vergessen = QPushButton(t("profil_loeschen"))
        self.knopf_vergessen.setObjectName("leise")
        self.knopf_vergessen.clicked.connect(self._loesche_profil)
        self._fuelle_profile()
        self.ports = self._auswahl("profi_ports")
        self.eigene_ports = QLineEdit(placeholderText=t("profi_ports_beispiel"))
        self.art = self._auswahl("profi_arten")
        self.tempo = self._auswahl("profi_tempo")
        self.ohne_ping = QCheckBox(t("profi_ohne_ping"))
        self.version = QCheckBox(t("profi_version"))
        self.intensitaet = Zahl(minimum=0, maximum=9, value=7)
        self.system = QCheckBox(t("profi_system"))
        self.route = QCheckBox(t("profi_route"))
        self.offen = QCheckBox(t("profi_offen"))
        self.grund = QCheckBox(t("profi_grund"))
        self.turbo = QCheckBox(t("profi_turbo"))
        self.automatik = QCheckBox(t("profi_automatik"))
        self.skripte = {name: QCheckBox(name) for name in ("default", "safe", "discovery", "version", "vuln")}
        self._einzeln: list[str] = []  # einzeln angekreuzte Skripte
        self._alle_skripte: dict[str, set[str]] = {}
        self.knopf_skripte = QPushButton()
        self.knopf_skripte.clicked.connect(self._waehle_skripte)
        self.knopf_befehle = QPushButton(t("nachschlagen"))
        self.knopf_befehle.clicked.connect(lambda: Nachschlagewerk(self).exec())
        self.extra = QLineEdit(placeholderText=t("profi_extra_beispiel"), clearButtonEnabled=True)
        self.hinweis = textfeld()
        self._profil_text = textfeld()

        gitter = self._gitter = QGridLayout()
        self._felder = []
        felder = [("profi_ziel", self.ziel), ("profi_profil", self.profil), ("profi_ports_titel", self.ports),
                  ("profi_eigene_ports", self.eigene_ports), ("profi_art", self.art), ("profi_tempo_titel", self.tempo)]
        for nummer, (titel, feld) in enumerate(felder):
            beschriftung = textfeld(t(titel))
            beschriftung.setBuddy(feld)
            self._felder.append((beschriftung, feld))
            feld.setAccessibleName(t(titel))
            gitter.addWidget(beschriftung, nummer // 3 * 2, nummer % 3)
            gitter.addWidget(feld, nummer // 3 * 2 + 1, nummer % 3)
        for spalte in range(3):
            gitter.setColumnStretch(spalte, 1)
        self.intensitaet.setAccessibleName(t("profi_intensitaet"))
        self.extra.setAccessibleName(t("profi_extra"))

        self.eigen = QCheckBox(t("eigener_befehl"))
        self.eigen.setToolTip(tipp(t("eigener_befehl_tipp")))
        self.eigener = QLineEdit(placeholderText=t("eigener_befehl_beispiel"), clearButtonEnabled=True)
        self.eigener.setAccessibleName(t("eigener_befehl"))
        self.eigener.returnPressed.connect(self.fertig_getippt)
        self._eigener_text = textfeld(t("eigener_befehl_text"))
        self._formular = QWidget()
        aussen = QVBoxLayout(self)
        aussen.setContentsMargins(0, 0, 0, 0)
        self.wiederholen = Auswahl()
        for minuten, text in t("wiederholen_zeiten").items():
            self.wiederholen.addItem(text, int(minuten))
        self.wiederholen.setToolTip(tipp(t("wiederholen_tipp")))
        self.wiederholen.setAccessibleName(t("wiederholen"))
        oben = self._zeile(self.eigen, dehnen=True)
        oben.addWidget(textfeld(t("wiederholen")))
        oben.itemAt(oben.count() - 1).widget().setWordWrap(False)
        oben.addWidget(self.wiederholen)
        aussen.addLayout(oben)
        for feld in (self.eigener, self._eigener_text, self._formular, self.hinweis):
            aussen.addWidget(feld)
        self.eigener.hide()
        self._eigener_text.hide()
        aufbau = QVBoxLayout(self._formular)
        aufbau.setContentsMargins(0, 0, 0, 0)
        aufbau.addLayout(gitter)
        aufbau.addLayout(self._zeile(self.version, textfeld(t("profi_intensitaet")), self.intensitaet,
                                     self.system, self.route, self.ohne_ping))
        aufbau.addLayout(self._zeile(self.automatik, self.offen, self.grund, self.turbo))
        aufbau.addLayout(self._zeile(textfeld(t("profi_skripte")), *self.skripte.values(), self.knopf_skripte))
        aufbau.addLayout(self._zeile(textfeld(t("profi_extra")), self.extra, self.knopf_befehle, dehnen=False))
        self._zeilen = [oben, *(aufbau.itemAt(i).layout() for i in range(1, aufbau.count()))]
        aufbau.addWidget(self._profil_text)
        for name, text in t("profi_hilfe").items():
            getattr(self, name).setToolTip(tipp(text))
        for name, feld in self.skripte.items():
            feld.setToolTip(tipp(t("skripte_arten")[name]))
        self.knopf_skripte.setToolTip(tipp(t("skripte_hilfe")))

        for feld in (self.ziel, self.eigene_ports, self.extra, self.eigener):
            feld.textChanged.connect(self._aktualisiere)
        for feld in (self.ports, self.art, self.tempo):
            feld.currentIndexChanged.connect(self._aktualisiere)
        for feld in (self.version, self.system, self.route, self.ohne_ping, self.offen, self.grund, self.turbo, self.automatik,
                     *self.skripte.values()):
            feld.toggled.connect(self._aktualisiere)
        self.intensitaet.valueChanged.connect(self._aktualisiere)
        profilzeile = QHBoxLayout()
        profilzeile.addWidget(self.knopf_merken)
        profilzeile.addWidget(self.knopf_vergessen)
        profilzeile.addStretch()
        aufbau.insertLayout(aufbau.indexOf(self._profil_text), profilzeile)
        self.profil.activated.connect(self._nimm_profil)
        self.eigen.toggled.connect(self._tippe_selbst)
        self._nimm_profil()

    def _tippe_selbst(self, an: bool) -> None:
        """Das leere Feld beginnt mit dem Befehl aus den Einstellungen. So sieht man gleich, wie er aussieht."""
        if an and not self.eigener.text() and (auftraege := self._pruefe_formular()[0]):
            auftrag = auftraege[0]
            teile = ["nmap", *auftrag.argumente, *auftrag.ziele]
            self.eigener.setText(" ".join(f'"{teil}"' if " " in teil else teil for teil in teile))
        self.eigener.setVisible(an)
        self._eigener_text.setVisible(an)
        self._formular.setVisible(not an)
        if an:
            self.eigener.setFocus()
        self._aktualisiere()

    def ordne(self, breite):
        schmal = breite < self.fontMetrics().height() * 44
        spalten = 1 if schmal else 3
        for i, paar in enumerate(self._felder):
            for j, feld in enumerate(paar):
                self._gitter.addWidget(feld, i // spalten * 2 + j, i % spalten)
        for i in range(3):
            self._gitter.setColumnStretch(i, int(i < spalten))
        for zeile in self._zeilen:
            zeile.setDirection(QHBoxLayout.Direction.TopToBottom if schmal else QHBoxLayout.Direction.LeftToRight)

    def _nimm_profil(self) -> None:
        profil = self._profile[self.profil.currentIndex()]
        eigenes = "frage" not in profil
        self.knopf_vergessen.setVisible(eigenes)
        self._profil_text.setText(t("profil_eigenes") if eigenes else
                                  f"{profil['frage']}  {profil['erklaerung']}\n{profil['erwartung']}")
        self.profil.setToolTip(self.profil.currentData(TIPP))
        self.setze(self.profil.currentData())

    def _fuelle_profile(self, titel: str = "") -> None:
        """Erst die fertigen Profile, dann die eigenen mit Stern."""
        eigene = [{"titel": p["titel"], "werte": p["werte"]} for p in eigene_profile()]
        self._profile = [*lade("profi_profile"), *eigene]
        self.profil.clear()
        for nummer, profil in enumerate(self._profile):
            eigenes = "frage" not in profil
            self.profil.addItem(t("profil_stern", titel=profil["titel"]) if eigenes else profil["titel"], profil["werte"])
            self.profil.setItemData(nummer, tipp(t("profil_eigenes") if eigenes else profil["erklaerung"]), TIPP)
            if eigenes and profil["titel"] == titel:
                self.profil.setCurrentIndex(nummer)

    def werte(self) -> dict:
        """Die Einstellungen von jetzt, so wie sie in einem Profil stehen. Das Ziel gehört nicht dazu."""
        namen = ("version", "system", "route", "ohne_ping", "offen", "grund", "turbo", "automatik")
        return {"ports": self.ports.currentData(), "eigene_ports": self.eigene_ports.text(), "art": self.art.currentData(),
                "tempo": int(self.tempo.currentData()), "intensitaet": self.intensitaet.value(), "extra": self.extra.text(),
                "skripte": [name for name, feld in self.skripte.items() if feld.isChecked()], "einzeln": self._einzeln,
                **{name: getattr(self, name).isChecked() for name in namen}}

    def _speichere_profil(self) -> None:
        name, ja = QInputDialog.getText(self, t("profil_speichern"), t("profil_name"))
        if name := name.strip()[:60] if ja else "":
            andere = [p for p in eigene_profile() if p["titel"] != name]
            if merke_profile([*andere, {"titel": name, "werte": self.werte()}]):
                self._fuelle_profile(name)
                self._nimm_profil()
            else:
                self.hinweis.setText(t("profil_fehler"))

    def _loesche_profil(self) -> None:
        titel = self._profile[self.profil.currentIndex()]["titel"]
        if merke_profile([p for p in eigene_profile() if p["titel"] != titel]):
            self._fuelle_profile()
            self._nimm_profil()
        else:
            self.hinweis.setText(t("profil_fehler"))

    @staticmethod
    def _auswahl(schluessel: str) -> Auswahl:
        feld, erklaerungen = Auswahl(), lade("optionen")
        for nummer, (wert, text) in enumerate(t(schluessel).items()):
            feld.addItem(text, wert)
            option = f"-T{wert}" if schluessel == "profi_tempo" else PORT_OPTIONEN.get(wert, wert)
            feld.setItemData(nummer, tipp(erklaerungen[option]), TIPP)
        return feld

    @staticmethod
    def _zeile(*felder: QWidget, dehnen: bool = True) -> QHBoxLayout:
        zeile = QHBoxLayout()
        zeile.setSpacing(14)
        for feld in felder:
            if hasattr(feld, "setWordWrap"):
                feld.setWordWrap(False)
            zeile.addWidget(feld)
        if dehnen:
            zeile.addStretch()
        return zeile

    def setze(self, werte: dict) -> None:
        """Übernimmt ein Profil aus profi_profile.json. Das Ziel bleibt."""
        self.ports.setCurrentIndex(max(0, self.ports.findData(werte.get("ports", "top1000"))))
        self.eigene_ports.setText(werte.get("eigene_ports", ""))
        self.art.setCurrentIndex(max(0, self.art.findData(werte.get("art", "-sT"))))
        self.tempo.setCurrentIndex(max(0, self.tempo.findData(str(werte.get("tempo", 3)))))
        self.intensitaet.setValue(werte.get("intensitaet", 7))
        for name in ("version", "system", "route", "ohne_ping", "offen", "grund", "turbo", "automatik"):
            getattr(self, name).setChecked(werte.get(name, False))
        for name, feld in self.skripte.items():
            feld.setChecked(name in werte.get("skripte", []))
        self._einzeln = list(werte.get("einzeln", []))
        if "extra" in werte:  # nur eigene Profile bringen Zusatzoptionen mit
            self.extra.setText(werte["extra"])
        self._aktualisiere()

    def setze_nmap(self, nmap: str | None) -> None:
        self._alle_skripte = alle_skripte(nmap)
        self.knopf_skripte.setEnabled(bool(self._alle_skripte))

    def _waehle_skripte(self) -> None:
        auswahl = SkriptAuswahl(self._alle_skripte, self._einzeln, self)
        if auswahl.exec():
            self._einzeln = auswahl.gewaehlt()
            self._aktualisiere()

    def pruefe_genauer(self, ip: str, offen: list[Port]) -> None:
        """Nimmt die gefundenen offenen Türen mit, damit niemand sie abtippen muss."""
        self.eigen.setChecked(False)
        self.automatik.setChecked(False)  # das hier ist schon der genauere Schritt
        self.ziel.setText(ip)
        art = self.art.currentData()
        gruppen = []
        for protokoll, kuerzel in (("tcp", "T:"), ("udp", "U:")):
            ports = [str(p.nummer) for p in offen if p.protokoll == protokoll and p.zustand == "open"]
            if ports and (protokoll == "udp") in (("-sU" in art), art == "-sU"):
                gruppen.append((kuerzel if " " in art else "") + ",".join(ports))
        if gruppen:
            self.ports.setCurrentIndex(self.ports.findData("eigene"))
            self.eigene_ports.setText(",".join(gruppen))
        self.version.setChecked(True)

    def auftrag(self) -> Auftrag | None:
        return next(iter(self.auftraege()), None)

    def auftraege(self) -> list[Auftrag]:
        """Meist ein Befehl. Getippte Befehle können mehrere sein, sie laufen nacheinander."""
        return self._pruefe()[0]

    def _pruefe(self) -> tuple[list[Auftrag], str]:
        return self._pruefe_getippten() if self.eigen.isChecked() else self._pruefe_formular()

    def _pruefe_getippten(self) -> tuple[list[Auftrag], str]:
        """Für getippte Befehle gelten dieselben Regeln wie für die Felder."""
        befehle, fehler, option = lies_befehle(self.eigener.text())
        if fehler:
            return [], t(fehler).format(option=option)
        auftraege = []
        for argumente, namen in befehle:
            ziel = pruefe_profi(" ".join(namen))
            aus_option = Auftrag(argumente, namen).ziele_aus_option
            if not namen and not aus_option:
                return [], t("eigener_ziel_fehlt")
            if namen and not ziel.ziele:
                return [], t(ziel.hinweis)
            if ziel.ipv6 and "-6" not in argumente:
                argumente.insert(0, "-6")
            auftraege.append(Auftrag(argumente, namen, ziel.oeffentlich or aus_option or any(map(ist_oeffentlich, argumente))))
        oeffentlich = any(a.erlaubnis_noetig for a in auftraege)
        if any(self._riskante_skripte(a.argumente) for a in auftraege):
            return auftraege, t("profi_oeffentlich_riskant" if oeffentlich else "profi_riskant")
        return auftraege, t("profi_oeffentlich" if oeffentlich else "profi_gut")

    def _riskante_skripte(self, argumente: list[str]) -> bool:
        """Auch Kategorien und Muster wie http-* können riskante Skripte starten."""
        werte = [a.partition("=")[2] for a in argumente if a.startswith("--script=")]
        werte += [wert for option, wert in zip(argumente, argumente[1:]) if option == "--script"]
        woerter = re.split(r"[\s,()+]+", " ".join(werte))
        risiken = t("skripte_risiken").keys()
        return any(arten & risiken and any(w and (w == "all" or w in arten or fnmatch(name, w)) for w in woerter)
                   for name, arten in self._alle_skripte.items())

    def _pruefe_formular(self) -> tuple[list[Auftrag], str]:
        """Baut den Auftrag oder sagt, was noch nicht passt."""
        ziel = pruefe_profi(self.ziel.text())
        if not ziel.ziele:
            return [], t(ziel.hinweis)
        ports = self.eigene_ports.text().replace(" ", "")
        if self.ports.currentData() == "eigene" and not ports_gueltig(ports):
            return [], t("profi_ports_falsch")
        extra, erlaubt = teile_extra(self.extra.text())
        if not erlaubt:
            return [], t("profi_extra_gesperrt")
        # Auch über die Zusatzoptionen können Ziele dazukommen (-iL Datei, -iR Zufall)
        oeffentlich = ziel.oeffentlich or any(e.lstrip("-").startswith(("iL", "iR")) or ist_oeffentlich(e) for e in extra)
        werte = {
            "ipv6": ziel.ipv6, "ports": self.ports.currentData(), "eigene_ports": ports,
            "art": self.art.currentData(), "tempo": self.tempo.currentData(), "ohne_ping": self.ohne_ping.isChecked(),
            "version": self.version.isChecked(), "intensitaet": self.intensitaet.value(),
            "system": self.system.isChecked(), "route": self.route.isChecked(), "extra": extra,
            "skripte": [name for name, feld in self.skripte.items() if feld.isChecked()],
            "einzeln": self._einzeln, "offen": self.offen.isChecked(), "grund": self.grund.isChecked(),
            "turbo": self.turbo.isChecked(),
        }
        hinweis = "profi_oeffentlich" if oeffentlich else "profi_gut"
        if self.skripte["vuln"].isChecked() or self.skripte["discovery"].isChecked():
            hinweis = "profi_oeffentlich_skripte" if oeffentlich else "profi_skripte_warnung"
        if any(self._alle_skripte.get(name, set()) & t("skripte_risiken").keys() for name in self._einzeln):
            hinweis = "profi_oeffentlich_riskant" if oeffentlich else "profi_riskant"
        return [Auftrag(profi_argumente(werte), ziel.ziele, oeffentlich, self.automatik.isChecked())], t(hinweis)

    def _aktualisiere(self) -> None:
        self.eigene_ports.setEnabled(self.ports.currentData() == "eigene")
        self.automatik.setEnabled(self.ports.currentData() != "keine")
        self.intensitaet.setEnabled(self.version.isChecked() or self.skripte["version"].isChecked())
        self.knopf_skripte.setText(t("skripte_knopf", anzahl=len(self._einzeln)))
        self.hinweis.setText(self._pruefe()[1])
        self.geaendert.emit()

# SPDX-License-Identifier: GPL-3.0-only
"""Lokale Netzwerkadressen, TCP-Selbsttest und wartende Windows-Programme."""

import ctypes as ct
import ipaddress
import struct
import sys
from dataclasses import dataclass
from pathlib import PureWindowsPath

from PySide6.QtCore import QObject, QThreadPool, QTimer, Signal, Slot
from PySide6.QtNetwork import QHostAddress, QNetworkInterface, QNetworkProxy, QTcpServer, QTcpSocket
from PySide6.QtWidgets import (QCheckBox, QHeaderView, QPushButton, QTableWidget,
                               QTableWidgetItem, QVBoxLayout, QWidget)

from netzlupe.daten import lade
from netzlupe.dialoge import textfeld


@dataclass(frozen=True)
class Bindung:
    adresse: str
    port: int
    pid: int
    programm: str

    @property
    def loopback(self):
        ip = ipaddress.ip_address(self.adresse)
        return (getattr(ip, "ipv4_mapped", None) or ip).is_loopback


def _zeilen(daten: bytes, ipv6: bool):
    """MIB_TCP[6]ROW_OWNER_PID. Adressen und Ports liegen in Netzreihenfolge vor."""
    anzahl, = struct.unpack_from("<I", daten)
    for i in range(anzahl):
        start = 4 + i * (56 if ipv6 else 24)
        if ipv6:
            adresse = str(ipaddress.ip_address(daten[start:start + 16]))
            scope = int.from_bytes(daten[start + 16:start + 20], "big")
            if scope:
                adresse += f"%{scope}"
            offset = start + 20
            pid, = struct.unpack_from("<I", daten, start + 52)
        else:
            adresse = str(ipaddress.ip_address(daten[start + 4:start + 8]))
            offset = start + 8
            pid, = struct.unpack_from("<I", daten, start + 20)
        port, = struct.unpack_from(">H", daten, offset)
        yield adresse, port, pid


def _programm(kernel, pid):
    # PROCESS_QUERY_LIMITED_INFORMATION. Geschützte Programme bleiben unbenannt.
    handle = kernel.OpenProcess(0x1000, False, pid)
    if not handle:
        return lade("lokal")["name_unbekannt"]
    try:
        text = ct.create_unicode_buffer(1024)
        laenge = ct.c_uint32(len(text))
        if kernel.QueryFullProcessImageNameW(handle, 0, text, ct.byref(laenge)):
            return PureWindowsPath(text.value).name
        return lade("lokal")["name_unbekannt"]
    finally:
        kernel.CloseHandle(handle)


def lies_bindungen():
    if sys.platform != "win32":
        raise OSError("Nur unter Windows verfügbar")
    kernel = ct.WinDLL("kernel32")
    kernel.OpenProcess.restype = ct.c_void_p
    kernel.CloseHandle.argtypes = [ct.c_void_p]
    kernel.QueryFullProcessImageNameW.argtypes = [ct.c_void_p, ct.c_uint32, ct.c_wchar_p, ct.POINTER(ct.c_uint32)]
    tabelle = ct.WinDLL("iphlpapi").GetExtendedTcpTable
    namen, ergebnis = {}, []
    for familie in (2, 23):  # AF_INET, AF_INET6
        groesse = ct.c_uint32()
        puffer = None
        for _ in range(5):  # Die Liste kann zwischen zwei Aufrufen wachsen.
            code = tabelle(puffer, ct.byref(groesse), False, familie, 3, 0)  # TCP_TABLE_OWNER_PID_LISTENER
            if code == 0:
                break
            if code != 122:  # ERROR_INSUFFICIENT_BUFFER
                raise OSError(code)
            puffer = ct.create_string_buffer(groesse.value)
        else:
            raise OSError("Die Tabelle ändert sich gerade.")
        for adresse, port, pid in _zeilen(puffer.raw, familie == 23):
            if pid not in namen:
                namen[pid] = _programm(kernel, pid)
            ergebnis.append(Bindung(adresse, port, pid, namen[pid]))
    return sorted(ergebnis, key=lambda b: (b.port, b.adresse))


def aktive_adressen():
    flag = QNetworkInterface.InterfaceFlag
    for karte in QNetworkInterface.allInterfaces():
        if not karte.flags() & flag.IsRunning or karte.flags() & flag.IsLoopBack:
            continue
        for eintrag in karte.addressEntries():
            ip = ipaddress.ip_address(eintrag.ip().toString())
            if not (ip.is_loopback or ip.is_unspecified or ip.is_multicast):
                yield karte.humanReadableName(), ip


def adressbericht(adressen):
    zeilen = []
    for name, ip in adressen:
        art = lade("lokal")["nur_direkt"] if ip.is_link_local else f"IPv{ip.version}"
        zeilen.append(f"{name} · {ip} ({art})")
    if not zeilen:
        return lade("lokal")["adressen_leer"]
    return lade("lokal")["adressen_da"].format(liste="\n".join(zeilen))


class Selbsttest(QObject):
    """Eine einzige TCP-Verbindung zwischen zwei eigenen Endpunkten auf 127.0.0.1."""
    fertig = Signal(str)

    def __init__(self, parent):
        super().__init__(parent)
        self.server = QTcpServer(self)
        self.client = QTcpSocket(self)
        direkt = QNetworkProxy(QNetworkProxy.ProxyType.NoProxy)
        self.server.setProxy(direkt)
        self.client.setProxy(direkt)
        self.frist = QTimer(self, singleShot=True, interval=2000)
        self.frist.timeout.connect(self._fehler)
        self.client.errorOccurred.connect(self._fehler)
        self.server.newConnection.connect(self._verbunden)
        self.client.connected.connect(self._verbunden)

    def starte(self):
        hier = QHostAddress("127.0.0.1")
        if not self.server.listen(hier, 0):
            self._fehler()
            return
        self.frist.start()
        self.client.connectToHost(hier, self.server.serverPort())

    def _verbunden(self):
        # Qt kann die Annahme vor dem connected-Signal des Clients melden.
        if not self.client.localPort() or not self.server.hasPendingConnections():
            return
        gegenstelle = self.server.nextPendingConnection()
        if gegenstelle is None:
            return
        passt = gegenstelle.peerPort() == self.client.localPort() and gegenstelle.peerAddress().isLoopback()
        gegenstelle.abort()
        gegenstelle.deleteLater()
        if passt:
            self._beende(lade("lokal")["test_ok"])

    def _fehler(self):
        self._beende(lade("lokal")["test_fehler"])

    def _beende(self, text):
        self.frist.stop()
        self.server.close()
        self.client.abort()
        self.fertig.emit(text)


class LokalePruefung(QWidget):
    fertig = Signal(object)

    def __init__(self):
        super().__init__()
        self._daten = []
        texte = self._texte = lade("lokal")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(textfeld(texte["titel"], "ueberschrift"))
        self.adressen = QPushButton(texte["adressen_knopf"])
        self.adressen.clicked.connect(self._adressen)
        self.netztext = textfeld(art="kontext")
        self.netztext.hide()
        self.verbindung = QPushButton(texte["test_knopf"])
        self.verbindung.clicked.connect(self._teste)
        self.test = Selbsttest(self)
        self.test.fertig.connect(self._fertig)
        self.testtext = textfeld(texte["test_text"])
        for feld in (self.adressen, self.netztext, self.verbindung, self.testtext):
            layout.addWidget(feld)
        layout.addWidget(textfeld(texte["programme_titel"], "schritt"))
        layout.addWidget(textfeld(texte["programme_text"]))
        self.start = QPushButton(texte["liste_knopf"])
        self.start.clicked.connect(self._starte)
        layout.addWidget(self.start)
        self.nur_lokal = QCheckBox(texte["nur_lokal"])
        self.nur_lokal.toggled.connect(self._zeige)
        layout.addWidget(self.nur_lokal)
        self.status = textfeld()
        layout.addWidget(self.status)
        self.liste = QTableWidget(0, 5)
        self.liste.setHorizontalHeaderLabels(texte["spalten"])
        self.liste.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.liste.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.liste.verticalHeader().hide()
        self.liste.setMinimumHeight(190)
        layout.addWidget(self.liste)
        layout.addWidget(textfeld(texte["bindung_text"], "kontext"))
        self.fertig.connect(self._empfange)
        if sys.platform != "win32":
            self.status.setText(texte["nur_windows"])
            self.start.setEnabled(False)

    def _adressen(self):
        self.netztext.setText(adressbericht(aktive_adressen()))
        self.netztext.show()

    def _teste(self):
        self.verbindung.setEnabled(False)
        self.testtext.setText(self._texte["test_laeuft"])
        self.test.starte()

    def _fertig(self, text):
        self.verbindung.setEnabled(True)
        self.testtext.setText(text)

    def hideEvent(self, event):
        if self.test.server.isListening():
            self.test._beende(self._texte["test_ende"])
        super().hideEvent(event)

    def _starte(self):
        self.start.setEnabled(False)
        self.nur_lokal.setEnabled(False)
        self.liste.setRowCount(0)
        self.status.setText(self._texte["liste_laeuft"])
        QThreadPool.globalInstance().start(self._lese)

    def _lese(self):
        try:
            daten = lies_bindungen()
        except (OSError, ValueError, struct.error, AttributeError):
            daten = None
        self.fertig.emit(daten)

    @Slot(object)
    def _empfange(self, daten):
        self.start.setEnabled(True)
        self._daten = daten or []
        self.nur_lokal.setEnabled(daten is not None)
        self._zeige()
        if daten is None:
            self.status.setText(self._texte["liste_fehler"])

    def _zeige(self):
        sichtbar = [b for b in self._daten if not self.nur_lokal.isChecked() or b.loopback]
        self.status.setText(self._texte["anzahl"].format(sichtbar=len(sichtbar), alle=len(self._daten)))
        self.liste.setRowCount(len(sichtbar))
        self.liste.verticalHeader().setDefaultSectionSize(self.fontMetrics().height() + 16)
        for i, b in enumerate(sichtbar):
            werte = (b.programm, b.port, self._texte["nur_hier" if b.loopback else "andere"], b.adresse, b.pid)
            for j, wert in enumerate(werte):
                self.liste.setItem(i, j, QTableWidgetItem(str(wert)))

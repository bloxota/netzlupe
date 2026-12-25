# SPDX-License-Identifier: GPL-3.0-only
"""Findet, startet und stoppt Nmap. Die einzige Stelle, die ein Programm startet."""

import logging
import os
import re
import sys
import tempfile
from pathlib import Path

from PySide6.QtCore import QObject, QProcess, QTimer, Signal

WINDOWS = sys.platform == "win32"
MAC = sys.platform == "darwin"
PROZENT = re.compile(r"About (\d+(?:\.\d+)?)% done")
REST = re.compile(r"\((\d+):(\d\d):(\d\d) remaining\)")
SCHRITT = re.compile(r"^Stats: .* undergoing (.+)")
# Textstücke aus Nmap-Meldungen -> Schlüssel in oberflaeche.json
FEHLER = (
    ("requires root privileges", "keine_adminrechte"),
    ("Operation not permitted", "keine_adminrechte"),
    ("Failed to open device", "npcap_problem"),
    ("Npcap", "npcap_problem"),
    ("Failed to resolve", "ziel_nicht_gefunden"),
)


def finde_nmap() -> str | None:
    """Sucht in den üblichen Ordnern und im PATH, nie im aktuellen Ordner."""
    if WINDOWS:
        name = "nmap.exe"
        ueblich = [os.environ.get(v, "") + r"\Nmap" for v in ("ProgramFiles(x86)", "ProgramFiles")]
    else:
        name = "nmap"
        ueblich = ["/usr/bin", "/usr/local/bin", "/opt/homebrew/bin", "/opt/local/bin"]
    for ordner in [*ueblich, *os.get_exec_path()]:
        datei = Path(ordner) / name
        if datei.is_absolute() and datei.is_file():
            return str(datei)
    return None


def npcap_fehlt() -> bool:
    system = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    return WINDOWS and not any((system / p).is_file() for p in ("Npcap/wpcap.dll", "wpcap.dll"))


def darf_rohpakete() -> bool:
    """Manche Scans brauchen besondere Rechte: Npcap (Windows) oder root (sonst)."""
    return not npcap_fehlt() if WINDOWS else os.geteuid() == 0


def fehler_schluessel(meldung: str) -> str:
    return next((schluessel for teil, schluessel in FEHLER if teil in meldung), "nmap_fehler")


class Scanner(QObject):
    ausgabe = Signal(str)       # originale Nmap-Ausgabe
    schritt = Signal(str)       # was Nmap gerade tut, z. B. "Service Scan"
    fortschritt = Signal(int)   # 0 bis 100, Nmap zählt für jeden Schritt neu
    rest = Signal(int)          # Sekunden, die Nmap für diesen Schritt noch schätzt, -1: unbekannt
    beendet = Signal(str, str)  # "fertig", "abgebrochen" oder "fehler" und dazu die Meldung

    def __init__(self, parent=None):
        super().__init__(parent)
        self._ordner = tempfile.TemporaryDirectory(prefix="netzlupe-", ignore_cleanup_errors=True)
        self.xml_datei = str(Path(self._ordner.name) / "scan.xml")
        self._stopp = False
        self._rest = b""
        self._meldungen = ""
        self._notaus = QTimer(self, singleShot=True, interval=2000)
        self._prozess = QProcess(self)
        self._notaus.timeout.connect(self._prozess.kill)
        self._prozess.setStandardInputFile(QProcess.nullDevice())
        self._prozess.readyReadStandardOutput.connect(self._lies_ausgabe)
        self._prozess.readyReadStandardError.connect(self._lies_meldungen)
        self._prozess.finished.connect(self._fertig)
        self._prozess.errorOccurred.connect(self._startfehler)

    @property
    def laeuft(self) -> bool:
        return self._prozess.state() != QProcess.ProcessState.NotRunning

    def starte(self, programm: str, argumente: list[str]) -> None:
        if self.laeuft:
            return
        Path(self.xml_datei).unlink(missing_ok=True)  # nie ein altes Ergebnis zeigen
        self._stopp, self._rest, self._meldungen = False, b"", ""
        logging.info("Start: %s %s", programm, argumente)
        self._prozess.start(programm, argumente)  # Argumentliste, keine Shell

    def stoppe(self) -> None:
        if not self.laeuft:
            return
        self._stopp = True
        if WINDOWS:
            self._prozess.kill()  # Konsolenprogramme reagieren hier nicht auf terminate()
        else:
            self._prozess.terminate()
            self._notaus.start()  # falls Nmap nicht von selbst aufhört

    def beende_sofort(self) -> None:
        """Beim Schließen des Fensters: kein Nmap im Hintergrund zurücklassen."""
        self._stopp = True
        if self.laeuft:
            self._prozess.kill()
            self._prozess.waitForFinished(2000)

    def _lies_ausgabe(self) -> None:
        self._rest += self._prozess.readAllStandardOutput().data()
        *zeilen, self._rest = self._rest.split(b"\n")
        for zeile in zeilen:
            text = zeile.decode("utf-8", errors="replace").rstrip("\r")
            self.ausgabe.emit(text)
            if treffer := SCHRITT.search(text):
                self.schritt.emit(treffer[1])
            if treffer := PROZENT.search(text):
                zeit = REST.search(text)
                self.rest.emit(int(zeit[1]) * 3600 + int(zeit[2]) * 60 + int(zeit[3]) if zeit else -1)
                self.fortschritt.emit(int(float(treffer[1])))

    def _lies_meldungen(self) -> None:
        text = self._prozess.readAllStandardError().data().decode("utf-8", errors="replace")
        self._meldungen += text
        if text.strip():
            self.ausgabe.emit(text.strip())

    def _fertig(self, code: int, art: QProcess.ExitStatus) -> None:
        self._notaus.stop()  # sonst träfe er einen schnell neu gestarteten Scan
        self._lies_ausgabe()
        self._lies_meldungen()
        logging.info("Ende: Code %s, Stopp %s, Meldungen: %s", code, self._stopp, self._meldungen.strip())
        if self._stopp:
            self.beendet.emit("abgebrochen", "")
        elif code == 0 and art == QProcess.ExitStatus.NormalExit:
            self.beendet.emit("fertig", self._meldungen)
        else:
            self.beendet.emit("fehler", self._meldungen)

    def _startfehler(self, fehler: QProcess.ProcessError) -> None:
        if fehler == QProcess.ProcessError.FailedToStart:  # alles andere meldet _fertig
            logging.error("Nmap startet nicht: %s", self._prozess.errorString())
            self.beendet.emit("fehler", self._prozess.errorString())

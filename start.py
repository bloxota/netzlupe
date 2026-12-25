# SPDX-License-Identifier: GPL-3.0-only
"""Startet Netzlupe: python start.py"""

import sys
from pathlib import Path

from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication, QMessageBox

from netzlupe.daten import TextFehler
from netzlupe.fenster import Fenster


def main() -> int:
    if sys.platform == "win32":
        from ctypes import windll

        # Eigenes Symbol in der Taskleiste statt gemeinsamer Python-Gruppe.
        windll.shell32.SetCurrentProcessExplicitAppUserModelID("Netzlupe.Desktop")
    app = QApplication(sys.argv)
    app.setApplicationName("Netzlupe")
    app.setWindowIcon(QIcon(str(Path(__file__).parent / "netzlupe" / "netzlupe.ico")))
    app.setStyle("Fusion")  # sieht auf Windows, Linux und macOS gleich aus
    try:
        fenster = Fenster()
    except (TextFehler, KeyError) as fehler:
        # Ohne Texte gibt es kein Fenster, deshalb ausnahmsweise eine Meldung
        QMessageBox.warning(None, "Netzlupe", f"Eine Textdatei lässt sich nicht lesen:\n\n{fehler}")
        return 1
    fenster.show()
    fenster.zeige_einfuehrung_beim_ersten_mal()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())

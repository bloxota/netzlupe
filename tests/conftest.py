# SPDX-License-Identifier: GPL-3.0-only
import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")  # Tests öffnen keine sichtbaren Fenster

import pytest
from PySide6.QtCore import QDeadlineTimer
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from netzlupe import daten


@pytest.fixture(scope="session")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture(autouse=True)
def eigener_ordner(tmp_path, monkeypatch):
    """Tests schreiben nie in die echten Einstellungen."""
    monkeypatch.setattr(daten, "ordner", lambda: tmp_path / "daten")


@pytest.fixture
def beispiele():
    return Path(__file__).parent / "beispiele"


@pytest.fixture
def warte():
    def _warte(bedingung, sekunden=15):
        ende = QDeadlineTimer(sekunden * 1000)
        while not bedingung():
            assert not ende.hasExpired(), "Zeit abgelaufen"
            QTest.qWait(10)
    return _warte

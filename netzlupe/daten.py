# SPDX-License-Identifier: GPL-3.0-only
"""Texte (JSON), Einstellungen und Logdatei."""

import json
import logging
from functools import cache
from logging.handlers import RotatingFileHandler
from pathlib import Path

from PySide6.QtCore import QSettings, QStandardPaths

TEXTE = Path(__file__).parent / "texte"
MAX_LIEBLINGE = 20


class TextFehler(Exception):
    """Eine JSON-Datei fehlt oder ist kaputt, z. B. nach dem Bearbeiten."""


@cache
def lade(name: str):
    datei = TEXTE / f"{name}.json"
    try:
        return json.loads(datei.read_text(encoding="utf-8"))
    except (OSError, ValueError) as fehler:
        raise TextFehler(f"{datei}\n{fehler}") from fehler


def t(schluessel: str, **werte):
    """Holt einen Text und setzt Werte ein, z. B. t("fazit_geraete", anzahl=5)."""
    text = lade("oberflaeche")[schluessel]
    return text.format(**werte) if werte else text


def ordner() -> Path:
    """Eigener Ordner im Benutzerprofil, siehe PRUEFEN.md."""
    ort = QStandardPaths.StandardLocation.AppLocalDataLocation
    return Path(QStandardPaths.writableLocation(ort))


def einstellungen() -> QSettings:
    return QSettings(str(ordner() / "einstellungen.ini"), QSettings.Format.IniFormat)


def lieblinge() -> list[str]:
    """Gemerkte Ziele. Stehen nur in der eigenen Einstellungsdatei."""
    try:
        werte = json.loads(einstellungen().value("lieblinge", "[]"))
    except (TypeError, ValueError):
        return []
    return [w for w in werte if isinstance(w, str)][:MAX_LIEBLINGE] if isinstance(werte, list) else []


def merke_lieblinge(ziele: list[str]) -> None:
    einstellungen().setValue("lieblinge", json.dumps(ziele[-MAX_LIEBLINGE:]))


def eigene_profile() -> list[dict]:
    """Selbst gespeicherte Profi-Profile. Was nicht passt, wird übergangen."""
    try:
        profile = json.loads((ordner() / "eigene_profile.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [p for p in profile if _profil_passt(p)] if isinstance(profile, list) else []


def _profil_passt(p) -> bool:
    arten = {"ports": str, "eigene_ports": str, "art": str, "tempo": int, "intensitaet": int, "extra": str,
             "skripte": list, "einzeln": list}
    return (isinstance(p, dict) and isinstance(p.get("titel"), str) and isinstance(p.get("werte"), dict)
            and all(isinstance(wert, arten.get(name, bool)) for name, wert in p["werte"].items())
            and all(isinstance(s, str) for name in ("skripte", "einzeln") for s in p["werte"].get(name, [])))


def merke_profile(profile: list[dict]) -> bool:
    """False, wenn wir nicht schreiben dürfen."""
    try:
        ordner().mkdir(parents=True, exist_ok=True)
        (ordner() / "eigene_profile.json").write_text(json.dumps(profile, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError as fehler:
        logging.error("Eigene Profile: %s", fehler)
        return False
    return True


def notizen() -> dict[str, str]:
    """Eigene Notizen, Adresse -> Text. Liegen nur auf diesem Computer."""
    try:
        werte = json.loads((ordner() / "notizen.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {ip: text for ip, text in werte.items() if isinstance(text, str)} if isinstance(werte, dict) else {}


def merke_notiz(ip: str, text: str) -> bool:
    """Ein leerer Text löscht die Notiz. False, wenn wir nicht schreiben dürfen."""
    werte = {**notizen(), ip: text.strip()[:2000]}
    try:
        ordner().mkdir(parents=True, exist_ok=True)
        inhalt = json.dumps({k: v for k, v in werte.items() if v}, ensure_ascii=False, indent=2)
        (ordner() / "notizen.json").write_text(inhalt, encoding="utf-8")
    except OSError as fehler:
        logging.error("Notizen: %s", fehler)
        return False
    return True


def starte_log() -> bool:
    """Gibt False zurück, wenn wir nicht schreiben dürfen. Die App läuft dann trotzdem."""
    try:
        ordner().mkdir(parents=True, exist_ok=True)
        if any(isinstance(h, RotatingFileHandler) for h in logging.getLogger().handlers):
            return True  # ein zweites Fenster schreibt in dasselbe Protokoll
        ziel = RotatingFileHandler(ordner() / "netzlupe.log", maxBytes=500_000, backupCount=1, encoding="utf-8")
    except OSError:
        logging.disable()
        return False
    logging.basicConfig(level=logging.INFO, handlers=[ziel], format="%(asctime)s %(levelname)s %(message)s")
    return True

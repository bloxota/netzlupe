# SPDX-License-Identifier: GPL-3.0-only
"""Baut die Argumentliste für Nmap. Hier wird nichts gestartet."""

import re
import shlex
from dataclasses import dataclass

from PySide6.QtCore import QProcess

from netzlupe.daten import lade
from netzlupe.ergebnis import Scan

PORTS = {"top100": ["-F"], "top1000": [], "alle": ["-p-"], "keine": ["-sn"]}
# Diese Skripte starten die Kategorien nie, man muss sie einzeln ankreuzen: Sie können schaden, senden Daten an Fremde (external)
# oder fragen das ganze Netz statt nur das gewählte Ziel (broadcast)
RISKANT = "not (dos or exploit or brute or external or broadcast)"
SCHALTER = {"offen": ["--open"], "grund": ["--reason"], "turbo": ["--min-rate", "1000"]}
# Für den automatischen zweiten Schritt: alle von Nmap als "safe" eingestuft. Nmap startet davon nur, was zum gefundenen Dienst passt
AUTOMATIK = ["http-headers", "http-security-headers", "ldap-rootdse", "nfs-showmount", "redis-info", "smb-protocols",
             "smb-vuln-ms17-010", "ssh2-enum-algos"]
AUTOMATIK_HOECHSTENS = 500  # mehr offene Türen hat kaum ein Gerät, dann antwortet eher eine Firewall
RECHTE = {"-sS", "-sU", "-sA", "-sF", "-sN", "-sX", "-sY", "-O", "-A", "--traceroute"}

# Nach diesen Optionen kommt immer noch ein Wert. test_echt.py vergleicht die Liste mit dem installierten Nmap
MIT_WERT = set("""-p -T -b -D -e -g -S -sI -iL -iR -oN -oG -oS -oX -oA --top-ports --port-ratio --exclude --exclude-ports
    --excludefile --script --script-args --script-args-file --script-help --script-timeout --version-intensity --max-os-tries
    --min-rate --max-rate --max-retries --host-timeout --scan-delay --max-scan-delay --min-hostgroup --max-hostgroup
    --min-parallelism --max-parallelism --min-rtt-timeout --max-rtt-timeout --initial-rtt-timeout --stats-every --dns-servers
    --scanflags --mtu --source-port --proxies --data --data-string --data-length --ip-options --ttl --spoof-mac --resume
    --stylesheet --datadir --servicedb --versiondb --nsock-engine""".split())
# Zusammengeschriebenes wie -p80, -sCV, -T4, -vv, -PS22 oder -O2
KURZ = re.compile(r"-(p.+|T\w+|s[A-Z]+|v+\d*|d+\d*|P[A-Z0][\d,-]*|O\d|f+|[bDegS].+)", re.ASCII)


@dataclass(frozen=True)
class Auftrag:
    """Ein fertig geprüfter Scan-Wunsch aus einer der beiden Ansichten."""
    argumente: list[str]
    ziele: list[str]
    erlaubnis_noetig: bool = False
    automatik: bool = False  # danach die gefundenen Türen genauer prüfen, siehe folge()

    @property
    def braucht_rechte(self) -> bool:
        # -s darf mehrere Buchstaben haben, z. B. -sSV
        return any(a in RECHTE or re.fullmatch(r"-s[A-Z]*[SUAFNXYMWOZI][A-Z]*", a) for a in self.argumente)

    @property
    def ziele_aus_option(self) -> bool:
        return bool({"-iL", "-iR"} & set(self.argumente))


def baue(auftrag: Auftrag, xml_datei: str) -> list[str]:
    """Eine Liste statt einer Textzeile: Jedes Teil kommt genau so bei Nmap an."""
    if not (auftrag.ziele or auftrag.ziele_aus_option) or any(not z or z.startswith("-") for z in auftrag.ziele):
        raise ValueError("Ungültiges Ziel")
    # --stats-every: regelmäßiger Fortschritt, -oX: Ergebnis als XML-Datei
    return [*auftrag.argumente, "--stats-every", "2s", "-oX", xml_datei, *auftrag.ziele]


def profi_argumente(w: dict) -> list[str]:
    """Übersetzt die Felder der Profi-Ansicht in Nmap-Optionen."""
    argumente = ["-6"] if w["ipv6"] else []
    if w["ports"] == "eigene":
        argumente += [*w["art"].split(), "-p", w["eigene_ports"]]
    elif w["ports"] == "keine":
        argumente += ["-sn"]
    else:
        argumente += [*w["art"].split(), *PORTS[w["ports"]]]
    if w["ohne_ping"]:
        argumente.append("-Pn")
    if w["ports"] != "keine":  # ohne Ports gibt es keine Dienste und kein System zu erkennen
        # Die Kategorie "version" lässt sich nicht einzeln wählen, sie läuft mit -sV
        if w["version"] or "version" in w["skripte"]:
            argumente += ["-sV", "--version-intensity", str(w["intensitaet"])]
        if w["system"]:
            argumente.append("-O")
    if w["route"]:
        argumente.append("--traceroute")
    skripte = list(w.get("einzeln", []))  # einzeln angekreuzte Skripte
    if kategorien := [s for s in w["skripte"] if s != "version"]:
        skripte.insert(0, f"({' or '.join(kategorien)}) and {RISKANT}")
    if skripte:
        argumente += ["--script", ",".join(skripte)]
    for name, optionen in SCHALTER.items():
        argumente += optionen if w.get(name) else []
    return [*argumente, f"-T{w['tempo']}", *w["extra"]]


def folge(auftrag: Auftrag, scan: Scan) -> Auftrag | None:
    """Der zweite Schritt der Automatik: nur die Geräte und Türen, die im ersten sicher offen waren."""
    geraete = [g for g in scan.geraete if any(p.zustand == "open" for p in g.ports)]
    offen = {art: sorted({p.nummer for g in geraete for p in g.ports if p.zustand == "open" and p.protokoll == art})
             for art in ("tcp", "udp")}
    if not 0 < len(offen["tcp"]) + len(offen["udp"]) <= AUTOMATIK_HOECHSTENS:
        return None
    argumente = ["-6"] if "-6" in auftrag.argumente else []
    if offen["tcp"]:
        argumente.append("-sS" if auftrag.braucht_rechte else "-sT")
    if offen["udp"]:
        argumente.append("-sU")
    ports = ",".join(f"{kuerzel}:{','.join(map(str, offen[art]))}" for art, kuerzel in (("tcp", "T"), ("udp", "U")) if offen[art])
    argumente += ["-p", ports, "-Pn", "-sV"]
    if auftrag.braucht_rechte:
        argumente.append("-O")
    argumente += ["--script", ",".join([f"(default) and {RISKANT}", *AUTOMATIK]), "--script-timeout", "2m"]
    argumente += [a for a in auftrag.argumente if re.fullmatch("-T[0-5]", a)][-1:]
    # Ein Name bleibt ein Name, sonst zeigt mancher Webserver eine andere Seite
    name = len(auftrag.ziele) == 1 and "/" not in auftrag.ziele[0] and re.search("[a-zA-Z:]", auftrag.ziele[0])
    return Auftrag(argumente, auftrag.ziele if name else [g.ip for g in geraete])


def _erklaerung(option: str, texte: dict[str, str]) -> str:
    """Kennt auch zusammengeschriebene Werte wie -p80, -PS22 oder -vv."""
    kurz = re.match(r"(-p(?!-)|-P[SAUYO]|-[vd])(?=[\d,:TUS-]|\1|[vd]+$)", option)
    return texte.get(option) or texte.get(kurz[1] if kurz else "") or texte["unbekannt"]


def erklaere(argumente: list[str], ziele: list[str], texte: dict[str, str]) -> list[tuple[str, str]]:
    """Zerlegt den Befehl in Optionen und sagt zu jeder in einfachen Worten, was sie tut."""
    teile: list[str] = []
    for argument in argumente:
        if argument.startswith("-") or not teile:
            teile.append(argument)
        else:  # ein Wert gehört zur Option davor, z. B. -p 80
            teile[-1] += f" {argument}"
    erklaert = [(teil, _erklaerung(re.split("[ =]", teil)[0], texte)) for teil in teile]
    return [*erklaert, (" ".join(ziele), texte["ziel"])] if ziele else erklaert


def zerlege(zeile: str) -> list[str]:
    """Macht aus dem Befehl in einer Ergebnisdatei wieder eine Liste. Sie wird nur angezeigt, nie gestartet."""
    return QProcess.splitCommand(zeile.replace("\\\\", "\\"))  # Nmap verdoppelt dort jeden Backslash


def trenne_ziele(argumente: list[str]) -> tuple[list[str], list[str]]:
    """Trennt Optionen und Ziele. Die App schreibt die Ziele immer hinter -oX und den Dateinamen."""
    if "-oX" in argumente[:-2]:
        ende = argumente.index("-oX") + 2
    else:  # fremde Datei: am Ende steht meist ein einzelnes Ziel
        ende = len(argumente) - bool(argumente and re.search(r"^[^-].*[.:]|^localhost$", argumente[-1]))
    return argumente[:ende], argumente[ende:]


def ports_gueltig(text: str) -> bool:
    """Zum Beispiel: 22,80,8000-8100 oder T:80,U:53"""
    for teil in text.split(","):
        treffer = re.fullmatch(r"(?:[TU]:)?(\d{1,5})(?:-(\d{1,5}))?", teil, re.ASCII)
        if not treffer or not 0 <= int(treffer[1]) <= int(treffer[2] or treffer[1]) <= 65535:
            return False
    return True


def teile_extra(text: str) -> tuple[list[str], bool]:
    """Zerlegt das Feld für Zusatzoptionen. Zweiter Wert: Ist alles erlaubt?

    Gesperrt ist nur, was die App selbst für ihr Ergebnis braucht."""
    teile = QProcess.splitCommand(text)
    return teile, not _gesperrt(teile)


def _gesperrt(teile: list[str]) -> bool:
    gesperrt = ("-oX", "-oA", "-resu")  # Nmap versteht auch die Abkürzung --resu
    return any(f"-{t.lstrip('-')}".startswith(gesperrt) for t in teile if t.startswith("-"))


def lies_befehle(text: str) -> tuple[list[tuple[list[str], list[str]]], str, str]:
    """Zerlegt selbst getippte Befehle in Optionen und Ziele. Mehrere trennt ein Strichpunkt. Es läuft nie eine Shell.

    Der zweite Wert ist ein Hinweis aus oberflaeche.json oder leer, der dritte die Option, um die es geht."""
    leser = shlex.shlex(text, posix=True, punctuation_chars=";")
    leser.whitespace_split, leser.escape, leser.commenters = True, "", ""  # so bleibt C:\\ordner heil
    befehle: list[list[str]] = [[]]
    try:
        for teil in leser:
            if set(teil) == {";"}:
                befehle.append([])
            else:
                befehle[-1].append(teil)
    except ValueError:
        return [], "eigener_anfuehrung", ""
    befehle = [teile for teile in befehle if teile]
    fertig = []
    for teile in befehle:
        if teile[0] == "sudo":
            teile.pop(0)
        if teile and teile[0].lower() in ("nmap", "nmap.exe"):
            teile.pop(0)
        elif len(befehle) > 1:
            return [], "eigener_nur_nmap", ""
        if not teile:
            return [], "eigener_leer", ""
        argumente, ziele, fehler, option = _lies_teile(teile)
        if fehler:
            return [], fehler, option
        fertig.append((argumente, ziele))
    return fertig, "" if fertig else "eigener_leer", ""


def _lies_teile(teile: list[str]) -> tuple[list[str], list[str], str, str]:
    if _gesperrt(teile):
        return [], [], "profi_extra_gesperrt", ""
    bekannt = MIT_WERT | {o for o in lade("optionen") if o.startswith("-")}
    argumente, ziele = [], []
    while teile:
        teil = teile.pop(0)
        if not teil.startswith("-"):
            ziele.append(teil)
            continue
        name, _, wert = teil.partition("=")
        lang = f"--{name.lstrip('-')}".replace("_", "-")  # Nmap versteht auch --max_retries und -script
        if len(name) > 3 and lang in bekannt:
            name = lang
        if name not in bekannt and not KURZ.fullmatch(teil):
            return [], [], "eigener_unbekannt", teil
        if name not in MIT_WERT or wert:
            argumente.append(f"{name}={wert}" if wert and name in bekannt else teil)
        elif not teile:
            return [], [], "eigener_wert_fehlt", teil
        elif name == "-T":
            argumente.append(f"-T{teile.pop(0)}")
        else:
            argumente += [name, teile.pop(0)]
    return argumente, ziele, "", ""

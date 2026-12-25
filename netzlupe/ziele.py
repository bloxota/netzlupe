# SPDX-License-Identifier: GPL-3.0-only
"""Findet das eigene Netz und prüft, ob ein Ziel erlaubt ist."""

import ipaddress
import re
from dataclasses import dataclass

from PySide6.QtNetwork import QAbstractSocket, QNetworkInterface

MAX_ADRESSEN = 1024  # größere Netze dauern in der einfachen Ansicht zu lange
VIRTUELL = ("vethernet", "virtual", "vmware", "docker", "veth", "br-", "virbr", "vboxnet", "vmnet", "bridge10", "tun", "tap", "wsl",
            "vpn", "wireguard", "tailscale", "zerotier")
# Namen, die nur im eigenen Netz oder in Übungslabs vorkommen
LOKAL = (".local", ".lan", ".home.arpa", ".internal", ".fritz.box", ".thm", ".htb")
TEIL = r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
NAME = re.compile(rf"(?=.*[A-Za-z]){TEIL}(\.{TEIL})*")


@dataclass(frozen=True)
class EigenesNetz:
    ip: str
    netz: ipaddress.IPv4Network
    adapter: str

    @property
    def virtuell(self) -> bool:
        return any(v in self.adapter.lower() for v in VIRTUELL)

    @property
    def vorschlag(self) -> str:
        """Das ganze Netz, bei sehr großen Netzen nur die 256 Adressen rund um uns."""
        if self.netz.num_addresses <= MAX_ADRESSEN:
            return str(self.netz)
        return str(ipaddress.ip_network(f"{self.ip}/24", strict=False))


@dataclass(frozen=True)
class Pruefung:
    ziel: str | None  # geprüftes Ziel für Nmap, oder None
    hinweis: str      # Schlüssel für den Text in oberflaeche.json
    oeffentlich: bool = False
    ipv6: bool = False


def eigene_netze() -> list[EigenesNetz]:
    """Liest die Netze der eigenen Netzwerkkarten. Sendet dabei nichts."""
    gefunden = []
    for karte in QNetworkInterface.allInterfaces():
        if not karte.flags() & QNetworkInterface.InterfaceFlag.IsRunning:
            continue
        for eintrag in karte.addressEntries():
            if eintrag.ip().protocol() != QAbstractSocket.NetworkLayerProtocol.IPv4Protocol:
                continue
            netz = netz_aus(eintrag.ip().toString(), eintrag.prefixLength(), karte.humanReadableName())
            if netz:
                gefunden.append(netz)
    # Echte Karten zuerst, virtuelle und VPNs nach hinten: Dort sind oft fremde Geräte
    return sorted(gefunden, key=lambda n: n.virtuell)


def netz_aus(ip: str, prefix: int, adapter: str) -> EigenesNetz | None:
    """Nimmt nur private Netze an, in denen auch andere Geräte sein können."""
    adresse = ipaddress.ip_address(ip)
    if not adresse.is_private or adresse.is_loopback or adresse.is_link_local or not 8 <= prefix <= 30:
        return None
    return EigenesNetz(ip, ipaddress.ip_network(f"{ip}/{prefix}", strict=False), adapter)


def pruefe_einfach(text: str, netze: list[EigenesNetz]) -> Pruefung:
    """Einfache Ansicht: nur dieser Computer oder Adressen im eigenen Netz.

    Zurück kommt nie der getippte Text, sondern die neu geschriebene Adresse.
    So kann niemand über das Zielfeld Nmap-Optionen einschleusen.
    """
    text = text.strip()
    if not text:
        return Pruefung(None, "ziel_leer")
    if text.lower() in ("localhost", "127.0.0.1"):
        return Pruefung("127.0.0.1", "ziel_ich")
    try:
        netz = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return Pruefung(None, "ziel_unlesbar")
    if not any(netz.version == 4 and netz.subnet_of(n.netz) for n in netze):
        return Pruefung(None, "ziel_fremd" if netze else "ziel_kein_netz")
    if netz.num_addresses > MAX_ADRESSEN:
        return Pruefung(None, "ziel_zu_gross")
    if netz.num_addresses == 1:
        return Pruefung(str(netz.network_address), "ziel_geraet")
    return Pruefung(str(netz), "ziel_netz")


@dataclass(frozen=True)
class ProfiPruefung:
    ziele: list[str]     # leer, wenn etwas nicht stimmt
    hinweis: str
    oeffentlich: bool = False
    ipv6: bool = False


def pruefe_profi(text: str) -> ProfiPruefung:
    """Profi-Ansicht: IP, Hostname, Bereich, CIDR und IPv6, mehrere mit Leerzeichen."""
    ziele = text.split()
    if not ziele:
        return ProfiPruefung([], "profi_leer")
    arten = [_art(z) for z in ziele]
    if None in arten:
        return ProfiPruefung([], "profi_unlesbar")
    if len({ipv6 for _, ipv6 in arten if ipv6 is not None}) > 1:
        return ProfiPruefung([], "profi_gemischt")
    oeffentlich = any(o for o, _ in arten)
    hinweis = "profi_oeffentlich" if oeffentlich else "profi_gut"
    return ProfiPruefung(ziele, hinweis, oeffentlich, any(ipv6 for _, ipv6 in arten))


def ist_oeffentlich(ziel: str) -> bool:
    art = _art(ziel)
    return art is not None and art[0]


def _art(ziel: str) -> tuple[bool, bool | None] | None:
    """(öffentlich?, IPv6?) oder None, wenn das kein Ziel ist. Bei Namen ist IPv6 offen."""
    if ziel.startswith("-") or len(ziel) > 253:
        return None
    adresse, _, zone = ziel.partition("%")  # z. B. fe80::1%eth0
    if zone and not re.fullmatch(r"[\w.-]+", zone, re.ASCII):
        return None
    try:
        netz = ipaddress.ip_network(adresse, strict=False)
        return not netz.is_private, netz.version == 6
    except ValueError:
        pass
    if zone:
        return None
    oktette = [_oktett(o) for o in ziel.split(".")]
    if len(oktette) == 4 and all(oktette):
        paare = ((a, b) for a in oktette[0] for b in oktette[1])
        return any(not ipaddress.ip_network(f"{a}.{b}.0.0/16").is_private for a, b in paare), False
    if NAME.fullmatch(ziel):
        name = ziel.lower()
        # 0x8080808 ist kein Name, sondern eine andere Schreibweise für 8.8.8.8
        lokal = ("." not in name and not name.startswith("0x")) or f".{name}".endswith(LOKAL)
        return not lokal, None
    return None


def _oktett(text: str) -> set[int]:
    """Nmap-Schreibweise für einen Teil der Adresse: 5, 1-50, 1,3,7 oder *"""
    werte = set()
    for teil in text.replace("*", "0-255").split(","):
        treffer = re.fullmatch(r"(\d{1,3})(?:-(\d{1,3}))?", teil, re.ASCII)
        if not treffer or not int(treffer[1]) <= int(treffer[2] or treffer[1]) <= 255:
            return set()
        werte.update(range(int(treffer[1]), int(treffer[2] or treffer[1]) + 1))
    return werte

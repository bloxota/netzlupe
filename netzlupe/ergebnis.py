# SPDX-License-Identifier: GPL-3.0-only
"""Liest das Nmap-XML sicher ein und macht daraus einfache Python-Objekte."""

from dataclasses import dataclass, field
from io import BytesIO
from xml.etree.ElementTree import Element, ParseError, SubElement, tostring

from defusedxml import DefusedXmlException
from defusedxml.ElementTree import parse


class ErgebnisFehler(Exception):
    """Die Datei ist kaputt oder kein Nmap-Ergebnis."""


UNLESBAR = (ParseError, DefusedXmlException, OSError, ValueError, LookupError)


@dataclass
class Port:
    nummer: int
    protokoll: str
    zustand: str      # "open" oder "open|filtered" (vielleicht offen)
    dienst: str = ""
    programm: str = ""
    version: str = ""
    erkannt: bool = False  # True: Nmap hat nachgefragt. False: nur aus der Portnummer geraten
    skripte: list[str] = field(default_factory=list)  # Ausgaben von NSE-Skripten


@dataclass
class Geraet:
    ip: str
    name: str = ""
    hersteller: str = ""
    system: str = ""
    system_prozent: int = 0
    ports: list[Port] = field(default_factory=list)
    skripte: list[str] = field(default_factory=list)
    weg: list[tuple[int, str]] = field(default_factory=list)  # Traceroute: Schritt und Adresse


@dataclass
class Scan:
    geraete: list[Geraet]
    ports_geprueft: bool
    geprueft: dict[str, set[int]] = field(default_factory=dict)  # Protokoll -> geprüfte Ports
    start: str = ""
    befehl: str = ""


def lies_xml(pfad: str) -> Scan:
    try:
        wurzel = parse(pfad).getroot()
        if wurzel.tag != "nmaprun":
            raise ErgebnisFehler("Kein Nmap-Ergebnis")
        geraete = [_geraet(h) for h in wurzel.iter("host") if _attribut(h, "status", "state") == "up"]
        geprueft = {s.get("protocol", ""): _portliste(s.get("services", "")) for s in wurzel.findall("scaninfo")}
    except UNLESBAR as fehler:
        raise ErgebnisFehler(str(fehler)) from fehler
    # "scaninfo" schreibt Nmap nur, wenn auch Ports geprüft wurden
    return Scan(geraete, wurzel.find("scaninfo") is not None, geprueft, wurzel.get("startstr", ""), wurzel.get("args", ""))


def verbinde(alt: bytes, neu: bytes) -> bytes:
    """Macht aus zwei Ergebnissen eins. Was nur im ersten steht, geht nicht verloren, sonst gilt das zweite."""
    try:
        a, n = (parse(BytesIO(xml)).getroot() for xml in (alt, neu))
        if a.tag != "nmaprun" or n.tag != "nmaprun":
            raise ErgebnisFehler("Kein Nmap-Ergebnis")
        _verbinde_scaninfo(a, n)
        neue = {_adresse(h): h for h in n.findall("host")}
        for host in a.findall("host"):
            gegenstueck = neue.get(_adresse(host))
            if gegenstueck is None:
                n.append(host)
            elif _attribut(gegenstueck, "status", "state") != "up":
                n.remove(gegenstueck)
                n.append(host)
            else:
                _verbinde_geraet(host, gegenstueck)
        n.set("args", f"{a.get('args', '')}\n{n.get('args', '')}".strip())  # ein Befehl je Zeile
        for name in ("start", "startstr"):
            n.set(name, a.get(name, ""))
        return tostring(n, encoding="utf-8", xml_declaration=True)
    except UNLESBAR as fehler:
        raise ErgebnisFehler(str(fehler)) from fehler


def _adresse(host: Element) -> str:
    return next((a.get("addr", "") for a in host.findall("address") if a.get("addrtype") != "mac"), "")


def _verbinde_scaninfo(a: Element, n: Element) -> None:
    neue = {s.get("protocol"): s for s in n.findall("scaninfo")}
    for alte in a.findall("scaninfo"):
        ziel = neue.get(alte.get("protocol"))
        if ziel is None:
            n.insert(0, alte)
        else:
            ports = ",".join(filter(None, (alte.get("services"), ziel.get("services"))))
            ziel.set("services", ports)
            ziel.set("numservices", str(len(_portliste(ports))))


def _verbinde_geraet(a: Element, n: Element) -> None:
    for tag in ("hostnames", "os", "trace", "hostscript"):  # ganze Abschnitte, die im zweiten Ergebnis fehlen
        altes, neues = a.find(tag), n.find(tag)
        if altes is not None and len(altes) and (neues is None or not len(neues)):
            if neues is not None:
                n.remove(neues)
            n.append(altes)
    arten = {adresse.get("addrtype") for adresse in n.findall("address")}
    n.extend([adresse for adresse in a.findall("address") if adresse.get("addrtype") not in arten])
    ports = n.find("ports")
    if ports is None:
        ports = SubElement(n, "ports")
    neue = {(p.get("protocol"), p.get("portid")): p for p in ports.findall("port")}
    for port in a.findall("ports/port"):
        neuer = neue.get((port.get("protocol"), port.get("portid")))
        if neuer is None:
            ports.append(port)
        elif _attribut(port, "state", "state") == "open" != _attribut(neuer, "state", "state"):
            ports.remove(neuer)
            ports.append(port)
        else:
            _verbinde_port(port, neuer)


def _verbinde_port(a: Element, n: Element) -> None:
    dienst, neuer = a.find("service"), n.find("service")
    if dienst is not None and (neuer is None or dienst.get("method") == "probed" != neuer.get("method")):
        if neuer is not None:
            n.remove(neuer)
        n.append(dienst)
    namen = {s.get("id") for s in n.findall("script")}
    n.extend([s for s in a.findall("script") if s.get("id") not in namen])


def _portliste(text: str) -> set[int]:
    """Zum Beispiel "22,80,8000-8100". Mehr als 65535 gibt es nicht, auch wenn eine Datei das behauptet."""
    ports: set[int] = set()
    for teil in filter(None, text.split(",")):
        von, _, bis = teil.partition("-")
        ports.update(range(max(0, int(von)), min(65535, int(bis or von)) + 1))
    return ports


def _attribut(element: Element, pfad: str, name: str) -> str:
    kind = element.find(pfad)
    return kind.get(name, "") if kind is not None else ""


def _geraet(host: Element) -> Geraet:
    # Manche Router melden als Namen nur einen Punkt. Das ist kein Name.
    geraet = Geraet(ip="", name=_attribut(host, "hostnames/hostname", "name").strip("."))
    for adresse in host.findall("address"):
        if adresse.get("addrtype") == "mac":
            geraet.hersteller = adresse.get("vendor", "")
        else:
            geraet.ip = adresse.get("addr", "")
    treffer = max(host.findall("os/osmatch"), key=lambda o: int(o.get("accuracy", 0)), default=None)
    if treffer is not None:
        geraet.system = treffer.get("name", "")
        geraet.system_prozent = int(treffer.get("accuracy", 0))
    geraet.skripte = _skripte(host.findall("hostscript/script"))
    geraet.weg = [(int(h.get("ttl", 0)), h.get("ipaddr", "")) for h in host.findall("trace/hop")]
    for port in host.findall("ports/port"):
        zustand = _attribut(port, "state", "state")
        if zustand in ("open", "open|filtered"):
            geraet.ports.append(_port(port, zustand))
    return geraet


def _port(port: Element, zustand: str) -> Port:
    dienst = _attribut(port, "service", "name")
    if dienst == "http" and _attribut(port, "service", "tunnel") == "ssl":
        dienst = "https"
    return Port(
        nummer=int(port.get("portid", 0)),
        protokoll=port.get("protocol", ""),
        zustand=zustand,
        dienst=dienst,
        programm=_attribut(port, "service", "product"),
        version=_attribut(port, "service", "version"),
        erkannt=_attribut(port, "service", "method") == "probed",
        skripte=_skripte(port.findall("script")),
    )


def _skripte(elemente: list[Element]) -> list[str]:
    return [f"{s.get('id', '')}: {s.get('output', '').strip()}" for s in elemente]

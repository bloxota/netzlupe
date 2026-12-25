# Netzlupe

Eine einfache, deutsche Oberfläche für [Nmap](https://nmap.org). Sie zeigt, welche Geräte in deinem Netz sind, was auf ihnen läuft und worauf du achten solltest.

**Prüfe nur Geräte, die dir gehören oder für die du eine Erlaubnis hast.**

![Ergebnis in der einfachen Ansicht: Jeder offene Port ist eine Tür am Haus](bilder/ergebnis.png)

- **Für Anfänger:** 18 fertige Prüfungen, ein Fazit in einfachen Worten, Lexikon und Quiz
- **Für Fortgeschrittene:** Verlauf, Vergleich, Notizen, Netzwerkkarte und Bericht
- **Für Profis:** fertige Profile, alle NSE-Skripte deines Nmap, eigene Befehle und ein automatischer Scan in zwei Schritten
- **Privat:** keine Telemetrie, keine Konten, keine Cloud

| Einfache Ansicht | Profi-Ansicht |
|---|---|
| ![Einfache Ansicht mit Kacheln](bilder/einfach.png) | ![Profi-Ansicht mit allen Einstellungen](bilder/profi.png) |

Die Geräte auf den Bildern sind erfunden.

## Installation

Netzlupe läuft mit Windows 10 oder neuer. Für macOS 14 oder neuer und Linux ab etwa 2022 (zum Beispiel Ubuntu 22.04) ist es vorbereitet, dort aber noch nicht ausprobiert.

### Windows

1. Installiere [Python](https://www.python.org/downloads/) (3.10 bis 3.15).
2. Installiere [Nmap](https://nmap.org/download.html). Npcap wird dabei mit angeboten, nimm es dazu. Lass „Restrict Npcap driver's access to Administrators only“ ausgeschaltet.
3. Klick oben auf dieser Seite auf „Code“ → „Download ZIP“ und entpacke die Datei. Verschieb den Ordner jetzt dorthin, wo er bleiben soll.
4. Öffne den Ordner, in dem `start.py` liegt. Klick mit der rechten Maustaste auf eine freie Stelle und wähle „In Terminal öffnen“. Unter Windows 10 hältst du dabei die Umschalttaste und wählst „PowerShell-Fenster hier öffnen“.
5. Gib diese zwei Zeilen nacheinander ein. Die zweite lädt die Bauteile herunter und dauert etwas.

```powershell
py -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
```

### macOS

1. Installiere [Python](https://www.python.org/downloads/) (3.10 bis 3.15) und [Nmap](https://nmap.org/download.html).
2. Lade Netzlupe über „Code“ → „Download ZIP“ und entpacke es.
3. Öffne ein Terminal in dem Ordner, in dem `start.py` liegt, und gib ein:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

### Linux

Unter Debian und Ubuntu brauchst du vorher diese Pakete. Danach machst du weiter wie bei macOS ab Schritt 2.

```sh
sudo apt install nmap python3-venv libxcb-cursor0
```

## Start

Im Terminal, im Ordner von Netzlupe:

- Windows: `.venv\Scripts\python start.py`
- Linux und macOS: `.venv/bin/python start.py`

**Symbol auf dem Windows-Desktop:** Klick mit rechts auf den Desktop → „Neu“ → „Verknüpfung“. Trag diese Zeile ein und ersetze beide Male `C:\Netzlupe` durch deinen Ordner:

```
"C:\Netzlupe\.venv\Scripts\pythonw.exe" "C:\Netzlupe\start.py"
```

**Zum Ausprobieren** wählst du oben in der Liste „Nur dieser Computer“. So prüfst du nur dich selbst.

## Ein Ziel auswählen

In der einfachen Ansicht wählst du dein Netz, diesen Computer oder ein bekanntes Gerät aus der Liste. Oder du tippst eine IP-Adresse oder Domain ein. Von einer Webadresse wie `https://beispiel.de/seite` nimmt Netzlupe nur die Domain. Bei Zielen im Internet fragt die App vor dem Start nach deiner Erlaubnis. Fremde Bereiche mit vielen Adressen gehen nur in der Profi-Ansicht.

Mit dem Stern **☆** merkst du dir ein Lieblingsziel. Es steht danach in der Liste. Ein zweiter Klick löscht es wieder.

## Ergebnisse verstehen

Wähle eine Prüfung aus. Unter den Knöpfen siehst du die Frage, wann die Prüfung passt und was du erfahren kannst. Bei einer geöffneten XML-Datei kennt Netzlupe das ursprüngliche Profil nicht.

- **Wörter erklären** blendet wichtige Begriffe ein. Zeige auf einen Begriff oder wähle ihn mit Tab. Im Lexikon wechselst du mit den Pfeiltasten zwischen den Wörtern.
- Klicke auf das Haus, eine Tür oder einen Begriff. Auch Enter zeigt die Erklärung direkt im Fenster. Nur der Knopf **Großansicht** öffnet sie separat. Mit Esc kommst du zurück.
- Mit dem Schalter **Einfach | Profi** wechselst du zwischen Haus und Tabelle. Gerät, Port und Suchtext bleiben ausgewählt. Bei vielen Türen erscheint die Tabelle auch in der einfachen Ansicht.
- Ziehe die Trennleisten zwischen den Bereichen. **Schrift größer** und **Schrift kleiner** unter „Mehr“ (Strg und Plus oder Minus) ändern die Schrift von 100 bis 200 Prozent. Bei wenig Platz stehen die Bereiche untereinander.

### Auf diesem PC nachsehen

Unter den Kacheln öffnet **Mein PC · Lokale Prüfungen** drei Möglichkeiten.

- **Hat mein PC eine Netzwerkadresse?** zeigt Adressen aktiver Anschlüsse, auch virtueller. Eine IP garantiert keinen Internetzugang.
- **Funktioniert die Verbindung auf meinem PC?** öffnet nur auf 127.0.0.1 kurz einen eigenen TCP-Port und verbindet die App mit sich selbst. Nach dem Test oder spätestens nach zwei Sekunden schließt sie die Verbindung.
- Erst **Liste auf diesem PC lesen** fragt die TCP-Tabelle von Windows ab. Das funktioniert ohne Nmap und ohne Netzwerkverkehr. Der Filter **Nur auf diesem PC** zeigt Loopback-Adressen. Ein Programm kann gleichzeitig an weiteren Adressen warten. Ob eine Verbindung von außen möglich ist, wird dabei nicht geprüft.

In der Profi-Ergebnisansicht kannst du die Türen nach **Offen** und **Unklar** filtern. Unklar bedeutet, dass die Prüfung offen und gefiltert nicht unterscheiden konnte.

## Bedienung

**Einfache Ansicht:** Wähle, was du prüfen willst und was du wissen möchtest, zum Beispiel „Wo sind Drucker?“. Unter den Knöpfen steht, was passiert und wann das gut ist. Dann drück auf „Los!“. Wichtige Ergebnisse stehen oben. Klick auf ein Gerät. Es erscheint als kleines Haus, und jeder offene Port ist eine Tür. Klick auf eine Tür, dann siehst du, was das ist und was du tun kannst.

| Stufe | Bedeutung |
|---|---|
| ✓ Normal | Kommt zu Hause oft vor |
| ● Anschauen | Ein genauer Blick lohnt sich |
| ▲ Um Hilfe bitten | Frag jemanden, der sich auskennt |

Die Stufen sind Einschätzungen, keine Garantie.

**Profi-Ansicht:** Oben rechts auf „Profi“ klicken. Das blaue Feld zeigt, in welcher Ansicht du bist. Hier stellst du Ziele, Ports, Scanart, Versionen, Betriebssystem, Tempo und NSE-Skripte ein. Unter „Skripte einzeln wählen“ kreuzt du jedes NSE-Skript an, das dein Nmap mitbringt. Riskante haben ein ⚠. Fertige Profile gibt es zum Beispiel für Übungslabs, Webseiten, Windows-Freigaben und Verschlüsselung. Bleib mit der Maus auf einem Feld, dann erklärt es sich. Unter „Mehr“ findest du die Profi-Anleitung und „Alle Nmap-Befehle“: ein Nachschlagewerk mit Beispielen, das auch erklärt, wie ein Befehl aufgebaut ist. „Befehl erklären“ zeigt, was jeder Teil des Nmap-Befehls macht. Du siehst immer den genauen Befehl und die originale Ausgabe.

**Mit dem Ergebnis weitermachen:** Über der Geräteliste steht dein nächster Schritt. „Webseite öffnen“ zeigt die Einstellungsseite eines Geräts im Browser. „Text kopieren“ (unter „Weitergeben“) macht aus dem Ergebnis eine einfache Nachricht für jemanden, der dir hilft.

**Speichern:** Ergebnisse speicherst du unter „Weitergeben“ als Nmap-XML oder als CSV-Tabelle. XML-Dateien von Nmap öffnest du unter „Mehr“. Dort stellst du auch hell oder dunkel ein.

**Bericht:** „Als Bericht speichern“ (unter „Weitergeben“) schreibt eine HTML-Datei, die du im Browser öffnest, druckst oder jemandem gibst. Dein Benutzername aus dem Dateipfad steht nicht darin.

**Vergleichen:** Speichere ein Ergebnis als XML. Prüfst du später noch einmal, zeigt „Mit früherem Ergebnis vergleichen“ (unter „Mehr“) neue Geräte, neue Türen und geänderte Programme.

**Befehl ansehen:** „Nmap-Befehl zeigen“ blendet den Befehl auch in der einfachen Ansicht ein. „Befehl erklären“ erklärt jeden Teil.

**Verlauf:** Netzlupe merkt sich die letzten 30 Ergebnisse. Unter „Mehr“ → „Scan-Verlauf“ öffnest, vergleichst oder löschst du sie. Dort kannst du das Merken auch ausschalten.

**Karte und Grafiken:** Bei mehreren Geräten siehst du sie als Netzwerkkarte. Klick auf ein Gerät, um mehr zu sehen. Ein zweiter Reiter zeigt, welche Türen am häufigsten offen sind. Im Verlauf zeigt eine Linie, wie sich die gleiche Prüfung mit der Zeit verändert.

**Kopieren:** Der Knopf „Kopieren“ beim Gerät kopiert die Adresse, die offenen Türen (`22,80`), eine Tür oder das ganze Gerät als Text. In den Tabellen kopiert Strg+C die ausgewählte Zeile.

**Notizen:** Mit „Notiz“ merkst du dir etwas zu einem Gerät. Die Notiz gehört zur IP-Adresse und steht auch im Bericht. Schreib keine Passwörter hinein.

**Ganzen Befehl eintippen (Profi):** Setz oben den Haken bei „Ganzen Befehl selbst eintippen“ und tipp zum Beispiel `nmap -sV -T4 192.168.178.1`. Die App startet immer nur Nmap, nie etwas anderes. Bei öffentlichen Zielen fragt sie nach. Nicht möglich sind `-oX`, `-oA` und `--resume`, denn die braucht sie selbst.

Mehrere Befehle trennst du mit `;`. Sie laufen dann nacheinander und ergeben am Ende ein gemeinsames Ergebnis, zum Beispiel `nmap -F 192.168.178.1; nmap -sU -F 192.168.178.1`.

**Wiederholen (Profi):** Netzlupe startet dieselbe Prüfung alle 5, 15, 30 oder 60 Minuten neu und sagt dir, was sich geändert hat. Das läuft nur, solange das Fenster offen ist.

**Gleichzeitig scannen:** „Mehr“ → „Zweites Fenster“ öffnet ein weiteres Fenster mit eigenem Nmap.

**Große Netze (Profi):** Ab vier Geräten gibt es ein Suchfeld. Es findet Namen, Adressen, Türen, Dienste und Programme, zum Beispiel `ssh` oder `Apache`. „Karte und Grafiken“ → „Dienste“ zeigt, welche Geräte denselben Dienst anbieten. Mit Traceroute siehst du beim Gerät auch den Weg dorthin.

**Lasttests:** Netzlupe macht keine. Was das ist, was man vorher klärt und welche Werkzeuge es gibt, steht am Ende der Profi-Anleitung.

**Quiz:** Unter „Mehr“ → „Kleines Quiz“ kannst du testen, was du schon weißt.

**TCP und UDP zusammen (Profi):** Das gibt es als Profil und als Scanart.

**Eigene Profile (Profi):** Stell alles ein und klick auf „Als eigenes Profil speichern“. Es steht danach mit Stern in der Profil-Liste.

**Automatisch (Profi):** Das Profil „Automatisch: Übungsmaschine prüfen“ braucht nur die Adresse. Erst sucht Nmap alle offenen TCP-Türen, dann startet gleich ein zweiter Scan nur für diese Türen: Programme, Versionen, System und vorsichtige Skripte. Am Ende steht ein gemeinsames Ergebnis. Der Haken „Danach automatisch genauer prüfen“ macht das auch bei jedem anderen Profil mit Ports. UDP kommt nur dazu, wenn du es als Scanart wählst.

**In zwei Schritten (Profi):** Such mit „Übungslab 1“ alle offenen Türen und klick dann auf „Genauer prüfen“. Die gefundenen Türen stehen danach schon bei „Eigene Ports“.

**Schwachstellen suchen:** Hat Nmap Programm und Version erkannt, öffnet der Knopf fertige Suchen im Browser. Ein Treffer ist ein Hinweis, kein Beweis.

## Eigene Texte und Profile

Alles steht in `netzlupe/texte/`:

| Datei | Inhalt |
|---|---|
| `oberflaeche.json` | Texte der Oberfläche |
| `dienste.json` | Erklärungen und Stufen für Ports und Dienste |
| `lexikon.json` | Lexikon |
| `beispiele.json` | Beispiele zu den wichtigsten Wörtern |
| `quiz.json` | Fragen im Quiz, die richtige Antwort steht immer zuerst |
| `lokal.json` | Texte unter „Mein PC · Lokale Prüfungen“ |
| `profile.json` | Prüfungen der einfachen Ansicht |
| `profi_profile.json` | Profile der Profi-Ansicht |
| `optionen.json` | Erklärungen zu den Nmap-Optionen |
| `befehle.json` | Kategorien und Beispiele im Nachschlagewerk |
| `suche.json` | Links der Schwachstellen-Suche |

Starte die App danach neu. Lässt sich eine Datei nicht lesen, sagt die App beim Start, welche es ist.

## Häufige Probleme

- **„py“ wird nicht gefunden:** Python fehlt noch, oder das Terminal war schon vorher offen. Öffne ein neues.
- **Nach dem Verschieben des Ordners startet nichts mehr:** Lösch darin den Ordner `.venv` und mach die Installation ab Schritt 4 noch einmal.
- **„Nmap fehlt noch“:** Installiere Nmap und drück auf „Nochmal prüfen“.
- **Wenige Geräte gefunden:** Handys schlafen oft. Weck sie auf und prüf noch einmal. In Gastnetzen sehen sich Geräte oft gegenseitig nicht.
- **Auf dem Mac wird nichts gefunden:** macOS fragt beim ersten Mal, ob das Programm auf dein lokales Netzwerk zugreifen darf. Erlaube es. Später änderst du das in den Systemeinstellungen unter „Datenschutz & Sicherheit“ → „Lokales Netzwerk“.
- **„Diese Prüfung braucht besondere Rechte“:** Unter Linux und macOS brauchen SYN-, UDP- und Betriebssystem-Scans root. Die App zeigt dir den Befehl für das Terminal. Die fertige XML-Datei öffnest du danach in der App. Ohne root klappt auch die Automatik, wenn du als Scanart „Connect“ wählst.
- **Das falsche Netz ist vorgeschlagen:** Klapp die Liste bei „Was prüfen?“ auf. VPNs und virtuelle Maschinen bringen eigene Netze mit.
- **Es dauert sehr lange:** Prüf ein einzelnes Gerät statt des ganzen Netzes.

## Getestet

Getestet ist Netzlupe unter Windows 11. Für Linux und macOS ist der Code vorbereitet, dort wurde die App aber noch nicht ausprobiert.

## Tests

```
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\python -m pytest
```

Echte Scans laufen dabei nur gegen `127.0.0.1`. Ohne sie: `pytest -m "not echt"`.

## Sicherheit und Datenschutz

Keine Telemetrie, keine Konten, keine Cloud. Was die App genau tut und wie du das kontrollierst, steht in [PRUEFEN.md](PRUEFEN.md).

## Lizenz und Bauteile

Netzlupe steht unter der [GPL-3.0](LICENSE).

| Bauteil | Wofür | Lizenz |
|---|---|---|
| Python | Programmiersprache | PSF-2.0 |
| PySide6-Essentials und shiboken6 (Qt) | Oberfläche | LGPL-3.0, GPL-2.0 oder GPL-3.0 |
| defusedxml | XML sicher lesen | PSF-2.0 |
| pytest (nur Tests) | Tests | MIT |
| Nmap (nicht enthalten, selbst installieren) | Scans | Nmap Public Source License |
| Npcap (nicht enthalten, nur Windows) | Netzwerkzugriff für Nmap | eigene Npcap-Lizenz |

Netzlupe gehört nicht zum Nmap-Projekt. Es enthält keinen Code von Nmap oder Zenmap.

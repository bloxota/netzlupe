# Selbst nachprüfen

Hier steht, was Netzlupe auf deinem Computer tut, wo das im Code steht und wie du es kontrollierst.

## Wo startet die App Programme?

| Was | Wo im Code |
|---|---|
| Nmap | `netzlupe/scanner.py`, `Scanner.starte()` |
| Dein Standard-Browser, nur per Klick in der Schwachstellen-Suche | `netzlupe/dialoge.py`, `SchwachstellenSuche._oeffne()` |
| Dein Standard-Browser, nur per Klick auf „Webseite öffnen“ | `netzlupe/fenster.py`, `_oeffne_webseite()` |

- Nmap startet mit einer Argumentliste, nie über eine Shell.
- Gesucht wird Nmap in den üblichen Ordnern und im PATH, nie im aktuellen Ordner (`finde_nmap()`).
- `fenster.py` nutzt aus `subprocess` nur `list2cmdline`. Das schreibt den Befehl als Text und startet nichts.
- Beim Schließen des Fensters wird ein laufendes Nmap beendet.

Selbst kontrollieren:

```
git grep -n -E "QProcess|subprocess|os\.system|openUrl|eval\(|exec\(" -- "*.py"
```

`.exec()` ist dabei harmlos: So öffnet Qt ein Fenster.

## Wo liest und schreibt sie Dateien?

| Datei | Wann | Wo im Code |
|---|---|---|
| Texte in `netzlupe/texte/` und `stil.qss` | lesen beim Start | `daten.py`, `fenster.py` |
| `script.db` von Nmap: Liste der Skripte | nur lesen | `skripte.py` |
| `einstellungen.ini`: hell/dunkel, Ansicht, Einführung gesehen, gemerkte Ziele | lesen und schreiben | `daten.py`, `fenster.py` |
| `verlauf/`: die letzten 30 Ergebnisse (abschaltbar) | nach jeder Prüfung schreiben, im Verlauf lesen und löschen | `verlauf.py` |
| `notizen.json`: deine Notizen zu Geräten | lesen beim Anzeigen und im Bericht, schreiben beim Speichern | `daten.py` |
| `eigene_profile.json`: deine Profi-Profile | lesen, beim Speichern und Löschen schreiben | `daten.py` |
| `netzlupe.log`: Nmap-Befehle und Fehler, höchstens 2 × 500 KB | schreiben | `daten.py`, `starte_log()` |
| Ordner `netzlupe-…` im Temp-Ordner mit dem letzten Scan-Ergebnis | bei jedem Scan, wird beim Beenden gelöscht | `scanner.py` |
| XML, CSV und HTML-Bericht | nur, wenn du sie speicherst oder öffnest | `fenster.py`, `export.py`, `bericht.py` |

Einstellungen, Verlauf, eigene Profile und Logdatei liegen hier:

- Windows: `%LOCALAPPDATA%\Netzlupe`
- Linux: `~/.local/share/Netzlupe`
- macOS: `~/Library/Application Support/Netzlupe`

„Text kopieren“ legt das Ergebnis nur in die Zwischenablage (`fenster.py`, `_kopiere()`).

**Wichtig:** Logdatei, Verlauf, Notizen, gemerkte Ziele, XML, CSV, Bericht und der kopierte Text enthalten Adressen aus deinem Netz. Schau hinein, bevor du sie weitergibst. Löschen kannst du sie jederzeit.

Mit den Zusatzoptionen der Profi-Ansicht kannst du Nmap auch selbst Dateien schreiben lassen, zum Beispiel mit `-oN`.

## Wann geht sie ins Netz?

- **Beim Start:** nie. Die App liest nur die Daten deiner Netzwerkkarten (`ziele.py`, `eigene_netze()`).
- **Unter „Mein PC · Lokale Prüfungen“** liest die Adressprüfung nur Netzwerkschnittstellen. Der Verbindungstest öffnet kurz einen eigenen TCP-Port nur auf 127.0.0.1 und verbindet sich ohne Proxy ausschließlich damit. Die Programmliste liest die lokale Windows-Tabelle.
- **Bei einer Domain als Ziel** fragt Nmap nach „Los!“ einen DNS-Server nach der Adresse. Beim Tippen passiert nichts.
- **Bei „Los!“:** Nmap spricht mit den Zielen, die du gewählt hast. Es fragt außerdem deinen DNS-Server nach den Namen der Geräte. In der Profi-Ansicht verhindert das die Zusatzoption `-n`.
- **Bei „Bekannte Schwachstellen suchen“:** Dein Browser öffnet eine Seite, aber erst nach deinem Klick. In der Adresse stehen nur Programmname und Version (`suche.py`). Die ganze Adresse siehst du vorher unter dem Knopf.
- **Bei „Webseite öffnen“:** Dein Browser öffnet die Seite des Geräts, aber erst nach deinem Klick. Die Adresse besteht nur aus IP und Portnummer (`suche.py`, `webadresse()`).
- **Skripte in der Profi-Ansicht:** Die Kategorie `external` ist bei den Knöpfen ausgeschlossen, weil sie Daten an fremde Dienste sendet. Auch `broadcast` ist ausgeschlossen, weil diese Skripte das ganze Netz fragen statt nur dein Ziel. Einzeln ankreuzen kannst du sie unter „Skripte einzeln wählen“, dort steht dann eine Warnung mit ⚠. Auch selbst eingetippte Skripte laufen.

Es gibt keine Telemetrie, keine Konten und keine automatischen Updates.

Selbst kontrollieren:

- Diese Suche zeigt den Selbsttest auf 127.0.0.1, die Netzwerkkarten-Abfrage und die Verarbeitung von Adressen:

  ```
  git grep -n -E "socket|urllib|requests|http\.client|QNetwork|QTcp|QUdp" -- "*.py"
  ```
- Beobachte die Verbindungen: unter Windows im Ressourcenmonitor (Reiter „Netzwerk“), unter Linux mit `ss -tup`, überall mit Wireshark.

## Wie sind Eingaben und Scan-Texte abgesichert?

- Ziele werden geprüft, bevor „Los!“ frei wird. Nichts, was mit `-` beginnt, kann ein Ziel sein (`ziele.py`, `befehl.py`).
- Die einfache Ansicht erlaubt dein eigenes Netz, einzelne Adressen und Domains. Ob ein Netz wirklich deins ist, kann die App nicht wissen, zum Beispiel im Café.
- Öffentliche Ziele brauchen in beiden Ansichten deine Bestätigung.
- XML wird mit `defusedxml` gelesen. Texte aus Scans zeigt die App nur als reinen Text.
- Im CSV steht vor Formeln ein Apostroph (`export.py`).
- Die App fordert nie Adminrechte an.

## Woher kommen die Bauteile?

Alle Pakete kommen von PyPI. Die Versionen stehen fest in `requirements.txt` und `requirements-dev.txt`. Was wirklich installiert ist, zeigt `python -m pip list`.

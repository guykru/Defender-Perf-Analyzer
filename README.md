# Defender Performance Analyzer

PowerShell-GUI (WPF), die misst und vergleicht, wie viel Leistung Microsoft Defender auf Citrix-Workern (Multisession, non-persistent) braucht. Alle Messungen laufen per PowerShell Remoting parallel auf mehreren Servern.

## Funktionen

| Tab | Inhalt |
|---|---|
| **Server & Aufnahme** | Serverliste eingeben oder laden, Verbindung testen, Defender-Performance-Aufnahme (WPR) mit wählbarer Dauer starten, ETL-Dateien auswerten und optional einsammeln, laufende Aufnahmen abbrechen und aufräumen. Vorhandene ETL-Dateien lassen sich auch ohne neue Aufnahme auswerten. |
| **Ergebnisse** | Scanlast pro Worker, Vergleich der gescannten Pfade, Prozesse und Dateiendungen, Detailansicht mit Filter, automatische Hinweise (z.B. VHDX wird gescannt, FSLogix/Citrix in den Top 10) |
| **Ressourcen: Defender vs. Rest** | Misst CPU, RAM und I/O aller Prozesse und vergleicht Defender mit Citrix, FSLogix, Office, Browser, Windows und Sonstigen: Anteil, Kerne, Spitzen, Top-Prozesse, Verlauf |
| **Defender-Features** | Aktive Defender-Einstellungen pro Worker: Antivirus, Cloud, ASR-Regeln, Netzwerkschutz, Ausschlüsse, MDE-Onboarding, GPO/MDM-Herkunft, Firewall, Endpoint-DLP-Status. Als Übersicht, Matrix mit Abweichungen und Liste. |
| **DLP (Purview)** | DLP-Richtlinien und -Regeln aus dem Tenant (Modus, Geltungsbereich, Bedingungen, Endpoint-Aktionen) |
| **Einstellungen** | Alle Parameter, gespeichert unter `%APPDATA%\DefenderPerfGui\settings.json` |

Alle Tabellen sind sortierbar und filterbar. Die Ergebnisse jedes Tabs lassen sich als CSV und (mit dem Modul `ImportExcel`) als Excel exportieren.

## Voraussetzungen

**Admin-PC**
- Windows PowerShell 5.1 oder PowerShell 7 (Windows)
- Für die lokale Auswertung: Defender-Plattform ab 4.18.2108.7 (`Get-MpPerformanceReport`). Sonst wird auf den Workern ausgewertet.
- Optional: Modul `ImportExcel` für den Excel-Export
- Optional: Modul `ExchangeOnlineManagement` und mindestens die Rolle «View-Only DLP Compliance Management» für den Tab «DLP (Purview)»

**Worker**
- WinRM bzw. PowerShell Remoting, das ausführende Konto ist lokaler Administrator
- Defender-Plattform ab 4.18.2108.7, `wpr.exe` (ab Windows Server 2016 vorhanden)

## Start

`DefenderPerfAnalyzer-GUI.ps1` und `Start-DefenderPerfAnalyzer.cmd` in denselben Ordner legen und `Start-DefenderPerfAnalyzer.cmd` per Doppelklick starten.

Alternativ:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File .\DefenderPerfAnalyzer-GUI.ps1
```

## Vor dem ersten Einsatz

- **Erst mit 2–3 Workern testen**, danach die Anzahl erhöhen. Das Tool ist auf bis zu 100 Worker gleichzeitig ausgelegt; Start, Stopp und Messung laufen auf allen Workern zur selben Zeit.
- **Ablageort auf dem Worker prüfen** (Einstellung «Remote-Ordner»). Auf PVS-/MCS-Workern mit Schreibcache im RAM landet alles, was auf `C:` geschrieben wird, im Cache. Der Ordner gehört deshalb auf das persistente Laufwerk (Cache-Disk). «Verbindung testen» zeigt freien Platz und warnt, wenn der Ordner auf dem Systemlaufwerk liegt.
- **Grössenlimit** (Einstellung «Max. ETL-Grösse», Standard 4096 MB): Wird die Aufnahme auf einem Worker grösser, bricht das Tool sie dort ab. Die Überwachung setzt voraus, dass WPR die temporären Trace-Dateien im Remote-Ordner ablegt (`-recordtempto`); wo das nicht klappt, steht eine Warnung im Protokoll.
- **Datenschutz:** ETL-Dateien und Exporte enthalten Benutzernamen, Dateipfade und Prozessnamen der angemeldeten Benutzer. Ablage und Weitergabe entsprechend den internen Vorgaben regeln. «ETL auf den Admin-PC kopieren» lässt sich ausschalten, wenn auf den Workern ausgewertet wird.

## Aufräumen

- Das Tool bricht laufende Aufnahmen ab und löscht seine Dateien auf den Workern, wenn eine Aufnahme abgebrochen wird, ein Fehler auftritt oder das Fenster geschlossen wird (das Fenster schliesst erst nach dem Aufräumen).
- Ist ein Worker in diesem Moment nicht erreichbar, steht er mit dem Status «AUFNAHME LAEUFT EVTL. WEITER» in der Liste und im Protokoll.
- Der Knopf **«Aufnahmen abbrechen & aufräumen»** holt das für alle Server der Liste nach. Von Hand auf dem Worker: `wpr -cancel -instancename DefenderPerfGui`.
- Wird der Prozess hart beendet (Task-Manager, Absturz des Admin-PCs), kann nichts aufgeräumt werden: danach den Knopf verwenden.

## Hinweise zur Messung

- Der Performance Analyzer (WPR-Aufnahme) erfasst nur Antivirus-Scans, nicht DLP-Klassifizierung oder EDR (MsSense).
- Die Ressourcenmessung liefert für Defender eine Untergrenze: Ein Teil der Scanarbeit des Filtertreibers wird dem aufrufenden Prozess angerechnet.
- Die Messung selbst kostet Leistung. Der eigene Remoting-Prozess wird herausgerechnet und separat ausgewiesen; die WMI-Abfragen laufen aber im Prozess `WmiPrvSE` und zählen dort zur Kategorie «Windows». Bei kurzen Intervallen und vielen Prozessen ist das sichtbar.
- «Kerne» sind logische Prozessoren (inkl. Hyper-Threading).
- Prozesse werden über die Prozess-ID verfolgt. Ein Prozess, der erst während der Messung startet, zählt ab dem zweiten Messpunkt.
- Werte aus Versionen vor dem 30.11.2026: Der «Defender-Anteil an der genutzten CPU» konnte dort zu hoch ausfallen, weil CPU-Zeit von Prozessen mit mehreren Instanzen (z.B. Browser) teilweise verloren ging. Die absoluten Defender-Werte (Prozent der Kapazität, Kerne, RAM) sind davon nicht betroffen.
- Ein Teil der Remote-Aufnahme stützt sich auf undokumentierte Details (Pfad und Name des Defender-WPR-Profils, Format der Endpoint-DLP-Policy auf dem Gerät, PVS-Erkennung über die Registry). Neue Defender- oder Windows-Versionen zuerst mit wenigen Workern testen.

## Tests

Die Auswertungslogik, die Sortierung, der Filter, die Ressourcenmessung (mit simulierten Leistungsindikatoren) und die Aufräumgarantie (mit simuliertem Remoting) sind mit Pester getestet:

```powershell
Install-Module Pester -Force -SkipPublisherCheck   # einmalig
Invoke-Pester .\tests
```

Nicht automatisch getestet sind die Oberfläche sowie das echte Zusammenspiel mit WinRM, WPR und Defender.

# Defender Performance Analyzer

PowerShell-GUI (WPF), die misst und vergleicht, wie viel Leistung Microsoft Defender auf Citrix-Workern (Multisession, non-persistent) braucht. Alle Messungen laufen per PowerShell Remoting parallel auf mehreren Servern.

Das Tool beantwortet vor allem drei Fragen:

- **Was scannt Defender?** Pfade, Prozesse und Dateiendungen mit der grössten Scanzeit, pro Worker und im Vergleich.
- **Wie viel kostet Defender im Vergleich zum Rest?** CPU, RAM und I/O von Defender gegenüber Citrix, FSLogix, Office, Browser und Windows.
- **Wie ist Defender konfiguriert?** Aktive Einstellungen, ASR-Regeln, Ausschlüsse, MDE-Onboarding und DLP-Richtlinien, mit Abweichungen zwischen den Workern.

![Überblick: Admin-PC, Citrix-Worker und Purview](docs/images/architektur.svg)

## Funktionen

| Tab | Inhalt |
|---|---|
| **Server & Aufnahme** | Serverliste eingeben oder aus Datei laden, Verbindung testen (inkl. freiem Platz im Remote-Ordner), Defender-Performance-Aufnahme (WPR) mit wählbarer Dauer starten, vorzeitig beenden oder abbrechen. ETL-Dateien auf dem Worker oder auf dem Admin-PC auswerten und optional einsammeln. Vorhandene ETL-Dateien oder ganze ETL-Ordner lassen sich auch ohne neue Aufnahme auswerten. |
| **Ergebnisse** | Zusammenfassung mit Scanlast pro Worker, automatische Hinweise (z.B. VHDX wird gescannt, FSLogix/Citrix in den Top 10), Vergleich der gescannten Pfade, Prozesse und Dateiendungen über alle Worker, Detailansicht der einzelnen Scans mit Filter. |
| **Ressourcen: Defender vs. Rest** | Misst CPU, RAM und I/O aller Prozesse über eine wählbare Dauer und ordnet sie Kategorien zu (Defender, Citrix, FSLogix, Office, Browser, Windows, Sonstige). Zeigt Übersicht pro Worker, Ergebnis mit Hinweisen, Vergleich der Kategorien, Top-Prozesse und Verlauf. Warnt, wenn der Defender-Anteil eine Schwelle überschreitet. |
| **Defender-Features** | Aktive Defender-Einstellungen pro Worker: Antivirus, Cloud, ASR-Regeln, Netzwerkschutz, Ausschlüsse, MDE-Onboarding, GPO/MDM-Herkunft, Firewall, Endpoint-DLP-Status. Als Übersicht, Matrix mit Abweichungen und Liste; Filter «Nur Abweichungen» und «Nur Warnungen/Fehler». |
| **DLP (Purview)** | DLP-Richtlinien und -Regeln aus dem Tenant (Modus, Geltungsbereich, Bedingungen, Endpoint-Aktionen), auf Wunsch nur Endpoint-DLP und nur aktive Regeln, mit Rohdaten zur Auswahl. |
| **Einstellungen** | Alle Parameter (Aufnahme, Verbindung, Auswertung, Ressourcenmessung, Ablage & Export), gespeichert unter `%APPDATA%\DefenderPerfGui\settings.json`. |
| **Protokoll** | Laufendes Protokoll aller Schritte, Warnungen und Fehler pro Server. |

Alle Tabellen sind sortierbar und filterbar. Die Ergebnisse jedes Tabs lassen sich als CSV und (mit dem Modul `ImportExcel`) als Excel exportieren; nach einer Auswertung auf Wunsch automatisch.

## Ablauf einer Aufnahme

```mermaid
flowchart LR
    A[Serverliste<br/>laden] --> B[Verbindung<br/>testen]
    B --> C[Aufnahme starten<br/>WPR + Watchdog-Task]
    C --> D{Dauer abgelaufen<br/>oder «Jetzt beenden»}
    D --> E[Auswerten<br/>auf Worker oder Admin-PC]
    E --> F[Ergebnisse,<br/>Hinweise, Vergleiche]
    F --> G[Export<br/>CSV / Excel]
    E --> H[Aufräumen<br/>ETL, Task, Instanz]
    D -. Abbrechen / Fehler / Fenster schliessen .-> H
```

Die Ressourcenmessung und das Einlesen der Defender-Features laufen unabhängig davon in ihren eigenen Tabs, jeweils für alle Server der Serverliste.

## Abbildungen

Die folgenden Bilder sind **schematische Darstellungen mit Beispieldaten** (erfundene Servernamen und Werte). Sie sind dem Aufbau der Oberfläche nachgebildet und keine echten Screenshots.

**Server & Aufnahme:** Serverliste, Status pro Server und Steuerung der WPR-Aufnahme.

![Server & Aufnahme (schematisch)](docs/images/tab-server-aufnahme.svg)

**Ergebnisse:** Scanlast pro Worker im Vergleich und automatische Hinweise.

![Ergebnisse (schematisch)](docs/images/tab-ergebnisse.svg)

**Ressourcen: Defender vs. Rest:** Defender-Anteil an der genutzten CPU pro Worker und Verteilung auf die Kategorien.

![Ressourcen: Defender vs. Rest (schematisch)](docs/images/tab-ressourcen.svg)

**Defender-Features:** Matrix der Einstellungen über alle Worker, Abweichungen blau, Warnungen orange.

![Defender-Features (schematisch)](docs/images/tab-defender-features.svg)

## Wichtige Standardwerte

| Einstellung | Standard |
|---|---|
| Aufnahmedauer | 10 Minuten |
| Remote-Ordner auf dem Worker | `C:\PerfLogs\DefenderPerf` (auf PVS/MCS auf die Cache-Disk legen) |
| WPR-Instanzname | `DefenderPerfGui` |
| Max. ETL-Grösse | 4096 MB |
| Max. parallele Verbindungen | 32 |
| Gleichzeitige Auswertungen auf Workern | 20 |
| Ressourcenmessung | 10 Minuten, Intervall 5 Sekunden |
| Warnschwelle Defender-Anteil | 15 % |
| Ablage auf dem Admin-PC | `Dokumente\DefenderPerf` |
| CSV-Trennzeichen | `;` |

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
- **Grössenlimit** (Einstellung «Max. ETL-Grösse», Standard 4096 MB): Wird die Aufnahme auf einem Worker grösser, bricht das Tool sie dort ab. Antwortet der Worker auf den Abbruch nicht, bleibt er in der Überwachung und der Abbruch wird alle 30 Sekunden wiederholt. Abgebrochene Verbindungen baut das Tool während der Aufnahme alle 5 Minuten neu auf. Die Überwachung setzt voraus, dass WPR die temporären Trace-Dateien im Remote-Ordner ablegt (`-recordtempto`); wo das nicht klappt, steht eine Warnung im Protokoll. Dateien, die schon vor dem Start im Remote-Ordner lagen, zählen nicht mit. Pro Worker gilt höchstens die Hälfte des freien Platzes abzüglich 1 GB als Limit, auch wenn die Einstellung höher ist oder auf 0 steht. Bei weniger als 1.5 GB freiem Platz startet die Aufnahme auf diesem Worker nicht.
- **Datenschutz:** ETL-Dateien und Exporte enthalten Benutzernamen, Dateipfade und Prozessnamen der angemeldeten Benutzer. Ablage und Weitergabe entsprechend den internen Vorgaben regeln. «ETL auf den Admin-PC kopieren» lässt sich ausschalten, wenn auf den Workern ausgewertet wird.
- **Zugriffsrechte auf dem Worker:** Das Tool beschränkt den Remote-Ordner beim Start der Aufnahme auf Administratoren und SYSTEM (Vererbung aus), damit angemeldete Benutzer die ETL-Datei nicht lesen können. Gelingt das auf einem Worker nicht, steht eine Warnung im Protokoll. Prüfen: `icacls <Remote-Ordner>`. Ein Remote-Ordner, der selbst oder in einem übergeordneten Ordner ein Verweis ist (Junction, Symlink, eingehängtes Laufwerk), wird abgelehnt. Als Remote-Ordner sind Laufwerkswurzeln und Systemordner (`Windows`, `Program Files`, `Users`) nicht erlaubt.
- **Viele Worker:** Ab etwa 10 Workern die Einstellung «Auswertung ausführen: Auf dem Worker (remote)» verwenden. Die lokale Auswertung kopiert und verarbeitet die ETL-Dateien nacheinander. Auf den Workern werten höchstens so viele gleichzeitig aus, wie «Gleichzeitige Auswertungen auf Workern» angibt.
- **ETL bleibt bei Fehlern liegen:** Eine ETL-Datei wird auf dem Worker nur gelöscht, wenn sie kopiert oder dort erfolgreich ausgewertet wurde. Sonst bleibt sie im Remote-Ordner und steht im Protokoll.

## Aufräumen

- Das Tool bricht laufende Aufnahmen ab und löscht seine Dateien auf den Workern, wenn eine Aufnahme abgebrochen wird, ein Fehler auftritt oder das Fenster geschlossen wird (das Fenster schliesst erst nach dem Aufräumen).
- Ist ein Worker in diesem Moment nicht erreichbar, steht er mit dem Status «AUFNAHME LAEUFT EVTL. WEITER» in der Liste und im Protokoll.
- Der Zeitabbruch-Task löscht sich eine Stunde nach der geplanten Auslösezeit selbst, falls das Tool nicht mehr aufräumt.
- Der Knopf **«Aufnahmen abbrechen & aufräumen»** holt das für alle Server der Liste nach. Von Hand auf dem Worker: `wpr -cancel -instancename DefenderPerfGui`.
- **Zeitabbruch auf dem Worker:** Beim Start legt das Tool auf jedem Worker den geplanten Task `DefPerfWatchdog_<Instanzname>` an (Konto SYSTEM). Er führt nach der geplanten Dauer plus 30 Minuten `wpr -cancel` aus. Fällt der Admin-PC aus oder reisst die Verbindung ab, endet die Aufnahme dadurch von selbst. Beim regulären Stoppen und beim Aufräumen entfernt das Tool den Task wieder. Lässt er sich auf einem Worker nicht anlegen, steht eine Warnung im Protokoll.
- Wird der Prozess hart beendet (Task-Manager, Absturz des Admin-PCs), kann nichts aufgeräumt werden: Die Aufnahme endet dann über den Zeitabbruch, die Trace-Dateien und der Task bleiben aber liegen. Danach den Knopf verwenden.

## Hinweise zur Messung

- Der Performance Analyzer (WPR-Aufnahme) erfasst nur Antivirus-Scans, nicht DLP-Klassifizierung oder EDR (MsSense).
- Die Ressourcenmessung liefert für Defender eine Untergrenze: Ein Teil der Scanarbeit des Filtertreibers wird dem aufrufenden Prozess angerechnet.
- Die Messung selbst kostet Leistung. Der eigene Remoting-Prozess wird herausgerechnet und separat ausgewiesen; die WMI-Abfragen laufen aber im Prozess `WmiPrvSE` und zählen dort zur Kategorie «Windows». Bei kurzen Intervallen und vielen Prozessen ist das sichtbar.
- «Kerne» sind logische Prozessoren (inkl. Hyper-Threading).
- Prozesse werden über die Prozess-ID verfolgt. Die «genutzte CPU» ist die Kapazität minus Leerlauf (Idle-Prozess). CPU-Zeit von Prozessen, die zwischen zwei Messpunkten starten oder enden, lässt sich keinem Prozess zuordnen. Sie steht als «(nicht zuordenbar: kurzlebige Prozesse)» in der Kategorie «Sonstige» und zählt zur genutzten CPU. Die Spalte «CPU nicht zuordenbar Prozent» zeigt, wie viel das ist.
- Werte aus Versionen vor dem 05.12.2026: Diese nicht zuordenbare CPU-Zeit fehlte im Nenner. Der «Defender-Anteil an der genutzten CPU» fiel dadurch zu hoch aus, vor allem auf Workern mit vielen kurzlebigen Prozessen.
- Die Warnung zum Defender-Anteil erscheint nur, wenn die CPU-Gesamtlast des Workers mindestens 10 % beträgt. Auf einem fast leeren Worker ist ein hoher Anteil schnell erreicht und sagt nichts aus; solche Worker stehen als Information in den Hinweisen.
- Bricht die Verbindung zu einem Worker während der Ressourcenmessung ab, wird sein letzter Zwischenstand ausgewertet und der Worker als «unvollständig» gemeldet.
- **Format der Rohdaten einmal prüfen:** Die Auswertung nimmt an, dass `Get-MpPerformanceReport -Raw` Dauern in Ticks zu 100 ns liefert (Einstellung «Einheit numerischer Dauern»). Microsoft dokumentiert das Format nicht. Nach einem Plattform-Update einmal vergleichen: `Get-MpPerformanceReport -Path <etl> -TopScans 3 -TopExtensions 3 -Raw | ConvertTo-Json -Depth 6` gegen dieselbe Ausgabe ohne `-Raw`. Zeitstempel versteht das Tool als Datum, ISO-Text oder Windows-FILETIME.
- Exporte: Texte, die mit `=`, `+`, `@` oder `-` beginnen, bekommen in CSV und Excel ein Hochkomma vorangestellt, damit Excel Dateinamen nicht als Formel liest. Die Tool-Version steht in den Hinweisen, im Protokoll und in `Aufnahme.json`.
- Auswertung vorhandener ETL-Dateien: Werte pro Minute gibt es nur, wenn die Aufnahmedauer bekannt ist. Aufnahmen dieses Tools legen sie in `Aufnahme.json` neben die ETL-Dateien. Fehlt die Datei, vergleicht das Tool die Scanzeit total, und «Zeitraum Min» ist eine Schätzung (Untergrenze).
- Werte aus Versionen vor dem 30.11.2026: Der «Defender-Anteil an der genutzten CPU» konnte dort zu hoch ausfallen, weil CPU-Zeit von Prozessen mit mehreren Instanzen (z.B. Browser) teilweise verloren ging. Die absoluten Defender-Werte (Prozent der Kapazität, Kerne, RAM) sind davon nicht betroffen.
- Ein Teil der Remote-Aufnahme stützt sich auf undokumentierte Details (Pfad und Name des Defender-WPR-Profils, Format der Endpoint-DLP-Policy auf dem Gerät, PVS-Erkennung über die Registry). Neue Defender- oder Windows-Versionen zuerst mit wenigen Workern testen.

## Tests

Die Auswertungslogik, die Sortierung, der Filter, die Ressourcenmessung (mit simulierten Leistungsindikatoren) und die Aufräumgarantie (mit simuliertem Remoting) sind mit Pester getestet:

```powershell
Install-Module Pester -Force -SkipPublisherCheck   # einmalig
Invoke-Pester .\tests
```

Bei jedem Push und Pull Request laufen die Tests automatisch unter Windows (Windows PowerShell 5.1 und PowerShell 7), siehe `.github/workflows/tests.yml`. Zwei Tests zu den Zugriffsrechten des Remote-Ordners brauchen Windows mit Administratorrechten und werden sonst übersprungen.

Nicht automatisch getestet sind die Oberfläche sowie das echte Zusammenspiel mit WinRM, WPR und Defender.

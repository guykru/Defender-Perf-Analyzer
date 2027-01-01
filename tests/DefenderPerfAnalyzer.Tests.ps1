# Tests fuer die reinen Funktionen des Defender Performance Analyzer (ohne Oberflaeche, ohne Remoting).
# Ausfuehren:  Invoke-Pester ./tests      (Pester 4 oder 5; Installation: Install-Module Pester -Force -SkipPublisherCheck)

# Fuer Tests, die echte Windows-Zugriffsrechte setzen (nur unter Windows mit Administratorrechten, z.B. im CI-Lauf)
function Test-DpaWindowsAdmin {
    if ($env:OS -ne 'Windows_NT') { return $false }
    try { return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
    catch { return $false }
}

Describe 'DefenderPerfAnalyzer' {

    BeforeAll {
        $script:ScriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'DefenderPerfAnalyzer-GUI.ps1'
        . $script:ScriptPath -NoGui

        # Ausserhalb von Windows gibt es kein Get-CimInstance; ein Platzhalter macht es fuer Mock ersetzbar.
        if (-not (Get-Command Get-CimInstance -ErrorAction SilentlyContinue)) { function global:Get-CimInstance { param($ClassName, $Property, $ErrorAction) } }

        $script:Settings = @{ Top = 25; TopPathsDepth = 4; TopScans = 1000; CompareTop = 25; DurationUnit = 'Ticks'
            ExportCsv = $true; ExportExcel = $false; CsvDelimiter = ';'; DefenderShareWarn = 15 }

        function New-TestReport {
            param([double]$Factor = 1)
            $sub = [pscustomobject]@{ Path = 'C:\Users\u1\AppData'; Count = 50; TotalDuration = [long](20000000 * $Factor) }
            [pscustomobject]@{
                TopPaths      = @(
                    [pscustomobject]@{ Path = 'C:\Users'; Count = 120; TotalDuration = [long](50000000 * $Factor); Paths = @($sub) },
                    [pscustomobject]@{ Path = 'C:\Program Files\FSLogix'; Count = 10; TotalDuration = [long]30000000 })
                TopProcesses  = @([pscustomobject]@{ ProcessPath = 'C:\Program Files\FSLogix\Apps\frxsvc.exe'; Count = 40; TotalDuration = [long](30000000 * $Factor) })
                TopExtensions = @(
                    [pscustomobject]@{ Extension = '.vhdx'; Count = 5; TotalDuration = [long]25000000 },
                    [pscustomobject]@{ Extension = '.dll'; Count = 300; TotalDuration = [long](60000000 * $Factor) })
                TopFiles      = @([pscustomobject]@{ Path = '\\fs\profiles\u1\Profile_u1.vhdx'; Count = 5; TotalDuration = [long]25000000 })
                TopScans      = @(
                    [pscustomobject]@{ Path = '\\fs\profiles\u1\Profile_u1.vhdx'; ProcessPath = 'frxsvc.exe'; SkipReason = 'Not Skipped'; Duration = [long]9000000
                        StartTime = [datetime]'2026-11-30 07:45:00'; EndTime = [datetime]'2026-11-30 07:45:01' },
                    [pscustomobject]@{ Path = 'C:\x.dll'; ProcessPath = 'outlook.exe'; SkipReason = 'User skipped'; Duration = [long]100000
                        StartTime = [datetime]'2026-11-30 07:55:00'; EndTime = [datetime]'2026-11-30 07:55:00' })
            }
        }

        # Simulierte Leistungsindikatoren: kumulative Werte, pro Aufruf eine Sekunde weiter.
        # Die beiden chrome-Instanzen tauschen bei jedem Aufruf ihre Instanznamen (wie Windows beim Umnummerieren).
        function New-PerfSnapshot {
            # $Hidden: Kerne, die von nicht verfolgbaren (kurzlebigen) Prozessen belegt sind
            param([int]$Call, [switch]$PidNames, [double]$Hidden = 0)
            $ts = [double]$Call * 1e7
            $idleName = 'Idle'
            $mk = { param($n, $id, $cores, $ws) [pscustomobject]@{ Name = $n; IDProcess = $id; PercentProcessorTime = [double]$Call * $cores * 1e7
                    Timestamp_Sys100NS = $ts; WorkingSetPrivate = $ws * 1MB; IODataBytesPersec = [double]$Call * 1MB } }
            $a = 'chrome'; $b = 'chrome#1'
            if ($Call % 2) { $a = 'chrome#1'; $b = 'chrome' }
            $def = 'MsMpEng'
            if ($PidNames) { $def = 'MsMpEng_100'; $a = 'chrome_300'; $b = 'chrome_301'; $idleName = 'Idle_0' }
            @(
                [pscustomobject]@{ Name = '_Total'; IDProcess = 0; PercentProcessorTime = 0; Timestamp_Sys100NS = $ts; WorkingSetPrivate = 0; IODataBytesPersec = 0 }
                # 4 Kerne (CoresOverride), 1.0 Kerne von den drei Prozessen belegt, der Rest ist Leerlauf
                [pscustomobject]@{ Name = $idleName; IDProcess = 0; PercentProcessorTime = [double]$Call * (3 - $Hidden) * 1e7; Timestamp_Sys100NS = $ts; WorkingSetPrivate = 0; IODataBytesPersec = 0 }
                (& $mk $def 100 0.1 300)
                (& $mk $a 300 0.45 500)
                (& $mk $b 301 0.45 500)
            )
        }
        $script:CatNames = @('Defender', 'Citrix', 'FSLogix', 'Office', 'Browser', 'Windows')
        $script:CatRegex = @('^(MsMpEng|MsSense)$', '^ctx', '^frx', '^outlook$', '^chrome$', '^svchost$')
    }

    Context 'ConvertTo-Ms' {
        It 'rechnet Ticks, TimeSpan und Einheiten-Texte in Millisekunden um' {
            $global:DefPerfDurationUnit = 'Ticks'
            ConvertTo-Ms ([long]10000)                  | Should -Be 1
            ConvertTo-Ms ([TimeSpan]::FromSeconds(2))   | Should -Be 2000
            ConvertTo-Ms '12.5ms'                       | Should -Be 12.5
            ConvertTo-Ms '2s'                           | Should -Be 2000
            ConvertTo-Ms '00:00:01.5'                   | Should -Be 1500
            ConvertTo-Ms $null                          | Should -Be $null
        }
        It 'beachtet die eingestellte Einheit numerischer Werte' {
            $global:DefPerfDurationUnit = 'Milliseconds'
            ConvertTo-Ms 7 | Should -Be 7
            $global:DefPerfDurationUnit = 'Ticks'
        }
    }

    Context 'Sortierung (PSPropertyComparer)' {
        BeforeAll {
            $script:SortRows = @(
                [pscustomobject]@{ V = 10; R = '1 : 10.0'; T = '10' }
                [pscustomobject]@{ V = 9; R = '1 : 9.0'; T = 'Blockieren' }
                [pscustomobject]@{ V = $null; R = '-'; T = '' }
                [pscustomobject]@{ V = 100; R = '1 : 2.5'; T = '9' }
            )
            function Get-Sorted {
                param($Prop, [bool]$Desc)
                $l = [System.Collections.ArrayList]::new($script:SortRows)
                $l.Sort([DefPerfGui.PSPropertyComparer]::new($Prop, $Desc))
                ($l | ForEach-Object { "$($_.$Prop)" }) -join '|'
            }
        }
        It 'sortiert Zahlen numerisch und leere Werte ans Ende' {
            Get-Sorted V $false | Should -Be '9|10|100|'
            Get-Sorted V $true  | Should -Be '100|10|9|'
        }
        It 'sortiert das Verhaeltnis nach dem Wert hinter dem Doppelpunkt' {
            Get-Sorted R $false | Should -Be '1 : 2.5|1 : 9.0|1 : 10.0|-'
        }
        It 'stellt Zahlen in beiden Richtungen vor Text' {
            Get-Sorted T $false | Should -Be '9|10|Blockieren|'
            Get-Sorted T $true  | Should -Be '10|9|Blockieren|'
        }
    }

    Context 'Zeilenfilter (RowFilter)' {
        BeforeAll {
            $script:Row = [pscustomobject]@{ Worker = 'CTX01'; Kategorie = 'Defender'; Pfad = 'C:\Daten[1]\x.docx'; Bewertung = 'Warnung'; Raw = 'geheim' }
            function New-Filter {
                param($Text, $Include = @{}, $Exclude = @{}, $Skip = @())
                $f = New-Object DefPerfGui.RowFilter
                $f.Text = $Text
                foreach ($k in $Include.Keys) { $f.Include[$k] = [string[]]@($Include[$k]) }
                foreach ($k in $Exclude.Keys) { $f.Exclude[$k] = [string[]]@($Exclude[$k]) }
                foreach ($k in $Skip) { $f.SkipProps[$k] = $true }
                $f
            }
        }
        It 'findet Text ohne Platzhalter-Fehler, auch mit eckigen Klammern' {
            (New-Filter 'daten[1]').Match($script:Row) | Should -Be $true
            (New-Filter '[').Match($script:Row)        | Should -Be $true
            (New-Filter 'gibtsnicht').Match($script:Row) | Should -Be $false
        }
        It 'wendet erlaubte und ausgeschlossene Werte an' {
            (New-Filter '' @{ Worker = 'CTX02' }).Match($script:Row)             | Should -Be $false
            (New-Filter '' @{ Bewertung = 'Warnung', 'Fehler' }).Match($script:Row) | Should -Be $true
            (New-Filter '' @{ GibtEsNicht = 'x' }).Match($script:Row)            | Should -Be $true
            (New-Filter '' @{} @{ Bewertung = 'Warnung' }).Match($script:Row)    | Should -Be $false
        }
        It 'ignoriert ausgenommene Spalten bei der Textsuche' {
            (New-Filter 'geheim').Match($script:Row)             | Should -Be $true
            (New-Filter 'geheim' @{} @{} @('Raw')).Match($script:Row) | Should -Be $false
        }
    }

    Context 'Auswertung der Performance-Aufnahme (Build-Results)' {
        BeforeAll {
            $items = @(
                [pscustomobject]@{ Worker = 'CTX01'; File = 'a.etl'; SizeMB = 1; Report = (New-TestReport 1); Error = $null; RecordMinutes = 10 }
                [pscustomobject]@{ Worker = 'CTX02'; File = 'b.etl'; SizeMB = 1; Report = (New-TestReport 4); Error = $null; RecordMinutes = 10 }
                [pscustomobject]@{ Worker = 'CTX03'; File = 'c.etl'; SizeMB = $null; Report = $null; Error = 'wpr Exitcode 1' }
            )
            $script:Res = Build-Results -Items $items -Settings $script:Settings -OutputFolder 'x'
        }
        It 'berechnet Scanzeit und Scans pro Worker' {
            $w1 = $script:Res.Summary | Where-Object Worker -eq 'CTX01'
            $w1.Scans_Total        | Should -Be 305
            $w1.Scanzeit_Total_s   | Should -Be 8.5
            $w1.Scanzeit_s_pro_Min | Should -Be 0.85
            $w1.NotSkipped         | Should -Be 1
            $w1.UserSkipped        | Should -Be 1
        }
        It 'fuehrt fehlgeschlagene Worker mit Fehlertext und ohne Werte' {
            $w3 = $script:Res.Summary | Where-Object Worker -eq 'CTX03'
            $w3.Fehler | Should -Be 'wpr Exitcode 1'
            @($script:Res.Workers).Count | Should -Be 2
        }
        It 'vergleicht nur Blatt-Pfade und summiert pro Worker' {
            $keys = @($script:Res.CmpPaths | ForEach-Object Key)
            $keys -contains 'C:\Users' | Should -Be $false
            $row = $script:Res.CmpPaths | Where-Object Key -eq 'C:\Users\u1\AppData'
            $row.CTX01_ms | Should -Be 2000
            $row.CTX02_ms | Should -Be 8000
            $row.Summe_ms | Should -Be 10000
            $row.Anzahl_Worker | Should -Be 2
        }
        It 'meldet gescannte VHDX-Dateien und FSLogix in den Hinweisen' {
            $script:Res.Hints | Should -Match 'VHD/VHDX-Dateien werden gescannt'
            $script:Res.Hints | Should -Match 'FSLogix unter den Top 10'
        }
        It 'berechnet ohne bekannte Aufnahmedauer keine Werte pro Minute' {
            $r = Build-Results -Items @([pscustomobject]@{ Worker = 'CTX08'; File = 'k.etl'; SizeMB = 1; Report = (New-TestReport 1); Error = $null }) -Settings $script:Settings -OutputFolder 'x'
            $s = $r.Summary | Select-Object -First 1
            $s.Zeitraum_Min       | Should -Be 10              # Schaetzung aus den Einzelscans (07:45 bis 07:55)
            $s.Zeitraum_Quelle    | Should -Be 'Schaetzung'
            $s.Scanzeit_s_pro_Min | Should -Be $null
            $s.Scans_pro_Min      | Should -Be $null
            $r.MetricName         | Should -Be 'Scanzeit_Total_s'
            $r.Hints              | Should -Match 'Aufnahmedauer unbekannt'
            ($script:Res.Summary | Where-Object Worker -eq 'CTX01').Zeitraum_Quelle | Should -Be 'Aufnahme'
            $script:Res.Hints     | Should -Not -Match 'Aufnahmedauer unbekannt'
        }
        It 'liest auch die JSON-Form eines Reports (Auswertung auf dem Worker)' {
            $json = New-TestReport 1 | ConvertTo-Json -Depth 12 -Compress
            $r = Build-Results -Items @([pscustomobject]@{ Worker = 'CTX09'; File = 'j.etl'; SizeMB = 1; Report = ($json | ConvertFrom-Json); Error = $null; RecordMinutes = 10 }) -Settings $script:Settings -OutputFolder 'x'
            ($r.Summary | Select-Object -First 1).Scanzeit_Total_s | Should -Be 8.5
        }
    }

    Context 'New-CompareTable' {
        It 'begrenzt auf die groessten Schluessel und zaehlt Worker' {
            $rows = @(
                [pscustomobject]@{ Worker = 'A'; Key = 'k1'; TotalDuration_ms = 5 }
                [pscustomobject]@{ Worker = 'B'; Key = 'k1'; TotalDuration_ms = 7 }
                [pscustomobject]@{ Worker = 'A'; Key = 'k2'; TotalDuration_ms = 100 }
                [pscustomobject]@{ Worker = 'A'; Key = 'k3'; TotalDuration_ms = 1 }
            )
            $t = @(New-CompareTable -Rows $rows -Workers 'A', 'B' -Take 2)
            $t.Count | Should -Be 2
            $t[0].Key | Should -Be 'k2'
            $t[1].Key | Should -Be 'k1'
            $t[1].Summe_ms | Should -Be 12
            $t[1].Anzahl_Worker | Should -Be 2
            $t[0].B_ms | Should -Be 0
        }
    }

    Context 'Ressourcenmessung (Remote-ResourceSample)' {
        BeforeAll {
            function Invoke-Sample {
                param([switch]$PidNames, [int]$FailOnCall = -1, [double]$Hidden = 0)
                $global:DpaCall = 0; $global:DpaPidNames = [bool]$PidNames; $global:DpaFail = $FailOnCall; $global:DpaHidden = $Hidden
                Mock Start-Sleep { }
                Mock Get-CimInstance {
                    $global:DpaCall++
                    if ($global:DpaCall -eq $global:DpaFail) { throw 'WMI voruebergehend nicht verfuegbar' }
                    New-PerfSnapshot -Call $global:DpaCall -PidNames:$global:DpaPidNames -Hidden $global:DpaHidden
                }
                @(Remote-ResourceSample -Minutes 0.004 -IntervalSec 1 -CatNames $script:CatNames -CatRegex $script:CatRegex -TopN 25 -SnapshotSec 3600 -CoresOverride 4)
            }
            function Get-DefenderShare {
                param($Out)
                $tot = $Out | Where-Object Kind -eq 'SnapTot' | Select-Object -Last 1
                $def = $Out | Where-Object { $_.Kind -eq 'SnapCat' -and $_.Kategorie -eq 'Defender' -and $_.Snap -eq $tot.Snap }
                [math]::Round($def.Cpu / $tot.TotalCpu * 100, 1)
            }
        }
        It 'verliert keine CPU-Zeit, wenn Windows Instanznamen umnummeriert (chrome / chrome#1)' {
            $out = Invoke-Sample
            Get-DefenderShare $out | Should -Be 10
            $chrome = $out | Where-Object { $_.Kind -eq 'SnapProc' -and $_.Name -eq 'chrome' } | Select-Object -Last 1
            $chrome.MaxInst | Should -Be 2
        }
        It 'erkennt Prozessnamen im Format name_PID' {
            $out = Invoke-Sample -PidNames
            Get-DefenderShare $out | Should -Be 10
            @($out | Where-Object { $_.Kind -eq 'SnapProc' -and $_.Name -eq 'MsMpEng' }).Count | Should -BeGreaterThan 0
        }
        It 'uebersteht einen einzelnen WMI-Fehler' {
            $out = Invoke-Sample -FailOnCall 3
            Get-DefenderShare $out | Should -Be 10
        }
        It 'liefert pro Intervall die Auslastung in Prozent der Kapazitaet' {
            $out = Invoke-Sample
            $tick = $out | Where-Object Kind -eq 'Tick' | Select-Object -First 1
            $cores = 4
            [math]::Round($tick.CpuTotalPct * $cores, 1) | Should -Be 100     # 1.0 Kerne belegt
            [math]::Round($tick.C0 * $cores, 1)          | Should -Be 10      # davon Defender 0.1 Kerne
        }
        It 'zaehlt CPU-Zeit kurzlebiger Prozesse zur genutzten CPU (Nenner ueber den Idle-Prozess)' {
            $out = Invoke-Sample -Hidden 1          # 1.0 Kerne sichtbar + 1.0 Kerne nicht zuordenbar
            Get-DefenderShare $out | Should -Be 5   # 0.1 von 2.0 Kernen (ohne Korrektur waeren es 10 %)
            $tot = $out | Where-Object Kind -eq 'SnapTot' | Select-Object -Last 1
            [math]::Round($tot.UnattributedCpu / $tot.TotalCpu * 100, 1) | Should -Be 50
            $un = $out | Where-Object { $_.Kind -eq 'SnapProc' -and $_.Name -like '(nicht zuordenbar*' } | Select-Object -Last 1
            $un.Kategorie | Should -Be 'Sonstige'
            $tick = $out | Where-Object Kind -eq 'Tick' | Select-Object -First 1
            [math]::Round($tick.CpuTotalPct * 4, 1) | Should -Be 200
        }
        It 'weist ohne kurzlebige Prozesse nichts als nicht zuordenbar aus' {
            $out = Invoke-Sample
            ($out | Where-Object Kind -eq 'SnapTot' | Select-Object -Last 1).UnattributedCpu | Should -Be 0
        }
    }

    Context 'Auswertung der Ressourcenmessung (Build-ResourceResults)' {
        It 'berechnet Anteil, Kerne und Verhaeltnis' {
            $tot = [pscustomobject]@{ Final = $true; Cores = 16; Samples = 10; Elapsed100ns = 50e7; TotalCpu = 100e7; TotalIo = 100MB; TotalWsAvg = 1000MB; OwnCpu = 1e7; ProcessCount = 2 }
            $cats = @(
                [pscustomobject]@{ Kategorie = 'Defender'; Cpu = 10e7; Io = 10MB; WsAvg = 300MB }
                [pscustomobject]@{ Kategorie = 'Browser'; Cpu = 90e7; Io = 90MB; WsAvg = 700MB }
            )
            $procs = @(
                [pscustomobject]@{ Name = 'chrome'; Kategorie = 'Browser'; Cpu = 90e7; Io = 90MB; WsAvg = 700MB; MaxCpuPct = 20; MaxInst = 2 }
                [pscustomobject]@{ Name = 'MsMpEng'; Kategorie = 'Defender'; Cpu = 10e7; Io = 10MB; WsAvg = 300MB; MaxCpuPct = 5; MaxInst = 1 }
            )
            $ticks = 1..4 | ForEach-Object { [pscustomobject]@{ PSComputerName = 'ctx01.dom'; Time = (Get-Date).AddSeconds($_); CpuTotalPct = 12.5; C0 = [double]$_; C1 = 0; C2 = 0; C3 = 0; C4 = 11.5; C5 = 0; C6 = 0 } }
            $r = Build-ResourceResults -Data @{ 'ctx01.dom' = @{ Tot = $tot; Procs = $procs; Cats = $cats } } -Ticks $ticks -Settings $script:Settings -CatNames $script:CatNames -Errors @{ 'ctx02.dom' = 'Zugriff verweigert' }
            $s = $r.Summary | Where-Object Worker -eq 'CTX01'
            $s.Defender_Anteil_CPU_Prozent  | Should -Be 10
            $s.CPU_Gesamt_Prozent           | Should -Be 12.5
            $s.Defender_Kerne               | Should -Be 0.2
            $s.Verhaeltnis_Defender_zu_Rest | Should -Be ('1 : {0:N1}' -f 9)
            $s.CPU_Defender_Max_Prozent     | Should -Be 4
            $s.Rang_Defender                | Should -Be 2
            $s.Bewertung                    | Should -Be 'OK'
            ($r.Summary | Where-Object Worker -eq 'CTX02').Fehler | Should -Be 'Zugriff verweigert'
            @($r.Ticks).Count | Should -Be 4
            ($r.CatPivot | Where-Object Kategorie -eq 'Defender').CTX01_Prozent | Should -Be 10
        }
    }

    Context 'Defender-Features (Build-FeatureViews)' {
        It 'markiert Abweichungen zwischen Workern' {
            $rows = @(
                [pscustomobject]@{ Worker = 'A'; Bereich = 'Schutz'; Feature = 'Netzwerkschutz'; Wert = 'Blockieren'; Bewertung = 'OK'; Hinweis = '' }
                [pscustomobject]@{ Worker = 'B'; Bereich = 'Schutz'; Feature = 'Netzwerkschutz'; Wert = 'Aus'; Bewertung = 'Warnung'; Hinweis = '' }
                [pscustomobject]@{ Worker = 'A'; Bereich = 'Antivirus'; Feature = 'Echtzeitschutz'; Wert = 'Ein'; Bewertung = 'OK'; Hinweis = '' }
                [pscustomobject]@{ Worker = 'B'; Bereich = 'Antivirus'; Feature = 'Echtzeitschutz'; Wert = 'Ein'; Bewertung = 'OK'; Hinweis = '' }
            )
            $v = Build-FeatureViews -Rows $rows -Workers 'A', 'B'
            $np = $v.Matrix | Where-Object Feature -eq 'Netzwerkschutz'
            $np.Abweichung | Should -Be 'ja'
            $np.B          | Should -Be 'Aus'
            ($v.Matrix | Where-Object Feature -eq 'Echtzeitschutz').Abweichung | Should -Be ''
            ($v.Overview | Where-Object Worker -eq 'B').Warnungen | Should -Be 1
        }
    }

    Context 'Aufraeumgarantie der Aufnahme (Invoke-RecordingWorkflow, simuliert)' {
        BeforeAll {
            # Remoting wird durch Platzhalter ersetzt, die jeden Aufruf mitschreiben (Funktionen haben Vorrang vor Cmdlets).
            $global:DpaSim = @{ Calls = (New-Object System.Collections.ArrayList); Unreachable = @(); FailStop = $false; Reports = @{}; SizeMB = @{}; NoAnswer = @() }
            $global:DpaSim.CleanupText = ${function:Remote-Cleanup}.ToString()
            $global:DpaSim.SizeText = ${function:Remote-Size}.ToString()
            $script:CleanupText = ${function:Remote-Cleanup}.ToString()
            $script:StartText = ${function:Remote-Start}.ToString()
            $script:StopText = ${function:Remote-Stop}.ToString()

            function global:Get-PSSession { @() }
            function global:Remove-PSSession { param([Parameter(ValueFromPipeline = $true)]$Session) process { } }
            function global:Start-Sleep { param($Milliseconds, $Seconds) }
            function global:Stop-Job { param($Job) }
            function global:Remove-Job { param($Job, [switch]$Force, $ErrorAction) }
            function global:Receive-Job {
                param($Job, $ErrorAction)
                foreach ($n in $Job.Names) { [pscustomobject]@{ PSComputerName = $n; Json = $global:DpaSim.Reports[$n]; Error = $null } }
            }
            function global:Invoke-Command {
                param($Session, [scriptblock]$ScriptBlock, $ArgumentList, $ThrottleLimit, $ErrorAction, [switch]$AsJob)
                $names = @($Session | ForEach-Object ComputerName)
                [void]$global:DpaSim.Calls.Add([pscustomobject]@{ Names = $names; Text = $ScriptBlock.ToString(); Args = @($ArgumentList) })
                if ($AsJob) { return [pscustomobject]@{ State = 'Completed'; Names = $names } }
                $text = $ScriptBlock.ToString()
                if ($text -eq $global:DpaSim.SizeText) {
                    foreach ($n in $names) { [pscustomobject]@{ PSComputerName = $n; MB = [double]$global:DpaSim.SizeMB[$n] } }
                }
                elseif ($text -eq $global:DpaSim.CleanupText) {
                    foreach ($n in $names) { if ($global:DpaSim.NoAnswer -notcontains $n) { [pscustomobject]@{ PSComputerName = $n; Ok = $true; Meldung = 'Aufnahme abgebrochen' } } }
                }
            }
            function New-FakeSession { param($Name) [pscustomobject]@{ ComputerName = $Name; State = 'Opened' } }
            function Open-Sessions { param([string[]]$Servers, $Settings, $Credential) foreach ($x in $Servers) { New-FakeSession $x } }
            function Get-LiveSessions {
                param([string[]]$Names, $Credential)
                @($Names | Where-Object { $global:DpaSim.Unreachable -notcontains $_ } | ForEach-Object { New-FakeSession $_ })
            }
            function Invoke-OnSessions {
                param($Sessions, [scriptblock]$Block, [object[]]$ArgList, $Settings, [switch]$All)
                $text = $Block.ToString()
                [void]$global:DpaSim.Calls.Add([pscustomobject]@{ Names = @($Sessions | ForEach-Object ComputerName); Text = $text; Args = $ArgList })
                if ($text -eq $script:StartText) {
                    foreach ($x in $Sessions) { [pscustomobject]@{ PSComputerName = $x.ComputerName; Ok = ($x.ComputerName -ne 'ctx-nostart'); TempTo = $true; Watchdog = $true; AclOk = ($x.ComputerName -ne 'ctx-noacl'); FreeMB = 20000; BaseMB = 0; Profil = 'Test'; Meldung = '' } }
                }
                elseif ($text -eq $script:StopText) {
                    if ($global:DpaSim.FailStop) { throw 'Simulierter Fehler beim Stoppen' }
                    foreach ($x in $Sessions) { [pscustomobject]@{ PSComputerName = $x.ComputerName; Ok = $true; SizeMB = 12; Name = "$($x.ComputerName)_x.etl"; Path = "D:\Trace\$($x.ComputerName)_x.etl"; Meldung = '' } }
                }
            }
            function Invoke-Sim {
                param([string[]]$Servers, [hashtable]$Override = @{})
                $global:DpaSim.Calls.Clear()
                $sync.Cancel = $false; $sync.StopNow = $false; $sync.Results = $null
                $x = $null
                while ($sync.Log.TryDequeue([ref]$x)) { }
                $set = $script:Settings.Clone()
                $set.CollectFolder = Join-Path ([IO.Path]::GetTempPath()) ('dpa-test-' + [guid]::NewGuid().ToString('N'))
                $set.RecordMinutes = 0.0001; $set.RemoteFolder = 'D:\Trace'; $set.Instance = 'DefenderPerfGui'
                $set.CancelExisting = $false; $set.FallbackProfile = $true; $set.MaxEtlMB = 4096; $set.ThrottleLimit = 32
                $set.DeleteRemote = $true; $set.AnalyzeLocation = 'Remote'; $set.CopyEtl = $false; $set.ExportCsv = $false
                foreach ($k in $Override.Keys) { $set[$k] = $Override[$k] }
                $script:SimFolder = $set.CollectFolder
                try { Invoke-RecordingWorkflow @{ Servers = $Servers; Settings = $set; Credential = $null } } catch { $script:SimError = $_ }
                $script:SimLog = @($sync.Log.ToArray())
                Remove-Item -LiteralPath $set.CollectFolder -Recurse -Force -ErrorAction SilentlyContinue
            }
            function Get-CleanupCalls { @($global:DpaSim.Calls | Where-Object { $_.Text -eq $script:CleanupText }) }
        }
        AfterAll {
            foreach ($f in 'Get-PSSession', 'Remove-PSSession', 'Start-Sleep', 'Stop-Job', 'Remove-Job', 'Receive-Job', 'Invoke-Command') {
                Remove-Item "function:global:$f" -ErrorAction SilentlyContinue
            }
            Remove-Variable DpaSim -Scope Global -ErrorAction SilentlyContinue
        }

        It 'bricht bei Abbruch (z.B. Fenster schliessen) die Aufnahme auf allen gestarteten Workern ab' {
            $global:DpaSim.Unreachable = @(); $global:DpaSim.FailStop = $false
            $script:SimError = $null
            function Start-Sleep { $sync.Cancel = $true }
            Invoke-Sim -Servers 'ctx01', 'ctx02', 'ctx-nostart' -Override @{ RecordMinutes = 5 }
            $c = @(Get-CleanupCalls)
            $c.Count | Should -Be 1
            ($c[0].Names | Sort-Object) -join ',' | Should -Be 'ctx01,ctx02'      # nicht gestarteter Worker bleibt unberuehrt
            $c[0].Args[2] | Should -Be $true                                      # wpr -cancel
            $sync.Results | Should -Be $null
            "$script:SimError" | Should -Be ''
        }
        It 'bricht die Aufnahme auch ab, wenn der Ablauf mit einem Fehler endet' {
            $global:DpaSim.Unreachable = @(); $global:DpaSim.FailStop = $true
            $script:SimError = $null
            Invoke-Sim -Servers 'ctx01', 'ctx02'
            "$script:SimError" | Should -Match 'Simulierter Fehler'
            $c = @(Get-CleanupCalls)
            $c.Count | Should -Be 1
            @($c[0].Names).Count | Should -Be 2
            $c[0].Args[2] | Should -Be $true
        }
        It 'meldet nicht erreichbare Worker mit dem Befehl zum manuellen Abbrechen' {
            $global:DpaSim.Unreachable = @('ctx02'); $global:DpaSim.FailStop = $true
            Invoke-Sim -Servers 'ctx01', 'ctx02'
            (Get-CleanupCalls)[0].Names -join ',' | Should -Be 'ctx01'
            ($script:SimLog -join "`n") | Should -Match 'ctx02 nicht erreichbar.*wpr -cancel -instancename DefenderPerfGui'
        }
        It 'wertet auf den Workern aus und loescht danach nur die eigene ETL-Datei (ohne Abbruch)' {
            $global:DpaSim.Unreachable = @(); $global:DpaSim.FailStop = $false
            $json = New-TestReport 1 | ConvertTo-Json -Depth 12 -Compress
            $global:DpaSim.Reports = @{ ctx01 = $json; ctx02 = $json }
            $script:SimError = $null
            Invoke-Sim -Servers 'ctx01', 'ctx02'
            $c = @(Get-CleanupCalls)
            $c.Count | Should -Be 1
            @($c[0].Names).Count | Should -Be 2
            $c[0].Args[2] | Should -Be $false
            $c[0].Args[3] | Should -Match '^\{0\}_\d{4}-\d{2}-\d{2}_\d{4}\.etl$'
            @($sync.Results.Workers).Count | Should -Be 2
            "$script:SimError" | Should -Be ''
        }
        It 'richtet beim Start den Zeitabbruch auf dem Worker ein (Dauer plus 30 Minuten)' {
            $global:DpaSim.Unreachable = @(); $global:DpaSim.FailStop = $false
            Invoke-Sim -Servers 'ctx01' -Override @{ RecordMinutes = 0.0001 }
            $st = @($global:DpaSim.Calls | Where-Object { $_.Text -eq $script:StartText })
            $st.Count | Should -Be 1
            $st[0].Args[6] | Should -Be 31
            ($script:SimLog -join "`n") | Should -Match 'Zeitabbruch auf den Workern eingerichtet'
        }
        It 'entfernt den Zeitabbruch beim Stoppen und beim Aufraeumen' {
            $script:StopText    | Should -Match 'Unregister-ScheduledTask'
            $script:CleanupText | Should -Match 'Unregister-ScheduledTask'
            $script:StartText   | Should -Match 'Register-ScheduledTask'
        }
        It 'laesst die ETL-Datei liegen, wenn das Loeschen ausgeschaltet ist' {
            $global:DpaSim.Unreachable = @(); $global:DpaSim.FailStop = $false
            Invoke-Sim -Servers 'ctx01' -Override @{ DeleteRemote = $false }
            @(Get-CleanupCalls).Count | Should -Be 0
        }
        It 'loescht die ETL-Datei nicht, wenn die Auswertung auf dem Worker fehlgeschlagen ist' {
            $global:DpaSim.Unreachable = @(); $global:DpaSim.FailStop = $false
            $json = New-TestReport 1 | ConvertTo-Json -Depth 12 -Compress
            $global:DpaSim.Reports = @{ ctx01 = $json }       # ctx02 liefert keine Auswertung
            $script:SimError = $null
            Invoke-Sim -Servers 'ctx01', 'ctx02'
            $c = @(Get-CleanupCalls)
            $c.Count | Should -Be 1
            ($c[0].Names -join ',') | Should -Be 'ctx01'
            ($script:SimLog -join "`n") | Should -Match 'ctx02 : ETL wurde weder kopiert noch ausgewertet'
            "$script:SimError" | Should -Be ''
            $global:DpaSim.Reports = @{ ctx01 = $json; ctx02 = $json }
        }
        It 'warnt, wenn sich die Zugriffsrechte des Ablageordners nicht beschraenken liessen' {
            $global:DpaSim.Unreachable = @(); $global:DpaSim.FailStop = $false
            Invoke-Sim -Servers 'ctx-noacl'
            ($script:SimLog -join "`n") | Should -Match 'Auf 1 Server\(n\) liessen sich die Zugriffsrechte'
            Invoke-Sim -Servers 'ctx01'
            ($script:SimLog -join "`n") | Should -Not -Match 'Zugriffsrechte des Ablageordners'
        }
        It 'fuehrt einen Worker ueber dem Groessenlimit erst nach bestaetigtem Abbruch als aufgeraeumt' {
            $global:DpaSim.Calls.Clear()
            $x = $null
            while ($sync.Log.TryDequeue([ref]$x)) { }
            $global:DpaSim.SizeMB = @{ ctx01 = 5000; ctx02 = 5000; ctx03 = 100 }
            $global:DpaSim.NoAnswer = @('ctx02')
            $sessions = 'ctx01', 'ctx02', 'ctx03' | ForEach-Object { New-FakeSession $_ }
            $set = @{ RemoteFolder = 'D:\Trace'; Instance = 'DefenderPerfGui' }
            $done = @(Invoke-SizeCheck -Sessions $sessions -Settings $set -Limits @{ ctx01 = 4096; ctx02 = 4096; ctx03 = 4096 } -BaseMB @{ ctx01 = 0; ctx02 = 0; ctx03 = 0 })
            ($done -join ',') | Should -Be 'ctx01'
            $c = @(Get-CleanupCalls)
            $c.Count | Should -Be 1
            (($c[0].Names | Sort-Object) -join ',') | Should -Be 'ctx01,ctx02'
            $c[0].Args[2] | Should -Be $true
            $log = @($sync.Log.ToArray()) -join "`n"
            $log | Should -Match 'ctx02 : Trace groesser als 4096 MB, aber der Abbruch ist nicht bestaetigt'
            $global:DpaSim.NoAnswer = @()
        }
    }

    Context 'Zeitstempel, Export-Schutz und Ablageordner' {
        It 'rechnet Windows-FILETIME-Werte (Zahl oder Text) in ein Datum um' {
            $expected = [datetime]'2026-12-01 09:00:00'
            $ft = $expected.ToFileTime()
            (ConvertTo-DateTimeSafe $ft)    | Should -Be $expected
            (ConvertTo-DateTimeSafe "$ft")  | Should -Be $expected
            (ConvertTo-DateTimeSafe '99999999999999999999') | Should -Be $null
            (ConvertTo-DateTimeSafe '2026-12-01T09:00:00')  | Should -Be $expected
        }
        It 'entschaerft Formeln im Export, ohne die Zeilen der Oberflaeche zu aendern' {
            $rows = @(
                [pscustomobject]@{ Key = '=HYPERLINK("http://x","y")'; Wert = 5 }
                [pscustomobject]@{ Key = 'C:\Users\u1\a.dll'; Wert = -3 }
                [pscustomobject]@{ Key = '@SUM(A1)'; Wert = 1 }
                [pscustomobject]@{ Key = '-'; Wert = 0 }
                [pscustomobject]@{ Key = '-cmd'; Wert = 0 }
                [pscustomobject]@{ Key = '-5.2'; Wert = 0 }
            )
            $out = @(Protect-ExportRows $rows)
            $out.Count   | Should -Be 6
            $out[0].Key  | Should -Be "'=HYPERLINK(`"http://x`",`"y`")"
            $out[1].Key  | Should -Be 'C:\Users\u1\a.dll'
            $out[1].Wert | Should -Be -3
            $out[2].Key  | Should -Be "'@SUM(A1)"
            $out[3].Key  | Should -Be '-'
            $out[4].Key  | Should -Be "'-cmd"
            $out[5].Key  | Should -Be '-5.2'
            $rows[0].Key | Should -Be '=HYPERLINK("http://x","y")'
        }
        It 'lehnt Laufwerke, Systemordner und relative Pfade als Ablageordner ab' {
            (Test-RemoteFolder 'C:\PerfLogs\DefenderPerf') | Should -Be $null
            (Test-RemoteFolder 'D:\Trace')                 | Should -Be $null
            (Test-RemoteFolder 'D:\')                      | Should -Not -Be $null
            (Test-RemoteFolder 'C:\Windows\Temp')          | Should -Not -Be $null
            (Test-RemoteFolder 'C:\Users\u1\Trace')        | Should -Not -Be $null
            (Test-RemoteFolder 'C:\PerfLogs')              | Should -Not -Be $null
            (Test-RemoteFolder 'D:\Trace\..\Windows')      | Should -Not -Be $null
            (Test-RemoteFolder '\\server\share\x')         | Should -Not -Be $null
            (Test-RemoteFolder 'Trace')                    | Should -Not -Be $null
        }
        It 'gibt den Workern beide Hilfsfunktionen mit (WPR-Profil und Ordnerrechte)' {
            $text = Get-HelperText
            { [scriptblock]::Create($text) } | Should -Not -Throw
            $text | Should -Match 'function Find-MpWprp'
            $text | Should -Match 'function Protect-RemoteDir'
        }
        It 'beschraenkt den Ablageordner auf Administratoren und SYSTEM (nur Windows mit Adminrechten)' -Skip:(-not (Test-DpaWindowsAdmin)) {
            $dir = Join-Path ([IO.Path]::GetTempPath()) ('dpa-acl-' + [guid]::NewGuid().ToString('N'))
            try {
                $r = Protect-RemoteDir -Path $dir
                $r.Ok    | Should -Be $true
                $r.AclOk | Should -Be $true
                $acl = Get-Acl -LiteralPath $dir
                $acl.AreAccessRulesProtected | Should -Be $true
                $sids = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
                ($sids -join ',') | Should -Be 'S-1-5-18,S-1-5-32-544'
                # Ein zweiter Aufruf auf dem vorhandenen Ordner bleibt erfolgreich, und Dateien lassen sich weiter anlegen
                (Protect-RemoteDir -Path $dir).AclOk | Should -Be $true
                Set-Content -LiteralPath (Join-Path $dir 'x.txt') -Value 'x'
                (Test-Path -LiteralPath (Join-Path $dir 'x.txt')) | Should -Be $true
            }
            finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
        }
        It 'lehnt einen Ablageordner ab, der ein Verweis (Junction) ist (nur Windows mit Adminrechten)' -Skip:(-not (Test-DpaWindowsAdmin)) {
            $base = Join-Path ([IO.Path]::GetTempPath()) ('dpa-jn-' + [guid]::NewGuid().ToString('N'))
            $target = Join-Path $base 'ziel'
            $link = Join-Path $base 'verweis'
            try {
                $null = New-Item -ItemType Directory -Path $target -Force
                $null = & cmd.exe /c mklink /J "$link" "$target"
                $r = Protect-RemoteDir -Path (Join-Path $link 'DefenderPerf')
                $r.Ok      | Should -Be $false
                $r.Meldung | Should -Match 'Verweis'
                (Test-Path -LiteralPath (Join-Path $target 'DefenderPerf')) | Should -Be $false
            }
            finally {
                if (Test-Path -LiteralPath $link) { $null = & cmd.exe /c rmdir "$link" }
                Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }

    Context 'Ressourcenmessung: Mindestlast und unvollstaendige Messung' {
        BeforeAll {
            function New-ResData {
                # $LoadCores: belegte Kerne (von 16), davon Defender 30 Prozent
                param([double]$LoadCores)
                $el = 50e7
                $total = $LoadCores * $el
                $tot = [pscustomobject]@{ Final = $false; Cores = 16; Samples = 10; Elapsed100ns = $el; TotalCpu = $total; TotalIo = 100MB; TotalWsAvg = 1000MB; OwnCpu = 0; UnattributedCpu = 0; ProcessCount = 2 }
                $cats = @(
                    [pscustomobject]@{ Kategorie = 'Defender'; Cpu = $total * 0.3; Io = 10MB; WsAvg = 300MB }
                    [pscustomobject]@{ Kategorie = 'Browser'; Cpu = $total * 0.7; Io = 90MB; WsAvg = 700MB }
                )
                $procs = @(
                    [pscustomobject]@{ Name = 'chrome'; Kategorie = 'Browser'; Cpu = $total * 0.7; Io = 90MB; WsAvg = 700MB; MaxCpuPct = 20; MaxInst = 2 }
                    [pscustomobject]@{ Name = 'MsMpEng'; Kategorie = 'Defender'; Cpu = $total * 0.3; Io = 10MB; WsAvg = 300MB; MaxCpuPct = 5; MaxInst = 1 }
                )
                @{ Tot = $tot; Procs = $procs; Cats = $cats }
            }
        }
        It 'warnt bei hohem Defender-Anteil nur ab der Mindestlast' {
            # leer: 0.8 von 16 Kernen = 5 Prozent Gesamtlast; voll: 8 von 16 Kernen = 50 Prozent
            $r = Build-ResourceResults -Data @{ 'leer.dom' = (New-ResData 0.8); 'voll.dom' = (New-ResData 8) } -Ticks @() -Settings $script:Settings -CatNames $script:CatNames -Errors @{}
            $leer = $r.Summary | Where-Object Worker -eq 'LEER'
            $voll = $r.Summary | Where-Object Worker -eq 'VOLL'
            $leer.Defender_Anteil_CPU_Prozent | Should -Be 30
            $leer.Bewertung | Should -Be 'OK'
            $voll.Bewertung | Should -Be 'Warnung'
            $r.Hints | Should -Match 'VOLL: Defender-Anteil'
            $r.Hints | Should -Match 'deshalb keine Warnung\): LEER'
        }
        It 'nennt Worker mit unvollstaendiger Messung in den Hinweisen' {
            $r = Build-ResourceResults -Data @{ 'a.dom' = (New-ResData 8); 'b.dom' = (New-ResData 8) } -Ticks @() -Settings $script:Settings -CatNames $script:CatNames -Errors @{} -Incomplete @{ 'b.dom' = $true }
            ($r.Incomplete -join ',') | Should -Be 'B'
            $r.Hints | Should -Match 'Messung unvollstaendig.*: B\.'
        }
    }

    Context 'Skriptdatei' {
        BeforeAll {
            $script:Tokens = $null; $script:ParseErrors = $null
            $script:Ast = [System.Management.Automation.Language.Parser]::ParseFile($script:ScriptPath, [ref]$script:Tokens, [ref]$script:ParseErrors)
            $script:Source = [IO.File]::ReadAllText($script:ScriptPath)
        }
        It 'hat keine Syntaxfehler' {
            @($script:ParseErrors).Count | Should -Be 0
        }
        It 'verwendet keine Syntax, die Windows PowerShell 5.1 nicht kennt' {
            $kinds = @($script:Tokens | ForEach-Object { "$($_.Kind)" })
            foreach ($k in 'QuestionQuestion', 'QuestionQuestionEquals', 'QuestionDot', 'QuestionLBracket', 'AndAnd', 'OrOr', 'QuestionMark') {
                ($kinds -contains $k) | Should -Be $false
            }
        }
        It 'beginnt mit einem UTF-8-BOM (noetig fuer Umlaute unter Windows PowerShell 5.1)' {
            $b = [IO.File]::ReadAllBytes($script:ScriptPath)
            ('{0:X2}{1:X2}{2:X2}' -f $b[0], $b[1], $b[2]) | Should -Be 'EFBBBF'
        }
        It 'hat gueltiges XAML und kennt jedes im Code verwendete Steuerelement' {
            $m = [regex]::Match($script:Source, "(?s)\`$XamlText = @'\r?\n(.*?)\r?\n'@")
            $m.Success | Should -Be $true
            { [xml]$m.Groups[1].Value } | Should -Not -Throw
            $names = @([regex]::Matches($m.Groups[1].Value, 'x:Name="(\w+)"') | ForEach-Object { $_.Groups[1].Value })
            $used = @([regex]::Matches($script:Source, '\$ui\.(\w+)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
            $missing = @($used | Where-Object { $names -notcontains $_ })
            ($missing -join ', ') | Should -Be ''
        }
    }
}

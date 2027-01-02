# Windows security.scan (protocol section 12.15): dot-sourced by tasks_ps1.ps1,
# which has loaded the runner, stubbed what only works on Windows and defines
# Check, Params, Ok and $twWork. Here a table stands for the registry, real
# temporary folders for the profiles, and shell scripts inside real zip files
# for the tools; queries run their own text against the cmdlets defined below,
# so the event and audit queries are tested as they are sent.
$realScReady = ${function:Test-ScToolReady}; $realScLocal = ${function:Test-ScLocalPath}; $realScSave = ${function:Save-ScDownload}
$bs = [string][char]92
$scWork = Join-Path $twWork 'scan'; [void][IO.Directory]::CreateDirectory($scWork)
$scWork = [string](& /bin/sh -c 'cd "$1" && pwd -P' sh $scWork)      # without a link in it (macOS: /var, /tmp)
$savedEnv = @{}; foreach ($n in 'TEMP', 'TMP', 'ProgramData', 'SystemDrive', 'WINDIR') { $savedEnv[$n] = [Environment]::GetEnvironmentVariable($n) }
$env:TEMP = Join-Path $scWork 'tmp'; $env:ProgramData = Join-Path $scWork 'ProgramData'; $env:WINDIR = 'C:\Windows'
[void][IO.Directory]::CreateDirectory($env:TEMP); [void][IO.Directory]::CreateDirectory($env:ProgramData)
$now = Get-RhNow
$sidBase = 'S-1-5-21-111111111-222222222-333333333-'
$ada = @{ Sid = $sidBase + '1001'; Name = 'ada'; Dir = (Join-Path $scWork 'Users/ada') }
[void][IO.Directory]::CreateDirectory($ada.Dir)
function ScFile([string]$Path, [string]$Text) { [void][IO.Directory]::CreateDirectory((Split-Path -Parent $Path)); [IO.File]::WriteAllText($Path, $Text); return $Path }

# ---- parameters, catalog, time limits ----
$bad = @()
foreach ($c in @(@(@{}, ''), @(@{ level = '1' }, ''), @(@{ level = '3'; tools = 'yara,hayabusa' }, ''), @(@{ level = '2'; tools = 'clamav,lynis,yara,trivy,hayabusa' }, ''), @(@{ tools = '' }, ''),
        @(@{ level = '0' }, 'one of: 1 2 3'), @(@{ level = '4' }, 'one of: 1 2 3'), @(@{ level = '01' }, 'one of: 1 2 3'), @(@{ level = "1`n" }, 'one of: 1 2 3'), @(@{ level = 2 }, 'not a string'),
        @(@{ tools = 'nmap' }, "unknown tool 'nmap'"), @(@{ tools = 'yara,evil' }, "unknown tool 'evil'"), @(@{ tools = 'yara,yara' }, 'twice'), @(@{ tools = 'Yara' }, 'comma-separated'),
        @(@{ tools = 'yara;calc' }, 'comma-separated'), @(@{ url = 'https://evil.example' }, "unknown parameter 'url'"))) {
    $r = Params 'security.scan' $c[0]
    if (($c[1] -eq '' -and $r.Err) -or ($c[1] -ne '' -and -not $r.Err.Contains($c[1]))) { $bad += ('{0} -> {1}' -f (ConvertTo-Json $c[0] -Compress), $r.Err) }
}
Check 'scan params: level 1 to 3 and known tool IDs only; an unknown tool, a repeat or another parameter is refused' ($bad.Count -eq 0) ($bad -join ' | ')
Check 'scan params: the level defaults to 1 and no tool' ((Params 'security.scan' @{}).Ok['level'] -ceq '1' -and -not (Params 'security.scan' @{}).Ok.Contains('tools'))
Check 'scan catalog: in the Windows catalog, idempotent, 900 / 3600 / 10800 s' ($TaskParams.ContainsKey('security.scan') -and (Test-Idempotent 'security.scan') -and (Get-Ceiling 'security.scan' @{ level = '1' }) -eq 900 -and (Get-Ceiling 'security.scan' @{ level = '2' }) -eq 3600 -and (Get-Ceiling 'security.scan' @{ level = '3' }) -eq 10800 -and (Get-Ceiling 'security.posture') -eq 1800)

# ---- the pinned tools ----
$flat = @(); foreach ($id in $ScTable.Keys) { foreach ($ar in $ScTable[$id].Arch.Keys) { foreach ($a in @($ScTable[$id].Arch[$ar])) { $flat += , @($id, $ar, $a) } } }
$bad = @($flat | Where-Object { $a = $_[2]; $a.Url -cnotmatch '^https://github\.com/Yamato-Security/hayabusa/releases/download/' -or $a.Sha -cnotmatch '^[0-9a-f]{64}\z' -or $a.Size -lt 1000000 -or
        @($a.Files | Where-Object { $_.Count -ne 4 -or $_[3] -cnotmatch '^[0-9a-f]{64}\z' -or $_[1] -match '[\\/]' }).Count -gt 0 })
Check 'scan tools: every download is pinned (publisher on HTTPS, size, SHA-256, each file inside), for x64 and arm64' ($flat.Count -eq 2 -and $bad.Count -eq 0 -and $ScTable.Count -eq 1) "n=$($flat.Count) bad=$($bad.Count)"

# ---- report lines ----
function Cover([string]$Area) { $c = $script:Sc.Cover[$Area]; return ('{0} {1}' -f $c.S, $c.R).Trim() }
Reset-Sc '1' @() 600
$evil = "x`"},{`"t`":`"end`"}`r`nRH-SCAN-V1 run_other01 {} " + [char]0x202E + [char]0xE9 + $bs + [char]0 + ('A' * 400)
Add-ScFind 'persist.new_task' $evil 2000000 $now
Add-ScFind 'persist.new_task' ($bs * 300)
$rep = Get-ScReport 'run_scanrep1'
$j = @($rep | ForEach-Object { $_.Substring('RH-SCAN-V1 run_scanrep1 '.Length) | ConvertFrom-Json })
Check 'scan report: hostile text is one line of printable ASCII, cut at 200, valid JSON within 1024 bytes, no forged line' ($rep.Count -eq 4 -and @($rep | Where-Object { $_ -cnotmatch '^RH-SCAN-V1 run_scanrep1 \{[\x20-\x7e]*\}\z' -or $_.Length -gt 1024 }).Count -eq 0 -and $j[0].t -eq 'head' -and $j[3].t -eq 'end' -and $j[1].sub.Length -eq 200 -and $j[1].sub.Contains('??RH-SCAN') -and $j[1].n -eq 1000000 -and $j[2].sub -ceq ($bs * 200)) ($rep -join ' / ')
Reset-Sc '3' @() 600
foreach ($i in 1..70) { Add-ScFind 'persist.new_service' "s$i" }
foreach ($i in 1..70) { Add-ScFind 'evt.rule' "low $i" 1 $now 'low' }
Add-ScFind 'evt.rule' 'the critical one' 1 $now 'critical'
foreach ($i in 1..70) { Add-ScFind 'config.av_exclusion' "e$i" }
foreach ($i in 1..70) { Add-ScFind 'malware.detected' "y$i" }
Add-ScFind 'malware.detected' 'defender|X|active' 1 $now
Add-ScFind 'signin.log_cleared' 'Security' 1 $now
$j = @(Get-ScReport 'run_scanrep2' | ForEach-Object { $_.Substring(24) | ConvertFrom-Json }); $fs = @($j | Where-Object { $_.t -eq 'f' })
Check 'scan report: at most 200 findings, 60 of a check but every detection, the worst first, capped said' ($fs.Count -eq 200 -and $j[-1].capped -eq $true -and $j[-1].f -eq 200 -and @($fs | Where-Object { $_.id -eq 'malware.detected' }).Count -eq 71 -and $fs[0].id -like 'malware.*' -and @($fs | Where-Object { $_.id -eq 'signin.log_cleared' }).Count -eq 1 -and @($fs | Where-Object { $_.id -eq 'evt.rule' })[0].sub -ceq 'the critical one') "n=$($fs.Count)"
Reset-Sc '3' @() 600; foreach ($i in 1..50) { Add-ScFind 'evt.rule' "r$i" 1 $now 'low' }
Check 'scan report: at most 40 event rules' (@(@($rep = Get-ScReport 'run_x'; $rep) | Where-Object { $_.Contains('"evt.rule"') }).Count -eq 40 -and $script:Sc.Capped)

# Too much of one person, or of one area, does not push out the others.
Reset-Sc '3' @() 600; foreach ($x in 'signin', 'account', 'persist', 'config', 'malware', 'events') { $script:Sc.Cover[$x] = @{ S = 'ok'; R = '' } }
$script:Sc.Who = 'S-1'; foreach ($i in 1..60) { foreach ($c in 'persist.new_startup', 'persist.new_task', 'persist.temp_path', 'persist.new_ssh_key') { Add-ScFind $c "$c$i" } }
$script:Sc.Who = 'S-2'; Add-ScFind 'persist.new_extension' 'of another person'; $script:Sc.Who = ''; Add-ScFind 'persist.new_startup' 'of this computer'
Add-ScFind 'config.av_off' 'Microsoft Defender'; Add-ScFind 'config.reboot_required' 'restart'; Add-ScFind 'signin.new_source' 'x'; Add-ScFind 'evt.rule' 'critical rule' 1 $now 'critical'
$rep = Get-ScReport 'run_x'; $al = $rep -join ''; $cv = @($script:Sc.Cover.Keys | ForEach-Object { '{0} {1} {2}' -f $_, $script:Sc.Cover[$_].S, $script:Sc.Cover[$_].R }) -join ';'
$miss = @('of another person', 'of this computer', 'config.av_off', 'config.reboot_required', 'signin.new_source', 'critical rule' | Where-Object { -not $al.Contains($_) })
Check 'scan report: one person''s items push out no other finding; the area that loses some is partial too_many, the others stay ok' ($miss.Count -eq 0 -and $cv -ceq 'signin ok ;account ok ;persist partial too_many;config ok ;malware ok ;events ok ' -and $script:Sc.Capped -and @($rep | Where-Object { $_.Contains('"t":"f"') }).Count -eq 200) "$($miss -join ',') $cv"
Reset-Sc '3' @() 600; foreach ($x in 'config', 'events', 'malware') { $script:Sc.Cover[$x] = @{ S = 'ok'; R = '' } }; foreach ($i in 1..190) { Add-ScFind 'malware.detected' "m$i" }; foreach ($i in 1..50) { Add-ScFind 'evt.rule' "r$i" 1 $now 'critical' }; foreach ($i in 1..61) { Add-ScFind 'config.av_exclusion' "e$i" }
$al = Get-ScReport 'run_x'; Check 'scan report: no malware detection is dropped; every area that loses a finding says so' (@($al | Where-Object { $_.Contains('malware.detected') }).Count -eq 190 -and (Cover 'events') -ceq 'partial too_many' -and (Cover 'config') -ceq 'partial too_many' -and (Cover 'malware') -ceq 'ok') "$(Cover 'events') $(Cover 'config')"

$bad = @()
foreach ($c in @(@('cloud_files', 'timeout'), @('cloud_files', 'too_many'), @('user_signed_out', 'cloud_files'), @('user_signed_out', 'audit_off'), @('cloud_files', 'audit_unknown'), @('audit_off', 'log_short'), @('large_files', 'some_new_reason'), @('user_signed_out', 'timeout'))) {
    foreach ($o in @(, @($c[0], $c[1])) + @(, @($c[1], $c[0]))) { Reset-Sc '1' @() 600; foreach ($x in $o) { Add-ScGap 'persist' $x }; if ($script:Sc.Cover['persist'].R -cne $c[1]) { $bad += ($o -join '>') } }
}
foreach ($x in 'timeout', 'failed', 'unreadable', 'too_many', 'no_log', 'verify_failed') { foreach ($o in @(, @('log_short', $x)) + @(, @($x, 'log_short'))) { Reset-Sc '3' @() 600; foreach ($y in $o) { Add-ScGap 'events' $y }; if ($script:Sc.Cover['events'].R -cne $x) { $bad += ($o -join '>') } } }
Reset-Sc '1' @() 600; Add-ScGap 'signin' 'log_short'; Add-ScGap 'signin' 'audit_off'; if ($script:Sc.Cover['signin'].R -cne 'log_short') { $bad += 'signin' }
Reset-Sc '1' @() 600; Add-ScGap 'persist' 'timeout'; Add-ScGap 'persist' 'unreadable'; $a = $script:Sc.Cover['persist'].R; Add-ScGap 'persist' 'user_signed_out' 'unavailable'; $b = $script:Sc.Cover['persist'].R
Check 'scan report: the heaviest reason is sent whatever the order, a note never hides a gap; the state comes first' ($bad.Count -eq 0 -and $a -ceq 'timeout' -and $b -ceq 'user_signed_out') "$($bad -join ' ') $a $b"

# ---- stubs: the registry, files, cmdlets ----
$script:Reg = @{}
function Get-ScRegValues([string]$Path) { foreach ($k in $script:Reg.Keys) { if ($k -ieq $Path) { if ($script:Reg[$k] -is [string]) { throw (New-Object Security.SecurityException 'SECRET denied') }; return $script:Reg[$k] } }; return $null }
if (Test-Path function:Get-ScTaskPaths) { $realTaskPaths = ${function:Get-ScTaskPaths} }; function Get-ScTaskPaths { return @{ '{1}' = '\Backup' } }
function Get-ScRegKeys([string]$Path) {
    $n = @()
    foreach ($k in $script:Reg.Keys) {
        if ($k.StartsWith($Path + $bs, [StringComparison]::OrdinalIgnoreCase)) { $x = $k.Substring($Path.Length + 1).Split($bs)[0]; if ($n -notcontains $x) { $n += $x } }
    }
    return $n
}
function Test-ScRegKey([string]$Path) { return ($null -ne (Get-ScRegValues $Path) -or @(Get-ScRegKeys $Path).Count -gt 0) }
function Test-ScLocalPath([string]$Path) { return ((& $realScLocal $Path) -or $Path.StartsWith($scWork)) }
function Get-ScProfiles { return $ada }
function Get-ScWinDir { return 'C:\Windows' }
$script:Sigs = @{}; $script:SigAsked = @(); $script:Exist = @()
$realScFile = ${function:Get-ScFile}
function Get-ScFile([string]$Path, [string]$Area) { if ($script:Exist -contains $Path) { return [pscustomobject]@{ FullName = $Path; Length = 10 } }; if ($Path -cmatch '^[A-Z]:') { return $null }; return & $realScFile $Path $Area }
function Get-ScSignature([string]$Path) { $script:SigAsked += $Path; if ($script:Sigs[$Path]) { return $script:Sigs[$Path] }; return 'Valid' }
# Queries: an answer by name, else the query's own text with the cmdlets below.
$script:QAns = @{}; $script:QText = @{}; $script:QSecs = @{}
function Invoke-RhTimed([string]$Name, [int]$Seconds, [string]$Command) {
    $script:QText[$Name] = $Command; $script:QSecs[$Name] = $Seconds
    if ($script:QAns.ContainsKey($Name)) { return $script:QAns[$Name] }
    try { return @{ Ok = $true; Out = @(& ([scriptblock]::Create($Command))); Err = '' } }
    catch [Management.Automation.CommandNotFoundException] { return @{ Ok = $false; Out = @(); Err = 'notfound' } }
    catch { return @{ Ok = $false; Out = @(); Err = $_.Exception.Message } }
}
$script:Ev = @{}
function Get-WinEvent {
    [CmdletBinding()] param([string]$LogName, [string]$FilterXPath, [int]$MaxEvents, [switch]$Oldest)
    if ($Oldest) { return [pscustomobject]@{ TimeCreated = [DateTimeOffset]::FromUnixTimeSeconds($script:OldT).LocalDateTime } }
    if ($FilterXPath -match 'EventRecordID=([0-9]+)') { $script:RecAsked++; return $script:Rec[[long]$Matches[1]] }
    $id = [regex]::Match($FilterXPath, 'EventID=([0-9]+)').Groups[1].Value
    if (-not $script:Ev.ContainsKey($id)) { Write-Error -Message 'Keine Ereignisse gefunden' -ErrorId 'NoMatchingEventsFound' -ErrorAction Stop }
    if ($script:Ev[$id] -is [string]) { Write-Error -Message 'x' -ErrorId $script:Ev[$id] -ErrorAction Stop }
    return $script:Ev[$id]
}
function Evt([int]$Id, [long]$T, [string[]]$P) { return [pscustomobject]@{ Id = $Id; TimeCreated = [DateTimeOffset]::FromUnixTimeSeconds($T).LocalDateTime; Message = 'SECRET-MESSAGE-TEXT'; Properties = @($P | ForEach-Object { [pscustomobject]@{ Value = $_ } }) } }
function Evt4625([long]$T, [string]$User, [string]$Addr) { return Evt 4625 $T @('S-1-0-0', '-', '-', '0x0', 'S-1-0-0', $User, 'D', '0xc000006d', '%%2313', '0xc000006a', '3', 'NtLmSsp', 'NTLM', 'SECRET-WS', '-', '-', '0', '0x0', '-', $Addr, '0') }
function Evt4624([long]$T, [string]$Sid, [string]$User, [string]$Type, [string]$Addr) { return Evt 4624 $T @('S-1-0-0', '-', '-', '0x0', $Sid, $User, 'D', '0x1', $Type, 'NtLmSsp', 'NTLM', 'SECRET-WS', '{0}', '-', '-', '128', '0x0', '-', $Addr, '0') }
function Finds([string]$Check) { return , @($script:Sc.Find.Values | Where-Object { $_.Id -ceq $Check } | Sort-Object { $_.Order } | ForEach-Object { $_.Sub }) }
function Sorted([string]$Check) { return (@((Finds $Check) | Sort-Object) -join ';') }
function Part([string]$Area, [scriptblock]$Body) { Reset-Sc '1' @() 600; Read-ScSeen; Invoke-ScPart $Area 300 $Body; Save-ScSeen }
function Reset-Seen { Remove-Item -LiteralPath $ScDir -Recurse -Force -ErrorAction SilentlyContinue }

# ---- sign-ins ----
$script:OldT = $now - 30 * 86400
$script:QAns['audit'] = Ok 'PC,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Erfolg und Fehler,,3'
Reset-Seen; Part 'signin' { Invoke-ScSignin }
Check 'sign-ins: quiet logs, both kinds recorded -> ok, no findings' ($script:Sc.Find.Count -eq 0 -and (Cover 'signin') -ceq 'ok') "$(Cover 'signin') $($script:Sc.Find.Count)"
$t = $now - 7200
$script:Ev['4625'] = @(0..11 | ForEach-Object { Evt4625 ($t + $_) 'ada' '203.0.113.9' }) + @(0..8 | ForEach-Object { Evt4625 ($t + $_) 'bob' '203.0.113.10' }) + @(0..9 | ForEach-Object { Evt4625 ($t + $_) 'eve' '-' })
$script:Ev['4624'] = @((Evt4624 ($t + 60) $ada.Sid 'ada' '3' '203.0.113.9'), (Evt4624 ($t + 60) $ada.Sid 'ada' '10' '203.0.113.10'), (Evt4624 ($t + 5000) $ada.Sid 'ada' '3' '203.0.113.9'),
    (Evt4624 $t ($sidBase + '500') 'Chefkonto' '10' '::ffff:198.51.100.7'), (Evt4624 $t ($sidBase + '1002') 'PC7$' '3' '198.51.100.8'), (Evt4624 $t 'S-1-5-7' 'ANONYMOUS LOGON' '3' '198.51.100.8'),
    (Evt4624 $t $ada.Sid 'ada' '2' '198.51.100.9'), (Evt4624 $t $ada.Sid 'ada' '3' '127.0.0.1'), (Evt4624 $t $ada.Sid 'ada' '3' '-'))
$script:Ev['1102'] = @(Evt 1102 $t @('S-1-5-21-1', 'mallory', 'D', '0x1')); $script:Ev['104'] = @(Evt 104 $t @('mallory', 'D', ("Ap`np" + '"'), ''))
$script:Ev['21'] = @((Evt 21 $t @('D\ada', '3', '198.51.100.20')), (Evt 21 $t @('D\ada', '1', 'LOKAL')))
Part 'signin' { Invoke-ScSignin }
$fb = $script:Sc.Find['signin.failed_burst 203.0.113.9 ']
Check 'sign-ins: 10 or more failures from an address (or local) are a burst, 9 are not' ((Sorted 'signin.failed_burst') -ceq '203.0.113.9;local' -and $fb.N -eq 12 -and $fb.Last -eq $t + 11) (Sorted 'signin.failed_burst')
Check 'sign-ins: a success within an hour after 10 failures from that address, only there and only then' ((Sorted 'signin.success_after_failures') -ceq 'ada from 203.0.113.9' -and $script:Sc.Find['signin.success_after_failures ada from 203.0.113.9 '].N -eq 1) (Sorted 'signin.success_after_failures')
Check 'sign-ins: the built-in Administrator is known by SID -500, whatever its name' ((Sorted 'signin.admin_remote') -ceq 'Chefkonto from 198.51.100.7') (Sorted 'signin.admin_remote')
Check 'sign-ins: a cleared log, its name made harmless' ((Sorted 'signin.log_cleared') -ceq 'Ap?p";Security') (Sorted 'signin.log_cleared')
Check 'sign-ins: a new source is found; machine, anonymous, console and local sign-ins are none' ((Sorted 'signin.new_source') -ceq 'ada from 198.51.100.20;ada from 203.0.113.10;ada from 203.0.113.9;Chefkonto from 198.51.100.7') (Sorted 'signin.new_source')
Check 'sign-ins: no message text or computer name of an event is used' (-not ((Get-ScReport 'run_x') -join '').Contains('SECRET'))
Check 'sign-ins: the queries carry no data, only numbers and names written in the client' ($script:QText['signins'] -cmatch 'EventID=4624' -and $script:QText['signins'] -cmatch 'timediff\(@SystemTime\) <= 604800000' -and $script:QText['signins'] -cnotmatch 'ada')
Reset-Seen; Part 'signin' { Invoke-ScSignin }
Check 'sign-ins: the first scan records the sources and judges none' ((Finds 'signin.new_source').Count -eq 0 -and $script:Sc.Base -ceq 'new') (Sorted 'signin.new_source')
$script:QAns['audit'] = Ok 'PC,System,Anmelden,{0CCE9215-69AE-11D9-BED3-505054503030},Erfolg,,1'; Part 'signin' { Invoke-ScSignin }
Check 'sign-ins: failures not recorded by the audit policy -> partial audit_off' ((Cover 'signin') -ceq 'partial audit_off') (Cover 'signin')
$script:QAns['audit'] = @{ Ok = $false; Out = @(); Err = 'x' }; Part 'signin' { Invoke-ScSignin }
Check 'sign-ins: an unreadable audit policy -> partial audit_unknown' ((Cover 'signin') -ceq 'partial audit_unknown') (Cover 'signin')
$script:QAns['audit'] = Ok 'x,{0CCE9215-69AE-11D9-BED3-505054503030},,,3'
$script:OldT = $now - 86400; Part 'signin' { Invoke-ScSignin }
Check 'sign-ins: a log younger than the window -> partial log_short' ((Cover 'signin') -ceq 'partial log_short') (Cover 'signin')
$script:OldT = $now - 30 * 86400
$script:QAns['oldest_system'] = Ok ($now - 86400); Part 'signin' { Invoke-ScSignin }; $c1 = Cover 'signin'; $script:QAns['oldest_system'] = @{ Ok = $false; Out = @(); Err = 'x' }; Part 'signin' { Invoke-ScSignin }; $c2 = Cover 'signin'; $script:QAns.Remove('oldest_system')
Check 'sign-ins: a short System log may have lost that a log was cleared -> partial log_short; none -> partial no_log' ("$c1;$c2" -ceq 'partial log_short;partial no_log') "$c1;$c2"
$script:QAns['oldest'] = @{ Ok = $false; Out = @(); Err = 'Access denied' }; $script:Ev = @{}; Part 'signin' { Invoke-ScSignin }
Check 'sign-ins: no Security log -> unavailable no_log, never ok' ((Cover 'signin') -ceq 'unavailable no_log') (Cover 'signin')
$script:QAns.Remove('oldest'); $script:Ev['21'] = 'NoMatchingLogsFound'; Part 'signin' { Invoke-ScSignin }
Check 'sign-ins: no Remote Desktop session log -> partial no_log' ((Cover 'signin') -ceq 'partial no_log') (Cover 'signin')
$script:Ev = @{}; $script:QAns['failed'] = @{ Ok = $false; Out = @(); Err = 'timeout' }; Part 'signin' { Invoke-ScSignin }
Check 'sign-ins: a query past its time -> partial timeout' ((Cover 'signin') -ceq 'partial timeout') (Cover 'signin')
$script:QAns.Remove('failed')

# ---- accounts ----
function Usr([string]$Rid, [string]$Name, [bool]$Off) { return [pscustomobject]@{ SID = $sidBase + $Rid; Name = $Name; Disabled = $Off } }
$script:QAns['users'] = Ok @((Usr '500' 'Administrator' $true), (Usr '501' 'Gast' $true), (Usr '1001' 'ada' $false))
$script:QAns['admins'] = Ok @([pscustomobject]@{ SID = $sidBase + '500'; Name = 'Administrator' })
Reset-Seen; Part 'account' { Invoke-ScAccount }
Check 'accounts: the first scan is the baseline; a disabled guest is fine' ($script:Sc.Find.Count -eq 0 -and (Cover 'account') -ceq 'ok')
$script:QAns['users'] = Ok @((Usr '500' 'Administrator' $true), (Usr '501' 'Gast' $false), (Usr '1001' 'ada' $false), (Usr '1002' "mal`nlory" $false))
$script:QAns['admins'] = Ok @([pscustomobject]@{ SID = $sidBase + '500'; Name = 'Administrator' }, [pscustomobject]@{ SID = $sidBase + '1002'; Name = 'mallory' })
Part 'account' { Invoke-ScAccount }
Check 'accounts: a new user, a new administrator, the guest (SID -501) enabled' ((Sorted 'account.new_user') -ceq 'mal?lory' -and (Sorted 'account.new_admin') -ceq 'mallory' -and (Sorted 'account.guest_enabled') -ceq 'guest' -and $script:Sc.Base -ceq 'known') ((Get-ScReport 'run_x') -join ' ')
Part 'account' { Invoke-ScAccount }
Check 'baseline: a new item is reported again in the next scans' ((Finds 'account.new_admin').Count -eq 1)
# The same items, first seen 15 days ago; and one not seen for 91 days.
$txt = [IO.File]::ReadAllText($ScSeenF)
[IO.File]::WriteAllText($ScSeenF, ([regex]::Replace($txt, '(?m)^[1-9][0-9]+ ', ('{0} ' -f ($now - 15 * 86400))) + ('5 task {0} {1}' -f ('a' * 64), ($now - 91 * 86400)) + "`n"))
Part 'account' { Invoke-ScAccount }
Check 'baseline: after 14 days it is known; an item not seen for 90 days is dropped' ((Finds 'account.new_admin').Count -eq 0 -and (Finds 'account.new_user').Count -eq 0 -and -not [IO.File]::ReadAllText($ScSeenF).Contains('a' * 64))
Check 'baseline: the list holds times, kinds and hashes, no name' ([IO.File]::ReadAllText($ScSeenF) -cmatch '\A([0-9]+ [a-z_]+ [0-9a-f]{64} [0-9]+\n)+\z')
$script:QAns['admins'] = @{ Ok = $false; Out = @(); Err = 'x' }; Reset-Seen; Part 'account' { Invoke-ScAccount }
$c1 = Cover 'account'
$script:QAns['admins'] = Ok @([pscustomobject]@{ SID = $sidBase + '500'; Name = 'Administrator' }); Part 'account' { Invoke-ScAccount }
Check 'baseline: a kind that could not be read the first time is baselined later, not all new' ($c1 -ceq 'partial unreadable' -and $script:Sc.Base -ceq 'known' -and (Finds 'account.new_admin').Count -eq 0) $c1
[IO.File]::AppendAllText($ScSeenF, "garbage`n"); Part 'account' { Invoke-ScAccount }
Check 'baseline: a damaged list starts a new one' ($script:Sc.Base -ceq 'new' -and $script:Sc.Find.Count -eq 1) "$($script:Sc.Find.Count)"
$realTrust = ${function:Test-RhTrustedPath}; function Test-RhTrustedPath([string[]]$Paths) { return $false }
Reset-Sc '1' @() 600; Read-ScSeen; $b1 = $script:Sc.Base; $threw = $false; try { Save-ScSeen } catch { $threw = $true }
${function:Test-RhTrustedPath} = $realTrust
Check 'baseline: a list another account could write is not used, and none is written there' ($b1 -ceq 'new' -and $threw)
# Room in the list: each kind has its own, a person's kinds too.
function Items([int]$From, [int]$To) { return @($From..$To | ForEach-Object { @{ Key = "i$_"; Sub = "i$_" } }) }
function NewSc { Reset-Sc '1' @() 600; Read-ScSeen; $script:Sc.Cover['persist'] = @{ S = 'ok'; R = '' } }
$svQ = $ScQuota; $svP = $ScQuotaP; $svA = $ScQuotaAll
Check 'baseline room: every kind of this computer has its quota, 5000 in all' ((($ScQuota.Values | Measure-Object -Sum).Sum + $ScQuotaAll) -eq 5000 -and (@($ScQuota.Keys | Sort-Object) -join ',') -ceq 'admin,root_cert,run,service,source,ssh_key,startup,task,user')
$ScQuota = @{ task = 3; service = 3 }; $ScQuotaP = 2; $ScQuotaAll = 3
Reset-Seen; NewSc; Add-ScItems 'persist' 'persist.new_task' 'task' '' (Items 1 3); Save-ScSeen
NewSc; Add-ScItems 'persist' 'persist.new_task' 'task' '' (Items 1 5)
Check 'baseline room: a new item that does not fit is found all the same, and the area is partial list_full' ((Sorted 'persist.new_task') -ceq 'i4;i5' -and (Cover 'persist') -ceq 'partial list_full') "$(Sorted 'persist.new_task') $(Cover 'persist')"
Save-ScSeen; NewSc; Add-ScItems 'persist' 'persist.new_task' 'task' '' (Items 1 5)
Check 'baseline room: ... and again the next time; the known ones stay known' ((Sorted 'persist.new_task') -ceq 'i4;i5' -and $script:Sc.Seen.Count -eq 4) (Sorted 'persist.new_task')
NewSc; Add-ScItems 'persist' 'persist.new_task' 'task' '' (Items 2 4); $c1 = Cover 'persist'; $f1 = Sorted 'persist.new_task'; Save-ScSeen
NewSc; Add-ScItems 'persist' 'persist.new_task' 'task' '' (Items 1 4)
Check 'baseline room: an item that is gone makes way; when it comes back it is new' ($c1 -ceq 'ok' -and $f1 -ceq 'i4' -and (Sorted 'persist.new_task') -ceq 'i1;i4') "$c1 $f1 $(Sorted 'persist.new_task')"
Reset-Seen; NewSc; foreach ($k in 'run', 'startup') { foreach ($u in 'S-1', 'S-2') { Add-ScItems 'persist' 'persist.new_startup' $k $u @() } }; Add-ScItems 'persist' 'persist.new_service' 'service' '' @(); Save-ScSeen
NewSc; Add-ScItems 'persist' 'persist.new_startup' 'run' 'S-1' (Items 1 9); $n1 = $script:Sc.Seen.Count
Add-ScItems 'persist' 'persist.new_startup' 'startup' 'S-1' (Items 11 19); $n2 = $script:Sc.Seen.Count
Add-ScItems 'persist' 'persist.new_service' 'service' '' (Items 21 23); $n3 = $script:Sc.Seen.Count
Add-ScItems 'persist' 'persist.new_startup' 'run' 'S-2' (Items 31 31)
Check 'baseline room: one person, or all together, cannot take the room of this computer''s kinds; nothing new is hidden' ("$n1,$n2,$n3" -ceq '7,8,11' -and (Finds 'persist.new_service').Count -eq 3 -and (Finds 'persist.new_startup').Count -eq 19) "$n1,$n2,$n3 $((Finds 'persist.new_startup').Count)"
Save-ScSeen; NewSc
Check 'baseline room: the counts are right after the list is read again' ([int]$script:Sc.SeenN['*'] -eq 3 -and [int]$script:Sc.SeenN['service'] -eq 3 -and $script:Sc.Base -ceq 'known')
Reset-Seen; NewSc; Add-ScItems 'persist' 'persist.new_task' 'task' '' (Items 1 1) $false; Save-ScSeen; NewSc; Add-ScItems 'persist' 'persist.new_task' 'task' '' (Items 1 2)
Check 'baseline: a kind that was not read to its end is no baseline yet' ((Finds 'persist.new_task').Count -eq 0)
$ScQuota = $svQ; $ScQuotaP = $svP; $ScQuotaAll = $svA

# ---- what starts by itself ----
$wl = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; $run = 'Software\Microsoft\Windows\CurrentVersion\Run'
$script:Reg = @{ $wl = [ordered]@{ Shell = 'explorer.exe'; Userinit = 'C:\Windows\system32\userinit.exe,' }; "HKU\$($ada.Sid)\Software" = @{}
    "HKLM\$run" = [ordered]@{ Good = '"C:\Program Files\Good App\good.exe" /min' } }
$svc = @([pscustomobject]@{ Name = 'Spooler'; PathName = 'C:\Windows\System32\spoolsv.exe'; StartMode = 'Auto' }, [pscustomobject]@{ Name = 'CDPUserSvc_3fa21'; PathName = 'C:\Windows\system32\svchost.exe -k X'; StartMode = 'Auto' })
$tsk = @([pscustomobject]@{ TaskPath = '\'; TaskName = 'Backup'; Actions = @([pscustomobject]@{ Execute = 'C:\Program Files\B\b.exe'; Arguments = '/q' }) })
$script:QAns['services'] = Ok $svc; $script:QAns['tasks'] = Ok $tsk; $script:QAns['wmi'] = Ok @()
function KeyOf([string]$Type, [string]$Fill) { $n = [Text.Encoding]::ASCII.GetBytes($Type); return [Convert]::ToBase64String([byte[]](@(0, 0, 0, $n.Length) + $n + @(0, 0, 0, 32) + [Text.Encoding]::ASCII.GetBytes($Fill * 32))) }
function FpOf([string]$B64) { return 'SHA256:' + [Convert]::ToBase64String([System.Security.Cryptography.SHA256]::Create().ComputeHash([Convert]::FromBase64String($B64))).TrimEnd('=') }
$keyA = KeyOf 'ssh-ed25519' 'k'; $keyR = KeyOf 'ssh-rsa' 'r'
$sshDir = '.' + 'ssh'; $keyFile = 'authorized' + '_keys'
Reset-Seen; Part 'persist' { Invoke-ScPersist }
Check 'startup: an ordinary computer, first scan: nothing found, covered' ($script:Sc.Find.Count -eq 0 -and (Cover 'persist') -ceq 'ok') ((Get-ScReport 'run_x') -join ' ')
$rsa = [System.Security.Cryptography.RSA]::Create(2048)
$cr = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest('CN=Evil Root, O=x', $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
$der = $cr.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(9)).RawData
$blob = [byte[]](@(3, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 9, 9) + @(32, 0, 0, 0, 1, 0, 0, 0) + [BitConverter]::GetBytes([int]$der.Length) + $der)
$script:Reg['HKLM\SOFTWARE\Microsoft\SystemCertificates\Root\Certificates\AB12'] = @{ Blob = $blob }
$script:Reg['HKLM\SOFTWARE\Microsoft\SystemCertificates\Root\Certificates\CD34'] = @{ Blob = [byte[]](32, 0, 0, 0, 1, 0, 0, 0, 255, 255, 255, 255, 1) }
$script:Reg["HKU\$($ada.Sid)\$run"] = [ordered]@{ 'Upd"ater' = '%TEMP%\upd.exe --token SECRET-ARG'; Net = '\\evil.example\share\a.exe'; Ps = 'powershell.exe -w hidden -File C:\Users\Public\go.ps1 SECRET-ARG' }
# A new value for this computer: its part of the list was read before, the person's too.
$script:Reg['HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe'] = @{ Debugger = 'cmd.exe' }
$script:Reg['HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\fine.exe'] = @{ MitigationOptions = '1' }
$script:Reg[$wl] = [ordered]@{ Shell = 'explorer.exe,C:\x.exe'; Userinit = 'C:\Windows\system32\userinit.exe,' }
$script:QAns['services'] = Ok ($svc + [pscustomobject]@{ Name = 'EvilSvc'; PathName = '\??\C:\Windows\Temp\e.exe -k'; StartMode = 'Auto' } + [pscustomobject]@{ Name = 'CDPUserSvc_77b0c'; PathName = 'C:\Windows\system32\svchost.exe -k X'; StartMode = 'Auto' })
$script:QAns['tasks'] = Ok ($tsk + [pscustomobject]@{ TaskPath = '\Microsoft\'; TaskName = 'Evil'; Actions = @([pscustomobject]@{ Execute = 'C:\Windows\System32\cmd.exe'; Arguments = '/c echo SECRET-ARG' }) } +
    [pscustomobject]@{ TaskPath = '\'; TaskName = $GuardTask; Actions = @([pscustomobject]@{ Execute = 'powershell.exe'; Arguments = ('-File "{0}\previous\x.ps1"' -f $Dir) }) })
$script:QAns['wmi'] = Ok ([pscustomobject]@{ Name = 'Updater' })
$null = ScFile (Join-Path $ada.Dir "$sshDir/$keyFile") "# SECRET-COMMENT`nfrom=`"1.2.3.4`" ssh-ed25519 $keyA SECRET-COMMENT`n"
$null = ScFile (Join-Path $env:ProgramData "ssh/administrators_$keyFile") "ssh-rsa $keyR x`n"
$startup = Join-Path $ada.Dir 'AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/run me.vbs'
$null = ScFile $startup 'SECRET-CONTENT'
$null = ScFile (Join-Path $ada.Dir "AppData/Local/Google/Chrome/User Data/Default/Extensions/$('abcdefgh' * 4)/1.0/manifest.json") '{}'
$null = ScFile (Join-Path $ada.Dir 'AppData/Roaming/Mozilla/Firefox/Profiles/x.default/extensions/evil@example.xpi') 'x'
$script:Exist = @('C:\Windows\Temp\e.exe', 'C:\Program Files\Good App\good.exe'); $script:Sigs = @{ 'C:\Windows\Temp\e.exe' = 'NotSigned' }; $script:SigAsked = @()
Part 'persist' { Invoke-ScPersist }; $all = (Get-ScReport 'run_x') -join "`n"
$st = Sorted 'persist.new_startup'
Check 'startup: new Run values and a new file in a Startup folder' ((Finds 'persist.new_startup').Count -eq 4 -and $st.Contains('ada Run: Upd"ater') -and $st.Contains('run me.vbs')) $st
Check 'startup: a new task and service; this client''s own task and the numbers of per-user services are not new' ((Sorted 'persist.new_task') -ceq '\Microsoft\Evil' -and (Sorted 'persist.new_service') -ceq 'EvilSvc') "$(Sorted 'persist.new_task') $(Sorted 'persist.new_service')"
$kf = FpOf $keyA; $kr = FpOf $keyR
Check 'startup: new SSH keys by fingerprint, the administrators'' file too' ((Sorted 'persist.new_ssh_key') -ceq "ada: ssh-ed25519 $kf;administrators: ssh-rsa $kr") (Sorted 'persist.new_ssh_key')
Check 'startup: a new root certificate by its name; one that cannot be read by its thumbprint' ((Sorted 'persist.new_root_cert') -ceq 'certificate CD34;Evil Root') (Sorted 'persist.new_root_cert')
Check 'startup: new browser extensions' ((Sorted 'persist.new_extension') -ceq ('Chrome: ' + 'abcdefgh' * 4 + ';Firefox: evil@example')) (Sorted 'persist.new_extension')
$tp = Sorted 'persist.temp_path'
Check 'startup: programs in temporary or shared folders, also as an argument' ($tp.Contains('C:\Users\Public\go.ps1') -and $tp.Contains('C:\Windows\Temp\e.exe') -and -not $tp.Contains('good.exe')) $tp
Check 'startup: unsigned programs; a network path is never touched' (((Finds 'persist.unsigned_startup') -ccontains 'C:\Windows\Temp\e.exe') -and $script:SigAsked -contains 'C:\Program Files\Good App\good.exe' -and -not (($script:SigAsked -join ';') -match 'evil\.example')) ($script:SigAsked -join ';')
Check 'startup: WMI consumer, debugger and changed Winlogon value' ((Sorted 'persist.wmi_consumer') -ceq 'Updater' -and (Sorted 'persist.image_hijack') -ceq 'sethc.exe;Winlogon Shell') (Sorted 'persist.image_hijack')
Check 'startup: no command line, file content or key comment is reported' (-not $all.Contains('SECRET')) $all
# A person's folder that is a link is not followed (it could lead to another computer).
$away = Join-Path $scWork 'away'; $null = ScFile (Join-Path $away $keyFile) "ssh-rsa $keyR x`n"
$null = New-Item -ItemType SymbolicLink -Path (Join-Path $scWork 'linked') -Target $away
function Gap([scriptblock]$b) { NewSc; $script:Sc.PartEnd = [DateTime]::UtcNow.AddSeconds(60); $script:Got = @(& $b); return (Cover 'persist') }
$c1 = Gap { Get-ScSshKeys (Join-Path $away $keyFile) }; $n1 = $script:Got.Count; $c2 = Gap { Get-ScSshKeys (Join-Path $scWork "linked/$keyFile") }; $n2 = $script:Got.Count
$c3 = Gap { Get-ScDirItems (Join-Path $scWork 'linked') }; $n3 = $script:Got.Count; $c4 = Gap { Get-ScDirItems (Join-Path $scWork 'not-there') }; $c5 = Gap { Get-ScDirItems (ScFile (Join-Path $scWork 'afile') 'x') }
Check 'startup: nothing is read through a link, also one higher up in the path, and that is a gap; what is just not there is none' ("$n1 $c1,$n2 $c2,$n3 $c3,$c4,$c5" -ceq '1 ok,0 partial linked,0 partial linked,ok,partial unreadable') "$n1 $c1,$n2 $c2,$n3 $c3,$c4,$c5"
Check 'startup: the Offline attribute is no reason to skip a file; the recall attributes are' ((Test-Path variable:realScFile) -and ${function:Get-ScItem}.ToString() -cnotmatch '0x1000|0x441400' -and ${function:Get-ScItem}.ToString() -cmatch '0x440000')
# authorized_keys, line by line, as sshd reads it.
$k2 = KeyOf 'ssh-ed25519' 'z'; $ec = KeyOf 'ecdsa-sha2-nistp256' 'e'; $q = '"'
$cases = @(
    @("ssh-ed25519 $keyA me", @($kf), 'ok'), @("  `tssh-ed25519 `t $keyA", @($kf), 'ok'), @("# ssh-ed25519 $keyA", @(), 'ok'), @("`r`n  `n", @(), 'ok'), @("ssh-ed25519 $keyA me`r", @($kf), 'ok'),
    @("command=${q}echo ssh-ed25519 $k2 x${q} ssh-ed25519 $keyA", @($kf), 'ok'), @("command=${q}a \${q} ssh-ed25519 $k2 \${q} b${q},no-pty ssh-ed25519 $keyA c", @($kf), 'ok'),
    @(('ssh-ed25519 ' + $keyA.Insert(20, "`r").Insert(40, "`f").Insert(50, "`v")), @($kf), 'ok'), @("ED25519 $keyA", @($kf), 'ok'), @("RSA $keyR", @($kr), 'ok'), @("rsa-sha2-512 $keyR", @($kr), 'ok'), @("ecdsa $ec", @((FpOf $ec)), 'ok'),
    @("ssh-rsa $keyA", @(), 'partial unreadable'), @("command=${q}x ssh-ed25519 $keyA", @(), 'partial unreadable'), @("no such line", @(), 'partial unreadable'), @("ssh-ed25519 $($keyA.Insert(9, '*'))", @(), 'partial unreadable'),
    @("ssh-ed25519 $keyA`0 x`nssh-ed25519 $k2", @($kf, (FpOf $k2)), 'partial unreadable'), @("bad`nssh-ed25519 $k2", @((FpOf $k2)), 'partial unreadable'))
$bad = @(); $i = 0
foreach ($c in $cases) { $i++; $f = ScFile (Join-Path $scWork 'keys1') $c[0]; $g = Gap { Get-ScSshKeys $f }; $ids = @($script:Got | ForEach-Object { $_.Id.Split(' ')[1] }) -join ','; if ($ids -cne ($c[1] -join ',') -or $g -cne $c[2]) { $bad += "$i`: $ids $g" } }
Check 'SSH keys: read by sshd''s rules: options and quotes, a decoy in an option, white space in the key, short type names; a line that gives no key is a gap' ($bad.Count -eq 0) ($bad -join ' | ')
NewSc; $script:Sc.PartEnd = [DateTime]::UtcNow.AddSeconds(60); Start-ScGroup $ScLimP; Reset-Seen; $f = ScFile (Join-Path $scWork 'keys1') "from=${q}10.0.0.1${q} ssh-ed25519 $keyA"; Add-ScKeys $f 'S-9' 'eve'
$null = ScFile $f "ssh-ed25519 $keyA"; Add-ScKeys $f 'S-9' 'eve'
Check 'SSH keys: a known key with other options is new again' ((Sorted 'persist.new_ssh_key') -ceq "eve: ssh-ed25519 $kf") (Sorted 'persist.new_ssh_key')
# A whole Startup folder, or one entry of it, that is a link.
Part 'persist' { Invoke-ScPersist }; $upDir = Split-Path -Parent $startup; $upOld = $upDir + '-old'; [IO.Directory]::Move($upDir, $upOld); $null = New-Item -ItemType SymbolicLink -Path $upDir -Target $upOld
Part 'persist' { Invoke-ScPersist }; $c1 = Cover 'persist'; [IO.File]::Delete($upDir); [IO.Directory]::Move($upOld, $upDir)
$null = New-Item -ItemType SymbolicLink -Path (Join-Path $upDir 'l.cmd') -Target '/nowhere/x.cmd'; Part 'persist' { Invoke-ScPersist }; $c2 = Cover 'persist'; $n = @((Finds 'persist.new_startup') -clike '*l.cmd').Count; [IO.File]::Delete((Join-Path $upDir 'l.cmd'))
Check 'startup: a Startup folder that is a link -> partial linked; an entry that is one is an item, and a gap' ($c1 -ceq 'partial linked' -and $c2 -ceq 'partial linked' -and $n -eq 1) "$c1 $c2 $n"
# A person with too much of everything: what is theirs is cut, this computer's items are all judged.
$bob = @{ Sid = $sidBase + '1002'; Name = 'bob'; Dir = (Join-Path $scWork 'Users/bob') }; $bobUp = Join-Path $bob.Dir 'AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup'
$realProfiles = ${function:Get-ScProfiles}; $realLeft = ${function:Get-ScLeft}; $realHash = ${function:Get-ScHeadHash}; $svReg = $script:Reg; $svL = $ScLimP; $svAns = $script:QAns['services']
function Get-ScProfiles { $bob; $ada }
$null = ScFile (Join-Path $bobUp 'a0.cmd') 'x'; $script:Reg = @{ $wl = $svReg[$wl]; "HKU\$($bob.Sid)\$run" = [ordered]@{ old = 'C:\a.exe' }; "HKU\$($ada.Sid)\$run" = [ordered]@{ old = 'C:\a.exe' } }
Reset-Seen; Part 'persist' { Invoke-ScPersist }
$many = [ordered]@{}; foreach ($i in 1..40) { $many["v$i"] = "C:\p\v$i.exe" }; $script:Reg["HKU\$($bob.Sid)\$run"] = $many; $script:Reg["HKU\$($ada.Sid)\$run"] = [ordered]@{ old = 'C:\a.exe'; late = 'C:\b.exe' }
foreach ($i in 1..40) { $null = ScFile (Join-Path $bobUp ('b{0:00}.cmd' -f $i)) ('x' * 10) }
$script:QAns['services'] = Ok (@($svAns.Out) + [pscustomobject]@{ Name = 'NewSvc'; PathName = 'C:\n.exe'; StartMode = 'Auto' })
$svSeen = [IO.File]::ReadAllText($ScSeenF)
$ScLimP = @{ Items = 10; Files = 15; Hash = 45; Sign = 1GB }; $script:Hashed = 0
function Get-ScHeadHash([string]$Path, [long]$Size) { $script:Hashed += $Size; return & $realHash $Path $Size }
Part 'persist' { Invoke-ScPersist }; $st = Finds 'persist.new_startup'
Check 'startup limits: a person''s items, files and hashed bytes are capped and said so; this computer and the next person are judged' ((Cover 'persist') -ceq 'partial too_many' -and @($st | Where-Object { $_ -clike 'bob Run:*' }).Count -eq 10 -and @($st | Where-Object { $_ -clike '*.cmd' }).Count -in 9, 10 -and $script:Hashed -le 65 -and $st -ccontains 'ada Run: late' -and (Finds 'persist.new_service') -ccontains 'NewSvc' -and @($script:Sc.Targets | Where-Object { $_ -cmatch '^C:\\p\\|\.cmd\z' }).Count -le 15) "$(Cover 'persist') n=$($st.Count) hashed=$($script:Hashed)"
# The time ends while the first person's Run values are read.
$ScLimP = $svL; [IO.File]::WriteAllText($ScSeenF, $svSeen); $script:Asked = 0
function Get-ScLeft([int]$Max) { if ((@(Get-PSCallStack | ForEach-Object { $_.FunctionName }) -ccontains 'Add-ScRegistry') -and $script:Sc.Lim.Items -eq $ScLimP.Items) { $script:Asked++; if ($script:Asked -gt 12) { return 0 } }; return & $realLeft $Max }
Part 'persist' { Invoke-ScPersist }; $st = Finds 'persist.new_startup'; $n = @($st | Where-Object { $_ -clike 'bob Run:*' }).Count
Check 'startup limits: out of time -> partial timeout; what was read until then is reported, this computer''s items too' ((Cover 'persist') -ceq 'partial timeout' -and $n -ge 5 -and $n -lt 40 -and (Finds 'persist.new_service') -ccontains 'NewSvc') "$(Cover 'persist') n=$n"
${function:Get-ScLeft} = $realLeft; ${function:Get-ScHeadHash} = $realHash
# Each person gets a part of the time, and the whole is given back.
Reset-Sc '1' @() 600; $script:Sc.PartEnd = [DateTime]::UtcNow.AddSeconds(200); $a = 0; Invoke-ScSlice 4 { $script:Slice = Get-ScLeft 1000; throw 'x' }
Check 'startup limits: an equal part of the time each, a failure stays with that person' ($script:Slice -ge 45 -and $script:Slice -le 50 -and (Get-ScLeft 1000) -ge 190)
# A file that keeps its reader waiting (here a named pipe nobody writes to).
$pipe = Join-Path $scWork 'pipe'; & /usr/bin/mkfifo $pipe; $t0 = Get-Date; $thr = ''
$script:Sc.PartEnd = [DateTime]::UtcNow.AddSeconds(2.5); try { $null = Get-ScHeadHash $pipe 10 } catch { $thr = $_.Exception.Message }
Check 'startup limits: a file that keeps its reader waiting is given up in time' ($thr -ceq 'RH-TIMEOUT' -and ((Get-Date) - $t0).TotalSeconds -lt 8) $thr
& /bin/sh -c ': > "$1" &' sh $pipe
$script:Sc.PartEnd = [DateTime]::UtcNow.AddSeconds(60); $f = ScFile (Join-Path $scWork 'abc.txt') 'abcdef'
Check 'startup limits: the hash is of the first bytes only, and the reader works again' ((Get-ScHeadHash $f 3) -ceq 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
$n = 0; foreach ($b in @((New-Object byte[] 65537), (New-Object byte[] 12))) { if ((Get-ScCertName $b) -cne '') { $n++ } }
Check 'startup limits: an oversized certificate value is not taken apart' ($n -eq 0)
${function:Get-ScProfiles} = $realProfiles; $script:Reg = $svReg; $script:QAns['services'] = $svAns; Reset-Seen; Part 'persist' { Invoke-ScPersist }; Remove-Item -LiteralPath $bob.Dir -Recurse -Force
# The steps' texts are compiled once for each worker, however often they are used, and again only after a hang.
function StepId([string]$Path) { return (Invoke-ScWork 20 'param($p, $n) [Runtime.CompilerServices.RuntimeHelpers]::GetHashCode($MyInvocation.MyCommand.ScriptBlock); [string]$p; [long]$n; $script:left; $left = 1; $script:left = $left' $Path 7).Out }
Reset-Sc '1' @() 600; $script:Sc.PartEnd = [DateTime]::UtcNow.AddSeconds(60); $script:ScRs = $null
$hostile = "a'; `$(throw 1) `"``n } function x { -Path"; $a = @(StepId $hostile); $b = @(StepId 'two'); $null = Get-ScItem $scWork; $c = @(StepId 'three')
Check 'steps: one compiled function, called again with other arguments, which are only data' ($a[0] -is [int] -and $a[0] -ne 0 -and $a[0] -eq $b[0] -and $b[0] -eq $c[0] -and $a[1] -ceq $hostile -and $b[1] -ceq 'two' -and $a[2] -eq 7) "$a / $b / $c"
$rs = $script:ScRs; $n = $script:ScSteps.Count; foreach ($i in 1..50) { $null = Get-ScItem (Join-Path $scWork "no$i") }
Check 'steps: fifty more paths add no function and keep the worker' ($script:ScSteps.Count -eq $n -and [object]::ReferenceEquals($rs, $script:ScRs)) "$n $($script:ScSteps.Count)"
$r1 = Invoke-ScWork 20 'param($p, $n) ''one''; throw $p' 'bad'; $r2 = Invoke-ScWork 20 'param($p, $n) ''one''; $null = [IO.File]::ReadAllBytes($p); ''two''' (Join-Path $scWork 'not-there'); $r3 = Invoke-ScWork 20 'param($p, $n) Get-Item -LiteralPath $p -ErrorAction Stop' (Join-Path $scWork 'not-there')
Check 'steps: what a step throws, or a call in it, comes back as its error' ($r1.Err.GetBaseException().Message -ceq 'bad' -and $r1.Out[0] -ceq 'one' -and $r2.Err.GetBaseException() -is [IO.FileNotFoundException] -and $null -ne $r3.Err -and -not $r1.Late) "$($r1.Err.Message) / $($r2.Err.Message) / $($r3.Err.Message)"
$stuck = $script:RhStuck; $r = Invoke-ScWork 1 'param($p, $n) ''before''; [Threading.Thread]::Sleep(5000)' 'x'; $d = @(StepId 'after')
Check 'steps: after a hang a new worker has its steps again' ($r.Late -and $r.Out[0] -ceq 'before' -and $script:RhStuck -and $script:Sc.Hung -eq 1 -and -not [object]::ReferenceEquals($rs, $script:ScRs) -and $script:ScSteps.Count -eq 1 -and $d[1] -ceq 'after' -and $d[0] -ne $a[0]) "$($r.Late) $d"
$script:RhStuck = $stuck
# A folder that keeps whoever lists it waiting, in a call that cannot be stopped.
$realWork = ${function:Invoke-ScWork}; $script:HangAt = @(); $script:Hangs = 0
function Invoke-ScWork([int]$Max, [string]$Text, [string]$Path, [long]$Size = 0) {
    if ($script:HangAt -notcontains $Path -or ($Text -cne $ScDirText -and $Path -cnotlike '*authorized_keys')) { return & $realWork $Max $Text $Path $Size }
    if ($script:Sc.Hung -lt $ScHangMax) { $script:Hangs++ }
    return & $realWork 1 ($(if ($Text -ceq $ScDirText) { $Text } else { 'param($p, $n)' }) + '; [Threading.Thread]::Sleep(30000)') $Path $Size
}
$bob = @{ Sid = $sidBase + '1002'; Name = 'bob'; Dir = (Join-Path $scWork 'Users/bob') }; $bobUp = Join-Path $bob.Dir 'AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup'; $bobExt = Join-Path $bob.Dir 'AppData/Local/Google/Chrome/User Data'
$adaUp = Join-Path $ada.Dir 'AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup'
function Get-ScProfiles { $bob; $ada }
$script:Reg = @{ $wl = $svReg[$wl]; "HKU\$($bob.Sid)\$run" = [ordered]@{ old = 'C:\a.exe' }; "HKU\$($ada.Sid)\$run" = [ordered]@{ old = 'C:\a.exe' } }
$null = ScFile (Join-Path $bobUp 'a0.cmd') 'x'; $null = ScFile (Join-Path $bob.Dir '.ssh/authorized_keys') "ssh-rsa $keyR x`n"; $null = ScFile (Join-Path $adaUp 'x0.cmd') 'x'
foreach ($x in 'Default', 'Profile 1', 'Profile 2', 'Profile 3', 'Profile 4') { $null = ScFile (Join-Path $bobExt "$x/Extensions/$('a' * 32)/m") 'x' }
Reset-Seen; Part 'persist' { Invoke-ScPersist }; $svSeen = [IO.File]::ReadAllText($ScSeenF)
$null = ScFile (Join-Path $bobUp 'b1.cmd') 'x'; $null = ScFile (Join-Path $adaUp 'late.cmd') 'x'; $null = ScFile (Join-Path $bob.Dir '.ssh/authorized_keys') "ssh-rsa $keyR x`nssh-ed25519 $keyA y`n"
$script:Reg["HKU\$($bob.Sid)\$run"] = [ordered]@{ old = 'C:\a.exe'; fresh = 'C:\b.exe' }; $script:QAns['services'] = Ok (@($svAns.Out) + [pscustomobject]@{ Name = 'NewSvc'; PathName = 'C:\n.exe'; StartMode = 'Auto' })
$script:HangAt = @((Join-Path $bob.Dir 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup')); $script:Hangs = 0
Part 'persist' { Invoke-ScPersist }; $st = (Finds 'persist.new_startup') -join ';'
Check 'hanging folder: one listing -> partial timeout; what was listed before it hung, the rest of that person, the next person and this computer are judged' ((Cover 'persist') -ceq 'partial timeout' -and $script:Hangs -ge 1 -and $st.Contains('b1.cmd') -and $st.Contains('bob Run: fresh') -and $st.Contains('late.cmd') -and (Finds 'persist.new_ssh_key').Count -eq 1 -and (Finds 'persist.new_service') -ccontains 'NewSvc') "$(Cover 'persist') $($script:Hangs) $st"
[IO.File]::WriteAllText($ScSeenF, $svSeen); $script:Hangs = 0; $script:HangAt += @('Default', 'Profile 1', 'Profile 2', 'Profile 3', 'Profile 4' | ForEach-Object { Join-Path (Join-Path (Join-Path $bob.Dir 'AppData\Local\Google\Chrome\User Data') $_) 'Extensions' }) + @(Join-Path $bob.Dir '.ssh\authorized_keys')
$t0 = Get-Date; Part 'persist' { Invoke-ScPersist }; $took = ((Get-Date) - $t0).TotalSeconds; $st = (Finds 'persist.new_startup') -join ';'
Check 'hanging folder: many of them -> that person''s steps end after three; the findings before, the next person and this computer stay' ((Cover 'persist') -ceq 'partial timeout' -and $script:Hangs -eq 3 -and $took -lt 15 -and $st.Contains('bob Run: fresh') -and $st.Contains('late.cmd') -and (Finds 'persist.new_service') -ccontains 'NewSvc') "$(Cover 'persist') $($script:Hangs) $took $st"
$script:HangAt = @(); Part 'persist' { Invoke-ScPersist }; $n = (Finds 'persist.new_extension').Count
Check 'hanging folder: what hung is not taken for gone: nothing known before is new afterwards, and the key not read then is' ((Cover 'persist') -ceq 'ok' -and $n -eq 0 -and (Finds 'persist.new_ssh_key').Count -eq 1) "$(Cover 'persist') $n"
${function:Invoke-ScWork} = $realWork; ${function:Get-ScProfiles} = $realProfiles; $script:Reg = $svReg; $script:QAns['services'] = $svAns; Remove-Item -LiteralPath $bob.Dir -Recurse -Force; Remove-Item -LiteralPath (Join-Path $adaUp 'x0.cmd'), (Join-Path $adaUp 'late.cmd') -Force
Reset-Seen; Part 'persist' { Invoke-ScPersist }
# Accounts that come after the first scan. $script:Ppl = who is in the profile list.
$script:Ppl = @(); function Get-ScProfiles { $script:Ppl }
function Who([string]$Sid, [string]$Name) { return @{ Sid = $Sid; Name = $Name; Dir = (Join-Path $scWork "Users/$Name") } }
function KeyFor($P, [string]$K = $keyA) { $null = ScFile (Join-Path $P.Dir '.ssh/authorized_keys') "ssh-ed25519 $K x`n" }
function UpFor($P, [string]$N) { $null = ScFile (Join-Path $P.Dir "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/$N") 'x' }
function Got { return ((Sorted 'persist.new_ssh_key') + '|' + (@((Finds 'persist.new_startup') | ForEach-Object { ($_ -split '[/\\]')[-1] } | Sort-Object) -join ';') + '|' + (Cover 'persist')) }
$o1 = Who ($sidBase + '2001') 'old1'; $n1 = Who ($sidBase + '2002') 'new1'; $n2 = Who ($sidBase + '2003') 'new2'; $dom = Who 'S-1-5-21-9-8-7-1104' 'dom1'; $ent = Who 'S-1-12-1-11-22-33-44' 'ent1'
$script:Reg = @{ $wl = $svReg[$wl] }; KeyFor $o1; UpFor $o1 'o.cmd'; $null = ScFile (Join-Path $o1.Dir 'NTUSER.DAT') 'x'
Reset-Seen; $script:Ppl = @($o1); Part 'persist' { Invoke-ScPersist }; $a = Got; Part 'persist' { Invoke-ScPersist }; $b = Got
$script:Reg["HKU\$($o1.Sid)\$run"] = [ordered]@{ Mine = 'C:\a.exe' }; Part 'persist' { Invoke-ScPersist }; $c = Got
Check 'later accounts: an old account that is signed out at the first scan: its key and Startup file are the baseline, and no false alarm when it signs in' ("$a $b $c" -ceq '||partial user_signed_out ||partial user_signed_out ||ok') "$a $b $c"
foreach ($p in $n1, $n2, $dom, $ent) { $script:Reg["HKU\$($p.Sid)\Software"] = @{} }; KeyFor $n1; UpFor $n2 'n.cmd'; $script:Reg["HKU\$($n1.Sid)\$run"] = [ordered]@{ OneDrive = 'C:\o.exe' }; $script:Ppl = @($o1, $n1, $n2); $svList = [IO.File]::ReadAllText($ScSeenF); Part 'persist' { Invoke-ScPersist }; $a = Got; Part 'persist' { Invoke-ScPersist }; $b = Got
Check 'later accounts: a key and a Startup file of a new account are new, also in the next scan; its Run entries are its baseline' ($a -ceq "new1: ssh-ed25519 $kf|n.cmd|ok" -and $b -ceq $a) "$a $b"
KeyFor $dom; UpFor $ent 'e.cmd'; $script:Ppl = @($o1, $n1, $n2, $dom, $ent); [IO.File]::WriteAllText($ScSeenF, $svList); $script:Ppl = @($o1, $dom, $ent); Part 'persist' { Invoke-ScPersist }; $a = Got
Check 'later accounts: domain and Entra accounts too' ($a -ceq "dom1: ssh-ed25519 $kf|e.cmd|ok") $a
# The same name and folder again, another SID.
[IO.File]::WriteAllText($ScSeenF, $svList); $script:Ppl = @(Who ($sidBase + '2009') 'old1'); Part 'persist' { Invoke-ScPersist }; $a = Got
Check 'later accounts: removed and made again (a new SID) is a new account' ($a -ceq "old1: ssh-ed25519 $kf|o.cmd|partial user_signed_out") $a
# A list from before the accounts were recorded: no flood, and the record starts.
$old = [regex]::Replace($svList, '(?m)^0 people .*\n', ''); [IO.File]::WriteAllText($ScSeenF, $old); $script:Ppl = @($o1, $n1); Part 'persist' { Invoke-ScPersist }; $a = Got; $rec = [IO.File]::ReadAllText($ScSeenF) -cmatch '(?m)^0 people 0{64} '
$script:Ppl = @($o1, $n1, $n2); Part 'persist' { Invoke-ScPersist }; $b = Got
Check 'later accounts: a list without the record starts it, with no finding; who comes after that is new' ($old -cne $svList -and $a -ceq '||ok' -and $rec -and $b -ceq '|n.cmd|ok') "$a $rec $b"
# An old account that could not be read at the first scan.
$lk = Join-Path $o1.Dir '.ssh'; [IO.Directory]::Move($lk, "$lk-x"); $null = New-Item -ItemType SymbolicLink -Path $lk -Target "$lk-x"; Reset-Seen; $script:Ppl = @($o1); Part 'persist' { Invoke-ScPersist }; $a = Got; Part 'persist' { Invoke-ScPersist }; $b = Got
[IO.File]::Delete($lk); [IO.Directory]::Move("$lk-x", $lk); Part 'persist' { Invoke-ScPersist }; $c = Got
Check 'later accounts: what could not be read at the first scan stays a gap, and is not taken for old once it can be' ("$a $b" -ceq '||partial linked ||partial linked' -and $c -ceq "old1: ssh-ed25519 $kf||ok") "$a $b $c"
# No profile list at all: a gap, and no record that would make everybody new.
Reset-Seen; $script:Ppl = @(); Part 'persist' { Invoke-ScPersist }; $a = Got; $script:Ppl = @($o1); Part 'persist' { Invoke-ScPersist }; $b = Got
$script:Reg["$ScProfileKey\S-1-5-18"] = @{}; Reset-Seen; $script:Ppl = @(); Part 'persist' { Invoke-ScPersist }; $c = Got; $script:Ppl = @($o1); Part 'persist' { Invoke-ScPersist }; $d = Got
Check 'later accounts: an unreadable profile list is a gap and no record; one without people is a record' ("$a $b $c" -ceq '||partial unreadable ||ok ||ok' -and $d -ceq "old1: ssh-ed25519 $kf|o.cmd|ok") "$a $b $c $d"
foreach ($p in $o1, $n1, $n2, $dom, $ent) { Remove-Item -LiteralPath $p.Dir -Recurse -Force }
${function:Get-ScProfiles} = $realProfiles; $script:Reg = $svReg; Reset-Seen; Part 'persist' { Invoke-ScPersist }
# ---- what a person can do to their own registry and folders ----
$eve2 = Who ($sidBase + '3001') 'mia'; $h = "HKU\$($eve2.Sid)"; $usf = "$h\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"; $script:Ppl = @($eve2); function Get-ScProfiles { $script:Ppl }
$old30 = [DateTime]::UtcNow.AddDays(-40).ToFileTimeUtc(); $new1d = [DateTime]::UtcNow.AddDays(-1).ToFileTimeUtc()
function Times([long]$A, [long]$B) { $x = [ordered]@{}; foreach ($kv in @(@('Load', $A), @('Unload', $B))) { $x["LocalProfile$($kv[0])TimeHigh"] = [int]($kv[1] -shr 32); $x["LocalProfile$($kv[0])TimeLow"] = [BitConverter]::ToInt32([BitConverter]::GetBytes($kv[1]), 0) }; return $x }
function Base2 { $script:Reg = @{ $wl = $svReg[$wl]; "$h\Software" = @{}; "$h\$run" = [ordered]@{ old = 'C:\a.exe' } } }
function Run2 { Part 'persist' { Invoke-ScPersist }; return ((Sorted 'persist.new_startup') + '|' + (Cover 'persist')) }
$odd = New-Object psobject; if (Test-Path variable:ScOdd) { $odd = $ScOdd }
Base2; Reset-Seen; $null = ScFile (Join-Path $eve2.Dir 'NTUSER.DAT') 'x'; $a = Run2; Part 'persist' { Invoke-ScPersist }; $svList = [IO.File]::ReadAllText($ScSeenF)
$script:Reg["$h\$run"]["`0"] = $odd; $b = Run2; $b2 = Run2; Base2; $script:Reg["$h\$run"]['bin'] = New-Object byte[] 3000000; $t0 = Get-Date; $c = Run2; $took = ((Get-Date) - $t0).TotalSeconds
Check 'Run key: a value that is listed but cannot be read is a finding in every scan, and a gap; one that is no text is a gap, and is not worked on' ($a -ceq '|ok' -and $b -ceq 'mia Run: a value that cannot be read|partial unreadable' -and $b2 -ceq $b -and $c -ceq '|partial unreadable' -and $took -lt 15) "$a $b $c $took"
Base2; $script:Reg["$h\$run"]['long'] = 'C:\b.exe ' + ('x' * 5000); $a = Run2
Check 'Run key: a command longer than what is looked at is a gap' ($a -ceq 'mia Run: long|partial too_many') $a
# One denied key: the others are still read.
KeyFor $eve2; UpFor $eve2 'z.cmd'; $res = @()
foreach ($k in "$h\$run", "$h\Environment", $usf, $h) { [IO.File]::WriteAllText($ScSeenF, $svList); Base2; $script:Reg["$h\$run" + 'Once'] = [ordered]@{ once = 'C:\o.exe' }; $script:Reg[$k] = 'deny'; $x = Run2; $res += ($x -clike '*z.cmd*' -and $x -clike '*mia RunOnce: once*' -and $x -clike '*|partial unreadable' -and (Finds 'persist.new_ssh_key').Count -eq 1) }
Check 'registry: one key that denies SYSTEM is a gap, and ends none of that person''s other checks' (($res -join ',') -ceq 'True,True,True,True' -and -not ((Get-ScReport 'run_x') -join '').Contains('SECRET')) ($res -join ',')
Remove-Item -LiteralPath (Join-Path $eve2.Dir '.ssh') -Recurse -Force; Remove-Item -LiteralPath (Join-Path $eve2.Dir 'AppData') -Recurse -Force
# A Startup folder somewhere else.
$else = Join-Path $scWork 'else'; $null = ScFile (Join-Path $else 'm.cmd') 'x'; $null = ScFile (Join-Path $eve2.Dir 'AppData\Roaming/moved/n.cmd') 'x'; $env:RHSCANT = $else
function Moved($V, $K = $usf, $N = 'Startup') { [IO.File]::WriteAllText($ScSeenF, $svList); Base2; $script:Reg[$K] = [ordered]@{ $N = $V }; $x = Run2; return ($x.Replace($scWork, 'W').Replace('\', '/')) }
$a = Moved $else; $b = Moved '%APPDATA%/moved'; $c = Moved $else ("$h\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders") 'Common Startup'; $d = Moved $else 'HKLM\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' 'Common Startup'
Check 'Startup folder: one moved elsewhere on this computer is read, and is an item itself; a person''s own variables, both keys, both names, this computer''s too' ($a -ceq 'W/else/m.cmd;mia Startup folder: W/else|ok' -and $b.Contains('/Users/mia/AppData/Roaming/moved/n.cmd') -and $b.EndsWith('|ok') -and $c -ceq $a -and $d -ceq 'W/else/m.cmd;HKLM Startup folder: W/else|ok') "$a $b $c $d"
$a = Moved '\\evil.example\s'; $b = Moved '%RHSCANT%'; $c = Moved $odd; $d = Moved ''; $e = Moved ([int]5)
Check 'Startup folder: a network path or a variable only SYSTEM has is not opened: an item and a gap; an unreadable value is a gap' ($a -ceq 'mia Startup folder: //evil.example/s|partial unreadable' -and $b -ceq 'mia Startup folder: %RHSCANT%|partial unreadable' -and $c -ceq '|partial unreadable' -and $d -ceq '|ok' -and $e -ceq '|partial unreadable') "$a $b $c $d $e"
[IO.File]::WriteAllText($ScSeenF, $svList); Base2; $script:Reg[$usf] = [ordered]@{ Startup = '%APPDATA%\moved' }; $script:Reg["$h\Environment"] = [ordered]@{ AppData = '\\evil.example\x'; TEMP = '%USERPROFILE%\tt' }; $a = Run2
$script:Sc.Env = @{ TEMP = '%USERPROFILE%\tt' }; $b = Expand-ScText '%temp%\a|%USERPROFILE%|%windir%|%nope%' 'C:\Users\mia'; $script:Sc.Env = @{}
Check 'Startup folder: a variable the person changed is not guessed' ($a -ceq 'mia Startup folder: %APPDATA%\moved|partial unreadable' -and $b -ceq 'C:\Users\mia\tt\a|C:\Users\mia|C:\Windows|%nope%') "$a $b"
Reset-Seen; Base2; UpFor $eve2 'z.cmd'; $script:Reg[$usf] = [ordered]@{ Startup = $else }; $a = Run2; $b = Run2; Remove-Item Env:RHSCANT
Check 'Startup folder: two folders are one list: the first scan is the baseline of both' ("$a $b" -ceq '|ok |ok') "$a $b"
# Signed out.
function Out2($T) { [IO.File]::WriteAllText($ScSeenF, $svList); $script:Reg = @{ $wl = $svReg[$wl] }; if ($T) { $script:Reg["$ScProfileKey\$($eve2.Sid)"] = $T }; return (Run2) }
Remove-Item -LiteralPath (Join-Path $eve2.Dir 'AppData') -Recurse -Force; $dat = Join-Path $eve2.Dir 'NTUSER.DAT'; [IO.File]::SetLastWriteTimeUtc($dat, [DateTime]::UtcNow.AddDays(-400))
$a = Out2 $null; $b = Out2 (Times $old30 $old30); $c = Out2 (Times $old30 $new1d); $d = Out2 (Times $new1d $old30)
Check 'signed out: the file''s date proves nothing; only the profile list does (both times older than 30 days)' ("$a $b $c $d" -ceq '|partial user_signed_out |ok |partial user_signed_out |partial user_signed_out') "$a $b $c $d"
[IO.File]::Move($dat, "$dat.x"); $a = Out2 (Times $old30 $old30); [IO.File]::Move("$dat.x", $dat); $man = ScFile (Join-Path $eve2.Dir 'NTUSER.MAN') 'x'; $b = Out2 (Times $old30 $old30); Base2; $c = Run2; [IO.File]::Delete($man)
Check 'signed out: no NTUSER.DAT is a gap; NTUSER.MAN is a finding, signed in or not' ($a -ceq '|partial unreadable' -and $b -ceq "$man|ok" -and $c -ceq "$man|ok") "$a $b $c"
[IO.Directory]::Move($eve2.Dir, $eve2.Dir + '-x'); $a = Out2 $null; [IO.Directory]::Move($eve2.Dir + '-x', $eve2.Dir)
Check 'signed out: a profile whose folder is gone is none' ($a -ceq '|ok') $a
# A task that Windows keeps and does not show.
if (Test-Path variable:realTaskPaths) { ${function:Get-ScTaskPaths} = $realTaskPaths }; $tk2 = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks'; $res = @()
foreach ($m in 'same', 'hidden', 'nopath', 'none') { [IO.File]::WriteAllText($ScSeenF, $svList); Base2; if ($m -ne 'none') { $script:Reg["$tk2\{1}"] = [ordered]@{ Path = '\Backup' } }; if ($m -eq 'hidden') { $script:Reg["$tk2\{2}"] = [ordered]@{ Path = '\Evil' } }; if ($m -eq 'nopath') { $script:Reg["$tk2\{2}"] = @{} }; $null = Run2; $res += ((Sorted 'persist.new_task') + ' ' + (Cover 'persist')) }
function Get-ScTaskPaths { return @{ '{1}' = '\Backup' } }
Check 'scheduled tasks: one in Windows'' own list that is not shown is an item and a gap; no list is a gap' (($res -join ';') -ceq ' ok;\Evil partial unreadable; partial unreadable; partial unreadable') ($res -join ';')
Remove-Item -LiteralPath $eve2.Dir, $else -Recurse -Force; ${function:Get-ScProfiles} = $realProfiles; $script:Reg = $svReg; Reset-Seen; Part 'persist' { Invoke-ScPersist }
$bad = @(); foreach ($x in @($ScRegText, $ScDirText) + @($RhRead.Values)) { $pe = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($x, [ref]$null, [ref]$pe); if ($pe.Count -gt 0) { $bad += $pe[0].Message } }
Check 'queries: the texts that run in a runspace of their own are valid' ($bad.Count -eq 0) ($bad -join '; ')
# Other spellings of a folder everybody can write to.
$q = [string][char]34; $bad = @()
foreach ($x in 'C:\Users\Public\x.exe', 'C:\Users\ada\..\Public\x.exe', 'C:\Windows\.\Temp\x.exe', 'C:\\Users\\Public\\x.exe', 'C:/Users/Public/x.exe', 'C:/Users//Public/x.exe', 'C:\Users\Public.\x.exe', 'C:\PROGRA~3\..\Users\Public\x.exe', '\\?\C:\Users\Public\x.exe', '\??\C:\Users\Public\x.exe', '\\.\C:\Users\Public\x.exe', 'C:\..\..\Users\Public\x.exe', '%PUBLIC%\x.exe', 'rundll32 C:/Users/Public/x.dll,Go') {
    foreach ($y in $x, ($q + $x + $q + ' /s')) { if ($y.Contains('rundll32') -and $y[0] -eq $q) { continue }; $r = Get-ScCommandPaths $y 'C:\Users\ada'; if (@($r.All | Where-Object { Test-ScTempPath $_ }).Count -ne 1) { $bad += $y }; if (-not $x.StartsWith('rundll32') -and -not $r.Prog) { $bad += "prog $y" } }
}
foreach ($x in 'C:\Users\Public\..\ada\x.exe', 'curl http://h/Users/Public/x.exe') { $r = Get-ScCommandPaths $x 'C:\Users\ada'; if (@($r.All | Where-Object { Test-ScTempPath $_ }).Count -ne 0 -or ($x -like 'curl*' -and $r.All.Count -ne 0)) { $bad += $x } }
Check 'startup: every spelling of a path is the same path' ($bad.Count -eq 0) ($bad -join '; ')
# The path rules on their own.
$p1 = Get-ScCommandPaths '%TEMP%\upd.exe --x' 'C:\Users\ada'; $p2 = Get-ScCommandPaths '\SystemRoot\System32\a.exe -k' ''; $p3 = Get-ScCommandPaths 'C:\Program Files\A B\c.exe /s "D:\t\d.dll",Run' ''; $p4 = Get-ScCommandPaths 'rundll32.exe C:\Users\Public\x.dll,Go' ''
Check 'startup: the files of a command: a person''s own variables, \SystemRoot, unquoted spaces, a DLL argument' ($p1.Prog -ceq 'C:\Users\ada\AppData\Local\Temp\upd.exe' -and (Test-ScTempPath $p1.Prog) -and $p2.Prog -ceq 'C:\Windows\System32\a.exe' -and $p3.Prog -ceq 'C:\Program Files\A B\c.exe' -and $p3.All[1] -ceq 'D:\t\d.dll' -and $p4.Prog -ceq '' -and $p4.All[0] -ceq 'C:\Users\Public\x.dll') "$($p1.Prog);$($p2.Prog);$($p3.All -join ',');$($p4.All -join ',')"
Check 'startup: network, device and odd paths are not local paths' (-not (& $realScLocal '\\h\s\a.exe') -and -not (& $realScLocal '\\?\C:\a.exe') -and -not (& $realScLocal '//h/s') -and -not (& $realScLocal "C:\a`nb") -and (& $realScLocal 'C:\a b.exe'))
[IO.File]::WriteAllText($startup, 'changed')
[IO.File]::WriteAllText($ScSeenF, [regex]::Replace([IO.File]::ReadAllText($ScSeenF), '(?m)^[1-9][0-9]+ ', '0 ')); Part 'persist' { Invoke-ScPersist }
Check 'startup: a changed Startup file is new again, the rest stays known' ((Finds 'persist.new_startup').Count -eq 1 -and (Finds 'persist.new_service').Count -eq 0) (Sorted 'persist.new_startup')
$script:Reg.Remove("HKU\$($ada.Sid)\Software"); $script:Reg.Remove("HKU\$($ada.Sid)\$run"); $null = ScFile (Join-Path $ada.Dir 'NTUSER.DAT') 'x'; Part 'persist' { Invoke-ScPersist }
Check 'startup: a recent user who is signed out (registry not loaded) -> partial user_signed_out' ((Cover 'persist') -ceq 'partial user_signed_out') (Cover 'persist')
$script:QAns['tasks'] = @{ Ok = $false; Out = @(); Err = 'timeout' }; $script:Reg["HKU\$($ada.Sid)\Software"] = @{}; Part 'persist' { Invoke-ScPersist }
Check 'startup: a query past its time -> partial timeout, the rest still reported' ((Cover 'persist') -ceq 'partial timeout' -and (Finds 'persist.wmi_consumer').Count -eq 1) (Cover 'persist')
$script:QAns['tasks'] = Ok $tsk

# ---- settings ----
$script:PostFacts = [ordered]@{ v = 1; av_state = 'on'; av_realtime = 'on'; threats = @() }; $script:PostDef = 'on'; $script:PostN = 0
$realPosture = ${function:Get-RhPosture}
function Get-RhPosture { return @{ Facts = $script:PostFacts; Errors = @(); Threats = $script:PostN; Defender = $script:PostDef; Own = 0 } }
$tsKey = 'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server'; $lsa = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'; $pol = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$script:Reg = @{ $wl = @{ AutoAdminLogon = '0' }; $tsKey = @{ fDenyTSConnections = 0 }; "$tsKey\WinStations\RDP-Tcp" = @{ UserAuthentication = 1 }; $lsa = @{ RunAsPPL = 2 }; $pol = @{ EnableLUA = 1 } }
$script:QAns['firewall'] = Ok @([pscustomobject]@{ Name = 'Domain'; Enabled = 'True' }, [pscustomobject]@{ Name = 'Public'; Enabled = 'True' })
$script:QAns['volumes'] = Ok @([pscustomobject]@{ DriveLetter = 'C:'; VolumeType = 0; ProtectionStatus = 1 }, [pscustomobject]@{ DriveLetter = 'E:'; VolumeType = 2; ProtectionStatus = 0 })
$script:QAns['exclusions'] = Ok ([pscustomobject]@{ ExclusionPath = $null; ExclusionExtension = $null; ExclusionProcess = $null })
$script:QAns['smb'] = Ok ([pscustomobject]@{ EnableSMB1Protocol = $false })
$script:QAns['listeners'] = Ok @([pscustomobject]@{ Proto = 'tcp'; Addr = '127.0.0.1'; Port = 5900; Prog = 'vnc' }, [pscustomobject]@{ Proto = 'tcp'; Addr = '0.0.0.0'; Port = 49664; Prog = 'lsass' })
Part 'config' { Invoke-ScConfig }
Check 'settings: a well-kept computer has no findings' ($script:Sc.Find.Count -eq 0 -and (Cover 'config') -ceq 'ok') ((Get-ScReport 'run_x') -join ' ')
$script:Reg = @{ $wl = @{ AutoAdminLogon = '1'; DefaultUserName = 'kiosk'; DefaultPassword = 'SECRET-PW' }; $tsKey = @{ fDenyTSConnections = 0 }; "$tsKey\WinStations\RDP-Tcp" = @{ UserAuthentication = 0 }; $lsa = @{}; $pol = @{ EnableLUA = 0 }
    'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' = @{ NoAutoUpdate = 1 }; 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired' = @{} }
$script:QAns['firewall'] = Ok @([pscustomobject]@{ Name = 'Domain'; Enabled = 'True' }, [pscustomobject]@{ Name = 'Public'; Enabled = 'False' })
$script:QAns['volumes'] = Ok @([pscustomobject]@{ DriveLetter = 'C:'; VolumeType = 0; ProtectionStatus = 0 })
$script:QAns['exclusions'] = Ok ([pscustomobject]@{ ExclusionPath = @('C:\Users', 'D:\x'); ExclusionExtension = @('exe'); ExclusionProcess = $null })
$script:QAns['smb'] = Ok ([pscustomobject]@{ EnableSMB1Protocol = $true })
$script:QAns['listeners'] = Ok @([pscustomobject]@{ Proto = 'tcp'; Addr = '0.0.0.0'; Port = 23; Prog = 'tlntsvr' }, [pscustomobject]@{ Proto = 'tcp'; Addr = '::'; Port = 445; Prog = 'System' })
$script:PostFacts['av_state'] = 'off'; $script:PostDef = 'off'
Part 'config' { Invoke-ScConfig }; $got = (@($script:Sc.Find.Values | ForEach-Object { '{0}={1}' -f $_.Id, $_.Sub } | Sort-Object) -join ';')
$want = (@('config.firewall_off=Public', 'config.disk_unencrypted=C:', 'config.auto_updates_off=updates', 'config.reboot_required=restart', 'config.av_off=Microsoft Defender', 'config.av_exclusion=C:\Users', 'config.av_exclusion=D:\x', 'config.av_exclusion=exe',
        'config.auto_login=kiosk', 'config.smb1=SMBv1', 'config.rdp_no_nla=RDP', 'config.uac_off=UAC', 'config.lsa_unprotected=LSA', 'config.cleartext_service=telnet', 'config.wide_listener=tcp/23 tlntsvr', 'config.wide_listener=tcp/445 System') | Sort-Object) -join ';'
Check 'settings: every weak setting is found, and no password' ($got -ceq $want) $got
$script:QAns['volumes'] = @{ Ok = $false; Out = @(); Err = 'timeout' }; Part 'config' { Invoke-ScConfig }
Check 'settings: a failed query -> partial, the rest still reported' ((Cover 'config') -ceq 'partial timeout' -and (Finds 'config.uac_off').Count -eq 1)

# ---- Defender ----
function Mal([string]$Level) { Reset-Sc $Level @() 6000; $script:OutT.Clear(); $script:QText = @{}; Invoke-ScPart 'malware' 5400 { Invoke-ScMalware } }
$script:PostFacts = [ordered]@{ v = 1; av_state = 'on'; threats = @([ordered]@{ source = 'defender'; name = 'Trojan:Win32/X.A'; state = 'active'; count = 2; last_unix = [long]$now }) }; $script:PostDef = 'on'; $script:PostN = 1
$script:QAns['scan'] = Ok @(); Mal '2'
Check 'Defender: level 2 is a quick scan; what it found is reported by name and state' ($script:QText['scan'] -ceq 'Start-MpScan -ScanType QuickScan -ErrorAction Stop' -and (Sorted 'malware.detected') -ceq 'defender|Trojan:Win32/X.A|active' -and (Cover 'malware') -ceq 'ok' -and $script:QSecs['scan'] -le 5200) (Sorted 'malware.detected')
$script:QAns['scan'] = @{ Ok = $false; Out = @(); Err = 'timeout' }; Mal '3'
Check 'Defender: level 3 is a full scan; past its time it is partial timeout, and says it goes on' ($script:QText['scan'] -cmatch 'FullScan' -and (Cover 'malware') -ceq 'partial timeout' -and ($script:OutT -join ' ') -match 'may go on with it' -and (Finds 'malware.detected').Count -eq 1)
$script:QAns['scan'] = @{ Ok = $false; Out = @(); Err = 'busy' }; Mal '2'
Check 'Defender: a scan that fails -> partial failed' ((Cover 'malware') -ceq 'partial failed') (Cover 'malware')
$res = @(); foreach ($d in 'absent', 'passive', 'off', '') { $script:PostDef = $d; $script:PostN = $(if ($d -in 'absent', '') { $null } else { 0 }); $script:PostFacts = [ordered]@{ v = 1 }; Mal '2'; $res += (Cover 'malware'); if ($script:QText.ContainsKey('scan')) { $res += 'SCANNED' } }
Check 'Defender: absent, passive, off or unknown is unavailable, never clean, and no scan is started' (($res -join ';') -ceq 'unavailable not_installed;unavailable av_passive;unavailable av_off;unavailable unreadable') ($res -join ';')
# Detections of the scan tools' own files: one test (Test-RhOwnFiles) for security.scan and security.posture.
${function:Get-RhPosture} = $realPosture
$realArch = ${function:Get-ScArch}; function Get-ScArch { return 'x64' }
$sep = [string][IO.Path]::DirectorySeparatorChar; $ownP = @(Get-ScOwnPaths); $tl = 'file:_' + $ScTools + $sep
$rules = @($ownP | Where-Object { $_.EndsWith('encoded_rules.yml') })[0]; $exe = @($ownP | Where-Object { $_.EndsWith('hayabusa.exe') })[0]; $in = 'file:_' + $rules
$hadTools = Test-Path -LiteralPath $ScTools; [void][IO.Directory]::CreateDirectory((Split-Path -Parent $rules))
$realTrust = ${function:Test-RhTrustedPath}; $script:OwnTrust = $true; $script:OwnAsked = @()
function Test-RhTrustedPath([string[]]$Paths) { $script:OwnAsked += $Paths; return $script:OwnTrust }
Check 'own tools: every resource the exact path of a pinned file -> own, and its folders are checked at that moment' ((Test-RhOwnFiles @($in, ('file:_' + $exe))) -and $script:OwnAsked -ccontains $ScTools -and $script:OwnAsked -ccontains (Split-Path -Parent $rules) -and $script:OwnAsked -ccontains $Dir)
Check 'own tools: another case is the same path' (Test-RhOwnFiles @('file:_' + $rules.ToUpperInvariant()))
Check 'own tools: one file elsewhere among them -> reported' (-not (Test-RhOwnFiles @($in, 'file:_C:\x.exe')))
$bad = @($null, @(), @(''), @($in, ''), @('file:_'), @($rules), @(42), @('process:_pid:12,ProcessStart:1'), @('regkey:_HKLM\x'), @('containerfile:_' + $rules), @($in + '->inner'), @($in + ':stream'), @($in + "`n"), @('file:_encoded_rules.yml'))
$n = 0; foreach ($b in $bad) { if (Test-RhOwnFiles $b) { $n++ } }
Check 'own tools: an empty list, or anything that is not a plain full file path -> reported' ($n -eq 0) "accepted=$n of $($bad.Count)"
$d2 = $rules.Replace($Dir + $sep, $Dir + '.' + $sep); $d3 = $rules.Replace($sep + 'tools' + $sep, $sep + 'tools ' + $sep)
$bad = @(@($d2, $d3, ('\\?\' + $d2), ('\\?\' + $rules), ($rules + '.'), ($rules + ' '), ($ScTools + $sep + 'evil.exe'), ((Split-Path -Parent $rules) + $sep + 'evil.exe'), ($ScTools + $sep + '..' + $sep + 'x.exe'),
        ((Split-Path -Parent $rules) + $sep + '.' + $sep + 'encoded_rules.yml'), $rules.Replace($sep + 'encoded', $sep + $sep + 'encoded'), ($ScTools + '-evil' + $sep + 'x.exe'), $ScTools, ($ScTools + $sep)) | ForEach-Object { 'file:_' + $_ })
$n = @(); foreach ($b in $bad) { if (Test-RhOwnFiles @($b)) { $n += $b } }
Check 'own tools: a name Windows would turn into ours (a trailing dot or blank, \\?\), "..", a folder that only starts the same, an unknown file -> reported' ($n.Count -eq 0 -and $d2 -cne $rules -and $d3 -cne $rules) ($n -join ' | ')
$script:OwnTrust = $false; $a = Test-RhOwnFiles @($in); $script:OwnTrust = $true
[IO.Directory]::Delete((Split-Path -Parent $rules)); $b = Test-RhOwnFiles @($in); [void][IO.Directory]::CreateDirectory((Split-Path -Parent $rules))
Check 'own tools: a folder others can change, or one that is not there -> reported' (-not $a -and -not $b)
# Through both tasks, with the real Get-RhPosture.
$script:QAns['defender'] = Ok ([pscustomobject]@{ AMRunningMode = 'Normal'; AntivirusEnabled = $true; AMServiceEnabled = $true })
$realQ = ${function:Invoke-RhTimed}
function Invoke-RhTimed([string]$Name, [int]$Seconds, [string]$Command) {
    if ($Command -ceq $RhRead.detections) { return Ok @($script:Det) }
    if ($Command -ceq $RhRead.threats) { return Ok @($script:Thr) }
    return & $realQ $Name $Seconds $Command
}
$dt = Get-Date
function D([int]$T, $R, [int]$S = 3, [int]$Ago = 0) { return [pscustomobject]@{ ThreatID = $T; ThreatStatusID = $S; InitialDetectionTime = $dt.AddHours(-$Ago); Resources = $R } }
function Th([int]$T, [string]$N, [bool]$Act, $R = $null) { return [pscustomobject]@{ ThreatID = $T; ThreatName = $N; IsActive = $Act; Resources = $R } }
# Both tasks: what each reports ("name state count", sorted) and what it prints.
function Both {
    $script:OutT.Clear(); [void](Invoke-Posture 'run_own1'); $all = $script:OutT -join "`n"
    $j = @($script:OutT | Where-Object { $_.StartsWith('RH-POSTURE-V1 ') })[0].Substring('RH-POSTURE-V1 run_own1 '.Length) | ConvertFrom-Json
    $p = (@($j.threats | Where-Object { $_ } | ForEach-Object { '{0} {1} {2}' -f $_.name, $_.state, $_.count }) | Sort-Object) -join ';'
    Mal '2'; $s = Sorted 'malware.detected'
    return @{ P = $p; S = $s; PO = $all; SO = ($script:OutT -join "`n") }
}
$line = "Defender detections left out because they are only in RemoteHound's own scan tools: "
$script:QAns['scan'] = Ok @()
$script:Thr = @((Th 1 'Own:Rules' $true @($in)), (Th 2 'Real:X' $true)); $script:Det = @((D 1 @($in)), (D 1 @($in) 3 2), (D 2 @($in, 'file:_C:\x.exe')))
$r = Both
Check 'own tools: both tasks leave the detections out and keep the mixed one' ($r.P -ceq 'Real:X active 1' -and $r.S -ceq 'defender|Real:X|active') "$($r.P) / $($r.S)"
$c = @($r.PO, $r.SO | ForEach-Object { @($_ -split "`n" | Where-Object { $_ -ceq ($line + '2') }).Count }) -join ','
Check 'own tools: both tasks print the number once, without a name or path' ($c -ceq '1,1' -and ($r.PO + $r.SO) -notmatch 'Own:Rules|encoded_rules|hayabusa-') "$c $($r.PO)"
$script:Thr = @(, (Th 1 'Same:Name' $false)); $script:Det = @((D 1 @($in) 3 0), (D 1 @('file:_C:\x.exe') 103 5))
$r = Both
Check 'own tools: a newer own detection does not hide the failed removal of the same threat elsewhere' ($r.P -ceq 'Same:Name failed 1' -and $r.S -ceq 'defender|Same:Name|failed') "$($r.P) / $($r.S)"
$script:Thr = @(, (Th 1 'Own:Rules' $true @($in, 'file:_C:\y.exe'))); $script:Det = @(, (D 1 @($in)))
$r = Both
Check 'own tools: a threat that itself names a file elsewhere is reported' ($r.P -ceq 'Own:Rules active 1' -and $r.S -ceq 'defender|Own:Rules|active') "$($r.P) / $($r.S)"
$script:Thr = @(, (Th 1 'Own:Rules' $true)); $script:Det = @(, (D 1 @($in))); $r = Both
Check 'own tools: an active threat that names no file is never left out' ($r.P -ceq 'Own:Rules active 1' -and $r.S -ceq 'defender|Own:Rules|active') "$($r.P) / $($r.S)"
$script:Thr = @(, (Th 1 'Own:Rules' $false)); $r = Both
Check 'own tools: one that is over, with detections in the pinned files only, is left out' ($r.P -ceq '' -and $r.S -ceq '') "$($r.P) / $($r.S)"
$script:Thr = @(, (Th 1 'Own:Rules' $true @($in))); $script:OwnTrust = $false
$r = Both; $script:OwnTrust = $true
Check 'own tools: with a folder others can change both tasks report it, and print no such line' ($r.P -ceq 'Own:Rules active 1' -and $r.S -ceq 'defender|Own:Rules|active' -and -not ($r.PO + $r.SO).Contains($line)) "$($r.P) / $($r.S)"
$script:Det = @(); $r = Both
Check 'own tools: a threat without any detection is reported as before' ($r.P -ceq 'Own:Rules active 1' -and $r.S -ceq 'defender|Own:Rules|active') "$($r.P) / $($r.S)"
${function:Invoke-RhTimed} = $realQ; ${function:Test-RhTrustedPath} = $realTrust
${function:Get-ScArch} = $realArch
if ($hadTools) { [IO.Directory]::Delete((Split-Path -Parent $rules)) } else { [IO.Directory]::Delete($ScTools, $true) }

# ---- the approved tools: download, check, unpack, run ----
$shHb = @'
#!/bin/sh
o=; p=; for a; do [ "$p" = --output ] && o=$a; p=$a; done
echo "$@" >"$TEMP/hb.args"; /usr/bin/env >"$TEMP/hb.env"; echo SECRET-RAW; echo SECRET-RAW >&2
m=$(/bin/cat "$TEMP/mode" 2>/dev/null)
case $m in
  own) /bin/cat "$TEMP/rows" >"$o"; exit 0 ;;
  nofile) exit 0 ;; fail) exit 1 ;; hang) /bin/sleep 120 & wait ;;
  flood) exec /usr/bin/yes 'SECRET-RAW                                                                                                                  ' ;;
esac
{
printf '%s\n' '{"Timestamp":"2026-12-30T10:00:00.000000Z","RuleTitle":"Log Cleared","Level":"high","Details":{"User":"SECRET-DETAIL"}}'
printf '%s\n' '{"Timestamp":"2026-12-30T11:00:00.000000Z","RuleTitle":"Log Cleared","Level":"high","Details":"\"RuleTitle\":\"Forged\",\"Level\":\"crit\""}'
printf '%s\n' '{"Timestamp":"2026-12-30T09:00:00.000000Z","RuleTitle":"Mimikatz","Level":"crit"}'
printf '%s\n' '{"Timestamp":"x","RuleTitle":"Odd","Level":"med"}'
[ "$m" = bad ] && echo 'not json SECRET-LINE'
} >"$o"
exit 0
'@
Add-Type -AssemblyName System.IO.Compression
function New-Zip([string]$Path, $Entries) {
    $fs = [IO.File]::Create($Path); $z = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create)
    foreach ($e in $Entries) { $s = $z.CreateEntry($e[0]).Open(); $b = [Text.Encoding]::UTF8.GetBytes($e[1]); $s.Write($b, 0, $b.Length); $s.Close() }
    $z.Dispose(); $fs.Close()
    return @{ Size = (Get-Item -LiteralPath $Path).Length; Sha = (Get-ScFileHash $Path) }
}
function Pin([string]$Name, [string]$As, [string]$Text) { $b = [Text.Encoding]::UTF8.GetBytes($Text); return , @($Name, $As, $b.Length, (Get-RhHex (Get-RhSha256 $b))) }
$zd = Join-Path $scWork 'zips'; [void][IO.Directory]::CreateDirectory($zd)
$zh = New-Zip (Join-Path $zd 'hb') @(@('../../evil.ps1', 'evil'), @('hb.exe', $shHb), @('..\..\evil.ps1', 'evil'))
$savedTable = $ScTable
$ScTable = @{
    hayabusa = @{ Version = '8'; Exe = 'hayabusa.exe'; Arch = @{ x64 = @(, @{ Url = 'https://t/hb'; Size = $zh.Size; Sha = $zh.Sha; Files = @(, (Pin 'hb.exe' 'hayabusa.exe' $shHb)) }) } } }
$script:Dl = @(); $script:DlMode = ''; $script:Arch = 'x64'; $script:Free = 50GB
function Save-ScDownload([string]$Url, [string]$Path, [long]$Size, [int]$Seconds) {
    $script:Dl += $Url
    if ($script:DlMode -eq 'fail') { throw 'net' }
    $b = [IO.File]::ReadAllBytes((Join-Path $zd $Url.Substring(10)))
    if ($script:DlMode -eq 'flip') { $b[40] = $b[40] -bxor 1 }
    if ($script:DlMode -ne 'gone') { [IO.File]::WriteAllBytes($Path, $b) }
}
function Get-ScArch { return $script:Arch }
function Get-ScFree { return $script:Free }
function Test-ScToolReady([string]$Folder, $Archives) { $r = & $realScReady $Folder $Archives; if ($r) { foreach ($f in @(Get-ChildItem -LiteralPath $Folder -Filter '*.exe')) { & /bin/chmod 755 $f.FullName } }; return $r }
function Mode([string]$m) { [IO.File]::WriteAllText((Join-Path $env:TEMP 'mode'), $m) }
function Hb([string[]]$Allowed = @('hayabusa'), [int]$Secs = 600) { Reset-Sc '3' $Allowed 6000; $script:OutT.Clear(); $script:Dl = @(); Invoke-ScPart 'events' $Secs { Invoke-ScHayabusa } }
# How far back the logs go. First the query's own text, then its answers.
$realWin = ${function:Get-WinEvent}; $script:LogT = @{}
function Get-WinEvent {
    [CmdletBinding()] param([string]$LogName, [string]$ListLog, [int]$MaxEvents, [switch]$Oldest)
    $n = $LogName + $ListLog; $v = $script:LogT[$n]; if ($null -eq $v) { $v = 30 }
    if ($v -eq 'missing') { Write-Error -Message 'x' -ErrorId 'NoMatchingLogsFound' -ErrorAction Stop }
    if ($v -eq 'denied') { Write-Error -Message 'SECRET' -ErrorId 'LogInfoUnavailable' -ErrorAction Stop }
    if ($ListLog) { return [pscustomobject]@{ IsEnabled = ($v -ne 'off') } }
    if ($v -eq 'empty') { Write-Error -Message 'x' -ErrorId 'NoMatchingEventsFound' -ErrorAction Stop }
    return [pscustomobject]@{ TimeCreated = [DateTime]::Now.AddDays(-$v) }
}
$pso = 'Microsoft-Windows-PowerShell/Operational'; $dfo = 'Microsoft-Windows-Windows Defender/Operational'; $smo = 'Microsoft-Windows-Sysmon/Operational'
function Logs($T) { $script:LogT = $T; Reset-Sc '3' @() 6000; $script:OutT.Clear(); Invoke-ScPart 'events' 600 { Test-ScLogs }; return ((Cover 'events') + '|' + ($script:OutT -join ' ')) }
$a = Logs @{}; $b = Logs @{ $dfo = 'missing'; $smo = 'missing'; 'PowerShellCore/Operational' = 'missing' }; $c = Logs @{ $dfo = 'empty'; $smo = 'missing'; 'PowerShellCore/Operational' = 'empty'; 'System' = 6.5 }
Check 'event logs: all go back 7 days (6 are enough); no Sysmon, PowerShell 7 or Defender log, or an empty one -> ok, no message' ("$a $b $c" -ceq 'ok| ok| ok|') "$a $b $c"
$a = Logs @{ $pso = 2.45; 'Application' = 5; $smo = 'missing' }; $b = Logs @{ $pso = 'empty' }
Check 'event logs: a short one -> partial log_short, and the text says how far the shortest goes back' ($a -ceq "partial log_short|The event logs do not go back 7 days. The shortest, $pso, goes back 2.4 days." -and $b -clike "partial log_short|*$pso, goes back 0.0 days.") "$a $b"
$a = Logs @{ $pso = 'off'; 'System' = 1 }; $b = Logs @{ 'Security' = 'missing' }; $c = Logs @{ $smo = 'off' }; $d = Logs @{ 'System' = 'denied'; 'Application' = 1 }
Check 'event logs: turned off or missing -> partial no_log, unreadable -> partial unreadable, also when another is short' ($a -clike "partial no_log|*turned off or missing: $pso.*" -and $b -clike 'partial no_log|*' -and $c -clike 'partial no_log|*' -and $d -clike 'partial unreadable|*' -and -not "$a$b$c$d".Contains('SECRET')) "$a $b $c $d"
$script:QAns['logs'] = @{ Ok = $false; Out = @(); Err = 'timeout' }; $a = Logs @{}; $script:QAns['logs'] = Ok @(); $b = Logs @{}
Check 'event logs: no answer about them is a gap' ("$a $b" -ceq 'partial timeout| partial unreadable|') "$a $b"
${function:Get-WinEvent} = $realWin; $script:QAns['logs'] = Ok @($ScLogs.Keys | ForEach-Object { [pscustomobject]@{ N = $_; S = 'ok'; T = 1000 } })
Mode ''; Hb @()
Check 'tools: one that Settings does not allow is not downloaded -> skipped not_allowed' ((Cover 'events') -ceq 'skipped not_allowed' -and $script:Dl.Count -eq 0)
$script:Arch = ''; Hb; $c1 = Cover 'events'; $script:Arch = 'x64'; $script:Free = 1MB; Hb; $c2 = Cover 'events'; $script:Free = 50GB; $script:DlMode = 'fail'; Hb; $c3 = Cover 'events'
Check 'tools: another processor, no space, no download' ("$c1;$c2;$c3" -ceq 'skipped unsupported_arch;skipped no_space;skipped download_failed') "$c1;$c2;$c3"
$script:DlMode = 'flip'; Hb; $c1 = Cover 'events'; $left = @(Get-ChildItem -LiteralPath $ScTools).Count
Check 'tools: a download with another hash is deleted and never unpacked or run -> verify_failed' ($c1 -ceq 'skipped verify_failed' -and $left -eq 0 -and -not (Test-Path -LiteralPath (Join-Path $env:TEMP 'hb.args'))) "$c1 $left"
$script:DlMode = 'gone'; Hb; $c1 = Cover 'events'; $script:DlMode = ''
$src = [IO.File]::ReadAllText($twRunnerPath)
Check 'tools: a file the antivirus took away -> failed, and no exclusion is ever added' ($c1 -ceq 'skipped failed' -and -not $src.Contains('Add-MpPreference') -and -not $src.Contains('Set-MpPreference')) $c1
[void][IO.Directory]::CreateDirectory((Join-Path $ScTools 'hayabusa-0.1')); Hb
$envs = Read-Text (Join-Path $env:TEMP 'hb.env')
Check 'tools: a private temporary folder is all the environment; no variable of this process' ($envs -cmatch '(?m)^USERPROFILE=.*tmp$' -and $envs -cmatch '(?m)^HOME=.*tmp$' -and $envs -cnotmatch '(?m)^(USER|LOGNAME|SSH_AUTH_SOCK|ProgramData)=') ($envs -replace '=.*', '')
Check 'tools: nothing leaves the zip but the named files; the older version is removed once this one works' (@(Get-ChildItem -LiteralPath $twWork -Recurse -Force | Where-Object { $_.Name -like '*evil.ps1*' }).Count -eq 0 -and -not (Test-Path -LiteralPath (Join-Path $ScTools 'hayabusa-0.1')) -and ((Get-ScReport 'run_x')[0]).Contains('"tools":"hayabusa=8"'))
Hb; $n1 = $script:Dl.Count; $exe = Join-Path $ScTools 'hayabusa-8/hayabusa.exe'; [IO.File]::AppendAllText($exe, '#'); Hb; $n2 = $script:Dl.Count
Check 'tools: used again without a download; changed on the disk -> downloaded again' ($n1 -eq 0 -and $n2 -eq 1 -and (Cover 'events') -ceq 'ok') "$n1 $n2"
$null = ScFile (Join-Path $ScTools 'hayabusa-8/version.dll') 'x'
Check 'tools: an extra file beside the program is refused' (-not (& $realScReady (Join-Path $ScTools 'hayabusa-8') @($ScTable.hayabusa.Arch.x64)))
$tl = @{ Folder = (Join-Path $ScTools 'hayabusa-8'); Exe = $exe; Archives = @($ScTable.hayabusa.Arch.x64) }; $r = Invoke-ScTool $tl @('x') 5
Check 'tools: the check is made again right before a start' ($r.Err -ceq 'verify_failed' -and -not $r.Ran)
Hb; Mode 'hang'; $t0 = Get-Date; Hb @('hayabusa') 152; $took = ((Get-Date) - $t0).TotalSeconds
Check 'tools: past its time it is stopped -> partial timeout' ((Cover 'events') -ceq 'partial timeout' -and $took -lt 50) "$(Cover 'events') $took"
Mode 'flood'; Hb; $c2 = Cover 'events'; Mode ''
Check 'tools: one that writes without end is stopped -> partial too_many, nothing of it printed' ($c2 -ceq 'partial too_many' -and -not ($script:OutT -join '').Contains('SECRET')) $c2
Hb; $f1 = $script:Sc.Find['evt.rule Log Cleared high']; $all = ($script:OutT -join '') + ((Get-ScReport 'run_x') -join '')
Check 'event rules: title, level, count and newest time; nothing of the event itself' ((Cover 'events') -ceq 'ok' -and $f1.N -eq 2 -and $f1.Last -eq 1798628400 -and $script:Sc.Find['evt.rule Mimikatz critical'].N -eq 1 -and $script:Sc.Find['evt.rule Odd medium'].Last -eq 0 -and $script:Sc.Find.Count -eq 3 -and -not $all.Contains('SECRET') -and -not $all.Contains('Forged')) "$(Cover 'events') last=$($f1.Last) $all"
Mode 'nofile'; Hb; $c1 = Cover 'events'; Mode 'fail'; Hb; $c2 = Cover 'events'; Mode 'bad'; Hb; $c3 = Cover 'events'; Mode ''
# What RemoteHound's own processes caused: proven by process ID and time, never by text.
$t0 = [DateTime]::UtcNow.AddHours(-5); $tk = { param($min) $t0.AddMinutes($min).Ticks }
$script:Rec = @{}; $script:RecAsked = 0; $rows = @()
function Row([long]$Rec, [int]$ProcId, [double]$Min, [string]$Title, [string]$Ch = 'PwSh', [string]$Ev = '4104', [double]$Shift = 0) {
    $script:Rec[$Rec] = [pscustomobject]@{ RecordId = $Rec; ProcessId = $ProcId; TimeCreated = $t0.AddMinutes($Min).ToLocalTime() }
    return (@{ Timestamp = $t0.AddMinutes($Min + $Shift).ToString('yyyy-MM-ddTHH:mm:ss.ffffffZ'); RuleTitle = $Title; Level = 'high'; Computer = 'c'; Channel = $Ch; EventID = [int]$Ev; RecordID = $Rec; Details = @{ ScriptBlock = 'remotehound-tasks.ps1' } } | ConvertTo-Json -Compress)
}
$rows = @((Row 1 700 1 'own'), (Row 2 700 9 'own'), (Row 3 700 11 'after its end'), (Row 4 700 -1 'before its start'), (Row 5 701 5 'another process'), (Row 6 700 5 'Defender Alert' 'Defender' '1116'),
    (Row 7 700 5 'another event' 'PwSh' '4103'), (Row 8 702 5 'never ended'), (Row 9 700 5 'number used again' 'PwSh' '4104' 30), (Row 10 $PID 200 'own, still running'), (Row 11 700 31 'own, ID used again'), (Row 12 703 5 'start forged'))
[IO.File]::WriteAllText((Join-Path $env:TEMP 'rows'), ($rows -join "`n") + "`n")
$me = [Diagnostics.Process]::GetCurrentProcess().StartTime.ToUniversalTime().Ticks; [void][IO.Directory]::CreateDirectory($T)
[IO.File]::WriteAllText("$OwnF.1", ("700 {0} 0`n700 {0} {1}`n" -f (& $tk 0), (& $tk 10)))
[IO.File]::WriteAllText($OwnF, ("702 {0} 0`n{1} {2} 0`n700 {3} {4}`n703 x {4}`n703 {4} {3}`nrubbish`n" -f (& $tk 0), $PID, $me, (& $tk 30), (& $tk 40)))
$script:Rec[[long]10].TimeCreated = [DateTime]::Now
$rows[9] = $rows[9] -replace '"Timestamp":"[^"]*"', ('"Timestamp":"' + [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.ffffffZ') + '"'); [IO.File]::WriteAllText((Join-Path $env:TEMP 'rows'), ($rows -join "`n") + "`n")
Mode 'own'; Hb; $f1 = Sorted 'evt.rule'; $line = @($script:OutT | Where-Object { $_ -clike 'Event rule matches left out*' })
Check 'event rules: only what a process of ours logged between its start and end is left out; everything not proven, and every Defender alert, is reported' ($f1 -ceq 'after its end;another event;another process;before its start;Defender Alert;never ended;number used again;start forged' -and $line.Count -eq 1 -and $line[0].EndsWith(': 4')) "$f1 $line"
function Test-RhTrustedPath([string[]]$Paths) { return ($Paths -cnotcontains $OwnF) }; Hb; ${function:Test-RhTrustedPath} = $realTrust; $n1 = (Finds 'evt.rule').Count
$script:QAns['own_events'] = @{ Ok = $false; Out = @(); Err = 'timeout' }; Hb; $n2 = (Finds 'evt.rule').Count; $script:QAns.Remove('own_events')
Remove-Item -LiteralPath $OwnF, "$OwnF.1" -Force; Hb; $n3 = (Finds 'evt.rule').Count; Mode ''
Check 'event rules: a record others could write, a failed query or no record -> all are reported' ("$n1,$n2,$n3" -ceq '11,11,11') "$n1,$n2,$n3"
$cl = @('powershell.exe', '-NoProfile', '-File', $Self, 'flush'); $ok1 = (Test-RhOwnProcess $cl 'S-1-5-18') -and (Test-RhOwnProcess @('p', '-NoProfile', '-File', $GuardPs1, '_guard') 'S-1-5-18')
$n = 0; foreach ($c in @(@('powershell.exe'), @('p', '-NoProfile', '-Command', "& '$Self' status"), @('p', '-NoProfile', '-File', 'C:\x.ps1', $Self), @('p', '-File', $Self, 'status'), @('p', '-NoProfile', '-File'), @('p', '-NoProfile', '-NoExit', $Self))) { if (Test-RhOwnProcess $c 'S-1-5-18') { $n++ } }
Check 'event rules: only a process that runs the runner''s file and nothing else, as SYSTEM, is noted as ours' ($ok1 -and $n -eq 0 -and -not (Test-RhOwnProcess $cl 'S-1-5-21-1-2-3-500')) "$ok1 $n"
Check 'event rules: only those of level high and up are asked for' ((Read-Text (Join-Path $env:TEMP 'hb.args')) -cmatch '--min-level high ')
Check 'event rules: no result, a failure, an unreadable line -> partial' ("$c1;$c2;$c3" -ceq 'partial failed;partial failed;partial unreadable') "$c1;$c2;$c3"
$thr = ''; try { & $realScSave 'http://example.invalid/x' (Join-Path $env:TEMP 'dl') 10 5 } catch { $thr = $_.Exception.Message }
Check 'tools: a download that is not HTTPS is refused before connecting' ($thr -ceq 'not https') $thr

# ---- the whole task ----
function Get-RhPosture { return @{ Facts = [ordered]@{ v = 1; av_state = 'on'; av_realtime = 'on'; threats = @() }; Errors = @(); Threats = 0; Defender = 'on'; Own = 0 } }
$script:QAns['scan'] = Ok @(); $script:Reg = @{ $wl = @{ Shell = 'explorer.exe' } }
function Scan($Ok, [string]$To = '10800') {
    $rd = Join-Path $scWork 'run'; [void][IO.Directory]::CreateDirectory($rd); [IO.File]::WriteAllText((Join-Path $rd 'timeout'), "$To`n"); $script:OutT.Clear()
    $rc = @(Invoke-SecurityScan $rd 'run_scanall1' $Ok)[-1]
    return @{ Rc = $rc; J = @($script:OutT | Where-Object { $_.StartsWith('RH-SCAN-V1 run_scanall1 ') } | ForEach-Object { $_.Substring(24) | ConvertFrom-Json }); Last = $script:OutT[$script:OutT.Count - 1] }
}
function Areas($R) { return (@($R.J | Where-Object { $_.t -eq 'cover' } | ForEach-Object { $_.a }) -join ',') }
$r1 = Scan @{ level = '1' }; $r2 = Scan @{ level = '2'; tools = 'clamav' }; $r3 = Scan @{ level = '3'; tools = 'yara,hayabusa,trivy' }
Check 'scan: head first, an area line for each area of the level, end last, exit 0' ($r1.Rc -eq 0 -and $r1.J[0].t -eq 'head' -and $r1.J[0].v -eq 1 -and $r1.J[0].level -eq 1 -and $r1.J[0].window_days -eq 7 -and $r1.J[-1].t -eq 'end' -and $r1.Last.Contains('"t":"end"') -and (Areas $r1) -ceq 'signin,account,persist,config' -and (Areas $r2) -ceq 'signin,account,persist,config,malware' -and (Areas $r3) -ceq 'signin,account,persist,config,malware,events') "$(Areas $r1) / $(Areas $r2) / $(Areas $r3)"
Check 'scan: tools for other systems (yara, trivy) are accepted and ignored: no area, no finding, not in the head' ($r3.Rc -eq 0 -and $r3.J[0].tools -ceq 'hayabusa=8' -and $r1.J[0].tools -ceq '' -and -not ($r3.J | ConvertTo-Json -Compress).Contains('yara')) "$($r3.J[0].tools)"
Check 'scan: the end counts the finding lines' ($r3.J[-1].f -eq @($r3.J | Where-Object { $_.t -eq 'f' }).Count -and $r3.J[-1].f -ge 3)
$realSignin = ${function:Invoke-ScSignin}; function Invoke-ScSignin { throw "SECRET-ERROR`nx" }
$r = Scan @{ level = '1' }; ${function:Invoke-ScSignin} = $realSignin
Check 'scan: a part that fails is named, and the report is printed all the same' ($r.Rc -eq 0 -and @($r.J | Where-Object { $_.a -eq 'signin' })[0].r -ceq 'failed' -and $r.J[-1].t -eq 'end' -and -not ($script:OutT -join '').Contains('SECRET'))
function Invoke-ScSignin { $script:Sc.End = [DateTime]::UtcNow }
$r = Scan @{ level = '3' }; ${function:Invoke-ScSignin} = $realSignin
Check 'scan: out of time, the later parts are skipped timeout and the report is printed' (@($r.J | Where-Object { $_.t -eq 'cover' -and $_.s -eq 'skipped' -and $_.r -eq 'timeout' }).Count -eq 4 -and $r.J[-1].t -eq 'end')
# Stopped in the middle: the draft says what was found until then, and names every other area.
$script:Mid = ''; $realPersist = ${function:Invoke-ScPersist}; $dr = Join-Path (Join-Path $scWork 'run') $ScDraftN
function Invoke-ScSignin { Add-ScFind 'signin.log_cleared' 'Security' 1 }
function Invoke-ScPersist { Add-ScFind 'persist.image_hijack' 'early.exe'; Save-ScDraft 'persist'; $script:Mid = [IO.File]::ReadAllText($dr); Add-ScFind 'persist.image_hijack' 'late.exe' }
$r = Scan @{ level = '3' }; ${function:Invoke-ScSignin} = $realSignin; ${function:Invoke-ScPersist} = $realPersist
$mj = @($script:Mid.TrimEnd("`n").Split("`n") | ForEach-Object { $_.Substring(24) | ConvertFrom-Json }); $cv = @($mj | Where-Object { $_.t -eq 'cover' } | ForEach-Object { ('{0} {1} {2}' -f $_.a, $_.s, $_.r).Trim() }) -join ';'
Check 'scan: the report kept on the way is whole: head, findings so far, every area of the level, end' ($mj[0].t -eq 'head' -and $mj[-1].t -eq 'end' -and $mj[-1].f -eq @($mj | Where-Object { $_.t -eq 'f' }).Count -and @($mj | Where-Object { $_.sub -ceq 'early.exe' -or $_.id -ceq 'signin.log_cleared' }).Count -eq 2 -and $cv -clike 'signin*;persist partial timeout;config skipped timeout;malware skipped timeout;events skipped not_allowed') $cv
$realHaya = ${function:Invoke-ScHayabusa}; function Invoke-ScHayabusa { Add-ScFind 'evt.rule' 'Early' 1 $null 'high'; Add-ScGap 'events' 'log_short'; Save-ScDraft 'events'; $script:Mid = [IO.File]::ReadAllText($dr) }
$null = Scan @{ level = '3' }; ${function:Invoke-ScHayabusa} = $realHaya
$mj = @($script:Mid.TrimEnd("`n").Split("`n") | ForEach-Object { $_.Substring(24) | ConvertFrom-Json }); $cv = @($mj | Where-Object { $_.t -eq 'cover' } | ForEach-Object { '{0} {1} {2}' -f $_.a, $_.s, $_.r }) -join ';'
Check 'scan: stopped during the event rules, the kept report names all other areas, and timeout wins over log_short' ($cv -ceq 'signin skipped timeout;account skipped timeout;persist skipped timeout;config skipped timeout;malware skipped timeout;events partial timeout' -and $mj[-1].f -eq 1) $cv
# Level 3: the event rules run first, and leave time for the others.
$script:Order = @(); $svF = @{}; foreach ($n in 'Signin', 'Account', 'Persist', 'Config', 'Malware', 'Hayabusa') { $svF[$n] = (Get-Item "function:Invoke-Sc$n").ScriptBlock; Set-Item "function:Invoke-Sc$n" ([scriptblock]::Create("`$script:Order += '$n ' + (Get-ScLeft 100000)")) }
$rf = Scan @{ level = '3' }; $o1 = $script:Order; $script:Order = @(); $rs = Scan @{ level = '3' } '1500'; $o2 = $script:Order; $script:Order = @(); $rt = Scan @{ level = '3' } '600'; $o3 = $script:Order
foreach ($n in $svF.Keys) { Set-Item "function:Invoke-Sc$n" $svF[$n] }
$sec = { param($o, $i) [int]($o[$i] -split ' ')[1] }
Check 'scan: level 3 runs the event rules first; the report keeps its order' ((@($o1 | ForEach-Object { ($_ -split ' ')[0] }) -join ',') -ceq 'Hayabusa,Signin,Account,Persist,Config,Malware' -and (Areas $rf) -ceq 'signin,account,persist,config,malware,events' -and $rf.J[-1].t -eq 'end') "$o1 $(Areas $rf)"
Check 'scan: with a shorter limit the event rules take half of what the level 1 parts leave, and nothing when nothing is left' ((& $sec $o1 0) -in 1497..1500 -and (& $sec $o2 0) -in 300..308 -and ($o3 -join ',').StartsWith('Signin') -and @($rt.J | Where-Object { $_.a -eq 'events' })[0].r -ceq 'timeout') "$o1 / $o2 / $o3"
Check 'scan: keeping it changes nothing in the real report' (@($r.J | Where-Object { $_.a -eq 'persist' })[0].s -ceq 'ok' -and @($r.J | Where-Object { $_.t -eq 'head' }).Count -eq 1)
# The process ends at once although a step it gave up still hangs: with the runner's own last lines.
$src = [IO.File]::ReadAllText($twRunnerPath); $ef = Join-Path $scWork 'ends.ps1'
[IO.File]::WriteAllText($ef, 'function Invoke-Main { $r = Invoke-RhTimed "x" 1 "[Threading.Thread]::Sleep(40000)"; [Console]::Out.WriteLine($r.Err); return 7 }' + "`n" + [regex]::Match($src, '(?s)\nfunction Invoke-RhTimed\(.*?\n\}\n').Value + $src.Substring($src.LastIndexOf('if ($MyInvocation.InvocationName')))
$t0 = Get-Date; $o = & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -File $ef; $rc = $LASTEXITCODE; $took = ((Get-Date) - $t0).TotalSeconds
Check 'hanging step: the process still ends at once, with its output and exit code' ($rc -eq 7 -and $o -ceq 'timeout' -and $took -lt 20) "$rc $o $took"
$one = $ScBudget.signin + $ScBudget.account + $ScBudget.persist + $ScBudget.config
Check 'scan: the time of the parts fits in the limit of each level' ($one -le 855 -and ($one + $ScBudget.quick) -le 3555 -and ($one + $ScBudget.full + $ScBudget.events) -le 10755)

# ---- as it was ----
$ScTable = $savedTable
foreach ($n in $savedEnv.Keys) { [Environment]::SetEnvironmentVariable($n, $savedEnv[$n]) }

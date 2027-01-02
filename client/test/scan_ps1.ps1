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
$bad = @($flat | Where-Object { $a = $_[2]; $a.Url -cnotmatch '^https://github\.com/(VirusTotal/yara-x|YARAHQ/yara-forge|Yamato-Security/hayabusa)/releases/download/' -or $a.Sha -cnotmatch '^[0-9a-f]{64}\z' -or $a.Size -lt 1000000 -or
        @($a.Files | Where-Object { $_.Count -ne 4 -or $_[3] -cnotmatch '^[0-9a-f]{64}\z' -or $_[1] -match '[\\/]' }).Count -gt 0 })
Check 'scan tools: every download is pinned (publisher on HTTPS, size, SHA-256, each file inside), for x64 and arm64' ($flat.Count -eq 6 -and $bad.Count -eq 0 -and $ScTable.Count -eq 2) "n=$($flat.Count) bad=$($bad.Count)"

# ---- report lines ----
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
foreach ($i in 1..70) { Add-ScFind 'malware.yara' "y$i" }
Add-ScFind 'malware.detected' 'defender|X|active' 1 $now
Add-ScFind 'signin.log_cleared' 'Security' 1 $now
$j = @(Get-ScReport 'run_scanrep2' | ForEach-Object { $_.Substring(24) | ConvertFrom-Json }); $fs = @($j | Where-Object { $_.t -eq 'f' })
Check 'scan report: at most 200 findings, 60 of a check, the worst first, capped said' ($fs.Count -eq 200 -and $j[-1].capped -eq $true -and $j[-1].f -eq 200 -and @($fs | Where-Object { $_.id -eq 'malware.yara' }).Count -eq 60 -and $fs[0].id -like 'malware.*' -and @($fs | Where-Object { $_.id -eq 'signin.log_cleared' }).Count -eq 1 -and @($fs | Where-Object { $_.id -eq 'evt.rule' })[0].sub -ceq 'the critical one') "n=$($fs.Count)"
Reset-Sc '3' @() 600; foreach ($i in 1..50) { Add-ScFind 'evt.rule' "r$i" 1 $now 'low' }
Check 'scan report: at most 40 event rules' (@(@($rep = Get-ScReport 'run_x'; $rep) | Where-Object { $_.Contains('"evt.rule"') }).Count -eq 40 -and $script:Sc.Capped)

# ---- stubs: the registry, files, cmdlets ----
$script:Reg = @{}
function Get-ScRegValues([string]$Path) { foreach ($k in $script:Reg.Keys) { if ($k -ieq $Path) { return $script:Reg[$k] } }; return $null }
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
function Get-ScFile([string]$Path) { if ($script:Exist -contains $Path) { return [pscustomobject]@{ FullName = $Path; Length = 10 } }; return & $realScFile $Path }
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
function Cover([string]$Area) { $c = $script:Sc.Cover[$Area]; return ('{0} {1}' -f $c.S, $c.R).Trim() }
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
Reset-Seen; $sv = $ScSeenMax; $ScSeenMax = 3; Part 'account' { Invoke-ScAccount }; $ScSeenMax = $sv
Check 'baseline: a full list -> partial too_many' ((Cover 'account') -ceq 'partial too_many' -and [IO.File]::ReadAllLines($ScSeenF).Count -eq 3) (Cover 'account')

# ---- what starts by itself ----
$wl = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; $run = 'Software\Microsoft\Windows\CurrentVersion\Run'
$script:Reg = @{ $wl = [ordered]@{ Shell = 'explorer.exe'; Userinit = 'C:\Windows\system32\userinit.exe,' }; "HKU\$($ada.Sid)\Software" = @{}
    "HKLM\$run" = [ordered]@{ Good = '"C:\Program Files\Good App\good.exe" /min' } }
$svc = @([pscustomobject]@{ Name = 'Spooler'; PathName = 'C:\Windows\System32\spoolsv.exe'; StartMode = 'Auto' }, [pscustomobject]@{ Name = 'CDPUserSvc_3fa21'; PathName = 'C:\Windows\system32\svchost.exe -k X'; StartMode = 'Auto' })
$tsk = @([pscustomobject]@{ TaskPath = '\'; TaskName = 'Backup'; Actions = @([pscustomobject]@{ Execute = 'C:\Program Files\B\b.exe'; Arguments = '/q' }) })
$script:QAns['services'] = Ok $svc; $script:QAns['tasks'] = Ok $tsk; $script:QAns['wmi'] = Ok @()
$keyA = 'AAAA' + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes('k' * 48))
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
$null = ScFile (Join-Path $ada.Dir "$sshDir/$keyFile") "# SECRET-COMMENT`nfrom=`"1.2.3.4`" ssh-ed25519 $keyA SECRET-COMMENT`nnot a key SECRET-LINE`n"
$null = ScFile (Join-Path $env:ProgramData "ssh/administrators_$keyFile") "ssh-rsa $keyA x`n"
$startup = Join-Path $ada.Dir 'AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/run me.vbs'
$null = ScFile $startup 'SECRET-CONTENT'
$null = ScFile (Join-Path $ada.Dir "AppData/Local/Google/Chrome/User Data/Default/Extensions/$('abcdefgh' * 4)/1.0/manifest.json") '{}'
$null = ScFile (Join-Path $ada.Dir 'AppData/Roaming/Mozilla/Firefox/Profiles/x.default/extensions/evil@example.xpi') 'x'
$script:Exist = @('C:\Windows\Temp\e.exe', 'C:\Program Files\Good App\good.exe'); $script:Sigs = @{ 'C:\Windows\Temp\e.exe' = 'NotSigned' }; $script:SigAsked = @()
Part 'persist' { Invoke-ScPersist }; $all = (Get-ScReport 'run_x') -join "`n"
$st = Sorted 'persist.new_startup'
Check 'startup: new Run values and a new file in a Startup folder' ((Finds 'persist.new_startup').Count -eq 4 -and $st.Contains('ada Run: Upd"ater') -and $st.Contains('run me.vbs')) $st
Check 'startup: a new task and service; this client''s own task and the numbers of per-user services are not new' ((Sorted 'persist.new_task') -ceq '\Microsoft\Evil' -and (Sorted 'persist.new_service') -ceq 'EvilSvc') "$(Sorted 'persist.new_task') $(Sorted 'persist.new_service')"
$kf = 'SHA256:' + [Convert]::ToBase64String([System.Security.Cryptography.SHA256]::Create().ComputeHash([Convert]::FromBase64String($keyA))).TrimEnd('=')
Check 'startup: new SSH keys by fingerprint, the administrators'' file too' ((Sorted 'persist.new_ssh_key') -ceq "ada: ssh-ed25519 $kf;administrators: ssh-rsa $kf") (Sorted 'persist.new_ssh_key')
Check 'startup: a new root certificate by its name; one that cannot be read by its thumbprint' ((Sorted 'persist.new_root_cert') -ceq 'certificate CD34;Evil Root') (Sorted 'persist.new_root_cert')
Check 'startup: new browser extensions' ((Sorted 'persist.new_extension') -ceq ('Chrome: ' + 'abcdefgh' * 4 + ';Firefox: evil@example')) (Sorted 'persist.new_extension')
$tp = Sorted 'persist.temp_path'
Check 'startup: programs in temporary or shared folders, also as an argument' ($tp.Contains('C:\Users\Public\go.ps1') -and $tp.Contains('C:\Windows\Temp\e.exe') -and -not $tp.Contains('good.exe')) $tp
Check 'startup: unsigned programs; a network path is never touched' (((Finds 'persist.unsigned_startup') -ccontains 'C:\Windows\Temp\e.exe') -and $script:SigAsked -contains 'C:\Program Files\Good App\good.exe' -and -not (($script:SigAsked -join ';') -match 'evil\.example')) ($script:SigAsked -join ';')
Check 'startup: WMI consumer, debugger and changed Winlogon value' ((Sorted 'persist.wmi_consumer') -ceq 'Updater' -and (Sorted 'persist.image_hijack') -ceq 'sethc.exe;Winlogon Shell') (Sorted 'persist.image_hijack')
Check 'startup: no command line, file content or key comment is reported' (-not $all.Contains('SECRET')) $all
# A person's folder that is a link is not followed (it could lead to another computer).
$away = Join-Path $scWork 'away'; $null = ScFile (Join-Path $away $keyFile) "ssh-rsa $keyA x`n"
$null = New-Item -ItemType SymbolicLink -Path (Join-Path $scWork 'linked') -Target $away
Check 'startup: nothing is read through a link, also one higher up in the path' (@(Get-ScSshKeys (Join-Path $away $keyFile)).Count -eq 1 -and @(Get-ScSshKeys (Join-Path $scWork "linked/$keyFile")).Count -eq 0 -and @(Get-ScDirItems (Join-Path $scWork 'linked')).Count -eq 0)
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
$sep = [string][IO.Path]::DirectorySeparatorChar; $tl = 'file:_' + $ScTools + $sep; $in = $tl + 'yara-1' + $sep + 'rules.yar'
$hadTools = Test-Path -LiteralPath $ScTools; [void][IO.Directory]::CreateDirectory($ScTools)
$realTrust = ${function:Test-RhTrustedPath}; $script:OwnTrust = $true; $script:OwnAsked = @()
function Test-RhTrustedPath([string[]]$Paths) { $script:OwnAsked += $Paths; return $script:OwnTrust }
Check 'own tools: every resource a file inside the folder -> own, and the folder is checked at that moment' ((Test-RhOwnFiles @($in, ($tl + 'yr.exe')) $ScTools) -and $script:OwnAsked -ccontains $ScTools)
Check 'own tools: another case is the same path' (Test-RhOwnFiles @('file:_' + $in.Substring(6).ToUpperInvariant()) $ScTools)
Check 'own tools: one file elsewhere among them -> reported' (-not (Test-RhOwnFiles @($in, 'file:_C:\x.exe') $ScTools))
$bad = @($null, @(), @(''), @($in, ''), @('file:_'), @($in.Substring(6)), @(42), @('process:_pid:12,ProcessStart:1'), @('regkey:_HKLM\x'), @('containerfile:_' + $in.Substring(6)), @($in + '->inner'), @($in + ':stream'), @($tl + "a`nb"), @('file:_rules.yar'))
$n = 0; foreach ($b in $bad) { if (Test-RhOwnFiles $b $ScTools) { $n++ } }
Check 'own tools: an empty list, or anything that is not a plain full file path -> reported' ($n -eq 0) "accepted=$n of $($bad.Count)"
$bad = @(($tl + '..' + $sep + 'x.exe'), ($tl + 'a\..\..\x.exe'), ($tl + '..'), ('file:_' + $ScTools + '-evil' + $sep + 'x.exe'), ('file:_' + $ScTools + 'x'), ('file:_' + $ScTools), $tl)
$n = 0; foreach ($b in $bad) { if (Test-RhOwnFiles @($b) $ScTools) { $n++ } }
Check 'own tools: "..", a folder whose name only starts the same, and the folder itself -> reported' ($n -eq 0) "accepted=$n of $($bad.Count)"
$script:OwnTrust = $false; $a = Test-RhOwnFiles @($in) $ScTools; $script:OwnTrust = $true
$b = Test-RhOwnFiles @('file:_' + $ScTools + '-none' + $sep + 'x') ($ScTools + '-none')
Check 'own tools: a folder others can change, or one that is not there -> reported' (-not $a -and -not $b)
# Through both tasks, with the real Get-RhPosture.
$script:QAns['defender'] = Ok ([pscustomobject]@{ AMRunningMode = 'Normal'; AntivirusEnabled = $true; AMServiceEnabled = $true })
$realQ = ${function:Invoke-RhTimed}
function Invoke-RhTimed([string]$Name, [int]$Seconds, [string]$Command) {
    if ($Command -like 'Get-MpThreatDetection*') { return Ok @($script:Det) }
    if ($Command -like 'Get-MpThreat *') { return Ok @($script:Thr) }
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
Check 'own tools: both tasks print the number once, without a name or path' ($c -ceq '1,1' -and ($r.PO + $r.SO) -notmatch 'Own:Rules|rules\.yar|yara-1') "$c $($r.PO)"
$script:Thr = @(, (Th 1 'Same:Name' $false)); $script:Det = @((D 1 @($in) 3 0), (D 1 @('file:_C:\x.exe') 103 5))
$r = Both
Check 'own tools: a newer own detection does not hide the failed removal of the same threat elsewhere' ($r.P -ceq 'Same:Name failed 1' -and $r.S -ceq 'defender|Same:Name|failed') "$($r.P) / $($r.S)"
$script:Thr = @(, (Th 1 'Own:Rules' $true @($in, 'file:_C:\y.exe'))); $script:Det = @(, (D 1 @($in)))
$r = Both
Check 'own tools: a threat that itself names a file elsewhere is reported' ($r.P -ceq 'Own:Rules active 1' -and $r.S -ceq 'defender|Own:Rules|active') "$($r.P) / $($r.S)"
$script:Thr = @(, (Th 1 'Own:Rules' $true)); $script:Det = @(, (D 1 @($in))); $script:OwnTrust = $false
$r = Both; $script:OwnTrust = $true
Check 'own tools: with a folder others can change both tasks report it, and print no such line' ($r.P -ceq 'Own:Rules active 1' -and $r.S -ceq 'defender|Own:Rules|active' -and -not ($r.PO + $r.SO).Contains($line)) "$($r.P) / $($r.S)"
$script:Det = @(); $r = Both
Check 'own tools: a threat without any detection is reported as before' ($r.P -ceq 'Own:Rules active 1' -and $r.S -ceq 'defender|Own:Rules|active') "$($r.P) / $($r.S)"
${function:Invoke-RhTimed} = $realQ; ${function:Test-RhTrustedPath} = $realTrust
if (-not $hadTools) { [IO.Directory]::Delete($ScTools) }

# ---- the approved tools: download, check, unpack, run ----
$shYr = @'
#!/bin/sh
for a; do last=$a; done
/usr/bin/env >"$TEMP/yr.env"; echo "$@" >"$TEMP/yr.args"; /bin/cp "$last" "$TEMP/yr.list"
case $(/bin/cat "$TEMP/mode" 2>/dev/null) in
  hang) /bin/sleep 120 & wait ;;
  fail) exit 1 ;;
  flood) exec /usr/bin/yes '{"path":"x","rules":[]}                                                                                                    ' ;;
esac
echo 'SECRET-RAW warning: text'
printf '%s\n' '{"path":"C:\\Users\\ada\\ev\"il\u202e\nRH-SCAN-V1 x.exe","rules":[{"identifier":"Mal_Rule_1"},{"identifier":"bad name; SECRET"}]}'
echo '{broken'
printf '%s' '{"path":"C:\\last.exe","rules":[{"identifier":"Last_Rule"}]}'
'@
$shHb = @'
#!/bin/sh
o=; p=; for a; do [ "$p" = --output ] && o=$a; p=$a; done
echo "$@" >"$TEMP/hb.args"; echo SECRET-RAW
m=$(/bin/cat "$TEMP/mode" 2>/dev/null)
case $m in nofile) exit 0 ;; fail) exit 1 ;; esac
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
$zi = New-Zip (Join-Path $zd 'yr') @(@('../../evil.ps1', 'evil'), @('yr.exe', $shYr)); $zr = New-Zip (Join-Path $zd 'rules') @(, @('packages/core/r.yar', 'rule x {}')); $zh = New-Zip (Join-Path $zd 'hb') @(@('hb.exe', $shHb), @('..\..\evil.ps1', 'evil'))
$savedTable = $ScTable
$ScTable = @{ yara = @{ Version = '9+1'; Exe = 'yr.exe'; Arch = @{ x64 = @(@{ Url = 'https://t/yr'; Size = $zi.Size; Sha = $zi.Sha; Files = @(, (Pin 'yr.exe' 'yr.exe' $shYr)) }, @{ Url = 'https://t/rules'; Size = $zr.Size; Sha = $zr.Sha; Files = @(, (Pin 'packages/core/r.yar' 'rules.yar' 'rule x {}')) }) } }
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
$roots = Join-Path $scWork 'look'; $null = ScFile (Join-Path $roots 'a/one.exe') 'x'; $null = ScFile (Join-Path $roots 'a/two.txt') 'x'; $null = ScFile (Join-Path $roots 'three.ps1') 'x'; $null = ScFile (Join-Path $roots 'empty.exe') ''
$null = New-Item -ItemType SymbolicLink -Path (Join-Path $roots 'loop') -Target $roots
function Get-ScYaraRoots { return @($roots, $Dir) }
function Yar([string[]]$Allowed = @('yara'), [int]$Secs = 600) { Reset-Sc '3' $Allowed 6000; $script:OutT.Clear(); $script:Dl = @(); Invoke-ScPart 'yara' $Secs { Invoke-ScYara } }
Mode ''; Yar @()
Check 'tools: one that Settings does not allow is not downloaded -> skipped not_allowed' ((Cover 'yara') -ceq 'skipped not_allowed' -and $script:Dl.Count -eq 0)
$script:Arch = ''; Yar; $c1 = Cover 'yara'; $script:Arch = 'x64'; $script:Free = 1MB; Yar; $c2 = Cover 'yara'; $script:Free = 50GB; $script:DlMode = 'fail'; Yar; $c3 = Cover 'yara'
Check 'tools: another processor, no space, no download' ("$c1;$c2;$c3" -ceq 'skipped unsupported_arch;skipped no_space;skipped download_failed') "$c1;$c2;$c3"
$script:DlMode = 'flip'; Yar; $c1 = Cover 'yara'; $left = @(Get-ChildItem -LiteralPath $ScTools).Count
Check 'tools: a download with another hash is deleted and never unpacked or run -> verify_failed' ($c1 -ceq 'skipped verify_failed' -and $left -eq 0 -and -not (Test-Path -LiteralPath (Join-Path $env:TEMP 'yr.args'))) "$c1 $left"
$script:DlMode = 'gone'; Yar; $c1 = Cover 'yara'; $script:DlMode = ''
$src = [IO.File]::ReadAllText($twRunnerPath)
Check 'tools: a file the antivirus took away -> failed, and no exclusion is ever added' ($c1 -ceq 'skipped failed' -and -not $src.Contains('Add-MpPreference') -and -not $src.Contains('Set-MpPreference')) $c1
[void][IO.Directory]::CreateDirectory((Join-Path $ScTools 'yara-0.1')); Yar
$ls = Read-Text (Join-Path $env:TEMP 'yr.list'); $envs = Read-Text (Join-Path $env:TEMP 'yr.env')
Check 'YARA: matches by rule and path; odd names refused, raw output never printed' ((Cover 'yara') -ceq 'ok' -and ((Finds 'malware.yara') -join '|') -ceq 'Mal_Rule_1 in C:\Users\ada\ev"il????RH-SCAN-V1 x.exe|Last_Rule in C:\last.exe' -and -not (($script:OutT -join '') + ((Get-ScReport 'run_x') -join '')).Contains('SECRET')) "$(Cover 'yara') $((Finds 'malware.yara') -join '|')"
Check 'YARA: only files that can carry code; no links followed, this client''s folder left out' ($script:Sc.Files -eq 2 -and $ls.Contains('one.exe') -and $ls.Contains('three.ps1') -and -not $ls.Contains('two.txt') -and -not $ls.Contains('loop') -and -not $ls.Contains('remotehound')) $ls
Check 'tools: a private temporary folder is all the environment; no variable of this process' ($envs -cmatch '(?m)^USERPROFILE=.*tmp$' -and $envs -cmatch '(?m)^HOME=.*tmp$' -and $envs -cnotmatch '(?m)^(USER|LOGNAME|SSH_AUTH_SOCK|ProgramData)=') ($envs -replace '=.*', '')
Check 'tools: nothing leaves the zip but the named files; the older version is removed once this one works' (@(Get-ChildItem -LiteralPath $twWork -Recurse -Force | Where-Object { $_.Name -like '*evil.ps1*' }).Count -eq 0 -and -not (Test-Path -LiteralPath (Join-Path $ScTools 'yara-0.1')) -and ((Get-ScReport 'run_x')[0]).Contains('"tools":"yara=9+1"'))
Yar; $n1 = $script:Dl.Count; $exe = Join-Path $ScTools 'yara-9+1/yr.exe'; [IO.File]::AppendAllText($exe, '#'); Yar; $n2 = $script:Dl.Count
Check 'tools: used again without a download; changed on the disk -> downloaded again' ($n1 -eq 0 -and $n2 -eq 2 -and (Cover 'yara') -ceq 'ok') "$n1 $n2"
$null = ScFile (Join-Path $ScTools 'yara-9+1/version.dll') 'x'
Check 'tools: an extra file beside the program is refused' (-not (& $realScReady (Join-Path $ScTools 'yara-9+1') @($ScTable.yara.Arch.x64)))
$tl = @{ Folder = (Join-Path $ScTools 'yara-9+1'); Exe = $exe; Archives = @($ScTable.yara.Arch.x64) }; $r = Invoke-ScTool $tl @('x') 5 { }
Check 'tools: the check is made again right before a start' ($r.Err -ceq 'verify_failed' -and -not $r.Ran)
Yar; Mode 'hang'; $t0 = Get-Date; Yar @('yara') 42; $took = ((Get-Date) - $t0).TotalSeconds
Check 'YARA: past its time it is stopped -> partial timeout' ((Cover 'yara') -ceq 'partial timeout' -and $took -lt 50) "$(Cover 'yara') $took"
Mode 'fail'; Yar; $c1 = Cover 'yara'; Mode 'flood'; Yar; $c2 = Cover 'yara'; Mode ''
Check 'YARA: a failing tool and one that writes without end -> partial' ($c1 -ceq 'partial failed' -and $c2 -ceq 'partial too_many') "$c1;$c2"
$sv = $ScFileMax; $ScFileMax = 1; Yar; $ScFileMax = $sv
Check 'YARA: more files than the cap -> partial too_many' ((Cover 'yara') -ceq 'partial too_many' -and $script:Sc.Files -eq 1) (Cover 'yara')
function Hb { Reset-Sc '3' @('hayabusa') 6000; $script:OutT.Clear(); Invoke-ScPart 'events' 600 { Invoke-ScHayabusa } }
Hb; $f1 = $script:Sc.Find['evt.rule Log Cleared high']; $all = ($script:OutT -join '') + ((Get-ScReport 'run_x') -join '')
Check 'event rules: title, level, count and newest time; nothing of the event itself' ((Cover 'events') -ceq 'ok' -and $f1.N -eq 2 -and $f1.Last -eq 1798628400 -and $script:Sc.Find['evt.rule Mimikatz critical'].N -eq 1 -and $script:Sc.Find['evt.rule Odd medium'].Last -eq 0 -and $script:Sc.Find.Count -eq 3 -and -not $all.Contains('SECRET') -and -not $all.Contains('Forged')) "$(Cover 'events') last=$($f1.Last) $all"
Mode 'nofile'; Hb; $c1 = Cover 'events'; Mode 'fail'; Hb; $c2 = Cover 'events'; Mode 'bad'; Hb; $c3 = Cover 'events'; Mode ''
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
Check 'scan: head first, an area line for each area of the level, end last, exit 0' ($r1.Rc -eq 0 -and $r1.J[0].t -eq 'head' -and $r1.J[0].v -eq 1 -and $r1.J[0].level -eq 1 -and $r1.J[0].window_days -eq 7 -and $r1.J[-1].t -eq 'end' -and $r1.Last.Contains('"t":"end"') -and (Areas $r1) -ceq 'signin,account,persist,config' -and (Areas $r2) -ceq 'signin,account,persist,config,malware' -and (Areas $r3) -ceq 'signin,account,persist,config,malware,yara,events') "$(Areas $r1) / $(Areas $r2) / $(Areas $r3)"
Check 'scan: the head names the tools used, the end the files scanned' ($r3.J[0].tools -ceq 'yara=9+1,hayabusa=8' -and $r3.J[-1].files -eq $script:Sc.Files -and $r3.J[-1].files -ge 2 -and $r1.J[0].tools -ceq '' -and $null -eq $r1.J[-1].files) "$($r3.J[0].tools) $($r3.J[-1].files)"
Check 'scan: the end counts the finding lines' ($r3.J[-1].f -eq @($r3.J | Where-Object { $_.t -eq 'f' }).Count -and $r3.J[-1].f -gt 3)
$realSignin = ${function:Invoke-ScSignin}; function Invoke-ScSignin { throw "SECRET-ERROR`nx" }
$r = Scan @{ level = '1' }; ${function:Invoke-ScSignin} = $realSignin
Check 'scan: a part that fails is named, and the report is printed all the same' ($r.Rc -eq 0 -and @($r.J | Where-Object { $_.a -eq 'signin' })[0].r -ceq 'failed' -and $r.J[-1].t -eq 'end' -and -not ($script:OutT -join '').Contains('SECRET'))
function Invoke-ScSignin { $script:Sc.End = [DateTime]::UtcNow }
$r = Scan @{ level = '3' }; ${function:Invoke-ScSignin} = $realSignin
Check 'scan: out of time, the later parts are skipped timeout and the report is printed' (@($r.J | Where-Object { $_.t -eq 'cover' -and $_.s -eq 'skipped' -and $_.r -eq 'timeout' }).Count -eq 6 -and $r.J[-1].t -eq 'end')
$one = $ScBudget.signin + $ScBudget.account + $ScBudget.persist + $ScBudget.config
Check 'scan: the time of the parts fits in the limit of each level' ($one -le 855 -and ($one + $ScBudget.quick) -le 3555 -and ($one + $ScBudget.full + $ScBudget.yara + $ScBudget.events) -le 10755)

# ---- as it was ----
$ScTable = $savedTable
foreach ($n in $savedEnv.Keys) { [Environment]::SetEnvironmentVariable($n, $savedEnv[$n]) }

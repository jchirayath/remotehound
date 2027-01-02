# Windows device tasks (protocol section 12.9): unit and state-machine tests for
# the runner remotehound-tasks.ps1 and the task parts of tunnel.ps1 and the
# bootstrap, all extracted from bootstrap.ps1. Runs under pwsh 7 on any OS
# (the code itself targets Windows PowerShell 5.1); Windows-only calls (WMI,
# ACLs, taskkill, shutdown.exe, Chocolatey, ssh.exe) are replaced by stubs.
# Prints "OK <name>" / "ERR <name> <detail>" / "SKIP <name>"; exit 1 on any ERR.
# Usage: pwsh -NoProfile -File tasks_ps1.ps1 <bootstrap.ps1> <empty work dir>
$ErrorActionPreference = 'Stop'
$twBootstrap = $args[0]
$twWork = $args[1]
$script:twFails = 0
function Check([string]$Name, [bool]$Cond, [string]$Detail = '') {
    if ($Cond) { [Console]::Out.WriteLine("OK $Name") }
    else { [Console]::Out.WriteLine("ERR $Name $Detail"); $script:twFails++ }
}

# ---- the embedded scripts ------------------------------------------------------------
$twTokens = $null; $twErrors = $null
$twAst = [System.Management.Automation.Language.Parser]::ParseFile($twBootstrap, [ref]$twTokens, [ref]$twErrors)
function Get-Embedded([string]$Name) {
    $a = $twAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq $Name }, $true)
    return $a[0].Right.Expression.Value
}
$twDir = Join-Path $twWork 'Remote Hound'          # a space, as in real paths
[void][IO.Directory]::CreateDirectory($twDir)
$twRunnerPath = Join-Path $twDir 'remotehound-tasks.ps1'
[IO.File]::WriteAllText($twRunnerPath, (Get-Embedded '$tasksPs1'))
[IO.File]::WriteAllText((Join-Path $twDir 'device.conf'), "RH_BASE_URL=https://rh.example.com`nRH_DEVICE_ID=dev_test01`nRH_SSH_HOST=rh.example.com`nRH_SSH_PORT=2222`nRH_CLIENT_VERSION=3`n")
[IO.File]::WriteAllText((Join-Path $twDir 'id_ed25519'), "not a real key`n")
[IO.File]::WriteAllText((Join-Path $twDir 'known_hosts'), "[rh.example.com]:2222 ssh-ed25519 AAAA`n")
[IO.File]::WriteAllText((Join-Path $twDir 'ssh_config'), '')
$env:WINDIR = Join-Path $twWork 'win'

# The task the runner starts, instead of "remotehound-tasks.ps1 _exec": sh, by mode.
$twStub = Join-Path $twWork 'stubtask.sh'
[IO.File]::WriteAllText($twStub, @'
#!/bin/sh
mode=$1; d=$2
case $mode in
  ok) echo "hello from the task"; exit 0 ;;
  fail) echo "something went wrong" >&2; exit 3 ;;
  big) i=0; while [ $i -lt 3000 ]; do printf '%01000d\n' "$i"; i=$((i + 1)); done; echo THE-END; exit 0 ;;
  hang) sleep 300 & echo $! >"$d/child.pid"; echo started; wait; exit 0 ;;
  restart) echo "+ shutdown.exe /r /t 60"; : >"$d/restarting"; exit 0 ;;
esac
exit 9
'@)

# ---- load the runner, then stub what only works on Windows -------------------------------
. $twRunnerPath
$script:IsAdminT = $true; $script:BootT = '1764400000'; $script:UsersT = @(); $script:StubMode = 'ok'
function Test-RhAdmin { return $script:IsAdminT }
function Get-BootId { return $script:BootT }
function Get-SignedInUsers { return , $script:UsersT }
function Invoke-Reconnect { Say 'test: would reconnect the tunnel' }
function Start-TaskProcess([string]$Id) {
    $rd = Join-Path $Runs $Id
    $p = New-RedirectedProcess '/bin/sh' ('{0} {1} {2}' -f (Quote $twStub), $script:StubMode, (Quote $rd)) (Join-Path $rd 'work')
    try { $p.StandardInput.Close() } catch { }
    return $p
}
$script:Ssh = $null
function Reset-Ssh { $script:Ssh = @{ Log = New-Object System.Collections.ArrayList; Payloads = @{}; Results = New-Object System.Collections.ArrayList; ResultRc = 0; ResultErr = '' } }
function Invoke-TaskSsh([string[]]$Command, [byte[]]$Stdin, [int]$MaxOut, $C) {
    [void]$script:Ssh.Log.Add(($Command -join ' '))
    if ($Command[0] -eq 'task-fetch') {
        $f = $script:Ssh.Payloads[$Command[2]]
        if ($null -eq $f) { return @{ Rc = 1; Out = ''; Err = "not-found`n"; TooBig = $false } }
        if ($f -is [int]) { return @{ Rc = $f; Out = ''; Err = "ssh: connect to host rh.example.com port 2222: Connection refused`n"; TooBig = $false } }
        return @{ Rc = 0; Out = $f; Err = ''; TooBig = ($f.Length -gt $MaxOut) }
    }
    $text = ''; if ($Stdin) { $text = [Text.Encoding]::UTF8.GetString($Stdin) }
    if ($script:Ssh.ResultRc -ne 0) { return @{ Rc = $script:Ssh.ResultRc; Out = ''; Err = $script:Ssh.ResultErr; TooBig = $false } }
    [void]$script:Ssh.Results.Add(@{ Id = $Command[2]; Status = $Command[3]; Exit = $Command[4]; Output = $text; Bytes = $(if ($Stdin) { $Stdin.Length } else { 0 }) })
    return @{ Rc = 0; Out = "ok`n"; Err = ''; TooBig = $false }
}
function Reset-Tasks([string]$Level = 'catalog', [string]$Paused = '0') {
    if (Test-Path -LiteralPath $T) { Remove-Item -LiteralPath $T -Recurse -Force }
    if ($Level) { [IO.File]::WriteAllText($TConf, "RH_TASKS=$Level`nRH_TASKS_PAUSED=$Paused`n") } else { Remove-Item -LiteralPath $TConf -Force -ErrorAction SilentlyContinue }
    Reset-Ssh
    $script:StubMode = 'ok'; $script:UsersT = @(); $script:IsAdminT = $true; $script:BootT = '1764400000'
}
function New-Payload([string]$Id, [string]$Task, $Params, [long]$In = 3600, [string]$RunId = '', [string]$Secret = '') {
    if (-not $RunId) { $RunId = $Id }
    $dl = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + $In
    return ConvertTo-Json -Compress -Depth 4 -InputObject ([ordered]@{ run_id = $RunId; task = $Task; params = $Params; deadline_unix = $dl
            deadline = [DateTimeOffset]::FromUnixTimeSeconds($dl).UtcDateTime.ToString('s') + 'Z'; timeout_seconds = 600; secret_b64 = $Secret; script_b64 = 'ZWNobyBoaQ=='; script_sha256 = '' })
}
function Get-Result([string]$Id) { return , @($script:Ssh.Results | Where-Object { $_.Id -eq $Id }) }
function Run-State([string]$Id) { return Get-RunState (Join-Path $Runs $Id) }
function Fetched([string]$Id) { return @($script:Ssh.Log | Where-Object { $_ -eq "task-fetch v1 $Id" }).Count }
function Read-Out([string]$Id) { return Read-Text (Join-Path (Join-Path $Runs $Id) 'output.log') }

# ---- parameters: the runner's own schema (12.8 set rules, 12.6 restart) ----------------------
function Params([string]$Task, $H) { $o = [ordered]@{}; foreach ($k in $H.Keys) { $o[$k] = $H[$k] }; return Test-TaskParams $Task $o }
$cases = @(
    @('software.install', @{ bundles = 'admin-tools' }, ''),
    @('software.install', @{ packages = 'git,7zip,iperf3' }, ''),
    @('software.install', @{ bundles = 'admin-tools,network-tools'; packages = 'nmap' }, ''),
    @('software.install', @{ bundles = ''; packages = 'git' }, ''),
    @('software.install', @{}, 'at least one'),
    @('software.install', @{ bundles = ''; packages = '' }, 'at least one'),
    @('software.install', @{ packages = 'git,git' }, 'twice'),
    @('software.install', @{ packages = 'Git' }, 'comma-separated'),
    @('software.install', @{ packages = 'git, nmap' }, 'comma-separated'),
    @('software.install', @{ packages = 'git;calc' }, 'comma-separated'),
    @('software.install', @{ packages = 'git,' }, 'comma-separated'),
    @('software.install', @{ packages = 'emacs' }, "unknown package 'emacs'"),
    @('software.install', @{ bundles = 'office' }, "unknown bundle 'office'"),
    @('software.install', @{ bundles = 'git' }, "unknown bundle 'git'"),
    @('software.install', @{ packages = 'admin-tools' }, "unknown package 'admin-tools'"),
    @('software.install', @{ packages = (@('git') * 65 -join ',') }, 'comma-separated'),
    @('software.install', @{ packages = (@('git') * 64 -join ',') }, 'twice'),
    @('software.install', @{ packages = 'whatsapp' }, ''),
    @('software.install', @{ packages = (@($ChocoMap.Keys | Sort-Object) -join ',') }, ''),
    @('software.install', @{ packages = 'git'; version = '1' }, "unknown parameter 'version'"),
    @('software.install', @{ packages = 5 }, 'not a string'),
    @('software.install', @{ PACKAGES = 'git' }, 'not valid'),
    @('software.update', @{}, ''),
    @('software.update', @{ all = 'true' }, "unknown parameter 'all'"),
    @('system.restart', @{}, ''),
    @('system.restart', @{ delay_minutes = '60'; force = 'true' }, ''),
    @('system.restart', @{ delay_minutes = '0' }, 'from 1 to 60'),
    @('system.restart', @{ delay_minutes = '61' }, 'from 1 to 60'),
    @('system.restart', @{ delay_minutes = '1e3' }, 'from 1 to 60'),
    @('system.restart', @{ force = 'yes' }, 'true false'),
    @('system.restart', @{ force = 'True' }, 'true false'),
    @('logs.errors', @{}, ''),
    @('logs.errors', @{ hours = '1' }, ''),
    @('logs.errors', @{ hours = '168' }, ''),
    @('logs.errors', @{ hours = '0' }, 'from 1 to 168'),
    @('logs.errors', @{ hours = '169' }, 'from 1 to 168'),
    @('logs.errors', @{ hours = '24h' }, 'from 1 to 168'),
    @('logs.errors', @{ hours = '-1' }, 'from 1 to 168'),
    @('logs.errors', @{ hours = '1;calc' }, 'from 1 to 168'),
    @('logs.errors', @{ hours = 24 }, 'not a string'),
    @('logs.errors', @{ filter = 'x' }, "unknown parameter 'filter'")
)
$bad = @()
foreach ($c in $cases) {
    $r = Params $c[0] $c[1]
    if (($c[2] -eq '' -and $r.Err) -or ($c[2] -ne '' -and -not $r.Err.Contains($c[2]))) { $bad += ('{0} {1} -> {2}' -f $c[0], (ConvertTo-Json $c[1] -Compress), $r.Err) }
}
Check 'params: software.install / software.update / system.restart / logs.errors follow the schema and the 12.8 set rules' ($bad.Count -eq 0) ($bad -join ' | ')
$r = Params 'logs.errors' @{}
Check 'params: logs.errors defaults hours=24; 007 is normalised to 7' ($r.Ok['hours'] -eq '24' -and (Params 'logs.errors' @{ hours = '007' }).Ok['hours'] -eq '7')
Check 'catalog: logs.errors is in the Windows catalog (case-sensitive name)' ($TaskParams.ContainsKey('logs.errors') -and -not $TaskParams.ContainsKey('Logs.Errors'))
$r = Params 'system.restart' @{}
Check 'params: system.restart defaults delay_minutes=1 force=false' ($r.Ok['delay_minutes'] -eq '1' -and $r.Ok['force'] -eq 'false')
$r = Params 'system.restart' @{ delay_minutes = '007' }
Check 'params: delay_minutes is normalised (007 -> 7)' ($r.Ok['delay_minutes'] -eq '7')

# ---- the package map: every 12.8 ID mapped, choco IDs as researched -------------------------
$union = @(); foreach ($b in $Bundles.Keys) { $union += $Bundles[$b] }
$mapKeys = @($ChocoMap.Keys)
Check 'map: the allowlist is the bundles of 12.8 plus standalone whatsapp (41 IDs, every one mapped)' (($union.Count -eq 40) -and (@($union | Sort-Object -Unique).Count -eq 40) -and ($mapKeys.Count -eq 41) -and (@($union | Where-Object { $mapKeys -notcontains $_ }).Count -eq 0) -and ($mapKeys -contains 'whatsapp') -and ($union -notcontains 'whatsapp'))
Check 'map: whatsapp is not available through Chocolatey (package deprecated/rejected)' ($ChocoMap['whatsapp'] -eq '')
Check 'map: whatsapp is the only Store app; no Store app is also a Chocolatey one; IDs are plain' ((@($StoreMap.Keys) -join ' ') -ceq 'whatsapp' -and $StoreMap['whatsapp'].Id -cmatch '^[0-9A-Z]{12}$' -and $StoreMap['whatsapp'].Family -ceq '5319275A.WhatsAppDesktop_cv1g1gvanyjgm' -and @($StoreMap.Keys | Where-Object { $ChocoMap[$_] }).Count -eq 0)
Check 'map: admin-tools are the AVD build choco IDs' ((@($Bundles['admin-tools'] | ForEach-Object { $ChocoMap[$_] }) -join ' ') -ceq 'googlechrome putty sysinternals powershell-core vscode 7zip notepadplusplus winscp wireshark git')
Check 'map: Linux-only tools are not available on Windows' (@(@('iftop', 'nethogs', 'conntrack', 'ethtool', 'tcpdump', 'lsof', 'net-tools', 'iptraf-ng') | Where-Object { $ChocoMap[$_] }).Count -eq 0)
Check 'map: choco IDs are plain package IDs' (@($ChocoMap.Values | Where-Object { $_ -and $_ -cnotmatch '^[a-z0-9][a-z0-9.-]{0,63}$' }).Count -eq 0)
$s = Get-InstallSet ([ordered]@{ bundles = 'admin-tools'; packages = 'git,nmap,chrome' })
Check 'install set: bundle order, then packages, no repeats' (($s -join ' ') -ceq 'chrome putty sysinternals powershell vscode 7zip notepadplusplus winscp wireshark git nmap')
Check 'timeouts: software.install ceiling 3600 s, others 1800 s' ((Get-Ceiling 'software.install') -eq 3600 -and (Get-Ceiling 'software.update') -eq 1800 -and (Get-Ceiling 'system.restart') -eq 1800)
Check 'idempotent: software.install, software.update and logs.errors only' ((Test-Idempotent 'software.install') -and (Test-Idempotent 'software.update') -and (Test-Idempotent 'logs.errors') -and -not (Test-Idempotent 'system.restart'))
Check 'boot: two boot times within 120 s are one boot' ((Test-SameBoot '1764400000' '1764400001') -and -not (Test-SameBoot '1764400000' '1764403600') -and (Test-SameBoot '' ''))

# ---- the real task login (Invoke-TaskSsh) against a fake ssh ----------------------------------
$twFakeSsh = Join-Path $twWork 'fakessh.sh'
[IO.File]::WriteAllText($twFakeSsh, "#!/bin/sh`nprintf '%s\n' `"`$@`" >`"`$FAKE_SSH_DIR/args`"`ncat >`"`$FAKE_SSH_DIR/stdin`"`ncase `$FAKE_SSH_MODE in big) head -c 400000 /dev/zero | tr '\\0' x ;; nf) echo not-found >&2; exit 1 ;; *) echo ok ;; esac`n")
$env:FAKE_SSH_DIR = $twWork
& chmod 755 $twFakeSsh $twStub
function Find-Ssh { return $twFakeSsh }
$twConf = Read-DeviceConf
$savedSsh = ${function:Invoke-TaskSsh}
. ([scriptblock]::Create(($twAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$tasksPs1' }, $true)[0].Right.Expression.Value |
            ForEach-Object { [System.Management.Automation.Language.Parser]::ParseInput($_, [ref]$null, [ref]$null) }).FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-TaskSsh' }, $false)[0].Extent.Text))
$env:FAKE_SSH_MODE = 'ok'
$r = Invoke-TaskSsh @('task-result', 'v1', 'run_abc123', 'done', '0') ([Text.Encoding]::UTF8.GetBytes("line one`nline two`n")) 64 $twConf
$sargs = [IO.File]::ReadAllLines((Join-Path $twWork 'args'))
Check 'task login: user <device>+task, the pinned host key file, no -R, BatchMode' (($sargs -contains 'dev_test01+task@rh.example.com') -and ($sargs -contains 'StrictHostKeyChecking=yes') -and ($sargs -contains 'BatchMode=yes') -and ($sargs -notcontains '-R') -and (@($sargs | Where-Object { $_ -like 'UserKnownHostsFile=*known_hosts*' }).Count -eq 1)) ($sargs -join ' ')
Check 'task login: the command is task-result v1 <run> <status> <exit>, output on stdin' (((($sargs | Select-Object -Last 5) -join ' ') -ceq 'task-result v1 run_abc123 done 0') -and ([IO.File]::ReadAllText((Join-Path $twWork 'stdin')) -ceq "line one`nline two`n") -and $r.Out.Trim() -eq 'ok' -and $r.Rc -eq 0)
$env:FAKE_SSH_MODE = 'big'
$r = Invoke-TaskSsh @('task-fetch', 'v1', 'run_abc123') $null $MaxPayload $twConf
Check 'task login: a fetch answer over 307200 bytes is refused (TooBig), not kept' ($r.TooBig -and $r.Out.Length -le $MaxPayload)
$env:FAKE_SSH_MODE = 'nf'
$r = Invoke-TaskSsh @('task-fetch', 'v1', 'run_abc123') $null $MaxPayload $twConf
Check 'task login: not-found arrives on stderr with exit 1' ($r.Rc -eq 1 -and $r.Err -match 'not-found')
Set-Item -Path function:Invoke-TaskSsh -Value $savedSsh

# ---- state machine (protocol 12.5) with the stub task login --------------------------------------
Reset-Tasks 'off'
$script:Ssh.Payloads['run_off001'] = New-Payload 'run_off001' 'software.update' @{}
Invoke-CmdRun 'run_off001'
$res = Get-Result 'run_off001'
Check 'level off: refused without fetching, result sent' ((Fetched 'run_off001') -eq 0 -and $res.Count -eq 1 -and $res[0].Status -eq 'refused' -and $res[0].Exit -eq '-1' -and $res[0].Output -match 'level off')

Reset-Tasks 'catalog' '1'
$script:Ssh.Payloads['run_pau001'] = New-Payload 'run_pau001' 'software.update' @{}
Invoke-CmdRun 'run_pau001'
Check 'paused: refused without fetching' ((Fetched 'run_pau001') -eq 0 -and (Get-Result 'run_pau001')[0].Status -eq 'refused' -and (Read-Out 'run_pau001') -match 'paused')

Reset-Tasks 'custom'
Invoke-CmdRun 'run_cus001'
Check 'tasks.conf level custom reads as off on Windows' ((Get-Result 'run_cus001')[0].Status -eq 'refused' -and (Fetched 'run_cus001') -eq 0)

Reset-Tasks
$script:Ssh.Payloads['run_upd001'] = New-Payload 'run_upd001' 'software.update' @{} -Secret 'c2VjcmV0'
Invoke-CmdRun 'run_upd001'
$res = Get-Result 'run_upd001'
$pj = Read-Text (Join-Path (Join-Path $Runs 'run_upd001') 'payload.json')
Check 'catalog: software.update fetched, run, done 0, output delivered' ($res.Count -eq 1 -and $res[0].Status -eq 'done' -and $res[0].Exit -eq '0' -and $res[0].Output -match 'hello from the task') ($res | ConvertTo-Json -Compress)
Check 'payload.json on disk has secret_b64 and script_b64 blanked' ($pj -match '"secret_b64":""' -and $pj -match '"script_b64":""' -and $pj -notmatch 'c2VjcmV0' -and $pj -notmatch 'ZWNobyBoaQ')
Check 'outbox empty after delivery; state done' (@(Get-ChildItem -LiteralPath $Outbox -File).Count -eq 0 -and (Run-State 'run_upd001') -eq 'done')
# Module logging (event 4103) records what a cmdlet is given: ConvertFrom-Json must never see the secret or script.
$script:CfjSeen = New-Object System.Collections.ArrayList
function ConvertFrom-Json { param([Parameter(ValueFromPipeline = $true)]$InputObject) process { [void]$script:CfjSeen.Add([string]$InputObject); Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $InputObject } }
$script:Ssh.Payloads['run_upd002'] = New-Payload 'run_upd002' 'software.update' @{} -Secret 'c2VjcmV0'
Invoke-CmdRun 'run_upd002'
Remove-Item Function:\ConvertFrom-Json
$seen = $script:CfjSeen -join ' '
Check 'fetch: the payload text reaches ConvertFrom-Json with secret_b64 and script_b64 already blanked' ($seen -match 'run_upd002' -and $seen -notmatch 'c2VjcmV0' -and $seen -notmatch 'ZWNobyBoaQ' -and (Get-Result 'run_upd002')[0].Status -eq 'done') $seen
$script:Ssh.Payloads['run_lge001'] = New-Payload 'run_lge001' 'logs.errors' @{ hours = '6' }
Invoke-CmdRun 'run_lge001'
$res = Get-Result 'run_lge001'
Check 'catalog: logs.errors fetched, run, done 0; params.ok hours=6' ($res.Count -eq 1 -and $res[0].Status -eq 'done' -and (Read-Text (Join-Path (Join-Path $Runs 'run_lge001') 'params.ok')) -ceq 'hours=6') ($res | ConvertTo-Json -Compress)
$script:Ssh.Payloads['run_lge002'] = New-Payload 'run_lge002' 'logs.errors' @{ hours = '500' }
Invoke-CmdRun 'run_lge002'
$res = Get-Result 'run_lge002'
Check 'catalog: logs.errors with hours=500 refused before it runs' ($res.Count -eq 1 -and $res[0].Status -eq 'refused' -and $res[0].Output -match "parameter 'hours'") ($res | ConvertTo-Json -Compress)
Invoke-CmdRun 'run_upd001'
Check 'a run ID it already has is ignored (never fetched or run twice)' ((Fetched 'run_upd001') -eq 1 -and (Get-Result 'run_upd001').Count -eq 1)

$script:StubMode = 'fail'
$script:Ssh.Payloads['run_fai001'] = New-Payload 'run_fai001' 'software.update' @{}
Invoke-CmdRun 'run_fai001'
$res = Get-Result 'run_fai001'
Check 'a failing task: failed with its exit code, stderr in the output' ($res[0].Status -eq 'failed' -and $res[0].Exit -eq '3' -and $res[0].Output -match 'something went wrong')
$script:StubMode = 'ok'

foreach ($c in @(@('run_unk001', 'os.patch', 'unknown task'), @('run_unk002', 'power.set', 'unknown task'), @('run_unk003', 'system.inventory', 'unknown task'),
        @('run_cst001', 'script', 'needs task level custom'), @('run_cst002', 'client.update', 'needs task level custom'))) {
    $script:Ssh.Payloads[$c[0]] = New-Payload $c[0] $c[1] @{}
    Invoke-CmdRun $c[0]
    $res = Get-Result $c[0]
    Check ("{0}: refused ({1})" -f $c[1], $c[2]) ($res.Count -eq 1 -and $res[0].Status -eq 'refused' -and $res[0].Exit -eq '-1' -and $res[0].Output -match [regex]::Escape($c[2]) -and -not (Test-Path (Join-Path (Join-Path $Runs $c[0]) 'started'))) ($res | ConvertTo-Json -Compress)
}

# task names are case-sensitive, as in the protocol (a hashtable literal would ignore case)
$bad = @()
foreach ($c in @(@('run_case01', 'Software.Install', @{ packages = 'git' }), @('run_case02', 'SOFTWARE.UPDATE', @{}), @('run_case03', 'System.Restart', @{}), @('run_case04', 'Script', @{}))) {
    $script:Ssh.Payloads[$c[0]] = New-Payload $c[0] $c[1] $c[2]
    Invoke-CmdRun $c[0]
    $res = Get-Result $c[0]
    if (-not ($res.Count -eq 1 -and $res[0].Status -eq 'refused' -and $res[0].Output -match 'unknown task' -and -not (Test-Path (Join-Path (Join-Path $Runs $c[0]) 'started')))) { $bad += $c[1] }
}
Check 'task names match case-sensitively: Software.Install / SOFTWARE.UPDATE / System.Restart / Script are unknown tasks, refused, not run' ($bad.Count -eq 0 -and -not $TaskParams.ContainsKey('Software.Install') -and $TaskParams.ContainsKey('software.install')) ($bad -join ', ')

$script:Ssh.Payloads['run_oth001'] = New-Payload 'run_oth001' 'software.update' @{} -RunId 'run_oth999'
Invoke-CmdRun 'run_oth001'
Check 'a payload naming another run: dropped, nothing reported' ((Run-State 'run_oth001') -eq 'dropped' -and (Get-Result 'run_oth001').Count -eq 0)

Invoke-CmdRun 'run_nf0001'
Check 'fetch answered not-found: dropped, nothing reported' ((Run-State 'run_nf0001') -eq 'dropped' -and (Get-Result 'run_nf0001').Count -eq 0)

$script:Ssh.Payloads['run_net001'] = 255
Invoke-CmdRun 'run_net001'
Check 'fetch without an answer: no run folder, the run ID waits in the inbox' (-not (Test-Path (Join-Path $Runs 'run_net001')) -and (Test-Path (Join-Path $Inbox 'run_net001')))
$script:Ssh.Payloads['run_net001'] = New-Payload 'run_net001' 'software.update' @{}
Invoke-CmdFlush
Check 'flush fetches the waiting run ID and runs it' ((Get-Result 'run_net001')[0].Status -eq 'done' -and -not (Test-Path (Join-Path $Inbox 'run_net001')))

$script:Ssh.Payloads['run_exp001'] = New-Payload 'run_exp001' 'software.update' @{} -In -10
Invoke-CmdRun 'run_exp001'
Check 'deadline passed: expired, not run' ((Get-Result 'run_exp001')[0].Status -eq 'expired' -and -not (Test-Path (Join-Path (Join-Path $Runs 'run_exp001') 'started')))

$script:Ssh.Payloads['run_par001'] = New-Payload 'run_par001' 'software.install' @{ packages = 'git,emacs' }
Invoke-CmdRun 'run_par001'
Check 'invalid parameter: refused, the output names it' ((Get-Result 'run_par001')[0].Status -eq 'refused' -and (Read-Out 'run_par001') -match "unknown package 'emacs'")

$script:Ssh.Payloads['run_par002'] = New-Payload 'run_par002' 'software.install' @{ packages = @{ x = 'y' } }
Invoke-CmdRun 'run_par002'
Check 'a parameter that is not a string: refused' ((Get-Result 'run_par002')[0].Status -eq 'refused')

$script:Ssh.Payloads['run_jsn001'] = '{"run_id":"run_jsn001",'
Invoke-CmdRun 'run_jsn001'
Check 'a payload that is not JSON: refused' ((Get-Result 'run_jsn001')[0].Status -eq 'refused' -and (Read-Out 'run_jsn001') -match 'not valid JSON')

$script:Ssh.Payloads['run_big001'] = '{"run_id":"run_big001","task":"software.update","pad":"' + ('x' * 310000) + '"}'
Invoke-CmdRun 'run_big001'
Check 'a payload over 300 KiB: refused' ((Get-Result 'run_big001')[0].Status -eq 'refused' -and (Read-Out 'run_big001') -match 'too large')

$script:UsersT = @('ada')
$script:Ssh.Payloads['run_rst001'] = New-Payload 'run_rst001' 'system.restart' @{ delay_minutes = '5' }
Invoke-CmdRun 'run_rst001'
Check 'system.restart while someone is signed in: skipped (force=false)' ((Get-Result 'run_rst001')[0].Status -eq 'skipped' -and (Read-Out 'run_rst001') -match 'skipped: someone is signed in \(ada\)')

$script:StubMode = 'restart'
$script:Ssh.Payloads['run_rst002'] = New-Payload 'run_rst002' 'system.restart' @{ delay_minutes = '1'; force = 'true' }
Invoke-CmdRun 'run_rst002'
Check 'system.restart force=true: reboot_pending, boot ID kept, no result yet' ((Run-State 'run_rst002') -eq 'reboot_pending' -and (Get-Result 'run_rst002').Count -eq 0 -and (Read-Text (Join-Path (Join-Path $Runs 'run_rst002') 'boot')) -eq '1764400000')
Invoke-CmdFlush
Check 'flush on the same boot: still waiting for the restart' ((Run-State 'run_rst002') -eq 'reboot_pending' -and (Get-Result 'run_rst002').Count -eq 0)
$script:BootT = '1764403700'
Invoke-CmdFlush
$res = Get-Result 'run_rst002'
Check 'flush after the restart (new boot ID): done 0 with its output' ($res.Count -eq 1 -and $res[0].Status -eq 'done' -and $res[0].Exit -eq '0' -and $res[0].Output -match 'shutdown.exe' -and $res[0].Output -match 'finished after the restart')

# Results: at-least-once.
$script:Ssh.ResultRc = 255; $script:Ssh.ResultErr = 'ssh: connect to host: Connection timed out'
$script:StubMode = 'ok'
$script:Ssh.Payloads['run_q00001'] = New-Payload 'run_q00001' 'software.update' @{}
$script:Ssh.Payloads['run_q00002'] = New-Payload 'run_q00002' 'software.update' @{}
Invoke-CmdRun 'run_q00001'
Check 'result without a connection: queued in the outbox' ((Test-Path (Join-Path $Outbox 'run_q00001')) -and (Run-State 'run_q00001') -eq 'done')
$script:Ssh.ResultRc = 0
Invoke-CmdFlush
Check 'the next flush re-sends the queued result' ((Get-Result 'run_q00001').Count -eq 1 -and -not (Test-Path (Join-Path $Outbox 'run_q00001')))
$script:Ssh.ResultRc = 1; $script:Ssh.ResultErr = "not-found`n"
Invoke-CmdRun 'run_q00002'
Check 'result answered not-found: dropped from the outbox' (-not (Test-Path (Join-Path $Outbox 'run_q00002')))
$script:Ssh.ResultRc = 0
[IO.File]::WriteAllText((Join-Path $Outbox 'run_q00003'), "done; rm -rf 0`n")
Invoke-CmdFlush
Check 'an unreadable queued result is dropped, never sent' (-not (Test-Path (Join-Path $Outbox 'run_q00003')) -and (Get-Result 'run_q00003').Count -eq 0)

# Consent re-read right before the task starts: lowered between fetch and start.
function Get-Precheck([string]$Task, $Ok) { [IO.File]::WriteAllText($TConf, "RH_TASKS=off`nRH_TASKS_PAUSED=0`n"); return '' }
$script:Ssh.Payloads['run_low001'] = New-Payload 'run_low001' 'software.update' @{}
Invoke-CmdRun 'run_low001'
Check 'level lowered after the fetch: refused right before the start, not run' ((Get-Result 'run_low001')[0].Status -eq 'refused' -and -not (Test-Path (Join-Path (Join-Path $Runs 'run_low001') 'started')))
Remove-Item function:Get-Precheck
. ([scriptblock]::Create(([System.Management.Automation.Language.Parser]::ParseInput((Get-Embedded '$tasksPs1'), [ref]$null, [ref]$null)).FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-Precheck' }, $false)[0].Extent.Text))

# ---- recovery (flush after a crash, power loss or restart) -----------------------------------
function New-RunDir([string]$Id, [string]$State, [string]$Task, [long]$In, [string]$PidStamp, [string]$Params = '') {
    $d = Join-Path $Runs $Id
    [void][IO.Directory]::CreateDirectory((Join-Path $d 'work'))
    [IO.File]::WriteAllText((Join-Path $d 'state'), "$State`n")
    [IO.File]::WriteAllText((Join-Path $d 'boot'), "1764400000`n")
    [IO.File]::WriteAllText((Join-Path $d 'output.log'), "earlier output`n")
    [IO.File]::WriteAllText((Join-Path $d 'pid'), "$PidStamp`n")
    [IO.File]::WriteAllText((Join-Path $d 'timeout'), "60`n")
    [IO.File]::WriteAllText((Join-Path $d 'params.ok'), "$Params`n")
    [IO.File]::WriteAllText((Join-Path $d 'payload.json'), (New-Payload $Id $Task @{} -In $In))
    return $d
}
Reset-Tasks
[void](Initialize-TaskDirs)
New-RunDir 'run_rec001' 'received' 'software.update' 3600 '' | Out-Null
New-RunDir 'run_rec002' 'running' 'software.install' 3600 '999999 1' 'packages=git' | Out-Null
New-RunDir 'run_rec003' 'running' 'software.update' -60 '999999 1' | Out-Null
New-RunDir 'run_rec004' 'running' 'software.update' 3600 (Get-ProcStamp (Get-Process -Id $PID)) | Out-Null
New-RunDir 'run_rec005' 'reboot_pending' 'system.restart' 3600 '999999 1' 'delay_minutes=1' | Out-Null
[IO.File]::WriteAllText((Join-Path (Join-Path $Runs 'run_rec005') 'restarting'), '')
[IO.File]::WriteAllText((Join-Path $Runs 'run_rec002/payload.raw'), 'old runner copy')
Invoke-CmdFlush
Check 'recover: received -> interrupted, exit -1, not run' ((Get-Result 'run_rec001')[0].Status -eq 'interrupted' -and (Get-Result 'run_rec001')[0].Exit -eq '-1')
$res = Get-Result 'run_rec002'
Check 'recover: running + dead process, idempotent, deadline ahead -> run again (done)' ($res[0].Status -eq 'done' -and $res[0].Output -match 'runs again' -and $res[0].Output -match 'hello from the task')
Check 'recover: deletes a payload.raw an older runner left' (-not (Test-Path (Join-Path $Runs 'run_rec002/payload.raw')))
Check 'recover: running + dead process, deadline passed -> interrupted, not run again' ((Get-Result 'run_rec003')[0].Status -eq 'interrupted' -and (Read-Out 'run_rec003') -notmatch 'hello from the task')
Check 'recover: running with its process alive (same boot) is left alone' ((Run-State 'run_rec004') -eq 'running' -and (Get-Result 'run_rec004').Count -eq 0)
Check 'recover: reboot_pending, restart still to come (same boot) is left alone' ((Run-State 'run_rec005') -eq 'reboot_pending' -and (Get-Result 'run_rec005').Count -eq 0)
Reset-Tasks 'off'
[void](Initialize-TaskDirs)
New-RunDir 'run_rec006' 'running' 'software.update' 3600 '999999 1' | Out-Null
Invoke-CmdFlush
Check 'recover: an idempotent re-run checks consent again (level off -> refused)' ((Get-Result 'run_rec006')[0].Status -eq 'refused' -and (Read-Out 'run_rec006') -notmatch 'hello from the task')

# ---- running: capped output, timeout kills the tree -------------------------------------------
Reset-Tasks
[void](Initialize-TaskDirs)
$script:StubMode = 'big'
$d = New-RunDir 'run_cap001' 'received' 'software.update' 3600 ''
[IO.File]::WriteAllText((Join-Path $d 'output.log'), '')
Invoke-RunTask $d 'run_cap001' 'running'
$len = (Get-Item (Join-Path $d 'output.log')).Length
$tail = [Text.Encoding]::ASCII.GetString((Get-Tail (Join-Path $d 'output.log') $MaxSend))
Check 'output: ~3 MB of output keeps at most 1 MiB on disk, the end included' ($len -le 2 * $MaxPart -and $len -gt $MaxPart -and (Read-Out 'run_cap001').EndsWith('THE-END') -and (Run-State 'run_cap001') -eq 'done') "len=$len"
Check 'output: the result carries at most the last 262144 bytes' ((Get-Tail (Join-Path $d 'output.log') $MaxSend).Length -eq 262144 -and $tail.TrimEnd().EndsWith('THE-END'))
$script:StubMode = 'hang'
$d = New-RunDir 'run_hng001' 'received' 'software.update' 3600 ''
[IO.File]::WriteAllText((Join-Path $d 'timeout'), "2`n")
$t0 = [DateTime]::UtcNow
Invoke-RunTask $d 'run_hng001' 'running'
$secs = ([DateTime]::UtcNow - $t0).TotalSeconds
Start-Sleep -Milliseconds 300
$child = Read-Text (Join-Path $d 'child.pid')
$childAlive = $false; if ($child -match '^[0-9]+$') { $childAlive = [bool](Get-Process -Id ([int]$child) -ErrorAction SilentlyContinue) }
Check 'timeout: timed_out, and the task and what it started are killed' ((Run-State 'run_hng001') -eq 'timed_out' -and $child -match '^[0-9]+$' -and -not $childAlive -and $secs -lt 20 -and (Read-Out 'run_hng001') -match 'timed out after 2s') "secs=$secs child=$child alive=$childAlive"

# A stopped security scan sends the report it kept so far, and never two.
function Draft([string]$Id, [string]$Sub) { return ((@('{"t":"head","v":1}', ('{"t":"f","sub":"' + $Sub + '"}'), '{"t":"end","f":1}') | ForEach-Object { "RH-SCAN-V1 $Id $_" }) -join "`n") + "`n" }
function Marks([string]$Id) { return (@((Read-Out $Id) -split "`n" | Where-Object { $_.StartsWith("RH-SCAN-V1 $Id ") } | ForEach-Object { $_.Substring(22) }) -join '') }
$d = New-RunDir 'run_drf001' 'received' 'security.scan' 3600 ''; [IO.File]::WriteAllText((Join-Path $d 'timeout'), "2`n"); [IO.File]::WriteAllText((Join-Path $d $ScDraftN), (Draft 'run_drf001' 'early') + "RH-SCAN-V1 run_other1 {}`nrubbish`n")
Invoke-RunTask $d 'run_drf001' 'running'; $o = Read-Out 'run_drf001'
Check 'scan stopped at its limit: the report kept so far is sent, only lines of this run' ((Run-State 'run_drf001') -eq 'timed_out' -and (Marks 'run_drf001') -ceq '{"t":"head","v":1}{"t":"f","sub":"early"}{"t":"end","f":1}' -and $o -notmatch 'run_other1|rubbish' -and $o -match 'timed out after 2s' -and -not (Test-Path -LiteralPath (Join-Path $d $ScDraftN))) $o
$torn = "RH-SCAN-V1 {0} {{`"t`":`"head`",`"v`":1}}`nRH-SCAN-V1 {0} {{`"t`":`"f`",`"su"; $got = @()
foreach ($c in @(@('run_drf002', 'done', (Draft 'run_drf002' 'real')), @('run_drf003', 'timed_out', ($torn -f 'run_drf003')), @('run_drf004', 'done', (($torn -f 'run_drf004') + "`n" + (Draft 'run_drf004' 'real'))), @('run_drf005', 'refused', "x`n"))) {
    $d = New-RunDir $c[0] 'running' 'security.scan' 3600 ''; [IO.File]::WriteAllText((Join-Path $d 'output.log'), "text`n" + $c[2]); [IO.File]::WriteAllText((Join-Path $d $ScDraftN), (Draft $c[0] 'draft'))
    Complete-Run $d $c[0] $c[1] '0' ''; $got += [regex]::Replace((Marks $c[0]), '[^a-z:,]|"', '')
}
Check 'scan: a printed report is sent as it is; a torn one is replaced by the kept one; of two runs only the last; none for a refused run' (($got -join '/') -ceq 't:head,v:t:f,sub:realt:end,f:/t:head,v:t:f,sub:draftt:end,f:/t:head,v:t:f,sub:realt:end,f:/') ($got -join '/')

# ---- the lock: one run at a time, stale lock taken over ----------------------------------------
Reset-Tasks
$pwsh = (Get-Process -Id $PID).Path
[void](Initialize-TaskDirs)
$holder = New-RedirectedProcess $pwsh ('-NoProfile -NonInteractive -Command "$f = [IO.File]::Open(''{0}'', ''OpenOrCreate'', ''ReadWrite'', ''None''); [Console]::Out.WriteLine(''HOLD''); Start-Sleep 30"' -f $LockFile) $twWork
$line = $holder.StandardOutput.ReadLine()
$script:Ssh.Payloads['run_lck001'] = New-Payload 'run_lck001' 'software.update' @{}
Invoke-CmdRun 'run_lck001'
Check 'lock held by another runner: the run ID waits in the inbox, not fetched' ($line -eq 'HOLD' -and (Fetched 'run_lck001') -eq 0 -and (Test-Path (Join-Path $Inbox 'run_lck001')))
$holder.Kill(); $holder.WaitForExit()
Invoke-CmdFlush
if ((Get-Result 'run_lck001').Count -eq 1) { Check 'a lock whose holder died is taken over; the waiting run then runs' ((Get-Result 'run_lck001')[0].Status -eq 'done') }
else { [Console]::Out.WriteLine('SKIP lock takeover: this platform does not report abandoned named mutexes across processes') }

# ---- pruning ----------------------------------------------------------------------------------------
Reset-Tasks
[void](Initialize-TaskDirs)
for ($i = 0; $i -lt 505; $i++) {
    $d = Join-Path $Runs ('run_p{0:d5}' -f $i)
    [void][IO.Directory]::CreateDirectory($d)
    [IO.File]::WriteAllText((Join-Path $d 'state'), "done`n")
    [IO.Directory]::SetLastWriteTimeUtc($d, [DateTime]::UtcNow.AddMinutes(-1000 + $i))
}
$old = Join-Path $Runs 'run_pold01'; [void][IO.Directory]::CreateDirectory($old); [IO.File]::WriteAllText((Join-Path $old 'state'), "dropped`n"); [IO.Directory]::SetLastWriteTimeUtc($old, [DateTime]::UtcNow.AddDays(-2))
$q = Join-Path $Runs 'run_pq0001'; [void][IO.Directory]::CreateDirectory($q); [IO.File]::WriteAllText((Join-Path $q 'state'), "done`n"); [IO.Directory]::SetLastWriteTimeUtc($q, [DateTime]::UtcNow.AddDays(-40))
[IO.File]::WriteAllText((Join-Path $Outbox 'run_pq0001'), "done 0`n")
$a = Join-Path $Runs 'run_pac001'; [void][IO.Directory]::CreateDirectory($a); [IO.File]::WriteAllText((Join-Path $a 'state'), "running`n"); [IO.Directory]::SetLastWriteTimeUtc($a, [DateTime]::UtcNow.AddDays(-40))
Invoke-Prune
$n = @(Get-ChildItem -LiteralPath $Runs -Directory).Count
Check 'prune: at most 500 run folders, oldest final ones first; dropped after a day' ($n -le 500 -and -not (Test-Path $old) -and -not (Test-Path (Join-Path $Runs 'run_p00000')) -and (Test-Path (Join-Path $Runs 'run_p00504'))) "n=$n"
Check 'prune: never a run whose result is still queued, nor one still running' ((Test-Path $q) -and (Test-Path $a))

# ---- commands: enable / disable / pause / resume (Administrator only) -------------------------
function Invoke-Captured([scriptblock]$Sb) {
    $sw = New-Object System.IO.StringWriter; $old = [Console]::Out; [Console]::SetOut($sw)
    $ew = New-Object System.IO.StringWriter; $olde = [Console]::Error; [Console]::SetError($ew)
    try { $rc = & $Sb } finally { [Console]::SetOut($old); [Console]::SetError($olde) }
    return @{ Rc = $rc; Out = $sw.ToString(); Err = $ew.ToString() }
}
Reset-Tasks ''
$r = Invoke-Captured { Invoke-Main @('enable', 'catalog') }
Check 'enable catalog: writes tasks.conf (catalog, not paused) and reconnects the tunnel' ($r.Rc -eq 0 -and (Read-Text $TConf) -ceq "RH_TASKS=catalog`nRH_TASKS_PAUSED=0`nRH_UPDATES=on" -and $r.Out -match 'level catalog' -and $r.Out -match 'would reconnect')
$r = Invoke-Captured { Invoke-Main @('pause') }
Check 'pause keeps the level, sets paused' ($r.Rc -eq 0 -and (Read-Level).Paused -and (Read-Level).Level -eq 'catalog')
$r = Invoke-Captured { Invoke-Main @('resume') }
Check 'resume' ($r.Rc -eq 0 -and -not (Read-Level).Paused)
$r = Invoke-Captured { Invoke-Main @('enable', 'custom') }
Check 'enable custom: refused on Windows, level unchanged' ($r.Rc -eq 1 -and $r.Err -match 'not available on Windows' -and (Read-Level).Level -eq 'catalog')
$r = Invoke-Captured { Invoke-Main @('disable') }
Check 'disable: back to off' ($r.Rc -eq 0 -and (Read-Level).Level -eq 'off')
$script:IsAdminT = $false
$r = Invoke-Captured { Invoke-Main @('enable', 'catalog') }
Check 'enable without Administrator rights: refused, level unchanged' ($r.Rc -eq 1 -and $r.Err -match 'Administrator' -and (Read-Level).Level -eq 'off')
$r = Invoke-Captured { Invoke-Main @('run', 'run_adm001') }
Check 'run without Administrator rights (not SYSTEM): refused' ($r.Rc -eq 1 -and -not (Test-Path (Join-Path $Inbox 'run_adm001')))
$script:IsAdminT = $true
$r = Invoke-Captured { Invoke-Main @('run', 'run_BAD;calc') }
Check 'run with a malformed run ID: refused' ($r.Rc -eq 1 -and $r.Err -match 'not a run ID')
$r = Invoke-Captured { Invoke-Main @('status') }
Check 'status: level, running, queued' ($r.Rc -eq 0 -and $r.Out -match 'Device tasks: level off' -and $r.Out -match 'Running: nothing' -and $r.Out -match 'Results waiting to be sent: 0')
$r = Invoke-Captured { Invoke-Main @('history') }
Check 'history with no runs' ($r.Rc -eq 0 -and $r.Out -match 'No runs yet')
$r = Invoke-Captured { Invoke-Main @('bogus') }
Check 'an unknown command: usage, exit 2' ($r.Rc -eq 2 -and $r.Err -match 'usage')

# ---- the catalog code (what _exec runs), with Chocolatey stubbed --------------------------------
$script:OutT = New-Object System.Collections.ArrayList
function Write-Out([string]$Line) { [void]$script:OutT.Add($Line) }
$twChoco = Join-Path $twWork 'chocolatey'
function Get-ChocoRoot { return $twChoco }
$script:LoggedT = New-Object System.Collections.ArrayList
$script:LoggedRc = @{}
$script:CiT = $null
function Invoke-Logged([string]$File, [string[]]$Arguments) {
    [void]$script:LoggedT.Add(((Split-Path -Leaf $File) + ' ' + ($Arguments -join ' ')))
    $script:CiT = $env:ChocolateyInstall
    foreach ($k in $script:LoggedRc.Keys) { if ($Arguments -contains $k) { return $script:LoggedRc[$k] } }
    return 0
}
# install.ps1: refused unless Valid and signed by Chocolatey Software, Inc.
$script:SigT = @{ Status = 'Valid'; Signer = 'Chocolatey Software, Inc' }
function Save-ChocoInstaller([string]$Path) { [IO.File]::WriteAllText($Path, "Write-Host 'installer'`n") }
function Get-AuthenticodeSignature([string]$LiteralPath) {
    $cert = [pscustomobject]@{}
    $cert | Add-Member -MemberType ScriptMethod -Name GetNameInfo -Value { param($t, $i) return $script:SigT.Signer }
    return [pscustomobject]@{ Status = $script:SigT.Status; SignerCertificate = $cert }
}
$twExecDir = Join-Path $twWork 'exec'; [void][IO.Directory]::CreateDirectory($twExecDir); Set-Location -LiteralPath $twExecDir
# Folder trust without Windows ACLs: a folder holding a file ".untrusted" stands for one
# another account owns or can write; New-RhProtectedDir is recorded.
$env:ProgramData = Join-Path $twWork 'ProgramData'; [void][IO.Directory]::CreateDirectory($env:ProgramData)
$twParent = Join-Path $env:ProgramData 'RemoteHoundChocolatey'; $twHome = Join-Path $twParent 'chocolatey'
function Test-RhTrustedPath([string[]]$Paths) { foreach ($x in $Paths) { if (Test-Path -LiteralPath (Join-Path $x '.untrusted')) { return $false } }; return $true }
$script:ProtT = New-Object System.Collections.ArrayList
function New-RhProtectedDir([string]$Path) { [void]$script:ProtT.Add($Path); [void][IO.Directory]::CreateDirectory($Path) }
function Reset-ChocoT { if (Test-Path $twParent) { Remove-Item -LiteralPath $twParent -Recurse -Force }; $script:ProtT.Clear(); $script:LoggedT.Clear(); $script:CiT = $null }
function Get-PsExe { return 'powershell.exe' }
foreach ($c in @(@('NotSignatureValid', 'Chocolatey Software, Inc', 'not validly signed'), @('Valid', 'Evil Corp', 'not validly signed'), @('HashMismatch', 'Chocolatey Software, Inc', 'not validly signed'))) {
    $script:SigT = @{ Status = $c[0]; Signer = $c[1] }; $script:LoggedT.Clear(); $msg = ''
    try { Install-Chocolatey } catch { $msg = $_.Exception.Message }
    Check ("chocolatey installer: status {0}, signer '{1}' -> not run, deleted" -f $c[0], $c[1]) ($msg -match $c[2] -and $script:LoggedT.Count -eq 0 -and -not (Test-Path (Join-Path $twExecDir 'chocolatey-install.ps1')))
}
$script:SigT = @{ Status = 'Valid'; Signer = 'Chocolatey Software, Inc' }; Reset-ChocoT; $msg = ''
$env:ChocolateyInstall = ''
try { Install-Chocolatey } catch { $msg = $_.Exception.Message }
Check 'chocolatey installer: Valid + Chocolatey Software, Inc -> run with -File, then deleted' ($msg -eq '' -and $script:LoggedT.Count -eq 1 -and $script:LoggedT[0] -match '-ExecutionPolicy Bypass -File .*chocolatey-install\.ps1$' -and -not (Test-Path (Join-Path $twExecDir 'chocolatey-install.ps1'))) "$msg $($script:LoggedT -join ';')"
Check 'chocolatey root absent: the parent is created protected first, the installer is pinned to <parent>\chocolatey' ((($script:ProtT -join ';') -eq $twParent) -and $script:CiT -eq $twHome -and -not $env:ChocolateyInstall) "prot=$($script:ProtT -join ';') ci=$($script:CiT)"
Reset-ChocoT; [void][IO.Directory]::CreateDirectory($twParent); [IO.File]::WriteAllText((Join-Path $twParent '.untrusted'), ''); $msg = ''
try { Install-Chocolatey } catch { $msg = $_.Exception.Message }
Check 'chocolatey parent pre-created by another account: refused before downloading, installer not run' ($msg -match 'owned by or writable' -and $script:LoggedT.Count -eq 0 -and $script:ProtT.Count -eq 0 -and -not (Test-Path (Join-Path $twExecDir 'chocolatey-install.ps1'))) $msg
Reset-ChocoT; $msg = ''
function Save-ChocoInstaller([string]$Path) { [IO.File]::WriteAllText($Path, "x`n"); [IO.File]::WriteAllText((Join-Path $twParent '.untrusted'), '') }
try { Install-Chocolatey } catch { $msg = $_.Exception.Message }
Check 'chocolatey parent taken over after the download: refused right before the installer runs' ($msg -match 'owned by or writable' -and $script:LoggedT.Count -eq 0 -and -not (Test-Path (Join-Path $twExecDir 'chocolatey-install.ps1'))) $msg
Reset-ChocoT; $msg = ''
function Save-ChocoInstaller([string]$Path) { [IO.File]::WriteAllText($Path, "x`n"); [void][IO.Directory]::CreateDirectory($twHome) }
try { Install-Chocolatey } catch { $msg = $_.Exception.Message }
Check 'chocolatey install folder appearing before the installer runs: refused' ($msg -match 'already exists' -and $script:LoggedT.Count -eq 0) $msg
function Save-ChocoInstaller([string]$Path) { [IO.File]::WriteAllText($Path, "Write-Host 'installer'`n") }
Reset-ChocoT; [void][IO.Directory]::CreateDirectory($twChoco); $msg = ''
try { Install-Chocolatey } catch { $msg = $_.Exception.Message }
Check 'an existing Chocolatey folder without choco.exe: refused (its installer would not install over it)' ($msg -match 'has no choco.exe' -and $script:LoggedT.Count -eq 0) $msg
Remove-Item -LiteralPath $twChoco -Recurse -Force
if ($IsWindows) {
    $sd = New-ChocoDirSecurity
    $rules = (@($sd.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { '{0}:{1}' -f $_.IdentityReference.Value, $_.FileSystemRights }) | Sort-Object) -join ','
    Check 'chocolatey parent DACL: protected, SYSTEM + Administrators full, Users read & execute only' ($sd.AreAccessRulesProtected -and $rules -match 'S-1-5-18:FullControl' -and $rules -match 'S-1-5-32-544:FullControl' -and $rules -match 'S-1-5-32-545:ReadAndExecute') $rules
} else { [Console]::Out.WriteLine('SKIP chocolatey parent DACL: needs Windows ACL types') }

# Ancestors of the Chocolatey root (Test-RhAncestorAcl, the rule Test-RhTrustedAncestors applies to
# every folder up to the volume root), with access rules as Get-Acl returns them.
function AR([string]$Sid, [int]$Rights, [string]$Type = 'Allow', [int]$Prop = 0) {
    return [pscustomobject]@{ IdentityReference = [pscustomobject]@{ Value = $Sid }; FileSystemRights = $Rights; AccessControlType = $Type; PropagationFlags = $Prop }
}
$twUsers = 'S-1-5-32-545'; $twAuth = 'S-1-5-11'; $twEveryone = 'S-1-1-0'; $twSomeone = 'S-1-5-21-1111-2222-3333-1001'
$twVolRoot = @((AR $SidSystem 0x1F01FF), (AR $SidAdmins 0x1F01FF), (AR $twUsers 0x1200A9), (AR $twAuth 0x4), (AR $twAuth 0x1301BF 'Allow' 2))
$twProgData = @((AR $SidSystem 0x1F01FF), (AR $SidAdmins 0x1F01FF), (AR 'S-1-3-0' 0x1F01FF 'Allow' 2), (AR $twUsers 0x1200A9), (AR $twUsers 0x116))
$bad = @()
foreach ($c in @(
        @('the volume root as Windows sets it (Authenticated Users: create folders; Modify inherit-only)', $SidTrustedInstaller, $twVolRoot, $true),
        @('%ProgramData% as Windows sets it (Users: create files / folders, write attributes)', $SidSystem, $twProgData, $true),
        @('a deny entry for Everyone', $SidSystem, @((AR $twEveryone 0x1F01FF 'Deny')), $true),
        @('owned by an ordinary account', $twSomeone, @((AR $SidSystem 0x1F01FF)), $false),
        @('Users: DeleteChild', $SidSystem, @((AR $twUsers 0x40)), $false),
        @('Authenticated Users: Delete', $SidSystem, @((AR $twAuth 0x10000)), $false),
        @('Users: ChangePermissions', $SidAdmins, @((AR $twUsers 0x40000)), $false),
        @('Users: TakeOwnership', $SidAdmins, @((AR $twUsers 0x80000)), $false),
        @('Everyone: FullControl', $SidSystem, @((AR $twEveryone 0x1F01FF)), $false),
        @('an account: Modify', $SidSystem, @((AR $twSomeone 0x1301BF)), $false),
        @('Users: generic all', $SidSystem, @((AR $twUsers 0x10000000)), $false))) {
    if ((Test-RhAncestorAcl $c[1] $c[2]) -ne $c[3]) { $bad += $c[0] }
}
Check 'chocolatey root ancestors: owner trusted and no other SID may delete, rename, re-permission or take them; create-only rights allowed' ($bad.Count -eq 0) ($bad -join ' | ')
# The root's drive: a local fixed disk only (DriveInfo's type; SUBST drives, which DriveInfo reports
# as the disk underneath, from subst.exe's list). Both lookups stubbed; an error fails closed.
$twRealSubst = ${function:Get-RhSubstDrives}   # the runner's own, before it is stubbed below
$twDriveTypes = @{ C = 'Fixed'; S = 'Fixed'; N = 'Network'; U = 'Removable'; R = 'CDRom' }
function Get-RhDriveType([string]$Drive) { $t = $twDriveTypes[$Drive.Substring(0, 1)]; if (-not $t) { throw 'no such drive' }; return $t }
function Get-RhSubstDrives { return @('S') }
$bad = @()
foreach ($c in @(@('C:\ProgramData\chocolatey', $true), @('c:\tools\chocolatey', $true), @('S:\chocolatey', $false), @('N:\chocolatey', $false),
        @('U:\chocolatey', $false), @('R:\chocolatey', $false), @('\\server\share\chocolatey', $false), @('\\?\C:\chocolatey', $false), @('Z:\chocolatey', $false))) {
    $r = $false; try { $r = Test-RhLocalFixedDrive $c[0] } catch { $r = $false }
    if ($r -ne $c[1]) { $bad += $c[0] }
}
Check 'chocolatey root drive: local fixed disk only (network, removable, optical, SUBST, UNC, \\?\ and unknown drives refused)' ($bad.Count -eq 0) ($bad -join ' | ')
function Get-RhSubstDrives { throw 'subst.exe failed' }
$r = $true; try { $r = Test-RhLocalFixedDrive 'C:\ProgramData\chocolatey' } catch { $r = $false }
Check 'chocolatey root drive: subst.exe failing -> refused (fails closed)' (-not $r)
# The runner's own lookup: subst.exe that exits non-zero without throwing must throw, not report "no SUBST drives".
if (-not $IsWindows) {
    $twWin = Join-Path $twWork 'fakewin'; [void][IO.Directory]::CreateDirectory((Join-Path $twWin 'System32'))
    $twSubst = Join-Path $twWin 'System32/subst.exe'
    [IO.File]::WriteAllText($twSubst, "#!/bin/sh`nexit 3`n"); & chmod 755 $twSubst
    $twOldWin = $env:WINDIR; $env:WINDIR = $twWin
    $threw = $false; try { [void](& $twRealSubst) } catch { $threw = $true }
    $env:WINDIR = $twOldWin
    Check 'chocolatey root drive: subst.exe exiting non-zero (no exception) -> the lookup throws' $threw
}
function Test-RhTrustedAncestors([string]$Path) { return -not (Test-Path -LiteralPath (Join-Path (Split-Path -Parent $Path) '.untrusted-above')) }
[void][IO.Directory]::CreateDirectory($twChoco)
$a1 = Test-ChocoRootTrusted $twChoco
[IO.File]::WriteAllText((Join-Path $twWork '.untrusted-above'), '')
$a2 = Test-ChocoRootTrusted $twChoco
Remove-Item -LiteralPath (Join-Path $twWork '.untrusted-above') -Force; Remove-Item -LiteralPath $twChoco -Recurse -Force
Check 'chocolatey root trust includes its ancestors (an unsafe parent folder -> not trusted)' ($a1 -and -not $a2)

[void][IO.Directory]::CreateDirectory((Join-Path $twChoco 'lib/putty'))
[IO.File]::WriteAllText((Join-Path $twChoco 'lib/putty/putty.nupkg'), '')
function Get-Choco { return (Join-Path $twChoco 'choco.exe') }
$script:OutT.Clear(); $script:LoggedT.Clear(); $script:LoggedRc = @{ 'git' = 1 }
$rc = Invoke-SoftwareInstall ([ordered]@{ packages = 'putty,git,7zip,iftop,nethogs,chrome' })
$o = $script:OutT -join "`n"
Check 'software.install: installed / already present / not available on windows / failed lines' (($o -match '(?m)^installed: 7zip chrome$') -and ($o -match '(?m)^already present: putty$') -and ($o -match '(?m)^not available on windows: iftop nethogs$') -and ($o -match '(?m)^failed: git$')) $o
Check 'software.install: a failed available package -> exit 1; choco gets the mapped IDs' ($rc -eq 1 -and ($script:LoggedT -contains ('choco.exe install googlechrome -y --no-progress --cache-location=' + $env:TEMP)) -and ($script:LoggedT -contains ('choco.exe install git -y --no-progress --cache-location=' + $env:TEMP)) -and -not ($script:LoggedT -match 'putty|iftop'))
$script:OutT.Clear(); $script:LoggedRc = @{ '7zip' = 3010 }
$rc = Invoke-SoftwareInstall ([ordered]@{ packages = '7zip,tcpdump' })
Check 'software.install: only unavailable packages skipped and 3010 (restart needed) counts as installed -> exit 0' ($rc -eq 0 -and ($script:OutT -contains 'installed: 7zip') -and ($script:OutT -contains 'not available on windows: tcpdump'))
$script:OutT.Clear(); $script:LoggedT.Clear()
$rc = Invoke-SoftwareInstall ([ordered]@{ bundles = 'network-tools' })
Check 'software.install network-tools: the Windows-mapped ones installed, the rest skipped, exit 0' ($rc -eq 0 -and ($script:OutT -contains 'installed: iperf3 speedtest httpie nmap dig whois') -and (@($script:OutT | Where-Object { $_ -like 'not available on windows: mtr *' }).Count -eq 1))
# Store apps (protocol 12.9): who they are installed for, and how winget is run. The real functions, over stubbed cmdlets.
$sidA = 'S-1-5-21-1-2-3-1001'; $sidB = 'S-1-12-1-4-5-6-7'
$script:DeskT = @(); $script:ConT = ''
function Get-CimInstance { param($ClassName, $Filter, $ErrorAction) foreach ($x in $script:DeskT) { [pscustomobject]@{ OwnerSid = $x } } }
function Invoke-CimMethod { param($InputObject, $MethodName, $ErrorAction) [pscustomobject]@{ Sid = $InputObject.OwnerSid } }
$script:DeskT = @($sidA, $sidA, 'S-1-5-18', 'S-1-5-90-0-1', "$sidB`n", 'S-1-5-21-1-2-3-1001" /x'); $d1 = Get-RhDesktopSids; $script:DeskT = @(); $d0 = Get-RhDesktopSids
Check 'store: desktop owners are people only (no service accounts, no malformed SIDs), without repeats' ($d1.Count -eq 1 -and $d1[0] -ceq $sidA -and $d0.Count -eq 0) ($d1 -join '|')
Remove-Item function:Get-CimInstance, function:Invoke-CimMethod
function Get-RhDesktopSids { if ($script:DeskT -contains 'throw') { throw 'x' }; return , @($script:DeskT) }
function Get-RhConsoleSid { return $script:ConT }
$bad = @()
foreach ($c in @(@(@(), '', '', 'nobody is signed in'), @(@($sidA), '', $sidA, ''), @(@($sidA, $sidB), $sidB, $sidB, ''), @(@($sidA, $sidB), '', '', 'several people are signed in'),
        @(@($sidA, $sidB), 'S-1-5-21-9-9-9-9', '', 'several people are signed in'), @(@('throw'), '', '', 'the signed-in user could not be found'))) {
    $script:DeskT = $c[0]; $script:ConT = $c[1]; $u = Get-RhStoreUser
    if ($u.Sid -cne $c[2] -or $u.Why -cne $c[3]) { $bad += ('{0}/{1}' -f $u.Sid, $u.Why) }
}
Check 'store: one desktop -> that person; several -> the one at the console; else nobody, with the reason' ($bad.Count -eq 0) ($bad -join ' | ')
$script:DeskT = @()
Check 'store pre-check: only a Store app and nobody signed in -> skipped; with other packages it runs; not for other tasks' ((Get-Precheck 'software.install' ([ordered]@{ packages = 'whatsapp' })) -match '^nobody is signed in: whatsapp ' -and (Get-Precheck 'software.install' ([ordered]@{ packages = 'whatsapp,git' })) -eq '' -and (Get-Precheck 'software.update' ([ordered]@{})) -eq '')
$script:DeskT = @($sidA)
Check 'store pre-check: someone signed in -> runs' ((Get-Precheck 'software.install' ([ordered]@{ packages = 'whatsapp' })) -eq '')

# Task Scheduler and Get-AppxPackage stubs: winget "installs" unless told otherwise.
$script:StT = @{}; $script:StHave = @(); $script:StInstalls = $true; $script:StRc = @(0); $script:StState = @('Ready')
$wgFam = 'Microsoft.DesktopAppInstaller_8wekyb3d8bbwe'; $waFam = '5319275A.WhatsAppDesktop_cv1g1gvanyjgm'
function Get-AppxPackage { param($User, $Name, $ErrorAction) $script:StT.AppxUser = $User; foreach ($x in $script:StHave) { if ($x.StartsWith($Name + '_')) { [pscustomobject]@{ PackageFamilyName = $x } } } }
function New-ScheduledTaskAction { param($Execute, $Argument) $script:StT.Exe = $Execute; $script:StT.Arg = $Argument; 'a' }
function New-ScheduledTaskPrincipal { param($UserId, $LogonType, $RunLevel) $script:StT.Who = "$UserId $LogonType $RunLevel"; 'p' }
function New-ScheduledTaskSettingsSet { param([switch]$AllowStartIfOnBatteries, [switch]$DontStopIfGoingOnBatteries, $ExecutionTimeLimit) 's' }
function Register-ScheduledTask { param($TaskName, $Action, $Principal, $Settings, $ErrorAction) $script:StLeft += $TaskName; $script:StT.Reg = 1 + [int]$script:StT.Reg; 'task object' }
function Start-ScheduledTask { param($TaskName, $ErrorAction) $script:StT.N = 0; $script:StT.Name = $TaskName; if ($script:StInstalls) { $script:StHave += $waFam } }
function Stop-ScheduledTask { param($TaskPath, $TaskName, $ErrorAction) }
$script:StLeft = @()
function Unregister-ScheduledTask { param($TaskPath, $TaskName, [switch]$Confirm, $ErrorAction) $script:StLeft = @($script:StLeft | Where-Object { $_ -ne $TaskName }); $script:StT.Unreg = 1 + [int]$script:StT.Unreg }
function Get-ScheduledTask { param($TaskPath, $TaskName, $ErrorAction) if ($TaskPath) { foreach ($x in @($script:StLeft | Where-Object { $_ -like $TaskName })) { [pscustomobject]@{ TaskName = $x } }; return }; [pscustomobject]@{ State = $script:StState[[Math]::Min([int]$script:StT.N, $script:StState.Count - 1)] } }
function Get-ScheduledTaskInfo { param($TaskName, $ErrorAction) $r = $script:StRc[[Math]::Min([int]$script:StT.N, $script:StRc.Count - 1)]; $script:StT.N++; [pscustomobject]@{ LastTaskResult = $r } }
$StorePoll = 0
$oldWinDir = $env:WINDIR; if (-not $env:WINDIR) { $env:WINDIR = $twWork }
$script:StHave = @($wgFam); $script:StRc = @(0x41303, 0x41301, 0); $script:StState = @('Queued', 'Running', 'Ready')
$script:OutT.Clear(); $script:LoggedT.Clear(); $script:LoggedRc = @{}
$rc = Invoke-SoftwareInstall ([ordered]@{ packages = 'whatsapp,git,iftop' })
Check 'store: whatsapp installed next to a Chocolatey package and an unavailable one; exit 0' ($rc -eq 0 -and ($script:OutT -contains 'installed: git whatsapp') -and ($script:OutT -contains 'not available on windows: iftop') -and $script:LoggedT.Count -eq 1) ($script:OutT -join ' | ')
Check 'store: winget runs as the signed-in user, not elevated, with fixed arguments; waited for; the Scheduled Task is deleted' ($script:StT.Who -ceq "$sidA Interactive Limited" -and $script:StT.Exe -like '*System32*cmd.exe' -and $script:StT.Arg -ceq '/d /s /c ""%LOCALAPPDATA%\Microsoft\WindowsApps\winget.exe" install --id 9NKSQGP7F2NH --exact --source msstore --silent --accept-package-agreements --accept-source-agreements --disable-interactivity"' -and $script:StT.N -eq 3 -and $script:StT.Reg -eq 1 -and $script:StT.Unreg -eq 1 -and $script:StT.AppxUser -ceq $sidA) ($script:StT | ConvertTo-Json -Compress)
$script:OutT.Clear()
$rc = Invoke-SoftwareInstall ([ordered]@{ packages = 'whatsapp' })
Check 'store: already there for that person -> already present, winget not run' ($rc -eq 0 -and ($script:OutT -contains 'already present: whatsapp') -and $script:StT.Reg -eq 1)
$script:StHave = @($wgFam, '5319275A.WhatsAppDesktop_0000000000000'); $script:StInstalls = $false; $script:StRc = @(-1978335212); $script:StState = @('Ready'); $script:OutT.Clear()
$rc = Invoke-SoftwareInstall ([ordered]@{ packages = 'whatsapp' })
Check 'store: winget failed (a package of that name from another publisher does not count) -> failed with its exit code, exit 1' ($rc -eq 1 -and ($script:OutT -contains 'failed: whatsapp') -and ($script:OutT -join ' ') -match 'exit code 0x8A150014 and the app is not installed' -and $script:StT.Unreg -eq 2) ($script:OutT -join ' | ')
$script:StHave = @(); $script:OutT.Clear()
$rc = Invoke-SoftwareInstall ([ordered]@{ packages = 'whatsapp' })
Check 'store: no winget for that person -> failed, says so, nothing started' ($rc -eq 1 -and ($script:OutT -join ' ') -match 'winget \(the App Installer' -and $script:StT.Reg -eq 2) ($script:OutT -join ' | ')
$script:StHave = @($wgFam); $script:StRc = @(0x41303); $script:StState = @('Ready'); $StoreStartWait = 0; $script:OutT.Clear()
$rc = Invoke-SoftwareInstall ([ordered]@{ packages = 'whatsapp' })
Check 'store: winget never starts -> failed, the Scheduled Task is deleted' ($rc -eq 1 -and ($script:OutT -join ' ') -match 'did not start' -and $script:StT.Unreg -eq 3) ($script:OutT -join ' | ')
$script:StRc = @(0x41301); $script:StState = @('Running'); $StoreWait = 0; $script:OutT.Clear()
$rc = Invoke-SoftwareInstall ([ordered]@{ packages = 'whatsapp' })
Check 'store: winget does not finish in time -> failed, the Scheduled Task is deleted' ($rc -eq 1 -and ($script:OutT -join ' ') -match 'did not finish' -and $script:StT.Unreg -eq 4) ($script:OutT -join ' | ')
$StoreWait = 1200; $StoreStartWait = 60
Check 'store: every Scheduled Task has its own name' ($script:StT.Name -cmatch '^RemoteHound Store install [0-9a-f]{32}$') $script:StT.Name
$script:StLeft = @('RemoteHound Store install abc', 'RemoteHound Tunnel', 'Other'); Clear-StoreTasks
Check 'store: tasks left by a killed run are stopped and deleted, no others' (($script:StLeft -join '|') -ceq 'RemoteHound Tunnel|Other') ($script:StLeft -join '|')
$script:Killed = @(); $wgArgs = $script:StT.Arg.Substring($script:StT.Arg.IndexOf('install ')).TrimEnd('"')
function Get-CimInstance { param($ClassName, $Filter, $ErrorAction) foreach ($x in @(@(11, ('"C:\x\winget.exe" ' + $wgArgs)), @(12, ('cmd.exe ' + $script:StT.Arg)), @(13, 'winget.exe install --id 9NKSQGP7F2NH'), @(14, 'cmd.exe'), @(15, $null))) { [pscustomobject]@{ ProcessId = $x[0]; CommandLine = $x[1] } } }
function Stop-Process { param($Id, [switch]$Force, $ErrorAction) $script:Killed += $Id }
Clear-StoreTasks
Remove-Item function:Get-CimInstance, function:Stop-Process
Check 'store: winget and cmd left by a killed run are stopped, matched by the exact arguments; no other process' (($script:Killed -join ' ') -ceq '11 12') ($script:Killed -join ' ')
$script:DeskT = @(); $script:OutT.Clear(); $script:LoggedT.Clear()
$rc = Invoke-SoftwareInstall ([ordered]@{ packages = 'whatsapp,git' })
Check 'store: nobody signed in -> listed with the reason, the rest installed, exit 0' ($rc -eq 0 -and ($script:OutT -contains 'not available on windows (nobody is signed in): whatsapp') -and ($script:OutT -contains 'installed: git')) ($script:OutT -join ' | ')
$env:WINDIR = $oldWinDir
function Get-Choco { return $null }
function Install-Chocolatey { throw 'the downloaded Chocolatey installer is not validly signed' }
$script:OutT.Clear(); $script:LoggedT.Clear()
$rc = Invoke-SoftwareInstall ([ordered]@{ packages = 'git,lsof' })
Check 'software.install without Chocolatey and a refused installer: available packages failed, exit 1' ($rc -eq 1 -and ($script:OutT -contains 'failed: git') -and ($script:OutT -contains 'not available on windows: lsof') -and $script:LoggedT.Count -eq 0)
function Get-Choco { throw 'C:\ProgramData\chocolatey is owned by or writable for an account other than SYSTEM and Administrators, so it is not run' }
$script:OutT.Clear()
$rc = Invoke-SoftwareInstall ([ordered]@{ packages = 'git' })
Check 'software.install with an untrusted chocolatey folder: nothing run, failed' ($rc -eq 1 -and ($script:OutT -contains 'failed: git') -and ($script:OutT -join ' ') -match 'not run')
$rc = Invoke-SoftwareUpdate
Check 'software.update with an untrusted chocolatey folder: failed, nothing run' ($rc -eq 1)
function Get-Choco { return (Join-Path $twChoco 'choco.exe') }
[void][IO.Directory]::CreateDirectory($twChoco); [IO.File]::WriteAllText((Join-Path $twChoco '.untrusted'), '')
$script:OutT.Clear(); $script:LoggedT.Clear()
$rc = Invoke-SoftwareInstall ([ordered]@{ packages = 'vscode' })
$rc2 = Invoke-SoftwareUpdate
Check 'the Chocolatey folder is checked before every choco.exe run (untrusted -> nothing run)' ($rc -eq 1 -and $rc2 -eq 1 -and $script:LoggedT.Count -eq 0 -and ($script:OutT -contains 'failed: vscode'))
Remove-Item -LiteralPath (Join-Path $twChoco '.untrusted') -Force
function Get-Choco { return $null }
$script:OutT.Clear()
$rc = Invoke-SoftwareUpdate
Check 'software.update without Chocolatey: "Nothing to update with", exit 0' ($rc -eq 0 -and ($script:OutT -join ' ') -match 'Nothing to update with')
function Get-Choco { return (Join-Path $twChoco 'choco.exe') }
$script:LoggedT.Clear(); $script:LoggedRc = @{ 'all' = 1641 }
$rc = Invoke-SoftwareUpdate
Check 'software.update: choco upgrade all -y (1641 counts as success)' ($rc -eq 0 -and $script:LoggedT[0] -eq ('choco.exe upgrade all -y --no-progress --cache-location=' + $env:TEMP))
$script:LoggedT.Clear(); $script:LoggedRc = @{}
$rd = Join-Path $twWork 'rst'; [void][IO.Directory]::CreateDirectory($rd)
$rc = Invoke-SystemRestart $rd ([ordered]@{ delay_minutes = '5'; force = 'false' })
Check 'system.restart: shutdown.exe /r /t 300 (planned), then the restarting marker' ($rc -eq 0 -and $script:LoggedT[0] -like 'shutdown.exe /r /t 300 /d p:4:1 /c RemoteHound: restarting in 5 minute(s)' -and (Test-Path (Join-Path $rd 'restarting')))

# logs.errors (protocol 12.11): the event logs read through a stub, summarised here.
function New-Ev([string]$When, [string]$Provider, [int]$Id, [string]$Message) {
    return [pscustomobject]@{ TimeCreated = [datetime]::ParseExact($When, 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture); ProviderName = $Provider; Id = $Id; Message = $Message }
}
$script:EvT = @(); $script:EvSleep = 0; $script:EvThrow = $null; $script:EvArgs = $null
function Get-RhWinEvents([datetime]$Since, [int]$Max) {
    $script:EvArgs = @{ Since = $Since; Max = $Max }
    if ($script:EvThrow -eq 'none') { Write-Error -ErrorId 'NoMatchingEventsFound' -Message 'No events were found that match the specified selection criteria.' -ErrorAction Stop }
    if ($script:EvThrow -eq 'denied') { throw 'Attempted to perform an unauthorized operation.' }
    foreach ($e in ($script:EvT | Select-Object -First $Max)) { if ($script:EvSleep) { Start-Sleep -Milliseconds $script:EvSleep }; $e }
}
# newest first, as Get-WinEvent returns them
$script:EvT = @(
    (New-Ev '2026-11-30 09:30:00' 'Service Control Manager' 7031 "The Print Spooler service terminated unexpectedly.  It has done this 3 time(s).`r`nThe following corrective action will be taken in 60000 milliseconds."),
    (New-Ev '2026-11-30 09:00:00' 'Microsoft-Windows-Kernel-Power' 41 'The system has rebooted without cleanly shutting down first.'),
    (New-Ev '2026-11-30 08:30:00' 'Application Error' 1000 'Faulting application name: app.exe, version: 1.2.3.4, faulting module C:\Program Files\App\x.dll, exception code 0xc0000005'),
    (New-Ev '2026-11-30 08:00:00' 'Service Control Manager' 7031 "The Print Spooler service terminated unexpectedly.  It has done this 1 time(s).`r`nThe following corrective action will be taken in 90000 milliseconds."),
    (New-Ev '2026-11-30 07:00:00' 'Service Control Manager' 7000 ''),
    (New-Ev '2026-11-30 06:00:00' "Evil`e[2J`aSource" 1 ("Line with`ttab and`e]0;title`a bell, C1" + [char]0x9B + "2J, bidi" + [char]0x202E + "desrever" + [char]0x2028 + "sep"))
)
$script:OutT.Clear()
$t0 = Get-Date
$rc = Invoke-LogsErrors ([ordered]@{ hours = '6' })
$lgOut = $script:OutT -join "`n"
Check 'logs.errors: done 0, last 6 hours asked of the System and Application logs, at most 10000 events' ($rc -eq 0 -and $script:EvArgs.Max -eq 10000 -and [Math]::Abs((($t0.AddHours(-6)) - $script:EvArgs.Since).TotalSeconds) -lt 60 -and $lgOut -match 'the last 6 hours on this computer \(from the System and Application event logs') $lgOut
Check 'logs.errors: counts and time span, oldest to newest' ($lgOut -match '(?m)^Entries: 6 \(2026-11-30 06:00:00 to 2026-11-30 09:30:00\)$') $lgOut
Check 'logs.errors: top sources by count' ($lgOut -match '(?m)^      3  Service Control Manager$' -and $lgOut -match '(?m)^      1  Microsoft-Windows-Kernel-Power$') $lgOut
Check 'logs.errors: repeats grouped (numbers replaced), with first and last seen' ($lgOut -match '(?m)^      2  2026-11-30 08:00:00 \.\. 2026-11-30 09:30:00  Service Control Manager: \[event <n>\] The Print Spooler service terminated unexpectedly\. It has done this <n> time\(s\)\. The following corrective action will be taken in <n> mill') $lgOut
Check 'logs.errors: paths and hex codes replaced' ($lgOut -match 'Application Error: \[event <n>\] Faulting application name: app\.exe, version: <id> faulting module <path> Files\\App\\x\.dll, exception code <hex>') $lgOut
Check 'logs.errors: an event without text says so' ($lgOut -match '\[event 7000\] \(no message text\)') $lgOut
Check 'logs.errors: no escape, bell, tab, C1, line separator or bidi characters reach the output' ($lgOut -notmatch "[`e`a`t]" -and $lgOut -notmatch '[\u0080-\u009F\u2028\u2029\u202A-\u202E\u2066-\u2069]' -and $lgOut -match 'C12J, bididesreversep') $lgOut
Check 'logs.errors: the latest entries, as written (oldest first)' ($lgOut -match '(?m)^Latest 6 entries' -and $script:OutT[-1] -like '2026-11-30 09:30:00 Service Control Manager: `[event 7031`] The Print Spooler service terminated unexpectedly. It has done this 3 time(s). The following corrective action will be taken in 60000 milliseconds.') $lgOut
# Several lines: the first is often only a heading, the error itself is below it.
$savedEv = $script:EvT
$script:EvT = @(
    (New-Ev '2026-11-30 09:10:00' 'App' 5 "Install failed.`r`n`r`n  Reason:`tdisk full`nFORGED 2026-11-30 09:11:00 x"),
    (New-Ev '2026-11-30 09:00:00' 'App' 5 "Install failed.`r`n`r`n  Reason:`taccess denied"),
    (New-Ev '2026-11-30 08:00:00' 'Huge' 6 (('y' * 300000) + "`r`nend"))
)
$script:OutT.Clear()
$rc = Invoke-LogsErrors ([ordered]@{ hours = '24' })
$lgOut = $script:OutT -join "`n"
Check 'logs.errors: a message of several lines is one line, with the error below the heading' ($rc -eq 0 -and $lgOut -match '(?m)^2026-11-30 09:00:00 App: \[event 5\] Install failed\. Reason: access denied$' -and $lgOut -match '(?m)^2026-11-30 09:10:00 App: \[event 5\] Install failed\. Reason: disk full FORGED ') $lgOut
Check 'logs.errors: the same heading with different errors below is two messages; a line in a message cannot start an output line' (@($script:OutT | Where-Object { $_ -match '^ +1  2026.*App: \[event <n>\] Install failed\. Reason: ' }).Count -eq 2 -and $lgOut -notmatch '(?m)^FORGED') $lgOut
Check 'logs.errors: a 300 KB message is cut' (@($script:OutT | Where-Object { $_.Length -gt 300 }).Count -eq 0) $lgOut
$script:EvT = $savedEv
$script:EvThrow = 'none'; $script:OutT.Clear()
$rc = Invoke-LogsErrors ([ordered]@{ hours = '24' })
Check 'logs.errors: no matching events -> done 0, says so' ($rc -eq 0 -and ($script:OutT -join "`n") -match 'No error or fault entries in the last 24 hours\.' -and ($script:OutT -join "`n") -notmatch 'Top sources') ($script:OutT -join ' | ')
$script:EvThrow = 'denied'; $script:OutT.Clear()
$rc = Invoke-LogsErrors ([ordered]@{ hours = '24' })
Check 'logs.errors: the event logs cannot be read -> exit 1, says why' ($rc -eq 1 -and ($script:OutT -join ' ') -match '^failed: the event logs could not be read: Attempted') ($script:OutT -join ' | ')
$script:EvThrow = $null
# Bounded: more events than read, many different sources and messages.
$savedMax = $LgMax; $LgMax = 60
$script:EvT = @(for ($i = 0; $i -lt 80; $i++) { New-Ev ('2026-11-30 09:{0:d2}:00' -f ($i % 60)) ('Provider{0}' -f ($i % 30)) $i ('unique failure {0} in {1}' -f $i, ('x' * 400)) })
$script:OutT.Clear()
$rc = Invoke-LogsErrors ([ordered]@{ hours = '24' })
$lgOut = $script:OutT -join "`n"
$secSrc = @($script:OutT[($script:OutT.IndexOf('Top sources (entries, source):') + 1)..($script:OutT.Count - 1)] | ForEach-Object { $_ } )
Check 'logs.errors: capped at the newest N events, said so' ($rc -eq 0 -and $lgOut -match '(?m)^Entries: 60 ' -and $lgOut -match 'only the newest 60 entries were read') $lgOut
Check 'logs.errors: top 15 sources, top 15 messages, 20 latest, no line over 300 characters, under 32 KiB' ((@($script:OutT | Where-Object { $_ -match '^ +[0-9]+  Provider[0-9]+$' }).Count -eq 15) -and (@($script:OutT | Where-Object { $_ -match '^ +[0-9]+  2026-' }).Count -eq 15) -and (@($script:OutT | Where-Object { $_ -match '^2026-' }).Count -eq 20) -and (@($script:OutT | Where-Object { $_.Length -gt 300 }).Count -eq 0) -and $lgOut.Length -lt 32768) $lgOut
$LgMax = $savedMax
# The time limit: reading stops, what was read is summarised.
$savedTime = $LgTime; $LgTime = 1; $script:EvSleep = 400
$script:EvT = @(for ($i = 0; $i -lt 10; $i++) { New-Ev ('2026-11-30 09:{0:d2}:00' -f $i) 'Slow' $i 'slow event' })
$script:OutT.Clear(); $t0 = Get-Date
$rc = Invoke-LogsErrors ([ordered]@{ hours = '24' })
$took = ((Get-Date) - $t0).TotalSeconds
$lgOut = $script:OutT -join "`n"
Check 'logs.errors: reading stops at the time limit; done 0, says so, summarises what was read' ($rc -eq 0 -and $took -lt 4 -and $lgOut -match 'reading the log stopped after 1 seconds' -and $lgOut -match '(?m)^Entries: [1-4] ') "took=$took $lgOut"
$LgTime = $savedTime; $script:EvSleep = 0

# _exec gives the task (and choco, and the Chocolatey installer) a private TEMP inside the run folder.
$savedTemp = $env:TEMP; $savedTmp = $env:TMP
[void](Initialize-TaskDirs)
$xd = Join-Path $Runs 'run_tmp001'; [void][IO.Directory]::CreateDirectory((Join-Path $xd 'work'))
[IO.File]::WriteAllText((Join-Path $xd 'payload.json'), (New-Payload 'run_tmp001' 'software.update' @{}))
function Invoke-SoftwareUpdate { Write-Out ('TEMP=' + $env:TEMP + ' TMP=' + $env:TMP); return 0 }
$script:OutT.Clear()
$rc = Invoke-Exec 'run_tmp001'
$want = Join-Path (Join-Path $xd 'work') 'tmp'
Check '_exec: TEMP and TMP point at the run''s own work\tmp (not the shared system temp)' ($rc -eq 0 -and ($script:OutT -contains ('TEMP=' + $want + ' TMP=' + $want)) -and (Test-Path -LiteralPath $want)) ($script:OutT -join ' ')
$env:TEMP = $savedTemp; $env:TMP = $savedTmp
Set-Location -LiteralPath $twWork

# ---- tunnel.ps1: agent v2 line, control lines --------------------------------------------------
$twTunnel = [System.Management.Automation.Language.Parser]::ParseInput((Get-Embedded '$tunnelPs1'), [ref]$null, [ref]$null)
foreach ($f in $twTunnel.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in 'Get-TaskLevel', 'Get-AgentArgs', 'Invoke-ControlLine' }, $false)) {
    . ([scriptblock]::Create($f.Extent.Text))
}
$TasksPs1 = $twRunnerPath; $TasksConf = $TConf
$script:RunnerStarts = New-Object System.Collections.ArrayList
$script:TunnelLog = New-Object System.Collections.ArrayList
function Write-Log([string]$Level, [string]$Message) { [void]$script:TunnelLog.Add("$Level $Message") }
$script:SystemT = $true
function Test-RhSystem { return $script:SystemT }
$script:Started = New-Object System.Collections.ArrayList
function Start-Runner([string[]]$RunnerArgs) { if ($script:TasksOn) { [void]$script:Started.Add(($RunnerArgs -join ' ')) } }
$tc = @{ RH_DEVICE_ID = 'dev_test01'; RH_SSH_HOST = 'rh.example.com'; RH_CLIENT_VERSION = '3'; ServicesCsv = 'rdp:3389,ssh:22' }
$env:COMPUTERNAME = 'PC-1'
[IO.File]::WriteAllText($TConf, "RH_TASKS=catalog`nRH_TASKS_PAUSED=0`n")
$line = (Get-AgentArgs $tc (Get-TaskLevel)) -join ' '
Check 'tunnel: SYSTEM install at catalog logs in with agent v2 ... tasks=catalog' ($line -ceq 'dev_test01@rh.example.com agent v2 os=windows ver=3 host=PC-1 services=rdp:3389,ssh:22 tasks=catalog') $line
[IO.File]::WriteAllText($TConf, "RH_TASKS=catalog`nRH_TASKS_PAUSED=1`n")
Check 'tunnel: paused reports tasks=off' ((Get-TaskLevel) -eq 'off')
[IO.File]::WriteAllText($TConf, "RH_TASKS=custom`nRH_TASKS_PAUSED=0`n")
Check 'tunnel: anything but catalog reports tasks=off' ((Get-TaskLevel) -eq 'off')
[IO.File]::WriteAllText($TConf, "RH_TASKS=catalog`nRH_TASKS_PAUSED=0`n")
$script:Started.Clear()
foreach ($l in @('ok dev_test01', 'task run_abc123def456', 'task run_BAD', 'task run_abc123; calc', 'ping', 'ok dev_other1', 'task  run_abc123')) { Invoke-ControlLine $l 'dev_test01' }
Check 'tunnel: "ok <id>" starts flush, "task <run-id>" starts run, nothing else starts anything' (($script:Started -join '|') -ceq 'flush|run run_abc123def456') ($script:Started -join '|')
$script:SystemT = $false; $script:Started.Clear()
$lvl = Get-TaskLevel
Invoke-ControlLine 'task run_abc123def456' 'dev_test01'
Check 'tunnel: a per-user install (not SYSTEM) reports tasks=off and ignores task lines' ($lvl -eq 'off' -and $script:Started.Count -eq 0)
$script:SystemT = $true; [void](Get-TaskLevel); $script:Started.Clear(); $script:RunnerStarts.Clear()
for ($i = 0; $i -lt 15; $i++) { Invoke-ControlLine ('task run_flood{0:d4}' -f $i) 'dev_test01' }
Check 'tunnel: a flood of task lines starts at most 10 runners a minute' ($script:Started.Count -eq 10 -and @($script:TunnelLog | Where-Object { $_ -like 'WARN too many task lines*' }).Count -eq 5)

# ---- bootstrap: RH_TASKS at enrolment ---------------------------------------------------------------
function Fail([string]$Text) { throw ('RH:' + $Text) }
function Clean([string]$Text, [int]$Max) { if ($Text.Length -gt $Max) { return $Text.Substring(0, $Max) }; return $Text }
$f = $twAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-RhTasksChoice' }, $true)
. ([scriptblock]::Create($f[0].Extent.Text))
$res = @()
foreach ($v in @('', 'off', 'catalog', 'custom', 'Catalog', 'all', 'catalog;x')) { try { $res += ('{0}={1}' -f $v, (Get-RhTasksChoice $v)) } catch { $res += ('{0}=!' -f $v) } }
Check 'bootstrap: RH_TASKS accepts off|catalog (default none); custom and anything else stop the script' (($res -join ' ') -ceq '= off=off catalog=catalog custom=! Catalog=! all=! catalog;x=!') ($res -join ' ')
# The code: filled in by the server, else $env:RH_PROVISION_CODE (protocol section 1b).
foreach ($n in 'Test-Value', 'Get-RhCode') {
    $f = $twAst.FindAll({ param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }, $true)
    . ([scriptblock]::Create($f[0].Extent.Text))
}
$pc = 'rhp' + '_' + ('a2' * 16)
Check 'bootstrap: a code filled in by the server wins over RH_PROVISION_CODE' ((Get-RhCode 'k7q2mx' $pc) -ceq 'k7q2mx')
Check 'bootstrap: without one, the code comes from RH_PROVISION_CODE (spaces, newline and case forgiven)' ((Get-RhCode '' $pc) -ceq $pc -and (Get-RhCode '' (' ' + $pc.ToUpperInvariant() + "`r`n")) -ceq $pc)
$res = @()
foreach ($v in @($null, '', '  ', 'k7q2mx', ($pc + 'a'), $pc.Substring(0, 35), ($pc.Substring(0, 35) + "'"))) {
    try { [void](Get-RhCode '' $v); $res += 'accepted' } catch { $m = $_.Exception.Message; $res += $(if ($m -notlike 'RH:RH_PROVISION_CODE *') { 'other' } elseif ($v -and $v.Trim() -and $m.Contains($v)) { 'printed' } else { '!' }) }
}
Check 'bootstrap: a missing or wrong RH_PROVISION_CODE stops the script and is never printed' (($res -join '') -ceq '!!!!!!!') ($res -join ' ')
$bsText = [IO.File]::ReadAllText($twBootstrap)
Check 'bootstrap: a connected install sets exit status 0 (build scripts test $LASTEXITCODE)' ($bsText -cmatch '\$global:LASTEXITCODE = 0[^\n]*\n\s+return\r?\n')
Check 'bootstrap: the code goes to Invoke-RestMethod as a stream (module logging writes text and byte parameters to a log)' ($bsText.Contains('-Body $bodyStream ') -and $bsText -cnotmatch '-Body (\(|\$json)')
Check "bootstrap: ClientVersion is 13" ($bsText -cmatch "\`$ClientVersion = '13'")

# ---- security.posture (protocol 12.13): Defender, Security Center, firewall, BitLocker, through a stub ----
Check 'catalog: security.posture is in the Windows catalog, takes no parameters, is idempotent' ($TaskParams.ContainsKey('security.posture') -and @($TaskParams['security.posture']).Count -eq 0 -and (Test-Idempotent 'security.posture') -and (Params 'security.posture' @{}).Err -eq '')
Check 'params: security.posture refuses any parameter' ((Params 'security.posture' @{ deep = 'true' }).Err -match "unknown parameter 'deep'")
$realTimed = ${function:Invoke-RhTimed}
$t0 = Get-Date; $tr = & $realTimed 'x' 1 'Start-Sleep -Seconds 20'; $took = ((Get-Date) - $t0).TotalSeconds
Check 'posture: a query past its time limit is stopped, reported as timeout' ($tr.Err -eq 'timeout' -and -not $tr.Ok -and $took -lt 5) "took=$took err=$($tr.Err)"
$tr = & $realTimed 'x' 5 'Get-RhNoSuchCmdlet -ErrorAction Stop'
Check 'posture: a cmdlet this edition lacks is reported as notfound' ($tr.Err -eq 'notfound') $tr.Err
$tr = & $realTimed 'x' 5 '1; 2'
Check 'posture: a query that answers in time returns its output' ($tr.Ok -and @($tr.Out).Count -eq 2) ($tr | ConvertTo-Json -Compress)
$now = Get-Date
$script:PsAns = @{}
function Invoke-RhTimed([string]$Name, [int]$Seconds, [string]$Command) {
    $script:PsCalls += , $Command
    $k = 'Get-CimInstance'; if ($Command -cmatch 'Get-(Mp[A-Za-z]+|NetFirewallProfile|BitLockerVolume)') { $k = $Matches[0] }      # a reader: by its cmdlet
    if ($script:PsAns.ContainsKey($k)) { return $script:PsAns[$k] }
    return @{ Ok = $false; Out = @(); Err = 'notfound' }
}
function Ok($o) { return @{ Ok = $true; Out = @($o); Err = '' } }
function PsRun([string]$Id) {
    $script:OutT.Clear(); $script:PsCalls = @()
    $rc = Invoke-Posture $Id
    $all = $script:OutT -join "`n"
    $lines = @($script:OutT | Where-Object { $_ -like 'RH-POSTURE-V1 *' })
    $j = $null; if ($lines.Count -eq 1 -and $lines[0].StartsWith("RH-POSTURE-V1 $Id {")) { $j = $lines[0].Substring(("RH-POSTURE-V1 $Id ").Length) | ConvertFrom-Json }
    return @{ Rc = $rc; All = $all; Lines = $lines.Count; J = $j; Raw = $(if ($lines.Count) { $lines[0] } else { '' }) }
}
$U = 'C:' + [char]92 + 'Users' + [char]92 + 'ada' + [char]92
$script:PsAns['Get-MpComputerStatus'] = Ok ([pscustomobject]@{ AMRunningMode = 'Normal'; AntivirusEnabled = $true; AMServiceEnabled = $true; RealTimeProtectionEnabled = $true; IsTamperProtected = $false
    AntivirusSignatureVersion = '1.421.1234.0'; AntivirusSignatureLastUpdated = $now.AddHours(-5).AddMinutes(-1); QuickScanEndTime = $now.AddHours(-30).AddMinutes(-1); FullScanEndTime = [datetime]'1601-01-01' })
$script:PsAns['Get-CimInstance'] = Ok @([pscustomobject]@{ displayName = 'Windows Defender'; productState = 397568 })
$script:PsAns['Get-MpThreat'] = Ok @(
    [pscustomobject]@{ ThreatID = 2147519003; ThreatName = 'Virus:DOS/EICAR_Test_File'; IsActive = $false; DidThreatExecute = $false },
    [pscustomobject]@{ ThreatID = 2147735505; ThreatName = 'Trojan:Win32/Wacatac.B!ml'; IsActive = $true; DidThreatExecute = $true },
    [pscustomobject]@{ ThreatID = 2147700001; ThreatName = 'Trojan:Win32/Old.A'; IsActive = $false; DidThreatExecute = $true },
    [pscustomobject]@{ ThreatID = 2147700002; ThreatName = ($U + 'evil.exe'); IsActive = $true; DidThreatExecute = $true },
    [pscustomobject]@{ ThreatID = 2147700003; ThreatName = 'Backdoor:Win32/Fail.A'; IsActive = $false; DidThreatExecute = $true })
$script:PsAns['Get-MpThreatDetection'] = Ok @(
    [pscustomobject]@{ ThreatID = 2147519003; ThreatStatusID = 3; InitialDetectionTime = $now.AddDays(-3); LastThreatStatusChangeTime = $now.AddDays(-3); Resources = @('file:_' + $U + 'Downloads' + [char]92 + 'eicar.com') },
    [pscustomobject]@{ ThreatID = 2147519003; ThreatStatusID = 3; InitialDetectionTime = $now.AddDays(-2); LastThreatStatusChangeTime = $now.AddDays(-2); Resources = @('file:_' + $U + 'Documents' + [char]92 + 'secret-plans.docx') },
    [pscustomobject]@{ ThreatID = 2147735505; ThreatStatusID = 1; InitialDetectionTime = $now.AddHours(-1); LastThreatStatusChangeTime = $now.AddHours(-1); Resources = @('file:_' + $U + 'x.exe') },
    [pscustomobject]@{ ThreatID = 2147700001; ThreatStatusID = 4; InitialDetectionTime = $now.AddDays(-40); LastThreatStatusChangeTime = $now.AddDays(-40) },
    [pscustomobject]@{ ThreatID = 2147700003; ThreatStatusID = 103; InitialDetectionTime = $now.AddDays(-60); LastThreatStatusChangeTime = $now.AddDays(-60) })
$script:PsAns['Get-NetFirewallProfile'] = Ok @([pscustomobject]@{ Name = 'Domain'; Enabled = 'True' }, [pscustomobject]@{ Name = 'Private'; Enabled = 'True' }, [pscustomobject]@{ Name = 'Public'; Enabled = 'False' })
$script:PsAns['Get-BitLockerVolume'] = Ok ([pscustomobject]@{ MountPoint = 'C:'; ProtectionStatus = 'On' })
$r = PsRun 'run_pswin01'
$j = $r.J
Check 'posture (Windows): done 0, exactly one line with the run ID, valid JSON within 8000 bytes' ($r.Rc -eq 0 -and $r.Lines -eq 1 -and $null -ne $j -and $j.v -eq 1 -and $Utf8.GetByteCount($r.Raw) -lt 8100) $r.All
Check 'posture (Windows): Defender on, real-time on, tamper off, signature version and ages; a never-run full scan left out' ($j.av_product -eq 'Microsoft Defender' -and $j.av_state -eq 'on' -and $j.av_realtime -eq 'on' -and $j.av_tamper -eq 'off' -and $j.av_sig_version -eq '1.421.1234.0' -and $j.av_sig_age_hours -eq 5 -and $j.quick_scan_age_hours -eq 30 -and $null -eq $j.full_scan_age_hours) $r.Raw
$names = @($j.threats | ForEach-Object { $_.name })
Check 'posture (Windows): active and failed threats first (whatever their age), then recent ones; old remediated left out; a path-like name counted as unrecognised-name' ($j.threats_total -eq 4 -and ($names -join '|') -ceq 'Trojan:Win32/Wacatac.B!ml|Backdoor:Win32/Fail.A|unrecognised-name|Virus:DOS/EICAR_Test_File') $r.Raw
$w = $j.threats[0]; $fl = $j.threats[1]; $e = $j.threats[3]
Check 'posture (Windows): states, executed, counts and times from the detections' ($w.state -eq 'active' -and $w.executed -eq $true -and $w.count -eq 1 -and $fl.state -eq 'failed' -and $e.state -eq 'remediated' -and $e.executed -eq $false -and $e.count -eq 2 -and [Math]::Abs($e.last_unix - [DateTimeOffset]::new($now.AddDays(-2)).ToUnixTimeSeconds()) -le 1 -and $j.window_days -eq 14) $r.Raw
Check 'posture (Windows): firewall on for some profiles -> partial; BitLocker on' ($j.firewall -eq 'partial' -and $j.encryption -eq 'on' -and $null -eq $j.errors) $r.Raw
Check 'posture (Windows): no file path, user name or Resources leave the computer' (-not $r.All.Contains([string][char]92) -and $r.All -notmatch 'ada|Users|Downloads|secret|eicar\.com|Resources') $r.All
$okQ = @($RhRead.Values) + @($RhRead.encryption.Replace('DRIVE', 'C:'), 'Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop')
Check 'posture (Windows): only read-only queries ran' (@($script:PsCalls | Where-Object { $okQ -cnotcontains $_ }).Count -eq 0 -and @($okQ | Where-Object { $_ -cmatch '\b(Set|Start|Stop|Remove|New|Add|Update|Clear|Enable|Disable)-(?!Object Microsoft\.Management)' }).Count -eq 0 -and ($RhRead.smb -creplace 'GetConfiguration', '') -cnotmatch 'MethodName \S') ($script:PsCalls -join ' | ')
Check 'posture (Windows): the firewall as it applies, Group Policy included (ActiveStore), both ways to read it' ($script:PsCalls -ccontains $RhRead.firewall -and $RhRead.firewall.Contains("SetCustomOption('PolicyStore', 'ActiveStore', ") -and $RhRead.firewall.Contains('Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop'))
# The readers' own text: the class first; the cmdlet, whose module logs megabytes, only when that fails.
$rdOld = @{ status = 'Get-MpComputerStatus'; threats = 'Get-MpThreat'; detections = 'Get-MpThreatDetection'; preference = 'Get-MpPreference'; tasks = 'Get-ScheduledTask'; tcp = 'Get-NetTCPConnection'; udp = 'Get-NetUDPEndpoint'; smb = 'Get-SmbServerConfiguration'; firewall = 'Get-NetFirewallProfile'; encryption = 'Get-BitLockerVolume' }
$rdBad = @(); $rdPre = 'function Get-CimInstance { [CmdletBinding()] param($Namespace, $ClassName, $Filter) CIMBODY }; function Invoke-CimMethod { [CmdletBinding()] param($Namespace, $ClassName, $MethodName) CIMBODY }; '
foreach ($n in $RhRead.Keys) {
    $olds = 'function ' + $rdOld[$n] + ' { [CmdletBinding()] param($PolicyStore, $State, $MountPoint) [pscustomobject]@{ From = "old"; Name = "Public"; Enabled = "True" } }; '
    $new = '[pscustomobject]@{ From = "new"; Output = [pscustomobject]@{ From = "new"; EnableSMB1Protocol = $false } }'; $txt = $RhRead[$n]
    $a = & $realTimed 'x' 20 ($rdPre.Replace('CIMBODY', $new) + $olds + $txt); $c = & $realTimed 'x' 20 ($rdPre.Replace('CIMBODY', 'Write-Error "Invalid class"') + $olds + $txt)
    $e = & $realTimed 'x' 20 ($rdPre.Replace('CIMBODY', '') + $olds + $txt); $g = & $realTimed 'x' 20 ($rdPre.Replace('CIMBODY', 'throw "x"') + $txt)
    # The firewall needs Windows' own class library, and the drive's reader the module's folder: here both fall back.
    $w = 'new'; if ($n -in 'firewall', 'encryption') { $w = 'old' }; $w2 = 'old'; if ($n -in 'threats', 'detections') { $w2 = '' }
    $fa = @($a.Out)[0].From; if ($n -eq 'firewall') { $fa = $(if (@($a.Out)[0].Enabled -ceq 'True') { 'old' }) }; $fc = @($c.Out)[0].From; $fe = [string]@($e.Out)[0].From; if ($n -eq 'firewall') { $fc = $fa; $fe = $fa }
    if (-not $a.Ok -or $fa -cne $w -or -not $c.Ok -or $fc -cne 'old' -or -not $e.Ok -or $fe -cne $w2 -or $g.Ok -or $g.Err -cne 'notfound') { $rdBad += "${n}: $fa/$fc/$fe/$($g.Err) $($a.Err)" }
}
Check 'readers: the class is asked first, the cmdlet when that fails or gives nothing where something must be; neither there -> notfound' ($rdBad.Count -eq 0) ($rdBad -join '; ')
$saveDet = $script:PsAns['Get-MpThreatDetection']; $saveThr = $script:PsAns['Get-MpThreat']
$script:PsAns['Get-MpThreat'] = Ok @([pscustomobject]@{ ThreatID = 2147711111; ThreatName = 'Trojan:Win32/Undated.A'; IsActive = $false; DidThreatExecute = $true })
$script:PsAns['Get-MpThreatDetection'] = Ok @([pscustomobject]@{ ThreatID = 2147711111; ThreatStatusID = 102; InitialDetectionTime = $null; LastThreatStatusChangeTime = $null })
$r = PsRun 'run_pswin06'; $j = $r.J
Check 'posture (Windows): a failed removal with no detection time stays failed (never dropped as unknown)' ($j.threats_total -eq 1 -and $j.threats[0].name -eq 'Trojan:Win32/Undated.A' -and $j.threats[0].state -eq 'failed' -and $null -eq $j.threats[0].last_unix) $r.Raw
$script:PsAns['Get-MpThreatDetection'] = $saveDet; $script:PsAns['Get-MpThreat'] = $saveThr
# Defender passive, another product in charge: that product, no Defender details.
$script:PsAns['Get-MpComputerStatus'] = Ok ([pscustomobject]@{ AMRunningMode = 'Passive Mode'; AntivirusEnabled = $true; AMServiceEnabled = $true; RealTimeProtectionEnabled = $false })
$script:PsAns['Get-CimInstance'] = Ok @([pscustomobject]@{ displayName = 'Windows Defender'; productState = 393472 }, [pscustomobject]@{ displayName = 'Contoso AV <Pro>'; productState = 266240 })
$r = PsRun 'run_pswin02'; $j = $r.J
Check 'posture (Windows): Defender passive and another product on -> that product, on; no real-time or tamper facts' ($j.av_product -eq 'Contoso AV Pro' -and $j.av_state -eq 'on' -and $null -eq $j.av_realtime -and $null -eq $j.av_tamper) $r.Raw
$script:PsAns['Get-CimInstance'] = Ok @([pscustomobject]@{ displayName = 'Windows Defender'; productState = 393472 }, [pscustomobject]@{ displayName = 'Bitdefender Antivirus Plus'; productState = 266240 })
$r = PsRun 'run_pswin05'; $j = $r.J
Check 'posture (Windows): Bitdefender is another product, not Defender (exact name, case-sensitive)' ($j.av_product -eq 'Bitdefender Antivirus Plus' -and $j.av_state -eq 'on') $r.Raw
# No Defender, no Security Center (Windows Server without the feature), no BitLocker module.
$script:PsAns.Remove('Get-MpComputerStatus'); $script:PsAns['Get-CimInstance'] = @{ Ok = $false; Out = @(); Err = 'Invalid namespace' }; $script:PsAns.Remove('Get-BitLockerVolume')
$r = PsRun 'run_pswin03'; $j = $r.J
Check 'posture (Windows Server, no Defender): av_state absent, no threats list (unknown, never clean), says so, no errors' ($r.Rc -eq 0 -and $j.av_state -eq 'absent' -and $null -eq $j.av_product -and $null -eq $j.threats -and $null -eq $j.errors -and $null -eq $j.encryption -and $r.All -match 'Microsoft Defender is not on this computer') $r.Raw
# Queries that time out or fail are named; the rest is still reported.
$script:PsAns['Get-MpComputerStatus'] = @{ Ok = $false; Out = @(); Err = 'timeout' }
$script:PsAns['Get-NetFirewallProfile'] = @{ Ok = $false; Out = @(); Err = 'Access denied' }
$r = PsRun 'run_pswin04'; $j = $r.J
Check 'posture (Windows): a timed-out Defender query and a failed firewall query -> errors defender_timeout,firewall; done 0' ($r.Rc -eq 0 -and $j.errors -ceq 'defender_timeout,firewall' -and $null -eq $j.av_state -and $null -eq $j.firewall -and $r.All -match 'Some facts could not be read') $r.Raw
${function:Invoke-RhTimed} = $realTimed

# ---- security.scan (protocol 12.15): scan_ps1.ps1, in this scope, with these stubs -------------------
. (Join-Path $PSScriptRoot 'scan_ps1.ps1')
${function:Invoke-RhTimed} = $realTimed

# ---- the runner as its own process (not dot-sourced): exit codes -----------------------------------
$pp = New-RedirectedProcess $pwsh ('-NoProfile -NonInteractive -File {0} status' -f (Quote $twRunnerPath)) $twWork
$ppOut = $pp.StandardOutput.ReadToEnd(); $pp.WaitForExit()
Check 'process: remotehound-tasks.ps1 status prints the level, exit 0' ($pp.ExitCode -eq 0 -and $ppOut -match 'Device tasks: level') "rc=$($pp.ExitCode) $ppOut"
$pp = New-RedirectedProcess $pwsh ('-NoProfile -NonInteractive -File {0} enable catalog' -f (Quote $twRunnerPath)) $twWork
$ppErr = $pp.StandardError.ReadToEnd(); $pp.WaitForExit()
Check 'process: enable without Administrator rights exits 1 and says why' ($pp.ExitCode -eq 1 -and $ppErr -match 'Administrator PowerShell') "rc=$($pp.ExitCode) $ppErr"
$pp = New-RedirectedProcess $pwsh ('-NoProfile -NonInteractive -File {0} nonsense' -f (Quote $twRunnerPath)) $twWork
$null = $pp.StandardError.ReadToEnd(); $pp.WaitForExit()
Check 'process: an unknown command exits 2' ($pp.ExitCode -eq 2)

if ($script:twFails -gt 0) { exit 1 }
exit 0

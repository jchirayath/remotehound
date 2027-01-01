# More services on Windows (ADR-0021 5e, protocol section 14): tests for
# remotehound-services.ps1 and the services parts of tunnel.ps1, both extracted
# from bootstrap.ps1. Runs under pwsh 7 on any OS (the code targets Windows
# PowerShell 5.1); what only works on Windows (admin check, ACLs, WMI, name
# lookups) is replaced by stubs. Name lookups answer from a file of lines
# "<name> <address>", the same file the sh tests' getent stub reads.
# Prints "OK <name>" / "ERR <name> <detail>"; exit 1 on any ERR.
# It also writes parity cases into <work>/parity for client/test/services.sh,
# which runs the same inputs through the sh client and compares:
#   wd-<n>.conf / wd-<n>.resolve / wd-<n>.out   a services.conf, the lookups, and
#                                               the svc= line and -R list tunnel.ps1 built
#   cmd.seq / cmd.resolve / cmd.conf            commands run in order, and the services.conf they left
# Usage: pwsh -NoProfile -File services_ps1.ps1 <bootstrap.ps1> <empty work dir>
$ErrorActionPreference = 'Stop'
$swBootstrap = $args[0]
$swWork = $args[1]
$script:swFails = 0
function Check([string]$Name, [bool]$Cond, [string]$Detail = '') {
    if ($Cond) { [Console]::Out.WriteLine("OK $Name") }
    else { [Console]::Out.WriteLine("ERR $Name $Detail"); $script:swFails++ }
}

$swTokens = $null; $swErrors = $null
$swAst = [System.Management.Automation.Language.Parser]::ParseFile($swBootstrap, [ref]$swTokens, [ref]$swErrors)
function Get-Embedded([string]$Name) {
    $a = $swAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq $Name }, $true)
    return $a[0].Right.Expression.Value
}
$swDir = Join-Path $swWork 'Remote Hound'          # a space, as in real paths
[void][IO.Directory]::CreateDirectory($swDir)
$swParity = Join-Path $swWork 'parity'
[void][IO.Directory]::CreateDirectory($swParity)
$swScript = Join-Path $swDir 'remotehound-services.ps1'
[IO.File]::WriteAllText($swScript, (Get-Embedded '$servicesPs1'))
$swResolve = Join-Path $swWork 'resolve'
$script:Lookups = New-Object System.Collections.ArrayList
$Nl = "`n"

# ---- load remotehound-services.ps1, then stub what only works on Windows ------------------
. $swScript
$script:AdminT = $true; $script:SystemT = $true; $script:PrivateT = $true; $script:Reconnects = 0
function Test-RhAdmin { return $script:AdminT }
function Test-RhSystemInstall { return $script:SystemT }
function Test-RhPrivatePath([string[]]$Paths) { return $script:PrivateT }
function Invoke-Reconnect { $script:Reconnects++; Say 'test: would reconnect the tunnel' }
function Get-SvcAddrs([string]$Name) {
    [void]$script:Lookups.Add($Name)
    $out = @()
    if (Test-Path -LiteralPath $swResolve) {
        foreach ($l in [IO.File]::ReadAllLines($swResolve)) { $f = @($l -split ' '); if ($f.Count -eq 2 -and $f[0] -ceq $Name) { $out += $f[1] } }
    }
    return $out
}
$DefaultResolve = "nas.lan 192.168.1.30`nhome.lan 127.0.0.1`nevil.lan 93.184.216.34`nmixed.lan 10.0.0.5`nmixed.lan 8.8.8.8`nmeta.lan 169.254.169.254`nhalf.lan 10.0.0.6`nhalf.lan 169.254.1.1`n"
function Reset-Svc {
    Remove-Item -LiteralPath $SConf, "$SConf.tmp", $LockPath -Force -ErrorAction SilentlyContinue
    [IO.File]::WriteAllText($swResolve, $DefaultResolve)
    $script:Lookups.Clear(); $script:Reconnects = 0
}
function Conf { if (Test-Path -LiteralPath $SConf) { return [IO.File]::ReadAllText($SConf) }; return $null }
# Svc ARGS...: Invoke-Main as the command line would, its exit code and output.
function Svc {
    $list = @(); foreach ($x in $args) { $list += $x }      # Svc a b c, or Svc @(array)
    $o = New-Object IO.StringWriter; $e = New-Object IO.StringWriter
    $so = [Console]::Out; $se = [Console]::Error
    [Console]::SetOut($o); [Console]::SetError($e)
    try { $rc = Invoke-Main ([string[]]$list) } finally { [Console]::SetOut($so); [Console]::SetError($se) }
    return @{ Rc = $rc; Out = $o.ToString() + $e.ToString() }
}

# ---- add, list, remove -------------------------------------------------------------------------
Reset-Svc
$r = Svc add rdp 192.168.1.20:3389
Check 'add rdp 192.168.1.20:3389: exit 0, identity 10000, waits for approval, reconnects' ($r.Rc -eq 0 -and $r.Out.Contains('Added service 10000: rdp to 192.168.1.20:3389.') -and $r.Out.Contains('waiting for approval') -and $script:Reconnects -eq 1) $r.Out
Check 'add: services.conf holds the line (the sh format), no temp file or lock left' ((Conf) -ceq "10000 rdp 192.168.1.20 3389`n" -and -not (Test-Path -LiteralPath "$SConf.tmp") -and -not (Test-Path -LiteralPath $LockPath)) (Conf)
$r = Svc add ssh 127.0.0.1:2222
Check 'add 127.0.0.1: written as localhost, identity 10001' ($r.Rc -eq 0 -and (Conf).Contains("10001 ssh localhost 2222`n"))
$script:Lookups.Clear(); $r = Svc add vnc nas.lan:5900
Check 'add a name that resolves to a private address: kept as the name, looked up once' ($r.Rc -eq 0 -and (Conf).Contains("10002 vnc nas.lan 5900`n") -and ($script:Lookups -join ',') -ceq 'nas.lan') ($script:Lookups -join ',')
$r = Svc add ssh home.lan:22
Check 'add a name that resolves to loopback: accepted' ($r.Rc -eq 0 -and (Conf).Contains("10003 ssh home.lan 22`n"))
$script:AdminT = $false; $r = Svc list; $script:AdminT = $true
Check 'list: every service with its target (reading needs no admin check; Windows ACLs decide)' ($r.Rc -eq 0 -and $r.Out -cmatch '(?m)^10000 +rdp +192\.168\.1\.20:3389\r?$' -and $r.Out -cmatch '(?m)^10002 +vnc +nas\.lan:5900\r?$' -and ([regex]::Matches($r.Out, '(?m)^100')).Count -eq 4) $r.Out
$r = Svc remove 10001
Check 'remove 10001: exit 0, only that line goes, reconnects' ($r.Rc -eq 0 -and -not (Conf).Contains('10001 ') -and @((Conf).TrimEnd() -split "`n").Count -eq 3 -and $r.Out.Contains('Removed service 10001.') -and $r.Out.Contains('would reconnect')) (Conf)
$r = Svc add ssh 10.1.2.3:22
Check 'add after a remove: takes the lowest free identity (10001)' ($r.Rc -eq 0 -and (Conf).Contains("10001 ssh 10.1.2.3 22`n"))
$r = Svc remove 10999
Check 'remove an unknown identity: exit 1, says so' ($r.Rc -eq 1 -and $r.Out.Contains('there is no service 10999'))
Reset-Svc; $r = Svc list
Check 'list with none: says how to add one' ($r.Rc -eq 0 -and $r.Out.Contains('No more services') -and $r.Out.Contains('<ssh|rdp|vnc|http|https>'))

# ---- web pages -----------------------------------------------------------------------------------
Reset-Svc
$r = Svc add http 192.168.1.40:80
Check 'add http 192.168.1.40:80: identity 10000' ($r.Rc -eq 0 -and (Conf) -ceq "10000 http 192.168.1.40 80`n")
$r = Svc add https nas.lan:443
Check 'add https to a name on this network: kept as the name' ($r.Rc -eq 0 -and (Conf).Contains("10001 https nas.lan 443`n"))
$r = Svc add ssh 169.254.10.20:22
Check 'add ssh 169.254.10.20: accepted (only web pages refuse link-local)' ($r.Rc -eq 0 -and (Conf).Contains("10002 ssh 169.254.10.20 22`n"))
$r = Svc add vnc meta.lan:5900
Check 'add vnc to a name that resolves to 169.254.x: accepted' ($r.Rc -eq 0 -and (Conf).Contains("10003 vnc meta.lan 5900`n"))

# ---- public links ---------------------------------------------------------------------------------
Reset-Svc
$r = Svc add https localhost:8443 --public
Check 'add https ... --public: says public links are allowed, reconnects' ($r.Rc -eq 0 -and $r.Out.Contains('Public links are allowed for it') -and $script:Reconnects -eq 1)
Check 'add --public: services.conf holds the entry, then "public 10000"' ((Conf) -ceq "10000 https localhost 8443`npublic 10000`n") (Conf)
$r = Svc add --public http 192.168.1.40:80
Check 'add --public before the kind: accepted' ($r.Rc -eq 0 -and (Conf).Contains("10001 http 192.168.1.40 80`n") -and (Conf).Contains("public 10001`n"))
$r = Svc add http localhost:8080
$r2 = Svc add ssh 10.0.0.1:22
Check 'entries stay above the public lines' ((Conf) -ceq "10000 https localhost 8443`n10001 http 192.168.1.40 80`n10002 http localhost 8080`n10003 ssh 10.0.0.1 22`npublic 10000`npublic 10001`n") (Conf)
$before = Conf
foreach ($k in 'ssh', 'rdp', 'vnc') {
    $r = Svc add $k 192.168.1.50:1234 --public
    Check "add $k --public: refused (exit 1), nothing written" ($r.Rc -eq 1 -and $r.Out.Contains("public links are only for web pages (http, https), not ${k}: add it without --public") -and (Conf) -ceq $before) $r.Out
}
$r = Svc list
Check 'list: public services are marked, the others are not' ($r.Out -cmatch '(?m)^10000 +https +localhost:8443 +\(public links allowed\)\r?$' -and $r.Out -cmatch '(?m)^10002 +http +localhost:8080\r?$') $r.Out
$script:Reconnects = 0
$r = Svc public 10002 on
Check 'public 10002 on: exit 0, entry unchanged, one public line, reconnects' ($r.Rc -eq 0 -and $r.Out.Contains('Service 10002 now allows public links') -and (Conf).Contains("10002 http localhost 8080`n") -and ([regex]::Matches((Conf), 'public 10002')).Count -eq 1 -and $script:Reconnects -eq 1)
$r = Svc public 10002 on
Check 'public 10002 on again: says so, no change, no reconnect' ($r.Rc -eq 0 -and $r.Out.Contains('already allows public links') -and ([regex]::Matches((Conf), 'public 10002')).Count -eq 1 -and $script:Reconnects -eq 1)
$r = Svc public 10000 off
Check 'public 10000 off: only its public line goes, says links end, reconnects' ($r.Rc -eq 0 -and $r.Out.Contains('Service 10000 no longer allows public links') -and -not (Conf).Contains('public 10000') -and (Conf).Contains("public 10001`n") -and $script:Reconnects -eq 2)
$r = Svc public 10000 off
Check 'public 10000 off again: says so, no reconnect' ($r.Rc -eq 0 -and $r.Out.Contains('already does not allow') -and $script:Reconnects -eq 2)
$before = Conf
foreach ($c in @(
        @(@('public', '10003', 'on'), 1, 'public links are only for web pages (http, https); service 10003 is ssh'),
        @(@('public', '10003', 'off'), 1, 'service 10003 is ssh'),
        @(@('public', '10009', 'on'), 1, 'there is no service 10009'),
        @(@('public', '9999', 'on'), 1, 'give the identity'),
        @(@('public', '10001', 'yes'), 2, 'usage'),
        @(@('public', '10001'), 2, 'usage'),
        @(@('public', '10001', 'on', 'x'), 2, 'usage'),
        @(@('add', 'http', '10.0.0.2:80', '--public', '--public'), 2, 'usage'),
        @(@('add', 'http', '--public'), 2, 'usage'))) {
    $r = Svc @($c[0])
    Check ("refused '{0}': exit {1}, says why, nothing written" -f ($c[0] -join ' '), $c[1]) ($r.Rc -eq $c[1] -and $r.Out.Contains($c[2]) -and (Conf) -ceq $before) $r.Out
}
$r = Svc remove 10001
Check 'remove a public service: its entry and its public line go' ($r.Rc -eq 0 -and -not (Conf).Contains('10001') -and (Conf).Contains("public 10002`n"))
$r = Svc add https 192.168.1.41:443
Check 'add into the freed identity without --public: no consent inherited' ($r.Rc -eq 0 -and (Conf).Contains("10001 https 192.168.1.41 443`n") -and -not (Conf).Contains('public 10001'))
[IO.File]::WriteAllText($SConf, "10000 https localhost 8443`n10001 http 192.168.1.40 80`n10002 rdp 10.0.0.2 3389`npublic 10002`npublic 10009`npublic 10001 x`npublic abc`npublic 10000`npublic 10000`n")
$r = Svc list
Check 'list, tampered public lines: only a web page''s own line counts' (([regex]::Matches($r.Out, 'public links allowed')).Count -eq 1 -and $r.Out -cmatch '(?m)^10000 .*\(public links allowed\)') $r.Out
$r = Svc public 10001 on
Check 'the next change rewrites the file: valid public lines only, once each' ((Conf) -ceq "10000 https localhost 8443`n10001 http 192.168.1.40 80`n10002 rdp 10.0.0.2 3389`npublic 10000`npublic 10001`n") (Conf)

# ---- refusals: nothing written -----------------------------------------------------------------------
Reset-Svc; $null = Svc add rdp 192.168.1.20:3389; $before = Conf
$refusals = @(
    'add rdp 8.8.8.8:3389|is not a private IPv4 address',
    'add rdp 172.32.0.1:3389|is not a private IPv4 address',
    'add rdp 192.169.1.1:3389|is not a private IPv4 address',
    'add rdp 192.168.1.256:3389|is not a private IPv4 address',
    'add rdp 192.168.01.1:3389|is not a private IPv4 address',
    'add rdp 127.0.0.01:3389|is not a private IPv4 address',
    'add rdp 10.1:3389|is not a private IPv4 address',
    'add rdp 167772161:3389|is not a private IPv4 address',
    'add rdp fd00::1:3389|IPv6 targets are not offered',
    'add rdp [fd00::1]:3389|IPv6 targets are not offered',
    'add rdp a_b.lan:3389|is not a host name',
    'add rdp 0x8.0x8.0x8.0x8:3389|is not a host name',
    'add rdp 0x08080808:3389|is not a host name',
    'add rdp nas.0X1:3389|is not a host name',
    'add rdp -oProxyCommand=x:3389|is not a host name',
    'add rdp aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.lan:22|is not a host name',
    'add rdp evil.lan:3389|resolves to 93.184.216.34',
    'add rdp mixed.lan:3389|resolves to 8.8.8.8',
    'add rdp nowhere.lan:3389|does not resolve',
    'add rdp 192.168.1.20:3389|is already service 10000',
    'add rdp 192.168.1.20:0|the port must be',
    'add rdp 192.168.1.20:70000|the port must be',
    'add rdp 192.168.1.20:022|the port must be',
    'add rdp 192.168.1.20:x|the port must be',
    'add rdp 192.168.1.20|<host>:<port>',
    'add ftp 192.168.1.20:21|the kind is ssh, rdp, vnc, http or https',
    'add HTTP 192.168.1.20:80|the kind is ssh, rdp, vnc, http or https',
    'add rdp;id 192.168.1.20:80|the kind is ssh, rdp, vnc, http or https',
    'add http 169.254.169.254:80|web pages cannot be reached at 169.254.x (link-local addresses include cloud metadata)',
    'add https 169.254.1.1:443|web pages cannot be reached at 169.254.x',
    'add http meta.lan:80|meta.lan resolves to 169.254.169.254: web pages cannot be reached at 169.254.x',
    'add https half.lan:443|half.lan resolves to 169.254.1.1: web pages cannot be reached at 169.254.x',
    'add http 8.8.8.8:80|is not a private IPv4 address',
    'add https evil.lan:443|resolves to 93.184.216.34',
    'remove 9999|give the identity',
    'remove 10000;id|give the identity',
    'remove 11000x|give the identity')
foreach ($l in $refusals) {
    $c, $want = $l -split '\|', 2
    $r = Svc @($c -split ' ')
    Check "refused '$c': exit 1, says why, services.conf unchanged" ($r.Rc -eq 1 -and $r.Out.Contains($want) -and (Conf) -ceq $before) $r.Out
}
$script:AdminT = $false; $r = Svc add rdp 192.168.1.21:3389; $script:AdminT = $true
Check 'add without Administrator: refused, says how, nothing changed' ($r.Rc -eq 1 -and $r.Out.Contains('run this from an Administrator PowerShell') -and (Conf) -ceq $before) $r.Out
foreach ($c in @('remove 10000', 'public 10000 on')) {
    $script:AdminT = $false; $r = Svc @($c -split ' '); $script:AdminT = $true
    Check "$c without Administrator: refused, nothing changed" ($r.Rc -eq 1 -and $r.Out.Contains('run this from an Administrator PowerShell') -and (Conf) -ceq $before) $r.Out
}
$script:SystemT = $false; $r = Svc add rdp 192.168.1.21:3389; $script:SystemT = $true
Check 'add in a per-user install folder: refused, nothing changed' ($r.Rc -eq 1 -and $r.Out.Contains('needs a system-wide install') -and (Conf) -ceq $before) $r.Out
# The ACL check (ADR-0021 5e): a services.conf, or a folder, that an account
# other than SYSTEM and Administrators can write is refused, never used.
$script:PrivateT = $false
foreach ($c in @('add rdp 192.168.1.21:3389', 'remove 10000')) {
    $r = Svc @($c -split ' ')
    Check "$c with a services.conf or folder others can write: refused (exit 1), says why, nothing changed" ($r.Rc -eq 1 -and $r.Out.Contains('an account other than SYSTEM and Administrators') -and (Conf) -ceq $before) $r.Out
}
$script:PrivateT = $true
foreach ($c in @('', 'add', 'add rdp', 'add rdp 1.2.3.4:1 x', 'frob', 'remove', 'list x', 'ADD rdp 10.0.0.1:1')) {
    $r = Svc @($(if ($c) { $c -split ' ' } else { @() }))
    Check "usage for '$c': exit 2" ($r.Rc -eq 2 -and $r.Out.Contains('usage: remotehound-services.ps1')) $r.Out
}
Reset-Svc
for ($n = 1; $n -le 16; $n++) { $null = Svc add ssh "10.0.0.1:$n" }
$before = Conf
$r = Svc add ssh 10.0.0.1:100
Check 'the 17th service: refused, the 16 stay (10000-10015)' ($r.Rc -eq 1 -and $r.Out.Contains('there are already 16 services') -and (Conf) -ceq $before -and @($before.TrimEnd() -split "`n").Count -eq 16 -and $before.Contains("10015 ssh 10.0.0.1 16`n")) $r.Out
# The lock: a second command waits for it, then stops.
$hold = [IO.File]::Open($LockPath, 'OpenOrCreate', 'ReadWrite', 'None')
function Start-Sleep { }       # do not wait 15 s for the test
try { $r = Svc remove 10000 } finally { $hold.Close(); Remove-Item -Path Function:\Start-Sleep }
Check 'a second command while one holds the lock: stops with the reason, nothing changed' ($r.Rc -eq 1 -and $r.Out.Contains('another remotehound-services is still running') -and (Conf) -ceq $before) $r.Out
Remove-Item -LiteralPath $LockPath -Force -ErrorAction SilentlyContinue

# ---- parity: a command sequence (compared with the sh client by services.sh) --------------------
Reset-Svc
$seq = @('add rdp 192.168.1.20:3389', 'add ssh 127.0.0.1:2222', 'add vnc nas.lan:5900', 'add https localhost:8443 --public',
    'add --public http 192.168.1.40:80', 'remove 10001', 'add ssh 10.1.2.3:22', 'public 10003 off', 'public 10000 on',
    'add rdp evil.lan:3389', 'add https 169.254.1.1:443', 'add http nas.lan:8080', 'public 10005 on', 'remove 10002')
foreach ($c in $seq) { $null = Svc @($c -split ' ') }
[IO.File]::WriteAllText((Join-Path $swParity 'cmd.seq'), (($seq -join $Nl) + $Nl))
[IO.File]::WriteAllText((Join-Path $swParity 'cmd.resolve'), $DefaultResolve)
[IO.File]::WriteAllText((Join-Path $swParity 'cmd.conf'), (Conf))
Check 'parity: the command sequence leaves the expected services.conf (a new entry is appended, as on macOS/Linux)' ((Conf) -ceq "10000 rdp 192.168.1.20 3389`n10003 https localhost 8443`n10004 http 192.168.1.40 80`n10001 ssh 10.1.2.3 22`n10005 http nas.lan 8080`npublic 10004`npublic 10005`n") (Conf)

# ---- tunnel.ps1: -R and svc= from services.conf --------------------------------------------------
$swTunnel = [System.Management.Automation.Language.Parser]::ParseInput((Get-Embedded '$tunnelPs1'), [ref]$null, [ref]$null)
$want = 'Clean', 'Quote', 'Test-SvcV4', 'Test-SvcHost', 'Resolve-SvcName', 'Get-SvcSetup', 'Get-AgentArgs', 'Get-TaskLevel', 'Invoke-ControlLine', 'Invoke-Session', 'Test-RhPrivatePath'
foreach ($f in $swTunnel.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in $want }, $false)) {
    . ([scriptblock]::Create($f.Extent.Text))
}
# The tunnel's ACL check itself (Get-Acl is Windows-only): anything it cannot read counts as not private.
Check 'tunnel: Test-RhPrivatePath fails closed (a path it cannot check is not private)' (-not (Test-RhPrivatePath @((Join-Path $swWork 'no such file'))))
function Test-RhPrivatePath([string[]]$Paths) { [void]$script:PrivCalls.Add(($Paths -join '|')); return $script:PrivateT }
$script:PrivCalls = New-Object System.Collections.ArrayList
$Dir = $swDir; $SvcPs1 = $swScript; $SvcConf = $SConf
$TasksPs1 = Join-Path $swDir 'remotehound-tasks.ps1'; $TasksConf = Join-Path $swDir 'tasks.conf'
$script:TunnelLog = New-Object System.Collections.ArrayList
function Write-Log([string]$Level, [string]$Message) { [void]$script:TunnelLog.Add("$Level $Message") }
$script:SystemT = $true
function Test-RhSystem { return $script:SystemT }
function Logged([string]$Like) { return @($script:TunnelLog | Where-Object { $_ -like $Like }).Count }
$script:WdCase = 0
# Wd CONF [RESOLVE]: Get-SvcSetup for that services.conf; saved as a parity case.
function Wd($ConfText, [string]$Resolve = $DefaultResolve, [bool]$Parity = $true) {
    if ($null -ne $ConfText) { [IO.File]::WriteAllText($SConf, $ConfText) } else { Remove-Item -LiteralPath $SConf -Force -ErrorAction SilentlyContinue }
    [IO.File]::WriteAllText($swResolve, $Resolve)
    $script:TunnelLog.Clear(); $script:Lookups.Clear()
    $s = Get-SvcSetup
    $rl = (@($s.R) -join ' ')
    if ($Parity -and $null -ne $ConfText) {
        $script:WdCase++
        $b = Join-Path $swParity ('wd-{0:d2}' -f $script:WdCase)
        [IO.File]::WriteAllText("$b.conf", $ConfText); [IO.File]::WriteAllText("$b.resolve", $Resolve)
        [IO.File]::WriteAllText("$b.out", ('svc={0}{1}{2}{1}' -f $s.Svc, $Nl, $rl))
    }
    return @{ Svc = $s.Svc; R = $rl }
}
$r = Wd $null
Check 'tunnel, no services.conf: svc=none, no extra -R' ($r.Svc -ceq 'none' -and $r.R -eq '')
$r = Wd ''
Check 'tunnel, an empty services.conf: svc=none' ($r.Svc -ceq 'none' -and $r.R -eq '')
$r = Wd "10000 rdp 192.168.1.20 3389`n10002 vnc nas.lan 5900`n10001 ssh localhost 2222`n"
Check 'tunnel: -R <identity>:<host>:<port> for each, a name forwarded by its address' ($r.R -ceq '10000:192.168.1.20:3389 10002:192.168.1.30:5900 10001:localhost:2222') $r.R
Check 'tunnel: svc= lists them in file order, names as names' ($r.Svc -ceq '10000:rdp:192.168.1.20:3389,10002:vnc:nas.lan:5900,10001:ssh:localhost:2222') $r.Svc
Check 'tunnel: a name is looked up at connect, once' (($script:Lookups -join ',') -ceq 'nas.lan') ($script:Lookups -join ',')
Check 'tunnel: services.conf and its folder are checked before use' ($script:PrivCalls.Count -ge 1 -and $script:PrivCalls[-1] -ceq ($swDir + '|' + $SConf)) ($script:PrivCalls -join ' ; ')
$r = Wd "10000 rdp 192.168.1.20 3389`n10002 vnc nas.lan 5900`n" "nas.lan 192.168.1.30`nnas.lan 8.8.4.4`n"
Check 'tunnel: a name that resolves to a public address now: reported, not forwarded, logged' ($r.Svc -ceq '10000:rdp:192.168.1.20:3389,10002:vnc:nas.lan:5900' -and $r.R -ceq '10000:192.168.1.20:3389' -and (Logged 'WARN services.conf: 10002: nas.lan does not resolve to an address on this network now; not forwarded') -eq 1) ($r.R + ' / ' + ($script:TunnelLog -join ' | '))
$r = Wd "10002 vnc nas.lan 5900`n" ''
Check 'tunnel: a name that does not resolve now: reported, not forwarded' ($r.Svc -ceq '10002:vnc:nas.lan:5900' -and $r.R -eq '')
$tampered = "10000 rdp 192.168.1.20 3389`n10003 rdp 8.8.8.8 3389`n10004 rdp 192.168.1.20 3389 extra`n10005 ftp 10.0.0.2 21`n99999 ssh 10.0.0.2 22`n11000 ssh 10.0.0.2 22`n10006 ssh 10.0.0.2 0`n10007 ssh a;id 22`n10008 ssh 127.0.0.1 22`n10000 ssh 10.0.0.9 22`n10009 ssh -oProxyCommand=x 22`n`n10010 vnc 10.9.8.7 5900`n10011 rdp 0x8.0x8.0x8.0x8 3389`n10012 rdp 192.168.001.1 3389`n10013 rdp 10.1 3389`n10014 rdp nas.0x1f 3389`n"
$r = Wd $tampered
Check 'tunnel, tampered lines: skipped, the valid ones kept' ($r.Svc -ceq '10000:rdp:192.168.1.20:3389,10010:vnc:10.9.8.7:5900') $r.Svc
Check 'tunnel, tampered lines: only valid -R' ($r.R -ceq '10000:192.168.1.20:3389 10010:10.9.8.7:5900') $r.R
Check 'tunnel, tampered lines: each logged' ((Logged 'WARN services.conf: skipped a line that is not valid*') -eq 13 -and (Logged 'WARN services.conf: skipped a second line for 10000') -eq 1) ($script:TunnelLog -join ' | ')
$webRes = "meta.lan 169.254.169.254`nnas.lan 192.168.1.30`nhalf.lan 10.0.0.6`nhalf.lan 169.254.1.1`n"
$r = Wd "10000 http 192.168.1.40 80`n10001 https nas.lan 443`n10002 https meta.lan 443`n10003 http 169.254.169.254 80`n10004 ssh 169.254.10.20 22`n10005 vnc meta.lan 5900`n10006 https half.lan 8443`n" $webRes
Check 'tunnel, web pages: every entry in svc=, in file order' ($r.Svc -ceq '10000:http:192.168.1.40:80,10001:https:nas.lan:443,10002:https:meta.lan:443,10003:http:169.254.169.254:80,10004:ssh:169.254.10.20:22,10005:vnc:meta.lan:5900,10006:https:half.lan:8443') $r.Svc
Check 'tunnel, web pages: no -R to 169.254.x for http/https; ssh and vnc still forwarded there' ($r.R -ceq '10000:192.168.1.40:80 10001:192.168.1.30:443 10004:169.254.10.20:22 10005:169.254.169.254:5900') $r.R
Check 'tunnel, web pages: each 169.254.x refusal logged' ((Logged 'WARN services.conf: 10003: web pages cannot be reached at 169.254.x (link-local addresses include cloud metadata); not forwarded') -eq 1 -and
    (Logged 'WARN services.conf: 10002: meta.lan does not resolve to an address on this network now (169.254.x not counted for web pages); not forwarded') -eq 1 -and (Logged 'WARN services.conf: 10006: half.lan does not resolve*') -eq 1) ($script:TunnelLog -join ' | ')
$r = Wd "10000 https localhost 8443`n10001 http 192.168.1.40 80`n10002 rdp 192.168.1.20 3389`n10003 https nas.lan 443`npublic 10000`npublic 10002`npublic 10003`npublic 10009`n"
Check 'tunnel, public links: :public only on the web pages with a public line' ($r.Svc -ceq '10000:https:localhost:8443:public,10001:http:192.168.1.40:80,10002:rdp:192.168.1.20:3389,10003:https:nas.lan:443:public') $r.Svc
Check 'tunnel, public links: -R never carries it; public lines are not entries' ($r.R -ceq '10000:localhost:8443 10001:192.168.1.40:80 10002:192.168.1.20:3389 10003:192.168.1.30:443' -and (Logged '*not valid (public*') -eq 0) $r.R
Check 'tunnel, public links: a public line for rdp is ignored and logged' ((Logged 'WARN services.conf: 10002: public links are only for web pages (http, https); ignored') -eq 1)
$r = Wd "10000 https localhost 8443`npublic 10000 extra`npublic x`n"
Check 'tunnel, malformed public lines: no :public, each logged as not valid' ($r.Svc -ceq '10000:https:localhost:8443' -and (Logged 'WARN services.conf: skipped a line that is not valid (public*') -eq 2) ($script:TunnelLog -join ' | ')
$seventeen = ''; for ($n = 0; $n -lt 17; $n++) { $seventeen += ('{0} ssh 10.0.0.1 {1}{2}' -f (10000 + $n), ($n + 1), $Nl) }
$r = Wd $seventeen
Check 'tunnel, 17 lines: 16 forwarded, the 17th skipped and logged' (@($r.R -split ' ').Count -eq 16 -and -not $r.Svc.Contains('10016') -and (Logged 'WARN services.conf: more than 16 entries; skipped 10016') -eq 1)
$script:PrivateT = $false
$r = Wd "10000 rdp 192.168.1.20 3389`n" $DefaultResolve $false
$script:PrivateT = $true
Check 'tunnel, a services.conf (or folder) others can write: not used at all (no svc=, no -R), logged' ($r.Svc -eq '' -and $r.R -eq '' -and (Logged 'WARN services.conf: it or its folder can be written by an account other than SYSTEM and Administrators*') -eq 1) ($script:TunnelLog -join ' | ')
$script:SystemT = $false
$r = Wd "10000 rdp 192.168.1.20 3389`n" $DefaultResolve $false
$script:SystemT = $true
Check 'tunnel, not SYSTEM (a per-user install): no svc=, no extra -R' ($r.Svc -eq '' -and $r.R -eq '')
# A services.conf that is there but cannot be read now: nothing reported (never svc=none).
[IO.File]::WriteAllText($SConf, "10000 rdp 192.168.1.20 3389`n")
$lockedConf = [IO.File]::Open($SConf, 'Open', 'ReadWrite', 'None')
$script:TunnelLog.Clear()
try { $s = Get-SvcSetup } finally { $lockedConf.Close() }
Check 'tunnel, services.conf there but unreadable now: no svc= (never svc=none), no -R, logged' ($s.Svc -eq '' -and @($s.R).Count -eq 0 -and (Logged 'WARN services.conf: cannot read it now*') -eq 1) ("svc='{0}' {1}" -f $s.Svc, ($script:TunnelLog -join ' | '))
Remove-Item -LiteralPath $swScript -Force
$r = Wd "10000 rdp 192.168.1.20 3389`n" $DefaultResolve $false
[IO.File]::WriteAllText($swScript, (Get-Embedded '$servicesPs1'))
Check 'tunnel, no remotehound-services.ps1 (an older install): no svc=' ($r.Svc -eq '' -and $r.R -eq '')

# The agent line: svc= after tasks=; at most 2048 bytes with 16 entries of 63-character names.
$tc = @{ RH_DEVICE_ID = 'dev_test01'; RH_SSH_HOST = 'rh.example.com'; RH_CLIENT_VERSION = '8'; ServicesCsv = 'rdp:3389,ssh:22'; RH_SSH_PORT = '2222'; Forwards = @('3389:localhost:3389', '22:localhost:22') }
$env:COMPUTERNAME = 'PC-1'
$line = (Get-AgentArgs $tc 'off' '10000:rdp:192.168.1.20:3389,10001:https:nas.lan:443:public') -join ' '
Check 'agent line: svc= comes last, after tasks=' ($line -ceq 'dev_test01@rh.example.com agent v2 os=windows ver=8 host=PC-1 services=rdp:3389,ssh:22 tasks=off svc=10000:rdp:192.168.1.20:3389,10001:https:nas.lan:443:public') $line
$line = (Get-AgentArgs $tc 'off') -join ' '
Check 'agent line: no svc= when there is none to report' (-not $line.Contains('svc=')) $line
$long = ''; $nm = ('a' * 59) + '.lan'
for ($n = 0; $n -lt 16; $n++) { $long += ('{0} https {1} 65535{2}public {0}{2}' -f (10000 + $n), $nm, $Nl) }
$r = Wd $long ''
$env:COMPUTERNAME = 'A' * 15
$line = @(Get-AgentArgs $tc 'catalog' $r.Svc | Select-Object -Skip 1) -join ' '     # the command the server reads
Check 'agent line: 16 entries of 63-character names, all public, stay under the server''s 2048 bytes' ($nm.Length -eq 63 -and ([regex]::Matches($r.Svc, ':public')).Count -eq 16 -and $line.Length -lt 2048) ("{0} bytes" -f $line.Length)
$env:COMPUTERNAME = 'PC-1'

# Invoke-Session against a fake ssh: the extra -R come after the section 2
# forwards and before the login; the agent line ends with svc=.
$swFakeSsh = Join-Path $swWork 'fakessh.sh'
[IO.File]::WriteAllText($swFakeSsh, "#!/bin/sh`nprintf '%s\n' `"`$@`" >`"`$FAKE_SSH_DIR/args`"`ncat >/dev/null`nexit 255`n")
& chmod 755 $swFakeSsh
$env:FAKE_SSH_DIR = $swWork
function Find-Ssh { return $swFakeSsh }
$Log = Join-Path $swDir 'tunnel.log'; $Key = Join-Path $swDir 'id_ed25519'; $KnownHosts = Join-Path $swDir 'known_hosts'; $SshConfig = Join-Path $swDir 'ssh_config'
$null = Wd "10000 rdp 192.168.1.20 3389`n10001 https nas.lan 443`npublic 10001`n" $DefaultResolve $false
$sr = Invoke-Session $tc
$sa = @([IO.File]::ReadAllLines((Join-Path $swWork 'args')))
$rs = @(); for ($i = 0; $i -lt $sa.Count - 1; $i++) { if ($sa[$i] -ceq '-R') { $rs += $sa[$i + 1] } }
$login = [array]::IndexOf($sa, 'dev_test01@rh.example.com')
Check 'session: -R for the section 2 forwards, then one per service (by address)' (($rs -join ' ') -ceq '3389:localhost:3389 22:localhost:22 10000:192.168.1.20:3389 10001:192.168.1.30:443') ($sa -join ' ')
Check 'session: every -R before the login, the agent line ends with svc=' ($login -gt [array]::LastIndexOf($sa, '-R') -and $sa[-1] -ceq 'svc=10000:rdp:192.168.1.20:3389,10001:https:nas.lan:443:public' -and $sa[$login + 1] -ceq 'agent') ($sa -join ' ')
Check 'session: ExitOnForwardFailure=yes is kept (the server answers every identity forward)' ($sa -contains 'ExitOnForwardFailure=yes')

# ---- name lookups: DNS only ------------------------------------------------------------------------
$lk = @($swTunnel.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-SvcAddrs' }, $false))
$sp = [System.Management.Automation.Language.Parser]::ParseInput((Get-Embedded '$servicesPs1'), [ref]$null, [ref]$null)
$lk += @($sp.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-SvcAddrs' }, $false))
Check 'lookups: tunnel.ps1 and remotehound-services.ps1 resolve A records with Resolve-DnsName -DnsOnly (no LLMNR, NetBIOS or mDNS)' ($lk.Count -eq 2 -and @($lk | Where-Object { $_.Extent.Text -cmatch 'Resolve-DnsName -Name \$Name -Type A -DnsOnly ' -and $_.Extent.Text -cnotmatch 'GetHostAddresses' }).Count -eq 2)

# ---- the bootstrap: version, install, enrolment, uninstall ------------------------------------------
$bsText = [IO.File]::ReadAllText($swBootstrap)
Check "bootstrap: ClientVersion is 11" ($bsText -cmatch "\`$ClientVersion = '11'")
$w = @($swAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Write-TextFile' -and $n.Extent.Text.Contains('$servicesPs1') }, $true))
$inAdmin = $false
if ($w.Count -eq 1) { $p = $w[0].Parent; while ($p) { if ($p -is [System.Management.Automation.Language.IfStatementAst] -and $p.Clauses[0].Item1.Extent.Text -ceq '$isAdmin') { $inAdmin = $true; break }; $p = $p.Parent } }
Check 'bootstrap: remotehound-services.ps1 is written once, only for an Administrator (system-wide) install' ($w.Count -eq 1 -and $inAdmin -and $w[0].Extent.Text.Contains("'remotehound-services.ps1'"))
$wsc = @($swAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Write-TextFile' -and $n.Extent.Text.Contains('services.conf') }, $true))
Check 'bootstrap: never writes services.conf itself' ($wsc.Count -eq 0)
Check 'bootstrap: enrolling again keeps services.conf (the Windows update path), dropping only its temp file and lock' (($bsText -cmatch "foreach \(\`$old in @\([^)]*'services\.conf\.tmp', '\.services_lock'") -and -not ($bsText -cmatch "foreach \(\`$old in @\([^)]*'services\.conf',"))
Check 'bootstrap: leaves no servicesPs1 variable in the session' ($bsText -cmatch 'Remove-Variable -Name [^\r\n]*\bservicesPs1\b')
$un = Get-Embedded '$uninstallPs1'
Check 'uninstall.ps1: removes the whole folder (services.conf and remotehound-services.ps1 with it)' ($un.Contains('Remove-Item -LiteralPath $Dir -Recurse -Force') -and $un.Contains('services.conf'))

# The services script as its own process: not on Windows, so not an Administrator.
$pwsh = (Get-Process -Id $PID).Path
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $pwsh; $psi.Arguments = ('-NoProfile -NonInteractive -File "{0}" add rdp 192.168.1.20:3389' -f $swScript)
$psi.UseShellExecute = $false; $psi.RedirectStandardError = $true; $psi.RedirectStandardOutput = $true
$pp = [System.Diagnostics.Process]::Start($psi); $ppErr = $pp.StandardError.ReadToEnd(); $null = $pp.StandardOutput.ReadToEnd(); $pp.WaitForExit()
Check 'process: add without Administrator rights exits 1 and says why' ($pp.ExitCode -eq 1 -and $ppErr -match 'Administrator PowerShell') "rc=$($pp.ExitCode) $ppErr"
$psi.Arguments = ('-NoProfile -NonInteractive -File "{0}" nonsense' -f $swScript)
$pp = [System.Diagnostics.Process]::Start($psi); $null = $pp.StandardError.ReadToEnd(); $null = $pp.StandardOutput.ReadToEnd(); $pp.WaitForExit()
Check 'process: an unknown command exits 2' ($pp.ExitCode -eq 2)

# ---- uninstall.ps1 for real (client 9): says "removed" only when it was ---------------------------
# Not on Windows, so the Scheduled Task cmdlets are not there; a folder that cannot be emptied
# (a read-only subfolder, chmod) stands in for files Windows holds open.
if ($IsLinux -or $IsMacOS) {
    $unOut = @{}
    foreach ($case in 'ok', 'stuck') {
        $unDir = Join-Path $swWork "un $case/RemoteHound"
        [void][IO.Directory]::CreateDirectory((Join-Path $unDir 'sub'))
        [IO.File]::WriteAllText((Join-Path $unDir 'uninstall.ps1'), $un)
        [IO.File]::WriteAllText((Join-Path $unDir 'sub/file'), 'x')
        if ($case -eq 'stuck') { & chmod 555 (Join-Path $unDir 'sub') }
        $psi.Arguments = ('-NoProfile -NonInteractive -File "{0}"' -f (Join-Path $unDir 'uninstall.ps1'))
        $psi.Environment['TEMP'] = $swWork; $psi.Environment['ProgramData'] = (Join-Path $swWork 'programdata')
        $pp = [System.Diagnostics.Process]::Start($psi); $o = $pp.StandardOutput.ReadToEnd(); $null = $pp.StandardError.ReadToEnd(); $pp.WaitForExit()
        $unOut[$case] = @{ Rc = $pp.ExitCode; Out = $o; Left = (Test-Path -LiteralPath $unDir) }
        if ($case -eq 'stuck') { & chmod 755 (Join-Path $unDir 'sub') }
    }
    Check 'uninstall.ps1: everything removed -> exit 0, says removed' ($unOut.ok.Rc -eq 0 -and $unOut.ok.Out.Contains('RemoteHound has been removed') -and -not $unOut.ok.Left) "rc=$($unOut.ok.Rc) $($unOut.ok.Out)"
    Check 'uninstall.ps1: the folder cannot be emptied -> exit 1, never says removed, names what is left' ($unOut.stuck.Rc -eq 1 -and -not $unOut.stuck.Out.Contains('has been removed') -and $unOut.stuck.Out.Contains('could not be removed completely') -and $unOut.stuck.Out.Contains('un stuck') -and $unOut.stuck.Left) "rc=$($unOut.stuck.Rc) $($unOut.stuck.Out)"
} else { [Console]::Out.WriteLine('SKIP uninstall.ps1 run (needs chmod)') }

# ---- Install-RhKeyPair (client 9): a move that fails keeps the old pair in place, the new one whole ---
$kp = @($swAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Install-RhKeyPair' }, $true))
Check 'bootstrap: Install-RhKeyPair is defined once and used for the key' ($kp.Count -eq 1 -and $bsText.Contains('Install-RhKeyPair $boundKey $key') -and -not ($bsText -cmatch 'foreach \(\$old in @\(\$key'))
if ($kp.Count -eq 1) {
    $kpRes = & {
        function Fail([string]$t) { throw ('RH:' + $t) }
        function Clean([string]$t, [int]$m) { $t }
        function Warn([string]$t) { $script:Warned += $t }
        function Remove-Item([string]$LiteralPath, [switch]$Force, $ErrorAction) {   # keeps .old files when $KeepOld
            if ($script:KeepOld -and $LiteralPath.EndsWith('.old')) { return }
            Microsoft.PowerShell.Management\Remove-Item -LiteralPath $LiteralPath -Force -ErrorAction SilentlyContinue
        }
        function Move-Item([string]$LiteralPath, [string]$Destination, $ErrorAction) {   # fails once for $FailTo
            try {
                if ($script:FailTo -and $Destination -eq $script:FailTo) { $script:FailTo = ''; throw 'refused (test)' }
                Microsoft.PowerShell.Management\Move-Item -LiteralPath $LiteralPath -Destination $Destination -ErrorAction Stop
            } catch { if ("$ErrorAction" -ne 'SilentlyContinue') { throw } }
        }
        . ([scriptblock]::Create($kp[0].Extent.Text))
        $r = @{}
        foreach ($case in 'ok', 'pub', 'key', 'oldstuck') {
            $d = Join-Path $swWork "keys $case"; [void][IO.Directory]::CreateDirectory($d)
            $k = Join-Path $d 'id_ed25519'; $n = Join-Path $d 'id_ed25519.new'
            [IO.File]::WriteAllText($k, 'old key'); [IO.File]::WriteAllText("$k.pub", 'old pub')
            [IO.File]::WriteAllText($n, 'new key'); [IO.File]::WriteAllText("$n.pub", 'new pub')
            $script:FailTo = switch ($case) { 'pub' { "$k.pub" } 'key' { $k } default { '' } }
            $err = ''; $script:Warned = @(); $script:KeepOld = ($case -eq 'oldstuck')
            try { Install-RhKeyPair $n $k } catch { $err = $_.Exception.Message }
            $script:KeepOld = $false
            $read = { param($p) if (Test-Path -LiteralPath $p) { [IO.File]::ReadAllText($p) } else { '-' } }
            $r[$case] = @{ Err = $err; Warned = ($script:Warned -join ' '); State = ((& $read $k), (& $read "$k.pub"), (& $read $n), (& $read "$n.pub"), (& $read "$k.old"), (& $read "$k.pub.old")) -join '|' }
        }
        $script:FailTo = ''
        $r
    }
    Check 'Install-RhKeyPair: the new pair in place, nothing left aside' ($kpRes.ok.Err -eq '' -and $kpRes.ok.State -eq 'new key|new pub|-|-|-|-') $kpRes.ok.State
    Check 'Install-RhKeyPair: an old key file that cannot be deleted is named in a warning' ($kpRes.oldstuck.Err -eq '' -and $kpRes.oldstuck.State -eq 'new key|new pub|-|-|old key|old pub' -and $kpRes.oldstuck.Warned.Contains('id_ed25519.old')) ("{0} / {1}" -f $kpRes.oldstuck.State, $kpRes.oldstuck.Warned)
    foreach ($case in 'pub', 'key') {
        Check "Install-RhKeyPair: moving the $case fails -> stops, the old pair in place, the new pair whole" ($kpRes[$case].Err.StartsWith('RH:') -and $kpRes[$case].Err.Contains('could not be put in place') -and $kpRes[$case].State -eq 'old key|old pub|new key|new pub|-|-') ("{0} {1}" -f $kpRes[$case].State, $kpRes[$case].Err)
    }
}

if ($script:swFails -gt 0) { exit 1 }
exit 0

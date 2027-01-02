# Windows signed client updates (ADR-0024, protocol section 12.14): the update
# mode of remotehound-tasks.ps1 and the update parts of tunnel.ps1, extracted
# from bootstrap.ps1. Runs under pwsh 7 on any OS (the code targets Windows
# PowerShell 5.1 too); what only works on Windows (the Scheduled Task, WMI,
# ACLs) is replaced by stubs. Keys and signatures are made here with .NET.
# Prints "OK <name>" / "ERR <name> <detail>" / "SKIP <name>"; exit 1 on any ERR.
# Usage: pwsh -NoProfile -File updates_ps1.ps1 <bootstrap.ps1> <empty work dir>
$ErrorActionPreference = 'Stop'
$twBootstrap = $args[0]
$twWork = $args[1]
$script:twFails = 0
function Check([string]$Name, [bool]$Cond, [string]$Detail = '') {
    if ($Cond) { [Console]::Out.WriteLine("OK $Name") }
    else { [Console]::Out.WriteLine("ERR $Name $Detail"); $script:twFails++ }
}
# The tests treat the real bootstrap.ps1 as version 10 (installed) and make
# versions 11 and 12 from it, whatever its own number is.
$twText = [regex]::Replace([IO.File]::ReadAllText($twBootstrap), "(?m)^(    \`$ClientVersion = ')[0-9]+(')", '${1}10${2}')
$twAst = [System.Management.Automation.Language.Parser]::ParseInput($twText, [ref]$null, [ref]$null)
function Get-EmbeddedFrom($Ast, [string]$Name) {
    $a = @($Ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.AssignmentStatementAst] -and $_.Left.Extent.Text -eq $Name })
    return $a[0].Right.Expression.Value
}
$twDir = Join-Path $twWork 'Remote Hound'          # a space, as in real paths
[void][IO.Directory]::CreateDirectory($twDir)
$twRunnerPath = Join-Path $twDir 'remotehound-tasks.ps1'
$twOldFiles = [ordered]@{ 'tunnel.ps1' = "# the installed tunnel.ps1`n"; 'remotehound-tasks.ps1' = (Get-EmbeddedFrom $twAst '$tasksPs1')
    'remotehound-services.ps1' = "# the installed remotehound-services.ps1`n"; 'uninstall.ps1' = "# the installed uninstall.ps1`n" }
$twConf = "RH_BASE_URL=https://rh.example.com`nRH_DEVICE_ID=dev_test01`nRH_SSH_HOST=rh.example.com`nRH_SSH_PORT=2222`nRH_FORWARDS=`nRH_CLIENT_VERSION=10`nRH_OS=windows`nRH_SERVICES=rdp:3389`n"
function Set-Installed {
    foreach ($n in $twOldFiles.Keys) { [IO.File]::WriteAllText((Join-Path $twDir $n), $twOldFiles[$n]) }
    [IO.File]::WriteAllText((Join-Path $twDir 'device.conf'), $twConf)
    [IO.File]::WriteAllText((Join-Path $twDir 'id_ed25519'), "not a real key`n")
    [IO.File]::WriteAllText((Join-Path $twDir 'known_hosts'), "[rh.example.com]:2222 ssh-ed25519 AAAA`n")
    [IO.File]::WriteAllText((Join-Path $twDir 'ssh_config'), '')
    [IO.File]::WriteAllText((Join-Path $twDir 'tasks.conf'), "RH_TASKS=catalog`nRH_TASKS_PAUSED=0`nRH_UPDATES=on`n")
}
Set-Installed
$env:WINDIR = Join-Path $twWork 'win'

# ---- load the runner, then stub what only works on Windows ----------------------------------------
. $twRunnerPath
$script:IsAdminT = $true; $script:BootT = '1764400000'
$script:SepT = $true; $script:StoppedT = $false; $script:DisabledT = $false; $script:ConnectT = $false
$script:Restarts = New-Object System.Collections.ArrayList
function Test-RhAdmin { return $script:IsAdminT }
function Get-BootId { return $script:BootT }
function Test-RhSeparate { return $script:SepT }
function Test-RhTunnelStopped([switch]$Back) { if ($Back) { return $script:DisabledT }; return ($script:StoppedT -or $script:DisabledT) }
function Get-PsExe { return (Get-Process -Id $PID).Path }
# The new watchdog "connects" (writes .connected with the version in device.conf) if ConnectT says so.
function Restart-RhTunnel([switch]$Back) {
    [void]$script:Restarts.Add($(if ($Back) { 'back' } else { 'new' }))
    if (-not $Back -and $script:ConnectT) { [IO.File]::WriteAllText($ConnF, (Get-RhInstalled) + "`n") }
}
function Invoke-Reconnect { Say 'test: would reconnect the tunnel' }
$SuWait = 4; $SuRetry = 0
# The update guard's Scheduled Task: registered or not (GuardT), or registering fails (GuardFail).
$script:GuardT = $false; $script:GuardFail = $false
${function:Register-RhGuardReal} = ${function:Register-RhGuard}; ${function:Unregister-RhGuardReal} = ${function:Unregister-RhGuard}
function Register-RhGuard { if ($script:GuardFail) { return $false }; $script:GuardT = $true; Write-Atomic $GuardF "1`n"; return $true }
function Unregister-RhGuard { $script:GuardT = $false; Remove-Item -LiteralPath $GuardF -Force -ErrorAction SilentlyContinue }
function Read-Out([string]$Id) { return Read-Text (Join-Path (Join-Path $Runs $Id) 'output.log') }
function Run-State([string]$Id) { return Get-RunState (Join-Path $Runs $Id) }

function Invoke-Captured([scriptblock]$Sb) {
    $sw = New-Object System.IO.StringWriter; $old = [Console]::Out; [Console]::SetOut($sw)
    $ew = New-Object System.IO.StringWriter; $olde = [Console]::Error; [Console]::SetError($ew)
    try { $rc = & $Sb } finally { [Console]::SetOut($old); [Console]::SetError($olde) }
    return @{ Rc = $rc; Out = $sw.ToString(); Err = $ew.ToString() }
}
function Get-FileHashes { $h = @{}; foreach ($n in @($twOldFiles.Keys) + @('device.conf', 'update-keys')) { $p = Join-Path $twDir $n; if (Test-Path -LiteralPath $p) { $h[$n] = Get-RhHex (Get-RhSha256 ([IO.File]::ReadAllBytes($p))) } }; return $h }
function Test-SameHashes($A, $B) { foreach ($k in @($A.Keys) + @($B.Keys)) { if ($A[$k] -ne $B[$k]) { return $false } }; return $true }

# ---- keys and signatures (.NET, as the owner's signer would) ------------------------------------------
$kA = [System.Security.Cryptography.RSA]::Create(3072)
$kB = [System.Security.Cryptography.RSA]::Create(3072)
$kC = [System.Security.Cryptography.RSA]::Create(4096)
$kS = [System.Security.Cryptography.RSA]::Create(2048)
function Get-Spki($K) { return [Convert]::ToBase64String($K.ExportSubjectPublicKeyInfo()) }
$pA = Get-Spki $kA; $pB = Get-Spki $kB; $pC = Get-Spki $kC; $pS = Get-Spki $kS
function Get-Id([string]$P) { return (Get-RhHex (Get-RhSha256 ([Convert]::FromBase64String($P)))).Substring(0, 12) }
function Sign($K, [byte[]]$B) { return , $K.SignData($B, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1) }
function Set-Keys([string[]]$Keys) { if ($Keys.Count -eq 0) { Remove-Item -LiteralPath $UKeys -Force -ErrorAction SilentlyContinue } else { [IO.File]::WriteAllText($UKeys, (($Keys | ForEach-Object { "$_`n" }) -join '')) } }

# The key parser (DER, as .NET Framework 4.x cannot import one) and the check.
Check 'rsa: a 3072-bit and a 4096-bit key are read' ($null -ne (Get-RhRsaKey $pA) -and $null -ne (Get-RhRsaKey $pC) -and (Get-RhRsaKey $pC).Modulus.Length -eq 512 -and (Get-RhRsaKey $pA).Modulus.Length -eq 384)
Check 'rsa: a 2048-bit key is refused (3072 to 4096 bits)' ($null -eq (Get-RhRsaKey $pS))
$raw = [Convert]::FromBase64String($pA)
$bad = [byte[]]$raw.Clone(); $bad[8] = 0x02          # another algorithm OID
$extra = [byte[]]($raw + [byte[]](0))                 # a byte after the key
$ecdsa = [System.Security.Cryptography.ECDsa]::Create(); $pE = [Convert]::ToBase64String($ecdsa.ExportSubjectPublicKeyInfo())
Check 'rsa: another algorithm, a trailing byte, an EC key, not base64 are refused' ($null -eq (Get-RhRsaKey ([Convert]::ToBase64String($bad))) -and $null -eq (Get-RhRsaKey ([Convert]::ToBase64String($extra))) -and $null -eq (Get-RhRsaKey $pE) -and $null -eq (Get-RhRsaKey 'not base64!'))
$msg = [Text.Encoding]::ASCII.GetBytes("hello`n")
Check 'rsa: a PKCS#1 v1.5 SHA-256 signature by the key verifies' (Test-RhRsaSignature (Get-RhRsaKey $pA) $msg (Sign $kA $msg))
Check 'rsa: by another key, of other bytes, cut short, or changed, it does not' (-not (Test-RhRsaSignature (Get-RhRsaKey $pA) $msg (Sign $kB $msg)) -and
    -not (Test-RhRsaSignature (Get-RhRsaKey $pA) ([Text.Encoding]::ASCII.GetBytes("hellp`n")) (Sign $kA $msg)) -and
    -not (Test-RhRsaSignature (Get-RhRsaKey $pA) $msg ([byte[]](Sign $kA $msg)[0..382])) -and
    -not (Test-RhRsaSignature (Get-RhRsaKey $pA) $msg ([byte[]]((Sign $kA $msg) | ForEach-Object { $_ -bxor 1 }))))
$pss = $kA.SignData($msg, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pss)
$s1 = $kA.SignData($msg, [System.Security.Cryptography.HashAlgorithmName]::SHA1, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
Check 'rsa: a PSS or SHA-1 signature does not verify' (-not (Test-RhRsaSignature (Get-RhRsaKey $pA) $msg $pss) -and -not (Test-RhRsaSignature (Get-RhRsaKey $pA) $msg $s1))
# Keys built item by item: each way of writing one that DER does not allow is refused.
function Get-DerLen([int]$N, [string]$Form) {
    switch ($Form) {
        'long' { if ($N -lt 256) { return , [byte[]](0x81, $N) }; return , [byte[]](0x82, ($N -shr 8), ($N -band 255)) }
        'zero' { return , [byte[]](0x83, 0, ($N -shr 8), ($N -band 255)) }
    }
    if ($N -lt 128) { return , [byte[]]@($N) }
    if ($N -lt 256) { return , [byte[]](0x81, $N) }
    return , [byte[]](0x82, ($N -shr 8), ($N -band 255))
}
function Get-DerItem([int]$Tag, [byte[]]$C, [string]$Form = '') { return , [byte[]](@([byte]$Tag) + (Get-DerLen $C.Length $Form) + $C) }
function New-Spki([byte[]]$Mod, [byte[]]$Exp, [int]$Unused = 0, [string]$ModForm = '', [string]$ExpForm = '') {
    $ints = Get-DerItem 0x30 ([byte[]]((Get-DerItem 0x02 $Mod $ModForm) + (Get-DerItem 0x02 $Exp $ExpForm)))
    $bits = Get-DerItem 0x03 ([byte[]](@([byte]$Unused) + $ints))
    return [Convert]::ToBase64String((Get-DerItem 0x30 ([byte[]]($RsaAlgId + $bits))))
}
$modA = [byte[]]$kA.ExportParameters($false).Modulus
$mod0 = [byte[]](@([byte]0) + $modA); $e65537 = [byte[]](1, 0, 1)
Check 'rsa: a key built here item by item is the one .NET writes, and is read' ((New-Spki $mod0 $e65537) -ceq $pA -and $null -ne (Get-RhRsaKey (New-Spki $mod0 $e65537)))
foreach ($c in @(
        @('a length in long form that fits in short form', (New-Spki $mod0 $e65537 0 '' 'long')),
        @('a length with a leading zero byte', (New-Spki $mod0 $e65537 0 'zero')),
        @('a modulus with an extra leading zero', (New-Spki ([byte[]](@([byte]0) + $mod0)) $e65537)),
        @('a negative modulus', (New-Spki $modA $e65537)),
        @('exponent 3', (New-Spki $mod0 ([byte[]]@(3)))),
        @('a BIT STRING with unused bits', (New-Spki $mod0 $e65537 1)),
        @('a 4097-bit modulus', (New-Spki ([byte[]](@([byte]1) + $modA + [byte[]](1..128 | ForEach-Object { 0x55 }))) $e65537)))) {
    Check ('rsa: refused: {0}' -f $c[0]) ($null -eq (Get-RhRsaKey $c[1]))
}

# ---- a new version: the real bootstrap.ps1 as version N, its watchdog and runner marked ---------------
function New-Script([int]$V, [string]$Edit = '') {
    $s = $twText.Replace("`$ClientVersion = '10'", "`$ClientVersion = '$V'")
    $s = $s.Replace("`$tunnelPs1 = @'`n", "`$tunnelPs1 = @'`n# NEW-TUNNEL-$V`n").Replace("`$tasksPs1 = @'`n", "`$tasksPs1 = @'`n# NEW-TASKS-$V`n")
    switch ($Edit) {
        'parse' { $s = $s.Replace("function Invoke-RemoteHoundEnrol {", "function Invoke-RemoteHoundEnrol { (") }
        'runner-parse' { $s = $s.Replace("`$tasksPs1 = @'`n", "`$tasksPs1 = @'`nfunction Broken {`n") }
        'runner-exit' { $s = $s.Replace("`$tasksPs1 = @'`n", "`$tasksPs1 = @'`nexit 3`n") }
        'no-table' { $s = $s.Replace('$RhUpdateFiles = @{', '$RhUpdateFilez = @{') }
        'bad-name' { $s = $s.Replace("uninstallPs1 = 'uninstall.ps1'", "uninstallPs1 = '..\uninstall.ps1'") }
        'no-tunnel' { $s = $s.Replace("tunnelPs1 = 'tunnel.ps1'; ", '') }
        'code-table' { $s = $s.Replace("tunnelPs1 = 'tunnel.ps1'", "tunnelPs1 = (Get-Date).ToString()") }
        'non-ascii' { $s = $s.Replace('# NEW-TUNNEL', ('# ' + [char]0xe9 + ' NEW-TUNNEL')) }
        'other-version' { $s = $s.Replace("`$ClientVersion = '$V'", "`$ClientVersion = '$($V + 1)'") }
        'reassigned' { $s = $s.Replace("function Invoke-RemoteHoundEnrol {", "function Invoke-RemoteHoundEnrol {`n    `$TasksPs1 = `$tasksPs1.Replace('a', 'b')") }
        'other-case' { $s += "`n`$TUNNELPS1 = 'x'`n" }
        'double-quoted' { $s = $s.Replace("uninstallPs1 = 'uninstall.ps1'", "uninstallPs1 = 'uninstall.ps1'; extraPs1 = 'extra.ps1'") + "`n`$extraPs1 = @`"`n# `$(Get-Date)`n`"@`n" }
        'using' { $s = "using assembly System.Xml`n" + $s }
        'using-inside' { $s = $s.Replace("`$tasksPs1 = @'`n", "`$tasksPs1 = @'`nusing module Foo`n") }
    }
    return $s
}
function Get-Gz([byte[]]$B) {
    $ms = New-Object IO.MemoryStream
    $z = New-Object IO.Compression.GZipStream($ms, [IO.Compression.CompressionMode]::Compress)
    $z.Write($B, 0, $B.Length); $z.Close()
    return , $ms.ToArray()
}
# A signed update in run folder $Id: manifest (text), manifest.rsa, script.gz.
function New-Update([string]$Id, [int]$V, $Opt = @{}) {
    $script = New-Script $V $Opt.Edit
    $sb = [Text.Encoding]::UTF8.GetBytes($script)
    $size = $sb.Length; if ($Opt.Size) { $size += $Opt.Size }
    $sha = Get-RhHex (Get-RhSha256 $sb); if ($Opt.Sha) { $sha = $Opt.Sha }
    $keys = @($pA); if ($Opt.Trust) { $keys = $Opt.Trust }
    $head = 'remotehound-client-update-windows v1'; if ($Opt.Head) { $head = $Opt.Head }
    $m = "$head`nversion=$V`nkind=release`nsize=$size`nsha256=$sha`n" + (($keys | ForEach-Object { "key=$_`n" }) -join '')
    if ($Opt.Manifest) { $m = & $Opt.Manifest $m }
    $mb = [Text.Encoding]::ASCII.GetBytes($m)
    $signer = $kA; if ($Opt.Signer) { $signer = $Opt.Signer }
    $sig = Sign $signer $mb
    if ($Opt.After) { $mb = & $Opt.After $mb }        # changed after signing
    if ($Opt.Sig) { $sig = $Opt.Sig }
    $D = Join-Path $Runs $Id
    [void][IO.Directory]::CreateDirectory((Join-Path $D 'work'))
    [IO.File]::WriteAllBytes((Join-Path $D 'manifest'), $mb)
    [IO.File]::WriteAllBytes((Join-Path $D 'manifest.rsa'), $sig)
    [IO.File]::WriteAllBytes((Join-Path $D 'script.gz'), (Get-Gz $sb))
    return @{ D = $D; Script = $script }
}
function Reset-Su {
    foreach ($p in @($Prev, $Next, $T, $ConnF, $Hold, $GuardF)) { if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force } }
    $script:GuardT = $false; $script:GuardFail = $false
    Set-Installed; Set-Keys @($pA)
    foreach ($d in @($T, $Runs, $Inbox, $Outbox)) { [void][IO.Directory]::CreateDirectory($d) }
    $script:SepT = $true; $script:StoppedT = $false; $script:DisabledT = $false; $script:ConnectT = $false; $script:IsAdminT = $true
    $script:Restarts.Clear()
}
# One update, in this process; returns the exit code, its output, and whether nothing changed.
function Invoke-Su([string]$Id, [int]$V, $Opt = @{}) {
    $u = New-Update $Id $V $Opt
    $before = Get-FileHashes
    $r = Invoke-Captured { Invoke-ClientSigned $u.D $Id }
    $r.Same = Test-SameHashes $before (Get-FileHashes)
    $r.Refused = Test-Path -LiteralPath (Join-Path $u.D 'refused')
    $r.Clean = -not (Test-Path -LiteralPath $Prev) -and -not (Test-Path -LiteralPath $Next)
    $r.Script = $u.Script
    return $r
}
function Test-Refused($R, [string]$Why) { return ($R.Rc -eq 1 -and $R.Refused -and $R.Same -and $R.Clean -and $R.Out.Contains("refused: $Why") -and $R.Out.Contains('Nothing was changed.') -and $script:Restarts.Count -eq 0) }

# ---- refused before anything changes ------------------------------------------------------------------------
Reset-Su
$r = Invoke-Su 'run_su0001' 11 @{ Sig = [byte[]](1..384 | ForEach-Object { $_ % 256 }) }
Check 'refused: a bad signature' (Test-Refused $r 'the update is not signed with a key this computer trusts') $r.Out
Reset-Su
$r = Invoke-Su 'run_su0002' 11 @{ Signer = $kB; Trust = @($pB) }
Check 'refused: signed with a key this computer does not trust (the manifest names it)' (Test-Refused $r 'the update is not signed with a key this computer trusts') $r.Out
Check 'refused: and update-keys still names only the trusted key' ((Get-RhKeyIds) -ceq (Get-Id $pA))
Reset-Su
$r = Invoke-Su 'run_su0003' 11 @{ After = { param($b) $c = [byte[]]$b.Clone(); $c[45] = $c[45] -bxor 1; , $c } }
Check 'refused: one byte of the manifest changed after signing' (Test-Refused $r 'the update is not signed with a key this computer trusts') $r.Out
Reset-Su
$r = Invoke-Su 'run_su0004' 11 @{ Sig = [byte[]]@(1, 2, 3) }
Check 'refused: a signature of the wrong length' (Test-Refused $r 'the update is not signed with a key this computer trusts') $r.Out
Reset-Su
$r = Invoke-Su 'run_su0005' 9
Check 'refused: an older version' (Test-Refused $r 'version 9 is not newer than the installed version 10') $r.Out
Reset-Su
$r = Invoke-Su 'run_su0006' 10
Check 'refused: the installed version again' (Test-Refused $r 'version 10 is not newer than the installed version 10') $r.Out
Reset-Su
$r = Invoke-Su 'run_su0007' 11 @{ Size = 1 }
Check 'refused: the script is not the size the manifest names' (Test-Refused $r 'the script is not the one that was signed') $r.Out
Reset-Su
$r = Invoke-Su 'run_su0008' 11 @{ Sha = ('ab' * 32) }
Check 'refused: the script is not the SHA-256 the manifest names' (Test-Refused $r 'the script is not the one that was signed') $r.Out
Reset-Su
$r = Invoke-Su 'run_su0009' 11 @{ Edit = 'parse' }
Check 'refused: a script PowerShell cannot parse' (Test-Refused $r "this computer's PowerShell cannot read the script") $r.Out
Reset-Su
$r = Invoke-Su 'run_su0010' 11 @{ Edit = 'runner-parse' }
Check 'refused: a new remotehound-tasks.ps1 PowerShell cannot parse' (Test-Refused $r "this computer's PowerShell cannot read the new remotehound-tasks.ps1") $r.Out
Reset-Su
$r = Invoke-Su 'run_su0011' 11 @{ Edit = 'runner-exit' }
Check 'refused: a new remotehound-tasks.ps1 that does not start (status)' (Test-Refused $r 'the new remotehound-tasks.ps1 does not start here') $r.Out
Reset-Su
$r = Invoke-Su 'run_su0012' 11 @{ Edit = 'no-table' }
Check 'refused: a script without $RhUpdateFiles' (Test-Refused $r 'the update does not name its files') $r.Out
Reset-Su
$r = Invoke-Su 'run_su0013' 11 @{ Edit = 'bad-name' }
Check 'refused: a file name with a path in it' (Test-Refused $r 'the update has an unexpected file') $r.Out
Reset-Su
$r = Invoke-Su 'run_su0014' 11 @{ Edit = 'no-tunnel' }
Check 'refused: an update without tunnel.ps1' (Test-Refused $r 'the update has no tunnel.ps1') $r.Out
Reset-Su
$r = Invoke-Su 'run_su0015' 11 @{ Edit = 'code-table' }
Check 'refused: a file table that is code, not constants (nothing of it runs)' (Test-Refused $r 'the update does not name its files') $r.Out
Reset-Su
$r = Invoke-Su 'run_su0016' 11 @{ Edit = 'non-ascii' }
Check 'refused: a script that is not plain ASCII' (Test-Refused $r 'the script is not plain ASCII') $r.Out
Reset-Su
$r = Invoke-Su 'run_su0017' 11 @{ Edit = 'other-version' }
Check 'refused: a script whose $ClientVersion is not the version signed' (Test-Refused $r 'the script is not version 11') $r.Out
Reset-Su
$r = Invoke-Su 'run_su0091' 11 @{ Edit = 'reassigned' }
Check 'refused: a file variable assigned again inside a function (install and update would differ)' (Test-Refused $r 'the update has no remotehound-tasks.ps1') $r.Out
Reset-Su
$r = Invoke-Su 'run_su0092' 11 @{ Edit = 'other-case' }
Check 'refused: a file variable assigned again in other letter case' (Test-Refused $r 'the update has no tunnel.ps1') $r.Out
Reset-Su
$r = Invoke-Su 'run_su0093' 11 @{ Edit = 'double-quoted' }
Check 'refused: a file that is a double-quoted here-string (it would expand)' (Test-Refused $r 'the update has no extra.ps1') $r.Out
Reset-Su
$r = Invoke-Su 'run_su0094' 11 @{ Edit = 'using' }
Check 'refused before parsing: a using statement (the parser loads what it names)' (Test-Refused $r 'the script loads code while it is read (using)') $r.Out
Reset-Su
$r = Invoke-Su 'run_su0095' 11 @{ Edit = 'using-inside' }
Check 'refused before parsing: a using statement inside a new file' (Test-Refused $r 'the script loads code while it is read (using)') $r.Out
Reset-Su
$r = Invoke-Su 'run_su0018' 11 @{ Head = 'remotehound-client-update v1' }
Check 'refused: the macOS/Linux manifest (another format)' (Test-Refused $r 'the update has a format this client does not know') $r.Out
foreach ($c in @(
        @('a CRLF line end', { param($m) $m.Replace("`n", "`r`n") }),
        @('no final newline', { param($m) $m.TrimEnd("`n") }),
        @('an extra line', { param($m) $m + "note=x`n" }),
        @('a key twice', { param($m) $m + "key=$pA`n" }),
        @('a 2048-bit key', { param($m) $m + "key=$pS`n" }),
        @('a kind not known', { param($m) $m.Replace('kind=release', 'kind=beta') }),
        @('a version with a leading zero', { param($m) $m.Replace('version=11', 'version=011') }),
        @('five keys', { param($m) $m + "key=$pB`nkey=$pC`nkey=" + (Get-Spki ([System.Security.Cryptography.RSA]::Create(3072))) + "`nkey=" + (Get-Spki ([System.Security.Cryptography.RSA]::Create(3072))) + "`n" }))) {
    Reset-Su
    $r = Invoke-Su 'run_su0019' 11 @{ Manifest = $c[1] }
    Check ("refused: a signed manifest with {0}" -f $c[0]) (Test-Refused $r "the update's manifest is malformed") $r.Out
}
Reset-Su; Set-Keys @()
$r = Invoke-Su 'run_su0020' 11
Check 'refused: no update-keys on this computer' (Test-Refused $r 'this computer has no usable key to check a client update with (update-keys)') $r.Out
Reset-Su; [IO.File]::WriteAllText($UKeys, "$pA`nnot-a-key`n")
$r = Invoke-Su 'run_su0021' 11
Check 'refused: update-keys with a line that is not a key (none is used)' (Test-Refused $r 'this computer has no usable key to check a client update with (update-keys)') $r.Out
Reset-Su; $script:StoppedT = $true
$r = Invoke-Su 'run_su0022' 11
Check 'refused: the tunnel is stopped (an update would start it again)' (Test-Refused $r 'the tunnel is stopped on this computer, and an update would start it again') $r.Out
Reset-Su; $script:SepT = $false
$r = Invoke-Su 'run_su0023' 11
Check "refused: the runner is inside the tunnel's Scheduled Task" (Test-Refused $r "the task runner is part of the tunnel's Scheduled Task here, so it could not put the old version back") $r.Out
Reset-Su
$rd = Join-Path $Runs 'run_reboot01'; [void][IO.Directory]::CreateDirectory($rd)
[IO.File]::WriteAllText((Join-Path $rd 'state'), "reboot_pending`n"); [IO.File]::WriteAllText((Join-Path $rd 'boot'), "$($script:BootT)`n")
$r = Invoke-Su 'run_su0024' 11
Check 'refused: a restart asked for in this boot is coming' (Test-Refused $r 'this computer is about to restart. Start the update again after that') $r.Out
$script:BootT = '1764409999'
$r = Invoke-Su 'run_su0025' 11
Check 'rebooting: a reboot_pending run of an earlier boot does not count' (-not $r.Out.Contains('about to restart'))
$script:BootT = '1764400000'
Reset-Su
[void][IO.Directory]::CreateDirectory($rd); [IO.File]::WriteAllText((Join-Path $rd 'state'), "reboot_pending`n"); [IO.File]::WriteAllText((Join-Path $rd 'boot'), "$($script:BootT)`n")
$script:BootT = ''
$r = Invoke-Su 'run_su0090' 11
Check 'refused: a restart is coming when this boot cannot be read' (Test-Refused $r 'this computer is about to restart. Start the update again after that') $r.Out
$script:BootT = '1764400000'
Remove-Item -LiteralPath $rd -Recurse -Force
Reset-Su
[void][IO.Directory]::CreateDirectory($Prev); [IO.File]::WriteAllText((Join-Path $Prev 'pending'), "run_other1 10 11`n")
$u = New-Update 'run_su0026' 11
$r = Invoke-Captured { Invoke-ClientSigned $u.D 'run_su0026' }
Check 'refused: another update has not finished (pending)' ($r.Rc -eq 1 -and $r.Out.Contains('refused: another client update has not finished yet') -and (Test-Path -LiteralPath (Join-Path $Prev 'pending'))) $r.Out
Reset-Su
# The hold appears between the checks and the switch: nothing is replaced.
function Test-RhHeldReal { return $false }
${function:Test-RhHeldSaved} = ${function:Test-RhHeld}
function Test-RhHeld { return $true }
$r = Invoke-Su 'run_su0027' 11
Check 'refused: RemoteHound is being installed (hold found before the switch)' (Test-Refused $r 'RemoteHound is being installed or removed on this computer') $r.Out
${function:Test-RhHeld} = ${function:Test-RhHeldSaved}

# ---- installed, connected ------------------------------------------------------------------------------------
Reset-Su; $script:ConnectT = $true
# Every file written for the switch goes through the durable writer (flushed
# to the disk), so a power loss after the rename never leaves an empty script.
$script:Durable = New-Object System.Collections.ArrayList
${function:Write-RhDurableSaved} = ${function:Write-RhDurable}
function Write-RhDurable([string]$Path, [byte[]]$B) { [void]$script:Durable.Add($Path); Write-RhDurableSaved $Path $B }
$r = Invoke-Su 'run_su0100' 11
${function:Write-RhDurable} = ${function:Write-RhDurableSaved}
$dur = $true
foreach ($n in 'tunnel.ps1', 'remotehound-tasks.ps1', 'remotehound-services.ps1', 'uninstall.ps1') { if (@($script:Durable) -notcontains (Join-Path $Next $n)) { $dur = $false } }
Check 'installed: every file in next\ was written durably (flushed) before the switch' $dur (@($script:Durable) -join ' ')
$newAst = [System.Management.Automation.Language.Parser]::ParseInput($r.Script, [ref]$null, [ref]$null)
$same = $true
foreach ($p in @(@('tunnel.ps1', '$tunnelPs1'), @('remotehound-tasks.ps1', '$tasksPs1'), @('remotehound-services.ps1', '$servicesPs1'), @('uninstall.ps1', '$uninstallPs1'))) {
    if ([IO.File]::ReadAllText((Join-Path $twDir $p[0])) -cne (Get-EmbeddedFrom $newAst $p[1])) { $same = $false }
}
Check 'installed: exit 0, "installed and connected"' ($r.Rc -eq 0 -and $r.Out.Contains('Version 11 is installed and connected.') -and $r.Out.Contains('signature checked. Replacing version 10.')) $r.Out
Check 'installed: every file is the here-string of the new bootstrap.ps1, byte for byte' $same
Check 'installed: device.conf says version 11, nothing else in it changed' ((Read-Text $Conf) -ceq $twConf.Replace('RH_CLIENT_VERSION=10', 'RH_CLIENT_VERSION=11').Trim())
Check 'installed: previous\ and next\ are gone; the tunnel was restarted once' ($r.Clean -and ($script:Restarts -join ',') -ceq 'new')
Check 'installed: tasks.log says so' ((Read-Text $TLog) -match 'client update: version 10 -> 11 \(release\), signature good' -and (Read-Text $TLog) -match 'version 11 connected')

# Key rotation: the manifest's keys replace update-keys, only because a trusted key signed it.
Reset-Su; $script:ConnectT = $true
$r = Invoke-Su 'run_su0101' 11 @{ Trust = @($pB, $pC) }
Check 'keys: a manifest signed by a trusted key replaces update-keys with its key= lines' ($r.Rc -eq 0 -and (Get-RhKeyIds) -ceq ((Get-Id $pB) + ',' + (Get-Id $pC))) (Get-RhKeyIds)
$script:ConnectT = $true; Set-Installed; [IO.File]::WriteAllText($Conf, $twConf.Replace('=10', '=11'))
$script:Restarts.Clear()
$r2 = Invoke-Su 'run_su0102' 12 @{ Trust = @($pA) }
Check 'keys: after that, a version signed with the old key is refused' (Test-Refused $r2 'the update is not signed with a key this computer trusts') $r2.Out
$script:Restarts.Clear()
$r2 = Invoke-Su 'run_su0103' 12 @{ Signer = $kB; Trust = @($pB) }
Check 'keys: and one signed with a new key is taken' ($r2.Rc -eq 0) $r2.Out

# ---- not connected: the old version is put back ------------------------------------------------------------
Reset-Su; $script:ConnectT = $false
$before = Get-FileHashes
$u = New-Update 'run_su0200' 11 @{ Trust = @($pB) }
$t0 = Get-Date
$r = Invoke-Captured { Invoke-ClientSigned $u.D 'run_su0200' }
$took = ((Get-Date) - $t0).TotalSeconds
Check 'rollback: exit 1, "did not connect ... version 10 is back"' ($r.Rc -eq 1 -and $r.Out -match 'failed: version 11 did not connect within 0 minutes, so version 10 is back\.') $r.Out
Check 'rollback: every file, device.conf and update-keys are the old ones again' (Test-SameHashes $before (Get-FileHashes))
Check 'rollback: the tunnel was restarted, then restarted back' (($script:Restarts -join ',') -ceq 'new,back') ($script:Restarts -join ',')
Check 'rollback: previous\ and next\ are gone; it waited SuWait seconds' (-not (Test-Path -LiteralPath $Prev) -and -not (Test-Path -LiteralPath $Next) -and $took -ge 4 -and $took -lt 30) "took=$took"
Check 'rollback: tasks.log says so' ((Read-Text $TLog) -match 'version 11 did not connect; going back to version 10')
# The tunnel turned off at this computer while the update ran: put back, not started.
Reset-Su; $script:ConnectT = $false; $script:DisabledT = $false
$before = Get-FileHashes
$u = New-Update 'run_su0201' 11
${function:Switch-RhFilesSaved} = ${function:Switch-RhFiles}
function Switch-RhFiles([string[]]$Names) { $ok = Switch-RhFilesSaved $Names; $script:DisabledT = $true; return $ok }
$r = Invoke-Captured { Invoke-ClientSigned $u.D 'run_su0201' }
${function:Switch-RhFiles} = ${function:Switch-RhFilesSaved}
Check 'turned off meanwhile: the old version is back and the tunnel is not started' ($r.Rc -eq 1 -and $r.Out.Contains('turned off on this computer meanwhile') -and (Test-SameHashes $before (Get-FileHashes)) -and $script:Restarts.Count -eq 0) $r.Out
# A switch that fails halfway is undone.
Reset-Su
$before = Get-FileHashes
$u = New-Update 'run_su0202' 11
function Switch-RhFiles([string[]]$Names) { Move-RhFile (Join-Path $Next 'remotehound-services.ps1') (Join-Path $Dir 'remotehound-services.ps1'); return $false }
$r = Invoke-Captured { Invoke-ClientSigned $u.D 'run_su0202' }
${function:Switch-RhFiles} = ${function:Switch-RhFilesSaved}
Check 'switch fails halfway: undone, version 10 stays' ($r.Rc -eq 1 -and $r.Out.Contains('the new files could not be put in place; version 10 stays') -and (Test-SameHashes $before (Get-FileHashes)) -and -not (Test-Path -LiteralPath $Prev)) $r.Out

# ---- an update cut off: pending / undo at the next start (Invoke-RhSettle) -----------------------------
# Prepares an update up to "switched" (pending written, files moved), run folder "running", its process gone.
function New-CutOff([string]$Id, [int]$V) {
    $u = New-Update $Id $V
    $m = Read-RhManifest ([IO.File]::ReadAllBytes((Join-Path $u.D 'manifest')))
    $ast = Read-RhScript (Join-Path $u.D 'script.gz') $m
    $names = Save-RhNext $ast
    [void](Save-RhPrevious $Id '10' $m $names)
    [void](Switch-RhFiles $names)
    [IO.File]::WriteAllText((Join-Path $u.D 'payload.json'), '{"run_id":"' + $Id + '","task":"client.signed"}')
    [IO.File]::WriteAllText((Join-Path $u.D 'state'), "running`n"); [IO.File]::WriteAllText((Join-Path $u.D 'boot'), "$($script:BootT)`n")
    [IO.File]::WriteAllText((Join-Path $u.D 'pid'), "999999 1`n")
    [IO.File]::WriteAllText((Join-Path $u.D 'output.log'), '')
    return $u
}
Reset-Su
$before = Get-FileHashes
$u = New-CutOff 'run_su0300' 11
Check 'cut off: after the switch, version 11 is in place and pending names the run' ((Get-RhInstalled) -eq '11' -and (Read-Text (Join-Path $Prev 'pending')) -ceq 'run_su0300 10 11')
Invoke-RhSettle
Check 'cut off, never connected: the next start puts version 10 back and restarts the tunnel' ((Test-SameHashes $before (Get-FileHashes)) -and -not (Test-Path -LiteralPath $Prev) -and ($script:Restarts -join ',') -ceq 'back')
Check 'cut off, never connected: the run is reported failed' ((Get-RunState $u.D) -eq 'failed' -and (Read-Text (Join-Path $Outbox 'run_su0300')) -ceq 'failed 1' -and (Read-Text (Join-Path $u.D 'output.log')) -match 'so version 10 is back')
Reset-Su
$u = New-CutOff 'run_su0301' 11
[IO.File]::WriteAllText($ConnF, "11`n")
Invoke-RhSettle
Check 'cut off, version 11 connected: kept, the run is done' ((Get-RhInstalled) -eq '11' -and -not (Test-Path -LiteralPath $Prev) -and (Get-RunState $u.D) -eq 'done' -and $script:Restarts.Count -eq 0)
Reset-Su
$u = New-CutOff 'run_su0302' 11
[IO.File]::WriteAllText((Join-Path $u.D 'pid'), ((Get-ProcStamp (Get-Process -Id $PID)) + "`n"))
Invoke-RhSettle
Check 'still running (its process is alive, same boot): left alone' ((Test-Path -LiteralPath (Join-Path $Prev 'pending')) -and (Get-RunState $u.D) -eq 'running')
Reset-Su
$before = Get-FileHashes
$u = New-CutOff 'run_su0303' 11
# Going back had begun (undo) and stopped after the watchdog was moved back.
[IO.File]::Move((Join-Path $Prev 'pending'), (Join-Path $Prev 'undo'))
Move-RhFile (Join-Path (Join-Path $Prev 'files') 'tunnel.ps1') (Join-Path $Dir 'tunnel.ps1')
[IO.File]::WriteAllText($ConnF, "11`n")
Invoke-RhSettle
Check 'cut off while going back (undo): finished going back, even though 11 had connected' ((Test-SameHashes $before (Get-FileHashes)) -and -not (Test-Path -LiteralPath $Prev) -and (Get-RunState $u.D) -eq 'failed')
Reset-Su
[void][IO.Directory]::CreateDirectory($Prev); [IO.File]::WriteAllText((Join-Path $Prev 'pending'), "garbage`n")
Invoke-RhSettle
Check 'a pending marker that cannot be read: goes back (nothing to put back here)' (-not (Test-Path -LiteralPath $Prev))

# ---- the update guard (a Scheduled Task): finishes an update whose runner is gone ----------------------------
# Registered before the switch, with a copy of the old runner; removed when the update is settled.
Reset-Su; $script:ConnectT = $true
${function:Restart-RhTunnelSaved} = ${function:Restart-RhTunnel}
$script:GuardSeen = ''
function Restart-RhTunnel([switch]$Back) {
    if (-not $Back) { $script:GuardSeen = '{0} {1}' -f $script:GuardT, ((Test-Path -LiteralPath $GuardPs1) -and [IO.File]::ReadAllText($GuardPs1) -ceq $twOldFiles['remotehound-tasks.ps1']) }
    Restart-RhTunnelSaved -Back:$Back
}
$r = Invoke-Su 'run_su0400' 11
Check 'guard: registered before the switch, with a copy of the old runner in previous\' ($script:GuardSeen -ceq 'True True') $script:GuardSeen
Check 'guard: removed once the new version connected' ($r.Rc -eq 0 -and -not $script:GuardT -and -not (Test-Path -LiteralPath $GuardF)) $r.Out
Reset-Su; $script:ConnectT = $false
$r = Invoke-Su 'run_su0401' 11
Check 'guard: removed once the old version is back' ($r.Rc -eq 1 -and $script:GuardSeen -ceq 'True True' -and -not $script:GuardT) $r.Out
${function:Restart-RhTunnel} = ${function:Restart-RhTunnelSaved}
Reset-Su; $script:GuardFail = $true
$r = Invoke-Su 'run_su0402' 11
Check 'refused: the guard cannot be registered (nothing changed)' (Test-Refused $r 'the update guard (a Scheduled Task that puts the old version back after a restart) could not be registered') $r.Out

# After a restart (the runner is gone), the new version never connects: the guard puts the old one back.
Reset-Su
$before = Get-FileHashes
$u = New-CutOff 'run_su0403' 11
[void](Register-RhGuard)
$t0 = Get-Date
$r = Invoke-Captured { Invoke-CmdGuard }
$took = ((Get-Date) - $t0).TotalSeconds
Check 'guard, never connected: after SuWait, version 10 is back and the tunnel restarted' ((Test-SameHashes $before (Get-FileHashes)) -and -not (Test-Path -LiteralPath $Prev) -and ($script:Restarts -join ',') -ceq 'back' -and $took -ge 4) "took=$took $($r.Out)"
Check 'guard, never connected: the run is reported failed, and the guard removed itself' ((Get-RunState $u.D) -eq 'failed' -and -not $script:GuardT -and -not (Test-Path -LiteralPath $GuardF))
Check 'guard, never connected: tasks.log says so' ((Read-Text $TLog) -match 'client update guard: the update is not settled and its runner is gone')
# The new version connects while the guard waits: kept.
Reset-Su
$u = New-CutOff 'run_su0404' 11
[void](Register-RhGuard)
[IO.File]::WriteAllText($ConnF, "11`n")
$t0 = Get-Date
$r = Invoke-Captured { Invoke-CmdGuard }
$took = ((Get-Date) - $t0).TotalSeconds
Check 'guard, connected: version 11 is kept at once, the run is done, the guard removed' ((Get-RhInstalled) -eq '11' -and -not (Test-Path -LiteralPath $Prev) -and (Get-RunState $u.D) -eq 'done' -and -not $script:GuardT -and $script:Restarts.Count -eq 0 -and $took -lt 4) "took=$took"
# The runner that started it is still waiting: the guard leaves it alone.
Reset-Su
$u = New-CutOff 'run_su0405' 11
[void](Register-RhGuard)
[IO.File]::WriteAllText((Join-Path $u.D 'pid'), ((Get-ProcStamp (Get-Process -Id $PID)) + "`n"))
$r = Invoke-Captured { Invoke-CmdGuard }
Check 'guard: the update runner is alive: nothing done, the guard stays' ((Test-Path -LiteralPath (Join-Path $Prev 'pending')) -and (Get-RunState $u.D) -eq 'running' -and $script:GuardT)
# RemoteHound is being installed: nothing done.
Reset-Su
$u = New-CutOff 'run_su0406' 11
[void](Register-RhGuard); [IO.File]::WriteAllText($ConnF, "11`n")
Write-Atomic $Hold ($script:BootT + "`n")
$r = Invoke-Captured { Invoke-CmdGuard }
Check 'guard: held by an enrollment: nothing done' ((Test-Path -LiteralPath (Join-Path $Prev 'pending')) -and (Get-RunState $u.D) -eq 'running') (Read-Text $TLog)
Remove-Item -LiteralPath $Hold -Force
# Nothing to settle: it removes itself; a flush removes one left over.
Reset-Su; [void](Register-RhGuard)
$r = Invoke-Captured { Invoke-CmdGuard }
Check 'guard: nothing to settle: removes itself' (-not $script:GuardT -and -not (Test-Path -LiteralPath $GuardF))
Reset-Su; [void](Register-RhGuard)
Invoke-RhSettle
Check 'settle (every run and flush): a guard left over without an update is removed' (-not $script:GuardT)
# Going back is tried again when a file is held for a moment; the guard stays while it is not complete.
Reset-Su
$before = Get-FileHashes
$u = New-CutOff 'run_su0407' 11
[void](Register-RhGuard)
${function:Undo-RhUpdateSaved} = ${function:Undo-RhUpdate}
$script:UndoCalls = 0
function Undo-RhUpdate { $script:UndoCalls++; if ($script:UndoCalls -lt 3) { return 1 }; return (Undo-RhUpdateSaved) }
Invoke-RhSettle
Check 'undo retried: done on the third try, the guard removed' ($script:UndoCalls -eq 3 -and (Test-SameHashes $before (Get-FileHashes)) -and -not $script:GuardT) "calls=$script:UndoCalls"
Reset-Su
$u = New-CutOff 'run_su0408' 11
[void](Register-RhGuard)
$script:UndoCalls = 0
function Undo-RhUpdate { $script:UndoCalls++; return 1 }
$r = Invoke-Captured { Invoke-CmdGuard }
Check 'undo never completes: tried 3 times, the guard stays for the next try' ($script:UndoCalls -eq 3 -and $script:GuardT -and (Get-RunState $u.D) -eq 'running') "calls=$script:UndoCalls"
${function:Undo-RhUpdate} = ${function:Undo-RhUpdateSaved}
# The copy in previous\ runs only _guard, and then on the install folder above it.
Reset-Su
[void][IO.Directory]::CreateDirectory($Prev); [IO.File]::WriteAllText($GuardPs1, $twOldFiles['remotehound-tasks.ps1'])
$gp = & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -File $GuardPs1 status 2>&1; $gr = $LASTEXITCODE
Check 'guard copy: any other command is refused' ($gr -eq 2 -and ($gp -join ' ') -match 'this copy only runs _guard') ($gp -join ' ')
$gp = & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -File $GuardPs1 _guard 2>&1; $gr = $LASTEXITCODE
Check 'guard copy: _guard works on the install folder, not on previous\ (Administrator check names the installed runner)' ($gr -eq 1 -and ($gp -join ' ').Contains($twRunnerPath) -and -not ($gp -join ' ').Contains($GuardPs1)) ($gp -join ' ')
$prevUpper = Join-Path $twDir 'PREVIOUS'
if (Test-Path -LiteralPath (Join-Path $prevUpper 'remotehound-tasks.ps1')) {   # a file system that ignores case, as NTFS does
    $gp = & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -File (Join-Path $prevUpper 'remotehound-tasks.ps1') status 2>&1; $gr = $LASTEXITCODE
    Check 'guard copy: the folder name is compared without case (PREVIOUS)' ($gr -eq 2 -and ($gp -join ' ') -match 'this copy only runs _guard') ($gp -join ' ')
} else { [Console]::Out.WriteLine('SKIP guard copy: the folder name is compared without case (this file system is case-sensitive)') }

# The updater counts as alive by its process (PID and start time); only two readable, different boots say otherwise.
$mkA = @{ SD = (Join-Path $Runs 'run_alive01') }
[void][IO.Directory]::CreateDirectory($mkA.SD)
[IO.File]::WriteAllText((Join-Path $mkA.SD 'pid'), ((Get-ProcStamp (Get-Process -Id $PID)) + "`n"))
[IO.File]::WriteAllText((Join-Path $mkA.SD 'boot'), "$($script:BootT)`n")
$a1 = Test-RhUpdaterAlive $mkA
$script:BootT = ''; $a2 = Test-RhUpdaterAlive $mkA
$script:BootT = '1764409999'; $a3 = Test-RhUpdaterAlive $mkA
$script:BootT = '1764400000'
[IO.File]::WriteAllText((Join-Path $mkA.SD 'pid'), "999999 1`n"); $a4 = Test-RhUpdaterAlive $mkA
Check 'updater alive: same boot yes; boot unreadable still yes; another boot no; a gone process no' ($a1 -and $a2 -and -not $a3 -and -not $a4) "$a1 $a2 $a3 $a4"

# ---- the guard task itself (Windows cmdlets stubbed): made anew, read back, removed for sure -------------------
$script:Tasks = @{}; $script:Sticky = $false; $script:RegAs = 'SYSTEM'
function New-ScheduledTaskAction($Execute, $Argument) { [pscustomobject]@{ Execute = $Execute; Arguments = $Argument } }
function New-ScheduledTaskTrigger { [pscustomobject]@{ Delay = '' } }
function New-ScheduledTaskSettingsSet { [pscustomobject]@{} }
function New-ScheduledTaskPrincipal($UserId) { [pscustomobject]@{ UserId = $UserId } }
function Register-ScheduledTask($TaskName, $Action, $Trigger, $Settings, $Principal, [switch]$Force) {
    if ($script:Tasks.ContainsKey($TaskName) -and -not $Force) { throw 'exists' }
    $script:Tasks[$TaskName] = [pscustomobject]@{ Principal = [pscustomobject]@{ UserId = $script:RegAs }; Actions = @($Action); Forced = [bool]$Force }
}
function Get-ScheduledTask($TaskName, $ErrorAction) {
    if ($script:QueryFails) { Write-Error -Category ConnectionError -Message 'the Task Scheduler does not answer' -ErrorAction Stop }
    if ($script:Tasks.ContainsKey($TaskName)) { return $script:Tasks[$TaskName] }
    if ("$ErrorAction" -eq 'Stop') { Write-Error -Category ObjectNotFound -Message 'No MSFT_ScheduledTask objects found' -ErrorAction Stop }
}
$script:QueryFails = $false
function Unregister-ScheduledTask($TaskName, [switch]$Confirm) { if (-not $script:Sticky) { [void]$script:Tasks.Remove($TaskName) } }
$IsWin = $true
try {
    Reset-Su
    $script:Tasks[$GuardTask] = [pscustomobject]@{ Principal = [pscustomobject]@{ UserId = 'alice' }; Actions = @([pscustomobject]@{ Execute = 'calc.exe'; Arguments = '' }) }
    $ok = Register-RhGuardReal
    $gt = $script:Tasks[$GuardTask]
    Check "guard task: one squatted by a user is deleted and made anew (not updated), as SYSTEM, with the copy's fixed arguments" ($ok -and -not $gt.Forced -and $gt.Principal.UserId -eq 'SYSTEM' -and @($gt.Actions).Count -eq 1 -and
        $gt.Actions[0].Arguments -ceq ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File {0} _guard' -f (Quote $GuardPs1)) -and (Test-Path -LiteralPath $GuardF)) (($gt | ConvertTo-Json -Depth 4 -Compress) + " " + (Read-Text $TLog))
    $script:Tasks.Clear(); $script:Tasks[$GuardTask] = [pscustomobject]@{ Principal = [pscustomobject]@{ UserId = 'alice' }; Actions = @() }; $script:Sticky = $true
    Check 'guard task: one that cannot be removed -> not registered (the update is refused)' (-not (Register-RhGuardReal))
    $script:Sticky = $false; $script:Tasks.Clear(); $script:RegAs = 'alice'
    Check 'guard task: read back not as SYSTEM -> not registered' (-not (Register-RhGuardReal))
    $script:RegAs = 'SYSTEM'; $script:Tasks.Clear(); [void](Register-RhGuardReal); $script:Sticky = $true
    Unregister-RhGuardReal
    Check 'guard task: not removed -> .guard stays, so the next run or flush tries again' ($script:Tasks.ContainsKey($GuardTask) -and (Test-Path -LiteralPath $GuardF))
    $script:Sticky = $false; $script:QueryFails = $true; Unregister-RhGuardReal
    Check 'guard task: the query fails after removing -> .guard stays (only "not found" counts as gone)' (Test-Path -LiteralPath $GuardF)
    $script:QueryFails = $false; Unregister-RhGuardReal
    Check 'guard task: removed -> .guard goes' (-not $script:Tasks.ContainsKey($GuardTask) -and -not (Test-Path -LiteralPath $GuardF))
    $script:QueryFails = $true
    Check 'guard task: a query that fails -> not registered (the update is refused)' (-not (Register-RhGuardReal))
    $script:QueryFails = $false
} finally { $IsWin = $false; foreach ($f in 'New-ScheduledTaskAction', 'New-ScheduledTaskTrigger', 'New-ScheduledTaskSettingsSet', 'New-ScheduledTaskPrincipal', 'Register-ScheduledTask', 'Get-ScheduledTask', 'Unregister-ScheduledTask') { Remove-Item -Path "Function:\$f" -ErrorAction SilentlyContinue } }

# ---- uninstall.ps1: the guard task is removed after the runners are stopped, and the folder kept while it exists ---
$twUninst = Get-EmbeddedFrom $twAst '$uninstallPs1'
$twIsAdminLine = [regex]::Match($twUninst, '(?m)^\$isAdmin = .*$').Value
function Invoke-Uninstall([string]$Name, [string]$Mode) {
    $root = Join-Path (Join-Path $twWork $Name) 'RemoteHound'
    [void][IO.Directory]::CreateDirectory((Join-Path $root 'previous'))
    [IO.File]::WriteAllText((Join-Path (Join-Path $root 'previous') 'remotehound-tasks.ps1'), '# the guard copy')
    # Stubs for the Windows cmdlets: a runner that is stopped registers the guard
    # a moment before it dies ("late"); or the guard cannot be removed ("sticky").
    $pre = @'
$global:Log = New-Object System.Collections.ArrayList
$global:Guard = $false; $global:Killed = 0
function Stop-ScheduledTask { }
$global:Tunnel = $true
function Get-Command { if ($env:TW_MODE -ne 'nocmd') { $true } }
function Get-ScheduledTask($TaskName) {
    if ($env:TW_MODE -eq 'query-fails' -and $TaskName -eq 'RemoteHound Update Guard') { Write-Error -Category ConnectionError -Message 'no answer' -ErrorAction Stop }
    if (($TaskName -eq 'RemoteHound Update Guard' -and $global:Guard) -or ($TaskName -eq 'RemoteHound Tunnel' -and $global:Tunnel)) { return 'task' }
    Write-Error -Category ObjectNotFound -Message 'No MSFT_ScheduledTask objects found' -ErrorAction Stop
}
function Unregister-ScheduledTask($TaskName) {
    [void]$global:Log.Add("unregister $TaskName")
    if ($TaskName -eq 'RemoteHound Update Guard' -and $env:TW_MODE -ne 'sticky') { $global:Guard = $false }
    if ($TaskName -eq 'RemoteHound Tunnel' -and $env:TW_MODE -ne 'tunnel-sticky') { $global:Tunnel = $false }
}
function Get-CimInstance { if ($global:Killed -lt 1) { [pscustomobject]@{ ProcessId = 4242; CommandLine = 'powershell -File "' + (Join-Path $PSScriptRoot 'remotehound-tasks.ps1') + '" _exec run_x' } } }
function Stop-Process { [void]$global:Log.Add('stop'); $global:Killed++; if ($env:TW_MODE -in 'late', 'sticky') { $global:Guard = $true } }
function Start-Sleep { }
'@
    $body = $twUninst.Replace($twIsAdminLine, '$isAdmin = $true')
    [IO.File]::WriteAllText((Join-Path $root 'uninstall.ps1'), $pre + "`n" + $body + "`n")
    $env:TW_MODE = $Mode; $env:ProgramData = $twWork; $env:TEMP = $twWork
    $out = & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -File (Join-Path $root 'uninstall.ps1') 2>&1
    return @{ Rc = $LASTEXITCODE; Out = ($out -join ' '); Gone = -not (Test-Path -LiteralPath $root) }
}
$u1 = Invoke-Uninstall 'un1' 'late'
Check 'uninstall: a guard registered by a runner while it is stopped is removed afterwards; the folder is deleted' ($u1.Rc -eq 0 -and $u1.Gone -and $u1.Out.Contains('RemoteHound has been removed')) $u1.Out
$u2 = Invoke-Uninstall 'un2' 'sticky'
Check 'uninstall: a guard task that stays -> the folder is kept (it points into it), named, exit 1' ($u2.Rc -eq 1 -and -not $u2.Gone -and $u2.Out.Contains('RemoteHound Update Guard') -and $u2.Out.Contains('so the folder was kept')) $u2.Out
$u3 = Invoke-Uninstall 'un3' 'tunnel-sticky'
Check 'uninstall: a tunnel task that stays -> the folder is kept too, named, exit 1' ($u3.Rc -eq 1 -and -not $u3.Gone -and $u3.Out.Contains('"RemoteHound Tunnel"') -and $u3.Out.Contains('so the folder was kept')) $u3.Out
$u4 = Invoke-Uninstall 'un4' 'query-fails'
Check 'uninstall: a task query that fails counts as there -> the folder is kept, exit 1' ($u4.Rc -eq 1 -and -not $u4.Gone -and $u4.Out.Contains('RemoteHound Update Guard')) $u4.Out
$u5 = Invoke-Uninstall 'un5' 'nocmd'
Check 'uninstall: no ScheduledTasks module on an Administrator install counts as there -> the folder is kept, exit 1' ($u5.Rc -eq 1 -and -not $u5.Gone) $u5.Out
$u6 = Invoke-Uninstall 'un6' 'ok'
Check 'uninstall: both tasks gone ("not found") -> removed, exit 0' ($u6.Rc -eq 0 -and $u6.Gone) $u6.Out
Check 'uninstall: the guard task is removed only after the runner processes are stopped' ($twUninst.IndexOf('Unregister-ScheduledTask -TaskName $tn') -gt $twUninst.IndexOf('& $users | ForEach-Object { Stop-Process'))
Remove-Item Env:\TW_MODE -ErrorAction SilentlyContinue

# ---- the runner: payload, consent, "updates off" ----------------------------------------------------------------
function Start-TaskProcess([string]$Id) {
    $p = New-RedirectedProcess '/bin/sh' '-c "echo exec; : >../refused; exit 1"' (Join-Path (Join-Path $Runs $Id) 'work')
    try { $p.StandardInput.Close() } catch { }
    return $p
}
$script:Payloads = @{}
function Invoke-TaskSsh([string[]]$Command, [byte[]]$Stdin, [int]$MaxOut, $C) {
    if ($Command[0] -eq 'task-fetch') { return @{ Rc = 0; Out = $script:Payloads[$Command[2]]; Err = ''; TooBig = $false } }
    return @{ Rc = 0; Out = "ok`n"; Err = ''; TooBig = $false }
}
function New-SignedPayload([string]$Id) {
    $u = New-Update ('tmp_' + $Id) 11
    $dl = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + 3600
    $j = ConvertTo-Json -Compress -InputObject ([ordered]@{ run_id = $Id; task = 'client.signed'; params = @{}; deadline_unix = $dl; timeout_seconds = 60
            manifest_b64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $u.D 'manifest')))
            signature_rsa_b64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $u.D 'manifest.rsa')))
            script_b64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $u.D 'script.gz'))) })
    Remove-Item -LiteralPath $u.D -Recurse -Force
    return @{ Json = $j; U = $u }
}
Reset-Su
$sp = New-SignedPayload 'run_rp0001'; $script:Payloads['run_rp0001'] = $sp.Json
$c = Read-DeviceConf
Invoke-ProcessRun 'run_rp0001' $c
$rd = Join-Path $Runs 'run_rp0001'
Check 'runner: client.signed at catalog runs, with the manifest, signature and script in the run folder' ((Test-Path -LiteralPath (Join-Path $rd 'manifest')) -and (Test-Path -LiteralPath (Join-Path $rd 'manifest.rsa')) -and (Test-Path -LiteralPath (Join-Path $rd 'script.gz')) -and (Read-Out 'run_rp0001') -match 'exec') (Read-Text (Join-Path $rd 'output.log'))
$pj = Read-Text (Join-Path $rd 'payload.json')
Check 'runner: payload.json keeps none of them (blanked)' ($pj -match '"manifest_b64":""' -and $pj -match '"script_b64":""' -and $pj -match '"signature_rsa_b64":""')
Check 'runner: a refused update (refused marker, exit 1) is reported refused, not failed' ((Get-RunState $rd) -eq 'refused' -and (Read-Text (Join-Path $Outbox 'run_rp0001')) -ceq 'refused -1')
Check 'runner: the time limit of client.signed is fixed (2 x the wait + 10 minutes), whatever the server says' ((Read-Text (Join-Path $rd 'timeout')) -eq [string]($SuWait * 2 + 600))
Reset-Su
[IO.File]::WriteAllText($TConf, "RH_TASKS=catalog`nRH_TASKS_PAUSED=0`nRH_UPDATES=off`n")
$sp = New-SignedPayload 'run_rp0002'; $script:Payloads['run_rp0002'] = $sp.Json
Invoke-ProcessRun 'run_rp0002' $c
$rd = Join-Path $Runs 'run_rp0002'
Check 'updates off: client.signed is refused before anything is written or run' ((Get-RunState $rd) -eq 'refused' -and (Read-Out 'run_rp0002') -match 'client updates are turned off on this computer' -and -not (Test-Path -LiteralPath (Join-Path $rd 'manifest')) -and -not ((Read-Out 'run_rp0002') -match 'exec'))
Reset-Su
[IO.File]::WriteAllText($TConf, "RH_TASKS=off`nRH_TASKS_PAUSED=0`nRH_UPDATES=on`n")
$sp = New-SignedPayload 'run_rp0003'; $script:Payloads['run_rp0003'] = $sp.Json
Invoke-ProcessRun 'run_rp0003' $c
Check 'level off: client.signed is refused (never fetched)' ((Run-State 'run_rp0003') -eq 'refused' -and (Read-Out 'run_rp0003') -match 'level off')
Reset-Su
$sp = New-SignedPayload 'run_rp0004'
$script:Payloads['run_rp0004'] = $sp.Json.Replace('"script_b64":"', '"script_b64":"!')
Invoke-ProcessRun 'run_rp0004' $c
Check 'runner: a field that is not base64 is refused as incomplete' ((Run-State 'run_rp0004') -eq 'refused' -and (Read-Out 'run_rp0004') -match 'the update is incomplete')
Reset-Su
$sp = New-SignedPayload 'run_rp0005'
$script:Payloads['run_rp0005'] = $sp.Json.Replace('"timeout_seconds":60', '"timeout_seconds":60,"params2":{"manifest_b64":"QUFB"}')
Invoke-ProcessRun 'run_rp0005' $c
Check 'runner: a field given twice is refused as incomplete' ((Run-State 'run_rp0005') -eq 'refused' -and (Read-Out 'run_rp0005') -match 'the update is incomplete')
Check 'runner: client.update (unsigned) stays refused on Windows' ($CustomTasks -ccontains 'client.update' -and $TaskParams.ContainsKey('client.signed') -and @($TaskParams['client.signed']).Count -eq 0)

# ---- commands: updates on | off, status, _stop-update --------------------------------------------------------------
Reset-Su
$r = Invoke-Captured { Invoke-Main @('updates', 'off') }
Check 'updates off: Administrator only, writes RH_UPDATES=off, keeps the level, reconnects' ($r.Rc -eq 0 -and (Read-Text $TConf) -ceq "RH_TASKS=catalog`nRH_TASKS_PAUSED=0`nRH_UPDATES=off" -and $r.Out -match 'would reconnect') $r.Out
$r = Invoke-Captured { Invoke-Main @('status') }
Check 'status: says updates are off' ($r.Out -match 'Signed client updates: off') $r.Out
$r = Invoke-Captured { Invoke-Main @('enable', 'catalog') }
Check 'enable catalog keeps updates off' ((Read-Level).Updates -eq 'off')
$script:IsAdminT = $false
$r = Invoke-Captured { Invoke-Main @('updates', 'on') }
Check 'updates on: refused for a non-Administrator, unchanged' ($r.Rc -eq 1 -and $r.Err -match 'Administrator PowerShell' -and (Read-Level).Updates -eq 'off')
$script:IsAdminT = $true
$r = Invoke-Captured { Invoke-Main @('updates', 'maybe') }
Check 'updates: anything but on|off is a usage error' ($r.Rc -eq 1 -and $r.Err -match 'usage: updates on \| off')
$r = Invoke-Captured { Invoke-Main @('updates', 'on') }
Check 'updates on' ($r.Rc -eq 0 -and (Read-Level).Updates -eq 'on')
[IO.File]::WriteAllText($TConf, "RH_TASKS=catalog`nRH_TASKS_PAUSED=0`n")
Check 'tasks.conf without RH_UPDATES (client 9): updates on' ((Read-Level).Updates -eq 'on')
[IO.File]::WriteAllText($TConf, "RH_TASKS=catalog`nRH_TASKS_PAUSED=0`nRH_UPDATES=yes`n")
Check 'RH_UPDATES other than on: off' ((Read-Level).Updates -eq 'off')
Reset-Su
$r = Invoke-Captured { Invoke-Main @('status') }
Check 'status: on, with the trusted key ID' ($r.Out -match ('Signed client updates: on at level catalog, keys ' + (Get-Id $pA))) $r.Out
$script:IsAdminT = $false
$r = Invoke-Captured { Invoke-Main @('_stop-update') }
Check '_stop-update: Administrator only' ($r.Rc -eq 1 -and -not (Test-Path -LiteralPath $Hold))
$script:IsAdminT = $true
$r = Invoke-Captured { Invoke-Main @('_stop-update') }
Check '_stop-update: writes .installing with this boot; runners are held' ($r.Rc -eq 0 -and (Read-Text $Hold) -eq $script:BootT -and (Test-RhHeld))
$r = Invoke-Captured { Invoke-Main @('flush') }
Check 'held: flush does nothing (no settle, no fetch)' ($r.Rc -eq 0 -and (Read-Text $TLog) -match 'being installed or removed; not now')
$script:BootT = '1764409999'
Check 'held: not after a restart' (-not (Test-RhHeld))
$script:BootT = ''
Check 'held: still, when this boot cannot be read' (Test-RhHeld)
$script:BootT = '1764400000'
[IO.File]::WriteAllText($Hold, '')
Check 'held: still, when .installing names no boot' (Test-RhHeld)
(Get-Item -LiteralPath $Hold -Force).LastWriteTimeUtc = [DateTime]::UtcNow.AddMinutes(-11)
Check 'held: not after 10 minutes' (-not (Test-RhHeld))

# ---- tunnel.ps1: updates= on the agent line, .connected at "ok" ----------------------------------------------------
$twTunnel = [System.Management.Automation.Language.Parser]::ParseInput((Get-EmbeddedFrom $twAst '$tunnelPs1'), [ref]$null, [ref]$null)
foreach ($f in $twTunnel.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in 'Get-UpdatesFact', 'Get-AgentArgs', 'Invoke-ControlLine' }, $false)) {
    . ([scriptblock]::Create($f.Extent.Text))
}
$TasksConf = $TConf; $TasksPs1 = $twRunnerPath
$script:PrivateT = $true
function Test-RhPrivatePath([string[]]$Paths) { return $script:PrivateT }
function Write-Log([string]$Level, [string]$Message) { }
function Start-Runner([string[]]$RunnerArgs) { }
$script:RunnerStarts = New-Object System.Collections.ArrayList
$env:COMPUTERNAME = 'PC-1'
Reset-Su; Set-Keys @($pA, $pC)
Check 'tunnel: updates= names the ID of each trusted key' ((Get-UpdatesFact) -ceq ((Get-Id $pA) + ',' + (Get-Id $pC))) (Get-UpdatesFact)
$script:PrivateT = $false
Check 'tunnel: update-keys another account can write: none' ((Get-UpdatesFact) -ceq 'none')
$script:PrivateT = $true
[IO.File]::WriteAllText($TConf, "RH_TASKS=catalog`nRH_TASKS_PAUSED=0`nRH_UPDATES=off`n")
Check 'tunnel: updates off: off' ((Get-UpdatesFact) -ceq 'off')
Reset-Su; Set-Keys @()
Check 'tunnel: no update-keys: none' ((Get-UpdatesFact) -ceq 'none')
[IO.File]::WriteAllText($UKeys, "$pA`n`n")
Check 'tunnel: an empty line in update-keys: none' ((Get-UpdatesFact) -ceq 'none')
$tc = @{ RH_DEVICE_ID = 'dev_test01'; RH_SSH_HOST = 'rh.example.com'; RH_CLIENT_VERSION = '10'; ServicesCsv = 'rdp:3389' }
$line = (Get-AgentArgs $tc 'catalog' 'none' ((Get-Id $pA))) -join ' '
Check 'tunnel: the agent line ends with updates=<id>' ($line -ceq ('dev_test01@rh.example.com agent v2 os=windows ver=10 host=PC-1 services=rdp:3389 tasks=catalog svc=none updates=' + (Get-Id $pA))) $line
$line = (Get-AgentArgs $tc 'catalog' '' 'x;calc') -join ' '
Check 'tunnel: a value that is not off|none|IDs is left out' (-not $line.Contains('updates=')) $line
Check 'tunnel: updates= is sent at level catalog only' ($twTunnel.Extent.Text.Contains("`$upd = ''; if (`$lvl -ceq 'catalog') { `$upd = Get-UpdatesFact }"))
Remove-Item -LiteralPath $ConnF -Force -ErrorAction SilentlyContinue
$script:ClientVersion = '11'
Invoke-ControlLine 'ok dev_other1' 'dev_test01'
Check 'tunnel: "ok" for another device writes no .connected' (-not (Test-Path -LiteralPath $ConnF))
Invoke-ControlLine 'ok dev_test01' 'dev_test01'
Check 'tunnel: "ok <device_id>" writes its version to .connected' ((Read-Text $ConnF) -ceq '11')

# ---- the bootstrap: what it installs, and the file table ------------------------------------------------------------------
$tbl = (Get-RhTopAssign $twAst 'RhUpdateFiles').SafeGetValue()
$written = @([regex]::Matches($twText, "Write-TextFile \(Join-Path \`$dir '([a-z-]+\.ps1)'\) \`$([A-Za-z]+Ps1)") | ForEach-Object { '{0}={1}' -f $_.Groups[2].Value, $_.Groups[1].Value } | Sort-Object)
$listed = @($tbl.Keys | Sort-Object | ForEach-Object { '{0}={1}' -f $_, $tbl[$_] })
Check 'bootstrap: $RhUpdateFiles names exactly the scripts the installer writes' (($written -join ' ') -ceq ($listed -join ' ')) ("written: $($written -join ' ') listed: $($listed -join ' ')")
Check 'bootstrap: $RhUpdateFiles is removed after the install (nothing left in the iex session)' ($twText -match 'Remove-Variable -Name [^\n]*RhUpdateFiles')
Check 'bootstrap: the enrollment stops a running update first (_stop-update) and ends the hold after writing' ($twText.Contains('" _stop-update'' -f $oldRunner') -and $twText.Contains("`$holdPath = Join-Path `$dir '.installing'"))
Check 'bootstrap: update-keys is written from the server''s keys at an Administrator install only' ($twText.Contains("Write-TextFile `$ukPath") -and $twText.Contains("`$UpdateKeys = '__RH_UPDATE_KEYS__'"))

# The installed runner is checked again right before the enrollment runs it (Get-Item and Get-Acl stubbed).
$tiFn = @($twAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-RhTrustedItem' }, $true))
Check 'bootstrap: Test-RhTrustedItem is there once' ($tiFn.Count -eq 1)
function Test-Ti([string]$Owner = 'S-1-5-32-544', [string[]]$Allow = @('S-1-5-18', 'S-1-5-32-544'), [string[]]$Deny = @(), [bool]$Dir = $false, [bool]$Protected = $true, [bool]$Link = $false, [switch]$Missing, [switch]$NoAcl) {
    function Get-Item { if ($Missing) { throw 'not found' }; $a = [IO.FileAttributes]::Normal; if ($Link) { $a = [IO.FileAttributes]::ReparsePoint }; return [pscustomobject]@{ Attributes = $a; PSIsContainer = $Dir } }
    function Get-Acl {
        if ($NoAcl) { throw 'access denied' }
        $rules = @(); foreach ($s in $Allow) { $rules += [pscustomobject]@{ AccessControlType = 'Allow'; IdentityReference = [pscustomobject]@{ Value = $s } } }
        foreach ($s in $Deny) { $rules += [pscustomobject]@{ AccessControlType = 'Deny'; IdentityReference = [pscustomobject]@{ Value = $s } } }
        $o = [pscustomobject]@{ AreAccessRulesProtected = $Protected; O = $Owner; R = $rules }
        $o | Add-Member ScriptMethod GetOwner { param($t) [pscustomobject]@{ Value = $this.O } }
        $o | Add-Member ScriptMethod GetAccessRules { param($a, $b, $t) $this.R }
        return $o
    }
    . ([scriptblock]::Create($tiFn[0].Extent.Text))
    return (Test-RhTrustedItem 'X' @('S-1-5-18', 'S-1-5-32-544') @('S-1-5-18', 'S-1-5-32-544'))
}
Check 'trusted item: owned by Administrators or SYSTEM with only their entries' ((Test-Ti) -and (Test-Ti -Owner 'S-1-5-18') -and (Test-Ti -Dir $true) -and (Test-Ti -Deny @('S-1-5-32-545')))
Check 'trusted item: a file owned by another account is refused' (-not (Test-Ti -Owner 'S-1-5-21-1-2-3-1001'))
Check 'trusted item: an Allow entry for another account is refused' (-not (Test-Ti -Allow @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-32-545')))
Check 'trusted item: a folder that inherits entries is refused' (-not (Test-Ti -Dir $true -Protected $false))
Check 'trusted item: a link, a missing item and an unreadable ACL are refused' (-not (Test-Ti -Link $true) -and -not (Test-Ti -Missing) -and -not (Test-Ti -NoAcl))
$tiAt = $twText.IndexOf('if (-not (Test-RhTrustedItem $p $ownerSids $dirSids)) {'); $tiRun = $twText.IndexOf('" _stop-update'' -f $oldRunner')
Check 'bootstrap: the folder and the old runner are checked right before it runs, and a failure stops the install' ($tiAt -gt 0 -and $tiRun -gt $tiAt -and $twText.Substring($tiAt, $tiRun - $tiAt) -match '(?s)^[^\n]*\n\s+Fail ' -and $twText.Contains('foreach ($p in @($dir, $oldRunner)) {'))

# The real bootstrap.ps1, as version 11, end to end once more with the 4096-bit key and the CSP path skipped.
Reset-Su; Set-Keys @($pC); $script:ConnectT = $true
$r = Invoke-Su 'run_su0400' 11 @{ Signer = $kC; Trust = @($pC) }
Check 'installed with a 4096-bit key' ($r.Rc -eq 0) $r.Out

if ($script:twFails -gt 0) { exit 1 }
exit 0

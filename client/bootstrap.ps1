# =============================================================================
#  RemoteHound device bootstrap for Windows                    (Apache-2.0)
#  Client protocol v1 (agent v2) - see docs/specs/CLIENT_PROTOCOL.md in the RemoteHound repo
#  Works in Windows PowerShell 5.1 and PowerShell 7.
# =============================================================================
#
#  You were probably asked to run (in PowerShell):
#      irm https://<server>/e/<code> | iex
#  To read this script first:
#      irm https://<server>/e/<code>.ps1
#  (Downloading it does not use up the code. Only step 3 below does.)
#  Build scripts with a reusable provisioning code fetch it from /e with the
#  code in a header; the code is then not in this text (Windows logs script
#  text) and is read from $env:RH_PROVISION_CODE.
#  Run PowerShell "as Administrator" for a full install that starts at boot;
#  without admin rights it installs for your user only and runs while you are
#  logged in.
#
#  WHAT IT DOES
#   1. Checks this computer: Windows edition, admin rights, and which
#      remote-access services listen on localhost (SSH 22, RDP 3389, VNC 5900).
#   2. Makes a new SSH key pair for this device (ed25519) with the built-in
#      OpenSSH client. The private key never leaves this computer, is never
#      printed or logged, and only SYSTEM + Administrators (or, without admin,
#      you + SYSTEM) can read it.
#   3. Sends the PUBLIC key, the one-time code, hostname, OS and service list
#      to your RemoteHound server, which returns this device's id and the
#      server's host key (pinned).
#   4. Admin only: turns on Remote Desktop (registry setting only; Windows Home
#      has no RDP server and is skipped) and, if you agree, the optional
#      OpenSSH Server. It does NOT open the Remote Desktop firewall rule: the
#      tunnel connects to localhost, so RDP stays closed to your network.
#   5. Writes a watchdog script (tunnel.ps1) and a Scheduled Task
#      "RemoteHound Tunnel" that keeps ONE outbound `ssh -R` connection to the
#      server running, and starts it.
#   6. Waits until the server sees the tunnel and prints "Connected".
#
#  WHAT IT WRITES (nothing else is changed)
#   Admin:     %ProgramData%\RemoteHound\  + Scheduled Task "RemoteHound Tunnel"
#              (runs as SYSTEM at startup and every 5 minutes; one instance)
#   Not admin: %LOCALAPPDATA%\RemoteHound\ + Scheduled Task "RemoteHound Tunnel"
#              for your user at logon (and every 5 minutes; one instance)
#   The folder holds: id_ed25519 (+ .pub), known_hosts, ssh_config (empty, so
#   your own ssh settings cannot interfere), device.conf, tunnel.ps1,
#   tunnel.log, state, uninstall.ps1; and knock.conf when the server's host
#   firewall uses knocking: this device's own knock secret (private like the
#   key), so the tunnel can let itself back in when this PC's public address
#   changes. Admin installs also get remotehound-tasks.ps1, tasks.conf and
#   update-keys (device tasks; see below), once tasks run a tasks folder, and
#   remotehound-services.ps1 (more services; see below; it writes
#   services.conf).
#
#  DEVICE TASKS (off unless you turn them on; Administrator installs only)
#   RemoteHound can install and update software (Chocolatey) and restart this
#   PC only if an Administrator here allows it. To allow these built-in tasks
#   at enrolment, run in an Administrator PowerShell:
#       $env:RH_TASKS = 'catalog'; irm https://<server>/e/<code> | iex
#   Later, as Administrator:
#       powershell -ExecutionPolicy Bypass -File "<folder>\remotehound-tasks.ps1" enable catalog | disable
#   At level catalog this PC also takes new versions of this client, but only
#   versions signed with a key in update-keys (written at enrolment; protocol
#   section 12.14). If a new version does not connect within 10 minutes, the
#   old one is put back. To refuse them, as Administrator:
#       powershell -ExecutionPolicy Bypass -File "<folder>\remotehound-tasks.ps1" updates off
#
#  MORE SERVICES (Administrator installs only; protocol section 14)
#   An Administrator here can let RemoteHound reach up to 16 more services:
#   another port on this PC or a machine on its own network. Each waits for
#   approval in the RemoteHound console. As Administrator:
#       powershell -ExecutionPolicy Bypass -File "<folder>\remotehound-services.ps1" add rdp 192.168.1.20:3389 | remove 10000 | list
#       powershell -ExecutionPolicy Bypass -File "<folder>\remotehound-services.ps1" add https localhost:8443 --public
#       powershell -ExecutionPolicy Bypass -File "<folder>\remotehound-services.ps1" public 10000 on | off
#
#  HOW TO UNDO
#   powershell -ExecutionPolicy Bypass -File "<folder>\uninstall.ps1"
#   (from an Administrator PowerShell if you installed as Administrator). It
#   removes the task and the folder. Remote Desktop / OpenSSH Server are left
#   as they are, because you may rely on them.
#
#  Running it again with a new code is safe: the folder is reused, a fresh key
#  is made and the task is replaced. If enrolment fails, an existing working
#  connection is left untouched.
#
#  This file is pure ASCII on purpose (Windows PowerShell 5.1 reads scripts
#  without a byte-order mark as ANSI). It never uses `exit`, so running it
#  through `| iex` cannot close your PowerShell window.
# =============================================================================

function Invoke-RemoteHoundEnrol {
    $ErrorActionPreference = 'Stop'

    # ---- filled in by the server when it hands out this script --------------
    $BaseUrl = '__RH_BASE_URL__'
    $Code = '__RH_CODE__'   # empty for a build script: see Get-RhCode
    # For the diagnostics block only (checked below, never used in a command):
    # the address this computer fetched the script from, as the server saw it,
    # and the server's SSH tunnel address. Empty if the server did not know.
    $SeenIp = '__RH_SEEN_IP__'
    $SshAddr = '__RH_SSH_ADDR__'
    # The public keys that may sign new versions of this client (protocol
    # section 12.14), separated by spaces; written to update-keys below.
    $UpdateKeys = '__RH_UPDATE_KEYS__'
    # -------------------------------------------------------------------------
    $ClientVersion = '13'    # 2: the watchdog knocks by itself (protocol section 11); 3: device tasks (section 12.9); 4: logs.errors (section 12.11); 5: Store apps (section 12.9); 6: security.posture (section 12.13); 7: posture fixes (Bitdefender, undated detections, Group Policy firewall), payload blanked before parsing; 8: more services, remotehound-services.ps1 (section 14); 9: uninstall.ps1 says when a step failed (exit 1), the new key never lost while it replaces the old; 10: signed client updates with automatic rollback (section 12.14); 11: the first version after 10, so a Windows device can take a signed update (section 12.14) end to end; 12: the next version after 11, to try an update that is rolled back on a real PC; 13: security.scan (section 12.15)
    $TaskName = 'RemoteHound Tunnel'
    # Diagnostics (protocol section 1a): each value once known and validated.
    $diag = @{ Step = 0; StepName = 'starting'; Computer = ''; Ip = ''; Url = ''; Ssh = ''; SshVer = ''; Admin = $null; Exit = 1 }

    # ---- output (the check/cross marks only where the console can show them)
    $utf8 = $false
    try { $utf8 = ([Console]::OutputEncoding.CodePage -eq 65001) } catch { }
    if ($utf8) { $markOk = [string][char]0x2713; $markBad = [string][char]0x2717 } else { $markOk = '+'; $markBad = 'x' }
    function Step([int]$n, [string]$text) {
        $diag.Step = $n
        $diag.StepName = @('starting', 'checking this computer', 'creating the key', 'registering', 'turning on services', 'installing the tunnel', 'connecting the tunnel')[$n]
        Write-Host ''; Write-Host ("[{0}/6] {1}" -f $n, $text)
    }
    # The diagnostics block: printed after step 1 and after every failure, so
    # whoever helps can read it off the screen. No code, no key.
    function Show-Diag {
        if ($null -eq $diag.Admin) { $inst = 'not checked yet' }
        elseif ($diag.Admin) { $inst = 'system-wide (running as Administrator)' }
        else { $inst = 'this user only (not Administrator; run PowerShell as administrator for system-wide)' }
        if ($diag.Ip) { $ipText = '{0} (as the server sees it)' -f $diag.Ip } else { $ipText = 'not known' }
        $client = 'RemoteHound script v' + $ClientVersion
        if ($diag.SshVer) { $client = $client + ', ' + $diag.SshVer }
        Write-Host ''
        Write-Host '  Diagnostics (read these out to the person helping you):'
        Write-Host ('    Computer:    {0}' -f $(if ($diag.Computer) { $diag.Computer } else { 'not checked yet' }))
        Write-Host ('    Public IP:   {0}' -f $ipText)
        Write-Host ('    Server:      {0}' -f $(if ($diag.Url) { $diag.Url } else { 'not set (this script did not come from a RemoteHound server)' }))
        Write-Host ('    SSH tunnel:  {0}' -f $(if ($diag.Ssh) { $diag.Ssh } else { 'not known yet' }))
        Write-Host ('    Client:      {0}' -f $client)
        Write-Host ('    Install:     {0}' -f $inst)
    }
    # An IPv4 or IPv6 literal's characters only (the allow-list before printing).
    function Test-IpText($value) {
        return ($value -is [string]) -and ($value -cmatch '^([0-9]{1,3}(\.[0-9]{1,3}){3}|[0-9a-fA-F:.]{2,45})\z') -and ($value -match '[:.]')
    }
    # Turns ssh's own errors, as the watchdog logs them ("WARN ssh: ..."), into
    # @(what failed, what to do), or $null if none is recognised.
    function Get-SshDiagnosis([string[]]$lines, [string]$sshHost, [string]$sshPort) {
        # Only the watchdog's own "WARN ssh:" lines (server lines are "INFO server: ...").
        $e = (@($lines | Where-Object { $_ -cmatch '^\S+ WARN ssh: ' }) | Select-Object -Last 5) -join "`n"
        $a = '{0}:{1}' -f $sshHost, $sshPort
        if ($e -match 'Host key verification failed|IDENTIFICATION HAS CHANGED|host key is known') {
            return @(("the server at {0} answered with a different SSH host key than the one pinned when this device registered (host key mismatch)" -f $a),
                "do not work around this. Something on this network may be intercepting the connection, or the server's key changed; tell the person helping you")
        }
        if ($e -match 'remote port forwarding failed for listen port ([0-9]+)') {
            return @(("the server refused to forward port {0} from this computer (forward refused)" -f $Matches[1]),
                'the person helping you adds that service to this device in RemoteHound (or removes it); the tunnel then connects by itself')
        }
        if ($e -match 'Connection refused') {
            return @(("the server's SSH port {0} refused the connection" -f $a),
                'the RemoteHound SSH service is down, or the SSH port in its Settings is wrong; tell the person helping you')
        }
        if ($e -match 'timed out|No route to host|Network is unreachable|unreachable network|attempt was made to access a socket') {
            return @(("could not reach the server's SSH port {0} (timed out or blocked)" -f $a),
                ("a firewall on this network probably blocks outgoing TCP port {0}. Try another network (for example a phone hotspot) or ask the network's admin to allow it" -f $sshPort))
        }
        if ($e -match 'Could not resolve hostname|not known|No such host') {
            return @(("could not look up the SSH host {0} (DNS)" -f $sshHost), "check this computer's internet connection and DNS settings")
        }
        if ($e -match 'Permission denied') {
            return @("the server refused this device's key", 'the device may have been deleted or disabled in RemoteHound; ask for a new code and run the command again')
        }
        if ($e -match 'Unable to negotiate|no matching') {
            return @("this computer's ssh and the server found no encryption method in common", 'update the OpenSSH Client (Settings > System > Optional features)')
        }
        return $null
    }
    function Ok([string]$text) { Write-Host ("  {0} {1}" -f $markOk, $text) -ForegroundColor Green }
    function Warn([string]$text) { Write-Host ("  ! {0}" -f $text) -ForegroundColor Yellow }
    function Info([string]$text) { Write-Host ("    {0}" -f $text) }
    # Fail: throw a message the top-level catch prints nicely (no `exit` under iex).
    function Fail([string]$text) { throw (New-Object System.Exception ('RH:' + $text)) }

    # ---- helpers ---------------------------------------------------------------
    # Full-string regex match. .NET's `$` also matches before a trailing newline,
    # so patterns end in \z instead.
    function Test-Value([string]$pattern, $value) { return ($value -is [string]) -and ($value -cmatch $pattern) }

    # Run a native program with an exact command line. ProcessStartInfo.Arguments
    # is passed verbatim in PS 5.1 and 7, which side-steps the empty-argument
    # quirks (ssh-keygen -N "" would otherwise need '""' in 5.1 but '' in 7.3+).
    function Invoke-Native([string]$file, [string]$arguments) {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $file
        $psi.Arguments = $arguments
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true
        $p = [System.Diagnostics.Process]::Start($psi)
        $errTask = $p.StandardError.ReadToEndAsync()
        $out = $p.StandardOutput.ReadToEnd()
        $p.WaitForExit()
        return New-Object psobject -Property @{ Code = $p.ExitCode; Out = $out; Err = $errTask.Result }
    }

    # UTF-8 without BOM (a BOM would break known_hosts for ssh). An existing
    # file is deleted first and the new one is created with CreateNew, so it
    # only ever carries the protected ACL inherited from our folder: a file
    # that is overwritten in place keeps its old (possibly hostile) ACL.
    function Write-TextFile([string]$path, [string]$text) {
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
        $bytes = (New-Object System.Text.UTF8Encoding $false).GetBytes($text)
        $fs = New-Object System.IO.FileStream($path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try { $fs.Write($bytes, 0, $bytes.Length) } finally { $fs.Close() }
    }

    # ---- folder and file ACLs ----------------------------------------------------
    # Why this matters: the SYSTEM task runs tunnel.ps1 from this folder and
    # reads the private key there. Any account that can write to the folder (or
    # owns it, since an owner can always rewrite the ACL) could run code as
    # SYSTEM or steal the key. %ProgramData% lets ordinary users create
    # folders, so an attacker could have created RemoteHound before us.
    $SidSystem = 'S-1-5-18'; $SidAdmins = 'S-1-5-32-544'
    # write/modify/full-control style rights: WriteData, AppendData, WriteEA,
    # DeleteChild, WriteAttributes, Delete, WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE
    $WriteMask = 0x500D0156

    # Test-RhTrustedDirectory: $true only if the folder and everything in it is
    # owned by one of $OwnerSids, no Allow entry gives write-type rights to any
    # SID outside $WriterSids, and nothing is a junction/symlink. With -Strict,
    # any Allow entry for another SID fails, and the folder must not inherit
    # entries from its parent. Any error (e.g. access denied) counts as untrusted.
    function Test-RhTrustedDirectory([string]$Path, [string[]]$OwnerSids, [string[]]$WriterSids, [switch]$Strict) {
        try {
            $root = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
            if (-not $root.PSIsContainer) { return $false }
            $queue = New-Object System.Collections.Queue
            $queue.Enqueue($root)
            while ($queue.Count -gt 0) {
                $item = $queue.Dequeue()
                if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
                $acl = Get-Acl -LiteralPath $item.FullName -ErrorAction Stop
                $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
                if ($OwnerSids -notcontains $owner) { return $false }
                if ($Strict -and ($item.FullName -eq $root.FullName) -and -not $acl.AreAccessRulesProtected) { return $false }
                foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
                    if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
                    if ($WriterSids -contains $rule.IdentityReference.Value) { continue }
                    if ($Strict) { return $false }
                    if (([int]$rule.FileSystemRights -band $WriteMask) -ne 0) { return $false }
                }
                if ($item.PSIsContainer) {
                    foreach ($child in @(Get-ChildItem -LiteralPath $item.FullName -Force -ErrorAction Stop)) { $queue.Enqueue($child) }
                }
            }
            return $true
        } catch { return $false }
    }

    # Test-RhTrustedItem: the strict rule of Test-RhTrustedDirectory for one
    # file or folder, without what is in it: owned by one of $OwnerSids, no
    # link, no Allow entry for a SID outside $Sids, and a folder inherits no
    # entries. Any error, a missing item included, counts as untrusted.
    function Test-RhTrustedItem([string]$Path, [string[]]$OwnerSids, [string[]]$Sids) {
        try {
            $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
            $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
            if ($OwnerSids -notcontains $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value) { return $false }
            if ($item.PSIsContainer -and -not $acl.AreAccessRulesProtected) { return $false }
            foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
                if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
                if ($Sids -notcontains $rule.IdentityReference.Value) { return $false }
            }
            return $true
        } catch { return $false }
    }

    # A security descriptor whose DACL is exactly "full control for $Sids",
    # protected from inheritance (folder entries are inherited by its files).
    function New-RhProtectedSecurity([bool]$IsDirectory, [string[]]$Sids) {
        if ($IsDirectory) {
            $sec = New-Object System.Security.AccessControl.DirectorySecurity
            $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
        } else {
            $sec = New-Object System.Security.AccessControl.FileSecurity
            $inherit = [System.Security.AccessControl.InheritanceFlags]::None
        }
        $sec.SetAccessRuleProtection($true, $false)
        foreach ($sid in $Sids) {
            $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                (New-Object System.Security.Principal.SecurityIdentifier $sid),
                [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit,
                [System.Security.AccessControl.PropagationFlags]::None,
                [System.Security.AccessControl.AccessControlType]::Allow)
            $sec.AddAccessRule($rule)
        }
        return $sec
    }

    # Replace the whole DACL of a file or folder (Set-Acl writes only the
    # DACL here, because only the DACL of the new object was set).
    function Set-RhProtectedAcl([string]$Path, [string[]]$Sids) {
        $isDir = (Get-Item -LiteralPath $Path -Force).PSIsContainer
        Set-Acl -LiteralPath $Path -AclObject (New-RhProtectedSecurity $isDir $Sids)
    }

    # Create the folder with the protected DACL in one step where .NET allows
    # it (no moment with inherited %ProgramData% permissions). If the folder
    # appeared in the meantime nothing is applied; the caller verifies.
    function New-RhSecureDirectory([string]$Path, [string[]]$Sids) {
        # A function's return value arrives wrapped in a PSObject; reflection's
        # Invoke passes the wrapper through and .NET refuses it ("PSObject cannot
        # be converted to DirectorySecurity", seen on Windows 11 2026-11-21).
        # Unwrap to the real DirectorySecurity before calling .NET directly.
        $sec = [System.Security.AccessControl.DirectorySecurity](New-RhProtectedSecurity $true $Sids).PSObject.BaseObject
        $m = [System.IO.Directory].GetMethod('CreateDirectory', [type[]]@([string], [System.Security.AccessControl.DirectorySecurity]))
        if ($m) { [void]$m.Invoke($null, [object[]]@($Path, $sec)); return }          # .NET Framework (PS 5.1)
        $ext = 'System.IO.FileSystemAclExtensions' -as [type]
        if ($ext) { [void]$ext::Create((New-Object System.IO.DirectoryInfo $Path), $sec); return }   # .NET 5+ (PS 7)
        New-Item -ItemType Directory -Path $Path | Out-Null                           # last resort; verified after
        Set-Acl -LiteralPath $Path -AclObject $sec
    }

    # Make $Path a folder that only $Sids can use. An existing folder that
    # fails Test-RhTrustedDirectory is renamed aside, never reused.
    function Initialize-RhDirectory([string]$Path, [string[]]$Sids, [string[]]$OwnerSids, [string]$SetOwnerSid) {
        if (Test-Path -LiteralPath $Path) {
            # Reuse it only if it already looks exactly like what we create:
            # trusted owners, a protected DACL with no other SID, no links.
            # That also rules out every ACE that grants another SID write access.
            if (-not (Test-RhTrustedDirectory $Path $OwnerSids $Sids -Strict)) {
                Stop-OldTunnel $Path
                $aside = '{0}.untrusted-{1}' -f $Path, [DateTime]::UtcNow.ToString('yyyyMMddHHmmss', [Globalization.CultureInfo]::InvariantCulture)
                try { [IO.Directory]::Move($Path, $aside) }
                catch { Fail ("{0} is owned by or writable for another account and could not be moved aside ({1}). Delete it as Administrator and run the command again." -f $Path, (Clean $_.Exception.Message 200)) }
                Warn ("{0} was owned by or writable for another account, so it was not" -f $Path)
                Info ("trusted. It was moved to {0} (inspect or delete it); starting fresh." -f $aside)
            }
        }
        if (Test-Path -LiteralPath $Path) { Set-RhProtectedAcl $Path $Sids }      # trusted: reset the DACL anyway
        else { New-RhSecureDirectory $Path $Sids }
        if ($SetOwnerSid) {
            $r = Invoke-Native 'icacls.exe' ('"{0}" /setowner *{1} /C /Q' -f $Path, $SetOwnerSid)
            if ($r.Code -ne 0) { Fail ("Could not set the owner of {0}: {1}" -f $Path, (Clean $r.Err 200)) }
        }
        # Fail closed: read the ACL back; only $Sids may appear at all.
        if (-not (Test-RhTrustedDirectory $Path $OwnerSids $Sids -Strict)) {
            Fail ("Could not make {0} private (unexpected owner or permissions). Nothing was installed." -f $Path)
        }
    }

    function Test-Port([int]$port) {
        $c = New-Object System.Net.Sockets.TcpClient
        try {
            $iar = $c.BeginConnect('127.0.0.1', $port, $null, $null)
            if ($iar.AsyncWaitHandle.WaitOne(1000) -and $c.Connected) { $c.EndConnect($iar); return $true }
            return $false
        } catch { return $false } finally { $c.Close() }
    }

    # Read the body of a failed Invoke-RestMethod in both PS 5.1 and PS 7.
    function Get-ErrorBody($err) {
        if ($err.ErrorDetails -and $err.ErrorDetails.Message) { return $err.ErrorDetails.Message }
        try {
            $resp = $err.Exception.Response
            if ($resp -and ($resp -is [System.Net.WebResponse])) {
                $reader = New-Object System.IO.StreamReader ($resp.GetResponseStream())
                return $reader.ReadToEnd()
            }
        } catch { }
        return ''
    }

    function Get-StatusCode($err) {
        try { if ($err.Exception.Response) { return [int]$err.Exception.Response.StatusCode } } catch { }
        return 0
    }

    function Clean([string]$text, [int]$max) {
        if ($null -eq $text) { return '' }
        $t = $text -replace '[\x00-\x1f\x7f]', ''
        if ($t.Length -gt $max) { $t = $t.Substring(0, $max) }
        return $t
    }

    # The code to enrol with: the one the server filled in, else (it leaves a
    # provisioning code out when the request carried it in a header; protocol
    # section 1b) the one in $env:RH_PROVISION_CODE. Never printed.
    function Get-RhCode([string]$filled, $fromEnv) {
        if ($filled) { return $filled }
        $c = ([string]$fromEnv).Trim().ToLowerInvariant()
        if (-not $c) { Fail 'RH_PROVISION_CODE is not set. Fix: put the provisioning code in the environment variable RH_PROVISION_CODE in this same PowerShell process, then run the command again.' }
        if (-not (Test-Value '^rhp_[a-hjkmnp-z2-9]{32}\z' $c)) { Fail 'RH_PROVISION_CODE does not hold a whole provisioning code (rhp_ and 32 characters). Fix: check the secret it comes from.' }
        return $c
    }

    # The device task level chosen at enrolment (protocol section 12.9), from
    # $env:RH_TASKS: '' (not given), 'off' or 'catalog'. Anything else stops
    # the script before anything changes. Windows has no level custom.
    function Get-RhTasksChoice($value) {
        if ($null -eq $value -or [string]$value -eq '') { return '' }
        if ($value -ceq 'off' -or $value -ceq 'catalog') { return [string]$value }
        if ($value -ceq 'custom') { Fail 'RH_TASKS=custom is not available on Windows: Windows runs the built-in (catalog) tasks only. Fix: use catalog or off.' }
        Fail ("RH_TASKS must be off or catalog, not '{0}'. Fix: set it to catalog or off, or remove it." -f (Clean ([string]$value) 20))
    }

    function Stop-OldTunnel([string]$dir) {
        try { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue } catch { }
        $key = Join-Path $dir 'id_ed25519'
        $script = Join-Path $dir 'tunnel.ps1'
        try {
            Get-CimInstance Win32_Process -Filter "Name='ssh.exe' OR Name='powershell.exe' OR Name='pwsh.exe'" -ErrorAction SilentlyContinue |
                Where-Object { $_.CommandLine -and ($_.CommandLine.Contains($key) -or $_.CommandLine.Contains($script)) } |
                ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        } catch { }
    }

    # The new key pair in place of the old one (Windows client 9). The server
    # already knows the new key, so nothing here deletes it, and the old pair
    # stays until the new one is whole: it is set aside as .old, and put back if
    # a step fails, when the new pair also goes back, whole, to its .new names.
    function Install-RhKeyPair([string]$New, [string]$Key) {
        $aside = @()
        try {
            foreach ($f in @($Key, "$Key.pub")) {
                Remove-Item -LiteralPath "$f.old" -Force -ErrorAction SilentlyContinue
                if (Test-Path -LiteralPath $f) { Move-Item -LiteralPath $f -Destination "$f.old" -ErrorAction Stop; $aside += $f }
            }
            Move-Item -LiteralPath $New -Destination $Key -ErrorAction Stop
            try { Move-Item -LiteralPath "$New.pub" -Destination "$Key.pub" -ErrorAction Stop }
            catch { Move-Item -LiteralPath $Key -Destination $New -ErrorAction SilentlyContinue; throw }
        } catch {
            $why = Clean $_.Exception.Message 160
            foreach ($f in $aside) { Move-Item -LiteralPath "$f.old" -Destination $f -ErrorAction SilentlyContinue }
            Fail ("This computer's new key could not be put in place ({0}). It is kept, whole, as {1}; the earlier key is untouched. Fix: free some disk space, then run the command again with a new code." -f $why, $New)
        }
        foreach ($f in @($Key, "$Key.pub")) {
            Remove-Item -LiteralPath "$f.old" -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath "$f.old") { Warn ("Could not delete the old key file {0}.old; delete it by hand." -f $f) }
        }
    }

    try {
        Write-Host 'RemoteHound: connecting this computer for remote support'
        if (($BaseUrl + $Code).Contains('__RH_')) { Fail 'This script has to be downloaded from your RemoteHound server (its settings are not filled in).' }
        $BaseUrl = $BaseUrl.TrimEnd('/')
        if (-not (Test-Value '^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?\z' $BaseUrl)) { Fail 'The server address in this script looks wrong.' }
        $diag.Url = $BaseUrl
        $Code = Get-RhCode $Code $env:RH_PROVISION_CODE
        if (-not (Test-Value '^([a-hjkmnp-z2-9]{6}|rhp_[a-hjkmnp-z2-9]{32})\z' $Code)) { Fail 'The enrolment code in this script looks wrong.' }
        # Diagnostics only: anything but an IP literal / host:port is ignored.
        if (Test-IpText $SeenIp) { $diag.Ip = $SeenIp }
        if (Test-Value '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}:[0-9]{1,5}\z' $SshAddr) { $diag.Ssh = $SshAddr }
        $tasksChoice = Get-RhTasksChoice $env:RH_TASKS
        # Windows PowerShell 5.1 on older .NET does not offer TLS 1.2 by default.
        try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

        # =====================================================================
        #  Stage 1: what is this computer?
        # =====================================================================
        Step 1 'Checking this computer'
        $sshDir = Join-Path $env:WINDIR 'System32\OpenSSH'
        if (-not (Test-Path (Join-Path $sshDir 'ssh.exe')) -and (Test-Path (Join-Path $env:WINDIR 'Sysnative\OpenSSH\ssh.exe'))) {
            $sshDir = Join-Path $env:WINDIR 'Sysnative\OpenSSH'     # 32-bit PowerShell on 64-bit Windows
        }
        $ssh = Join-Path $sshDir 'ssh.exe'
        $keygen = Join-Path $sshDir 'ssh-keygen.exe'
        if (-not (Test-Path $ssh) -or -not (Test-Path $keygen)) {
            Fail ("The built-in OpenSSH Client is not installed. Fix: add it in Settings > System > Optional features > " +
                "Add a feature > 'OpenSSH Client' (or, as Administrator: Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0), " +
                "then run the command again.")
        }
        # e.g. "OpenSSH_for_Windows_9.5p1", for the diagnostics block
        try { $diag.SshVer = Clean ((((Invoke-Native $ssh '-V').Err -split "`r?`n")[0] -split ',')[0] -replace '[^A-Za-z0-9._ -]', '') 40 } catch { }

        $osInfo = Get-CimInstance Win32_OperatingSystem
        $edition = ''
        try { $edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name EditionID).EditionID } catch { }
        # Home editions ("Core*") have no Remote Desktop server.
        $isHome = ($edition -like 'Core*') -or ($osInfo.Caption -match 'Home')
        $osVersion = Clean ([string]$osInfo.Version) 128
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $isAdmin = (New-Object System.Security.Principal.WindowsPrincipal $identity).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
        $userSid = $identity.User.Value
        $hostname = ($env:COMPUTERNAME -replace '[^A-Za-z0-9._-]', '')
        if ($hostname.Length -gt 64) { $hostname = $hostname.Substring(0, 64) }
        if (-not $hostname) { $hostname = 'device' }
        Ok ("{0} (build {1}), hostname {2}" -f (Clean ([string]$osInfo.Caption) 80), $osVersion, $hostname)
        $diag.Computer = '{0}, {1} (build {2})' -f $hostname, (Clean ([string]$osInfo.Caption) 80), $osVersion
        $diag.Admin = $isAdmin

        if ($isAdmin) {
            $dir = Join-Path $env:ProgramData 'RemoteHound'
            Ok 'Running as Administrator: installing system-wide (the tunnel starts at boot)'
        } else {
            $dir = Join-Path $env:LOCALAPPDATA 'RemoteHound'
            Warn 'Not running as Administrator: installing for your user only (runs while you are'
            Info 'logged in; Remote Desktop cannot be turned on). For a full install, open PowerShell'
            Info 'with "Run as administrator" and run the command again.'
        }
        # Device tasks need the runner, i.e. a system-wide install (protocol 12.9).
        if ($tasksChoice -eq 'catalog' -and -not $isAdmin) {
            Warn 'RH_TASKS=catalog needs a system-wide install (Administrator): device tasks stay off.'
            $tasksChoice = 'off'
        }
        if ($tasksChoice -eq 'catalog') { Ok 'Device tasks: catalog (RemoteHound may run the built-in tasks - install and update software, restart - as SYSTEM)' }
        elseif ($tasksChoice -eq 'off') { Ok 'Device tasks: off' }

        $services = New-Object System.Collections.ArrayList
        $enableRdp = $false; $installSshd = $false; $rdpNote = $null
        if (Test-Port 22) { Ok 'SSH is listening on port 22'; [void]$services.Add(@{ kind = 'ssh'; port = 22 }) }
        if (Test-Port 3389) { Ok 'Remote Desktop is listening on port 3389'; [void]$services.Add(@{ kind = 'rdp'; port = 3389 }) }
        elseif ($isHome) { $rdpNote = 'This is Windows Home, which has no Remote Desktop server; RDP is skipped. (Windows Pro or Enterprise is needed for RDP.)' }
        elseif ($isAdmin) { $enableRdp = $true; [void]$services.Add(@{ kind = 'rdp'; port = 3389 }) }
        else { $rdpNote = 'Remote Desktop is off. Turning it on needs Administrator rights (Settings > System > Remote Desktop).' }
        if (Test-Port 5900) { Ok 'VNC is listening on port 5900'; [void]$services.Add(@{ kind = 'vnc'; port = 5900 }) }

        # Optional OpenSSH Server: ask (default No), or set $env:RH_SSHD = '1' / '0'.
        if ($isAdmin -and -not ($services | Where-Object { $_.kind -eq 'ssh' })) {
            $answer = $env:RH_SSHD
            if (-not $answer -and [Environment]::UserInteractive) {
                try { $answer = Read-Host '  ? Also turn on the OpenSSH Server, for terminal access? [y/N]' } catch { $answer = '' }
            }
            if ($answer -match '^(1|y|yes)\z') { $installSshd = $true; [void]$services.Add(@{ kind = 'ssh'; port = 22 }) }
        }
        if ($services.Count -eq 0) {
            [void]$services.Add(@{ kind = 'ssh'; port = 22 })
            Warn 'No remote-access service found; registering SSH (22) so the operator can add more later'
        }

        # =====================================================================
        #  Stage 2: a fresh key, written as id_ed25519.new until the server
        #  has accepted it.
        # =====================================================================
        Show-Diag
        Step 2 "Creating this device's key"
        # Folder: protected DACL, no inherited entries. Admin: SYSTEM +
        # Administrators, owner Administrators. User: you + SYSTEM, owner you
        # (Administrators may also own it). SIDs, so it works in every language.
        if ($isAdmin) {
            $dirSids = @($SidSystem, $SidAdmins); $ownerSids = @($SidSystem, $SidAdmins); $setOwner = $SidAdmins
        } else {
            $dirSids = @($userSid, $SidSystem); $ownerSids = @($userSid, $SidSystem, $SidAdmins); $setOwner = $null
        }
        Initialize-RhDirectory $dir $dirSids $ownerSids $setOwner

        $newKey = Join-Path $dir 'id_ed25519.new'
        Remove-Item -LiteralPath $newKey, "$newKey.pub" -Force -ErrorAction SilentlyContinue
        $r = Invoke-Native $keygen ('-q -t ed25519 -N "" -C remotehound -f "{0}"' -f $newKey)
        if ($r.Code -ne 0 -or -not (Test-Path $newKey)) { Fail ("ssh-keygen could not create a key: {0}" -f (Clean $r.Err 200)) }
        $pubKey = ([IO.File]::ReadAllText("$newKey.pub")).Trim()
        if (-not (Test-Value '^ssh-ed25519 [A-Za-z0-9+/]+=*( [A-Za-z0-9@._-]*)?\z' $pubKey)) { Fail 'ssh-keygen wrote an unexpected public key' }
        $r = Invoke-Native $keygen ('-l -f "{0}.pub"' -f $newKey)
        $fpr = (($r.Out -split '\s+') | Where-Object { $_ -like 'SHA256:*' } | Select-Object -First 1)
        if (-not (Test-Value '^SHA256:[A-Za-z0-9+/]+=*\z' $fpr)) { Fail 'Could not read the key fingerprint' }
        Ok "New ed25519 key $fpr (the private key stays on this computer)"

        # =====================================================================
        #  Stage 3: redeem the code; validate every field of the answer.
        # =====================================================================
        Step 3 "Registering with $BaseUrl"
        $svcList = @()
        foreach ($s in $services) { $svcList += [ordered]@{ kind = $s.kind; remote_port = [int]$s.port } }
        $body = [ordered]@{
            code = $Code; public_key = $pubKey; hostname = $hostname; os = 'windows'
            os_version = $osVersion; services = $svcList; client_version = $ClientVersion
            install_scope = $(if ($isAdmin) { 'system' } else { 'user' })
            install_user = $(if ($isAdmin) { '' } else { Clean (($identity.Name -split '\\')[-1] -replace '[^A-Za-z0-9._ -]', '') 64 })
        }
        $json = ConvertTo-Json -InputObject $body -Depth 4 -Compress
        # A stream, not text or bytes: with module logging on, PowerShell writes the
        # values of parameters to an event log (event 4103), and this holds the code.
        $bodyStream = [IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($json))
        try {
            $resp = Invoke-RestMethod -Method Post -Uri "$BaseUrl/api/v1/enroll" -ContentType 'application/json' `
                -Body $bodyStream -UseBasicParsing -TimeoutSec 30 `
                -Headers @{ Accept = 'application/json' }
        } catch {
            $status = Get-StatusCode $_
            if ($status -eq 0) {
                Fail ("Could not reach the server at {0} (no answer: network, proxy, firewall or TLS problem: {1}). Fix: check that this computer is online and can open {0} in a browser, then run the command again." -f $BaseUrl, (Clean $_.Exception.Message 200))
            }
            $detail = "HTTP $status"; $ecode = ''
            try {
                $p = (Get-ErrorBody $_) | ConvertFrom-Json
                if ($p.detail) { $detail = Clean ([string]$p.detail) 300 } elseif ($p.title) { $detail = Clean ([string]$p.title) 300 }
                if ($p.code) { $ecode = ([string]$p.code) -replace '[^A-Z_]', '' }
            } catch { }
            $detail = $detail.TrimEnd('.')
            if ($ecode -like 'ENROLL_CODE_*') { $hint = 'ask whoever gave you the command for a new code.' }
            elseif ($ecode -eq 'RATE_LIMITED') { $hint = 'wait a minute, then run the same command again.' }
            elseif ($ecode -eq 'ENROLL_WRONG_OS') { $hint = 'run it on the machine it was made for, or ask for a code for this kind of machine.' }
            elseif ($ecode -eq 'ENROLL_WRONG_METHOD') { $hint = 'use the ssh command shown with the code instead.' }
            elseif ($status -ge 500) { $hint = 'the server has a problem; tell the person helping you, then try again later.' }
            else { $hint = 'tell the person helping you what this says.' }
            if ($ecode) { $detail = "$detail ($ecode)" }
            Fail ("The server refused the enrolment: {0}. Fix: {1}" -f $detail, $hint)
        }
        $d = $resp.data
        if (-not $d) { Fail 'The server sent an unexpected answer; stopping. Fix: tell the person helping you.' }
        # The address this request came from, as the server saw it.
        $seenNow = [string]$d.client_ip
        if ((Test-IpText $seenNow) -and ($seenNow -ne $diag.Ip)) {
            if ($diag.Ip) { Info ("Public IP as the server sees it now: {0} (the script was fetched from {1})" -f $seenNow, $diag.Ip) }
            $diag.Ip = $seenNow
        }
        $deviceId = [string]$d.device_id
        if (-not (Test-Value '^dev_[a-z0-9]{6,40}\z' $deviceId)) { Fail 'The server sent an invalid device id; stopping. Fix: nothing on this computer; tell the person helping you (their server or something in between sent it).' }
        $sshHost = [string]$d.ssh_host
        if (-not (Test-Value '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}\z' $sshHost)) { Fail 'The server sent an invalid tunnel host; stopping. Fix: nothing on this computer; tell the person helping you (their server or something in between sent it).' }
        $sshPort = [string]$d.ssh_port
        if (-not (Test-Value '^[0-9]{1,5}\z' $sshPort) -or [int]$sshPort -lt 1 -or [int]$sshPort -gt 65535) { Fail 'The server sent an invalid tunnel port; stopping. Fix: nothing on this computer; tell the person helping you (their server or something in between sent it).' }
        $forwards = @()
        foreach ($f in @($d.forwards)) {
            if ($null -eq $f) { continue }
            if (-not (Test-Value '^[0-9]{1,5}:localhost:[0-9]{1,5}\z' ([string]$f))) { Fail 'The server sent an invalid port forward; stopping. Fix: nothing on this computer; tell the person helping you (their server or something in between sent it).' }
            $forwards += [string]$f
        }
        if ($forwards.Count -gt 16) { Fail 'The server sent too many port forwards; stopping. Fix: nothing on this computer; tell the person helping you (their server or something in between sent it).' }
        if ($forwards.Count -eq 0) { Warn 'The server allowed no port forwards yet; the operator can add services later' }
        $knownHosts = [string]$d.known_hosts_line
        if (-not (Test-Value '^(\[[A-Za-z0-9.-]+\]:[0-9]{1,5}|[A-Za-z0-9.-]+) (ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|rsa-sha2-(256|512)|ssh-rsa) [A-Za-z0-9+/]+=*\z' $knownHosts)) {
            Fail 'The server sent an invalid host key line; stopping. Fix: nothing on this computer; tell the person helping you (their server or something in between sent it).'
        }
        if ($sshPort -eq '22') { $khHost = $sshHost } else { $khHost = "[$sshHost]:$sshPort" }
        if (-not $knownHosts.StartsWith("$khHost ")) { Warn "The pinned host key is not for $khHost; the tunnel may fail to connect" }
        if ($d.fingerprint -and (([string]$d.fingerprint).TrimEnd('=') -ne $fpr.TrimEnd('='))) {
            Warn "The server reports a different key fingerprint than this device's key"
        }
        $deviceName = Clean ([string]$d.device_name) 64
        if (-not $deviceName) { $deviceName = $hostname }
        $diag.Ssh = '{0}:{1}' -f $sshHost, $sshPort      # what the tunnel really dials
        # This device's own knock credential (protocol section 11); an older
        # server sends none. Kept only if every value passes its allow-list and
        # it knocks at the host the tunnel dials. The secret is never printed.
        $knock = $null
        if ($d.knock) {
            $kid = [string]$d.knock.id; $ksec = [string]$d.knock.secret; $kbase = [string]$d.knock.base
            $krange = [string]$d.knock.range; $khost = [string]$d.knock.host
            if ((Test-Value '^kn_[a-z0-9]{8,32}\z' $kid) -and (Test-Value '^[0-9a-f]{64}\z' $ksec) -and
                (Test-Value '^[1-9][0-9]{0,4}\z' $kbase) -and (Test-Value '^[1-9][0-9]{1,3}\z' $krange) -and
                ([int]$krange -ge 64) -and ([int]$krange -le 4096) -and (([int]$kbase + [int]$krange - 1) -le 65535) -and
                ($khost -ceq $sshHost)) {
                $knock = @{ Id = $kid; Secret = $ksec; Base = $kbase; Range = $krange; Host = $khost }
            } else {
                Warn 'The server sent an unusable knock credential; this device will not knock by itself'
            }
        }
        Ok "Registered as $deviceName ($deviceId)"
        Ok ("Tunnel endpoint {0}:{1}, forwarding {2}" -f $sshHost, $sshPort, ($(if ($forwards) { $forwards -join ' ' } else { 'nothing yet' })))
        if ($knock) { Ok "The server's firewall uses knocking: the tunnel knocks by itself when it cannot connect" }

        # =====================================================================
        #  Stage 4: built-in services. Never touches the firewall for RDP.
        # =====================================================================
        Step 4 'Turning on remote access services'
        $changed = $false
        if ($enableRdp) {
            try {
                Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0
                Ok 'Remote Desktop turned on (reachable only through the tunnel; no firewall rule was opened)'
                Info 'The operator signs in with a Windows account on this PC.'
            } catch { Warn ("Could not turn on Remote Desktop: {0}" -f (Clean $_.Exception.Message 200)) }
            $changed = $true
        }
        if ($rdpNote) { Warn $rdpNote; $changed = $true }
        if ($installSshd) {
            Info 'Adding the OpenSSH Server feature (this can take a few minutes)...'
            try {
                Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' | Out-Null
                Set-Service -Name sshd -StartupType Automatic
                Start-Service -Name sshd
                # The feature opens port 22 to the network; the tunnel does not need that.
                try { Disable-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction Stop } catch { }
                Ok 'OpenSSH Server installed and started (port 22 kept closed to the network)'
            } catch { Warn ("Could not add the OpenSSH Server: {0}" -f (Clean $_.Exception.Message 200)) }
            $changed = $true
        }
        if (-not $changed) { Ok 'Nothing to change' }

        # =====================================================================
        #  Stage 5: files, Scheduled Task, start.
        # =====================================================================
        Step 5 'Installing the tunnel'
        # A signed client update (section 12.14) would put its files over the
        # new ones: its runner is stopped first, and no runner starts until
        # .installing is deleted below (or after 10 minutes, or a restart).
        $oldRunner = Join-Path $dir 'remotehound-tasks.ps1'
        if ($isAdmin -and (Test-Path -LiteralPath $oldRunner)) {
            # It runs as Administrator. Initialize-RhDirectory checked the whole
            # folder in stage 2; check the folder and this file again right before
            # running it, so nothing that changed since then can run.
            foreach ($p in @($dir, $oldRunner)) {
                if (-not (Test-RhTrustedItem $p $ownerSids $dirSids)) {
                    Fail ("{0} changed during the install and can no longer be trusted, so it was not run. Fix: look for who changed it, delete {1} as Administrator, then run the command again with a new code." -f $p, $dir)
                }
            }
            $psHold = Join-Path $PSHOME 'powershell.exe'
            if (-not (Test-Path -LiteralPath $psHold)) { $psHold = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe' }
            try { [void](Invoke-Native $psHold ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" _stop-update' -f $oldRunner)) } catch { }
        }
        if ($isAdmin) { try { Unregister-ScheduledTask -TaskName 'RemoteHound Update Guard' -Confirm:$false -ErrorAction SilentlyContinue } catch { } }
        Stop-OldTunnel $dir
        $key = Join-Path $dir 'id_ed25519'
        # Delete-then-create for every file (see Write-TextFile); old logs go too.
        # services.conf is kept, like tasks.conf: running the install again is
        # how Windows updates (section 12.9), so dropping it would lose every
        # service at each update. Each one waits for approval again on the new
        # device entry, and the tunnel checks the file's ACLs and every target
        # again at each connect.
        # The key pair is not deleted first: Install-RhKeyPair replaces it.
        foreach ($old in @('tunnel.log', 'tunnel.log.1', 'state', 'knock.conf', '.knock_window', 'services.conf.tmp', '.services_lock')) {
            $oldPath = $old; if (-not [IO.Path]::IsPathRooted($old)) { $oldPath = Join-Path $dir $old }
            if (Test-Path -LiteralPath $oldPath) { Remove-Item -LiteralPath $oldPath -Force }
        }
        $boundKey = $newKey; $newKey = $null     # the server knows it: never deleted from here on
        Install-RhKeyPair $boundKey $key
        Write-TextFile (Join-Path $dir 'known_hosts') ($knownHosts + "`n")
        Write-TextFile (Join-Path $dir 'ssh_config') ''
        $conf = @(
            "RH_BASE_URL=$BaseUrl", "RH_DEVICE_ID=$deviceId", "RH_SSH_HOST=$sshHost", "RH_SSH_PORT=$sshPort",
            ("RH_FORWARDS=" + ($forwards -join ' ')), "RH_CLIENT_VERSION=$ClientVersion", 'RH_OS=windows',
            ("RH_SERVICES=" + (($svcList | ForEach-Object { '{0}:{1}' -f $_.kind, $_.remote_port }) -join ' '))
        ) -join "`n"
        Write-TextFile (Join-Path $dir 'device.conf') ($conf + "`n")
        $wrote = 'key, known_hosts, device.conf'
        if ($knock) {
            # Private like the key: it inherits the folder's protected DACL (checked below).
            $kconf = @("RH_KNOCK_ID=$($knock.Id)", "RH_KNOCK_SECRET=$($knock.Secret)", "RH_KNOCK_HOST=$($knock.Host)",
                "RH_KNOCK_BASE=$($knock.Base)", "RH_KNOCK_RANGE=$($knock.Range)") -join "`n"
            Write-TextFile (Join-Path $dir 'knock.conf') ($kconf + "`n")
            $wrote = $wrote + ', knock.conf'
        }
        if ($isAdmin) {
            # Device tasks (protocol 12.9): the runner, and the level - set with
            # RH_TASKS, else an earlier choice made at this computer stays.
            # An update that was being tried ends here (section 12.14).
            foreach ($old in @('previous', 'next', '.connected', '.guard')) {
                $oldPath = Join-Path $dir $old
                if (Test-Path -LiteralPath $oldPath) { Remove-Item -LiteralPath $oldPath -Recurse -Force }
            }
            Write-TextFile (Join-Path $dir 'remotehound-tasks.ps1') $tasksPs1
            # The level: set with RH_TASKS, else an earlier choice made at this
            # computer stays. So does "updates off" (RH_UPDATES).
            if ($tasksChoice -or -not (Test-Path -LiteralPath (Join-Path $dir 'tasks.conf'))) {
                $lv = $tasksChoice; if (-not $lv) { $lv = 'off' }
                $upd = 'on'
                try {
                    foreach ($line in [IO.File]::ReadAllLines((Join-Path $dir 'tasks.conf'))) {
                        if ($line.StartsWith('RH_UPDATES=') -and $line -cne 'RH_UPDATES=on') { $upd = 'off' }
                    }
                } catch { }
                Write-TextFile (Join-Path $dir 'tasks.conf') ("RH_TASKS={0}`nRH_TASKS_PAUSED=0`nRH_UPDATES={1}`n" -f $lv, $upd)
            }
            $wrote = $wrote + ', remotehound-tasks.ps1, tasks.conf'
            # Enrolling trusts this server once: its keys for signed client
            # versions replace the ones of an earlier enrollment. An unusable
            # list is left out: this computer then refuses signed updates.
            $ukPath = Join-Path $dir 'update-keys'
            if (Test-Path -LiteralPath $ukPath) { Remove-Item -LiteralPath $ukPath -Force }
            if ($UpdateKeys -and -not $UpdateKeys.Contains('__RH_')) {
                $uk = @($UpdateKeys -split ' ' | Where-Object { $_ -ne '' })
                $bad = @($uk | Where-Object { $_.Length -lt 500 -or $_.Length -gt 800 -or $_ -cnotmatch '^[A-Za-z0-9+/]+={0,2}\z' })
                if ($uk.Count -ge 1 -and $uk.Count -le 4 -and $bad.Count -eq 0) {
                    Write-TextFile $ukPath (($uk -join "`n") + "`n")
                    $wrote = $wrote + ', update-keys'
                } else {
                    Warn "The server's keys for client updates are unusable; this computer will not take signed updates"
                }
            }
            # More services (protocol section 14): the command; services.conf is
            # written by it, never here.
            Write-TextFile (Join-Path $dir 'remotehound-services.ps1') $servicesPs1
            $wrote = $wrote + ', remotehound-services.ps1'
        }
        Write-TextFile (Join-Path $dir 'tunnel.ps1') $tunnelPs1
        Write-TextFile (Join-Path $dir 'uninstall.ps1') $uninstallPs1
        # The files are written: task runners may work again (section 12.14).
        $holdPath = Join-Path $dir '.installing'
        if (Test-Path -LiteralPath $holdPath) { Remove-Item -LiteralPath $holdPath -Force }
        $stamp =[DateTime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
        Write-TextFile (Join-Path $dir 'tunnel.log') "$stamp INFO enrolled as $deviceId ($fpr)`n"

        # Private key ACL. OpenSSH for Windows refuses a key that anyone but its
        # owner, SYSTEM or Administrators can read, and the owner must be one of
        # those for the account that runs ssh. The SYSTEM task therefore gets an
        # Administrators-owned folder; the per-user task a folder owned by you.
        # ssh-keygen sets its own ACL on the key; replace it wholesale (a
        # protected DACL with exactly the folder's SIDs).
        try { Set-RhProtectedAcl $key $dirSids; Set-RhProtectedAcl "$key.pub" $dirSids }
        catch { Fail ("Could not restrict access to the private key: {0}" -f (Clean $_.Exception.Message 200)) }
        if ($isAdmin) {
            $r = Invoke-Native 'icacls.exe' ('"{0}" /setowner *{1} /T /C /Q' -f $dir, $SidAdmins)
            if ($r.Code -ne 0) { Fail ("Could not set the owner of {0}: {1}" -f $dir, (Clean $r.Err 200)) }
        }
        # Fail closed before the task is registered: every file must be owned
        # by a trusted account and carry no entry for any other SID.
        if (-not (Test-RhTrustedDirectory $dir $ownerSids $dirSids -Strict)) {
            Fail ("The files in {0} did not end up private; the task was not registered." -f $dir)
        }
        Ok "Wrote $wrote, tunnel.ps1, uninstall.ps1 to $dir"

        $psExe = Join-Path $PSHOME 'powershell.exe'
        if (-not (Test-Path $psExe)) { $psExe = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe' }
        $action = New-ScheduledTaskAction -Execute $psExe -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}"' -f (Join-Path $dir 'tunnel.ps1'))
        # Repeat every 5 minutes: a dead watchdog is restarted; IgnoreNew keeps it to one.
        $repeat = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(1)) -RepetitionInterval (New-TimeSpan -Minutes 5)
        $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable `
            -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) `
            -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
        if ($isAdmin) {
            $triggers = @((New-ScheduledTaskTrigger -AtStartup), $repeat)
            $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        } else {
            $me = "$env:USERDOMAIN\$env:USERNAME"
            $triggers = @((New-ScheduledTaskTrigger -AtLogOn -User $me), $repeat)
            $principal = New-ScheduledTaskPrincipal -UserId $me -LogonType Interactive -RunLevel Limited
        }
        $registered = $false
        try {
            Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $triggers -Settings $settings -Principal $principal `
                -Description 'RemoteHound: keeps the outbound tunnel to the RemoteHound server running. Remove with uninstall.ps1 in the RemoteHound folder.' `
                -Force | Out-Null
            Start-ScheduledTask -TaskName $TaskName
            $registered = $true
            Ok "Scheduled Task '$TaskName' registered and started"
        } catch {
            Warn ("Could not register the Scheduled Task: {0}" -f (Clean $_.Exception.Message 200))
        }
        if (-not $registered) {
            Start-Process -FilePath $psExe -WindowStyle Hidden -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f (Join-Path $dir 'tunnel.ps1')))
            Warn 'The tunnel is running now but will not start again after you log off or restart.'
            Info 'Run the command again from an Administrator PowerShell for a permanent install.'
        }

        # =====================================================================
        #  Stage 6: wait for the server to see the tunnel (2 s x 30).
        # =====================================================================
        Step 6 'Waiting for the tunnel to come up'
        $statusUrl = "$BaseUrl/api/v1/enroll/status?device_id=$deviceId&fingerprint=" + [Uri]::EscapeDataString($fpr)
        $uninstallCmd = 'powershell -ExecutionPolicy Bypass -File "{0}"' -f (Join-Path $dir 'uninstall.ps1')
        $logPath = Join-Path $dir 'tunnel.log'
        $why = $null
        for ($i = 0; $i -lt 30; $i++) {
            try {
                $st = Invoke-RestMethod -Method Get -Uri $statusUrl -UseBasicParsing -TimeoutSec 10
                if ($st.data.online -eq $true) {
                    Write-Host ''
                    Write-Host ("  Connected as {0} {1}" -f $deviceName, $markOk) -ForegroundColor Green
                    Write-Host ''
                    Info ("Log file:   {0}" -f $logPath)
                    Info ("To remove:  {0}" -f $uninstallCmd)
                    if ($isAdmin) {
                        $tl = 'off'
                        try { if (([IO.File]::ReadAllText((Join-Path $dir 'tasks.conf'))) -cmatch '(?m)^RH_TASKS=catalog\r?$') { $tl = 'catalog' } } catch { }
                        Info ("Device tasks: {0}. To change it (as Administrator):" -f $tl)
                        Info ('  powershell -ExecutionPolicy Bypass -File "{0}" enable catalog | disable' -f (Join-Path $dir 'remotehound-tasks.ps1'))
                        if ($tl -eq 'catalog' -and (Test-Path -LiteralPath (Join-Path $dir 'update-keys'))) {
                            Info 'At level catalog it also takes new versions of this client that are signed. To refuse them:'
                            Info ('  powershell -ExecutionPolicy Bypass -File "{0}" updates off' -f (Join-Path $dir 'remotehound-tasks.ps1'))
                        }
                        Info 'More services (another port here, or a machine on this network), as Administrator:'
                        Info ('  powershell -ExecutionPolicy Bypass -File "{0}" add <ssh|rdp|vnc|http|https> <host>:<port> | list' -f (Join-Path $dir 'remotehound-services.ps1'))
                    }
                    $global:LASTEXITCODE = 0    # nothing above sets it, and build scripts test it
                    return
                }
            } catch { }
            # ssh failed twice with an error we recognise: say so now, not after 60 s.
            # (tunnel.log was written fresh in stage 5, so every line is new.)
            $logLines = @(Get-Content -LiteralPath $logPath -ErrorAction SilentlyContinue)
            if (@($logLines | Where-Object { $_ -match ' INFO ssh exited rc=' }).Count -ge 2) {
                $why = Get-SshDiagnosis $logLines $sshHost $sshPort
                if ($why) { break }
            }
            Start-Sleep -Seconds 2
        }
        if (-not $why) { $why = Get-SshDiagnosis @(Get-Content -LiteralPath $logPath -ErrorAction SilentlyContinue) $sshHost $sshPort }
        if (-not $why) { $why = @('the server has not seen the tunnel within 60 s', 'read the log lines above to the person helping you; they also appear on the device page in RemoteHound once it connects') }
        Info ("Last lines of {0}:" -f $logPath)
        Get-Content -LiteralPath $logPath -Tail 6 -ErrorAction SilentlyContinue | ForEach-Object { Info ("  " + (Clean $_ 200)) }
        Info 'The device is registered and keeps retrying in the background: once the'
        Info ("problem is fixed it connects by itself. To remove:  {0}" -f $uninstallCmd)
        $diag.Exit = 2
        Fail ("{0}. Fix: {1}." -f $why[0], $why[1])
    } catch {
        $msg = $_.Exception.Message
        if ($msg.StartsWith('RH:')) { $msg = $msg.Substring(3) } else { $msg = 'Unexpected error: ' + $msg }
        if ($diag.Step -ge 1) { $msg = ('Step {0} of 6 ({1}) failed: ' -f $diag.Step, $diag.StepName) + $msg } else { $msg = 'Could not start: ' + $msg }
        Write-Host ''
        Write-Host ("  {0} {1}" -f $markBad, $msg) -ForegroundColor Red
        Show-Diag
        if ($newKey) { Remove-Item -LiteralPath $newKey, "$newKey.pub" -Force -ErrorAction SilentlyContinue }
        # No `exit`: under `irm | iex` it would close the person's PowerShell
        # window. A failed run still reports failure to automation (run-command,
        # RMM tools) through the last exit code: 1 error, 2 registered but the
        # tunnel did not come up (it keeps retrying).
        $global:LASTEXITCODE = $diag.Exit
    }
}

# -----------------------------------------------------------------------------
#  tunnel.ps1 - the watchdog (protocol sections 4 and 5). Written verbatim.
# -----------------------------------------------------------------------------
$tunnelPs1 = @'
# RemoteHound tunnel watchdog for Windows (written by the RemoteHound bootstrap; protocol v1, agent v2).
#
# Keeps ONE outbound SSH connection to the RemoteHound server open. It carries
# reverse port forwards (-R) so the server can reach the local services listed
# in device.conf (e.g. Remote Desktop on 3389). No inbound firewall port is
# opened on this computer.
#
#  - The Scheduled Task "RemoteHound Tunnel" starts it at startup/logon and
#    every 5 minutes; a named mutex keeps it to one instance.
#  - On connect it sends the last 50 lines of tunnel.log on stdin (heartbeat
#    "ping" lines skipped). The private key is never logged.
#  - Control lines from the server (ok / ping / reconnect / revoked / task)
#    are appended to tunnel.log as "server: <line>".
#  - Device tasks (system install only, i.e. this runs as SYSTEM): it reports
#    this computer's task level (tasks.conf, set by an Administrator with
#    remotehound-tasks.ps1) as tasks=<level> on "agent v2"; on "task <run-id>"
#    it starts remotehound-tasks.ps1, which fetches and checks the task
#    itself, and after every "ok" it lets the runner re-send results. The
#    runner is started through WMI, outside this Scheduled Task, so stopping
#    the tunnel never stops a running task.
#  - More services (system install only; protocol section 14): at every
#    connect it reads services.conf (written by an Administrator with
#    remotehound-services.ps1), checks every line again, adds one -R per valid
#    entry and reports them as svc=<identity>:<kind>:<host>:<port>[:public],...
#    (svc=none when there are none). A name is resolved again here and ssh
#    gets the checked IPv4 address, never the name. A services.conf (or
#    folder) that an account other than SYSTEM and Administrators can write
#    is not used at all: nothing is reported or forwarded from it.
#  - Signed client updates (Windows client 10; protocol section 12.14): at
#    level catalog the agent line also has updates=off (an Administrator
#    turned them off), none (no usable key in update-keys) or the ID of each
#    trusted key. At every "ok <device_id>" this writes its version to
#    .connected, which tells the runner that a new version works.
#  - "revoked": writes "revoked" to .\state, disables the task and exits 0.
#    Re-running the enrol command resets it.
#  - Reconnects with exponential backoff, 2 s doubling to 5 min, plus random
#    jitter of up to half the delay; a session that lasted over 60 s resets it.
#  - Knocking (only with knock.conf, i.e. the server's firewall uses it): on
#    start, and before reconnecting after a connect that was refused or timed
#    out (never after the server refused the key), it sends this device's
#    knock (HMACSHA256 + UdpClient) to open this PC's current address, at most
#    once per 30 s window, then waits 1.5 s. The secret is never logged.
#  - tunnel.log is rotated at 1 MB; one old copy (tunnel.log.1) is kept.
$ErrorActionPreference = 'Continue'
$Dir = $PSScriptRoot
$Conf = Join-Path $Dir 'device.conf'
$Log = Join-Path $Dir 'tunnel.log'
$State = Join-Path $Dir 'state'
$Key = Join-Path $Dir 'id_ed25519'
$KnownHosts = Join-Path $Dir 'known_hosts'
$SshConfig = Join-Path $Dir 'ssh_config'
$KnockConf = Join-Path $Dir 'knock.conf'
$KnockWin = Join-Path $Dir '.knock_window'
$TasksPs1 = Join-Path $Dir 'remotehound-tasks.ps1'
$TasksConf = Join-Path $Dir 'tasks.conf'
$SvcPs1 = Join-Path $Dir 'remotehound-services.ps1'
$SvcConf = Join-Path $Dir 'services.conf'
$UKeys = Join-Path $Dir 'update-keys'
$ConnF = Join-Path $Dir '.connected'
$TaskName = 'RemoteHound Tunnel'
$Utf8 = New-Object System.Text.UTF8Encoding $false
$script:TasksOn = $false
$script:ClientVersion = ''

function Write-Log([string]$Level, [string]$Message) {
    try {
        if ((Test-Path -LiteralPath $Log) -and ((Get-Item -LiteralPath $Log).Length -gt 1MB)) {
            Move-Item -LiteralPath $Log -Destination "$Log.1" -Force
        }
        $stamp = [DateTime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
        [IO.File]::AppendAllText($Log, ('{0} {1} {2}' -f $stamp, $Level, $Message) + "`n", $Utf8)
    } catch { }
}

function Clean([string]$Text, [int]$Max) {
    $t = $Text -replace '[\x00-\x1f\x7f]', ''
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max) }
    return $t
}

function Test-Value([string]$Pattern, [string]$Value) { return $Value -cmatch $Pattern }

# Windows command-line quoting for one argument (CommandLineToArgvW rules).
function Quote([string]$s) {
    if ($s -notmatch '[\s"]') { return $s }
    $s = $s -replace '(\\*)"', '$1$1\"'
    $s = $s -replace '(\\+)$', '$1$1'
    return '"' + $s + '"'
}

function Read-Conf {
    $c = @{}
    if (-not (Test-Path -LiteralPath $Conf)) { return $null }
    foreach ($line in [IO.File]::ReadAllLines($Conf)) {
        $i = $line.IndexOf('=')
        if ($i -gt 0) { $c[$line.Substring(0, $i)] = $line.Substring($i + 1) }
    }
    if (-not (Test-Value '^dev_[a-z0-9]{6,40}\z' $c['RH_DEVICE_ID'])) { return $null }
    if (-not (Test-Value '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}\z' $c['RH_SSH_HOST'])) { return $null }
    if (-not (Test-Value '^[0-9]{1,5}\z' $c['RH_SSH_PORT'])) { return $null }
    $c['Forwards'] = @()
    foreach ($f in ([string]$c['RH_FORWARDS'] -split ' ')) {
        if (-not $f) { continue }
        if (-not (Test-Value '^[0-9]{1,5}:localhost:[0-9]{1,5}\z' $f)) { return $null }
        $c['Forwards'] += $f
    }
    $svc = @()
    foreach ($s in ([string]$c['RH_SERVICES'] -split ' ')) {
        if (-not $s) { continue }
        if (-not (Test-Value '^(ssh|rdp|vnc):[0-9]{1,5}\z' $s)) { return $null }
        $svc += $s
    }
    $c['ServicesCsv'] = $svc -join ','
    if (-not (Test-Value '^[A-Za-z0-9._-]{1,32}\z' $c['RH_CLIENT_VERSION'])) { $c['RH_CLIENT_VERSION'] = '1' }
    if (-not (Test-Path -LiteralPath $Key) -or -not (Test-Path -LiteralPath $KnownHosts)) { return $null }
    return $c
}

# This device's knock credential (protocol section 11), or $null: no
# knock.conf, or a value that fails its allow-list.
function Read-Knock {
    if (-not (Test-Path -LiteralPath $KnockConf)) { return $null }
    $k = @{}
    foreach ($line in [IO.File]::ReadAllLines($KnockConf)) {
        $i = $line.IndexOf('=')
        if ($i -gt 0) { $k[$line.Substring(0, $i)] = $line.Substring($i + 1) }
    }
    if (-not (Test-Value '^kn_[a-z0-9]{8,32}\z' $k['RH_KNOCK_ID']) -or -not (Test-Value '^[0-9a-f]{64}\z' $k['RH_KNOCK_SECRET']) -or
        -not (Test-Value '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}\z' $k['RH_KNOCK_HOST']) -or
        -not (Test-Value '^[1-9][0-9]{0,4}\z' $k['RH_KNOCK_BASE']) -or -not (Test-Value '^[1-9][0-9]{1,3}\z' $k['RH_KNOCK_RANGE'])) { return $null }
    $b = [int]$k['RH_KNOCK_BASE']; $r = [int]$k['RH_KNOCK_RANGE']
    if ($r -lt 64 -or $r -gt 4096 -or ($b + $r - 1) -gt 65535) { return $null }
    return @{ Id = $k['RH_KNOCK_ID']; Secret = $k['RH_KNOCK_SECRET']; Host = $k['RH_KNOCK_HOST']; Base = $b; Range = $r }
}

# Send the knock: h = HMAC-SHA256(key = the secret's hex text,
# "rh-knock-v1|<id>|<window>"); port i = base + (h[2i] * 256 + h[2i+1]) mod range;
# datagram i = "rh1 <id> <i>". At most once per 30 s window (the server opens
# each window once), then 1.5 s for the server to open this address.
function Invoke-Knock($k) {
    $w = [long][Math]::Floor([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() / 30)
    try { if ((Test-Path -LiteralPath $KnockWin) -and ([IO.File]::ReadAllText($KnockWin).Trim() -eq [string]$w)) { return } } catch { }
    try { [IO.File]::WriteAllText($KnockWin, "$w`n", $Utf8) } catch { }
    $m = $null; $u = $null
    try {
        $m = New-Object System.Security.Cryptography.HMACSHA256 (, [Text.Encoding]::ASCII.GetBytes($k.Secret))
        $h = $m.ComputeHash([Text.Encoding]::ASCII.GetBytes(('rh-knock-v1|{0}|{1}' -f $k.Id, $w)))
        $u = New-Object System.Net.Sockets.UdpClient
        for ($i = 0; $i -lt 3; $i++) {
            $p = $k.Base + ((([int]$h[2 * $i]) * 256 + [int]$h[2 * $i + 1]) % $k.Range)
            $d = [Text.Encoding]::ASCII.GetBytes(('rh1 {0} {1}' -f $k.Id, $i))
            [void]$u.Send($d, $d.Length, $k.Host, $p)
            if ($i -lt 2) { Start-Sleep -Milliseconds 300 }
        }
        Write-Log 'INFO' ('knocked {0} {1}' -f $k.Host, $k.Id)
    } catch {
        Write-Log 'WARN' ('knock failed: {0}' -f (Clean $_.Exception.Message 200))
        # Nothing (complete) was sent: the next attempt may knock in this window.
        Remove-Item -LiteralPath $KnockWin -Force -ErrorAction SilentlyContinue
    } finally {
        if ($u) { $u.Close() }
        if ($m) { $m.Dispose() }
    }
    Start-Sleep -Milliseconds 1500
}

function Find-Ssh {
    $p = Join-Path $env:WINDIR 'System32\OpenSSH\ssh.exe'
    if (-not (Test-Path $p)) { $p = Join-Path $env:WINDIR 'Sysnative\OpenSSH\ssh.exe' }
    return $p
}

# Device tasks (protocol section 12.9): only a system install, i.e. this
# watchdog runs as SYSTEM, with the runner next to this file takes part.
function Test-RhSystem {
    try { return ([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq 'S-1-5-18') } catch { return $false }
}
# The level the agent line reports: catalog, or off (paused, not a system
# install, no runner, or anything else in tasks.conf). Sets TasksOn: whether
# the runner may be started at all.
function Get-TaskLevel {
    $script:TasksOn = (Test-RhSystem) -and (Test-Path -LiteralPath $TasksPs1)
    if (-not $script:TasksOn -or -not (Test-Path -LiteralPath $TasksConf)) { return 'off' }
    $lvl = 'off'; $paused = $false
    foreach ($line in [IO.File]::ReadAllLines($TasksConf)) {
        if ($line -ceq 'RH_TASKS=catalog') { $lvl = 'catalog' }
        if ($line -ceq 'RH_TASKS_PAUSED=1') { $paused = $true }
    }
    if ($paused) { return 'off' }
    return $lvl
}

# What the agent line reports about signed client updates (protocol 12.14):
# off (RH_UPDATES other than on in tasks.conf), none (update-keys missing,
# writable by another account, or a line that is not a key), or the first 12
# hex digits of the SHA-256 of each key, joined by commas.
function Get-UpdatesFact {
    try {
        foreach ($line in [IO.File]::ReadAllLines($TasksConf)) {
            if ($line.StartsWith('RH_UPDATES=') -and $line -cne 'RH_UPDATES=on') { return 'off' }
        }
    } catch { }
    if (-not (Test-Path -LiteralPath $UKeys) -or -not (Test-RhPrivatePath @($Dir, $UKeys))) { return 'none' }
    $ids = @()
    try {
        $lines = @([IO.File]::ReadAllLines($UKeys))
        foreach ($k in $lines) {
            if ($k.Length -lt 500 -or $k.Length -gt 800 -or $k -cnotmatch '^[A-Za-z0-9+/]+={0,2}\z') { return 'none' }
            $sha = [System.Security.Cryptography.SHA256]::Create()
            try { $h = $sha.ComputeHash([Convert]::FromBase64String($k)) } finally { $sha.Dispose() }
            $ids += ([BitConverter]::ToString($h).Replace('-', '').ToLowerInvariant().Substring(0, 12))
        }
    } catch { return 'none' }
    if ($ids.Count -lt 1 -or $ids.Count -gt 4) { return 'none' }
    return ($ids -join ',')
}

# ---- more services (protocol section 14; Windows client 8) ----------------------
# The same rules as the macOS/Linux watchdog (svc_setup in bootstrap.sh).
# Test-SvcV4 ADDR: 0 a private IPv4 address, 2 loopback, 1 anything else
# (dotted quad only, no leading zeros, nothing longer than 3 digits).
function Test-SvcV4([string]$A) {
    if ($A -cnotmatch '^[0-9.]+\z' -or $A.StartsWith('.') -or $A.EndsWith('.') -or $A.Contains('..')) { return 1 }
    $q = $A.Split('.')
    if ($q.Count -ne 4) { return 1 }
    foreach ($x in $q) {
        if ($x -cne '0' -and ($x.StartsWith('0') -or $x.Length -gt 3)) { return 1 }
        if ([int]$x -gt 255) { return 1 }
    }
    $a = [int]$q[0]; $b = [int]$q[1]
    if ($a -eq 127) { return 2 }
    if ($a -eq 10) { return 0 }
    if ($a -eq 172 -and $b -ge 16 -and $b -le 31) { return 0 }
    if ($a -eq 192 -and $b -eq 168) { return 0 }
    if ($a -eq 169 -and $b -eq 254) { return 0 }
    return 1
}
# A target services.conf may hold here: localhost, a private IPv4 address
# (not 127.x: the command writes that as localhost) or a host name. 0x... is
# refused: Windows, like inet_aton, reads it as a number (0x8.0x8.0x8.0x8 is 8.8.8.8).
function Test-SvcHost([string]$H) {
    if ($H -ceq 'localhost') { return $true }
    if ($H -cmatch '^[0-9.]*\z') { return ((Test-SvcV4 $H) -eq 0) }
    if (('.' + $H) -match '\.0[xX]') { return $false }
    return ($H.Length -le 63 -and $H -cmatch '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\z')
}
# The IPv4 addresses a name resolves to here: A records from DNS (and the
# hosts file) only. -DnsOnly: never LLMNR, NetBIOS or mDNS, which any machine
# on the local network could answer for a name DNS does not know.
function Get-SvcAddrs([string]$Name) {
    try { return @(Resolve-DnsName -Name $Name -Type A -DnsOnly -ErrorAction Stop | Where-Object { [string]$_.Type -eq 'A' -and $_.IP4Address } | ForEach-Object { [string]$_.IP4Address }) }
    catch { return @() }
}
# A name's first IPv4 address (sorted, as sort -u does), only if every one is
# on this network (web: and none is link-local, 169.254.x, where cloud
# metadata answers); else $null.
function Resolve-SvcName([string]$Name, [bool]$Web) {
    $all = [string[]]@(Get-SvcAddrs $Name | Where-Object { $_ } | ForEach-Object { [string]$_ })
    [Array]::Sort($all, [StringComparer]::Ordinal)
    $first = $null; $prev = $null; $n = 0
    foreach ($a in $all) {
        if ($a -ceq $prev) { continue }
        $prev = $a; $n++
        if ($n -gt 32) { break }
        if ((Test-SvcV4 $a) -eq 1) { return $null }
        if ($Web -and $a.StartsWith('169.254.')) { return $null }
        if ($null -eq $first) { $first = $a }
    }
    return $first
}
# $true only if every path is owned by SYSTEM or Administrators, is no link,
# and no Allow entry gives write-type rights to any other SID (the folder's
# and services.conf's own ACLs: the tunnel runs as SYSTEM and must not take
# its forwards from a file another account could have written).
function Test-RhPrivatePath([string[]]$Paths) {
    $ok = @('S-1-5-18', 'S-1-5-32-544')
    try {
        foreach ($p in $Paths) {
            $item = Get-Item -LiteralPath $p -Force -ErrorAction Stop
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
            $acl = Get-Acl -LiteralPath $p -ErrorAction Stop
            if ($ok -notcontains $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value) { return $false }
            foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
                if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
                $sid = $rule.IdentityReference.Value
                if ($ok -contains $sid) { continue }
                if ($sid -eq 'S-1-3-0' -and ($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
                if (([int]$rule.FileSystemRights -band 0x500D0156) -ne 0) { return $false }
            }
        }
        return $true
    } catch { return $false }
}
# The extra -R arguments and the svc= value, from services.conf, each line
# checked again. Only a system install (SYSTEM, remotehound-services.ps1 next
# to this file) reports svc=; anything else reports nothing (Svc ''). A line
# "public <identity>" is root's (an Administrator's) consent to public links
# for that http/https service: its svc= entry ends in :public.
function Get-SvcSetup {
    $out = @{ R = @(); Svc = '' }
    if (-not ((Test-RhSystem) -and (Test-Path -LiteralPath $SvcPs1))) { return $out }
    $out.Svc = 'none'
    if (-not (Test-Path -LiteralPath $SvcConf)) { return $out }
    if (-not (Test-RhPrivatePath @($Dir, $SvcConf))) {
        Write-Log 'WARN' 'services.conf: it or its folder can be written by an account other than SYSTEM and Administrators; not used (no services reported or forwarded). Delete it as Administrator and add the services again.'
        $out.Svc = ''
        return $out
    }
    # A file that is there but cannot be read now (an Administrator's change at
    # that moment, backup or antivirus software) reports nothing: svc=none would
    # make the server remove every service.
    try { $lines = @([IO.File]::ReadAllLines($SvcConf)) }
    catch { Write-Log 'WARN' ('services.conf: cannot read it now ({0}); nothing reported or forwarded' -f (Clean $_.Exception.Message 200)); $out.Svc = ''; return $out }
    $pub = @{}
    foreach ($l in $lines) {
        $f = @($l.Trim() -split '[ \t]+')
        if ($f.Count -eq 2 -and $f[0] -ceq 'public' -and $f[1] -cmatch '^1[0-9]{4}\z') { $pub[$f[1]] = $true }
    }
    $seen = @{}; $n = 0; $svc = @()
    foreach ($l in $lines) {
        $t = $l.Trim()
        if (-not $t) { continue }
        $f = @($t -split '[ \t]+', 5)
        if ($f.Count -eq 2 -and $f[0] -ceq 'public' -and $f[1] -cmatch '^1[0-9]{4}\z') { continue }   # read above
        $si = $f[0]; $sk = ''; $sv = ''; $sp = ''
        if ($f.Count -ge 2) { $sk = $f[1] }; if ($f.Count -ge 3) { $sv = $f[2] }; if ($f.Count -ge 4) { $sp = $f[3] }
        if ($f.Count -ne 4 -or $si -cnotmatch '^1[0-9]{4}\z' -or [int]$si -gt 10999 -or $sk -cnotmatch '^(ssh|rdp|vnc|http|https)\z' -or
            $sp -cnotmatch '^[0-9]{1,5}\z' -or [int]$sp -lt 1 -or [int]$sp -gt 65535 -or -not (Test-SvcHost $sv)) {
            Write-Log 'WARN' ('services.conf: skipped a line that is not valid ({0})' -f (Clean ($f -join ' ') 120)); continue
        }
        if ($seen.ContainsKey($si)) { Write-Log 'WARN' "services.conf: skipped a second line for $si"; continue }
        if ($n -ge 16) { Write-Log 'WARN' "services.conf: more than 16 entries; skipped $si"; continue }
        $seen[$si] = $true; $n++
        # A name is resolved now and ssh gets the address, so what it connects to
        # is what was checked. If it does not resolve to this network now, it is
        # still reported (svc=) but not forwarded: a lookup failing at boot must
        # not delete the service. Web pages never reach 169.254.x.
        $web = ($sk -ceq 'http' -or $sk -ceq 'https')
        $sa = $sv
        if ($sv -cne 'localhost') {
            if ($sv -cnotmatch '^[0-9.]+\z') { $sa = Resolve-SvcName $sv $web }
            elseif ($web -and $sv.StartsWith('169.254.')) { $sa = $null }
        }
        if ($sa) { $out.R += ('{0}:{1}:{2}' -f $si, $sa, $sp) }
        elseif ($sv -cnotmatch '^[0-9.]+\z') {
            $why = ''; if ($web) { $why = ' (169.254.x not counted for web pages)' }
            Write-Log 'WARN' ('services.conf: {0}: {1} does not resolve to an address on this network now{2}; not forwarded' -f $si, (Clean $sv 64), $why)
        } else { Write-Log 'WARN' "services.conf: ${si}: web pages cannot be reached at 169.254.x (link-local addresses include cloud metadata); not forwarded" }
        $se = '{0}:{1}:{2}:{3}' -f $si, $sk, $sv, $sp
        if ($pub.ContainsKey($si)) {
            if ($web) { $se = $se + ':public' }
            else { Write-Log 'WARN' "services.conf: ${si}: public links are only for web pages (http, https); ignored" }
        }
        $svc += $se
    }
    if ($svc.Count -gt 0) { $out.Svc = $svc -join ',' }
    return $out
}

# The login and command of protocol sections 4, 12.2 and 14.2.
function Get-AgentArgs($c, [string]$Level, [string]$Svc = '', [string]$Upd = '') {
    $hostFact = ($env:COMPUTERNAME -replace '[^A-Za-z0-9._-]', '')
    $a = @(('{0}@{1}' -f $c['RH_DEVICE_ID'], $c['RH_SSH_HOST']), 'agent', 'v2', 'os=windows',
        ('ver=' + $c['RH_CLIENT_VERSION']), ('host=' + $hostFact), ('services=' + $c['ServicesCsv']), ('tasks=' + $Level))
    if ($Svc) { $a += ('svc=' + $Svc) }
    if ($Upd -cmatch '^(off|none|[0-9a-f]{12}(,[0-9a-f]{12}){0,3})\z') { $a += ('updates=' + $Upd) }
    return $a
}
# Starts remotehound-tasks.ps1 with WMI (Win32_Process.Create): the process is
# not part of this Scheduled Task, so stopping or restarting the tunnel never
# kills a running task. The arguments are "flush" or "run <checked run ID>".
function Start-Runner([string[]]$RunnerArgs) {
    if (-not $script:TasksOn) { return }
    $psExe = Join-Path $PSHOME 'powershell.exe'
    if (-not (Test-Path -LiteralPath $psExe)) { $psExe = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe' }
    $cl = '"{0}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "{1}" {2}' -f $psExe, $TasksPs1, ($RunnerArgs -join ' ')
    try {
        $r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cl; CurrentDirectory = $Dir } -ErrorAction Stop
        if ($r.ReturnValue -ne 0) { throw ('Win32_Process.Create returned {0}' -f $r.ReturnValue) }
    } catch {
        Write-Log 'WARN' ('could not start the task runner through WMI ({0}); starting it directly' -f (Clean $_.Exception.Message 200))
        try {
            Start-Process -FilePath $psExe -WindowStyle Hidden -ArgumentList (@('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $TasksPs1)) + $RunnerArgs)
        } catch { Write-Log 'WARN' ('could not start the task runner: {0}' -f (Clean $_.Exception.Message 200)) }
    }
}
# What a control line asks of this watchdog (protocol 12.3). At most 10
# runners are started a minute, so a flood of "task" lines cannot pile up
# SYSTEM processes (a run ID skipped here is sent again by the server, and the
# next flush fetches what waits).
$script:RunnerStarts = New-Object System.Collections.ArrayList
function Invoke-ControlLine([string]$Line, [string]$DeviceId) {
    $want = $null
    if ($Line -ceq ('ok ' + $DeviceId)) {
        # This version connected: the runner of a signed update waits for it (protocol 12.14).
        if ($script:ClientVersion) {
            try {
                [IO.File]::WriteAllText("$ConnF.tmp", ($script:ClientVersion + "`n"), $Utf8)
                if ([IO.File]::Exists($ConnF)) { [IO.File]::Replace("$ConnF.tmp", $ConnF, [NullString]::Value) } else { [IO.File]::Move("$ConnF.tmp", $ConnF) }
            } catch { Write-Log 'WARN' ('could not write .connected: {0}' -f (Clean $_.Exception.Message 200)) }
        }
        $want = @('flush')
    }
    elseif ($Line -cmatch '^task (run_[a-z0-9]{6,40})\z') { $want = @('run', $Matches[1]) }
    if (-not $want) { return }
    $now = [DateTime]::UtcNow
    while ($script:RunnerStarts.Count -gt 0 -and ($now - $script:RunnerStarts[0]).TotalSeconds -ge 60) { $script:RunnerStarts.RemoveAt(0) }
    if ($script:RunnerStarts.Count -ge 10) { Write-Log 'WARN' ('too many task lines; not starting the runner for: {0}' -f ($want -join ' ')); return }
    [void]$script:RunnerStarts.Add($now)
    Start-Runner $want
}

# One SSH session (blocking). Returns @{ Rc = exit code; Last = last control line }.
function Invoke-Session($c) {
    $known = $KnownHosts.Replace('\', '/')
    $a = @('-T', '-F', (Quote $SshConfig), '-i', (Quote $Key),
        '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
        '-o', (Quote ('UserKnownHostsFile="' + $known + '"')),
        '-o', 'ExitOnForwardFailure=yes', '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=3',
        '-o', 'ConnectTimeout=15', '-o', 'LogLevel=ERROR', '-p', $c['RH_SSH_PORT'])
    foreach ($f in $c['Forwards']) { $a += @('-R', $f) }
    $sv = Get-SvcSetup
    foreach ($f in $sv.R) { $a += @('-R', $f) }      # checked by Get-SvcSetup: no spaces or quotes
    $lvl = Get-TaskLevel
    $upd = ''; if ($lvl -ceq 'catalog') { $upd = Get-UpdatesFact }
    $a += Get-AgentArgs $c $lvl $sv.Svc $upd

    $tail = @()
    if (Test-Path -LiteralPath $Log) {
        $tail = @(Get-Content -LiteralPath $Log -Tail 400 | Where-Object { $_ -notmatch ' server: ping$' } | Select-Object -Last 50)
    }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = Find-Ssh
    $psi.Arguments = $a -join ' '
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $script:SshProc = $p
    $errTask = $p.StandardError.ReadToEndAsync()
    try {
        foreach ($l in $tail) { $p.StandardInput.WriteLine((Clean $l 500)) }
        $p.StandardInput.Close()
    } catch { }
    $last = ''
    while ($null -ne ($line = $p.StandardOutput.ReadLine())) {
        $line = Clean $line 200
        if ($line) { $last = $line; Write-Log 'INFO' "server: $line"; Invoke-ControlLine $line $c['RH_DEVICE_ID'] }
    }
    $p.WaitForExit()
    $script:SshProc = $null
    $netFail = $false
    foreach ($e in ($errTask.Result -split "`r?`n")) {
        $e = Clean $e 300
        if ($e) { Write-Log 'WARN' "ssh: $e" }
        # The server could not be reached (a firewall may have closed this
        # address): knock before the next attempt. Not for "Permission denied".
        if ($e -match 'Connection refused|timed out|Timeout, server') { $netFail = $true }
    }
    return @{ Rc = $p.ExitCode; Last = $last; NetFail = $netFail }
}

$script:SshProc = $null
# One watchdog at a time. Global\ spans sessions; fall back to Local\ if a
# mutex of the same name belongs to another account.
try { $mutex = New-Object System.Threading.Mutex($false, 'Global\RemoteHoundTunnel') }
catch { $mutex = New-Object System.Threading.Mutex($false, 'Local\RemoteHoundTunnel') }
$owned = $false
try { $owned = $mutex.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $owned = $true }
if (-not $owned) { exit 0 }    # another watchdog is already running

try {
    $c = Read-Conf
    if (-not $c) {
        Write-Log 'ERROR' 'device.conf, id_ed25519 or known_hosts is missing or invalid; run the enrol command again'
        Start-Sleep -Seconds 60
        exit 1
    }
    if ($c['RH_CLIENT_VERSION'] -cmatch '^[1-9][0-9]{0,5}\z') { $script:ClientVersion = $c['RH_CLIENT_VERSION'] }
    # An ssh left over from a watchdog that was killed would hold the forwards.
    try {
        Get-CimInstance Win32_Process -Filter "Name='ssh.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.CommandLine -and $_.CommandLine.Contains($Key) } |
            ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    } catch { }
    $knock = Read-Knock
    if ((Test-Path -LiteralPath $KnockConf) -and -not $knock) { Write-Log 'WARN' 'knock.conf is invalid; not knocking (run the enrol command again)' }
    $knockNext = $true     # knock on start (if there is a credential)
    $backoff = 2
    while ($true) {
        if ((Test-Path -LiteralPath $State) -and (([IO.File]::ReadAllText($State)).Trim() -eq 'revoked')) {
            Write-Log 'INFO' 'device is revoked; not connecting (run the enrol command again to reconnect)'
            exit 0
        }
        if ($knockNext -and $knock) { Invoke-Knock $knock }
        $start = Get-Date
        Write-Log 'INFO' ('connecting to {0}:{1} as {2} (forwards: {3})' -f $c['RH_SSH_HOST'], $c['RH_SSH_PORT'], $c['RH_DEVICE_ID'], ($c['Forwards'] -join ' '))
        $r = Invoke-Session $c
        Write-Log 'INFO' ('ssh exited rc={0}' -f $r.Rc)
        if ($r.Last -eq 'revoked') {
            [IO.File]::WriteAllText($State, "revoked`n", $Utf8)
            Write-Log 'WARN' 'the server revoked this device; stopping for good'
            try { Disable-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue | Out-Null } catch { }
            exit 0
        }
        $knockNext = $r.NetFail    # refused / timed out: knock before the next try
        if (((Get-Date) - $start).TotalSeconds -gt 60) { $backoff = 2 } else { $backoff = [Math]::Min($backoff * 2, 300) }
        $jitter = Get-Random -Minimum 0 -Maximum ([int][Math]::Floor($backoff / 2) + 1)
        Write-Log 'INFO' ('retrying in {0}s (+{1}s jitter)' -f $backoff, $jitter)
        Start-Sleep -Seconds ($backoff + $jitter)
    }
} finally {
    if ($script:SshProc -and -not $script:SshProc.HasExited) { try { $script:SshProc.Kill() } catch { } }
    if ($owned) { try { $mutex.ReleaseMutex() } catch { } }
}
'@

# -----------------------------------------------------------------------------
#  uninstall.ps1 - written verbatim.
# -----------------------------------------------------------------------------
$uninstallPs1 = @'
# RemoteHound uninstaller for Windows: stops the tunnel and the task runner,
# removes the Scheduled Task "RemoteHound Tunnel" and deletes this folder (key,
# config, logs, the task runner, tasks.conf, every run folder,
# remotehound-services.ps1 and services.conf). Changes a task made (installed
# software, a planned restart) stay.
# It does NOT turn off Remote Desktop or the OpenSSH Server: you may rely on them.
# Run from an Administrator PowerShell if RemoteHound was installed as Administrator:
#   powershell -ExecutionPolicy Bypass -File "<this folder>\uninstall.ps1"
$Dir = $PSScriptRoot
if ((Split-Path -Leaf $Dir) -ne 'RemoteHound') { Write-Host "Refusing to run from $Dir"; exit 1 }
$isAdmin = (New-Object System.Security.Principal.WindowsPrincipal ([System.Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
if ($Dir.StartsWith($env:ProgramData, [StringComparison]::OrdinalIgnoreCase) -and -not $isAdmin) {
    Write-Host 'Run this from an Administrator PowerShell (right-click PowerShell > Run as administrator).'
    exit 1
}
try { Stop-ScheduledTask -TaskName 'RemoteHound Tunnel' -ErrorAction SilentlyContinue } catch { }
try { Unregister-ScheduledTask -TaskName 'RemoteHound Tunnel' -Confirm:$false -ErrorAction SilentlyContinue } catch { }
if ($isAdmin) {   # a Microsoft Store install that was cut short
    try { Get-ScheduledTask -TaskPath '\' -TaskName 'RemoteHound Store install *' -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue } catch { }
}
$key = Join-Path $Dir 'id_ed25519'
$script = Join-Path $Dir 'tunnel.ps1'
$runner = Join-Path $Dir 'remotehound-tasks.ps1'
$services = Join-Path $Dir 'remotehound-services.ps1'
$guard = Join-Path (Join-Path $Dir 'previous') 'remotehound-tasks.ps1'
$tasks = @('RemoteHound Tunnel', 'RemoteHound Update Guard')   # both run a file in this folder (as SYSTEM on an Administrator install)
# Is the task there? Only "not found" says no: a query that fails, or no
# ScheduledTasks module on an Administrator install, counts as there.
$taskThere = {
    param([string]$Name)
    if (-not (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue)) { return $isAdmin }
    try { $null = Get-ScheduledTask -TaskName $Name -ErrorAction Stop; return $true }
    catch { return ($_.CategoryInfo.Category -ne 'ObjectNotFound') }
}
$tasksThere = { @($tasks | Where-Object { & $taskThere $_ }) }
$users = {   # the tunnel's ssh, the watchdog, the runner, remotehound-services, the update guard
    try {
        @(Get-CimInstance Win32_Process -Filter "Name='ssh.exe' OR Name='powershell.exe' OR Name='pwsh.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -and ($_.CommandLine.Contains($key) -or $_.CommandLine.Contains($script) -or $_.CommandLine.Contains($runner) -or $_.CommandLine.Contains($services) -or $_.CommandLine.IndexOf($guard, [StringComparison]::OrdinalIgnoreCase) -ge 0) })
        # A tool a security scan started (hayabusa.exe) from tools\ in this folder.
        $tools = (Join-Path $Dir 'tools') + '\'
        @(Get-CimInstance Win32_Process -Filter "Name='hayabusa.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($tools, [StringComparison]::OrdinalIgnoreCase) })
    } catch { @() }
}
& $users | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 1
# The tasks again, and the update guard only now: a runner stopped just above
# may have registered it a moment before. The folder is not deleted while
# either task may exist: each runs a file in it, and anyone could create that
# path again once the folder is gone.
for ($i = 0; $i -lt 3 -and (& $tasksThere).Count -gt 0; $i++) {
    foreach ($tn in (& $tasksThere)) { try { Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction SilentlyContinue } catch { } }
    & $users | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 1
}
Set-Location $env:TEMP
$stay = @(& $tasksThere)
if ($stay.Count -eq 0) { Remove-Item -LiteralPath $Dir -Recurse -Force -ErrorAction SilentlyContinue }
# What is still there is named, and then this exits 1 instead of saying RemoteHound was removed (client 9).
$left = @()
foreach ($tn in $stay) { $left += ('the Scheduled Task "{0}" (or it could not be checked; so the folder was kept)' -f $tn) }
$alive = @(& $users)
if ($alive.Count -gt 0) { $left += ('processes still running (ids {0})' -f (($alive | ForEach-Object { $_.ProcessId }) -join ', ')) }
if (Test-Path -LiteralPath $Dir) { $left += "files in $Dir" }
if ($left.Count -gt 0) {
    Write-Host ('RemoteHound could not be removed completely. Still there: {0}.' -f ($left -join '; '))
    Write-Host 'Fix: run this again from an Administrator PowerShell if it was installed as Administrator; if it fails again, remove those by hand (Task Scheduler, File Explorer).'
    exit 1
}
Write-Host 'RemoteHound has been removed from this computer.'
Write-Host 'Remote Desktop / OpenSSH Server were left as they are; turn them off in Settings if you no longer need them.'
'@

# -----------------------------------------------------------------------------
#  remotehound-services.ps1 - more services, added by an Administrator here
#  (ADR-0020, ADR-0021 5e, protocol section 14). Written verbatim, system-wide
#  installs only.
# -----------------------------------------------------------------------------
$servicesPs1 = @'
# RemoteHound: more services for Windows (written by the RemoteHound bootstrap;
# protocol section 14). Besides Remote Desktop, SSH and VNC on this computer, an
# Administrator can let RemoteHound reach up to 16 more: another port here, or
# a machine on this computer's own network. Nothing is reachable until a person
# approves it in the RemoteHound console; the server can never add one or
# change where it leads.
#
# From an Administrator PowerShell:
#   powershell -ExecutionPolicy Bypass -File remotehound-services.ps1 add <ssh|rdp|vnc|http|https> <host>:<port> [--public]
#   powershell -ExecutionPolicy Bypass -File remotehound-services.ps1 public <identity> on|off
#   powershell -ExecutionPolicy Bypass -File remotehound-services.ps1 remove <identity>
#   powershell -ExecutionPolicy Bypass -File remotehound-services.ps1 list
#
# --public (http and https only): this computer allows public links for this
# web page, links anyone can open without signing in. Without it the console
# can never make one; "public <identity> off" withdraws it, which ends every
# public link of that service at once.
#
# <host> is localhost, a private IPv4 address (10.x, 172.16-31.x, 192.168.x,
# 169.254.x) or a name that resolves here only to such addresses. Public
# addresses and IPv6 are refused, so this computer never becomes a way into the
# internet. Web pages (http, https) are never at 169.254.x: link-local
# addresses include cloud metadata (169.254.169.254). services.conf (only
# SYSTEM and Administrators can read or write it) holds one line per service:
# <identity> <kind> <host> <port>, then "public <identity>" for each web page
# that allows public links. The same format as on macOS and Linux.
$ErrorActionPreference = 'Stop'
$Dir = $PSScriptRoot
$Self = Join-Path $Dir 'remotehound-services.ps1'
$SConf = Join-Path $Dir 'services.conf'
$LockPath = Join-Path $Dir '.services_lock'
$Key = Join-Path $Dir 'id_ed25519'
$Max = 16
$NameRe = '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\z'
$IsWin = ($env:OS -eq 'Windows_NT')
$Utf8 = New-Object System.Text.UTF8Encoding $false
$SidSystem = 'S-1-5-18'; $SidAdmins = 'S-1-5-32-544'
$LinkLocal = 'web pages cannot be reached at 169.254.x (link-local addresses include cloud metadata)'
$NotWeb = 'public links are only for web pages (http, https)'
$script:LockStream = $null

function Clean([string]$Text, [int]$Max) {
    if ($null -eq $Text) { return '' }
    $t = $Text -replace '[^\x20-\x7e]', ''
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max) }
    return $t
}
function Say([string]$Line) { [Console]::Out.WriteLine($Line) }
function Stop-Svc([string]$Message) { throw (New-Object System.Exception ('RHS:' + $Message)) }
function Test-RhAdmin {
    if (-not $IsWin) { return $false }
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        if ($id.User.Value -eq $SidSystem) { return $true }
        return (New-Object System.Security.Principal.WindowsPrincipal $id).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}
# The system-wide install folder (the per-user one never gets this script).
function Test-RhSystemInstall {
    if (-not $IsWin -or -not $env:ProgramData) { return $false }
    return [string]::Equals($Dir.TrimEnd('\'), (Join-Path $env:ProgramData 'RemoteHound'), [StringComparison]::OrdinalIgnoreCase)
}
# The same check as tunnel.ps1's: owned by SYSTEM or Administrators, no link,
# no write-type right for any other SID.
function Test-RhPrivatePath([string[]]$Paths) {
    $ok = @($SidSystem, $SidAdmins)
    try {
        foreach ($p in $Paths) {
            $item = Get-Item -LiteralPath $p -Force -ErrorAction Stop
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
            $acl = Get-Acl -LiteralPath $p -ErrorAction Stop
            if ($ok -notcontains $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value) { return $false }
            foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
                if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
                $sid = $rule.IdentityReference.Value
                if ($ok -contains $sid) { continue }
                if ($sid -eq 'S-1-3-0' -and ($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
                if (([int]$rule.FileSystemRights -band 0x500D0156) -ne 0) { return $false }
            }
        }
        return $true
    } catch { return $false }
}
# services.conf gets exactly: owner Administrators, full control for SYSTEM
# and Administrators, nothing inherited.
function Set-RhPrivateAcl([string]$Path) {
    if (-not $IsWin) { return }
    $sec = New-Object System.Security.AccessControl.FileSecurity
    $sec.SetOwner((New-Object System.Security.Principal.SecurityIdentifier $SidAdmins))
    $sec.SetAccessRuleProtection($true, $false)
    foreach ($sid in @($SidSystem, $SidAdmins)) {
        $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier $sid), 'FullControl', 'Allow')))
    }
    Set-Acl -LiteralPath $Path -AclObject $sec
}
function Assert-Admin([string]$What) {
    if (-not (Test-RhAdmin)) { Stop-Svc ("run this from an Administrator PowerShell: powershell -ExecutionPolicy Bypass -File `"{0}`" {1}" -f $Self, (Clean $What 80)) }
    if (-not (Test-RhSystemInstall)) { Stop-Svc 'this needs a system-wide install (the enroll command run from an Administrator PowerShell)' }
}
# The tunnel does not use a services.conf that another account could have
# written; neither does this.
function Assert-Private {
    if (-not (Test-RhPrivatePath @($Dir))) { Stop-Svc ("{0} can be changed by an account other than SYSTEM and Administrators: run the enroll command again from an Administrator PowerShell" -f $Dir) }
    if ((Test-Path -LiteralPath $SConf) -and -not (Test-RhPrivatePath @($SConf))) {
        Stop-Svc ("{0} can be changed by an account other than SYSTEM and Administrators, so the tunnel does not use it: delete it and add the services again" -f $SConf)
    }
}

# One change at a time: two "add" could take the same identity. The lock is
# a file held open with FileShare.None in the private folder.
function Enter-Lock {
    for ($n = 0; $n -lt 15; $n++) {
        try { $script:LockStream = [IO.File]::Open($LockPath, 'OpenOrCreate', 'ReadWrite', 'None'); return } catch { Start-Sleep -Seconds 1 }
    }
    Stop-Svc ("another remotehound-services is still running (if not, delete {0})" -f $LockPath)
}
function Exit-Lock {
    if ($script:LockStream) {
        $script:LockStream.Close(); $script:LockStream = $null
        Remove-Item -LiteralPath $LockPath -Force -ErrorAction SilentlyContinue
    }
}

function Test-SvcV4([string]$A) {     # 0 a private IPv4 address, 2 loopback, 1 anything else
    if ($A -cnotmatch '^[0-9.]+\z' -or $A.StartsWith('.') -or $A.EndsWith('.') -or $A.Contains('..')) { return 1 }
    $q = $A.Split('.')
    if ($q.Count -ne 4) { return 1 }
    foreach ($x in $q) {
        if ($x -cne '0' -and ($x.StartsWith('0') -or $x.Length -gt 3)) { return 1 }
        if ([int]$x -gt 255) { return 1 }
    }
    $a = [int]$q[0]; $b = [int]$q[1]
    if ($a -eq 127) { return 2 }
    if ($a -eq 10) { return 0 }
    if ($a -eq 172 -and $b -ge 16 -and $b -le 31) { return 0 }
    if ($a -eq 192 -and $b -eq 168) { return 0 }
    if ($a -eq 169 -and $b -eq 254) { return 0 }
    return 1
}
function Test-Shape([string]$H) {     # a target services.conf may hold (no lookup)
    if ($H -ceq 'localhost') { return $true }
    if ($H -cmatch '^[0-9.]*\z') { return ((Test-SvcV4 $H) -eq 0) }
    return ($H.Length -le 63 -and $H -cmatch $NameRe)
}
# The IPv4 addresses a name resolves to here: A records from DNS (and the hosts
# file) only, never LLMNR, NetBIOS or mDNS (as tunnel.ps1). Get-SortedAddrs
# sorts them (ordinal), once each, at most 32.
function Get-SvcAddrs([string]$Name) {
    try { return @(Resolve-DnsName -Name $Name -Type A -DnsOnly -ErrorAction Stop | Where-Object { [string]$_.Type -eq 'A' -and $_.IP4Address } | ForEach-Object { [string]$_.IP4Address }) }
    catch { return @() }
}
function Get-SortedAddrs([string]$Name) {
    $all = [string[]]@(Get-SvcAddrs $Name | Where-Object { $_ } | ForEach-Object { [string]$_ })
    [Array]::Sort($all, [StringComparer]::Ordinal)
    $out = New-Object System.Collections.ArrayList
    foreach ($a in $all) { if ($out.Count -lt 32 -and -not $out.Contains($a)) { [void]$out.Add($a) } }
    return $out.ToArray()
}
# Resolve-Target HOST WEB: what services.conf holds for HOST, or stops with the
# reason. WEB (http, https): 169.254.x is refused, also as one of a name's addresses.
function Resolve-Target([string]$H, [bool]$Web) {
    if ($H.Contains(':') -or $H.Contains('[') -or $H.Contains(']')) { Stop-Svc 'IPv6 targets are not offered in this version: use an IPv4 address or a name' }
    if ($H -ceq 'localhost') { return 'localhost' }
    if ($H -cmatch '^[0-9.]*\z') {
        switch (Test-SvcV4 $H) {
            0 { if ($Web -and $H.StartsWith('169.254.')) { Stop-Svc $LinkLocal }; return $H }
            2 { return 'localhost' }
        }
        Stop-Svc ("{0} is not a private IPv4 address (10.x, 172.16-31.x, 192.168.x, 169.254.x or 127.x)" -f (Clean $H 64))
    }
    if ($H.Length -gt 63 -or $H -cnotmatch $NameRe -or ('.' + $H) -match '\.0[xX]') {    # 0x... is read as a number
        Stop-Svc ("'{0}' is not a host name or IPv4 address this accepts" -f (Clean $H 64))
    }
    $found = $false
    foreach ($a in @(Get-SortedAddrs $H)) {
        if ((Test-SvcV4 $a) -eq 1) { Stop-Svc ("{0} resolves to {1}, which is not on this computer's own network" -f $H, (Clean $a 40)) }
        if ($Web -and $a.StartsWith('169.254.')) { Stop-Svc ("{0} resolves to {1}: {2}" -f $H, $a, $LinkLocal) }
        $found = $true
    }
    if (-not $found) { Stop-Svc ("{0} does not resolve to an IPv4 address on this computer" -f $H) }
    return $H
}

# The list functions below return their items one by one; callers wrap them in @().
function Read-ConfLines {
    if (-not (Test-Path -LiteralPath $SConf)) { return }
    return [IO.File]::ReadAllLines($SConf)
}
function Get-Fields([string]$Line) { $t = $Line.Trim(); if ($t) { return ($t -split '[ \t]+') } }
# The entries of services.conf that are valid, as @{ I; K; H; P } (file order).
function Get-Entries([string[]]$Lines) {
    $out = @()
    foreach ($l in $Lines) {
        $f = @(Get-Fields $l)
        if ($f.Count -ne 4) { continue }
        if ($f[0] -cmatch '^1[0-9]{4}\z' -and [int]$f[0] -le 10999 -and $f[1] -cmatch '^(ssh|rdp|vnc|http|https)\z' -and $f[3] -cmatch '^[0-9]{1,5}\z' -and
            [int]$f[3] -ge 1 -and [int]$f[3] -le 65535 -and (Test-Shape $f[2])) {
            $out += , @{ I = $f[0]; K = $f[1]; H = $f[2]; P = $f[3] }
        }
    }
    return $out
}
# The identities of the web pages (http, https) allowed public links: the
# "public <identity>" lines that name such an entry, once each, in file order.
function Get-Pubs([string[]]$Lines) {
    $web = @{}
    foreach ($e in @(Get-Entries $Lines)) { if ($e.K -ceq 'http' -or $e.K -ceq 'https') { $web[$e.I] = $true } }
    $out = @()
    foreach ($l in $Lines) {
        $f = @(Get-Fields $l)
        if ($f.Count -eq 2 -and $f[0] -ceq 'public' -and $f[1] -cmatch '^1[0-9]{4}\z' -and $web.ContainsKey($f[1]) -and $out -notcontains $f[1]) { $out += $f[1] }
    }
    return $out
}
# services.conf becomes the entry lines, then "public <identity>" for each in $Pubs.
# A new file in the private folder, given its own protected ACL, then put in
# place with File.Replace (never a moment without the file: the tunnel would
# report no services, and the server would remove them).
function Write-Conf($Entries, [string[]]$Pubs) {
    $sb = New-Object System.Text.StringBuilder
    foreach ($e in $Entries) { [void]$sb.Append(('{0} {1} {2} {3}' -f $e.I, $e.K, $e.H, $e.P) + "`n") }
    foreach ($p in $Pubs) { if ($p) { [void]$sb.Append("public $p`n") } }
    $tmp = "$SConf.tmp"
    try {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
        $bytes = $Utf8.GetBytes($sb.ToString())
        $fs = New-Object System.IO.FileStream($tmp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try { $fs.Write($bytes, 0, $bytes.Length) } finally { $fs.Close() }
        Set-RhPrivateAcl $tmp
        if (Test-Path -LiteralPath $SConf) { [IO.File]::Replace($tmp, $SConf, [NullString]::Value) } else { [IO.File]::Move($tmp, $SConf) }
        Set-RhPrivateAcl $SConf        # Replace keeps the old file's ACL; set it again
    } catch {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        Stop-Svc ("could not write {0}: {1}" -f $SConf, (Clean $_.Exception.Message 200))
    }
}

# Ends the tunnel's ssh (never a task login): the watchdog connects again within
# seconds and reports the change.
function Invoke-Reconnect {
    $n = 0
    if ($IsWin) {
        try {
            Get-CimInstance Win32_Process -Filter "Name='ssh.exe'" -ErrorAction Stop |
                Where-Object { $_.CommandLine -and $_.CommandLine.Contains($Key) -and $_.CommandLine.Contains(' agent v') } |
                ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue; $n++ }
        } catch { }
    }
    if ($n -gt 0) { Say 'The tunnel reconnects now, so RemoteHound sees the change in a few seconds.' }
    else { Say 'RemoteHound sees the change the next time the tunnel connects.' }
}

function Invoke-CmdAdd([string]$Kind, [string]$Target, [bool]$Public) {
    $what = "add $Kind $Target"; if ($Public) { $what = "$what --public" }
    Assert-Admin $what
    if ($Kind -cnotmatch '^(ssh|rdp|vnc|http|https)\z') { Stop-Svc ("the kind is ssh, rdp, vnc, http or https, not '{0}'" -f (Clean $Kind 20)) }
    $web = ($Kind -ceq 'http' -or $Kind -ceq 'https')
    if ($Public -and -not $web) { Stop-Svc ("{0}, not {1}: add it without --public" -f $NotWeb, $Kind) }
    $i = $Target.LastIndexOf(':')
    if ($i -lt 0) { Stop-Svc 'give the target as <host>:<port>, for example 192.168.1.20:3389' }
    $port = $Target.Substring($i + 1); $h = $Target.Substring(0, $i)
    if ($port -cnotmatch '^[1-9][0-9]{0,4}\z' -or [int]$port -gt 65535) { Stop-Svc 'the port must be a number from 1 to 65535' }
    $hostT = Resolve-Target $h $web
    Assert-Private
    Enter-Lock
    $lines = @(Read-ConfLines)
    $entries = @(Get-Entries $lines)
    $ids = @{}
    foreach ($e in $entries) {
        $ids[$e.I] = $true
        if ($e.K -ceq $Kind -and $e.H -ceq $hostT -and $e.P -ceq $port) { Stop-Svc ("{0} to {1}:{2} is already service {3}" -f $Kind, $hostT, $port, $e.I) }
    }
    if ($entries.Count -ge $Max) { Stop-Svc "there are already $Max services; remove one first" }
    $id = 10000
    while ($ids.ContainsKey([string]$id)) { $id++ }
    $p = @(Get-Pubs $lines)
    if ($Public) { $p += [string]$id }
    Write-Conf ($entries + , @{ I = [string]$id; K = $Kind; H = $hostT; P = $port }) $p
    Say "Added service ${id}: $Kind to ${hostT}:$port."
    Say 'It is waiting for approval in the RemoteHound console; nothing can reach it until then.'
    if ($Public) { Say 'Public links are allowed for it: once approved, the console may share it with a link that needs no sign-in (an admin must turn public links on too).' }
    Invoke-Reconnect
}

function Invoke-CmdPublic([string]$Id, [string]$OnOff) {
    Assert-Admin "public $Id $OnOff"
    if ($Id -cnotmatch '^1[0-9]{4}\z') { Stop-Svc "give the identity of a service (see 'list')" }
    Assert-Private
    Enter-Lock
    $lines = @(Read-ConfLines)
    $entries = @(Get-Entries $lines)
    $k = $null
    foreach ($e in $entries) { if ($e.I -ceq $Id) { $k = $e.K; break } }
    if (-not $k) { Stop-Svc "there is no service $Id (see 'list')" }
    if ($k -cne 'http' -and $k -cne 'https') { Stop-Svc "$NotWeb; service $Id is $k" }
    $p = @(Get-Pubs $lines)
    if ($OnOff -ceq 'on') {
        if ($p -contains $Id) { Say "Service $Id already allows public links."; return }
        Write-Conf $entries ($p + $Id)
        Say "Service $Id now allows public links: the console may share it with a link that needs no sign-in (an admin must turn public links on too)."
    } else {
        if ($p -notcontains $Id) { Say "Service $Id already does not allow public links."; return }
        Write-Conf $entries @($p | Where-Object { $_ -cne $Id })
        Say "Service $Id no longer allows public links: every public link to it ends once the tunnel reconnects."
    }
    Invoke-Reconnect
}

function Invoke-CmdRemove([string]$Id) {
    Assert-Admin "remove $Id"
    if ($Id -cnotmatch '^1[0-9]{4}\z') { Stop-Svc "give the identity of a service (see 'list')" }
    Assert-Private
    Enter-Lock
    $lines = @(Read-ConfLines)
    $entries = @(Get-Entries $lines)
    if (@($entries | Where-Object { $_.I -ceq $Id }).Count -eq 0) { Stop-Svc "there is no service $Id (see 'list')" }
    Write-Conf @($entries | Where-Object { $_.I -cne $Id }) @(Get-Pubs $lines | Where-Object { $_ -cne $Id })
    Say "Removed service $Id."
    Invoke-Reconnect
}

function Invoke-CmdList {
    try { $lines = @(Read-ConfLines) }
    catch { Stop-Svc ("cannot read {0}: run this from an Administrator PowerShell" -f $SConf) }
    $entries = @(Get-Entries $lines)
    if ($entries.Count -eq 0) {
        Say ("No more services. To add one (as Administrator):  powershell -ExecutionPolicy Bypass -File `"{0}`" add <ssh|rdp|vnc|http|https> <host>:<port> [--public]" -f $Self)
        return
    }
    $p = @(Get-Pubs $lines)
    Say ('{0,-9} {1,-5} {2}' -f 'IDENTITY', 'KIND', 'TARGET')
    foreach ($e in $entries) {
        $line = '{0,-9} {1,-5} {2}' -f $e.I, $e.K, ('{0}:{1}' -f $e.H, $e.P)
        if ($p -contains $e.I) { $line = $line + '   (public links allowed)' }
        Say $line
    }
}

function Invoke-Main([string[]]$A) {
    $usage = 'usage: remotehound-services.ps1 add <ssh|rdp|vnc|http|https> <host>:<port> [--public] | public <identity> on|off | remove <identity> | list'
    $verb = ''; if ($A.Count -ge 1) { $verb = [string]$A[0] }
    try {
        switch -CaseSensitive ($verb) {
            'add' {
                # --public anywhere after add (also after the target), at most once.
                $pub = $false; $rest = @(); $twice = $false
                foreach ($x in @($A | Select-Object -Skip 1)) {
                    if ([string]$x -ceq '--public') { if ($pub) { $twice = $true }; $pub = $true } else { $rest += [string]$x }
                }
                if ($twice -or $rest.Count -ne 2) { break }
                Invoke-CmdAdd $rest[0] $rest[1] $pub; return 0
            }
            'public' { if ($A.Count -ne 3 -or ([string]$A[2] -cne 'on' -and [string]$A[2] -cne 'off')) { break }; Invoke-CmdPublic ([string]$A[1]) ([string]$A[2]); return 0 }
            'remove' { if ($A.Count -ne 2) { break }; Invoke-CmdRemove ([string]$A[1]); return 0 }
            'list' { if ($A.Count -ne 1) { break }; Invoke-CmdList; return 0 }
        }
        [Console]::Error.WriteLine($usage)
        return 2
    } catch {
        $m = $_.Exception.Message
        if ($m.StartsWith('RHS:')) { $m = $m.Substring(4) }
        [Console]::Error.WriteLine('remotehound-services: ' + $m)
        return 1
    } finally { Exit-Lock }
}

# Dot-sourced (the client tests): define everything, run nothing.
if ($MyInvocation.InvocationName -ne '.') { exit (Invoke-Main $args) }
'@

# -----------------------------------------------------------------------------
#  remotehound-tasks.ps1 - the device task runner (protocol section 12.9).
#  Written verbatim (system-wide installs only).
# -----------------------------------------------------------------------------
$tasksPs1 = @'
# RemoteHound task runner for Windows (written by the RemoteHound bootstrap;
# protocol section 12.9). Runs as SYSTEM, one task at a time.
#
# What this computer runs is decided HERE, by its level in tasks.conf, which
# only an Administrator on this computer can change:
#   off      nothing (the default)
#   catalog  the tasks built into this file: software.install (Chocolatey; the
#            Microsoft Store, as the signed-in user), software.update (choco upgrade all), system.restart,
#            logs.errors (reads the event logs, changes nothing) and security.posture (reads what
#            Microsoft Defender and the firewall report, changes nothing). The server
#            only names a task and sends parameters; every parameter is checked
#            against this file's own rules before anything runs.
#            At catalog it also takes client.signed: a new version of this
#            client, only if its manifest is signed with a key in update-keys
#            (protocol 12.14). It is checked, the files it replaces are kept in
#            previous\, and they are put back if the new version does not
#            connect within 10 minutes. "updates off" refuses them.
# Windows has no level custom: custom scripts and unsigned client updates are refused.
#
# Usage (from an Administrator PowerShell):
#   powershell -ExecutionPolicy Bypass -File remotehound-tasks.ps1 status | history
#   powershell -ExecutionPolicy Bypass -File remotehound-tasks.ps1 enable catalog | disable | pause | resume
#   powershell -ExecutionPolicy Bypass -File remotehound-tasks.ps1 updates on | off
# Used by tunnel.ps1 (as SYSTEM):
#   remotehound-tasks.ps1 run <run-id>   the server said "task <run-id>"
#   remotehound-tasks.ps1 flush          after every connect: re-send results,
#                                        recover interrupted runs, fetch queued ones
# Used by the enrollment script (as Administrator):
#   remotehound-tasks.ps1 _stop-update   no signed update may put files over the
#                                        ones it writes (holds runners for 10 min)
# Used by the update guard (a Scheduled Task, SYSTEM), from the copy in previous\:
#   previous\remotehound-tasks.ps1 _guard   finish or undo an update whose runner is gone
#
# Every run has a folder tasks\runs\<run-id>\ whose "state" is written before
# each step, so a crash, power loss or restart is noticed by the next flush:
# a run found "running" is reported "interrupted" and not run again, unless
# the task is idempotent. Results wait in tasks\outbox\ until the server
# confirms them. Events are logged to tasks\tasks.log.
$ErrorActionPreference = 'Stop'
$Dir = $PSScriptRoot
# The copy in previous\ is the update guard (protocol 12.14): it only runs
# "_guard", on the install folder above it.
if ((Split-Path -Leaf $Dir) -ieq 'previous') {
    if ($MyInvocation.InvocationName -eq '.' -or $args.Count -ne 1 -or [string]$args[0] -cne '_guard') { [Console]::Error.WriteLine('remotehound-tasks: this copy only runs _guard'); exit 2 }
    $Dir = Split-Path -Parent $Dir
}
$Self = Join-Path $Dir 'remotehound-tasks.ps1'
$Conf = Join-Path $Dir 'device.conf'
$TConf = Join-Path $Dir 'tasks.conf'
$Key = Join-Path $Dir 'id_ed25519'
$KnownHosts = Join-Path $Dir 'known_hosts'
$SshConfig = Join-Path $Dir 'ssh_config'
$T = Join-Path $Dir 'tasks'
$Runs = Join-Path $T 'runs'
$Inbox = Join-Path $T 'inbox'
$Outbox = Join-Path $T 'outbox'
$TLog = Join-Path $T 'tasks.log'
$LockRun = Join-Path $T 'lock.run'
$LockFile = Join-Path $T 'lock'
$MaxPart = 520000          # output kept on disk: two parts of about 512 KiB (at most 1 MiB)
$MaxSend = 262144          # output sent with a result: the last 256 KiB
$MaxPayload = 307200       # a task-fetch answer
$MaxRuns = 500             # run folders kept (oldest final ones are pruned first)
$RunRe = '^run_[a-z0-9]{6,40}\z'
$FinalRe = '^(done|failed|timed_out|refused|interrupted|expired|skipped)\z'
$IsWin = ($env:OS -eq 'Windows_NT')
$Utf8 = New-Object System.Text.UTF8Encoding $false
$SidSystem = 'S-1-5-18'; $SidAdmins = 'S-1-5-32-544'
$SidTrustedInstaller = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$ChocoInstallUrl = 'https://community.chocolatey.org/install.ps1'
# The signer of install.ps1 (its certificate's CN, checked 2026-11-30: DigiCert-issued,
# C=US, ST=Kansas, L=Topeka, O=Chocolatey Software, Inc, CN=Chocolatey Software, Inc).
$ChocoSigners = @('Chocolatey Software, Inc', 'Chocolatey Software, Inc.')
$script:LockStream = $null; $script:HaveLock = $false; $script:FetchFailed = $false
# Signed client updates (protocol 12.14).
$UKeys = Join-Path $Dir 'update-keys'
$Next = Join-Path $Dir 'next'
$Prev = Join-Path $Dir 'previous'
$ConnF = Join-Path $Dir '.connected'
$Hold = Join-Path $Dir '.installing'
$SuHead = 'remotehound-client-update-windows v1'
$SuMax = 1048576          # the unpacked script
$SuMaxGz = 196608         # the packed script, as sent
$SuWait = 600             # seconds the new version has to connect
$SuNameRe = '^[a-z][a-z-]{0,40}\.ps1\z'
$TunnelTask = 'RemoteHound Tunnel'
$GuardTask = 'RemoteHound Update Guard'    # at startup and every 15 minutes while an update is not settled
$GuardPs1 = Join-Path $Prev 'remotehound-tasks.ps1'   # a copy of the runner that started the update
$GuardF = Join-Path $Dir '.guard'          # the guard task is registered
$SuRetry = 5                               # seconds between tries to go back, and to take the lock

# ---- the Windows catalog (protocol 12.6, 12.8, 12.9) ------------------------------
# Bundles and the package allowlist of protocol 12.8 (the keys of ChocoMap:
# every bundle's IDs plus standalone ones). Each ID maps to its Chocolatey
# package ID; '' = not available on Windows (skipped, not failed).
$Bundles = [ordered]@{
    'admin-tools'   = @('chrome', 'putty', 'sysinternals', 'powershell', 'vscode', '7zip', 'notepadplusplus', 'winscp', 'wireshark', 'git')
    'network-tools' = @('mtr', 'traceroute', 'tcptraceroute', 'tracepath', 'arping', 'iperf3', 'speedtest', 'iftop', 'nload', 'bmon',
        'nethogs', 'iptraf-ng', 'vnstat', 'termshark', 'ngrep', 'tcpflow', 'socat', 'net-tools', 'conntrack', 'ethtool',
        'ipcalc', 'drill', 'lsof', 'httpie', 'swaks', 'nmap', 'tcpdump', 'dig', 'whois', 'netcat')
}
$ChocoMap = @{
    'chrome' = 'googlechrome'; 'putty' = 'putty'; 'sysinternals' = 'sysinternals'; 'powershell' = 'powershell-core'
    'vscode' = 'vscode'; '7zip' = '7zip'; 'notepadplusplus' = 'notepadplusplus'; 'winscp' = 'winscp'
    'wireshark' = 'wireshark'; 'git' = 'git'
    'mtr' = ''; 'traceroute' = ''; 'tcptraceroute' = ''; 'tracepath' = ''; 'arping' = ''; 'iperf3' = 'iperf3'
    'speedtest' = 'speedtest'; 'iftop' = ''; 'nload' = ''; 'bmon' = ''; 'nethogs' = ''; 'iptraf-ng' = ''; 'vnstat' = ''
    'termshark' = ''; 'ngrep' = ''; 'tcpflow' = ''; 'socat' = ''; 'net-tools' = ''; 'conntrack' = ''; 'ethtool' = ''
    'ipcalc' = ''; 'drill' = ''; 'lsof' = ''; 'httpie' = 'httpie'; 'swaks' = ''; 'nmap' = 'nmap'; 'tcpdump' = ''
    'dig' = 'bind-toolsonly'; 'whois' = 'whois'; 'netcat' = ''
    # Standalone (in no bundle). Chocolatey's WhatsApp package is deprecated and
    # was rejected (2023-07-27); it comes from the Microsoft Store ($StoreMap).
    'whatsapp' = ''
}
# IDs installed from the Microsoft Store for the person signed in (protocol
# 12.9): the Store ID and the package family Windows knows the app by (its last
# part is derived from the publisher's certificate).
$StoreMap = @{
    'whatsapp' = @{ Id = '9NKSQGP7F2NH'; Family = '5319275A.WhatsAppDesktop_cv1g1gvanyjgm' }
}
# A set: at most 64 IDs, each at most 31 characters (protocol 12.8).
$SetRe = '^[a-z0-9][a-z0-9-]{0,30}(,[a-z0-9][a-z0-9-]{0,30}){0,63}\z'
# Task -> parameters it accepts. Anything else is unknown here (refused).
# Task names match case-sensitively, as in the protocol: an ordinal table,
# not a hashtable literal (which ignores case).
$TaskParams = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)
$TaskParams['software.install'] = @('bundles', 'packages')
$TaskParams['software.update'] = @()
$TaskParams['system.restart'] = @('delay_minutes', 'force')
$TaskParams['logs.errors'] = @('hours')
$TaskParams['security.posture'] = @()
$TaskParams['security.scan'] = @('level', 'tools')
$TaskParams['client.signed'] = @()     # what is checked is the signature, not parameters (protocol 12.14)
$CustomTasks = @('script', 'client.update')

# ---- small helpers ------------------------------------------------------------------
function Clean([string]$Text, [int]$Max) {
    if ($null -eq $Text) { return '' }
    $t = $Text -replace '[\x00-\x1f\x7f]', ''
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max) }
    return $t
}
function Test-Value([string]$Pattern, $Value) { return ($Value -is [string]) -and ($Value -cmatch $Pattern) }
function Write-TLog([string]$Level, [string]$Message) {
    try {
        if (-not (Test-Path -LiteralPath $T)) { return }
        if ((Test-Path -LiteralPath $TLog) -and ((Get-Item -LiteralPath $TLog).Length -gt 1MB)) {
            Move-Item -LiteralPath $TLog -Destination "$TLog.1" -Force
        }
        $stamp = [DateTime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
        [IO.File]::AppendAllText($TLog, ('{0} {1} {2}' -f $stamp, $Level, $Message) + "`n", $Utf8)
    } catch { }
}
# Command output for the person at the console (never part of a return value).
function Say([string]$Line) { [Console]::Out.WriteLine($Line) }
function Stop-Runner([string]$Message) { throw (New-Object System.Exception ('RHT:' + $Message)) }
function Get-RhNow { return [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
function Write-Text([string]$Path, [string]$Text) { [IO.File]::WriteAllText($Path, $Text, $Utf8) }
function Read-Text([string]$Path) {
    try { if (Test-Path -LiteralPath $Path) { return ([IO.File]::ReadAllText($Path)).Trim() } } catch { }
    return ''
}
# Write a file by temp file + replace, so a crash leaves the old or the new one.
function Write-Atomic([string]$Path, [string]$Text) {
    $tmp = "$Path.tmp"
    [IO.File]::WriteAllText($tmp, $Text, $Utf8)
    # [NullString]::Value: a plain $null would reach .NET as '' (no backup file wanted).
    if ([IO.File]::Exists($Path)) { [IO.File]::Replace($tmp, $Path, [NullString]::Value) } else { [IO.File]::Move($tmp, $Path) }
}
function Set-RunState([string]$D, [string]$State) { Write-Atomic (Join-Path $D 'state') "$State`n" }
function Get-RunState([string]$D) { return Read-Text (Join-Path $D 'state') }
# name=value lines (never evaluated).
function Read-KV([string]$Path) {
    $kv = [ordered]@{}
    if (-not (Test-Path -LiteralPath $Path)) { return $kv }
    foreach ($line in [IO.File]::ReadAllLines($Path)) {
        $i = $line.IndexOf('=')
        if ($i -gt 0) { $kv[$line.Substring(0, $i)] = $line.Substring($i + 1) }
    }
    return $kv
}
# Windows command-line quoting for one argument (CommandLineToArgvW rules).
function Quote([string]$s) {
    if ($s -notmatch '[\s"]') { return $s }
    $s = $s -replace '(\\*)"', '$1$1\"'
    $s = $s -replace '(\\+)$', '$1$1'
    return '"' + $s + '"'
}
function Test-RhAdmin {
    if (-not $IsWin) { return $false }
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        if ($id.User.Value -eq $SidSystem) { return $true }
        return (New-Object System.Security.Principal.WindowsPrincipal $id).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}
# The last boot as unix seconds (Win32_OperatingSystem.LastBootUpTime). It is
# derived from the uptime and can move by a second between reads, so two
# values within 120 s are the same boot (Test-SameBoot).
function Get-BootId {
    try {
        $b = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime
        return [string]([DateTimeOffset]$b.ToUniversalTime()).ToUnixTimeSeconds()
    } catch { return '' }
}
function Test-SameBoot([string]$A, [string]$B) {
    if (-not (Test-Value '^[0-9]{1,12}\z' $A) -or -not (Test-Value '^[0-9]{1,12}\z' $B)) { return ($A -eq $B) }
    return ([Math]::Abs([long]$A - [long]$B) -le 120)
}
function Get-PsExe {
    $p = Join-Path $PSHOME 'powershell.exe'
    if (Test-Path -LiteralPath $p) { return $p }
    return Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
}
function Find-Ssh {
    $p = Join-Path $env:WINDIR 'System32\OpenSSH\ssh.exe'
    if (-not (Test-Path $p)) { $p = Join-Path $env:WINDIR 'Sysnative\OpenSSH\ssh.exe' }
    return $p
}

# ---- configuration --------------------------------------------------------------------
# device.conf: parsed, never run; the same rules as tunnel.ps1.
function Read-DeviceConf {
    $c = Read-KV $Conf
    if (-not (Test-Value '^dev_[a-z0-9]{6,40}\z' $c['RH_DEVICE_ID'])) { return $null }
    if (-not (Test-Value '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}\z' $c['RH_SSH_HOST'])) { return $null }
    if (-not (Test-Value '^[0-9]{1,5}\z' $c['RH_SSH_PORT'])) { return $null }
    if (-not (Test-Path -LiteralPath $Key) -or -not (Test-Path -LiteralPath $KnownHosts)) { return $null }
    return $c
}
# tasks.conf: RH_TASKS (off|catalog), RH_TASKS_PAUSED (0|1) and RH_UPDATES
# (on|off; missing is on, anything else off). Anything else is off: Windows
# has no level custom.
function Read-Level {
    $k = Read-KV $TConf
    $lvl = 'off'; $paused = $false; $upd = 'on'
    if ($k['RH_TASKS'] -ceq 'catalog') { $lvl = 'catalog' }
    if ($k['RH_TASKS_PAUSED'] -ceq '1') { $paused = $true }
    if ($k.Contains('RH_UPDATES') -and $k['RH_UPDATES'] -cne 'on') { $upd = 'off' }
    return @{ Level = $lvl; Paused = $paused; Updates = $upd }
}
function Write-Level([string]$Level, [bool]$Paused, [string]$Updates = 'on') {
    $p = '0'; if ($Paused) { $p = '1' }
    if ($Updates -cne 'on') { $Updates = 'off' }
    Write-Atomic $TConf ("RH_TASKS={0}`nRH_TASKS_PAUSED={1}`nRH_UPDATES={2}`n" -f $Level, $p, $Updates)
}

# ---- folders and the lock ------------------------------------------------------------------
# tasks\ gets a protected DACL (SYSTEM + Administrators, inherited by every run
# folder), like the install folder it is in.
function Initialize-TaskDirs {
    foreach ($d in @($T, $Runs, $Inbox, $Outbox)) {
        if (-not (Test-Path -LiteralPath $d)) { [void][IO.Directory]::CreateDirectory($d) }
    }
    Set-RhPrivateDir $T
}
# A protected DACL: SYSTEM + Administrators, inherited by everything in it.
function Set-RhPrivateDir([string]$Path) {
    if ($IsWin) {
        $sec = New-Object System.Security.AccessControl.DirectorySecurity
        $sec.SetAccessRuleProtection($true, $false)
        foreach ($sid in @($SidSystem, $SidAdmins)) {
            $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
                        (New-Object System.Security.Principal.SecurityIdentifier $sid), 'FullControl',
                        ([System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'), 'None', 'Allow')))
        }
        Set-Acl -LiteralPath $Path -AclObject $sec
    }
}
# One run at a time: tasks\lock held open with FileShare.None. It lives in the
# SYSTEM + Administrators folder, so no other account can hold or squat it (a
# named mutex could be: any user may create Global\ mutexes). Windows closes
# the handle when its holder dies, so a stale lock is taken over by exactly one
# runner, the next to open it. lock.run names the holder (for status); it is
# deleted on a clean exit, so finding it on taking the lock means a takeover.
function Enter-RunLock {
    if ($script:HaveLock) { return $true }
    try { $script:LockStream = [IO.File]::Open($LockFile, 'OpenOrCreate', 'ReadWrite', 'None') } catch { return $false }
    $script:HaveLock = $true
    if (Test-Path -LiteralPath $LockRun) { Write-TLog 'WARN' ("taking over the lock of a runner that stopped ({0})" -f (Clean (Read-Text $LockRun) 80)) }
    try { Write-Text $LockRun ("- {0}`n" -f $PID) } catch { }
    return $true
}
# .installing (from _stop-update): written less than 10 minutes ago, and not
# in an earlier boot. A boot that cannot be read on either side still holds.
function Test-RhHeld {
    try {
        if (-not (Test-Path -LiteralPath $Hold)) { return $false }
        if (([DateTime]::UtcNow - (Get-Item -LiteralPath $Hold -Force).LastWriteTimeUtc).TotalMinutes -ge 10) { return $false }
        $hb = Read-Text $Hold; $cb = Get-BootId
        if (-not (Test-Value '^[0-9]{1,12}\z' $hb) -or -not (Test-Value '^[0-9]{1,12}\z' $cb)) { return $true }
        return (Test-SameBoot $hb $cb)
    } catch { return $true }
}
function Exit-RunLock {
    if ($script:HaveLock) {
        Remove-Item -LiteralPath $LockRun -Force -ErrorAction SilentlyContinue
        try { $script:LockStream.Close() } catch { }
        $script:LockStream = $null
        $script:HaveLock = $false
    }
}

# ---- the task login (protocol 12.4): its own connection, never the tunnel ----------------
# Reads a process's stdout and stderr as they arrive, one buffer at a time,
# handing each chunk to $Sink (stream 0 = stdout, 1 = stderr). $Tick runs
# while nothing arrives. Returns 'eof', or 'held' when the process has
# exited but something it started still holds the pipes after 3 s.
function Invoke-Pump($Proc, [scriptblock]$Sink, [scriptblock]$Tick) {
    $readers = @($Proc.StandardOutput, $Proc.StandardError)
    $bufs = @((New-Object char[] 8192), (New-Object char[] 8192))
    $pending = @($null, $null); $open = @($true, $true)
    $exitedAt = $null
    while ($open[0] -or $open[1]) {
        $progress = $false
        for ($i = 0; $i -lt 2; $i++) {
            if (-not $open[$i]) { continue }
            if ($null -eq $pending[$i]) { $pending[$i] = $readers[$i].ReadAsync($bufs[$i], 0, 8192) }
            if ($pending[$i].IsCompleted) {
                $n = 0
                try { $n = $pending[$i].Result } catch { $n = 0 }
                $pending[$i] = $null
                if ($n -le 0) { $open[$i] = $false }
                else { & $Sink $i ([string]::new($bufs[$i], 0, $n)); $progress = $true }
            }
        }
        if (-not $progress) {
            if ($Tick) { & $Tick }
            if ($Proc.HasExited) {
                if ($null -eq $exitedAt) { $exitedAt = [DateTime]::UtcNow }
                elseif (([DateTime]::UtcNow - $exitedAt).TotalSeconds -gt 3) { return 'held' }
            }
            Start-Sleep -Milliseconds 50
        }
    }
    return 'eof'
}

# A process with stdin, stdout and stderr redirected (UTF-8), no window.
function New-RedirectedProcess([string]$File, [string]$Arguments, [string]$WorkDir) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $File
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = $Utf8; $psi.StandardErrorEncoding = $Utf8
    $psi.CreateNoWindow = $true
    $psi.WorkingDirectory = $WorkDir
    return [System.Diagnostics.Process]::Start($psi)
}

# ssh <device>+task@<host> <command...>, the options of protocol section 4 (no
# -R). $Stdin (bytes) goes to the server, then EOF. At most $MaxOut characters
# of answer are read: more kills ssh and sets TooBig.
function Invoke-TaskSsh([string[]]$Command, [byte[]]$Stdin, [int]$MaxOut, $C) {
    $known = $KnownHosts.Replace('\', '/')
    $a = @('-T', '-F', (Quote $SshConfig), '-i', (Quote $Key),
        '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
        '-o', (Quote ('UserKnownHostsFile="' + $known + '"')),
        '-o', 'ConnectTimeout=15', '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=3', '-o', 'LogLevel=ERROR',
        '-p', $C['RH_SSH_PORT'], ('{0}+task@{1}' -f $C['RH_DEVICE_ID'], $C['RH_SSH_HOST'])) + $Command
    $p = New-RedirectedProcess (Find-Ssh) ($a -join ' ') $Dir
    $st = @{ Out = New-Object System.Text.StringBuilder; Err = New-Object System.Text.StringBuilder; TooBig = $false }
    try {
        if ($Stdin -and $Stdin.Length -gt 0) { $p.StandardInput.BaseStream.Write($Stdin, 0, $Stdin.Length) }
        $p.StandardInput.Close()
    } catch { }
    [void](Invoke-Pump $p {
            param($s, $chunk)
            if ($s -eq 0) {
                if ($st.Out.Length + $chunk.Length -gt $MaxOut) {
                    $st.TooBig = $true
                    try { $p.Kill() } catch { }
                } else { [void]$st.Out.Append($chunk) }
            } elseif ($st.Err.Length -lt 4096) { [void]$st.Err.Append($chunk) }
        } $null)
    $p.WaitForExit()
    return @{ Rc = $p.ExitCode; Out = $st.Out.ToString(); Err = $st.Err.ToString(); TooBig = $st.TooBig }
}

# ---- parameters (protocol 12.8, 12.9): this file's rules are the authority -----------------
# $Params: name -> string from the payload. Returns @{ Err = ''|why; Ok = checked values }.
function Test-TaskParams([string]$Task, $Params) {
    $ok = [ordered]@{}
    $allowed = $TaskParams[$Task]
    foreach ($n in @($Params.Keys)) {
        if (-not (Test-Value '^[a-z_]{1,32}\z' $n)) { return @{ Err = 'a parameter name is not valid'; Ok = $ok } }
        if ($allowed -cnotcontains $n) { return @{ Err = ("unknown parameter '{0}' for {1}" -f $n, $Task); Ok = $ok } }
        if ($Params[$n] -isnot [string]) { return @{ Err = ("parameter '{0}' is not a string" -f $n); Ok = $ok } }
    }
    switch -CaseSensitive ($Task) {
        'software.install' {
            foreach ($n in @('bundles', 'packages')) {
                $v = [string]$Params[$n]
                if ($v -eq '') { continue }
                if (-not (Test-Value $SetRe $v)) { return @{ Err = ("parameter '{0}' must be a comma-separated list of IDs" -f $n); Ok = $ok } }
                $seen = @{}
                foreach ($e in ($v -split ',')) {
                    if ($seen.ContainsKey($e)) { return @{ Err = ("parameter '{0}' names {1} twice" -f $n, $e); Ok = $ok } }
                    $seen[$e] = 1
                    if ($n -eq 'bundles' -and -not $Bundles.Contains($e)) { return @{ Err = ("unknown bundle '{0}'" -f $e); Ok = $ok } }
                    if ($n -eq 'packages' -and -not $ChocoMap.ContainsKey($e)) { return @{ Err = ("unknown package '{0}' (this client does not have it)" -f $e); Ok = $ok } }
                }
                $ok[$n] = $v
            }
            if ($ok.Count -eq 0) { return @{ Err = 'give at least one of bundles, packages'; Ok = $ok } }
        }
        'system.restart' {
            $dm = '1'; if ($Params.Contains('delay_minutes')) { $dm = [string]$Params['delay_minutes'] }
            if (-not (Test-Value '^[0-9]{1,6}\z' $dm) -or [int]$dm -lt 1 -or [int]$dm -gt 60) { return @{ Err = "parameter 'delay_minutes' must be a whole number from 1 to 60"; Ok = $ok } }
            $ok['delay_minutes'] = [string][int]$dm
            $f = 'false'; if ($Params.Contains('force')) { $f = [string]$Params['force'] }
            if ($f -cne 'true' -and $f -cne 'false') { return @{ Err = "parameter 'force' must be one of: true false"; Ok = $ok } }
            $ok['force'] = $f
        }
        'logs.errors' {
            $hv = '24'; if ($Params.Contains('hours')) { $hv = [string]$Params['hours'] }
            if (-not (Test-Value '^[0-9]{1,6}\z' $hv) -or [int]$hv -lt 1 -or [int]$hv -gt 168) { return @{ Err = "parameter 'hours' must be a whole number from 1 to 168"; Ok = $ok } }
            $ok['hours'] = [string][int]$hv
        }
        'security.scan' {
            $lv = '1'; if ($Params.Contains('level')) { $lv = [string]$Params['level'] }
            if (@('1', '2', '3') -cnotcontains $lv) { return @{ Err = "parameter 'level' must be one of: 1 2 3"; Ok = $ok } }
            $ok['level'] = $lv
            $v = [string]$Params['tools']
            if ($v -ne '') {
                if (-not (Test-Value $SetRe $v)) { return @{ Err = "parameter 'tools' must be a comma-separated list of IDs"; Ok = $ok } }
                $seen = @{}
                foreach ($e in ($v -split ',')) {
                    if ($seen.ContainsKey($e)) { return @{ Err = ("parameter 'tools' names {0} twice" -f $e); Ok = $ok } }
                    $seen[$e] = 1
                    if ($ScToolIds -cnotcontains $e) { return @{ Err = ("unknown tool '{0}' (this client does not have it)" -f $e); Ok = $ok } }
                }
                $ok['tools'] = $v
            }
        }
    }
    return @{ Err = ''; Ok = $ok }
}
# The packages a software.install run asks for, in order, without repeats.
function Get-InstallSet($Ok) {
    $ids = New-Object System.Collections.ArrayList
    if ($Ok['bundles']) { foreach ($b in ($Ok['bundles'] -split ',')) { foreach ($i in $Bundles[$b]) { if (-not $ids.Contains($i)) { [void]$ids.Add($i) } } } }
    if ($Ok['packages']) { foreach ($i in ($Ok['packages'] -split ',')) { if (-not $ids.Contains($i)) { [void]$ids.Add($i) } } }
    return , $ids.ToArray()
}
function Test-Idempotent([string]$Task) { return ($Task -ceq 'software.install' -or $Task -ceq 'software.update' -or $Task -ceq 'logs.errors' -or $Task -ceq 'security.posture' -or $Task -ceq 'security.scan') }
function Get-Ceiling([string]$Task, $Ok = @{}) {
    if ($Task -ceq 'security.scan') { return $ScLimit[[string]$Ok['level']] }
    if ($Task -ceq 'software.install') { return 3600 }
    if ($Task -ceq 'client.signed') { return ($SuWait * 2 + 600) }
    return 1800
}
function Get-StartState([string]$Task) { if ($Task -ceq 'system.restart') { return 'reboot_pending' } return 'running' }

# ---- results -------------------------------------------------------------------------------
function Add-Output([string]$D, [string]$Line) { [IO.File]::AppendAllText((Join-Path $D 'output.log'), $Line + "`n", $Utf8) }
# Complete-Run: final state, then queue the result.
function Complete-Run([string]$D, [string]$Id, [string]$Status, [string]$Exit, [string]$Message) {
    Complete-ScOutput $D $Id $Status
    if ($Message) { Add-Output $D $Message }
    Write-Text (Join-Path $D 'exit') "$Exit`n"
    Write-Text (Join-Path $D 'finished') ("{0}`n" -f (Get-RhNow))
    Set-RunState $D $Status
    Write-Atomic (Join-Path $Outbox $Id) "$Status $Exit`n"
    Write-TLog 'INFO' ("run {0}: {1} (exit {2})" -f $Id, $Status, $Exit)
}
# A security scan that was stopped before it printed its report: the draft it kept (Save-ScDraft) is sent
# instead. Never two reports: the server refuses those. Only a scan has a draft.
function Complete-ScOutput([string]$D, [string]$Id, [string]$Status) {
    $f = Join-Path $D $ScDraftN; if (-not (Test-Path -LiteralPath $f)) { return }
    try {
        $log = Join-Path $D 'output.log'; $pre = "RH-SCAN-V1 $Id "
        $all = @([IO.File]::ReadAllText($log).TrimEnd("`n").Split("`n")); $h = -1; $whole = $false
        for ($i = 0; $i -lt $all.Count; $i++) {
            if ($all[$i].StartsWith($pre + '{"t":"head"', [StringComparison]::Ordinal)) { $h = $i; $whole = $false }
            elseif ($h -ge 0 -and $all[$i].StartsWith($pre + '{"t":"end"', [StringComparison]::Ordinal) -and $all[$i].TrimEnd().EndsWith('}')) { $whole = $true }
        }
        $keep = New-Object System.Collections.ArrayList
        for ($i = 0; $i -lt $all.Count; $i++) { if (-not $all[$i].StartsWith($pre, [StringComparison]::Ordinal) -or ($whole -and $i -ge $h)) { [void]$keep.Add($all[$i]) } }
        if (-not $whole -and $Status -cne 'refused') {
            foreach ($l in [IO.File]::ReadAllLines($f)) { if ($l.StartsWith($pre, [StringComparison]::Ordinal)) { [void]$keep.Add($l) } }
        }
        if (-not $whole -or $keep.Count -ne $all.Count) { Write-Atomic $log (($keep.ToArray() -join "`n") + "`n") }
    } catch { Write-TLog 'WARN' ('run {0}: the report kept so far could not be added: {1}' -f $Id, (Clean $_.Exception.Message 200)) }
    Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
}
# The captured parts become output.log (after any earlier lines).
function Join-Output([string]$D) {
    $o1 = Join-Path $D 'out.1'; $o0 = Join-Path $D 'out.0'
    if ((Test-Path -LiteralPath $o1) -or (Test-Path -LiteralPath $o0)) {
        $fs = [IO.File]::Open((Join-Path $D 'output.log'), 'Append', 'Write')
        try {
            foreach ($f in @($o1, $o0)) {
                if (Test-Path -LiteralPath $f) { $b = [IO.File]::ReadAllBytes($f); $fs.Write($b, 0, $b.Length) }
            }
        } finally { $fs.Close() }
        Remove-Item -LiteralPath $o1, $o0 -Force -ErrorAction SilentlyContinue
    }
}
# The last $Max bytes of a file.
function Get-Tail([string]$Path, [int]$Max) {
    if (-not (Test-Path -LiteralPath $Path)) { return [byte[]]@() }
    $fs = [IO.File]::OpenRead($Path)
    try {
        $n = [int][Math]::Min($fs.Length, [long]$Max)
        [void]$fs.Seek(-$n, 'End')
        $b = New-Object byte[] $n
        $r = 0; while ($r -lt $n) { $k = $fs.Read($b, $r, $n - $r); if ($k -le 0) { break }; $r += $k }
        return , $b
    } finally { $fs.Close() }
}
function Send-Outbox($C) {
    foreach ($f in @(Get-ChildItem -LiteralPath $Outbox -File -ErrorAction SilentlyContinue)) {
        $id = $f.Name
        if ($id.EndsWith('.tmp')) { continue }
        if (-not (Test-Value $RunRe $id)) { Remove-Item -LiteralPath $f.FullName -Force; continue }
        $parts = (Read-Text $f.FullName) -split ' '
        if ($parts.Count -ne 2 -or -not (Test-Value $FinalRe $parts[0]) -or -not (Test-Value '^-?[0-9]{1,3}\z' $parts[1])) {
            Write-TLog 'WARN' "run ${id}: queued result unreadable; dropped"; Remove-Item -LiteralPath $f.FullName -Force; continue
        }
        $out = Get-Tail (Join-Path (Join-Path $Runs $id) 'output.log') $MaxSend
        $r = Invoke-TaskSsh @('task-result', 'v1', $id, $parts[0], $parts[1]) $out 64 $C
        if ($r.Out.Trim() -eq 'ok') {
            Remove-Item -LiteralPath $f.FullName -Force; Write-TLog 'INFO' ("run {0}: result {1} delivered" -f $id, $parts[0])
        } elseif ($r.Err -match 'not-found') {
            Remove-Item -LiteralPath $f.FullName -Force; Write-TLog 'WARN' "run ${id}: the server does not expect this result any more; dropped"
        } else {
            Write-TLog 'WARN' ("run {0}: result not delivered (ssh rc={1}); kept for the next connect" -f $id, $r.Rc)
            if ($r.Rc -eq 255) { break }     # no connection: try them all later
        }
    }
}

# Consent is read again right before anything runs. Level off, paused, or a
# task that needs level custom -> the run is finished as refused, $false.
function Test-Consent([string]$D, [string]$Id, [string]$Task) {
    $l = Read-Level
    if ($l.Level -eq 'off') {
        Complete-Run $D $Id 'refused' '-1' 'refused: device tasks are off on this computer (level off). An Administrator at the computer can turn them on: remotehound-tasks.ps1 enable catalog'
        return $false
    }
    if ($l.Paused) {
        Complete-Run $D $Id 'refused' '-1' 'refused: device tasks are paused on this computer (as Administrator: remotehound-tasks.ps1 resume)'
        return $false
    }
    if ($CustomTasks -ccontains $Task) {
        Complete-Run $D $Id 'refused' '-1' ("refused: {0} needs task level custom; this computer is at level {1} (Windows runs catalog tasks only)" -f $Task, $l.Level)
        return $false
    }
    if ($Task -ceq 'client.signed' -and $l.Updates -cne 'on') {
        Complete-Run $D $Id 'refused' '-1' 'refused: client updates are turned off on this computer (as Administrator: remotehound-tasks.ps1 updates on)'
        return $false
    }
    return $true
}

# ---- pre-checks (reported as "skipped: <reason>") -------------------------------------------
# The accounts with a desktop open (console or Remote Desktop): explorer.exe owners.
function Get-SignedInUsers {
    $users = @()
    try {
        foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -ErrorAction Stop)) {
            $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction SilentlyContinue
            if ($o -and $o.User) { $u = Clean ([string]$o.User -replace '[^A-Za-z0-9._ -]', '') 32; if ($u -and $users -notcontains $u) { $users += $u } }
        }
    } catch { }
    return , $users
}
# Store apps install for one person: the one whose desktop is open (console or
# Remote Desktop). With several, the one at the console; otherwise nobody is
# picked. @{ Sid; Why }: Sid is '' when there is no one to install for.
function Get-RhDesktopSids {
    $sids = @()
    foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -ErrorAction Stop)) {
        $o = Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid -ErrorAction SilentlyContinue
        # Local, domain (S-1-5-21-...) and Entra ID (S-1-12-1-...) people only, never a service account.
        if ($o -and (Test-Value '^S-1-(5-21|12-1)(-[0-9]{1,10}){4}\z' ([string]$o.Sid)) -and $sids -notcontains [string]$o.Sid) { $sids += [string]$o.Sid }
    }
    return , $sids
}
function Get-RhConsoleSid {
    try {
        $n = [string](Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).UserName
        if ($n) { return (New-Object System.Security.Principal.NTAccount $n).Translate([System.Security.Principal.SecurityIdentifier]).Value }
    } catch { }
    return ''
}
function Get-RhStoreUser {
    try { $sids = Get-RhDesktopSids } catch { return @{ Sid = ''; Why = 'the signed-in user could not be found' } }
    if ($sids.Count -eq 0) { return @{ Sid = ''; Why = 'nobody is signed in' } }
    if ($sids.Count -eq 1) { return @{ Sid = $sids[0]; Why = '' } }
    $c = Get-RhConsoleSid
    if ($c -and $sids -contains $c) { return @{ Sid = $c; Why = '' } }
    return @{ Sid = ''; Why = 'several people are signed in' }
}
function Get-Precheck([string]$Task, $Ok) {
    if ($Task -ceq 'software.install') {
        # Only Store apps asked for and no one to install them for: nothing to do now.
        $ids = Get-InstallSet $Ok
        if ($ids.Count -gt 0 -and @($ids | Where-Object { -not $StoreMap.ContainsKey($_) }).Count -eq 0) {
            $w = (Get-RhStoreUser).Why
            if ($w) { return ('{0}: {1} installs from the Microsoft Store for the person signed in' -f $w, ($ids -join ', ')) }
        }
    }
    if ($Task -ceq 'system.restart' -and $Ok['force'] -cne 'true') {
        $u = Get-SignedInUsers
        if ($u.Count -gt 0) { return ("someone is signed in ({0}); force=true restarts anyway" -f ($u -join ', ')) }
    }
    return ''
}

# ---- running a task: its own process, timeout, capped output ----------------------------------
# Stops a process and everything it started: taskkill /T, then every
# descendant still found by parent process ID.
function Stop-RhTree([int]$Root) {
    if ($IsWin) {
        $kids = @{}
        try { foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction Stop)) { $kids[[int]$p.ProcessId] = [int]$p.ParentProcessId } } catch { }
        $all = New-Object System.Collections.ArrayList; [void]$all.Add($Root)
        for ($i = 0; $i -lt $all.Count; $i++) {
            foreach ($k in @($kids.Keys)) { if ($kids[$k] -eq $all[$i] -and $k -ne $all[$i] -and -not $all.Contains($k)) { [void]$all.Add($k) } }
        }
        try { [void](& (Join-Path $env:WINDIR 'System32\taskkill.exe') /PID $Root /T /F 2>&1) } catch { }
        foreach ($k in $all) { Stop-Process -Id $k -Force -ErrorAction SilentlyContinue }
    } else {
        foreach ($k in @(& pgrep -P $Root 2>$null)) { if ($k -match '^[0-9]+$') { Stop-RhTree ([int]$k) } }
        Stop-Process -Id $Root -Force -ErrorAction SilentlyContinue
    }
}
# "pid starttime-ticks": a PID is reused on Windows, the pair is not.
function Get-ProcStamp($P) { try { return '{0} {1}' -f $P.Id, $P.StartTime.ToUniversalTime().Ticks } catch { return '{0} 0' -f $P.Id } }
function Test-ProcAlive([string]$Stamp) {
    $parts = $Stamp -split ' '
    if ($parts.Count -ne 2 -or $parts[0] -notmatch '^[0-9]{1,10}$') { return $false }
    $p = Get-Process -Id ([int]$parts[0]) -ErrorAction SilentlyContinue
    if (-not $p) { return $false }
    return ((Get-ProcStamp $p) -eq $Stamp)
}
# The task runs as "remotehound-tasks.ps1 _exec <run-id>", stdin closed.
function Start-TaskProcess([string]$Id) {
    $p = New-RedirectedProcess (Get-PsExe) ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File {0} _exec {1}' -f (Quote $Self), $Id) (Join-Path (Join-Path $Runs $Id) 'work')
    try { $p.StandardInput.Close() } catch { }
    return $p
}
function Invoke-RunTask([string]$D, [string]$Id, [string]$State) {
    Write-Text (Join-Path $D 'started') ("{0}`n" -f (Get-RhNow))
    Set-RunState $D $State
    foreach ($f in 'timedout', 'restarting', 'refused') { Remove-Item -LiteralPath (Join-Path $D $f) -Force -ErrorAction SilentlyContinue }
    $to = Read-Text (Join-Path $D 'timeout'); if (-not (Test-Value '^[0-9]{1,6}\z' $to)) { $to = '1800' }
    $to = [int]$to
    $p = Start-TaskProcess $Id
    Write-Text (Join-Path $D 'pid') ((Get-ProcStamp $p) + "`n")
    Write-TLog 'INFO' ("run {0}: started (pid {1}, timeout {2}s)" -f $Id, $p.Id, $to)
    # Output: at most two parts of $MaxPart bytes on disk, so the end is kept.
    $cap = @{ Part = (Join-Path $D 'out.0'); Old = (Join-Path $D 'out.1'); N = 0; TimedOut = $false; Start = [DateTime]::UtcNow }
    $sink = {
        param($s, $chunk)
        $b = $Utf8.GetBytes($chunk)
        $fs = [IO.File]::Open($cap.Part, 'Append', 'Write')
        try { $fs.Write($b, 0, $b.Length) } finally { $fs.Close() }
        $cap.N += $b.Length
        if ($cap.N -ge $MaxPart) { Move-Item -LiteralPath $cap.Part -Destination $cap.Old -Force; $cap.N = 0 }
    }
    $tick = {
        if (-not $cap.TimedOut -and ([DateTime]::UtcNow - $cap.Start).TotalSeconds -ge $to) {
            $cap.TimedOut = $true
            Write-Text (Join-Path $D 'timedout') ''
            Stop-RhTree $p.Id
        }
    }
    $how = Invoke-Pump $p $sink $tick
    if (-not $p.HasExited) { [void]$p.WaitForExit(5000) }
    if ($cap.TimedOut -or $how -eq 'held') { Stop-RhTree $p.Id }
    if ($cap.TimedOut) { Clear-StoreTasks }
    $rc = 255; try { $rc = $p.ExitCode } catch { }
    if ($rc -lt 0 -or $rc -gt 255) { $rc = 255 }
    Join-Output $D
    if ($cap.TimedOut) {
        Complete-Run $D $Id 'timed_out' ([string]$rc) ("timed out after {0}s: the task's processes were stopped" -f $to)
    } elseif ($rc -eq 0 -and (Test-Path -LiteralPath (Join-Path $D 'restarting'))) {
        Write-Text (Join-Path $D 'exit') "0`n"; Set-RunState $D 'reboot_pending'
        Write-TLog 'INFO' "run ${Id}: the computer restarts; the result is sent after the restart"
    } elseif ($rc -eq 0) { Complete-Run $D $Id 'done' '0' '' }
    elseif (Test-Path -LiteralPath (Join-Path $D 'refused')) { Complete-Run $D $Id 'refused' '-1' '' }   # client.signed: a check failed, nothing changed
    else { Complete-Run $D $Id 'failed' ([string]$rc) '' }
}

# ---- one run: checks in the order of protocol 12.5 ---------------------------------------------
function Invoke-ProcessRun([string]$Id, $C) {
    $D = Join-Path $Runs $Id
    Remove-Item -LiteralPath (Join-Path $Inbox $Id) -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $D) { return }
    [void][IO.Directory]::CreateDirectory((Join-Path $D 'work'))
    Write-Text (Join-Path $D 'output.log') ''
    Set-RunState $D 'received'
    Write-Text (Join-Path $D 'boot') ((Get-BootId) + "`n")
    try { Write-Text $LockRun ("{0} {1}`n" -f $Id, $PID) } catch { }
    if (-not (Test-Consent $D $Id '')) { return }      # off or paused: refused without fetching
    # The answer is held in memory only; a blanked copy is written below.
    $r = Invoke-TaskSsh @('task-fetch', 'v1', $Id) $null $MaxPayload $C
    if ($r.TooBig) { Complete-Run $D $Id 'refused' '-1' 'refused: the task payload is too large'; return }
    if ($r.Rc -ne 0) {
        if ($r.Err -match 'not-found') {
            Write-TLog 'WARN' "run ${Id}: the server has no such run for this device; dropped"
            Set-RunState $D 'dropped'
        } else {
            Write-TLog 'WARN' ("run {0}: fetch failed (ssh rc={1}: {2}); retried at the next connect" -f $Id, $r.Rc, (Clean (($r.Err -split "`n")[0]) 200))
            Remove-Item -LiteralPath $D -Recurse -Force
            Write-Text (Join-Path $Inbox $Id) ''
            $script:FetchFailed = $true
        }
        return
    }
    $p = $null
    # A signed client version (protocol 12.14): its manifest, signature and
    # packed script, taken from the text here (each exactly once, base64 only,
    # bounded) and written to the run folder only once the task is known to be
    # client.signed. Nothing in them is trusted until the signature is checked.
    $su = @{}
    foreach ($f in @(@('manifest_b64', 10924), @('signature_rsa_b64', 10924), @('script_b64', 262144))) {
        $ms = [regex]::Matches([string]$r.Out, ('"{0}"\s*:\s*"([^"]*)"' -f $f[0]))
        if ($ms.Count -eq 1 -and $ms[0].Groups[1].Value.Length -le $f[1] -and $ms[0].Groups[1].Value -cmatch '^[A-Za-z0-9+/]+={0,2}\z') { $su[$f[0]] = $ms[0].Groups[1].Value }
    }
    # Blank the password and scripts in the text first: module logging records what a
    # cmdlet is given (event 4103), and ConvertFrom-Json is a cmdlet. Base64 has no quotes.
    $raw = [regex]::Replace([string]$r.Out, '"(secret_b64|script_b64|manifest_b64|signature_rsa_b64|signature_ssh_b64)"\s*:\s*"[^"]*"', '"$1":""')
    $r = $null
    try { $p = $raw | ConvertFrom-Json } catch { $p = $null }
    $raw = $null
    if ($null -eq $p -or $p -isnot [System.Management.Automation.PSCustomObject]) {
        Complete-Run $D $Id 'refused' '-1' 'refused: the server sent a payload that is not valid JSON'; return
    }
    # Windows has no task that takes a password: blank it and the rest anyway.
    foreach ($n in 'secret_b64', 'script_b64', 'manifest_b64', 'signature_rsa_b64', 'signature_ssh_b64') { if ($p.PSObject.Properties[$n]) { $p.$n = '' } }
    Write-Text (Join-Path $D 'payload.json') (ConvertTo-Json -InputObject $p -Depth 4 -Compress)
    if (-not ($p.run_id -is [string]) -or $p.run_id -cne $Id) {
        Write-TLog 'WARN' "run ${Id}: the payload names another run; dropped"; Set-RunState $D 'dropped'; return
    }
    $task = [string]$p.task
    if (-not $TaskParams.ContainsKey($task) -and $CustomTasks -cnotcontains $task) {
        Complete-Run $D $Id 'refused' '-1' ("refused: unknown task '{0}' (this client does not have it on Windows)" -f (Clean $task 40)); return
    }
    Write-TLog 'INFO' "run ${Id}: task $task"
    if (-not (Test-Consent $D $Id $task)) { return }
    $params = [ordered]@{}
    if ($null -ne $p.params) {
        if ($p.params -isnot [System.Management.Automation.PSCustomObject]) { Complete-Run $D $Id 'refused' '-1' 'refused: params is not an object'; return }
        foreach ($prop in $p.params.PSObject.Properties) { $params[$prop.Name] = $prop.Value }
    }
    $chk = Test-TaskParams $task $params
    if ($chk.Err) { Complete-Run $D $Id 'refused' '-1' ('refused: ' + $chk.Err); return }
    Write-Text (Join-Path $D 'params.ok') ((@($chk.Ok.Keys | ForEach-Object { '{0}={1}' -f $_, $chk.Ok[$_] }) -join "`n") + "`n")
    $dl = [string]$p.deadline_unix
    if (-not (Test-Value '^[0-9]{1,12}\z' $dl)) { Complete-Run $D $Id 'refused' '-1' 'refused: the payload has no valid deadline'; return }
    if ((Get-RhNow) -gt [long]$dl) {
        Complete-Run $D $Id 'expired' '-1' 'expired: the deadline passed before this computer got the task, so it did not run'; return
    }
    $to = [string]$p.timeout_seconds
    if (-not (Test-Value '^[0-9]{1,6}\z' $to) -or [int]$to -le 0) { $to = '1800' }
    $ceil = Get-Ceiling $task $chk.Ok
    if ([int]$to -gt $ceil -or $task -ceq 'client.signed') { $to = [string]$ceil }    # an update is never cut off halfway
    Write-Text (Join-Path $D 'timeout') "$to`n"
    if ($task -ceq 'client.signed') {
        if ($su.Count -ne 3) { Complete-Run $D $Id 'refused' '-1' 'refused: the update is incomplete (it needs manifest_b64, signature_rsa_b64 and script_b64). Nothing was changed.'; return }
        try {
            [IO.File]::WriteAllBytes((Join-Path $D 'manifest'), [Convert]::FromBase64String($su['manifest_b64']))
            [IO.File]::WriteAllBytes((Join-Path $D 'manifest.rsa'), [Convert]::FromBase64String($su['signature_rsa_b64']))
            $gz = [Convert]::FromBase64String($su['script_b64'])
            if ($gz.Length -gt $SuMaxGz) { throw 'too large' }
            [IO.File]::WriteAllBytes((Join-Path $D 'script.gz'), $gz)
        } catch { Complete-Run $D $Id 'refused' '-1' 'refused: the update is not valid base64 or too large. Nothing was changed.'; return }
    }
    $su = $null
    $why = Get-Precheck $task $chk.Ok
    if ($why) { Complete-Run $D $Id 'skipped' '-1' ('skipped: ' + $why); return }
    if (-not (Test-Consent $D $Id $task)) { return }   # again, right before it runs
    Invoke-RunTask $D $Id (Get-StartState $task)
}

function Invoke-Drain($C) {
    $script:FetchFailed = $false
    while (-not $script:FetchFailed) {
        $next = @(Get-ChildItem -LiteralPath $Inbox -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTimeUtc | Select-Object -First 1)
        if ($next.Count -eq 0) { break }
        $id = $next[0].Name
        if (Test-Value $RunRe $id) { Invoke-ProcessRun $id $C; Send-Outbox $C }
        else { Remove-Item -LiteralPath $next[0].FullName -Force }
    }
}

# flush: runs left behind by a crash, power loss or restart (protocol 12.5).
function Invoke-Recover {
    $cur = Get-BootId
    foreach ($dd in @(Get-ChildItem -LiteralPath $Runs -Directory -ErrorAction SilentlyContinue)) {
        $id = $dd.Name; $D = $dd.FullName
        if (-not (Test-Value $RunRe $id)) { continue }
        $st = Get-RunState $D
        $old = Read-Text (Join-Path $D 'boot')
        if ($st -eq 'received') {
            Complete-Run $D $id 'interrupted' '-1' 'interrupted before the task started (the runner stopped); not run'
            continue
        }
        if ($st -ne 'running' -and $st -ne 'reboot_pending') { continue }
        $same = Test-SameBoot $cur $old
        if ($same -and (Test-ProcAlive (Read-Text (Join-Path $D 'pid')))) { continue }
        Clear-StoreTasks
        Join-Output $D
        $ex = Read-Text (Join-Path $D 'exit'); if (-not (Test-Value '^-?[0-9]{1,3}\z' $ex)) { $ex = '-1' }
        $restarting = Test-Path -LiteralPath (Join-Path $D 'restarting')
        if ($st -eq 'reboot_pending' -and -not $same) {
            if (-not $restarting) { $ex = '0' }
            Complete-Run $D $id 'done' $ex 'the computer restarted as the task allowed; finished after the restart'
            continue
        }
        if ($st -eq 'reboot_pending' -and $restarting) { continue }   # restart still to come
        $task = ''; $dl = ''
        try { $pj = [IO.File]::ReadAllText((Join-Path $D 'payload.json')) | ConvertFrom-Json; $task = [string]$pj.task; $dl = [string]$pj.deadline_unix } catch { }
        if ((Test-Idempotent $task) -and (Test-Value '^[0-9]{1,12}\z' $dl) -and ((Get-RhNow) -le [long]$dl)) {
            if (-not (Test-Consent $D $id $task)) { continue }   # the level may have been lowered meanwhile
            Add-Output $D "--- interrupted; $task is idempotent, so it runs again ---"
            Write-TLog 'INFO' "run ${id}: interrupted; running the idempotent task $task again"
            Invoke-RunTask $D $id (Get-StartState $task)
        } else {
            Complete-Run $D $id 'interrupted' $ex 'interrupted: the runner stopped while the task ran (crash, power loss or restart); not run again'
        }
    }
}
# Final and its result delivered (or never to be sent).
function Test-FinalRun([string]$D) {
    $st = Get-RunState $D
    if (-not (Test-Value $FinalRe $st) -and $st -ne 'dropped') { return $false }
    return -not (Test-Path -LiteralPath (Join-Path $Outbox (Split-Path -Leaf $D)))
}
# Final runs older than 30 days, "dropped" ones (a server can make many)
# after a day, and beyond $MaxRuns folders the oldest final ones.
function Invoke-Prune {
    $now = [DateTime]::UtcNow
    foreach ($dd in @(Get-ChildItem -LiteralPath $Runs -Directory -ErrorAction SilentlyContinue)) {
        if (-not (Test-Value $RunRe $dd.Name) -or -not (Test-FinalRun $dd.FullName)) { continue }
        $days = 30; if ((Get-RunState $dd.FullName) -eq 'dropped') { $days = 1 }
        if (($now - $dd.LastWriteTimeUtc).TotalDays -gt $days) { Remove-Item -LiteralPath $dd.FullName -Recurse -Force }
    }
    $all = @(Get-ChildItem -LiteralPath $Runs -Directory -ErrorAction SilentlyContinue | Sort-Object LastWriteTimeUtc)
    $n = $all.Count
    foreach ($dd in $all) {
        if ($n -le $MaxRuns) { break }
        if (-not (Test-Value $RunRe $dd.Name) -or -not (Test-FinalRun $dd.FullName)) { continue }
        Remove-Item -LiteralPath $dd.FullName -Recurse -Force; $n--
    }
}

# ---- commands ----------------------------------------------------------------------------------
function Assert-Admin([string]$What) {
    if (-not (Test-RhAdmin)) { Stop-Runner ("run this from an Administrator PowerShell: powershell -ExecutionPolicy Bypass -File `"{0}`" {1}" -f $Self, $What) }
}
function Get-Conf {
    $c = Read-DeviceConf
    if (-not $c) { Stop-Runner "device.conf, the key or known_hosts in $Dir is missing or invalid" }
    return $c
}
function Test-InboxWaiting { return (@(Get-ChildItem -LiteralPath $Inbox -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -cmatch $RunRe }).Count -gt 0) }

function Invoke-CmdRun([string]$Id) {
    if (-not (Test-Value $RunRe $Id)) { Stop-Runner ("not a run ID: {0}" -f (Clean $Id 60)) }
    Assert-Admin 'run'
    $c = Get-Conf
    Initialize-TaskDirs
    if (Test-Path -LiteralPath (Join-Path $Runs $Id)) { Write-TLog 'INFO' "run ${Id}: already received; ignored"; return }
    Write-Text (Join-Path $Inbox $Id) ''
    while ($true) {
        if (-not (Enter-RunLock)) { Write-TLog 'INFO' "run ${Id}: another run is in progress; queued"; return }
        # After taking the lock: _stop-update looks for whoever holds it.
        if (Test-RhHeld) { Write-TLog 'INFO' 'RemoteHound is being installed or removed; not now'; Exit-RunLock; return }
        try { Invoke-RhSettle; Invoke-Drain $c; Invoke-Prune } finally { Exit-RunLock }
        if ($script:FetchFailed -or -not (Test-InboxWaiting)) { break }
    }
}
function Invoke-CmdFlush {
    Assert-Admin 'flush'
    $c = Get-Conf
    Initialize-TaskDirs
    if (-not (Enter-RunLock)) { Write-TLog 'INFO' 'flush: another run is in progress'; return }
    if (Test-RhHeld) { Write-TLog 'INFO' 'RemoteHound is being installed or removed; not now'; Exit-RunLock; return }
    try {
        Get-ChildItem -LiteralPath $Runs -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            Remove-Item -LiteralPath (Join-Path $_.FullName 'payload.raw') -Force -ErrorAction SilentlyContinue }
        Invoke-RhSettle; Invoke-Recover; Invoke-Prune; Send-Outbox $c; Invoke-Drain $c
    } finally { Exit-RunLock }
}
function Invoke-CmdStatus {
    $l = Read-Level
    $pz = ''; if ($l.Paused) { $pz = ' (paused)' }
    Say ("Device tasks: level {0}{1}" -f $l.Level, $pz)
    $busy = $false
    if (Test-Path -LiteralPath $T) {
        if (Enter-RunLock) { Exit-RunLock } else { $busy = $true }
    }
    if ($busy) { Say ("Running: {0}" -f (Clean (Read-Text $LockRun) 80)) } else { Say 'Running: nothing' }
    $q = @(Get-ChildItem -LiteralPath $Outbox -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -cmatch $RunRe }).Count
    $w = @(Get-ChildItem -LiteralPath $Inbox -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -cmatch $RunRe }).Count
    Say ("Results waiting to be sent: {0}" -f $q)
    Say ("Runs waiting: {0}" -f $w)
    $ids = Get-RhKeyIds
    if ($l.Updates -cne 'on') { Say 'Signed client updates: off (as Administrator: updates on)' }
    elseif ($ids) { Say ("Signed client updates: on at level catalog, keys {0}" -f $ids) }
    else { Say 'Signed client updates: none possible (no usable update-keys; enroll again to get them)' }
    if (Test-Path -LiteralPath (Join-Path $Prev 'pending')) { Say ("Client update in progress: {0}" -f (Clean (Read-Text (Join-Path $Prev 'pending')) 80)) }
    Say ("Change it (as Administrator): powershell -ExecutionPolicy Bypass -File `"{0}`" enable catalog | disable | pause | resume | updates on | updates off" -f $Self)
}
function Invoke-CmdHistory {
    $all = @(Get-ChildItem -LiteralPath $Runs -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -cmatch $RunRe } |
            Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 20)
    if ($all.Count -eq 0) { Say 'No runs yet.'; return }
    foreach ($dd in $all) {
        $task = ''
        try { $task = Clean ([string](([IO.File]::ReadAllText((Join-Path $dd.FullName 'payload.json')) | ConvertFrom-Json).task)) 24 } catch { }
        $ts = Read-Text (Join-Path $dd.FullName 'started'); if (-not $ts) { $ts = Read-Text (Join-Path $dd.FullName 'finished') }
        $when = ''
        if (Test-Value '^[0-9]{1,12}\z' $ts) { $when = [DateTimeOffset]::FromUnixTimeSeconds([long]$ts).UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
        Say ('{0}  {1,-16} {2,-14} exit {3,-4} {4}' -f $dd.Name, $task, (Get-RunState $dd.FullName), (Read-Text (Join-Path $dd.FullName 'exit')), $when)
    }
}
# Ends the tunnel's ssh (not a task login): the watchdog reconnects within
# seconds and reports the new level.
function Invoke-Reconnect {
    $n = 0
    if ($IsWin) {
        try {
            Get-CimInstance Win32_Process -Filter "Name='ssh.exe'" -ErrorAction Stop |
                Where-Object { $_.CommandLine -and $_.CommandLine.Contains($Key) -and $_.CommandLine.Contains(' agent v') } |
                ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue; $n++ }
        } catch { }
    }
    if ($n -gt 0) { Say 'The tunnel reconnects now, so RemoteHound sees the change in a few seconds.' }
    else { Say 'RemoteHound sees the change the next time the tunnel connects.' }
}
function Invoke-CmdSet([string]$Verb, [string]$Arg) {
    Assert-Admin $Verb
    $l = Read-Level
    $lvl = $l.Level; $paused = $l.Paused; $upd = $l.Updates
    switch ($Verb) {
        'updates' {
            if ($Arg -cne 'on' -and $Arg -cne 'off') { Stop-Runner 'usage: updates on | off' }
            $upd = $Arg
        }
        'enable' {
            if ($Arg -ceq 'custom') { Stop-Runner 'level custom is not available on Windows: Windows runs catalog tasks only (enable catalog)' }
            if ($Arg -cne 'catalog') { Stop-Runner 'usage: enable catalog' }
            $lvl = 'catalog'; $paused = $false
        }
        'disable' { $lvl = 'off'; $paused = $false }
        'pause' { $paused = $true }
        'resume' { $paused = $false }
    }
    Initialize-TaskDirs
    Write-Level $lvl $paused $upd
    Write-TLog 'INFO' ("level set to {0} (paused={1}, updates={2}) by an Administrator on this computer" -f $lvl, [int]$paused, $upd)
    $pz = ''; if ($paused) { $pz = ', paused' }
    Say ("Device tasks: level {0}{1}; signed client updates {2}." -f $lvl, $pz, $upd)
    Invoke-Reconnect
}

# ---- the task itself (runs as "_exec <run-id>" in its own process) ----------------------------
function Write-Out([string]$Line) { [Console]::Out.WriteLine($Line) }
# Runs a native program, its output (stdout + stderr) as task output; returns its exit code.
function Invoke-Logged([string]$File, [string[]]$Arguments) {
    Write-Out ('+ {0} {1}' -f (Split-Path -Leaf $File), ($Arguments -join ' '))
    $eap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try {
        & $File @Arguments 2>&1 | ForEach-Object { Write-Out ([string]$_) }
        $rc = $LASTEXITCODE
    } finally { $ErrorActionPreference = $eap }
    if ($null -eq $rc) { $rc = 0 }
    return [int]$rc
}
# The folders Chocolatey runs from must be private to SYSTEM / Administrators /
# TrustedInstaller: %ProgramData% lets any user create a folder, so a
# chocolatey folder made by someone else would let them run code as SYSTEM.
# $true only if every existing path is owned by one of them, is no link, and
# no Allow entry gives write-type rights to any other SID.
function Test-RhTrustedPath([string[]]$Paths) {
    if (-not $IsWin) { return $true }
    $trusted = @($SidSystem, $SidAdmins, $SidTrustedInstaller)
    $writeMask = 0x500D0156
    try {
        foreach ($path in $Paths) {
            if (-not (Test-Path -LiteralPath $path)) { continue }
            $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
            $acl = Get-Acl -LiteralPath $path -ErrorAction Stop
            if ($trusted -notcontains $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value) { return $false }
            foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
                if ($rule.AccessControlType -ne 'Allow') { continue }
                $sid = $rule.IdentityReference.Value
                if ($trusted -contains $sid) { continue }
                if ($sid -eq 'S-1-3-0' -and ($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
                if (([int]$rule.FileSystemRights -band $writeMask) -ne 0) { return $false }
            }
        }
        return $true
    } catch { return $false }
}
# Chocolatey's folder: the machine ChocolateyInstall variable (only
# Administrators can set it; the installer sets it), else the folder this
# runner installs into (Get-ChocoHome) if Chocolatey is there, else the default.
function Get-ChocoRoot {
    $r = [Environment]::GetEnvironmentVariable('ChocolateyInstall', 'Machine')
    if ($r) { return $r }
    $h = Get-ChocoHome
    if (Test-Path -LiteralPath (Join-Path $h 'choco.exe')) { return $h }
    return Join-Path $env:ProgramData 'chocolatey'
}
# Every folder above a Chocolatey root, up to the volume root, must not let
# another account remove, rename or re-permission what is below it: whoever
# can rename C:\tools (say) can put their own C:\tools\chocolatey in its
# place, however private the original was. So each ancestor must be owned by
# SYSTEM / Administrators / TrustedInstaller, be no junction or symlink, and
# give no other SID Delete, DeleteChild, ChangePermissions, TakeOwnership or
# generic all on itself. Creating files and folders and writing attributes
# are allowed: they cannot remove or replace an existing child, and
# %ProgramData% (Users: create files / folders) and the volume root
# (Authenticated Users: create folders) grant exactly those. Inherit-only
# entries do not apply to the folder itself (they show up, and are checked,
# on the folder below). A root that is not on a local fixed disk is refused.
# The root must be on a local fixed disk (X:\...): DriveInfo reports a mapped
# network drive as Network (and removable, optical and RAM drives as such),
# but a SUBST drive as the type of the disk underneath, so a drive letter that
# subst.exe lists is refused as well. An error reading either fails closed.
function Get-RhDriveType([string]$Drive) { return [string]([IO.DriveInfo]::new($Drive)).DriveType }
function Get-RhSubstDrives {   # the drive letters subst.exe lists ("X:\: => C:\..."), as this account sees them
    $out = @(& (Join-Path $env:WINDIR 'System32\subst.exe'))
    if ($LASTEXITCODE -ne 0) { throw ('subst.exe failed (exit {0})' -f $LASTEXITCODE) }   # fail closed, not "no SUBST drives"
    return @($out | ForEach-Object { if ([string]$_ -cmatch '^([A-Za-z]):\\: =>') { $Matches[1].ToUpperInvariant() } })
}
function Test-RhLocalFixedDrive([string]$Full) {
    if ($Full -cnotmatch '^[A-Za-z]:\\') { return $false }
    $d = $Full.Substring(0, 1).ToUpperInvariant()
    if ((Get-RhDriveType ($d + ':\')) -ne 'Fixed') { return $false }
    if (@(Get-RhSubstDrives) -contains $d) { return $false }
    return $true
}
$AncestorDenyMask = 0x100D0040    # DeleteChild 0x40, Delete 0x10000, WriteDAC 0x40000, WriteOwner 0x80000, GenericAll 0x10000000
function Test-RhAncestorAcl([string]$OwnerSid, $Rules) {
    $trusted = @($SidSystem, $SidAdmins, $SidTrustedInstaller)
    if ($trusted -notcontains $OwnerSid) { return $false }
    foreach ($rule in @($Rules)) {
        if ([string]$rule.AccessControlType -ne 'Allow') { continue }
        if (([int]$rule.PropagationFlags -band 2) -ne 0) { continue }     # InheritOnly
        if ($trusted -contains [string]$rule.IdentityReference.Value) { continue }
        if (([int]$rule.FileSystemRights -band $AncestorDenyMask) -ne 0) { return $false }
    }
    return $true
}
function Test-RhTrustedAncestors([string]$Path) {
    if (-not $IsWin) { return $true }
    try {
        $full = [IO.Path]::GetFullPath($Path)
        if (-not (Test-RhLocalFixedDrive $full)) { return $false }        # no UNC, \\?\, device, network, removable or SUBST paths
        $p = [IO.Path]::GetDirectoryName($full.TrimEnd('\'))
        while ($p) {
            $item = Get-Item -LiteralPath $p -Force -ErrorAction Stop
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
            $acl = Get-Acl -LiteralPath $p -ErrorAction Stop
            $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
            if (-not (Test-RhAncestorAcl $owner @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])))) { return $false }
            $p = [IO.Path]::GetDirectoryName($p)                          # $null above the volume root
        }
        return $true
    } catch { return $false }
}
function Test-ChocoRootTrusted([string]$Root) {
    $paths = @($Root, (Join-Path $Root 'choco.exe'))
    foreach ($s in 'bin', 'lib', 'helpers', 'extensions', 'tools', 'config') { $paths += (Join-Path $Root $s) }
    return ((Test-RhTrustedPath $paths) -and (Test-RhTrustedAncestors $Root))
}
# choco.exe, $null when Chocolatey is not installed; throws when it is but its
# folder is not private.
function Get-Choco {
    $root = Get-ChocoRoot
    $exe = Join-Path $root 'choco.exe'
    if (-not (Test-Path -LiteralPath $root)) { return $null }
    if (-not (Test-ChocoRootTrusted $root)) { throw ("{0} is owned by or writable for an account other than SYSTEM and Administrators, so it is not run" -f $root) }
    if (-not (Test-Path -LiteralPath $exe)) { return $null }
    return $exe
}
# Downloads install.ps1 into the run's own work folder (private to SYSTEM and
# Administrators, so it cannot be swapped between the check and the run).
function Save-ChocoInstaller([string]$Path) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    (New-Object System.Net.WebClient).DownloadFile($ChocoInstallUrl, $Path)
}
# Where the runner installs Chocolatey when it is not installed anywhere:
# %ProgramData%\RemoteHoundChocolatey\chocolatey. The parent is made by the
# runner with a protected DACL, so no other account can create the
# chocolatey folder itself. (Making the default %ProgramData%\chocolatey
# first does not work: Chocolatey's install.ps1 treats any existing install
# folder as "already installed" and stops.)
function Get-ChocoHome { return Join-Path (Join-Path $env:ProgramData 'RemoteHoundChocolatey') 'chocolatey' }
# A folder whose DACL is exactly SYSTEM + Administrators full control and
# Users read & execute (so their PATH shims work), inherited, protected.
function New-ChocoDirSecurity {
    $sec = New-Object System.Security.AccessControl.DirectorySecurity
    $sec.SetAccessRuleProtection($true, $false)
    $inh = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    foreach ($r in @(@($SidSystem, 'FullControl'), @($SidAdmins, 'FullControl'), @('S-1-5-32-545', 'ReadAndExecute'))) {
        $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
                    (New-Object System.Security.Principal.SecurityIdentifier $r[0]), $r[1], $inh, 'None', 'Allow')))
    }
    return $sec
}
# Creates $Path with that DACL in one step (no moment with %ProgramData%'s
# inherited entries). If someone else made it first nothing is applied: the
# caller checks the result with Test-RhTrustedPath and refuses.
function New-RhProtectedDir([string]$Path) {
    if (-not $IsWin) { [void][IO.Directory]::CreateDirectory($Path); return }
    $sec = [System.Security.AccessControl.DirectorySecurity](New-ChocoDirSecurity).PSObject.BaseObject
    $m = [System.IO.Directory].GetMethod('CreateDirectory', [type[]]@([string], [System.Security.AccessControl.DirectorySecurity]))
    if ($m) { [void]$m.Invoke($null, [object[]]@($Path, $sec)); return }                       # .NET Framework (PS 5.1)
    $ext = 'System.IO.FileSystemAclExtensions' -as [type]
    if ($ext) { [void]$ext::Create((New-Object System.IO.DirectoryInfo $Path), $sec); return }  # .NET 5+ (PS 7)
    throw 'cannot create a folder with a protected DACL on this system'
}
# Installs Chocolatey into Get-ChocoHome: install.ps1 over HTTPS (TLS 1.2),
# run only when its Authenticode signature is Valid and was made by
# Chocolatey Software, Inc, and only while the parent folder is private and
# the install folder does not exist (checked again right before it runs).
function Install-Chocolatey {
    $root = Get-ChocoRoot
    if (Test-Path -LiteralPath $root) {
        throw ("{0} exists but has no choco.exe (Chocolatey's installer would not install over it); delete it as Administrator first" -f $root)
    }
    $chHome = Get-ChocoHome
    $parent = Split-Path -Parent $chHome
    if (-not (Test-Path -LiteralPath $parent)) { New-RhProtectedDir $parent }
    $ready = {
        if (-not ((Test-RhTrustedPath @($parent)) -and (Test-RhTrustedAncestors $parent))) { throw ("{0} is owned by or writable for an account other than SYSTEM and Administrators; Chocolatey was not installed (delete it as Administrator)" -f $parent) }
        if (Test-Path -LiteralPath $chHome) { throw ("{0} already exists; Chocolatey was not installed (delete it as Administrator)" -f $chHome) }
    }
    & $ready
    Write-Out "Chocolatey is not installed: downloading $ChocoInstallUrl"
    $dst = Join-Path (Get-Location).Path 'chocolatey-install.ps1'
    $savedCi = $env:ChocolateyInstall
    try {
        Save-ChocoInstaller $dst
        $sig = Get-AuthenticodeSignature -LiteralPath $dst
        $cn = ''
        if ($sig.SignerCertificate) { $cn = $sig.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) }
        if ([string]$sig.Status -ne 'Valid' -or $ChocoSigners -cnotcontains $cn) {
            throw ("the downloaded Chocolatey installer is not validly signed by Chocolatey Software, Inc (signature {0}, signer '{1}'); it was not run" -f $sig.Status, (Clean $cn 80))
        }
        Write-Out ("Signature valid, signed by {0}" -f $cn)
        & $ready                                   # again, immediately before it runs
        $env:ChocolateyInstall = $chHome             # the installer installs here and records it machine-wide
        Write-Out "Installing Chocolatey into $chHome"
        $rc = Invoke-Logged (Get-PsExe) @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $dst)
        if ($rc -ne 0) { throw "the Chocolatey installer failed (exit $rc)" }
        if (-not (Test-ChocoRootTrusted $chHome)) { throw ("{0} did not end up private to SYSTEM and Administrators; it is not run" -f $chHome) }
    } finally {
        $env:ChocolateyInstall = $savedCi
        Remove-Item -LiteralPath $dst -Force -ErrorAction SilentlyContinue
    }
}
function Test-ChocoPresent([string]$Root, [string]$ChocoId) {
    return (Test-Path -LiteralPath (Join-Path (Join-Path (Join-Path $Root 'lib') $ChocoId) "$ChocoId.nupkg"))
}
$ChocoOk = @(0, 1641, 3010)      # 1641 / 3010: installed, a restart finishes it
# choco's downloads go to the run's private temp folder (Invoke-Exec sets TEMP), never a shared one.
function Get-ChocoCacheArg { return ('--cache-location=' + $env:TEMP) }
# ---- Microsoft Store apps, for the signed-in user (protocol 12.9) -------------------------------
# SYSTEM cannot use winget's Store source, and a Store app belongs to one user.
# So winget runs as that user, without elevation, in their own session, through
# a Scheduled Task with fixed arguments that is deleted afterwards. Nothing the
# user could write is read back: only the task's exit code, and then Windows is
# asked whether the package is installed for them.
# Each Scheduled Task has a name of its own (another account cannot take it first); Clear-StoreTasks
# finds them by the prefix.
$StoreTask = 'RemoteHound Store install'; $StoreWait = 1200; $StoreStartWait = 60; $StorePoll = 3
$StoreArgs = 'install --id {0} --exact --source msstore --silent --accept-package-agreements --accept-source-agreements --disable-interactivity'
# Stops and deletes any left behind: Task Scheduler started winget, so killing
# the task's process tree at its time limit does not reach it, and ending a
# Scheduled Task ends only its first process (cmd), not winget. Processes are
# matched by these exact arguments and stopped one by one, never as a tree: a
# user can only give them to processes of their own.
function Clear-StoreTasks {
    try {
        foreach ($st in @(Get-ScheduledTask -TaskPath '\' -TaskName "$StoreTask *" -ErrorAction SilentlyContinue)) {
            try { Stop-ScheduledTask -TaskPath '\' -TaskName $st.TaskName -ErrorAction SilentlyContinue } catch { }
            try { Unregister-ScheduledTask -TaskPath '\' -TaskName $st.TaskName -Confirm:$false -ErrorAction SilentlyContinue } catch { }
        }
    } catch { }
    try {
        foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name='winget.exe' OR Name='cmd.exe'" -ErrorAction Stop)) {
            foreach ($app in $StoreMap.Values) {
                if ($p.CommandLine -and ([string]$p.CommandLine).Contains(($StoreArgs -f $app.Id))) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
            }
        }
    } catch { }
}
function Test-StoreFamily([string]$Sid, [string]$Family) {
    $name = ($Family -split '_')[0]
    return (@(Get-AppxPackage -User $Sid -Name $name -ErrorAction Stop | Where-Object { $_.PackageFamilyName -ceq $Family }).Count -gt 0)
}
function Get-StoreArguments([string]$StoreId) {
    # /d: no AutoRun commands; /s: the outer quotes are dropped, the rest is run as it is. cmd expands the user's own %LOCALAPPDATA%.
    return ('/d /s /c ""%LOCALAPPDATA%\Microsoft\WindowsApps\winget.exe" {0}"' -f ($StoreArgs -f $StoreId))
}
# Runs winget as $Sid; returns its exit code, throws when it did not start or finish.
function Invoke-StoreInstall([string]$Sid, [string]$StoreId) {
    $action = New-ScheduledTaskAction -Execute (Join-Path $env:WINDIR 'System32\cmd.exe') -Argument (Get-StoreArguments $StoreId)
    $principal = New-ScheduledTaskPrincipal -UserId $Sid -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Seconds $StoreWait)
    $name = '{0} {1}' -f $StoreTask, [guid]::NewGuid().ToString('N')
    [void](Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Settings $settings -ErrorAction Stop)
    try {
        Start-ScheduledTask -TaskName $name -ErrorAction Stop
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($true) {
            Start-Sleep -Seconds $StorePoll
            $state = [string](Get-ScheduledTask -TaskName $name -ErrorAction Stop).State
            $rc = [long](Get-ScheduledTaskInfo -TaskName $name -ErrorAction Stop).LastTaskResult
            # 0x41303: not run yet; 0x41301: running.
            if ($state -ne 'Running' -and $state -ne 'Queued' -and $rc -ne 0x41303 -and $rc -ne 0x41301) { return $rc }
            if ($rc -eq 0x41303 -and $state -ne 'Running' -and $sw.Elapsed.TotalSeconds -ge $StoreStartWait) { throw 'winget did not start in the signed-in session' }
            if ($sw.Elapsed.TotalSeconds -ge $StoreWait) { throw ('winget did not finish within {0} minutes' -f [int]($StoreWait / 60)) }
        }
    } finally { Clear-StoreTasks }
}
# 'present', 'installed' or 'failed' (the reason is printed).
function Install-StoreApp([string]$Sid, [string]$Id) {
    $app = $StoreMap[$Id]
    try {
        if (Test-StoreFamily $Sid $app.Family) { return 'present' }
        if (-not (Test-StoreFamily $Sid 'Microsoft.DesktopAppInstaller_8wekyb3d8bbwe')) { throw 'winget (the App Installer from the Microsoft Store) is not there for the signed-in user' }
        Write-Out ('+ winget install --id {0} --source msstore (as the signed-in user)' -f $app.Id)
        $rc = Invoke-StoreInstall $Sid $app.Id
        if (Test-StoreFamily $Sid $app.Family) { return 'installed' }
        throw ('winget ended with exit code 0x{0:X8} and the app is not installed' -f ($rc -band 0xFFFFFFFFL))
    } catch { Write-Out ('Microsoft Store: {0}: {1}' -f $Id, (Clean $_.Exception.Message 300)); return 'failed' }
}
function Invoke-SoftwareInstall($Ok) {
    $ids = Get-InstallSet $Ok
    $avail = @($ids | Where-Object { $ChocoMap[$_] })
    $store = @($ids | Where-Object { $StoreMap.ContainsKey($_) })
    $na = @($ids | Where-Object { -not $ChocoMap[$_] -and -not $StoreMap.ContainsKey($_) })
    $naStore = ''
    $installed = @(); $present = @(); $failed = @()
    if ($avail.Count -gt 0) {
        $choco = $null
        try {
            $choco = Get-Choco
            if (-not $choco) { Install-Chocolatey; $choco = Get-Choco }
            if (-not $choco) { throw 'Chocolatey is still not installed after running its installer' }
        } catch { Write-Out ("Chocolatey: {0}" -f $_.Exception.Message); $choco = $null }
        $root = ''; if ($choco) { $root = Split-Path -Parent $choco }
        foreach ($id in $avail) {
            $cid = $ChocoMap[$id]
            if (-not $choco) { $failed += $id; continue }
            if (Test-ChocoPresent $root $cid) { $present += $id; continue }
            # The folder is checked again before every choco.exe run.
            if (-not (Test-ChocoRootTrusted $root)) { Write-Out ("Chocolatey: {0} is no longer private to SYSTEM and Administrators; not run" -f $root); $choco = $null; $failed += $id; continue }
            $rc = Invoke-Logged $choco @('install', $cid, '-y', '--no-progress', (Get-ChocoCacheArg))
            if ($ChocoOk -contains $rc) { $installed += $id } else { $failed += $id }
        }
    }
    if ($store.Count -gt 0) {
        $su = Get-RhStoreUser
        if (-not $su.Sid) { $naStore = 'not available on windows ({0}): {1}' -f $su.Why, ($store -join ' ') }
        else {
            foreach ($id in $store) {
                switch (Install-StoreApp $su.Sid $id) { 'present' { $present += $id } 'installed' { $installed += $id } default { $failed += $id } }
            }
        }
    }
    if ($installed.Count) { Write-Out ('installed: ' + ($installed -join ' ')) }
    if ($present.Count) { Write-Out ('already present: ' + ($present -join ' ')) }
    if ($na.Count) { Write-Out ('not available on windows: ' + ($na -join ' ')) }
    if ($naStore) { Write-Out $naStore }
    if ($failed.Count) { Write-Out ('failed: ' + ($failed -join ' ')); return 1 }
    return 0
}
function Invoke-SoftwareUpdate {
    try { $choco = Get-Choco } catch { Write-Out ("Chocolatey: {0}" -f $_.Exception.Message); return 1 }
    if (-not $choco) { Write-Out 'Nothing to update with on this computer (Chocolatey is not installed).'; return 0 }
    if (-not (Test-ChocoRootTrusted (Split-Path -Parent $choco))) { Write-Out 'Chocolatey: its folder is no longer private to SYSTEM and Administrators; not run'; return 1 }
    $rc = Invoke-Logged $choco @('upgrade', 'all', '-y', '--no-progress', (Get-ChocoCacheArg))
    if ($ChocoOk -contains $rc) { return 0 }
    return $rc
}
function Invoke-SystemRestart([string]$D, $Ok) {
    $dm = [int]$Ok['delay_minutes']
    $rc = Invoke-Logged (Join-Path $env:WINDIR 'System32\shutdown.exe') @('/r', '/t', [string]($dm * 60), '/d', 'p:4:1', '/c', ('RemoteHound: restarting in {0} minute(s)' -f $dm))
    if ($rc -eq 0) { Write-Text (Join-Path $D 'restarting') '' }
    return $rc
}
# ---- logs.errors: the error log, summarised here (protocol 12.11) ------------------------------
# Reads the Critical and Error events (levels 1, 2) of the System and
# Application logs of the last <hours> hours, at most LgMax (the newest), for
# at most LgTime seconds, and prints only a summary worked out here: how many,
# the top sources, the most frequent messages (numbers, IDs and paths
# replaced) and the latest entries, every line cut short. Read-only: no event
# log, setting or service is touched.
$LgMax = 10000; $LgTime = 300; $LgTop = 15; $LgLatest = 20
# The events themselves (the tests replace this).
function Get-RhWinEvents([datetime]$Since, [int]$Max) {
    Get-WinEvent -FilterHashtable @{ LogName = @('System', 'Application'); Level = @(1, 2); StartTime = $Since } -MaxEvents $Max -ErrorAction Stop
}
function Get-RhLogSource([string]$s) {
    $s = Clean ($s -replace '[^A-Za-z0-9 ._@/()-]', '') 48
    if (-not $s.Trim()) { return 'unknown' }
    return $s.Trim()
}
# A message pattern (as in the sh runner): paths, URLs, IDs (hex, GUIDs,
# addresses, times) and every other number replaced, so repeats count together.
function Get-RhLogPattern([string]$Msg) {
    $o = ''
    foreach ($t in ($Msg -split ' ')) {
        if ($t -eq '') { continue }
        if ($t -match '^["''(<\[{]*(/|~/|\.\.?/|[A-Za-z]:\\|\\\\)') { $t = '<path>' }
        elseif ($t -match '^["''(<\[{]*[A-Za-z][A-Za-z0-9+.-]*://') { $t = '<url>' }
        elseif ($t -match '^["''(<\[{]*0[xX][0-9A-Fa-f]+') { $t = '<hex>' }
        elseif ($t.Length -ge 6 -and $t -match '[0-9]' -and $t -match '^["''(<\[{]*[0-9A-Fa-f][0-9A-Fa-f:./_-]*[0-9A-Fa-f][\]"''>),.;:}]*$') { $t = '<id>' }
        else { $t = $t -replace '[0-9]+', '<n>' }
        if ($o) { $o += ' ' }
        $o += $t
        if ($o.Length -gt 150) { $o = $o.Substring(0, 150) + '...'; break }
    }
    return $o
}
function Get-RhCut([string]$s, [int]$n) { if ($s.Length -gt $n) { return $s.Substring(0, $n) + '...' }; return $s }
# Read-RhErrorEvents: @{ Records = time-ordered @{ Time; Source; Message }; Stopped = past LgTime }.
function Read-RhErrorEvents([int]$Hours) {
    $list = New-Object System.Collections.ArrayList
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $stopped = $false
    try {
        Get-RhWinEvents ((Get-Date).AddHours(-$Hours)) $LgMax | ForEach-Object {
            $ev = $_
            if ($sw.Elapsed.TotalSeconds -ge $LgTime) { throw 'RH-LG-STOP' }
            $msg = [string]$ev.Message
            # All its lines as one: the first is often only a heading, with the error itself below.
            if ($msg.Length -gt 8192) { $msg = $msg.Substring(0, 8192) }
            $msg = Clean ($msg -replace '[\r\n\t ]+', ' ').Trim() 1024
            # C1 controls, line separators and bidi overrides: they could make one line look like another.
            $msg = $msg -replace '[\u0080-\u009F\u2028\u2029\u202A-\u202E\u2066-\u2069]', ''
            if (-not $msg) { $msg = '(no message text)' }
            $id = 0; try { $id = [int]$ev.Id } catch { }
            $time = '0000-00-00 00:00:00'
            try { $time = ([datetime]$ev.TimeCreated).ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) } catch { }
            [void]$list.Add(@{ Time = $time; Source = (Get-RhLogSource ([string]$ev.ProviderName)); Message = ('[event {0}] {1}' -f $id, $msg.Trim()) })
        }
    } catch {
        if ($_.Exception.Message -eq 'RH-LG-STOP') { $stopped = $true }
        elseif ([string]$_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { }
        else { throw }
    }
    $sorted = @($list | Sort-Object -Property @{ Expression = { $_.Time } })
    return @{ Records = $sorted; Stopped = $stopped }
}
# Format-RhErrorSummary: the summary lines, the same layout as the sh runner's.
function Format-RhErrorSummary($Records, [int]$Hours, [string]$From, [bool]$Capped, [bool]$Stopped) {
    $out = New-Object System.Collections.ArrayList
    $n = @($Records).Count
    [void]$out.Add(('Error log summary: the last {0} hours on this computer (from {1}).' -f $Hours, $From))
    if ($n -eq 0) { [void]$out.Add(('No error or fault entries in the last {0} hours.' -f $Hours)) }
    else { [void]$out.Add(('Entries: {0} ({1} to {2})' -f $n, $Records[0].Time, $Records[$n - 1].Time)) }
    if ($Capped) { [void]$out.Add(('Note: only the newest {0} entries were read; the counts cover those.' -f $LgMax)) }
    if ($Stopped) { [void]$out.Add(('Note: reading the log stopped after {0} seconds; the summary covers what was read by then.' -f $LgTime)) }
    if ($n -eq 0) { return , $out.ToArray() }
    $bys = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)
    $byk = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)
    foreach ($r in $Records) {
        $bys[$r.Source] = 1 + [int]$bys[$r.Source]
        $k = $r.Source + "`t" + (Get-RhLogPattern $r.Message)
        if (-not $byk.ContainsKey($k)) { $byk[$k] = @{ N = 0; First = $r.Time; Last = $r.Time } }
        $e = $byk[$k]; $e.N++
        if ([string]::CompareOrdinal($r.Time, $e.First) -lt 0) { $e.First = $r.Time }
        if ([string]::CompareOrdinal($r.Time, $e.Last) -gt 0) { $e.Last = $r.Time }
    }
    $order = { param($h, $count) @($h.Keys | Sort-Object -Property @{ Expression = $count; Descending = $true }, @{ Expression = { $_ }; Descending = $false } -CaseSensitive | Select-Object -First $LgTop) }
    [void]$out.Add('')
    [void]$out.Add('Top sources (entries, source):')
    foreach ($k in (& $order $bys { $bys[$_] })) { [void]$out.Add(('{0,7}  {1}' -f $bys[$k], $k)) }
    [void]$out.Add('')
    [void]$out.Add('Most frequent messages (entries, first .. last seen, source: message; numbers, IDs and paths replaced):')
    foreach ($k in (& $order $byk { $byk[$_].N })) {
        $e = $byk[$k]; $p = $k.Split("`t")
        [void]$out.Add(('{0,7}  {1} .. {2}  {3}: {4}' -f $e.N, $e.First, $e.Last, $p[0], $p[1]))
    }
    $j = [Math]::Min($n, $LgLatest)
    [void]$out.Add('')
    [void]$out.Add(('Latest {0} entries (oldest first, each cut at 240 characters):' -f $j))
    for ($i = $n - $j; $i -lt $n; $i++) { [void]$out.Add((Get-RhCut ('{0} {1}: {2}' -f $Records[$i].Time, $Records[$i].Source, $Records[$i].Message) 240)) }
    return , $out.ToArray()
}
function Invoke-LogsErrors($Ok) {
    $h = 24; if (Test-Value '^[0-9]{1,3}\z' ([string]$Ok['hours'])) { $h = [int]$Ok['hours'] }
    try { $r = Read-RhErrorEvents $h }
    catch { Write-Out ('failed: the event logs could not be read: {0}' -f (Clean $_.Exception.Message 300)); return 1 }
    $recs = @($r.Records)
    foreach ($l in (Format-RhErrorSummary $recs $h 'the System and Application event logs, Critical and Error events' ($recs.Count -ge $LgMax) $r.Stopped)) { Write-Out $l }
    return 0
}
# ---- security.posture: what the machine's own protection knows (protocol 12.13) ---------------
# Reads only: Microsoft Defender's status and its detections, other antivirus
# products registered with Windows Security Center, the firewall profiles and
# BitLocker on the system drive. Never scans, updates signatures or changes a
# setting. Every query has its own time limit; one that fails or times out
# leaves its facts out and is named in "errors". No file path (Defender's
# Resources), user or process name leaves the computer: only signature names,
# states, counts and times. Ends with exactly one line
# "RH-POSTURE-V1 <run-id> <json>", at most 8000 bytes; the server decides what
# the facts mean.
$PsWin = 14; $PsTime = 30
# What these queries ask, read from the class itself. The cmdlet for it would load a module that Windows
# generates as script, and Windows logs all of that text: megabytes for one scan, in a log of 15 MB that
# others need as evidence. Where the class cannot be read, or does not answer as expected, the cmdlet is used.
function New-RhRead([string]$Class, [string]$Cmdlet, [string]$Filter = '', [int]$Min = 0) {
    $ns, $c = $Class -split ':'; $w = ''; if ($Filter) { $w = ' -Filter "' + $Filter + '"' }
    return "try { `$o = @(Get-CimInstance -Namespace $ns -ClassName $c$w -ErrorAction Stop); if (`$o.Count -lt $Min) { throw 'none' } } catch { `$o = @($Cmdlet -ErrorAction Stop) }; `$o"
}
$RhMp = 'root/Microsoft/Windows/Defender:'
$RhRead = @{
    status = New-RhRead ($RhMp + 'MSFT_MpComputerStatus') 'Get-MpComputerStatus' '' 1
    threats = New-RhRead ($RhMp + 'MSFT_MpThreat') 'Get-MpThreat'
    detections = New-RhRead ($RhMp + 'MSFT_MpThreatDetection') 'Get-MpThreatDetection'
    preference = New-RhRead ($RhMp + 'MSFT_MpPreference') 'Get-MpPreference' '' 1
    tasks = New-RhRead 'root/Microsoft/Windows/TaskScheduler:MSFT_ScheduledTask' 'Get-ScheduledTask' '' 1
    tcp = New-RhRead 'root/StandardCimv2:MSFT_NetTCPConnection' 'Get-NetTCPConnection -State Listen' 'State=2' 1
    udp = New-RhRead 'root/StandardCimv2:MSFT_NetUDPEndpoint' 'Get-NetUDPEndpoint' '' 1
    smb = @"
try {
    `$o = @(Invoke-CimMethod -Namespace root/Microsoft/Windows/SMB -ClassName MSFT_SmbServerConfiguration -MethodName GetConfiguration -ErrorAction Stop | ForEach-Object { `$_.Output } | Where-Object { `$_.EnableSMB1Protocol -is [bool] })
    if (`$o.Count -lt 1) { throw 'none' }
} catch { `$o = @(Get-SmbServerConfiguration -ErrorAction Stop) }
`$o
"@
    # The profiles as they apply, Group Policy included: only the active store has no "not configured" (Enabled
    # 2, DefaultInboundAction 0), so an answer with one is not from there.
    firewall = @"
try {
    `$s = [Microsoft.Management.Infrastructure.CimSession]::Create([NullString]::Value)
    `$p = New-Object Microsoft.Management.Infrastructure.Options.CimOperationOptions; `$p.SetCustomOption('PolicyStore', 'ActiveStore', `$false)
    `$o = @(foreach (`$x in `$s.EnumerateInstances('root/StandardCimv2', 'MSFT_NetFirewallProfile', `$p)) {
            `$n = [string]`$x.Name; if (-not `$n) { `$n = [string]`$x.InstanceID }; `$n = `$n.Split('|')[-1]
            if (@('Domain', 'Private', 'Public') -notcontains `$n -or @(0, 1) -notcontains [int]`$x.Enabled -or @(2, 4) -notcontains [int]`$x.DefaultInboundAction) { throw 'unexpected' }
            [pscustomobject]@{ Name = `$n; Enabled = [string]([int]`$x.Enabled -eq 1) }
        })
    if (@(`$o | Select-Object -ExpandProperty Name -Unique).Count -ne 3) { throw 'unexpected' }
} catch { `$o = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Name = [string]`$_.Name; Enabled = [string]`$_.Enabled } }) }
`$o
"@
    # Only where the BitLocker module is: without it (Home editions) the fact was always left out.
    encryption = @"
try {
    if (-not (Test-Path -LiteralPath (Join-Path `$PSHOME 'Modules\BitLocker\BitLocker.psd1'))) { throw 'none' }
    `$o = @(Get-CimInstance -Namespace root/cimv2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -Filter "DriveLetter='DRIVE'" -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ ProtectionStatus = `$(if ([int]`$_.ProtectionStatus -eq 1) { 'On' } else { 'Off' }) } })
    if (`$o.Count -ne 1) { throw 'none' }
} catch { `$o = @(Get-BitLockerVolume -MountPoint 'DRIVE' -ErrorAction Stop) }
`$o
"@
}
# Invoke-RhTimed NAME SECONDS COMMAND: COMMAND's output in a runspace of its
# own, stopped after SECONDS. @{ Ok; Out; Err } with Err 'timeout', 'notfound'
# (the cmdlet is not on this edition) or the error text. (The tests replace this.)
$script:RhStuck = $false
function Invoke-RhTimed([string]$Name, [int]$Seconds, [string]$Command) {
    $ps = [PowerShell]::Create(); $done = $false
    try {
        [void]$ps.AddScript($Command)
        $h = $ps.BeginInvoke()
        if (-not $h.AsyncWaitHandle.WaitOne($Seconds * 1000)) {
            [void]$ps.BeginStop($null, $null); $script:RhStuck = $true
            return @{ Ok = $false; Out = @(); Err = 'timeout' }
        }
        $done = $true
        $e = $null
        try { $out = @($ps.EndInvoke($h)) } catch { $e = $_.Exception }
        # A missing cmdlet is a non-terminating error in a script: it shows up in the error stream.
        if ($null -eq $e -and $ps.Streams.Error.Count -gt 0) { $e = $ps.Streams.Error[0].Exception }
        if ($null -ne $e) {
            $x = $e; while ($x) { if ($x -is [Management.Automation.CommandNotFoundException]) { return @{ Ok = $false; Out = @(); Err = 'notfound' } }; $x = $x.InnerException }
            while ($e.InnerException) { $e = $e.InnerException }
            return @{ Ok = $false; Out = @(); Err = (Clean $e.Message 200) }
        }
        return @{ Ok = $true; Out = $out; Err = '' }
    } finally { if ($done) { $ps.Dispose() } }
}
function Get-RhHoursSince($When) {
    if ($null -eq $When) { return $null }
    try { $d = [datetime]$When } catch { return $null }
    if ($d.Year -lt 2000) { return $null }
    $h = [Math]::Floor(((Get-Date) - $d).TotalHours)
    if ($h -lt 0) { $h = 0 }
    if ($h -gt 87600) { return $null }
    return [int]$h
}
function Get-RhUnix($When) {
    if ($null -eq $When) { return $null }
    try { $d = ([datetime]$When).ToUniversalTime() } catch { return $null }
    if ($d.Year -lt 2000) { return $null }
    return [long]([DateTimeOffset]::new($d.Ticks, [TimeSpan]::Zero)).ToUnixTimeSeconds()
}
# A signature name, never anything that looks like a path (the server checks the same).
function Test-RhThreatName([string]$n) {
    return ($n -cmatch '^[A-Za-z0-9 ._:/!()+-]{1,96}\z') -and (($n.ToCharArray() | Where-Object { $_ -eq '/' }).Count -le 1) -and -not $n.StartsWith('/')
}
# ThreatStatusID (MSFT_MpThreatDetection) -> the protocol's state.
function Get-RhThreatState($Id) {
    switch ([int]$Id) {
        1 { return 'active' }
        { $_ -in 2, 3, 4, 6 } { return 'remediated' }
        5 { return 'allowed' }
        { $_ -in 102, 103, 104, 105, 107 } { return 'failed' }
    }
    return 'unknown'
}
# Is this a detection of RemoteHound's own scan tools only (protocol 12.13)? Its event rules
# hold pieces of attacks by nature. Only when it names at least one resource, each of them is
# "file:_" and exactly the path of one of the pinned files (Get-ScOwnPaths), and nobody but
# SYSTEM and Administrators can change the folders they are in now. The text is compared as it
# is, never normalized: "RemoteHound.\tools" is another folder that Windows would turn into ours.
# The one test for security.posture and security.scan. Paths are read here, never sent.
function Test-RhOwnFiles($Resources) {
    try {
        $res = @($Resources | Where-Object { $null -ne $_ })
        if ($res.Count -eq 0) { return $false }
        $own = @(Get-ScOwnPaths); $dirs = @{}
        foreach ($x in $res) {
            if ($x -isnot [string]) { return $false }
            $hit = $false
            foreach ($p in $own) { if ([string]::Equals($x, 'file:_' + $p, [StringComparison]::OrdinalIgnoreCase)) { $hit = $true; $dirs[(Split-Path -Parent $p)] = 1; break } }
            if (-not $hit) { return $false }
        }
        $dirs = @($Dir, $ScTools) + @($dirs.Keys)
        foreach ($d in $dirs) { if (-not (Test-Path -LiteralPath $d -PathType Container)) { return $false } }
        return [bool](Test-RhTrustedPath $dirs)
    } catch { return $false }
}
# The number only, for the log of the run; no name, no path.
function Write-RhOwn($Posture) {
    if ($Posture.Own -gt 0) { Write-Out ("Defender detections left out because they are only in RemoteHound's own scan tools: {0}" -f [int]$Posture.Own) }
}
# Get-RhPosture: @{ Facts = ordered facts; Errors = probe names; Threats = how many were kept;
# Own = detections left out (Test-RhOwnFiles) }.
function Get-RhPosture {
    $own = 0
    $f = [ordered]@{ v = 1 }; $errs = New-Object System.Collections.ArrayList
    $err = { param($n, $r) $e = $n; if ($r.Err -eq 'timeout') { $e = $n + '_timeout' }; if (-not $errs.Contains($e)) { [void]$errs.Add($e) } }
    # Defender
    $def = ''; $st = $null
    $r = Invoke-RhTimed 'defender' $PsTime $RhRead.status
    if ($r.Ok -and @($r.Out).Count -ge 1) {
        $st = @($r.Out)[0]
        if ([string]$st.AMRunningMode -match 'Passive') { $def = 'passive' }
        elseif ($st.AntivirusEnabled -eq $true -and $st.AMServiceEnabled -ne $false) { $def = 'on' }
        else { $def = 'off' }
    } elseif ($r.Err -eq 'notfound') { $def = 'absent' }
    else { & $err 'defender' $r }
    # Other antivirus products (Windows Security Center; client editions only).
    $other = ''
    $r = Invoke-RhTimed 'av_products' $PsTime 'Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop'
    if ($r.Ok) {
        foreach ($p in @($r.Out)) {
            $n = [string]$p.displayName
            $state = 0; try { $state = [int]$p.productState } catch { }
            # Only Microsoft's own product is Defender ("Windows Defender" in Security Center):
            # a substring match also skipped Bitdefender, so a protected PC read as unprotected.
            if ($n -cmatch '^(Windows|Microsoft) Defender' -or (($state -shr 12) -band 0xF) -ne 1) { continue }
            $n = (Clean ($n -replace '[^A-Za-z0-9 ._()+-]', '') 64).Trim()
            if ($n) { $other = $n; break }
        }
    } elseif ($r.Err -eq 'timeout') { & $err 'av_products' $r }   # no Security Center (Windows Server) is not an error
    if ($def -ne 'on' -and $other) { $f['av_product'] = $other; $f['av_state'] = 'on' }
    elseif ($def) {
        if ($def -ne 'absent') { $f['av_product'] = 'Microsoft Defender' }
        $f['av_state'] = $def
    }
    if ($def -eq 'on') {
        $f['av_realtime'] = $(if ($st.RealTimeProtectionEnabled -eq $true) { 'on' } else { 'off' })
        if ($null -ne $st.IsTamperProtected) { $f['av_tamper'] = $(if ($st.IsTamperProtected -eq $true) { 'on' } else { 'off' }) }
        $sv = [string]$st.AntivirusSignatureVersion; if (Test-Value '^[A-Za-z0-9._-]{1,32}\z' $sv) { $f['av_sig_version'] = $sv }
        foreach ($kv in @(@('av_sig_age_hours', $st.AntivirusSignatureLastUpdated), @('quick_scan_age_hours', $st.QuickScanEndTime), @('full_scan_age_hours', $st.FullScanEndTime))) {
            $h = Get-RhHoursSince $kv[1]; if ($null -ne $h) { $f[$kv[0]] = $h }
        }
    }
    # Defender's detections: names, states and times only (never Resources, the file paths).
    $nThreats = $null
    if ($def -and $def -ne 'absent') {
        $rt = Invoke-RhTimed 'threats' $PsTime $RhRead.threats
        $rd = Invoke-RhTimed 'threats' $PsTime $RhRead.detections
        if ($rt.Ok -and $rd.Ok) {
            $since = (Get-Date).AddDays(-$PsWin)
            $byId = @{}; $ownId = @{}; $else = @{}
            # A threat that itself names a file elsewhere, or is active and names none: none of its detections is left out.
            foreach ($t in @($rt.Out)) { if (($t.IsActive -ne $false -or @($t.Resources | Where-Object { $null -ne $_ }).Count -gt 0) -and -not (Test-RhOwnFiles $t.Resources)) { $else[[string]$t.ThreatID] = $true } }
            foreach ($d in @($rd.Out)) {
                $k = [string]$d.ThreatID; if (-not $k) { continue }
                if (-not $else.ContainsKey($k) -and (Test-RhOwnFiles $d.Resources)) { $own++; $ownId[$k] = $true; continue }
                $t = $d.InitialDetectionTime; try { if ($d.LastThreatStatusChangeTime -and [datetime]$d.LastThreatStatusChangeTime -gt [datetime]$t) { $t = $d.LastThreatStatusChangeTime } } catch { }
                if (-not $byId.ContainsKey($k)) { $byId[$k] = @{ N = 0; Last = $null; Status = 0 } }
                $e = $byId[$k]; $e.N++
                # The newest detection decides the status. One without a time still sets it
                # when nothing dated came before: its status (failed removal) must not be lost.
                $newer = $false
                if ($null -eq $e.Last) { $newer = $true }
                elseif ($null -ne $t) { try { $newer = [datetime]$t -gt [datetime]$e.Last } catch { } }
                if ($newer) {
                    $e.Status = $d.ThreatStatusID
                    if ($null -ne $t) { try { $e.Last = [datetime]$t } catch { } }
                }
            }
            $list = New-Object System.Collections.ArrayList
            foreach ($t in @($rt.Out)) {
                $name = [string]$t.ThreatName
                if (-not (Test-RhThreatName $name)) { $name = 'unrecognised-name' }   # counted, never sent, never dropped
                $e = $byId[[string]$t.ThreatID]
                if (-not $e -and $ownId.ContainsKey([string]$t.ThreatID)) { continue }     # every detection of it was left out
                $state = 'unknown'
                if ($t.IsActive -eq $true) { $state = 'active' } elseif ($e) { $state = Get-RhThreatState $e.Status }
                $last = $null; if ($e) { $last = $e.Last }
                $recent = $false; try { $recent = ($null -ne $last -and [datetime]$last -ge $since) } catch { }
                if (-not ($state -in 'active', 'failed', 'allowed') -and -not $recent) { continue }
                $o = [ordered]@{ source = 'defender'; name = $name; state = $state }
                if ($null -ne $t.DidThreatExecute) { $o['executed'] = [bool]$t.DidThreatExecute }
                $o['count'] = [int][Math]::Min([Math]::Max(1, $(if ($e) { $e.N } else { 1 })), 100000)
                $u = Get-RhUnix $last; if ($null -ne $u) { $o['last_unix'] = $u }
                $rank = 2; if ($state -in 'active', 'failed', 'allowed') { $rank = 0 } elseif ($state -eq 'remediated' -and $o['executed'] -eq $true) { $rank = 1 }
                [void]$list.Add(@{ Rank = $rank; Unix = $(if ($null -ne $u) { $u } else { 0 }); O = $o })
            }
            $nThreats = $list.Count
            $f['window_days'] = $PsWin
            $f['threats_total'] = $nThreats
            $f['threats'] = @($list | Sort-Object -Property @{ Expression = { $_.Rank } }, @{ Expression = { $_.Unix }; Descending = $true } | Select-Object -First 20 | ForEach-Object { $_.O })
        } else { if (-not $rt.Ok) { & $err 'threats' $rt } else { & $err 'threats' $rd } }
    }
    # Firewall: on for every profile, some, or none.
    $r = Invoke-RhTimed 'firewall' $PsTime $RhRead.firewall
    if ($r.Ok -and @($r.Out).Count -ge 1) {
        $on = @($r.Out | Where-Object { [string]$_.Enabled -eq 'True' }).Count
        $f['firewall'] = $(if ($on -eq @($r.Out).Count) { 'on' } elseif ($on -eq 0) { 'off' } else { 'partial' })
    } elseif ($r.Err -ne 'notfound') { & $err 'firewall' $r }
    # BitLocker on the system drive (no BitLocker module on Home editions: left out).
    $sd = [string]$env:SystemDrive; if ($sd -notmatch '^[A-Za-z]:\z') { $sd = 'C:' }
    $r = Invoke-RhTimed 'encryption' $PsTime $RhRead.encryption.Replace('DRIVE', $sd)
    if ($r.Ok -and @($r.Out).Count -ge 1) {
        $f['encryption'] = $(if ([string]@($r.Out)[0].ProtectionStatus -eq 'On') { 'on' } else { 'off' })
    } elseif ($r.Err -ne 'notfound') { & $err 'encryption' $r }
    if ($errs.Count -gt 0) { $f['errors'] = ($errs -join ',') }
    return @{ Facts = $f; Errors = @($errs); Threats = $nThreats; Defender = $def; Own = $own }
}
function Invoke-Posture([string]$Id) {
    $p = Get-RhPosture
    $json = $p.Facts | ConvertTo-Json -Compress -Depth 4
    if ($Utf8.GetByteCount($json) -gt 8000) { $json = '{"v":1,"errors":"too_large"}' }
    Write-Out "Security posture: what this computer's own protection reports. Nothing was scanned or changed."
    if ($null -ne $p.Threats) { Write-Out ('Microsoft Defender detections kept (active, or in the last {0} days): {1}' -f $PsWin, $p.Threats) }
    elseif ($p.Defender -eq 'absent') { Write-Out 'Microsoft Defender is not on this computer: no detections can be reported.' }
    Write-RhOwn $p
    if ($p.Errors.Count -gt 0) { Write-Out ('Some facts could not be read: {0}' -f ($p.Errors -join ',')) }
    Write-Out ('RH-POSTURE-V1 {0} {1}' -f $Id, $json)
    return 0
}
# ---- security.scan: a security scan at level 1, 2 or 3 (ADR-0025, protocol 12.15) --------------
# 1: sign-ins, accounts, what starts by itself, settings. 2: also a Microsoft
# Defender quick scan. 3: a full scan, and event log rules
# (Hayabusa). Nothing is changed or removed; Defender acts by its own policy.
# Everything read here (event data, names, registry values, tool output) may
# be an attacker's: it is never part of a command, never printed as it is, and
# reaches the report only through Add-ScFind (printable ASCII, cut). Command
# lines, file contents and file hashes stay on this computer.
# Every part has its own time budget and may fail alone: that is its coverage
# line, and the report is printed at the end whatever happened.
$ScWin = 7; $ScNewDays = 14; $ScDropDays = 90
# The list of what was seen before: room for each kind, so that nobody can fill it for the others.
# This computer's kinds: 3000 together. A person's kinds: 150 each, 2000 for all people together.
$ScQuota = @{ task = 700; service = 700; source = 600; user = 500; admin = 100; run = 100; startup = 100; root_cert = 100; ssh_key = 100 }
$ScQuotaP = 150; $ScQuotaAll = 2000
# Startup items, for this computer and for each person: items of a kind, files their commands name, bytes hashed, bytes of signed programs read.
$ScLimM = @{ Items = 3000; Files = 1500; Hash = 1GB; Sign = 8GB }
$ScLimP = @{ Items = 300; Files = 300; Hash = 256MB; Sign = 1GB }
$ScHashMax = 64MB; $ScSignMax = 512MB; $ScDirMax = 3000
$ScMaxF = 200; $ScMaxId = 60; $ScMaxTool = 40; $ScEvMax = 50000
$ScDir = Join-Path $Dir 'scan'; $ScSeenF = Join-Path $ScDir 'seen'
$ScDraftN = 'scan.part'     # in the run's folder: the report so far
$ScHangMax = 3             # steps that may hang, for this computer and for each person
$ScTools = Join-Path $Dir 'tools'
$ScToolIds = @('clamav', 'lynis', 'yara', 'trivy', 'hayabusa')     # known; the others are for macOS and Linux, and ignored here
$ScLimit = @{ '1' = 900; '2' = 3600; '3' = 10800 }
$ScBudget = @{ signin = 300; account = 60; config = 240; persist = 240; quick = 2400; full = 5400; events = 1500 }
$ScAreas = @('malware', 'signin', 'account', 'persist', 'config', 'evt', 'vuln', 'harden')     # the worst first
# Severities as the server has them (internal/secscan), to choose what stays when there is too much. Not named here: medium.
$ScLow = @('persist.new_extension', 'signin.new_source', 'account.new_user', 'config.wide_listener', 'config.lsa_unprotected', 'config.reboot_required')
$ScHigh = @('signin.success_after_failures', 'signin.log_cleared', 'account.new_admin', 'persist.new_ssh_key', 'persist.new_root_cert', 'persist.temp_path', 'persist.wmi_consumer', 'persist.image_hijack',
    'config.av_off', 'config.cleartext_service', 'config.smb1', 'config.rdp_no_nla', 'config.uac_off')
$ScKeepArea = 20; $ScKeepWho = 10; $ScMaxWho = 40     # room kept for each area, one person's part of it, and one person's part of the rest
# The approved tools. Each file: address, size and SHA-256 of the download, and
# which files are taken out of it (name inside, name here, size, SHA-256).
# Nothing in this table ever comes from the server; changing it takes a new
# signed client. Checked 2027-01-01 against GitHub's release digests and by
# hashing the downloads. Hayabusa stays at 4.5.1: 4.5.2 changed its license.
$ScTable = @{
    hayabusa = @{ Version = '4.5.1'; Exe = 'hayabusa.exe'; Arch = @{
            x64   = @(, @{ Url = 'https://github.com/Yamato-Security/hayabusa/releases/download/v4.5.1/hayabusa-4.5.1-win-x64-live-response.zip'; Size = 7689948
                    Sha = '061f1836b85c0d0fea5e6b86256d3eb002857cd057b746b3aade9cf05accd6d3'
                    Files = @(@('hayabusa-4.5.1-win-x64.exe', 'hayabusa.exe', 12628480, '91798849663242420a5d6098d6c89cfeaaa76c64f9cc44488ffdfce937c1eb66'),
                        @('encoded_rules.yml', 'encoded_rules.yml', 9707577, '4eb550a026180d0ffbc372143907a30e31a6f042dfcf07b88ddc312f0510bf7c'),
                        @('rules_config_files.txt', 'rules_config_files.txt', 153284, 'cc628cde4087cf43d6e6e75a5e9d6f57e0589c67b1165487961cd097323d9bb7')) })
            arm64 = @(, @{ Url = 'https://github.com/Yamato-Security/hayabusa/releases/download/v4.5.1/hayabusa-4.5.1-win-aarch64-live-response.zip'; Size = 7323197
                    Sha = '1bdf5ac9db106588ded60ce7d2654a01946acbbbc3a3d323d342026502a39577'
                    Files = @(@('hayabusa-4.5.1-win-aarch64.exe', 'hayabusa.exe', 10613760, 'e58aa5933e1ab71db635099fd0465cb9c0ac57823ba0744b49f908dc838cccb0'),
                        @('encoded_rules.yml', 'encoded_rules.yml', 9707577, '4eb550a026180d0ffbc372143907a30e31a6f042dfcf07b88ddc312f0510bf7c'),
                        @('rules_config_files.txt', 'rules_config_files.txt', 153284, 'cc628cde4087cf43d6e6e75a5e9d6f57e0589c67b1165487961cd097323d9bb7')) }) } }
}

# ---- the report ----
# One value: UTF-8, every byte outside printable ASCII a "?", at most $Max long.
function Get-ScText($Value, [int]$Max = 200) {
    $s = [string]$Value
    if ($s.Length -gt $Max) { $s = $s.Substring(0, $Max) }
    $sb = New-Object System.Text.StringBuilder
    foreach ($b in $Utf8.GetBytes($s)) { if ($b -ge 0x20 -and $b -le 0x7e) { [void]$sb.Append([char]$b) } else { [void]$sb.Append('?') } }
    if ($sb.Length -gt $Max) { $sb.Length = $Max }
    return $sb.ToString()
}
# One flat JSON object (ConvertTo-Json of 5.1 turns < > & ' into six bytes each).
function Get-ScJson($H) {
    $p = foreach ($k in $H.Keys) {
        $v = $H[$k]
        if ($v -is [bool]) { '"{0}":{1}' -f $k, $(if ($v) { 'true' } else { 'false' }) }
        elseif ($v -is [int] -or $v -is [long]) { '"{0}":{1}' -f $k, $v.ToString([Globalization.CultureInfo]::InvariantCulture) }
        else { '"{0}":"{1}"' -f $k, (Get-ScText $v).Replace('\', '\\').Replace('"', '\"') }
    }
    return '{' + ($p -join ',') + '}'
}
function Reset-Sc([string]$Level, [string[]]$Allowed, [int]$Seconds) {
    $script:Sc = @{ Level = $Level; Allowed = @($Allowed); Start = (Get-RhNow); End = [DateTime]::UtcNow.AddSeconds($Seconds); PartEnd = [DateTime]::UtcNow
        Find = @{}; Order = 0; Cover = [ordered]@{}; Used = [ordered]@{}; Capped = $false
        Seen = (New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)); Base = 'new'; Targets = (New-Object System.Collections.ArrayList); Posture = $null
        SeenN = @{}; Lim = $ScLimM; Left = @{ Files = 0; Hash = 0; Sign = 0 }; SigAt = 0; SigDone = @{}; Hung = 0; Who = ''; Env = @{}; People = $false; Plan = @(); Draft = ''; Id = '' }
}
# A finding. The same check and subject is one finding: counts are added, the newest time kept.
function Add-ScFind([string]$Id, $Subject, [int]$Count = 0, $Last = $null, [string]$Sev = '') {
    $sub = (Get-ScText $Subject).Trim(); if (-not $sub) { $sub = '?' }
    $k = "$Id $sub $Sev"
    $f = $script:Sc.Find[$k]
    if (-not $f) { $script:Sc.Order++; $f = @{ Id = $Id; Sub = $sub; N = 0; Last = [long]0; Sev = $Sev; Who = $script:Sc.Who; Order = $script:Sc.Order }; $script:Sc.Find[$k] = $f }
    $f.N = [int][Math]::Min([long]$f.N + $Count, 1000000)
    if ($null -ne $Last -and [long]$Last -gt $f.Last) { $f.Last = [long]$Last }
}
# What an area could not look at. The worst state wins; of equal ones the heaviest reason, and of those
# the first. The server takes the light ones for notes, so they must never stand for a real gap.
$ScLight = @{ user_signed_out = 0; cloud_files = 1; large_files = 1; mounts_skipped = 1; audit_off = 2; audit_unknown = 2 }
function Get-ScWeight([string]$Area, [string]$Reason) {
    if ($Area -ceq 'events' -and $Reason -ceq 'log_short') { return 1 }     # a note there only
    if ($ScLight.ContainsKey($Reason)) { return $ScLight[$Reason] }; return 3
}
function Add-ScGap([string]$Area, [string]$Reason, [string]$State = 'partial') {
    $rank = @{ ok = 0; partial = 1; skipped = 2; unavailable = 3 }
    $c = $script:Sc.Cover[$Area]
    if (-not $c -or $rank[$State] -gt $rank[$c.S] -or ($State -ceq $c.S -and (Get-ScWeight $Area $Reason) -gt (Get-ScWeight $Area $c.R))) { $script:Sc.Cover[$Area] = @{ S = $State; R = $Reason } }
}
function Get-ScSevRank($f) {
    $s = [string]$f.Sev
    if (-not $s) { $s = 'medium'; if ($f.Id -clike 'malware.*') { $s = 'critical' } elseif ($ScHigh -ccontains $f.Id) { $s = 'high' } elseif ($ScLow -ccontains $f.Id) { $s = 'low' } }
    $i = @('critical', 'high', 'medium', 'low', 'info').IndexOf($s); if ($i -lt 0) { return 9 }; return $i
}
# At most $ScMaxF findings, the most severe of all areas first. No area and no person can take the room of
# the others; what this computer has comes before what a person has. An area that loses one is partial.
function Select-ScFinds {
    $sc = $script:Sc; $per = @{}; $area = @{}; $who = @{}; $n = 0
    $all = @($sc.Find.Values | Sort-Object -Property @{ Expression = { Get-ScSevRank $_ } }, @{ Expression = { [array]::IndexOf($ScAreas, $_.Id.Split('.')[0]) } }, @{ Expression = { [int][bool]$_.Who } }, @{ Expression = { $_.Order } })
    $in = @{}
    foreach ($pass in 1..4) {
        foreach ($f in $all) {
            if ($n -ge $ScMaxF) { break }
            if ($in.ContainsKey($f.Order)) { continue }
            $a = $f.Id.Split('.')[0]; $mal = ($f.Id -ceq 'malware.detected')
            $max = $ScMaxId; if ($f.Id -ceq 'evt.rule') { $max = $ScMaxTool }
            if (-not $mal) {
                if ($pass -eq 1 -or [int]$per[$f.Id] -ge $max) { continue }
                if ($pass -eq 2 -and ([int]$area[$a] -ge $ScKeepArea -or ($f.Who -and [int]$who[$f.Who] -ge $ScKeepWho))) { continue }
                if ($pass -eq 3 -and $f.Who -and [int]$who[$f.Who] -ge $ScMaxWho) { continue }
            }
            $in[$f.Order] = 1; $n++; $per[$f.Id] = 1 + [int]$per[$f.Id]; $area[$a] = 1 + [int]$area[$a]
            if ($f.Who) { $who[$f.Who] = 1 + [int]$who[$f.Who] }
        }
    }
    foreach ($f in $all) {
        if ($in.ContainsKey($f.Order)) { $f; continue }
        $sc.Capped = $true; $a = $f.Id.Split('.')[0]; if ($a -ceq 'evt') { $a = 'events' }
        Add-ScGap $a 'too_many'
    }
}
function Get-ScReport([string]$Id) {
    $sc = $script:Sc
    $fl = New-Object System.Collections.ArrayList
    foreach ($f in @(Select-ScFinds)) {
        $o = [ordered]@{ t = 'f'; id = $f.Id; sub = $f.Sub }
        if ($f.N -ge 1) { $o['n'] = [int]$f.N }
        if ($f.Last -gt 0) { $o['last_unix'] = [long]$f.Last }
        if ($f.Sev) { $o['sev'] = $f.Sev }
        [void]$fl.Add($o)
    }
    $lines = New-Object System.Collections.ArrayList
    $tools = @($sc.Used.Keys | ForEach-Object { '{0}={1}' -f $_, $sc.Used[$_] }) -join ','
    [void]$lines.Add([ordered]@{ t = 'head'; v = 1; level = [int]$sc.Level; window_days = $ScWin; started_unix = [long]$sc.Start; baseline = $sc.Base; tools = $tools })
    # Always in the order of the plan, whatever ran first.
    foreach ($a in @(@($sc.Plan | Where-Object { $sc.Cover.Contains($_) }) + @($sc.Cover.Keys | Where-Object { $sc.Plan -cnotcontains $_ }))) {
        $o = [ordered]@{ t = 'cover'; a = $a; s = $sc.Cover[$a].S }
        if ($o.s -cne 'ok') { $o['r'] = $sc.Cover[$a].R }
        [void]$lines.Add($o)
    }
    foreach ($o in $fl) { [void]$lines.Add($o) }
    $e = [ordered]@{ t = 'end'; f = [int]$fl.Count; capped = [bool]$sc.Capped }
    [void]$lines.Add($e)
    return , @($lines | ForEach-Object { 'RH-SCAN-V1 {0} {1}' -f $Id, (Get-ScJson $_) })
}

# The report so far, kept in the run's folder: if this process is stopped, the runner that watches it
# sends this one. $Area is being looked at; what is still to come is named too.
function Save-ScDraft([string]$Area = '') {
    $sc = $script:Sc; if (-not $sc.Draft) { return }
    $cover = $sc.Cover; $capped = $sc.Capped
    try {
        $c = [ordered]@{}; foreach ($k in @($cover.Keys)) { $c[$k] = $cover[$k] }
        $sc.Cover = $c
        if ($Area) { Add-ScGap $Area 'timeout' }
        foreach ($a in $sc.Plan) { if (-not $c.Contains($a)) { $c[$a] = @{ S = 'skipped'; R = 'timeout' } } }
        Write-Atomic $sc.Draft (((Get-ScReport $sc.Id) -join "`n") + "`n")
    } catch { Write-TLog 'WARN' ('security.scan: the report so far could not be kept: {0}' -f (Get-ScText $_.Exception.Message)) }
    finally { $sc.Cover = $cover; $sc.Capped = $capped }
}

# ---- time ----
# Seconds left for a step: at most $Max, within the part's and the run's budget.
function Get-ScLeft([int]$Max) {
    $now = [DateTime]::UtcNow
    $n = [Math]::Min(($script:Sc.PartEnd - $now).TotalSeconds, ($script:Sc.End - $now).TotalSeconds)
    return [int][Math]::Max(0, [Math]::Min($Max, [Math]::Floor($n)))
}
# A query (Invoke-RhTimed) within the budget. $Command is always text written here, never data.
function Invoke-ScQuery([string]$Name, [int]$Max, [string]$Command) {
    $n = Get-ScLeft $Max
    if ($n -lt 1) { return @{ Ok = $false; Out = @(); Err = 'timeout' } }
    return Invoke-RhTimed $Name $n $Command
}
function Add-ScQueryGap([string]$Area, $R, [string]$State = 'partial') {
    $why = 'unreadable'; if ($R.Err -eq 'timeout') { $why = 'timeout' } elseif ($R.Err -like '*RH-NOLOG*') { $why = 'no_log' } elseif ($R.Err -eq 'notfound') { $why = 'not_installed' }
    Add-ScGap $Area $why $State
}
# One part of the scan: its budget, its coverage line, and no failure reaches the next part.
function Invoke-ScPart([string]$Area, [int]$Seconds, [scriptblock]$Body) {
    $script:Sc.Cover[$Area] = @{ S = 'ok'; R = '' }
    $script:Sc.PartEnd = [DateTime]::UtcNow.AddSeconds($Seconds); $script:Sc.Hung = 0
    if ((Get-ScLeft 30) -lt 5) { Add-ScGap $Area 'timeout' 'skipped'; Save-ScDraft; return }
    Save-ScDraft $Area
    try { $null = & $Body } catch {
        Add-ScGap $Area $(if ([string]$_.Exception.Message -like '*RH-TIMEOUT*') { 'timeout' } else { 'failed' })
        Write-TLog 'WARN' ('security.scan: {0} failed: {1}' -f $Area, (Get-ScText $_.Exception.Message))
    }
    Save-ScDraft
}

# ---- what was seen before (protocol 12.15, Baseline) ----
# One item in the list: "<kind> <hash>", for a person's kinds "<kind>.<hash of the SID, cut> <hash>".
function Get-ScTok([string]$Kind, [string]$Scope) {
    if (-not $Scope) { return $Kind }
    return $Kind + '.' + (Get-RhHex (Get-RhSha256 ($Utf8.GetBytes($Scope)))).Substring(0, 12)
}
function Get-ScKey([string]$Tok, [string]$Identity) { return $Tok + ' ' + (Get-RhHex (Get-RhSha256 ($Utf8.GetBytes($Identity.ToLowerInvariant())))) }
function Add-ScSeenN([string]$Key, [int]$N) {     # how many items each kind has, and all people's together
    if ($Key.EndsWith($ScMark)) { return }
    $k = $Key.Substring(0, $Key.IndexOf(' ')); $c = $script:Sc.SeenN
    $c[$k] = $N + [int]$c[$k]; if ($k.Contains('.')) { $c['*'] = $N + [int]$c['*'] }
}
$ScMark = ' ' + ('0' * 64)
# The marker of the first scan that read the list of accounts. After it, an SSH key or a Startup file of
# an account without its own marker is new: the account came later, or could not be read until now.
$ScPeople = 'people' + $ScMark
function Start-ScPeople([bool]$Listed) {
    $s = $script:Sc.Seen; $script:Sc.People = $s.ContainsKey($ScPeople)
    if ($script:Sc.People -or $Listed) { $s[$ScPeople] = @([long]0, [long](Get-RhNow)) } else { Add-ScGap 'persist' 'unreadable' }
}
function Read-ScSeen {
    if (-not (Test-Path -LiteralPath $ScSeenF) -or -not (Test-RhTrustedPath @($Dir, $ScDir, $ScSeenF))) { return }
    $h = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)
    try {
        if ((Get-Item -LiteralPath $ScSeenF -Force).Length -gt 2MB) { return }
        foreach ($l in [IO.File]::ReadAllLines($ScSeenF)) {
            if ($l -cnotmatch '^([0-9]{1,12}) ([a-z_]{1,20}(?:\.[0-9a-f]{12})? [0-9a-f]{64}) ([0-9]{1,12})\z') { return }
            $h[$Matches[2]] = @([long]$Matches[1], [long]$Matches[3])
        }
    } catch { return }
    if ($h.Count -lt 1) { return }
    $script:Sc.Seen = $h; $script:Sc.Base = 'known'; $script:Sc.SeenN = @{}
    foreach ($k in $h.Keys) { Add-ScSeenN $k 1 }
}
function Save-ScSeen {
    $min = (Get-RhNow) - $ScDropDays * 86400
    $s = $script:Sc.Seen
    $l = @($s.Keys | Where-Object { $s[$_][1] -ge $min } | Sort-Object | ForEach-Object { '{0} {1} {2}' -f $s[$_][0], $_, $s[$_][1] })
    if (-not (Test-Path -LiteralPath $ScDir)) { [void][IO.Directory]::CreateDirectory($ScDir) }
    Set-RhPrivateDir $ScDir
    if (-not (Test-RhTrustedPath @($Dir, $ScDir, $ScSeenF))) { throw 'the scan folder is not private' }
    Write-Atomic $ScSeenF (($l -join "`n") + "`n")
}
# The items of one kind, as found now: @{ Key = identity; Sub = subject }. One
# first seen in the last 14 days is a finding. A kind (or one person's part of
# it, $Scope) read for the first time is the baseline and judges nothing; its
# marker is written once it was read to the end ($Full). For a person's keys and Startup files see $ScPeople.
# No room: an item that is gone makes way, the one not seen for longest first.
# An item that still does not fit is a finding all the same, now and next time.
function Add-ScItems([string]$Area, [string]$Check, [string]$Kind, [string]$Scope, $Items, [bool]$Full = $true) {
    $seen = $script:Sc.Seen; $n = $script:Sc.SeenN; $now = [long](Get-RhNow)
    $tok = Get-ScTok $Kind $Scope; $mark = $tok + $ScMark
    $base = $seen.ContainsKey($mark); if ($base -or $Full) { $seen[$mark] = @([long]0, $now) }
    if ($Scope -and $script:Sc.People -and @('ssh_key', 'startup') -ccontains $Kind) { $base = $true }
    $cur = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)
    $new = New-Object System.Collections.ArrayList; $known = New-Object System.Collections.ArrayList
    foreach ($i in @($Items)) {
        if ($null -eq $i -or -not $i.Key) { continue }
        $k = Get-ScKey $tok ([string]$i.Key)
        if ($cur.ContainsKey($k)) { continue }
        $cur[$k] = 1
        if (-not $seen.ContainsKey($k)) { [void]$new.Add(@{ K = $k; Sub = $i.Sub }); continue }
        $seen[$k][1] = $now; $f = $seen[$k][0]
        if ($f -gt 0 -and ($now - $f) -le $ScNewDays * 86400) { [void]$known.Add(@{ F = $f; Sub = $i.Sub }) }
    }
    $max = $ScQuotaP; if (-not $Scope) { $max = [int]$ScQuota[$Kind] }
    $gone = $null
    foreach ($i in $new) {
        if ($base) { Add-ScFind $Check $i.Sub 0 $now }
        if ([int]$n[$tok] -ge $max -or ($Scope -and [int]$n['*'] -ge $ScQuotaAll)) {
            if ($null -eq $gone) {
                $gone = New-Object System.Collections.Queue
                foreach ($k in @($seen.Keys | Where-Object { $_.StartsWith($tok + ' ') -and $_ -cne $mark -and -not $cur.ContainsKey($_) } | Sort-Object { $seen[$_][1] })) { $gone.Enqueue($k) }
            }
            if ($gone.Count -eq 0) { Add-ScGap $Area 'list_full'; continue }
            $k = $gone.Dequeue(); $seen.Remove($k); Add-ScSeenN $k -1
        }
        $seen[$i.K] = @($(if ($base) { $now } else { [long]0 }), $now); Add-ScSeenN $i.K 1
    }
    foreach ($i in $known) { Add-ScFind $Check $i.Sub 0 $i.F }
}

# ---- reading Windows (the tests replace some of these) ----
# A person can put anything in their own hive: values of any size and number, and names with a null character,
# which programs are shown cut short and cannot ask for. So it is read in the runspace of Invoke-ScWork, with
# limits. First 'ok' or 'none', then the names of the keys below ($n = 1), or @{ N; S; D } for each value: S 'ok',
# 'big' (D is the start, its length and its hash), 'odd' (listed, but it cannot be read by its name, or has an
# unknown type) or 'many' (the limit was met).
$ScRegText = @"
param(`$p, `$n)
`$q = `$p.Split([char]0); `$i = `$q[0].IndexOf('\'); `$max = 3000
`$hive = [Microsoft.Win32.RegistryHive]::LocalMachine; if (`$q[0].Substring(0, `$i) -ceq 'HKU') { `$hive = [Microsoft.Win32.RegistryHive]::Users }
`$b = [Microsoft.Win32.RegistryKey]::OpenBaseKey(`$hive, [Microsoft.Win32.RegistryView]::Registry64)
try { `$k = `$b.OpenSubKey(`$q[0].Substring(`$i + 1), `$false) } finally { `$b.Dispose() }
if (`$null -eq `$k) { 'none'; return }
'ok'; `$had = @{}; `$c = 0; `$sum = 0
try {
    if (`$n -eq 1) {
        foreach (`$x in `$k.GetSubKeyNames()) { if (++`$c -gt 10000) { ''; break }; if (`$had.ContainsKey(`$x)) { '' } else { `$had[`$x] = 1; `$x } }
        return
    }
    `$names = `$k.GetValueNames(); if (`$q.Count -gt 1) { `$names = @(`$names | Where-Object { `$_ -ieq `$q[1] }) }
    foreach (`$x in `$names) {
        if (++`$c -gt `$max -or `$sum -gt 64MB) { @{ N = ''; S = 'many'; D = `$null }; break }
        `$s = 'odd'; `$d = `$null
        if (-not `$had.ContainsKey(`$x)) {
            `$had[`$x] = 1
            try { if ([int]`$k.GetValueKind(`$x) -in 1, 2, 3, 4, 7, 11) { `$d = `$k.GetValue(`$x, `$null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } } catch [IO.IOException] { }
            if (`$null -ne `$d) { `$s = 'ok' }
        }
        if (`$d -is [string[]]) { `$d = `$d -join ' ' }
        if (`$d -is [string] -or `$d -is [byte[]]) { `$sum += `$d.Length }
        if (`$d -is [string] -and `$d.Length -gt 16384) {
            `$h = [System.Security.Cryptography.SHA256]::Create(); `$s = 'big'
            try { `$d = `$d.Substring(0, 4096) + '|' + `$d.Length + '|' + [BitConverter]::ToString(`$h.ComputeHash([Text.Encoding]::Unicode.GetBytes(`$d))) } finally { `$h.Dispose() }
        }
        @{ N = `$x; S = `$s; D = `$d }
    }
} finally { `$k.Dispose() }
"@
$ScOdd = New-Object psobject     # stands for a value that is there and cannot be read
function Invoke-ScReg([string]$What, [long]$Mode) {
    $r = Invoke-ScWork 20 $ScRegText $What $Mode
    if ($r.Late) { throw 'RH-TIMEOUT' }
    if ($r.Err) { throw $r.Err }
    return , $r.Out
}
# The values of a key, or one of them (name -> data, not expanded); $null when there is no such key. What
# cannot be read is $ScOdd, under a name no value can have.
function Get-ScRegValues([string]$Path, [string]$Name = '') {
    $o = Invoke-ScReg $(if ($Name) { $Path + [char]0 + $Name } else { $Path }) 0
    if ($o.Count -lt 1 -or [string]$o[0] -cne 'ok') { return $null }
    $h = [ordered]@{}
    for ($i = 1; $i -lt $o.Count; $i++) { $x = $o[$i]; if (@('ok', 'big') -ccontains $x.S) { $h[[string]$x.N] = $x.D } else { $h[[string]$x.N + [char]0 + $i] = $ScOdd } }
    return $h
}
# The keys below one; '' stands for one that cannot be read, or for those past the limit.
function Get-ScRegKeys([string]$Path) { $o = Invoke-ScReg $Path 1; for ($i = 1; $i -lt $o.Count; $i++) { [string]$o[$i] } }
function Test-ScRegKey([string]$Path) { return ($null -ne (Get-ScRegValues $Path)) }
function Get-ScReg([string]$Path, [string]$Name) { $v = Get-ScRegValues $Path $Name; if ($null -eq $v) { return $null }; return $v[$Name] }
# A plain path on a drive letter. Never a network path: as SYSTEM, touching one would sign in to that computer.
function Test-ScLocalPath([string]$Path) { return ($Path -cmatch '^[A-Za-z]:\\[^"<>|*?\x00-\x1f]{1,1000}\z') }
# What is at a path: @{ Item; Why }, Why '' or none, linked, cloud_files, unreadable. Looked at from
# the top down, and never past a link: a person can make one in their own folders, and it may lead
# to another computer. Every reparse point counts as one: to SYSTEM, Windows does not say what
# kind its own junctions are. A cloud file that Windows would have to download first is not touched either
# (its recall attributes say so; the Offline attribute does not: anyone can set that one).
function Get-ScItem([string]$Path) {
    if (-not (Test-ScLocalPath $Path)) { return @{ Item = $null; Why = 'unreadable' } }
    $r = Invoke-ScWork 10 @"
param(`$p, `$n)
try {
    `$at = [IO.Path]::GetPathRoot(`$p); `$a = 0
    foreach (`$x in `$p.Substring(`$at.Length).Split([char[]]'\/')) {
        if (-not `$x) { continue }
        `$at = `$at.TrimEnd([char[]]'\/') + [IO.Path]::DirectorySeparatorChar + `$x; `$a = [int][IO.File]::GetAttributes(`$at)
        if (`$a -band 0x440000) { return 'cloud_files' }
        if (`$a -band 0x400) { return 'linked' }
    }
    if (`$a -band 0x10) { `$i = New-Object IO.DirectoryInfo `$at; `$null = `$i.Attributes } else { `$i = New-Object IO.FileInfo `$at; `$null = `$i.Length }
    ''; `$i
} catch {
    `$e = `$_.Exception.GetBaseException()
    if (`$e -is [IO.FileNotFoundException] -or `$e -is [IO.DirectoryNotFoundException]) { 'none' } else { 'unreadable' }
}
"@ $Path
    if ($r.Late) { return @{ Item = $null; Why = 'timeout' } }
    if ($r.Err -or $r.Out.Count -lt 1) { return @{ Item = $null; Why = 'unreadable' } }
    if ($r.Out.Count -gt 1) { return @{ Item = $r.Out[1]; Why = '' } }
    return @{ Item = $null; Why = [string]$r.Out[0] }
}
# An existing file that may be read, else nothing and, unless it is just not there, a gap in $Area.
function Get-ScFile([string]$Path, [string]$Area) {
    $r = Get-ScItem $Path
    if ($r.Item -is [IO.FileInfo]) { return $r.Item }
    if ($r.Why -and $r.Why -cne 'none') { Add-ScGap $Area $r.Why }
    return $null
}
# A step that touches somebody's file or folder, in a runspace of its own: either can be made to keep
# whoever opens it waiting for ever. $Text is written here; the path is an argument, never part of it.
# Out is what came back, also from a step that was given up (Late). After $ScHangMax of those the rest of
# this person's (or this computer's) steps are given up at once, so many cannot add up.
# Each $Text becomes a function of that runspace the first time, and is only called after that: a scan
# takes hundreds of these steps, and Windows compiles (and logs) a script it is handed every time.
function Invoke-ScWork([int]$Max, [string]$Text, [string]$Path, [long]$Size = 0) {
    $n = Get-ScLeft $Max; if ($n -lt 1 -or $script:Sc.Hung -ge $ScHangMax) { return @{ Out = @(); Late = $true; Err = $null } }
    if ($null -eq $script:ScRs) { $script:ScRs = [Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace(); $script:ScRs.Open(); $script:ScSteps = @{} }
    $fn = $script:ScSteps[$Text]
    if (-not $fn) {
        $fn = 'Step-Sc{0}' -f ($script:ScSteps.Count + 1)
        $ps = [PowerShell]::Create(); $ps.Runspace = $script:ScRs
        try { [void]$ps.AddScript("function global:$fn {`n$Text`n}").Invoke() } finally { $ps.Dispose() }
        $script:ScSteps[$Text] = $fn
    }
    $ps = [PowerShell]::Create(); $ps.Runspace = $script:ScRs
    [void]$ps.AddCommand($fn).AddArgument($Path).AddArgument($Size)
    $in = New-Object 'System.Management.Automation.PSDataCollection[psobject]'; $in.Complete()
    $out = New-Object 'System.Management.Automation.PSDataCollection[psobject]'
    $h = $ps.BeginInvoke($in, $out)
    if (-not $h.AsyncWaitHandle.WaitOne($n * 1000)) {
        [void]$ps.BeginStop($null, $null); $script:ScRs = $null; $script:Sc.Hung++; $script:RhStuck = $true
        return @{ Out = @($out.ReadAll()); Late = $true; Err = $null }
    }
    $e = $null
    try { [void]$ps.EndInvoke($h); if ($ps.Streams.Error.Count -gt 0) { $e = $ps.Streams.Error[0].Exception } } catch { $e = $_.Exception } finally { $ps.Dispose() }
    return @{ Out = @($out.ReadAll()); Late = $false; Err = $e }
}
# The same for a step that gives one text.
function Invoke-ScFile([int]$Max, [string]$Text, [string]$Path, [long]$Size = 0) {
    $r = Invoke-ScWork $Max $Text $Path $Size
    if ($r.Late) { throw 'RH-TIMEOUT' }
    if ($r.Err) { throw $r.Err }
    return [string]$r.Out[0]
}
$script:ScRs = $null
function Get-ScSignature([string]$Path) { return Invoke-ScFile 60 'param($p, $n) [string](Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop).Status' $Path }
# The SHA-256 of a file's first $Size bytes, read in pieces.
function Get-ScHeadHash([string]$Path, [long]$Size) {
    return Invoke-ScFile 30 @"
param(`$p, `$n)
`$fs = [IO.File]::Open(`$p, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete'); `$sha = [System.Security.Cryptography.SHA256]::Create()
try {
    `$b = New-Object byte[] 1048576
    while (`$n -gt 0 -and (`$r = `$fs.Read(`$b, 0, [int][Math]::Min(`$n, 1048576))) -gt 0) { [void]`$sha.TransformBlock(`$b, 0, `$r, `$b, 0); `$n -= `$r }
    [void]`$sha.TransformFinalBlock(`$b, 0, 0); [BitConverter]::ToString(`$sha.Hash).Replace('-', '').ToLowerInvariant()
} finally { `$sha.Dispose(); `$fs.Dispose() }
"@ $Path $Size
}
function Add-ScFileGap($Err) { if ([string]$Err.Exception.Message -like '*RH-TIMEOUT*') { Add-ScGap 'persist' 'timeout' } else { Add-ScGap 'persist' 'unreadable' } }
function Get-ScWinDir { return $env:WINDIR }
$ScProfileKey = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
# The people's profiles on this computer, local, domain and Entra accounts: @{ Sid; Name; Dir }.
function Get-ScProfiles {
    $root = $ScProfileKey
    foreach ($sid in @(Get-ScRegKeys $root)) {
        if (-not (Test-Value '^S-1-(5-21|12-1)(-[0-9]{1,10}){4}\z' $sid)) { continue }
        $d = [Environment]::ExpandEnvironmentVariables([string](Get-ScReg "$root\$sid" 'ProfileImagePath'))
        if (-not (Test-ScLocalPath $d)) { Add-ScGap 'persist' 'unreadable'; continue }
        @{ Sid = $sid; Name = (Split-Path -Leaf $d); Dir = $d }
    }
}

# ---- part 1a: sign-ins ----
# Events of one log: the time and the data by position, never the (translated)
# message. $XPath is written here, without single quotes.
function Get-ScEvents([string]$Name, [string]$Log, [string]$XPath, [int]$Seconds) {
    return Invoke-ScQuery $Name $Seconds (@"
try {
    Get-WinEvent -LogName '{0}' -FilterXPath '{1}' -MaxEvents {2} -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{ Id = [int]`$_.Id; T = ([DateTimeOffset]`$_.TimeCreated).ToUnixTimeSeconds(); P = @(`$_.Properties | ForEach-Object { [string]`$_.Value }) }
    }
} catch {
    if ([string]`$_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { }
    elseif ([string]`$_.FullyQualifiedErrorId -like 'NoMatchingLogsFound*') { throw 'RH-NOLOG' }
    else { throw }
}
"@.Replace('{0}', $Log).Replace('{1}', $XPath).Replace('{2}', [string]$ScEvMax))
}
# An address as text, or 'local': this computer itself, or none given.
function Get-ScAddr([string]$s) {
    $a = $null
    $s = ($s.Trim() -replace '%.*\z', '')
    if ($s -notmatch '[.:]' -or -not [Net.IPAddress]::TryParse($s, [ref]$a)) { return 'local' }
    if ($a.IsIPv4MappedToIPv6) { $a = $a.MapToIPv4() }
    if ([Net.IPAddress]::IsLoopback($a) -or $a.Equals([Net.IPAddress]::Any) -or $a.Equals([Net.IPAddress]::IPv6Any)) { return 'local' }
    return $a.ToString()
}
function Get-ScAuditLogon {     # 0 to 3: 1 successes, 2 failures recorded; $null unknown
    # auditpol prints translated words, but its backup file has the setting as a number.
    $r = Invoke-ScQuery 'audit' 30 @"
`$f = Join-Path `$env:TEMP 'rh-audit.csv'
try {
    `$null = & (Join-Path `$env:WINDIR 'System32\auditpol.exe') /backup "/file:`$f"
    Get-Content -LiteralPath `$f -ErrorAction Stop | Where-Object { `$_ -like '*{0CCE9215-69AE-11D9-BED3-505054503030}*' }
} finally { Remove-Item -LiteralPath `$f -Force -ErrorAction SilentlyContinue }
"@
    if ($r.Ok) { foreach ($l in @($r.Out)) { if ([string]$l -match ',\s*([0-9])\s*\z') { return ([int]$Matches[1] -band 3) } } }
    return $null
}
function Invoke-ScSignin {
    $win = '[timediff(@SystemTime) <= {0}]' -f ([long]$ScWin * 86400000)
    $sec = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'
    $now = Get-RhNow
    # Is there a log to read, and does it record sign-ins and failures?
    $old = Invoke-ScQuery 'oldest' 60 "Get-WinEvent -LogName 'Security' -Oldest -MaxEvents 1 -ErrorAction Stop | ForEach-Object { ([DateTimeOffset]`$_.TimeCreated).ToUnixTimeSeconds() }"
    if (-not $old.Ok -or @($old.Out).Count -lt 1) {
        if ($old.Ok -or $old.Err -ne 'timeout') { Add-ScGap 'signin' 'no_log' 'unavailable' } else { Add-ScGap 'signin' 'timeout' 'unavailable' }
    } elseif ([long]@($old.Out)[0] -gt ($now - ($ScWin - 1) * 86400)) { Add-ScGap 'signin' 'log_short' }
    # The System log says which other logs were cleared: short, it may have lost that.
    $old = Invoke-ScQuery 'oldest_system' 60 "Get-WinEvent -LogName 'System' -Oldest -MaxEvents 1 -ErrorAction Stop | ForEach-Object { ([DateTimeOffset]`$_.TimeCreated).ToUnixTimeSeconds() }"
    if (-not $old.Ok -or @($old.Out).Count -lt 1) { Add-ScGap 'signin' $(if (-not $old.Ok -and $old.Err -eq 'timeout') { 'timeout' } else { 'no_log' }) }
    elseif ([long]@($old.Out)[0] -gt ($now - ($ScWin - 1) * 86400)) { Add-ScGap 'signin' 'log_short' }
    $aud = Get-ScAuditLogon
    if ($null -eq $aud) { Add-ScGap 'signin' 'audit_unknown' } elseif ($aud -ne 3) { Add-ScGap 'signin' 'audit_off' }
    $read = { param($name, $log, $xp, $secs)
        $r = Get-ScEvents $name $log $xp $secs
        if (-not $r.Ok) { Add-ScQueryGap 'signin' $r }
        elseif (@($r.Out).Count -ge $ScEvMax) { Add-ScGap 'signin' 'log_capped' }
        return $r }
    # 4625: a failed sign-in (TargetUserName 5, IpAddress 19).
    $fail = @{}
    $r = & $read 'failed' 'Security' ('*[System[(EventID=4625) and TimeCreated' + $win + ']]') 120
    foreach ($e in @($r.Out)) {
        if (@($e.P).Count -lt 20) { continue }
        $a = Get-ScAddr $e.P[19]
        if (-not $fail.ContainsKey($a)) { $fail[$a] = New-Object System.Collections.Generic.List[long] }
        $fail[$a].Add([long]$e.T)
    }
    foreach ($a in @($fail.Keys)) { $fail[$a].Sort(); if ($fail[$a].Count -ge 10) { Add-ScFind 'signin.failed_burst' $a $fail[$a].Count $fail[$a][$fail[$a].Count - 1] } }
    # 4624 over the network (3) or Remote Desktop (10): TargetUserSid 4, name 5, domain 6, type 8, IpAddress 18.
    $good = New-Object System.Collections.ArrayList
    $r4 = & $read 'signins' 'Security' ('*[System[(EventID=4624) and TimeCreated' + $win + '] and EventData[(Data[@Name="LogonType"]="3") or (Data[@Name="LogonType"]="10")]]') 150
    foreach ($e in @($r4.Out)) {
        if (@($e.P).Count -lt 19 -or @('3', '10') -cnotcontains $e.P[8]) { continue }
        if ($e.P[4] -cnotmatch '^S-1-(5-21|12-1)-' -or $e.P[5].EndsWith('$') -or -not $e.P[18].Trim(' -')) { continue }     # people only
        [void]$good.Add(@{ T = [long]$e.T; User = $e.P[5]; Who = ($e.P[6] + '\' + $e.P[5]); Addr = (Get-ScAddr $e.P[18]); Admin = ($e.P[4] -cmatch '^S-1-5-21-.*-500\z') })
    }
    # Remote Desktop sessions: 21 signed in, 25 reconnected (user, session, address; this computer's own say LOCAL, translated).
    $r2 = & $read 'sessions' $sec ('*[System[(EventID=21 or EventID=25) and TimeCreated' + $win + ']]') 60
    foreach ($e in @($r2.Out)) {
        if (@($e.P).Count -lt 3) { continue }
        $a = Get-ScAddr $e.P[2]; if ($a -ceq 'local') { continue }
        [void]$good.Add(@{ T = [long]$e.T; User = $e.P[0].Substring($e.P[0].LastIndexOf('\') + 1); Who = $e.P[0]; Addr = $a; Admin = $false })
    }
    $src = @{}
    foreach ($g in $good) {
        $sub = '{0} from {1}' -f (Get-ScText $g.User 100), $g.Addr
        if ($fail.ContainsKey($g.Addr)) {
            $n = 0; foreach ($t in $fail[$g.Addr]) { if ($t -gt $g.T) { break }; if ($t -ge $g.T - 3600) { $n++ } }
            if ($n -ge 10) { Add-ScFind 'signin.success_after_failures' $sub 1 $g.T }
        }
        if ($g.Addr -ceq 'local') { continue }
        if ($g.Admin) { Add-ScFind 'signin.admin_remote' $sub 1 $g.T }
        $src[$g.Who.ToLowerInvariant() + '|' + $g.Addr] = $sub
    }
    # A source list is only complete, and so a baseline, when both logs were read.
    if ($r4.Ok -and $r2.Ok) { Add-ScItems 'signin' 'signin.new_source' 'source' '' @($src.Keys | ForEach-Object { @{ Key = $_; Sub = $src[$_] } }) }
    # A cleared log: 1102 in Security itself, 104 in System for any other (its name third).
    $r = & $read 'cleared' 'Security' ('*[System[Provider[@Name="Microsoft-Windows-Eventlog"] and (EventID=1102) and TimeCreated' + $win + ']]') 60
    foreach ($e in @($r.Out)) { Add-ScFind 'signin.log_cleared' 'Security' 1 $e.T }
    $r = & $read 'cleared_system' 'System' ('*[System[Provider[@Name="Microsoft-Windows-Eventlog"] and (EventID=104) and TimeCreated' + $win + ']]') 60
    foreach ($e in @($r.Out)) { $n = 'System'; if (@($e.P).Count -ge 3 -and $e.P[2]) { $n = $e.P[2] }; Add-ScFind 'signin.log_cleared' $n 1 $e.T }
}

# ---- part 1b: accounts (by SID; names are translated) ----
function Invoke-ScAccount {
    $r = Invoke-ScQuery 'users' 30 'Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True" -ErrorAction Stop | Select-Object Name, SID, Disabled'
    if ($r.Ok) {
        $u = @($r.Out)
        foreach ($x in $u) { if ([string]$x.SID -cmatch '^S-1-5-21-.*-501\z' -and $x.Disabled -eq $false) { Add-ScFind 'account.guest_enabled' 'guest' } }
        Add-ScItems 'account' 'account.new_user' 'user' '' @($u | ForEach-Object { @{ Key = [string]$_.SID; Sub = [string]$_.Name } })
    } else { Add-ScQueryGap 'account' $r }
    # Through ADSI: Get-LocalGroupMember fails as a whole on one deleted account in the group.
    $r = Invoke-ScQuery 'admins' 30 @"
`$n = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value
`$g = [ADSI]('WinNT://./' + `$n.Substring(`$n.LastIndexOf('\') + 1) + ',group')
foreach (`$m in @(`$g.psbase.Invoke('Members'))) {
    `$t = `$m.GetType()
    `$b = [byte[]]`$t.InvokeMember('objectSid', 'GetProperty', `$null, `$m, `$null)
    [pscustomobject]@{ SID = (New-Object Security.Principal.SecurityIdentifier(`$b, 0)).Value; Name = [string]`$t.InvokeMember('Name', 'GetProperty', `$null, `$m, `$null) }
}
"@
    if ($r.Ok -and @($r.Out).Count -ge 1) { Add-ScItems 'account' 'account.new_admin' 'admin' '' @($r.Out | ForEach-Object { @{ Key = [string]$_.SID; Sub = [string]$_.Name } }) }
    else { Add-ScQueryGap 'account' $r }
}

# ---- part 1c: what starts by itself ----
# The files a command names, local paths only: @{ Prog = the program; All = every path }. Nothing is run or looked up.
# One spelling for a path on a drive letter: backslashes, one at a time, no "." or "..", and no dots or blanks
# at the end of a name (Windows drops them). Anything else is given back as it is.
function Get-ScPlainPath([string]$Path) {
    $p = $Path -ireplace '^(\\\\[?.]\\|\\\?\?\\)(?=[a-z]:)', ''
    if ($p -cnotmatch '^[A-Za-z]:[\\/]') { return $Path }
    $l = New-Object System.Collections.ArrayList
    foreach ($n in $p.Substring(3).Split([char[]]'\/')) {
        if ($n -ceq '..') { if ($l.Count -gt 0) { $l.RemoveAt($l.Count - 1) }; continue }
        $n = $n.TrimEnd(' ', '.'); if ($n) { [void]$l.Add($n) }
    }
    return $p.Substring(0, 2) + '\' + ($l.ToArray() -join '\')
}
# A person's variables, and the computer's own; never those of this process (SYSTEM has others, and its TEMP
# is the run's). A name the person has set to something else stays as it is, and so does an unknown one.
function Expand-ScText([string]$Text, [string]$Home1) {
    if (-not $Text.Contains('%')) { return $Text }
    $w = Get-ScWinDir; $d = $w.Substring(0, 2); $set = $script:Sc.Env; $v = @{ SYSTEMROOT = $w; WINDIR = $w; SYSTEMDRIVE = $d; PROGRAMDATA = "$d\ProgramData"; ALLUSERSPROFILE = "$d\ProgramData"; PUBLIC = "$d\Users\Public"; TEMP = "$w\Temp"; TMP = "$w\Temp" }
    foreach ($n in 'ProgramData', 'Public') { $x = [Environment]::GetEnvironmentVariable($n); if ($x) { $v[$n.ToUpperInvariant()] = $x; if ($n -ceq 'ProgramData') { $v['ALLUSERSPROFILE'] = $x } } }
    foreach ($n in 'ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432', 'CommonProgramFiles') { $x = [Environment]::GetEnvironmentVariable($n); if ($x) { $v[$n.ToUpperInvariant()] = $x } }
    if ($Home1) {
        $v['USERPROFILE'] = $Home1; $v['APPDATA'] = "$Home1\AppData\Roaming"; $v['LOCALAPPDATA'] = "$Home1\AppData\Local"; $v['TEMP'] = $v['TMP'] = "$Home1\AppData\Local\Temp"
        $v['USERNAME'] = Split-Path -Leaf $Home1; $v['HOMEDRIVE'] = $Home1.Substring(0, 2); $v['HOMEPATH'] = $Home1.Substring(2)
    }
    return [regex]::Replace($Text, '%([^%\x00-\x1f]{1,64})%', {
            param($m) $n = $m.Groups[1].Value.ToUpperInvariant(); $x = $v[$n]
            if ($Home1 -and $set.ContainsKey($n)) {
                $own = [string]$set[$n]; if (@('TEMP', 'TMP') -cnotcontains $n) { return $m.Value }
                return [regex]::Replace($own, '(?i)%USERPROFILE%', { $Home1 })
            }
            if (-not $x) { try { $x = [Environment]::GetEnvironmentVariable($n, 'Machine') } catch { } }
            if ($x) { return [string]$x } else { return $m.Value }
        })
}
function Get-ScCommandPaths([string]$Cmd, [string]$Home1) {
    $w = Get-ScWinDir; $c = $Cmd.Trim()
    if ($c.Length -gt 4096) { $c = $c.Substring(0, 4096) }
    $c = Expand-ScText $c $Home1
    $c = $c -ireplace '^("?)(\\\?\?\\|\\\\[?.]\\)', '$1' -ireplace '^("?)\\?SystemRoot\\', ('$1' + $w.Replace('$', '$$') + '\') -ireplace '^("?)system32\\', ('$1' + $w.Replace('$', '$$') + '\System32\')
    $ext = 'exe|com|scr|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|dll|msi|lnk|py|jar'; $dr = '(?:[A-Za-z]:\\|(?<![A-Za-z])[A-Za-z]:/)'
    $all = New-Object System.Collections.ArrayList; $prog = ''
    foreach ($m in [regex]::Matches($c, ('"({1}[^"]+)"|({1}[^"<>|*?]*?\.(?:{0}))(?=[\s",;]|\z)' -f $ext, $dr), 'IgnoreCase')) {
        $p = $m.Groups[1].Value; if (-not $p) { $p = $m.Groups[2].Value }
        $p = Get-ScPlainPath $p; if (-not (Test-ScLocalPath $p)) { continue }
        if ($all.Count -eq 0 -and -not $c.Substring(0, $m.Index).Trim('"', ' ')) { $prog = $p }
        [void]$all.Add($p)
    }
    return @{ Prog = $prog; All = $all.ToArray() }
}
# A temporary folder, or one where every account may write.
function Test-ScTempPath([string]$Path) {
    $w = [regex]::Escape((Get-ScWinDir))
    return ($Path -imatch ('^(' + $w + '\\(Temp|Tasks|tracing|debug\\WIA|System32\\spool\\drivers\\color|System32\\Tasks|SysWOW64\\Tasks|Registration\\CRMLog)|[A-Z]:\\(Temp|Tmp|PerfLogs|\$Recycle\.Bin|Users\\Public)|[A-Z]:\\Users\\[^\\]+\\AppData\\Local\\Temp)\\'))
}
# Notes the files a startup item names: temporary folder, and the signature (checked later).
function Add-ScCommand([string]$Cmd, [string]$Home1, [bool]$Sign) {
    if ($Cmd.Length -gt 4096) { Add-ScGap 'persist' 'too_many' }     # the rest of it is not looked at
    $p = Get-ScCommandPaths $Cmd $Home1
    foreach ($x in $p.All) {
        if (Test-ScTempPath $x) { Add-ScFind 'persist.temp_path' $x }
        if (-not $Sign -or $x -cne $p.Prog) { continue }
        if ($script:Sc.Left.Files -lt 1) { Add-ScGap 'persist' 'too_many'; continue }
        $script:Sc.Left.Files--; [void]$script:Sc.Targets.Add($x)
    }
}
# "<type> <base64>" as sshd reads it: white space inside the base64 does not count, the type may be a
# short name, and the key itself has to say the same type. -> "<type> SHA256:<fingerprint>", or ''.
function Read-ScSshKey([string]$Text) {
    if ($Text -cnotmatch '\A([^ \t]+)[ \t]+([^ \t]+)') { return '' }
    $ty = $Matches[1]; $b64 = $Matches[2] -replace '[\r\n\f\v]', ''
    if ($b64 -cnotmatch '\A[A-Za-z0-9+/]{16,}={0,2}\z') { return '' }
    try { $b = [Convert]::FromBase64String($b64) } catch { return '' }
    if ($b.Length -lt 8 -or $b[0] -ne 0 -or $b[1] -ne 0 -or $b[2] -ne 0 -or $b[3] -lt 1 -or $b[3] -gt 100 -or $b.Length -le 4 + $b[3]) { return '' }
    $in = [Text.Encoding]::ASCII.GetString($b, 4, $b[3]); if ($in -cnotmatch '\A[A-Za-z0-9@._-]+\z') { return '' }
    $short = @{ 'rsa' = 'ssh-rsa'; 'rsa-sha2-256' = 'ssh-rsa'; 'rsa-sha2-512' = 'ssh-rsa'; 'dsa' = 'ssh-dss'; 'ed25519' = 'ssh-ed25519'; 'ecdsa' = 'ecdsa-sha2-'; 'ed25519-sk' = 'sk-ssh-ed25519'; 'ecdsa-sk' = 'sk-ecdsa-sha2-' }
    if ($ty -cne $in -and -not ($short.ContainsKey($ty) -and $in.StartsWith($short[$ty], [StringComparison]::Ordinal))) { return '' }
    return '{0} SHA256:{1}' -f $in, [Convert]::ToBase64String((Get-RhSha256 $b)).TrimEnd('=')
}
# The keys of an authorized_keys file: @{ Id; Opt }, by sshd's own rules: a key from the start of the line, else
# options up to the first blank outside quotes (\" is no quote) and a key right after them. A line that is no
# comment and gives no key is a gap. Only the fingerprint is ever reported.
function Get-ScSshKeys([string]$Path) {
    $f = Get-ScFile $Path 'persist'; if ($null -eq $f) { return }
    if ($f.Length -gt 262144) { throw 'RH-TOO-LARGE' }
    foreach ($l in (Invoke-ScFile 20 'param($p, $n) [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes($p))' $Path).Split("`n")) {
        if ((Get-ScLeft 30) -lt 1) { throw 'RH-TIMEOUT' }
        $z = $l.IndexOf([char]0); if ($z -ge 0) { Add-ScGap 'persist' 'unreadable'; $l = $l.Substring(0, $z) }
        if (-not $l.Trim()) { continue }
        $l = $l.TrimStart(' ', "`t"); if ($l[0] -eq '#') { continue }
        $id = Read-ScSshKey $l; $opt = ''
        if (-not $id) {
            $opt = [regex]::Match($l, '\A(?>(?:\\"|"(?>(?:\\"|[^"])*)"|[^ \t"])*)').Value
            $id = ''; if ($opt.Length -lt $l.Length -and $l[$opt.Length] -ne '"') { $id = Read-ScSshKey $l.Substring($opt.Length).TrimStart(' ', "`t") }
        }
        if ($id) { @{ Id = $id; Opt = $opt } } else { Add-ScGap 'persist' 'unreadable' }
    }
}
# The subject name of a certificate as the registry keeps it: records of
# (id, 1, length, data), little-endian; 32 is the certificate itself.
function Get-ScCertName([byte[]]$Blob) {
    $i = 0; if ($Blob.Length -gt 65536) { return '' }
    while ($i + 12 -le $Blob.Length) {
        $id = [BitConverter]::ToUInt32($Blob, $i); $n = [BitConverter]::ToUInt32($Blob, $i + 8); $i += 12
        if ($n -gt $Blob.Length - $i) { break }
        if ($id -eq 32) {
            $der = New-Object byte[] $n; [Array]::Copy($Blob, $i, $der, 0, [int]$n)
            $c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (, $der)
            return $c.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
        }
        $i += [int]$n
    }
    return ''
}
# The limits start again: for this computer, and for each person.
function Start-ScGroup($Lim) { $script:Sc.Lim = $Lim; $script:Sc.Hung = 0; $script:Sc.Left = @{ Files = $Lim.Files; Hash = [long]$Lim.Hash; Sign = [long]$Lim.Sign } }
# A list being read. Full = it was read to its end, or to its limit (what is past that is new next time).
function New-ScList { return @{ L = (New-Object System.Collections.ArrayList); Full = $true } }
# Asked before every item: room and time for another one? What is in the list is judged whatever the answer.
function Test-ScRoom($List) {
    if ((Get-ScLeft 30) -lt 1) { Add-ScGap 'persist' 'timeout'; $List.Full = $false; return $false }
    if ($List.L.Count -ge $script:Sc.Lim.Items) { Add-ScGap 'persist' 'too_many'; return $false }
    return $true
}
# One step of several: what stops it is a gap, and the others go on. $List is then not complete.
function Invoke-ScStep([scriptblock]$Body, $List = @{}) { try { & $Body } catch { $List.Full = $false; Add-ScFileGap $_ } }
# One of $Parts equal parts of the time that is left, but 10 seconds at least.
function Invoke-ScSlice([int]$Parts, [scriptblock]$Body) {
    $end = $script:Sc.PartEnd; $now = [DateTime]::UtcNow
    $mine = $now.AddSeconds([Math]::Max(10, (Get-ScLeft 100000) / $Parts)); if ($mine -lt $end) { $script:Sc.PartEnd = $mine }
    try { & $Body } catch { Add-ScFileGap $_ } finally { $script:Sc.PartEnd = $end }
}
# Run keys and the root certificates somebody added (Windows' own list is kept elsewhere: AuthRoot).
function Add-ScRegistry([string]$Root, [string]$Scope, [string]$Home1, [string]$Label) {
    $it = New-ScList
    foreach ($rk in 'Software\Microsoft\Windows\CurrentVersion\Run', 'Software\Microsoft\Windows\CurrentVersion\RunOnce', 'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce', 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run') {
        Invoke-ScStep {
            $v = Get-ScRegValues ($Root + '\' + $rk); if ($null -eq $v) { return }
            foreach ($n in @($v.Keys)) {
                if (-not (Test-ScRoom $it)) { break }
                # There, but it does not answer to its name: a known way to hide one. Never part of the baseline.
                if ([object]::ReferenceEquals($v[$n], $ScOdd)) {
                    $it.Full = $false; Add-ScGap 'persist' 'unreadable'
                    Add-ScFind 'persist.new_startup' ('{0} {1}: a value that cannot be read' -f $Label, (Split-Path -Leaf $rk)); continue
                }
                if ($v[$n] -isnot [string]) { Add-ScGap 'persist' 'unreadable'; $it.Full = $false; continue }     # Windows starts text only
                $d = $v[$n]; if (-not $d) { continue }
                [void]$it.L.Add(@{ Key = "$rk|$n|$d"; Sub = ('{0} {1}: {2}' -f $Label, (Split-Path -Leaf $rk), $n) })
                Add-ScCommand $d $Home1 $true
            }
        } $it
    }
    if ((Get-ScLeft 30) -lt 1) { [void](Test-ScRoom $it) }
    Add-ScItems 'persist' 'persist.new_startup' 'run' $Scope $it.L.ToArray() $it.Full
    $it = New-ScList
    $stores = @('SOFTWARE\Microsoft\SystemCertificates\Root\Certificates', 'SOFTWARE\Policies\Microsoft\SystemCertificates\Root\Certificates')
    if (-not $Scope) { $stores += 'SOFTWARE\Microsoft\EnterpriseCertificates\Root\Certificates' }
    foreach ($st in $stores) {
        Invoke-ScStep {
            foreach ($tp in @(Get-ScRegKeys ($Root + '\' + $st))) {
                if (-not $tp) { $it.Full = $false; Add-ScGap 'persist' 'unreadable'; continue }
                if (-not (Test-ScRoom $it)) { break }
                $cn = ''; try { $cn = Get-ScCertName ([byte[]](Get-ScReg ($Root + '\' + $st + '\' + $tp) 'Blob')) } catch { }
                if (-not $cn) { $cn = 'certificate ' + $tp }
                [void]$it.L.Add(@{ Key = $tp; Sub = $cn })
            }
        } $it
    }
    Add-ScItems 'persist' 'persist.new_root_cert' 'root_cert' $Scope $it.L.ToArray() $it.Full
}
# The Startup folders: where it always is, and where the registry ($Root) says it is. One that is not on a
# drive of this computer, or has a variable nobody knows, is not opened: that is a gap, and an item.
function Add-ScStartup([string]$Folder, [string]$Scope, [string]$Home1, [string]$Root = '', [string]$Label = '') {
    $it = New-ScList; $dirs = New-Object System.Collections.ArrayList; [void]$dirs.Add($Folder)
    if ($Root) {
        foreach ($k in 'User Shell Folders', 'Shell Folders') {
            foreach ($n in 'Startup', 'Common Startup') {
                Invoke-ScStep {
                    $v = Get-ScRegValues ($Root + '\Software\Microsoft\Windows\CurrentVersion\Explorer\' + $k) $n; if ($null -eq $v) { return }
                    foreach ($x in @($v.Keys | Where-Object { $_ -ieq $n -or [object]::ReferenceEquals($v[$_], $ScOdd) })) {
                        $d = $v[$x]; if ($d -is [string] -and -not $d.Trim()) { continue }
                        if ($d -isnot [string]) { $it.Full = $false; Add-ScGap 'persist' 'unreadable'; continue }
                        $d = Get-ScPlainPath (Expand-ScText $d.Trim() $Home1)
                        if ((Test-ScLocalPath $d) -and -not $d.Contains('%')) { if ($dirs -inotcontains $d) { [void]$dirs.Add($d); [void]$it.L.Add(@{ Key = 'folder|' + $d; Sub = ('{0} Startup folder: {1}' -f $Label, $d) }) } }
                        else { Add-ScGap 'persist' 'unreadable'; [void]$it.L.Add(@{ Key = 'folder|' + $d; Sub = ('{0} Startup folder: {1}' -f $Label, $d) }) }
                    }
                } $it
            }
        }
    }
    foreach ($f in @($dirs | ForEach-Object { Get-ScDirItems $_ $it })) {
        if ($f.Name -ieq 'desktop.ini') { continue }
        if (-not (Test-ScRoom $it)) { break }
        $h = ''
        if ([int]$f.Attributes -band 0x440000) { Add-ScGap 'persist' 'cloud_files'; $h = 'cloud|' + $f.LastWriteTimeUtc.Ticks }
        elseif ([int]$f.Attributes -band 0x400) { Add-ScGap 'persist' 'linked'; $h = 'link'; try { $h = 'link|' + (Invoke-ScFile 10 'param($p, $n) [string]@((Get-Item -LiteralPath $p -Force -ErrorAction Stop).Target)[0]' $f.FullName) } catch { Add-ScFileGap $_ } }
        elseif ($f -is [IO.FileInfo]) {
            # Never read in full: known by size and time instead, and said so.
            $h = '{0}|{1}' -f $f.Length, $f.LastWriteTimeUtc.Ticks; $n = [Math]::Min($f.Length, $ScHashMax)
            if ($n -gt $script:Sc.Left.Hash) { Add-ScGap 'persist' 'too_many' }
            else {
                $script:Sc.Left.Hash -= $n
                if ($f.Length -gt $n) { Add-ScGap 'persist' 'too_many' }
                try { $h = '{0}|{1}' -f $f.Length, (Get-ScHeadHash $f.FullName $n) } catch { $h = 'unread'; Add-ScFileGap $_ }
            }
        }
        [void]$it.L.Add(@{ Key = $f.FullName + '|' + $h; Sub = $f.FullName })
        Add-ScCommand ('"' + $f.FullName + '"') $Home1 $true
    }
    Add-ScItems 'persist' 'persist.new_startup' 'startup' $Scope $it.L.ToArray() $it.Full
}
function Add-ScKeys([string]$File, [string]$Scope, [string]$Name) {
    $it = New-ScList; $r = Get-ScItem $File; if ($r.Why -and $r.Why -cne 'none') { $it.Full = $false }
    try {
        foreach ($k in @(Get-ScSshKeys $File)) {
            if (-not (Test-ScRoom $it)) { break }
            # Other options (from=, command=) are other access: new again.
            [void]$it.L.Add(@{ Key = $k.Id + '|' + $k.Opt; Sub = ('{0}: {1}' -f (Get-ScText $Name 60), $k.Id) })
        }
    } catch { $it.Full = $false; Add-ScFileGap $_ }
    Add-ScItems 'persist' 'persist.new_ssh_key' 'ssh_key' $Scope $it.L.ToArray() $it.Full
}
function Add-ScExtensions($Person) {
    $it = New-ScList
    foreach ($b in @(@('Chrome', 'Google\Chrome\User Data'), @('Edge', 'Microsoft\Edge\User Data'), @('Brave', 'BraveSoftware\Brave-Browser\User Data'), @('Chromium', 'Chromium\User Data'))) {
        foreach ($pf in @(Get-ScDirItems (Join-Path $Person.Dir ('AppData\Local\' + $b[1])) $it)) {
            if ($pf.Name -cnotmatch '^(Default|Profile [0-9]{1,3})\z') { continue }
            if (-not (Test-ScRoom $it)) { break }
            foreach ($x in @(Get-ScDirItems (Join-Path $pf.FullName 'Extensions') $it)) {
                if ($x.Name -cnotmatch '^[a-p]{32}\z') { continue }
                if (-not (Test-ScRoom $it)) { break }
                [void]$it.L.Add(@{ Key = $b[0] + '|' + $x.Name; Sub = ('{0}: {1}' -f $b[0], $x.Name) })
            }
        }
    }
    foreach ($pf in @(Get-ScDirItems (Join-Path $Person.Dir 'AppData\Roaming\Mozilla\Firefox\Profiles') $it)) {
        if (-not (Test-ScRoom $it)) { break }
        foreach ($x in @(Get-ScDirItems (Join-Path $pf.FullName 'extensions') $it)) {
            if ($x.Name -cnotmatch '^(.{1,100})\.xpi\z') { continue }
            $n = $Matches[1]; if (-not (Test-ScRoom $it)) { break }
            [void]$it.L.Add(@{ Key = 'Firefox|' + $n; Sub = ('Firefox: {0}' -f $n) })
        }
    }
    Add-ScItems 'persist' 'persist.new_extension' 'extension' $Person.Sid $it.L.ToArray() $it.Full
}
# Signatures of the programs that start by themselves, each once: those noted since the last call.
function Test-ScSignatures {
    while ($script:Sc.SigAt -lt $script:Sc.Targets.Count) {
        $p = $script:Sc.Targets[$script:Sc.SigAt]; $script:Sc.SigAt++
        if ($script:Sc.SigDone.ContainsKey($p) -or $p -inotmatch '\.(exe|dll|scr|com|ps1|vbs|js|msi)\z') { continue }
        $script:Sc.SigDone[$p] = 1
        if ((Get-ScLeft 30) -lt 1) { Add-ScGap 'persist' 'timeout'; $script:Sc.SigAt = $script:Sc.Targets.Count; return }
        $f = Get-ScFile $p 'persist'; if ($null -eq $f) { continue }
        if ($f.Length -gt $ScSignMax -or $f.Length -gt $script:Sc.Left.Sign) { Add-ScGap 'persist' 'too_many'; continue }
        $script:Sc.Left.Sign -= $f.Length
        try { if ((Get-ScSignature $p) -cne 'Valid') { Add-ScFind 'persist.unsigned_startup' $p } } catch { Add-ScFileGap $_ }
    }
}
# The scheduled tasks as Windows itself keeps them: ID -> path and name ('' when it cannot be read).
$ScTaskKey = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks'
function Get-ScTaskPaths {
    $h = @{}
    foreach ($g in @(Get-ScRegKeys $ScTaskKey)) { $h[$g] = ''; if ($g) { try { $h[$g] = [string](Get-ScReg "$ScTaskKey\$g" 'Path') } catch { if ([string]$_.Exception.Message -like '*RH-TIMEOUT*') { throw } } } }
    return $h
}
# This computer first: what one person has in their own folders cannot take its time, its room in the
# list or its place in the report. Then each person, with an equal part of the time that is left.
function Invoke-ScPersist {
    $w = Get-ScWinDir
    Start-ScGroup $ScLimM
    Invoke-ScStep { Add-ScRegistry 'HKLM' '' '' 'HKLM' }
    Invoke-ScStep { Add-ScStartup (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp') '' '' 'HKLM' 'HKLM' }
    Invoke-ScStep { Add-ScKeys (Join-Path $env:ProgramData 'ssh\administrators_authorized_keys') '' 'administrators' }
    # WMI consumers that run a program or a script: Windows itself has none.
    foreach ($c in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer') {
        $r = Invoke-ScQuery 'wmi' 30 "Get-CimInstance -Namespace root/subscription -ClassName $c -ErrorAction Stop | Select-Object Name"
        if ($r.Ok) { foreach ($x in @($r.Out)) { Add-ScFind 'persist.wmi_consumer' $x.Name } } else { Add-ScQueryGap 'persist' $r }
    }
    # A program replaced by its "debugger", and what Windows starts at sign-in.
    foreach ($kv in @(@('HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'Debugger'), @('HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'Debugger'),
            @('HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit', 'MonitorProcess'))) {
        Invoke-ScStep {
            foreach ($n in @(Get-ScRegKeys $kv[0])) {
                if ((Get-ScLeft 30) -lt 1) { Add-ScGap 'persist' 'timeout'; break }
                if (-not $n) { Add-ScGap 'persist' 'unreadable'; continue }
                Invoke-ScStep { if ([string](Get-ScReg ($kv[0] + '\' + $n) $kv[1])) { Add-ScFind 'persist.image_hijack' $n } }
            }
        }
    }
    $wl = $null; try { $wl = Get-ScRegValues 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' } catch { }
    if ($null -eq $wl) { Add-ScGap 'persist' 'unreadable' } else {
        $sh = ([string]$wl['Shell']).Trim(); $ui = [Environment]::ExpandEnvironmentVariables([string]$wl['Userinit']).Trim(' ', ',')
        if ($sh -and $sh -ine 'explorer.exe') { Add-ScFind 'persist.image_hijack' 'Winlogon Shell' }
        if ($ui -and @("$w\system32\userinit.exe", 'userinit.exe', 'userinit') -inotcontains $ui) { Add-ScFind 'persist.image_hijack' 'Winlogon Userinit' }
    }
    # Services. A service made for each sign-in ends in a number of its own.
    $r = Invoke-ScQuery 'services' 60 'Get-CimInstance Win32_Service -ErrorAction Stop | Select-Object Name, PathName, StartMode'
    if ($r.Ok) {
        $it = New-ScList
        foreach ($s in @($r.Out)) {
            if (-not (Test-ScRoom $it)) { break }
            $n = [string]$s.Name -replace '_[0-9a-f]{4,8}\z', ''
            [void]$it.L.Add(@{ Key = $n + '|' + [string]$s.PathName; Sub = $n })
            Add-ScCommand ([string]$s.PathName) '' ([string]$s.StartMode -eq 'Auto')
        }
        Add-ScItems 'persist' 'persist.new_service' 'service' '' $it.L.ToArray() $it.Full
    } else { Add-ScQueryGap 'persist' $r }
    Invoke-ScSlice 3 { Test-ScSignatures }
    # Scheduled tasks (this client's own two aside: known name, and a file in this folder). Last:
    # any person can make tasks.
    $reg = $null; try { $reg = Get-ScTaskPaths; if ($reg.Count -eq 0) { throw 'none' } } catch { Add-ScFileGap $_ }
    $r = Invoke-ScQuery 'tasks' 90 $RhRead.tasks
    if ($r.Ok) {
        $it = New-ScList; $had = @{}; foreach ($t in @($r.Out)) { $had[[string]$t.TaskPath + [string]$t.TaskName] = 1 }
        # A task Windows has and does not show, not even to SYSTEM: asked twice, it may just have been deleted.
        if ($null -ne $reg) {
            foreach ($g in @($reg.Keys)) {
                $n = $reg[$g]; if ($n -and $had.ContainsKey($n)) { continue }
                $now = $null; try { $now = Get-ScReg "$ScTaskKey\$g" 'Path' } catch { }
                if ($n -and $null -eq $now) { continue }
                Add-ScGap 'persist' 'unreadable'; if ($n) { [void]$it.L.Add(@{ Key = $n + '|hidden'; Sub = $n }) }
            }
        }
        foreach ($t in @($r.Out)) {
            if (-not (Test-ScRoom $it)) { break }
            $n = [string]$t.TaskPath + [string]$t.TaskName; $cmds = @()
            foreach ($a in @($t.Actions)) { if ($null -ne $a) { $cmds += ('{0} {1} {2}' -f $(if ([string]$a.Execute -match '\s' -and -not ([string]$a.Execute).StartsWith('"')) { '"' + [string]$a.Execute + '"' } else { [string]$a.Execute }), [string]$a.Arguments, [string]$a.ClassId).Trim() } }
            if (@("\$TunnelTask", "\$GuardTask") -contains $n -and $cmds.Count -eq 1 -and $cmds[0].IndexOf($Dir + '\', [StringComparison]::OrdinalIgnoreCase) -ge 0) { continue }
            [void]$it.L.Add(@{ Key = $n + '|' + ($cmds -join '|'); Sub = $n })
            foreach ($c in $cmds) { Add-ScCommand $c '' $false }
        }
        Add-ScItems 'persist' 'persist.new_task' 'task' '' $it.L.ToArray() $it.Full
    } else { Add-ScQueryGap 'persist' $r }
    Start-ScGroup $ScLimP
    $people = @(Get-ScProfiles); $left = $people.Count
    Start-ScPeople ($left -gt 0 -or @(Get-ScRegKeys $ScProfileKey).Count -gt 0)     # Windows' own accounts are always listed
    foreach ($p in $people) {
        Save-ScDraft 'persist'
        Start-ScGroup $ScLimP
        Invoke-ScSlice $left {
            # Only a signed-in person's registry is loaded, and loading another one would change it.
            $hive = 'HKU\' + $p.Sid; $script:Sc.Who = $p.Sid; $script:Sc.Env = @{}; $on = $true
            Invoke-ScStep { $script:HiveOn = $true; $script:HiveOn = Test-ScRegKey $hive }; $on = $script:HiveOn
            if ($on) {
                Invoke-ScStep { $e = Get-ScRegValues "$hive\Environment"; if ($null -ne $e) { foreach ($n in @($e.Keys)) { if ($e[$n] -is [string]) { $script:Sc.Env[$n.ToUpperInvariant()] = $e[$n] } } } }
                Invoke-ScStep { Add-ScRegistry $hive $p.Sid $p.Dir $p.Name }
            } else { Invoke-ScStep { Test-ScSignedOut $p } }
            # A file of this name takes the place of a person's registry at the next sign-in.
            Invoke-ScStep {
                $m = Join-Path $p.Dir 'NTUSER.MAN'; $i = Get-ScItem $m
                if ($i.Item) { Add-ScFind 'persist.new_startup' $m } elseif ($i.Why -cne 'none') { Add-ScGap 'persist' $i.Why }
            }
            Invoke-ScStep { Add-ScStartup (Join-Path $p.Dir 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup') $p.Sid $p.Dir $(if ($on) { $hive }) $p.Name }
            Invoke-ScStep { Add-ScKeys (Join-Path $p.Dir '.ssh\authorized_keys') $p.Sid $p.Name }
            Invoke-ScStep { Add-ScExtensions $p }
            Test-ScSignatures
        }
        $left--; $script:Sc.Who = ''; $script:Sc.Env = @{}
    }
}
# A person whose registry is not loaded: not looked at, and so said, unless Windows' own list of profiles, which
# only an administrator can change, shows that it was not used for 30 days. The files' dates prove nothing.
function Test-ScSignedOut($Person) {
    $d = Get-ScItem $Person.Dir; if ($d.Why -ceq 'none') { return }     # the profile itself is gone
    $nt = Get-ScItem (Join-Path $Person.Dir 'NTUSER.DAT')
    if ($nt.Why) { Add-ScGap 'persist' $(if ($nt.Why -ceq 'none') { 'unreadable' } else { $nt.Why }) }
    $v = Get-ScRegValues ($ScProfileKey + '\' + $Person.Sid); $t = @()
    foreach ($n in 'Load', 'Unload') {
        $hi = $null; $lo = $null; if ($null -ne $v) { $hi = $v["LocalProfile${n}TimeHigh"]; $lo = $v["LocalProfile${n}TimeLow"] }
        if ($hi -is [int] -and $lo -is [int] -and $hi -gt 0) { $t += (([long]$hi -shl 32) -bor ([long]$lo -band 4294967295)) }
    }
    $old = [DateTime]::UtcNow.AddDays(-30).ToFileTimeUtc()
    if ($t.Count -ne 2 -or $t[0] -gt $old -or $t[1] -gt $old) { Add-ScGap 'persist' 'user_signed_out' }
}
# What is directly in a folder; nothing when it is missing, and a gap when it is a link or cannot be read.
# A person can put any number of files in it, or make the listing hang: what was listed until then counts.
$ScDirText = @"
param(`$p, `$n)
foreach (`$x in (New-Object IO.DirectoryInfo `$p).EnumerateFileSystemInfos()) { if (`$n-- -le 0) { break }; `$null = `$x.Attributes; `$x }
"@
function Get-ScDirItems([string]$Path, $List = @{}) {
    $r = Get-ScItem $Path
    if ($r.Why -ceq 'none') { return }
    if ($r.Item -isnot [IO.DirectoryInfo]) { Add-ScGap 'persist' $(if ($r.Why) { $r.Why } else { 'unreadable' }); $List.Full = $false; return }
    $r = Invoke-ScWork 20 $ScDirText $r.Item.FullName ($ScDirMax + 1)
    if ($r.Late) { Add-ScGap 'persist' 'timeout'; $List.Full = $false }
    elseif ($r.Err) { Add-ScGap 'persist' 'unreadable'; $List.Full = $false }
    if ($r.Out.Count -gt $ScDirMax) { Add-ScGap 'persist' 'too_many' }
    $r.Out | Select-Object -First $ScDirMax
}

# ---- part 1d: settings ----
function Invoke-ScConfig {
    $gap = { param($r) if ($r.Err -ne 'notfound') { Add-ScQueryGap 'config' $r } }     # notfound: this edition does not have it
    $r = Invoke-ScQuery 'firewall' $PsTime $RhRead.firewall
    if ($r.Ok) { foreach ($p in @($r.Out)) { if ([string]$p.Enabled -ne 'True') { Add-ScFind 'config.firewall_off' $p.Name } } } else { Add-ScQueryGap 'config' $r }
    # 0 the Windows volume, 1 another built-in one (2 is removable); protection 0 is off.
    $r = Invoke-ScQuery 'volumes' $PsTime 'Get-CimInstance -Namespace root/cimv2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -ErrorAction Stop | Select-Object DriveLetter, VolumeType, ProtectionStatus'
    if ($r.Ok) { foreach ($v in @($r.Out)) { if ($v.DriveLetter -and [int]$v.VolumeType -in 0, 1 -and [int]$v.ProtectionStatus -eq 0) { Add-ScFind 'config.disk_unencrypted' $v.DriveLetter } } } else { Add-ScQueryGap 'config' $r }
    $au = Get-ScRegValues 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    $wu = Get-ScReg 'HKLM\SYSTEM\CurrentControlSet\Services\wuauserv' 'Start'
    if (($null -ne $au -and ([string]$au['NoAutoUpdate'] -eq '1' -or [string]$au['AUOptions'] -eq '1')) -or [string]$wu -eq '4') { Add-ScFind 'config.auto_updates_off' 'updates' }
    if ((Test-ScRegKey 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
        (Test-ScRegKey 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')) { Add-ScFind 'config.reboot_required' 'restart' }
    # Antivirus: the facts of security.posture.
    if ((Get-ScLeft 200) -lt 150) { Add-ScGap 'config' 'timeout' } else {
        $po = Get-RhPosture; $script:Sc.Posture = $po; $f = $po.Facts
        if (-not $f.Contains('av_state')) { Add-ScGap 'config' 'unreadable' }
        elseif ($f['av_state'] -cne 'on') { Add-ScFind 'config.av_off' 'Microsoft Defender' }
        elseif ($f['av_realtime'] -ceq 'off') { Add-ScFind 'config.av_off' 'Microsoft Defender real-time protection' }
        if ($po.Defender -and $po.Defender -cne 'absent') {
            $r = Invoke-ScQuery 'exclusions' $PsTime $RhRead.preference
            if ($r.Ok) { foreach ($m in @($r.Out)) { foreach ($x in @($m.ExclusionPath) + @($m.ExclusionExtension) + @($m.ExclusionProcess)) { if ($x) { Add-ScFind 'config.av_exclusion' $x } } } } else { & $gap $r }
        }
    }
    $wl = Get-ScRegValues 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    if ($null -ne $wl -and [string]$wl['AutoAdminLogon'] -eq '1') { $n = [string]$wl['DefaultUserName']; if (-not $n) { $n = 'unknown' }; Add-ScFind 'config.auto_login' $n }
    $r = Invoke-ScQuery 'smb' $PsTime $RhRead.smb
    if ($r.Ok) { foreach ($x in @($r.Out)) { if ($x.EnableSMB1Protocol -eq $true) { Add-ScFind 'config.smb1' 'SMBv1' } } } else { & $gap $r }
    $ts = 'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server'; $tp = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    $deny = Get-ScReg $tp 'fDenyTSConnections'; if ($null -eq $deny) { $deny = Get-ScReg $ts 'fDenyTSConnections' }
    $nla = Get-ScReg $tp 'UserAuthentication'; if ($null -eq $nla) { $nla = Get-ScReg "$ts\WinStations\RDP-Tcp" 'UserAuthentication' }
    if ([string]$deny -eq '0' -and [string]$nla -eq '0') { Add-ScFind 'config.rdp_no_nla' 'RDP' }
    if ([string](Get-ScReg 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA') -eq '0') { Add-ScFind 'config.uac_off' 'UAC' }
    if (@('1', '2') -cnotcontains [string](Get-ScReg 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL')) { Add-ScFind 'config.lsa_unprotected' 'LSA' }
    # Programs listening on every address. Above 49151 are the changing ports of Windows' own services.
    $r = Invoke-ScQuery 'listeners' 60 @"
`$n = @{}; foreach (`$p in Get-Process) { `$n[[int]`$p.Id] = `$p.ProcessName }
$($RhRead.tcp) | ForEach-Object { [pscustomobject]@{ Proto = 'tcp'; Addr = [string]`$_.LocalAddress; Port = [int]`$_.LocalPort; Prog = [string]`$n[[int]`$_.OwningProcess] } }
$($RhRead.udp) | Where-Object { `$_.LocalPort -eq 69 } | ForEach-Object { [pscustomobject]@{ Proto = 'udp'; Addr = [string]`$_.LocalAddress; Port = 69; Prog = [string]`$n[[int]`$_.OwningProcess] } }
"@
    if ($r.Ok) {
        $clear = @{ 'tcp/21' = 'ftp'; 'tcp/23' = 'telnet'; 'tcp/513' = 'rsh'; 'tcp/514' = 'rsh'; 'tcp/5900' = 'vnc'; 'udp/69' = 'tftp' }
        foreach ($x in @($r.Out)) {
            $pp = '{0}/{1}' -f $x.Proto, [int]$x.Port
            if ($clear.ContainsKey($pp) -and $x.Addr -notmatch '^(127\.|::1\z)') { Add-ScFind 'config.cleartext_service' $clear[$pp] }
            if (@('0.0.0.0', '::') -ccontains $x.Addr -and $x.Port -le 49151) { Add-ScFind 'config.wide_listener' ('{0} {1}' -f $pp, $x.Prog) }
        }
    } else { Add-ScQueryGap 'config' $r }
}

# ---- part 2: Microsoft Defender ----
function Invoke-ScMalware {
    $po = $script:Sc.Posture; if ($null -eq $po) { $po = Get-RhPosture }
    switch -CaseSensitive ([string]$po.Defender) {
        'absent' { Write-Out 'Microsoft Defender is not on this computer: no malware scan was made.'; Add-ScGap 'malware' 'not_installed' 'unavailable'; return }
        'passive' { Write-Out 'Another antivirus product protects this computer and Microsoft Defender is passive: no malware scan was made.'; Add-ScGap 'malware' 'av_passive' 'unavailable' }
        'off' { Write-Out 'Microsoft Defender is off: no malware scan was made.'; Add-ScGap 'malware' 'av_off' 'unavailable' }
        'on' {
            $type = 'QuickScan'; $word = 'quick'; if ($script:Sc.Level -ceq '3') { $type = 'FullScan'; $word = 'full' }
            $n = (Get-ScLeft 100000) - 200      # the rest is for reading what it found
            if ($n -lt 30) { Add-ScGap 'malware' 'timeout' } else {
                Write-Out ("Microsoft Defender {0} scan: at most {1} minutes. Defender may quarantine what it finds, by this computer's own settings." -f $word, [Math]::Ceiling($n / 60))
                $r = Invoke-RhTimed 'scan' $n "Start-MpScan -ScanType $type -ErrorAction Stop"
                if ($r.Ok) { Write-Out 'The Defender scan finished.' }
                elseif ($r.Err -eq 'timeout') { Write-Out 'The Defender scan did not finish in its time. Defender may go on with it; what it finds later is in the next report.'; Add-ScGap 'malware' 'timeout' }
                else { Write-Out 'Microsoft Defender could not make the scan (another scan may be running).'; Add-ScGap 'malware' 'failed' }
            }
        }
        default { Add-ScGap 'malware' 'unreadable' 'unavailable' }
    }
    $po = Get-RhPosture
    if ($null -eq $po.Threats) { Add-ScGap 'malware' 'unreadable'; return }
    Write-RhOwn $po
    foreach ($t in @($po.Facts['threats'])) { if ($t) { Add-ScFind 'malware.detected' ('defender|{0}|{1}' -f $t['name'], $t['state']) $t['count'] $t['last_unix'] } }
    if ($po.Threats -gt @($po.Facts['threats']).Count) { $script:Sc.Capped = $true; Add-ScGap 'malware' 'too_many' }
}

# ---- part 3: the approved tools ----
# The full paths of the pinned files for this processor, in their folders.
function Get-ScOwnPaths {
    $ar = Get-ScArch
    foreach ($id in $ScTable.Keys) {
        foreach ($a in @($ScTable[$id].Arch[$ar])) { if ($a) { foreach ($f in $a.Files) { Join-Path (Join-Path $ScTools ('{0}-{1}' -f $id, $ScTable[$id].Version)) $f[1] } } }
    }
}
function Get-ScArch {
    switch ([Environment]::GetEnvironmentVariable('PROCESSOR_ARCHITECTURE', 'Machine')) { 'AMD64' { return 'x64' } 'ARM64' { return 'arm64' } }
    return ''
}
function Get-ScFree { return (New-Object IO.DriveInfo ($Dir.Substring(0, 1))).AvailableFreeSpace }
function Get-ScFileHash([string]$Path) {
    $fs = [IO.File]::Open($Path, 'Open', 'Read', 'Read'); $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return Get-RhHex ($sha.ComputeHash($fs)) } finally { $sha.Dispose(); $fs.Close() }
}
# Exactly the pinned files, in folders only SYSTEM and Administrators can change. Nothing is started before this.
function Test-ScToolReady([string]$Folder, $Archives) {
    try {
        $want = @{}; foreach ($a in $Archives) { foreach ($f in $a.Files) { $want[[string]$f[1]] = $f } }
        $paths = @($Dir, $ScTools, $Folder) + @($want.Keys | ForEach-Object { Join-Path $Folder $_ })
        foreach ($p in $paths) { if (-not (Test-Path -LiteralPath $p)) { return $false } }
        if (-not (Test-RhTrustedPath $paths)) { return $false }
        foreach ($i in @(Get-ChildItem -LiteralPath $Folder -Force)) { if (-not $want.ContainsKey($i.Name)) { return $false } }     # no DLL beside the program
        foreach ($n in $want.Keys) {
            $p = Join-Path $Folder $n
            if ((Get-Item -LiteralPath $p -Force).Length -ne $want[$n][2] -or (Get-ScFileHash $p) -cne $want[$n][3]) { return $false }
        }
        return $true
    } catch { return $false }
}
# One download: HTTPS only, each redirect too, never more bytes than expected.
function Save-ScDownload([string]$Url, [string]$Path, [long]$Size, [int]$Seconds) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $sw = [Diagnostics.Stopwatch]::StartNew(); $u = [Uri]$Url
    for ($hop = 0; $hop -lt 6; $hop++) {
        if ($u.Scheme -cne 'https') { throw 'not https' }
        $q = [Net.HttpWebRequest]::Create($u)
        $q.AllowAutoRedirect = $false; $q.UserAgent = 'RemoteHound'; $q.Timeout = 30000; $q.ReadWriteTimeout = 30000
        $a = $q.GetResponse()
        try {
            $code = [int]$a.StatusCode
            if ($code -ge 300 -and $code -lt 400) { $u = New-Object Uri($u, [string]$a.Headers['Location']); continue }
            if ($code -ne 200) { throw 'no file' }
            $in = $a.GetResponseStream(); $out = New-Object IO.FileStream($Path, [IO.FileMode]::CreateNew)
            try {
                $buf = New-Object byte[] 65536; $n = [long]0
                while (($k = $in.Read($buf, 0, $buf.Length)) -gt 0) {
                    $n += $k; if ($n -gt $Size) { return }      # too long: the size check refuses it
                    if ($sw.Elapsed.TotalSeconds -gt $Seconds) { throw 'too slow' }
                    $out.Write($buf, 0, $k)
                }
            } finally { $out.Close(); $in.Close() }
            return
        } finally { $a.Close() }
    }
    throw 'too many redirects'
}
# Takes the named files, and only those, out of a zip. Names in the zip are
# compared, never used as a path, so none can lead out of the folder.
function Expand-ScZip([string]$Zip, [string]$Folder, $Files) {
    Add-Type -AssemblyName System.IO.Compression
    $fs = [IO.File]::OpenRead($Zip)
    try {
        $z = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Read)
        foreach ($f in $Files) {
            $e = @($z.Entries | Where-Object { $_.FullName -ceq $f[0] })
            if ($e.Count -ne 1 -or $e[0].Length -ne $f[2]) { throw 'not the expected archive' }
            $in = $e[0].Open(); $out = New-Object IO.FileStream((Join-Path $Folder $f[1]), [IO.FileMode]::CreateNew)
            try {
                $buf = New-Object byte[] 65536; $n = [long]0
                while (($k = $in.Read($buf, 0, $buf.Length)) -gt 0) { $n += $k; if ($n -gt $f[2]) { throw 'larger than it says' }; $out.Write($buf, 0, $k) }
            } finally { $out.Close(); $in.Close() }
        }
    } finally { $fs.Close() }
}
# A tool, ready to start: @{ Folder; Exe; Archives; Why }. Why is '' or the coverage reason.
function Get-ScTool([string]$Id) {
    if ($script:Sc.Allowed -cnotcontains $Id) { Write-Out ('{0}: not approved in Settings, so not used.' -f $Id); return @{ Why = 'not_allowed' } }
    $t = $ScTable[$Id]; $ar = Get-ScArch
    if (-not $ar -or -not $t.Arch.ContainsKey($ar)) { return @{ Why = 'unsupported_arch' } }
    $arc = @($t.Arch[$ar]); $folder = Join-Path $ScTools ('{0}-{1}' -f $Id, $t.Version)
    $res = @{ Folder = $folder; Exe = (Join-Path $folder $t.Exe); Archives = $arc; Why = '' }
    if (Test-ScToolReady $folder $arc) { return $res }
    $tmp = "$folder.tmp"
    try {
        foreach ($p in $folder, $tmp) { if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force } }
        if ((Get-ScFree) -lt 1GB) { return @{ Why = 'no_space' } }
        foreach ($p in $ScTools, $tmp) { if (-not (Test-Path -LiteralPath $p)) { [void][IO.Directory]::CreateDirectory($p) } }
        Set-RhPrivateDir $ScTools; Set-RhPrivateDir $tmp
        if (-not (Test-RhTrustedPath @($Dir, $ScTools, $tmp))) { return @{ Why = 'failed' } }
        Write-Out ('{0} {1}: downloading from its publisher.' -f $Id, $t.Version)
        foreach ($a in $arc) {
            $z = Join-Path $tmp 'download.zip'
            $left = Get-ScLeft 600; if ($left -lt 5) { return @{ Why = 'timeout' } }
            try { Save-ScDownload $a.Url $z $a.Size $left } catch { Write-Out ('{0}: the download failed.' -f $Id); return @{ Why = 'download_failed' } }
            # Gone or locked although it was just written: an antivirus product took it.
            try { $len = (Get-Item -LiteralPath $z -Force).Length; $hash = Get-ScFileHash $z } catch { Write-Out ('{0}: the download was blocked on this computer, probably by its antivirus.' -f $Id); return @{ Why = 'failed' } }
            if ($len -ne $a.Size -or $hash -cne $a.Sha) { Write-Out ('{0}: the download is not the approved file; it was deleted.' -f $Id); return @{ Why = 'verify_failed' } }
            try { Expand-ScZip $z $tmp $a.Files } catch { Write-Out ('{0}: it could not be unpacked; the antivirus may have blocked it.' -f $Id); return @{ Why = 'failed' } }
            Remove-Item -LiteralPath $z -Force
        }
        [IO.Directory]::Move($tmp, $folder)
    } catch { return @{ Why = 'failed' } } finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
    if (-not (Test-ScToolReady $folder $arc)) { Write-Out ('{0}: its files were changed or blocked on this computer, probably by its antivirus.' -f $Id); return @{ Why = 'failed' } }
    return $res
}
# The older versions of a tool, once this one has worked.
function Remove-ScOldTools([string]$Id, [string]$Keep) {
    foreach ($d in @(Get-ChildItem -LiteralPath $ScTools -Directory -Force -ErrorAction SilentlyContinue)) {
        if ($d.Name.StartsWith("$Id-", [StringComparison]::Ordinal) -and $d.FullName -ine $Keep) { Remove-Item -LiteralPath $d.FullName -Recurse -Force -ErrorAction SilentlyContinue }
    }
}
# Starts a tool, checked just before. What it prints is counted, and neither kept nor printed. @{ Rc; Err }: Err is '' or a coverage reason.
function Invoke-ScTool($Tool, [string[]]$Arguments, [int]$Seconds, [string]$Watch = '') {
    if (-not (Test-ScToolReady $Tool.Folder $Tool.Archives)) { return @{ Rc = -1; Err = 'verify_failed'; Ran = $false } }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Tool.Exe; $psi.Arguments = (@($Arguments | ForEach-Object { Quote $_ }) -join ' ')
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true; $psi.WorkingDirectory = $Tool.Folder
    $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = $Utf8; $psi.StandardErrorEncoding = $Utf8
    # No account's environment: a private temporary folder, which is also its home, and Windows' own folders.
    $keep = @{}; foreach ($n in 'SystemRoot', 'windir', 'SystemDrive', 'NUMBER_OF_PROCESSORS', 'PROCESSOR_ARCHITECTURE') { $v = [Environment]::GetEnvironmentVariable($n); if ($v) { $keep[$n] = $v } }
    $psi.EnvironmentVariables.Clear()
    foreach ($n in $keep.Keys) { $psi.EnvironmentVariables[$n] = $keep[$n] }
    foreach ($n in 'TEMP', 'TMP', 'USERPROFILE', 'HOME') { $psi.EnvironmentVariables[$n] = $env:TEMP }
    if ($keep['SystemRoot']) { $psi.EnvironmentVariables['PATH'] = (Join-Path $keep['SystemRoot'] 'System32') }
    try { $p = [System.Diagnostics.Process]::Start($psi) } catch { return @{ Rc = -1; Err = 'failed'; Ran = $false } }     # blocked by the antivirus or a policy
    try { $p.PriorityClass = [System.Diagnostics.ProcessPriorityClass]::Idle } catch { }
    try { $p.StandardInput.Close() } catch { }
    $st = @{ Why = ''; Start = [DateTime]::UtcNow; N = [long]0 }
    # Not $sink and $tick: those are Invoke-Pump's own names.
    $onOut = {
        param($s, $chunk)
        $st.N += $chunk.Length
        if (-not $st.Why -and $st.N -gt 64MB) { $st.Why = 'too_many'; Stop-RhTree $p.Id }
    }
    $onTick = {
        if ($st.Why) { return }
        if (([DateTime]::UtcNow - $st.Start).TotalSeconds -ge $Seconds) { $st.Why = 'timeout'; Stop-RhTree $p.Id }
        elseif ($Watch) { $w = New-Object IO.FileInfo $Watch; if ($w.Exists -and $w.Length -gt 512MB) { $st.Why = 'too_many'; Stop-RhTree $p.Id } }
    }
    # Checked while output arrives too, so a tool that never stops writing ends as well.
    $how = Invoke-Pump $p { param($s, $c) & $onOut $s $c; & $onTick } $onTick
    if ($how -eq 'held') { Stop-RhTree $p.Id }
    if (-not $p.WaitForExit(5000)) { Stop-RhTree $p.Id }
    $rc = -1; try { $rc = $p.ExitCode } catch { }
    return @{ Rc = $rc; Err = $st.Why; Ran = $true }
}
# The times in which a process ID was a runner of ours: pid -> @( @(start, end), ... ), in ticks. One
# without an end counts only while that very process still runs.
function Get-ScOwnRuns {
    $h = @{}; $open = @{}
    try {
        foreach ($f in "$OwnF.1", $OwnF) {
            if (-not (Test-Path -LiteralPath $f)) { continue }
            if (-not (Test-RhTrustedPath @($Dir, $T, $f)) -or (Get-Item -LiteralPath $f -Force).Length -gt 1MB) { return @{} }
            foreach ($l in [IO.File]::ReadAllLines($f)) {
                if ($l -cnotmatch '\A([1-9][0-9]{0,9}) ([1-9][0-9]{15,18}) (0|[1-9][0-9]{15,18})\z') { continue }
                $p = $Matches[1]; $a = [long]$Matches[2]; $b = [long]$Matches[3]
                if ($b -eq 0) { $open["$p $a"] = 1; continue }
                $open.Remove("$p $a"); if ($b -lt $a) { continue }
                $h[$p] = @($h[$p] | Where-Object { $_ }) + , @($a, $b)
            }
        }
        foreach ($k in $open.Keys) { if (Test-ProcAlive $k) { $p, $a = $k -split ' '; $h[$p] = @($h[$p] | Where-Object { $_ }) + , @([long]$a, [DateTime]::UtcNow.Ticks) } }
    } catch { return @{} }
    return $h
}
# Of these rows (logged script text), the ones a process of ours caused. Windows itself writes the
# process ID and the time of an event; its text, its path and its title prove nothing and are not looked at.
function Select-ScOwnRows($Rows) {
    $own = @{}; $runs = Get-ScOwnRuns
    if ($Rows.Count -eq 0 -or $runs.Count -eq 0) { return $own }
    $ids = @($Rows | ForEach-Object { [long]$_.Rec } | Sort-Object -Unique) -join ','
    $r = Invoke-ScQuery 'own_events' 60 @"
foreach (`$i in @($ids)) {
    `$e = Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -FilterXPath ('*[System[(EventID=4104) and (EventRecordID=' + `$i + ')]]') -MaxEvents 1 -ErrorAction SilentlyContinue
    if (`$e) { [pscustomobject]@{ R = [long]`$e.RecordId; P = [string]`$e.ProcessId; T = `$e.TimeCreated.ToUniversalTime().Ticks } }
}
"@
    if (-not $r.Ok) { return $own }
    $ev = @{}; foreach ($e in @($r.Out)) { $ev[[long]$e.R] = $e }
    foreach ($x in $Rows) {
        $e = $ev[[long]$x.Rec]; if ($null -eq $e -or $null -eq $x.When) { continue }
        # The same event, not one that got its number after the log was cleared.
        if ([Math]::Abs(($e.T - 621355968000000000) / 1e7 - $x.When) -gt 2) { continue }
        foreach ($w in @($runs[[string]$e.P])) { if ($w -and $e.T -ge $w[0] -and $e.T -le $w[1]) { $own[$x] = 1; break } }
    }
    return $own
}
# The logs that 98 of 100 rules of level high and critical read. $true = every Windows has it, and it is
# never empty; the others count once they are there. The rest is rarely on, or too small to go back far.
$ScLogs = [ordered]@{ 'Security' = $true; 'System' = $true; 'Application' = $true; 'Windows PowerShell' = $true; 'Microsoft-Windows-PowerShell/Operational' = $true
    'Microsoft-Windows-Windows Defender/Operational' = $false; 'Microsoft-Windows-Sysmon/Operational' = $false; 'PowerShellCore/Operational' = $false }
# How far back they go. Turned off, or missing where it must be: a gap (no_log). Short: log_short.
function Test-ScLogs {
    $r = Invoke-ScQuery 'logs' 60 @"
foreach (`$n in @('$(@($ScLogs.Keys) -join "', '")')) {
    `$s = 'ok'; `$t = [long]0
    try {
        `$l = Get-WinEvent -ListLog `$n -ErrorAction Stop
        if (-not `$l.IsEnabled) { `$s = 'off' }
        else { Get-WinEvent -LogName `$n -Oldest -MaxEvents 1 -ErrorAction Stop | ForEach-Object { `$t = ([DateTimeOffset]`$_.TimeCreated).ToUnixTimeSeconds() } }
    } catch { `$s = switch -Wildcard (`$_.FullyQualifiedErrorId) { 'NoMatchingLogsFound*' { 'missing' } 'NoMatchingEventsFound*' { 'empty' } default { 'error' } } }
    [pscustomobject]@{ N = `$n; S = `$s; T = `$t }
}
"@
    if (-not $r.Ok) { Add-ScQueryGap 'events' $r; return }
    $now = [long](Get-RhNow); $min = $null; $name = ''; $seen = @{}
    foreach ($x in @($r.Out)) {
        $n = [string]$x.N; if (-not $ScLogs.Contains($n)) { continue }
        $seen[$n] = 1; $age = $null
        if ($x.S -ceq 'ok') { $age = [Math]::Max([long]0, $now - [long]$x.T) }
        elseif ($x.S -ceq 'empty') { if ($ScLogs[$n]) { $age = [long]0 } }
        elseif ($x.S -ceq 'off' -or ($x.S -ceq 'missing' -and $ScLogs[$n])) { Add-ScGap 'events' 'no_log'; Write-Out ('This event log is turned off or missing: {0}.' -f $n) }
        elseif ($x.S -cne 'missing') { Add-ScGap 'events' 'unreadable' }
        if ($null -ne $age -and ($null -eq $min -or $age -lt $min)) { $min = $age; $name = $n }
    }
    if ($seen.Count -ne $ScLogs.Count) { Add-ScGap 'events' 'unreadable' }
    if ($null -ne $min -and $min -lt ($ScWin - 1) * 86400) {
        Add-ScGap 'events' 'log_short'
        Write-Out ('The event logs do not go back {0} days. The shortest, {1}, goes back {2} days.' -f $ScWin, $name, ([Math]::Floor($min / 8640) / 10).ToString('0.0', [Globalization.CultureInfo]::InvariantCulture))
    }
}
function Invoke-ScHayabusa {
    $t = Get-ScTool 'hayabusa'
    if ($t.Why) { Add-ScGap 'events' $t.Why 'skipped'; return }
    $n = (Get-ScLeft 100000) - 120         # the rest is for reading its result
    if ($n -lt 30) { Add-ScGap 'events' 'timeout'; return }
    Write-Out ('Event log rules (Hayabusa): the last {0} days, at most {1} minutes.' -f $ScWin, [Math]::Ceiling($n / 60))
    Test-ScLogs; $n = (Get-ScLeft 100000) - 120; if ($n -lt 30) { Add-ScGap 'events' 'timeout'; return }
    $of = Join-Path $env:TEMP 'rh-events.jsonl'
    Remove-Item -LiteralPath $of -Force -ErrorAction SilentlyContinue
    $r = Invoke-ScTool $t @('dfir-timeline', '--live-analysis', '--no-wizard', '--min-level', 'high', '--time-offset', ('{0}d' -f $ScWin), '--profile', 'minimal', '--output-type', 'jsonl',
        '--iso-8601', '--no-summary', '--no-color', '--quiet', '--quiet-errors', '--threads', '2', '--output', $of) $n $of
    if ($r.Ran) { $script:Sc.Used['hayabusa'] = $ScTable['hayabusa'].Version }
    if ($r.Err) { Add-ScGap 'events' $r.Err } elseif ($r.Rc -ne 0) { Add-ScGap 'events' 'failed' }
    if (-not (Test-Path -LiteralPath $of)) { Add-ScGap 'events' 'failed'; return }
    # Only the rule's title, its level and the time are used; the event itself is not.
    $sev = @{ emergency = 'critical'; emer = 'critical'; critical = 'critical'; crit = 'critical'; high = 'high'; medium = 'medium'; med = 'medium'; low = 'low'; informational = 'info'; info = 'info' }
    $rd = New-Object IO.StreamReader($of, $Utf8); $i = 0; $bad = 0; $ask = New-Object System.Collections.ArrayList
    try {
        while ($null -ne ($s = $rd.ReadLine())) {
            if (-not $s.Trim()) { continue }
            $i++
            if ($i % 200 -eq 0 -and (Get-ScLeft 30) -lt 5) { Add-ScGap 'events' 'timeout'; break }
            if ($s.Length -gt 1MB) { $bad++; continue }
            try { $o = $s | ConvertFrom-Json } catch { $bad++; continue }
            $lv = $sev[[string]$o.Level]; $ti = [string]$o.RuleTitle
            if (-not $lv -or -not $ti) { $bad++; continue }
            $when = $null; $dt = [DateTimeOffset]::MinValue
            if ($o.Timestamp -is [datetime]) { $when = Get-RhUnix $o.Timestamp }
            elseif ([DateTimeOffset]::TryParse([string]$o.Timestamp, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$dt)) { $when = $dt.ToUnixTimeSeconds() }
            # Logged script text may be our own; every other event, Defender's alerts too, is reported as it is.
            if (@('PwSh', 'Microsoft-Windows-PowerShell/Operational') -ccontains [string]$o.Channel -and [string]$o.EventID -ceq '4104' -and [string]$o.RecordID -cmatch '\A[0-9]{1,18}\z' -and $ask.Count -lt 300) {
                [void]$ask.Add([pscustomobject]@{ Rec = [long]$o.RecordID; When = $when; Title = $ti; Lv = $lv }); continue
            }
            Add-ScFind 'evt.rule' $ti 1 $when $lv
        }
    } finally { $rd.Close(); Remove-Item -LiteralPath $of -Force -ErrorAction SilentlyContinue }
    $own = @{}; try { $own = Select-ScOwnRows $ask } catch { }
    foreach ($x in $ask) { if (-not $own.ContainsKey($x)) { Add-ScFind 'evt.rule' $x.Title 1 $x.When $x.Lv } }
    if ($own.Count -gt 0) { Write-Out ("Event rule matches left out because RemoteHound's own process caused the event: {0}" -f $own.Count) }
    if ($bad -gt 0) { Add-ScGap 'events' 'unreadable' }
    if (-not $r.Err -and $r.Rc -eq 0) { Remove-ScOldTools 'hayabusa' $t.Folder }
}

function Invoke-SecurityScan([string]$D, [string]$Id, $Ok) {
    $lv = [string]$Ok['level']; if (-not $ScLimit.ContainsKey($lv)) { $lv = '1' }
    $tools = @(); if ($Ok['tools']) { $tools = @([string]$Ok['tools'] -split ',') }
    $max = $ScLimit[$lv]; $to = Read-Text (Join-Path $D 'timeout')
    if ((Test-Value '^[0-9]{1,6}\z' $to) -and [int]$to -lt $max) { $max = [int]$to }
    Reset-Sc $lv $tools ([Math]::Max(30, $max - 45))
    $script:Sc.Id = $Id; $script:Sc.Draft = Join-Path $D $ScDraftN
    $script:Sc.Plan = @('signin', 'account', 'persist', 'config') + @(if ($lv -cne '1') { 'malware' }) + @(if ($lv -ceq '3') { 'events' })
    Write-Out ('Security scan, level {0}. RemoteHound removes nothing and changes no setting.' -f $lv)
    Read-ScSeen
    # The event rules first: the other parts write to the logs they read. At most half of the time beyond
    # what the parts of level 1 need, so that a shorter limit does not leave the others without any.
    if ($lv -ceq '3') {
        $n = (($script:Sc.End - [DateTime]::UtcNow).TotalSeconds - $ScBudget.signin - $ScBudget.account - $ScBudget.persist - $ScBudget.config) / 2
        Invoke-ScPart 'events' ([int][Math]::Max(0, [Math]::Min($ScBudget.events, $n))) { Invoke-ScHayabusa }
    }
    Write-Out 'Sign-ins and accounts.'
    Invoke-ScPart 'signin' $ScBudget.signin { Invoke-ScSignin }
    Invoke-ScPart 'account' $ScBudget.account { Invoke-ScAccount }
    Write-Out 'Programs that start by themselves, and settings.'
    Invoke-ScPart 'persist' $ScBudget.persist { Invoke-ScPersist }
    Invoke-ScPart 'config' $ScBudget.config { Invoke-ScConfig }
    # Saved now: a later part that runs into the time limit does not lose it.
    try { Save-ScSeen } catch { Add-ScGap 'persist' 'failed'; Write-Out 'The list of what was seen could not be saved: the next scan may report the same items as new.' }
    if ($lv -cne '1') { Invoke-ScPart 'malware' $(if ($lv -ceq '3') { $ScBudget.full } else { $ScBudget.quick }) { Invoke-ScMalware } }
    $rep = Get-ScReport $Id
    Write-Out ('Findings: {0}.' -f $script:Sc.Find.Count)
    $open = @($script:Sc.Cover.Keys | Where-Object { $script:Sc.Cover[$_].S -cne 'ok' })
    if ($open.Count -gt 0) { Write-Out ('Not looked at in full: {0}.' -f ($open -join ', ')) }
    foreach ($l in $rep) { Write-Out $l }
    return 0
}
# ---- client.signed: a signed client version (ADR-0024, protocol 12.14) --------------------------
# The server only delivers it. What decides is the RSA signature over the
# manifest, checked with the keys in update-keys; only a manifest that passed,
# or an Administrator here, changes that file. Every check passes on an exact
# result only: anything that throws is a refusal. Nothing of the new version
# runs before its files are in place, except "remotehound-tasks.ps1 status"
# from next\ as a start check: its files are taken from the new bootstrap.ps1's
# syntax tree ($RhUpdateFiles and the here-strings it names).
function Stop-Su([string]$Why) { throw (New-Object System.Exception ('RHSU:' + $Why)) }
function Test-RhKeyLine([string]$K) { return ($K.Length -ge 500 -and $K.Length -le 800 -and $K -cmatch '^[A-Za-z0-9+/]+={0,2}\z') }
function Get-RhSha256([byte[]]$B) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return , $sha.ComputeHash($B) } finally { $sha.Dispose() }
}
function Get-RhHex([byte[]]$B) { return [BitConverter]::ToString($B).Replace('-', '').ToLowerInvariant() }
# The trusted keys, one per line of update-keys (base64 of each public key).
# None if the file is missing, can be written by an account other than SYSTEM
# and Administrators, or has a line that is not a key.
function Get-RhTrustedKeys {
    if (-not (Test-Path -LiteralPath $UKeys) -or -not (Test-RhTrustedPath @($Dir, $UKeys))) { return , @() }
    try { $lines = @([IO.File]::ReadAllLines($UKeys)) } catch { return , @() }
    if ($lines.Count -lt 1 -or $lines.Count -gt 4) { return , @() }
    foreach ($k in $lines) { if (-not (Test-RhKeyLine $k)) { return , @() } }
    return , $lines
}
function Get-RhKeyIds {
    $ids = @(); foreach ($k in (Get-RhTrustedKeys)) { $ids += (Get-RhHex (Get-RhSha256 ([Convert]::FromBase64String($k)))).Substring(0, 12) }
    return ($ids -join ',')
}
# One DER item at $At with tag $Tag, inside $End: @{ S = its first content
# byte; E = the byte after it }. Throws unless it is exactly that, with its
# length in the shortest form.
function Get-RhDer([byte[]]$B, [int]$At, [int]$Tag, [int]$End) {
    if ($At + 2 -gt $End -or $B[$At] -ne $Tag) { throw 'der' }
    $l = [int]$B[$At + 1]; $p = $At + 2
    if ($l -ge 0x80) {
        $n = $l - 0x80
        if ($n -lt 1 -or $n -gt 2 -or $p + $n -gt $End -or $B[$p] -eq 0) { throw 'der' }
        $l = 0; for ($i = 0; $i -lt $n; $i++) { $l = $l * 256 + [int]$B[$p + $i] }
        if ($l -lt 0x80) { throw 'der' }
        $p += $n
    }
    if ($p + $l -gt $End) { throw 'der' }
    return @{ S = $p; E = $p + $l }
}
# A key line (base64 of a SubjectPublicKeyInfo, as the server and the manifest
# give it) as RSAParameters, or $null. Parsed here because .NET Framework 4.x
# cannot import one: rsaEncryption with NULL parameters, a modulus of 3072 to
# 4096 bits, exponent 65537, nothing more and nothing less.
$RsaAlgId = [byte[]](0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00)
function Get-RhRsaKey([string]$B64) {
    try {
        $b = [Convert]::FromBase64String($B64)
        $top = Get-RhDer $b 0 0x30 $b.Length
        if ($top.E -ne $b.Length -or $top.S + $RsaAlgId.Length -gt $top.E) { return $null }
        for ($i = 0; $i -lt $RsaAlgId.Length; $i++) { if ($b[$top.S + $i] -ne $RsaAlgId[$i]) { return $null } }
        $bs = Get-RhDer $b ($top.S + $RsaAlgId.Length) 0x03 $top.E
        if ($bs.E -ne $top.E -or $bs.S -ge $bs.E -or $b[$bs.S] -ne 0) { return $null }
        $seq = Get-RhDer $b ($bs.S + 1) 0x30 $bs.E
        if ($seq.E -ne $bs.E) { return $null }
        $n = Get-RhDer $b $seq.S 0x02 $seq.E
        $e = Get-RhDer $b $n.E 0x02 $seq.E
        if ($e.E -ne $seq.E -or $e.E - $e.S -ne 3 -or $b[$e.S] -ne 1 -or $b[$e.S + 1] -ne 0 -or $b[$e.S + 2] -ne 1) { return $null }
        $ns = $n.S; $nl = $n.E - $n.S
        if ($nl -lt 2) { return $null }
        if ($b[$ns] -eq 0) {
            if ($b[$ns + 1] -lt 0x80) { return $null }      # a zero that is not needed
            $ns++; $nl--
        } elseif ($b[$ns] -ge 0x80) { return $null }        # negative
        if ($nl -lt 384 -or $nl -gt 512 -or ($nl -eq 384 -and $b[$ns] -lt 0x80)) { return $null }
        $p = New-Object System.Security.Cryptography.RSAParameters
        $p.Modulus = [byte[]]$b[$ns..($ns + $nl - 1)]
        $p.Exponent = [byte[]](1, 0, 1)
        return $p
    } catch { return $null }
}
# Is $Sig an RSA PKCS#1 v1.5 SHA-256 signature of exactly $Data by $Key?
# .NET's RSA where it takes a HashAlgorithmName (PowerShell 7, .NET Framework
# 4.6 and later); else, or if that cannot check at all, the CSP of Windows
# (PROV_RSA_AES). A check that says no is final.
function Test-RhRsaSignature($Key, [byte[]]$Data, [byte[]]$Sig) {
    if ($null -eq $Key -or $null -eq $Sig -or $Sig.Length -ne $Key.Modulus.Length) { return $false }
    $h = Get-RhSha256 $Data
    if (('System.Security.Cryptography.RSASignaturePadding' -as [type]) -and ('System.Security.Cryptography.HashAlgorithmName' -as [type])) {
        $rsa = $null; $said = $null
        try {
            $rsa = [System.Security.Cryptography.RSA]::Create()
            $rsa.ImportParameters($Key)
            $said = $rsa.VerifyHash($h, $Sig, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        } catch { $said = $null } finally { if ($rsa) { $rsa.Dispose() } }
        if ($null -ne $said) { return ($said -eq $true) }
    }
    if (-not $IsWin) { return $false }
    $csp = $null
    try {
        $csp = New-Object System.Security.Cryptography.RSACryptoServiceProvider (New-Object System.Security.Cryptography.CspParameters 24)
        $csp.PersistKeyInCsp = $false
        $csp.ImportParameters($Key)
        return ($csp.VerifyHash($h, '2.16.840.1.101.3.4.2.1', $Sig) -eq $true)
    } catch { return $false } finally { if ($csp) { $csp.Dispose() } }
}
# The manifest's values, read only after its signature checked. The text is
# built again from them and must be the same bytes: one way to write each
# manifest, nothing unread in it.
function Read-RhManifest([byte[]]$B) {
    foreach ($x in $B) { if ($x -ne 10 -and ($x -lt 0x20 -or $x -gt 0x7e)) { Stop-Su "the update's manifest is malformed" } }
    $t = [Text.Encoding]::ASCII.GetString($B)
    $nl = $t.IndexOf("`n")
    if ($nl -lt 0 -or $t.Substring(0, $nl) -cne $SuHead) { Stop-Su 'the update has a format this client does not know' }
    if (-not $t.EndsWith("`n")) { Stop-Su "the update's manifest is malformed" }
    $l = $t.Substring(0, $t.Length - 1).Split("`n")
    if ($l.Count -lt 6 -or $l.Count -gt 9) { Stop-Su "the update's manifest is malformed" }
    $m = @{ Version = ''; Kind = ''; Size = 0; Sha = ''; Trust = @() }
    if ($l[1] -cmatch '^version=([1-9][0-9]{0,5})\z') { $m.Version = $Matches[1] } else { Stop-Su "the update's manifest is malformed" }
    if ($l[2] -cmatch '^kind=(release|urgent|build)\z') { $m.Kind = $Matches[1] } else { Stop-Su "the update's manifest is malformed" }
    if ($l[3] -cmatch '^size=([1-9][0-9]{0,6})\z' -and [int]$Matches[1] -le $SuMax) { $m.Size = [int]$Matches[1] } else { Stop-Su "the update's manifest is malformed" }
    if ($l[4] -cmatch '^sha256=([0-9a-f]{64})\z') { $m.Sha = $Matches[1] } else { Stop-Su "the update's manifest is malformed" }
    for ($i = 5; $i -lt $l.Count; $i++) {
        $k = ''; if ($l[$i].StartsWith('key=')) { $k = $l[$i].Substring(4) }
        if (-not (Test-RhKeyLine $k) -or $m.Trust -ccontains $k -or $null -eq (Get-RhRsaKey $k)) { Stop-Su "the update's manifest is malformed" }
        $m.Trust += $k
    }
    $again = "{0}`nversion={1}`nkind={2}`nsize={3}`nsha256={4}`n" -f $SuHead, $m.Version, $m.Kind, $m.Size, $m.Sha
    foreach ($k in $m.Trust) { $again += "key=$k`n" }
    if ($again -cne $t) { Stop-Su "the update's manifest is malformed" }
    return $m
}
# The script: unpacked (never more than SuMax bytes), compared with the
# manifest, plain ASCII (Windows PowerShell 5.1 reads it as ANSI), the version
# the manifest names, and a script PowerShell can parse.
function Read-RhScript([string]$Gz, $M) {
    $fs = [IO.File]::OpenRead($Gz)
    $ms = New-Object IO.MemoryStream
    try {
        $z = New-Object IO.Compression.GZipStream($fs, [IO.Compression.CompressionMode]::Decompress)
        $buf = New-Object byte[] 65536
        while ($ms.Length -le $SuMax) { $k = $z.Read($buf, 0, $buf.Length); if ($k -le 0) { break }; $ms.Write($buf, 0, $k) }
    } catch { Stop-Su 'the script is not the one that was signed' } finally { $fs.Close() }
    $b = $ms.ToArray()
    if ($b.Length -ne $M.Size -or (Get-RhHex (Get-RhSha256 $b)) -cne $M.Sha) { Stop-Su 'the script is not the one that was signed' }
    foreach ($x in $b) { if (($x -lt 0x20 -and $x -ne 9 -and $x -ne 10 -and $x -ne 13) -or $x -gt 0x7e) { Stop-Su 'the script is not plain ASCII' } }
    $text = [Text.Encoding]::ASCII.GetString($b)
    $vs = [regex]::Matches($text, "(?m)^[ \t]*\`$ClientVersion = '([^'\n]*)'")
    if ($vs.Count -ne 1 -or $vs[0].Groups[1].Value -cne $M.Version) { Stop-Su ('the script is not version {0}' -f $M.Version) }
    # Windows PowerShell loads the assemblies and modules a using statement names while it parses.
    if ($text -match '(?i)\busing\s+(assembly|module)\b') { Stop-Su 'the script loads code while it is read (using)' }
    $tokens = $null; $errs = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$tokens, [ref]$errs)
    if ($errs.Count -gt 0) { Stop-Su "this computer's PowerShell cannot read the script" }
    return $ast
}
# The value of $Name if the script assigns it exactly once anywhere (names
# ignore case, as in PowerShell), at the top level, with "=", or $null.
function Get-RhTopAssign($Ast, [string]$Name) {
    $found = @($Ast.FindAll({ param($x)
                if ($x -isnot [System.Management.Automation.Language.AssignmentStatementAst]) { return $false }
                $l = $x.Left
                while ($l -is [System.Management.Automation.Language.ConvertExpressionAst] -or $l -is [System.Management.Automation.Language.AttributedExpressionAst]) { $l = $l.Child }
                if ($l -isnot [System.Management.Automation.Language.VariableExpressionAst]) { return $false }
                $up = $l.VariablePath.UserPath                  # without its scope (script:, global:, ...)
                return ($up.Substring($up.LastIndexOf(':') + 1) -ieq $Name)
            }, $true))
    if ($found.Count -ne 1 -or $found[0].Parent -ne $Ast.EndBlock -or
        $found[0].Left -isnot [System.Management.Automation.Language.VariableExpressionAst] -or
        $found[0].Left.VariablePath.UserPath -cne $Name -or
        $found[0].Operator -ne [System.Management.Automation.Language.TokenKind]::Equals -or
        $found[0].Right -isnot [System.Management.Automation.Language.CommandExpressionAst]) { return $null }
    return $found[0].Right.Expression
}
# next\: the new files, from the script's syntax tree; nothing of it is run.
function Save-RhNext($Ast) {
    $tbl = Get-RhTopAssign $Ast 'RhUpdateFiles'
    if ($tbl -isnot [System.Management.Automation.Language.HashtableAst]) { Stop-Su 'the update does not name its files' }
    try { $h = $tbl.SafeGetValue() } catch { Stop-Su 'the update does not name its files' }
    $files = [ordered]@{}
    foreach ($v in @($h.Keys | Sort-Object)) {
        $n = $h[$v]
        if (-not (Test-Value '^[A-Za-z]{1,40}Ps1\z' $v) -or -not (Test-Value $SuNameRe $n) -or @($files.Values) -ccontains $n -or $files.Count -ge 8) { Stop-Su 'the update has an unexpected file' }
        $files[$v] = $n
    }
    foreach ($need in 'tunnel.ps1', 'remotehound-tasks.ps1', 'uninstall.ps1') { if (@($files.Values) -cnotcontains $need) { Stop-Su "the update has no $need" } }
    if (Test-Path -LiteralPath $Next) { Remove-Item -LiteralPath $Next -Recurse -Force }
    try { [void][IO.Directory]::CreateDirectory($Next); Set-RhPrivateDir $Next } catch { Stop-Su "could not create $Next" }
    $out = [ordered]@{}
    foreach ($v in $files.Keys) {
        $s = Get-RhTopAssign $Ast $v
        if ($s -isnot [System.Management.Automation.Language.StringConstantExpressionAst] -or
            $s.StringConstantType -ne [System.Management.Automation.Language.StringConstantType]::SingleQuotedHereString -or $s.Value.Length -lt 1) { Stop-Su ('the update has no {0}' -f $files[$v]) }
        $tokens = $null; $errs = $null
        [void][System.Management.Automation.Language.Parser]::ParseInput($s.Value, [ref]$tokens, [ref]$errs)
        if ($errs.Count -gt 0) { Stop-Su ("this computer's PowerShell cannot read the new {0}" -f $files[$v]) }
        # Flushed to the disk: these are renamed over the installed files, and a
        # power loss after the rename must not leave an empty script behind.
        try { Write-RhDurable (Join-Path $Next $files[$v]) ($Utf8.GetBytes($s.Value)) } catch { Stop-Su "could not write to $Next" }
        $out[$files[$v]] = 1
    }
    # The new runner has to start here (it reads its own folder, next\, only).
    $ok = $false
    try {
        $p = New-RedirectedProcess (Get-PsExe) ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File {0} status' -f (Quote (Join-Path $Next 'remotehound-tasks.ps1'))) $Next
        try { $p.StandardInput.Close() } catch { }
        $o = $p.StandardOutput.ReadToEndAsync(); $e = $p.StandardError.ReadToEndAsync()
        if ($p.WaitForExit(60000)) { $ok = ($p.ExitCode -eq 0) } else { Stop-RhTree $p.Id }
    } catch { $ok = $false }
    if (-not $ok) { Stop-Su 'the new remotehound-tasks.ps1 does not start here' }
    return , @($out.Keys)
}
# A copy that is whole on the disk, and the same.
function Write-RhDurable([string]$Path, [byte[]]$B) {
    $fs = New-Object IO.FileStream($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $fs.Write($B, 0, $B.Length); $fs.Flush($true) } finally { $fs.Close() }
}
function Copy-RhFile([string]$From, [string]$To) {
    $b = [IO.File]::ReadAllBytes($From)
    if ($b.Length -eq 0) { return $false }
    Write-RhDurable $To $b
    return ((Get-RhHex (Get-RhSha256 ([IO.File]::ReadAllBytes($To)))) -ceq (Get-RhHex (Get-RhSha256 $b)))
}
# A file moved into place: in one step if one is there (File.Replace).
function Move-RhFile([string]$From, [string]$To) {
    if ([IO.File]::Exists($To)) { [IO.File]::Replace($From, $To, [NullString]::Value) } else { [IO.File]::Move($From, $To) }
}
function Get-RhInstalled {
    $v = (Read-KV $Conf)['RH_CLIENT_VERSION']
    if (Test-Value '^[1-9][0-9]{0,5}\z' $v) { return $v }
    return ''
}
# previous\: everything needed to go back, and everything the switch puts in
# place, before anything is replaced. "pending" comes last, when the rest is
# on the disk; from then on files are only moved, and this update is either
# finished or undone.
function Save-RhPrevious([string]$Id, [string]$Old, $M, [string[]]$Names) {
    try {
        [void][IO.Directory]::CreateDirectory($Prev); Set-RhPrivateDir $Prev
        [void][IO.Directory]::CreateDirectory((Join-Path $Prev 'files'))
        $added = @()
        foreach ($n in $Names) {
            $cur = Join-Path $Dir $n
            if ([IO.File]::Exists($cur)) { if (-not (Copy-RhFile $cur (Join-Path (Join-Path $Prev 'files') $n))) { return $false } }
            else { $added += $n }
        }
        Write-RhDurable (Join-Path $Prev 'added') ($Utf8.GetBytes((@($added | ForEach-Object { "$_`n" }) -join '')))
        if (-not (Copy-RhFile $UKeys (Join-Path $Prev 'update-keys'))) { return $false }
        if (-not (Copy-RhFile $Conf (Join-Path $Prev 'device.conf'))) { return $false }
        $keys = $Utf8.GetBytes((@($M.Trust | ForEach-Object { "$_`n" }) -join ''))
        Write-RhDurable (Join-Path $Prev 'new-keys') $keys
        Write-RhDurable (Join-Path $Prev 'switch-keys') $keys
        $lines = @([IO.File]::ReadAllLines($Conf))
        if (@($lines | Where-Object { $_.StartsWith('RH_CLIENT_VERSION=') }).Count -ne 1) { return $false }
        $conf = (@($lines | ForEach-Object { if ($_.StartsWith('RH_CLIENT_VERSION=')) { 'RH_CLIENT_VERSION=' + $M.Version } else { $_ } }) -join "`n") + "`n"
        Write-RhDurable (Join-Path $Prev 'switch-conf') ($Utf8.GetBytes($conf))
        # The update guard runs this runner (the old version), not the new one.
        if (-not (Copy-RhFile $Self $GuardPs1)) { return $false }
        Write-RhDurable (Join-Path $Prev 'pending.tmp') ($Utf8.GetBytes(("{0} {1} {2}`n" -f $Id, $Old, $M.Version)))
        [IO.File]::Move((Join-Path $Prev 'pending.tmp'), (Join-Path $Prev 'pending'))
        return $true
    } catch { return $false }
}
# The watchdog goes after the other files: until then the old one still connects.
function Switch-RhFiles([string[]]$Names) {
    try {
        foreach ($n in $Names) { if ($n -cne 'tunnel.ps1') { Move-RhFile (Join-Path $Next $n) (Join-Path $Dir $n) } }
        Move-RhFile (Join-Path $Next 'tunnel.ps1') (Join-Path $Dir 'tunnel.ps1')
        Move-RhFile (Join-Path $Prev 'switch-keys') $UKeys
        Move-RhFile (Join-Path $Prev 'switch-conf') $Conf
        return $true
    } catch { Write-TLog 'ERROR' ('client update: switching files failed: {0}' -f (Clean $_.Exception.Message 200)); return $false }
}
# The old files, keys and version moved back. Once begun it is final:
# "pending" becomes "undo", and whoever finds "undo" does the rest, so a stop
# halfway never leaves a mix that counts as installed. 0 done, 1 something is
# still to do, 2 no update to undo (installed again or removed).
function Undo-RhUpdate {
    $pf = Join-Path $Prev 'pending'; $uf = Join-Path $Prev 'undo'
    if (-not [IO.File]::Exists($uf)) {
        if (-not [IO.File]::Exists($pf)) { return 2 }
        try { [IO.File]::Move($pf, $uf) } catch { Write-TLog 'ERROR' 'client update: going back could not begin; tried again at the next connect'; return 1 }
    }
    $ur = 0
    $fd = Join-Path $Prev 'files'
    $order = @('tunnel.ps1', 'remotehound-tasks.ps1') + @(Get-ChildItem -LiteralPath $fd -File -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    foreach ($n in $order) {
        $f = Join-Path $fd $n
        if ((Test-Value $SuNameRe $n) -and [IO.File]::Exists($f)) { try { Move-RhFile $f (Join-Path $Dir $n) } catch { $ur = 1 } }
    }
    try { $added = @([IO.File]::ReadAllLines((Join-Path $Prev 'added'))) } catch { $added = @() }
    foreach ($n in $added) { if ((Test-Value $SuNameRe $n) -and [IO.File]::Exists((Join-Path $Dir $n))) { try { [IO.File]::Delete((Join-Path $Dir $n)) } catch { $ur = 1 } } }
    # Only the list this update wrote: an Administrator may have changed it since.
    $pk = Join-Path $Prev 'update-keys'
    if ([IO.File]::Exists($pk) -and [IO.File]::Exists($UKeys)) {
        try { if ([IO.File]::ReadAllText($UKeys) -ceq [IO.File]::ReadAllText((Join-Path $Prev 'new-keys'))) { Move-RhFile $pk $UKeys } } catch { $ur = 1 }
    }
    $pc = Join-Path $Prev 'device.conf'
    if ([IO.File]::Exists($pc)) { try { Move-RhFile $pc $Conf } catch { $ur = 1 } }
    if ($ur -ne 0) { Write-TLog 'ERROR' 'client update: the old version could not be put back completely; tried again at the next connect'; return 1 }
    Remove-Item -LiteralPath $Next -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $uf -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $Prev -Recurse -Force -ErrorAction SilentlyContinue
    return 0
}
# Is a restart of this computer coming? It would cut the update off before
# the new version connected, and the server can ask for one (system.restart).
# After two hours it was called off at this computer. A boot that cannot be
# read counts as this one.
function Test-RhRebooting {
    $cb = Get-BootId
    foreach ($dd in @(Get-ChildItem -LiteralPath $Runs -Directory -ErrorAction SilentlyContinue)) {
        $sf = Join-Path $dd.FullName 'state'
        if ((Get-RunState $dd.FullName) -ne 'reboot_pending') { continue }
        try { $young = ([DateTime]::UtcNow - (Get-Item -LiteralPath $sf).LastWriteTimeUtc).TotalMinutes -lt 120 } catch { $young = $true }
        if (-not $young) { continue }
        $rb = Read-Text (Join-Path $dd.FullName 'boot')
        if (-not (Test-Value '^[0-9]{1,12}\z' $rb) -or -not (Test-Value '^[0-9]{1,12}\z' $cb) -or (Test-SameBoot $rb $cb)) { return $true }
    }
    return $false
}
# Will this process outlive a restart of the tunnel's Scheduled Task? Not if
# tunnel.ps1 started its runner itself (WMI failed): it is then in the task.
function Test-RhSeparate {
    if (-not $IsWin) { return $true }
    $tp = Join-Path $Dir 'tunnel.ps1'
    try {
        $all = @{}
        foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction Stop)) { $all[[int]$p.ProcessId] = $p }
        $cur = [int]$PID
        for ($i = 0; $i -lt 32; $i++) {
            $p = $all[$cur]; if (-not $p) { return $true }
            if ($p.CommandLine -and $p.CommandLine.IndexOf($tp, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $false }
            $up = [int]$p.ParentProcessId
            if ($up -eq $cur -or $up -le 4) { return $true }
            $cur = $up
        }
        return $true
    } catch { return $false }
}
# Is the tunnel not running, because someone at this computer stopped it? An
# update must not start it again. With -Back only a task turned off
# (Disabled) or removed counts: the new version may have ended by itself.
function Test-RhTunnelStopped([switch]$Back) {
    if (-not $IsWin) { return $false }
    try { $t = Get-ScheduledTask -TaskName $TunnelTask -ErrorAction Stop } catch { return $true }
    $s = [string]$t.State
    if ($Back) { return ($s -eq 'Disabled') }
    return ($s -ne 'Running')
}
# The tunnel's Scheduled Task, stopped and started; this process is outside it.
# With -Back a task turned off meanwhile stays off.
function Restart-RhTunnel([switch]$Back) {
    if (-not $IsWin) { return }
    if ($Back -and (Test-RhTunnelStopped -Back)) { Write-TLog 'INFO' 'the tunnel was turned off at this computer; not started'; return }
    try { $null = Stop-ScheduledTask -TaskName $TunnelTask -ErrorAction Stop } catch { }
    $tp = Join-Path $Dir 'tunnel.ps1'
    try {
        Get-CimInstance Win32_Process -Filter "Name='ssh.exe' OR Name='powershell.exe' OR Name='pwsh.exe'" -ErrorAction Stop |
            Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -and ($_.CommandLine.IndexOf($tp, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or ($_.CommandLine.Contains($Key) -and $_.CommandLine.Contains(' agent v'))) } |
            ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    } catch { }
    Start-Sleep -Seconds 1
    try { $null = Start-ScheduledTask -TaskName $TunnelTask -ErrorAction Stop } catch { Write-TLog 'WARN' ('could not start the tunnel task: {0}' -f (Clean $_.Exception.Message 200)) }
}
function Test-RhConnected([string]$V) { return ((Read-Text $ConnF) -ceq $V) }   # written by the watchdog at "ok <device>"
function Invoke-ClientSigned([string]$D, [string]$Id) {
    $old = ''; $m = $null
    try {
        if ([IO.File]::Exists((Join-Path $Prev 'pending')) -or [IO.File]::Exists((Join-Path $Prev 'undo'))) { Stop-Su 'another client update has not finished yet' }
        if (Test-Path -LiteralPath $Prev) { Remove-Item -LiteralPath $Prev -Recurse -Force }
        if (-not (Test-RhSeparate)) { Stop-Su "the task runner is part of the tunnel's Scheduled Task here, so it could not put the old version back" }
        if (Test-RhTunnelStopped) { Stop-Su 'the tunnel is stopped on this computer, and an update would start it again' }
        if (Test-RhRebooting) { Stop-Su 'this computer is about to restart. Start the update again after that' }
        # The signature first, over the manifest's exact bytes; nothing in it is read before.
        $keys = Get-RhTrustedKeys
        if ($keys.Count -eq 0) { Stop-Su 'this computer has no usable key to check a client update with (update-keys)' }
        $mb = [IO.File]::ReadAllBytes((Join-Path $D 'manifest'))
        $sig = [IO.File]::ReadAllBytes((Join-Path $D 'manifest.rsa'))
        $good = $false
        foreach ($k in $keys) { if (Test-RhRsaSignature (Get-RhRsaKey $k) $mb $sig) { $good = $true; break } }
        if (-not $good) { Stop-Su 'the update is not signed with a key this computer trusts' }
        $m = Read-RhManifest $mb
        $old = Get-RhInstalled
        if (-not $old) { Stop-Su 'the installed version in device.conf is not a number' }
        if ([int]$m.Version -le [int]$old) { Stop-Su ('version {0} is not newer than the installed version {1}' -f $m.Version, $old) }
        $ast = Read-RhScript (Join-Path $D 'script.gz') $m
        Remove-Item -LiteralPath (Join-Path $D 'script.gz') -Force -ErrorAction SilentlyContinue
        $names = Save-RhNext $ast
        $ast = $null
        if (-not (Save-RhPrevious $Id $old $m $names)) { Remove-Item -LiteralPath $Prev -Recurse -Force -ErrorAction SilentlyContinue; Stop-Su 'could not save the installed version (is the disk full?)' }
        if (Test-RhHeld) { Remove-Item -LiteralPath $Prev -Recurse -Force -ErrorAction SilentlyContinue; Stop-Su 'RemoteHound is being installed or removed on this computer' }
        if (Test-RhTunnelStopped) { Remove-Item -LiteralPath $Prev -Recurse -Force -ErrorAction SilentlyContinue; Stop-Su 'the tunnel was stopped on this computer meanwhile' }
        # Last: the guard that finishes this update if this process does not
        # (a restart, Windows Update, a crash): Invoke-CmdGuard.
        if (-not (Register-RhGuard)) { Unregister-RhGuard; Remove-Item -LiteralPath $Prev -Recurse -Force -ErrorAction SilentlyContinue; Stop-Su 'the update guard (a Scheduled Task that puts the old version back after a restart) could not be registered' }
    } catch {
        $why = $_.Exception.Message
        if ($why.StartsWith('RHSU:')) { $why = $why.Substring(5) } else { $why = 'the update could not be checked ({0})' -f (Clean $why 200) }
        Remove-Item -LiteralPath $Next -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath (Join-Path $D 'script.gz') -Force -ErrorAction SilentlyContinue
        Write-Out ('refused: {0}. Nothing was changed.' -f $why)
        Write-Text (Join-Path $D 'refused') ''
        return 1
    }
    $new = $m.Version
    Write-Out ("Client version {0} ({1}) for Windows, signature checked. Replacing version {2}." -f $new, $m.Kind, $old)
    Write-TLog 'INFO' ("client update: version {0} -> {1} ({2}), signature good" -f $old, $new, $m.Kind)
    Remove-Item -LiteralPath $ConnF -Force -ErrorAction SilentlyContinue
    if (-not (Switch-RhFiles $names)) {
        if ((Invoke-RhUndo) -eq 0) { Unregister-RhGuard; Write-Out "failed: the new files could not be put in place; version $old stays." }
        else { Write-Out "failed: the new files could not be put in place, and version $old could not be put back completely. The update guard tries again every 15 minutes and at the next start." }
        return 1
    }
    Remove-Item -LiteralPath $Next -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-RhTunnelStopped -Back) {      # turned off while the files were moved
        if ((Invoke-RhUndo) -ne 1) { Unregister-RhGuard }; Write-Out "failed: the tunnel was turned off on this computer meanwhile, so version $old stays and the tunnel is not started."; return 1
    }
    $null = Restart-RhTunnel
    $waited = 0
    while ($waited -lt $SuWait) {
        if (Test-RhConnected $new) {
            Remove-Item -LiteralPath (Join-Path $Prev 'pending') -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $Prev -Recurse -Force -ErrorAction SilentlyContinue
            Unregister-RhGuard
            Write-TLog 'INFO' "client update: version $new connected"
            Write-Out "Version $new is installed and connected."
            return 0
        }
        if (-not [IO.File]::Exists((Join-Path $Prev 'pending'))) { break }
        Start-Sleep -Seconds 2; $waited += 2
    }
    $r = Invoke-RhUndo
    if ($r -ne 1) { Unregister-RhGuard }
    if ($r -eq 2) { Write-Out 'failed: RemoteHound was installed again or removed meanwhile.'; return 1 }
    Write-TLog 'WARN' "client update: version $new did not connect; going back to version $old"
    $null = Restart-RhTunnel -Back
    if ($r -eq 0) { Write-Out ("failed: version {0} did not connect within {1} minutes, so version {2} is back." -f $new, [int]($SuWait / 60), $old) }
    else { Write-Out "failed: version $new did not connect, and version $old could not be put back completely. The update guard tries again every 15 minutes and at the next start." }
    return 1
}
# An update whose process is gone (crash, power loss). Called with the lock:
# the new version is kept if it is the one that connected and going back had
# not begun, else the old one is put back.
function Invoke-RhSettle {
    $mk = Get-RhMarker
    if (-not $mk) {
        if ([IO.File]::Exists($GuardF) -and -not (Test-Path -LiteralPath $Prev)) { Unregister-RhGuard }   # left over
        return
    }
    if (Test-RhUpdaterAlive $mk) { return }
    if (-not $mk.Id) { Write-TLog 'WARN' ('client update: {0} cannot be read; going back' -f $mk.File) }
    $sid = $mk.Id; $sv = $mk.New; $SD = $mk.SD
    $back = $false
    if (-not $mk.Undo -and $sv -and (Get-RhInstalled) -ceq $sv -and (Test-RhConnected $sv)) {
        Remove-Item -LiteralPath (Join-Path $Prev 'pending') -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $Prev, $Next -Recurse -Force -ErrorAction SilentlyContinue
        $st = 'done'; $sx = '0'; $msg = "The runner was stopped during the update. Version $sv is installed and connected."
    } else {
        if ((Invoke-RhUndo) -eq 1) { return }
        $back = $true; $st = 'failed'; $sx = '1'; $msg = ('failed: the runner was stopped during the update, so version {0} is back.' -f (Get-RhInstalled))
    }
    Unregister-RhGuard
    Write-TLog 'WARN' "client update: $msg"
    if ($SD -and (Get-RunState $SD) -eq 'running') { Join-Output $SD; Complete-Run $SD $sid $st $sx $msg }
    if ($back) { Restart-RhTunnel -Back }
}
# The marker of an update that is not settled: undo (going back has begun)
# or pending, with the run and the new version if it can be read; else $null.
function Get-RhMarker {
    $sm = Join-Path $Prev 'undo'; $undo = $true
    if (-not [IO.File]::Exists($sm)) { $sm = Join-Path $Prev 'pending'; $undo = $false }
    if (-not [IO.File]::Exists($sm)) { return $null }
    $mk = @{ File = $sm; Undo = $undo; Id = ''; New = ''; SD = '' }
    $parts = @((Read-Text $sm) -split ' ')
    if ($parts.Count -eq 3 -and (Test-Value $RunRe $parts[0]) -and (Test-Value '^[1-9][0-9]{0,5}\z' $parts[2])) {
        $mk.Id = $parts[0]; $mk.New = $parts[2]; $mk.SD = Join-Path $Runs $parts[0]
    }
    return $mk
}
# Is the runner that started the update still there (in this boot)? Then it decides.
function Test-RhUpdaterAlive($Mk) {
    if (-not $Mk.SD) { return $false }
    if (-not (Test-ProcAlive (Read-Text (Join-Path $Mk.SD 'pid')))) { return $false }   # PID and start time
    # Only a boot ID read on both sides that differs says it is another process.
    $rb = Read-Text (Join-Path $Mk.SD 'boot'); $cb = Get-BootId
    if ((Test-Value '^[0-9]{1,12}\z' $rb) -and (Test-Value '^[0-9]{1,12}\z' $cb)) { return (Test-SameBoot $rb $cb) }
    return $true
}
# Going back, tried a few times: a file can be held open for a moment (an
# antivirus scan). 0 done, 1 still not complete, 2 nothing to undo.
function Invoke-RhUndo {
    $r = 1
    for ($i = 0; $i -lt 3; $i++) {
        $r = Undo-RhUpdate
        if ($r -ne 1) { return $r }
        Start-Sleep -Seconds $SuRetry
    }
    return $r
}
# The update guard: a Scheduled Task (SYSTEM) that runs the copy of the old
# runner in previous\ at startup (after 2 minutes) and every 15 minutes, until
# the update is settled. So an update is finished or undone also when the
# runner that started it is gone (a restart, Windows Update, a crash) and the
# new version never connects, which would otherwise start no runner. Fixed
# arguments; the copy is in previous\, with the install folder's protected DACL.
function Register-RhGuard {
    if (-not $IsWin) { return $true }
    try {
        $a = New-ScheduledTaskAction -Execute (Get-PsExe) -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File {0} _guard' -f (Quote $GuardPs1))
        $boot = New-ScheduledTaskTrigger -AtStartup; $boot.Delay = 'PT2M'
        $rep = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(15)) -RepetitionInterval (New-TimeSpan -Minutes 15)
        $s = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
        $p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        # A task of that name made by someone else is deleted, not updated
        # (an update would keep its permissions); then a new one is made, and
        # read back: SYSTEM, and exactly this one action.
        try { Unregister-ScheduledTask -TaskName $GuardTask -Confirm:$false -ErrorAction Stop } catch { }
        if (Test-RhTaskThere $GuardTask) { throw 'a task of that name is there (or it could not be checked) and could not be removed' }
        Write-Atomic $GuardF "1`n"
        $null = Register-ScheduledTask -TaskName $GuardTask -Action $a -Trigger @($boot, $rep) -Settings $s -Principal $p -ErrorAction Stop
        $t = Get-ScheduledTask -TaskName $GuardTask -ErrorAction Stop
        $acts = @($t.Actions)
        $uid = [string]$t.Principal.UserId
        try { $usid = (New-Object System.Security.Principal.NTAccount($uid)).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $usid = $uid }   # the name is localized
        if (($usid -cne $SidSystem -and @('SYSTEM', 'NT AUTHORITY\SYSTEM', $SidSystem) -notcontains $uid) -or $acts.Count -ne 1 -or
            [string]$acts[0].Execute -cne [string]$a.Execute -or [string]$acts[0].Arguments -cne [string]$a.Arguments) { throw 'the registered task is not the one asked for' }
        return $true
    } catch { Write-TLog 'ERROR' ('client update: the update guard could not be registered: {0}' -f (Clean $_.Exception.Message 200)); return $false }
}
# .guard is deleted only once the task is gone, so the next run or flush
# tries again (Invoke-RhSettle). No output.
# Is the Scheduled Task there? Only "not found" says no: a query that fails,
# or no ScheduledTasks module, counts as there (it gates deleting .guard).
function Test-RhTaskThere([string]$Name) {
    if (-not $IsWin) { return $false }
    if (-not (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue)) { return $true }
    try { $null = Get-ScheduledTask -TaskName $Name -ErrorAction Stop; return $true }
    catch { return ($_.CategoryInfo.Category -ne 'ObjectNotFound') }
}
function Unregister-RhGuard {
    if ($IsWin) {
        try { Unregister-ScheduledTask -TaskName $GuardTask -Confirm:$false -ErrorAction Stop } catch { }
        if (Test-RhTaskThere $GuardTask) { Write-TLog 'WARN' 'client update: the update guard task could not be removed (or checked); tried again later'; return }
    }
    Remove-Item -LiteralPath $GuardF -Force -ErrorAction SilentlyContinue
}
# _guard: if the update's runner is gone, give the new version up to 10
# minutes to connect, then settle it (Invoke-RhSettle): kept if it connected,
# else the old version is put back. With nothing to settle it removes itself.
function Invoke-CmdGuard {
    Assert-Admin '_guard'
    $mk = Get-RhMarker
    if (-not $mk) { Unregister-RhGuard; return }
    if (Test-RhUpdaterAlive $mk) { return }
    Write-TLog 'INFO' 'client update guard: the update is not settled and its runner is gone'
    $waited = 0
    while ($waited -lt $SuWait) {
        $mk = Get-RhMarker
        if (-not $mk -or $mk.Undo -or -not $mk.New -or (Test-RhConnected $mk.New)) { break }
        Start-Sleep -Seconds 5; $waited += 5
    }
    for ($i = 0; $i -lt 60 -and -not (Enter-RunLock); $i++) { Start-Sleep -Seconds $SuRetry }
    if (-not $script:HaveLock) { Write-TLog 'INFO' 'client update guard: another run is in progress; tried again later'; return }
    try {
        if (Test-RhHeld) { Write-TLog 'INFO' 'RemoteHound is being installed or removed; not now'; return }
        Invoke-RhSettle
    } finally { Exit-RunLock }
    if (-not (Get-RhMarker)) { Unregister-RhGuard }
}
# _stop-update, for the enrollment script: while it writes files, no runner
# may put an update's files over them or start the tunnel. New runners stay
# out while .installing exists (Test-RhHeld); the one that has the lock is
# stopped, unless it is in the middle of another task: that one goes on, and
# finds the hold before its next run. The enrollment script deletes
# .installing when its files are written; if it died, the hold ends by itself
# after 10 minutes or a restart.
function Get-RhRunTask([string]$Id) {
    try { return [string](([IO.File]::ReadAllText((Join-Path (Join-Path $Runs $Id) 'payload.json')) | ConvertFrom-Json).task) } catch { return '' }
}
function Stop-RhRunner([string]$P) {       # PID: one of this file's processes; waits until it is gone
    if ($P -notmatch '^[0-9]{1,10}$' -or [int]$P -eq $PID -or -not $IsWin) { return }
    try { $pr = Get-CimInstance Win32_Process -Filter ("ProcessId={0}" -f [int]$P) -ErrorAction Stop } catch { return }
    if (-not $pr -or -not $pr.CommandLine -or -not ($pr.CommandLine.Contains($Self) -or $pr.CommandLine.IndexOf($GuardPs1, [StringComparison]::OrdinalIgnoreCase) -ge 0)) { return }
    Stop-Process -Id ([int]$P) -Force -ErrorAction SilentlyContinue
    for ($i = 0; $i -lt 10 -and (Get-Process -Id ([int]$P) -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 500 }
}
function Invoke-CmdStopUpdate {
    Assert-Admin '_stop-update'
    Write-Atomic $Hold ((Get-BootId) + "`n")
    $lr = @((Read-Text $LockRun) -split ' ')
    $si = ''; $slp = ''
    if ($lr.Count -eq 2) { $si = $lr[0]; $slp = $lr[1] }
    if (Test-Value $RunRe $si) {
        $ss = Get-RunState (Join-Path $Runs $si)
        if (($ss -eq 'running' -or $ss -eq 'reboot_pending') -and (Get-RhRunTask $si) -cne 'client.signed') { $slp = '' }
    }
    # The update guard goes too: enrollment ends the update (it deletes previous\).
    Unregister-RhGuard
    if ($IsWin) {
        try {
            Get-CimInstance Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe'" -ErrorAction Stop |
                Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -and $_.CommandLine.IndexOf($GuardPs1, [StringComparison]::OrdinalIgnoreCase) -ge 0 } |
                ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        } catch { }
    }
    Stop-RhRunner $slp                       # the runner first: it would settle the update
    $sx = ''
    if ([IO.File]::Exists((Join-Path $Prev 'pending'))) { $sx = @((Read-Text (Join-Path $Prev 'pending')) -split ' ')[0] }
    foreach ($i in @($si, $sx)) {
        if ((Test-Value $RunRe $i) -and (Get-RhRunTask $i) -ceq 'client.signed') {
            $stamp = Read-Text (Join-Path (Join-Path $Runs $i) 'pid')
            if (Test-ProcAlive $stamp) { Stop-RhRunner (@($stamp -split ' ')[0]) }
        }
    }
    Unregister-RhGuard                       # again: a runner stopped just now may have registered it
}

# The record of this runner's own processes, for security.scan (protocol 12.15): what Windows logs about
# our own script text must not look like an attack. In the tasks folder, which only SYSTEM and
# Administrators can change: "<pid> <start> <end>", times in UTC ticks, end 0 while it runs.
# Only a process that runs this file and nothing else, as SYSTEM, is ever noted.
$OwnF = Join-Path $T 'own'
function Test-RhOwnProcess([string[]]$Line, [string]$User) {
    if ($User -cne $SidSystem) { return $false }
    $n = -1; for ($i = 1; $i -lt $Line.Count; $i++) { if ($Line[$i] -ieq '-File') { $n = $i; break } }
    if ($n -lt 0 -or $n + 1 -ge $Line.Count -or @($Line[1..$n]) -inotcontains '-NoProfile') { return $false }
    return ($Line[$n + 1] -ieq $Self -or $Line[$n + 1] -ieq $GuardPs1)
}
function Add-RhOwnProcess([long]$End) {
    try {
        if (-not $IsWin -or -not (Test-Path -LiteralPath $T)) { return }
        if (-not (Test-RhOwnProcess ([Environment]::GetCommandLineArgs()) ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value))) { return }
        $st = [Diagnostics.Process]::GetCurrentProcess().StartTime.ToUniversalTime().Ticks
        if ($End -eq 0 -and (Test-Path -LiteralPath $OwnF) -and (Get-Item -LiteralPath $OwnF).Length -gt 128KB) { Move-Item -LiteralPath $OwnF -Destination "$OwnF.1" -Force }
        # Two runners may write at once. Not written means not proven: its events are reported.
        for ($i = 0; $i -lt 5; $i++) { try { [IO.File]::AppendAllText($OwnF, ("{0} {1} {2}`n" -f $PID, $st, $End)); return } catch { Start-Sleep -Milliseconds 50 } }
    } catch { }
}
function Invoke-Exec([string]$Id) {
    if (-not (Test-Value $RunRe $Id)) { return 1 }
    if (-not (Read-DeviceConf)) { return 1 }
    try { [Console]::OutputEncoding = $Utf8 } catch { }
    $D = Join-Path $Runs $Id
    $ok = Read-KV (Join-Path $D 'params.ok')
    $task = ''
    try { $task = [string](([IO.File]::ReadAllText((Join-Path $D 'payload.json')) | ConvertFrom-Json).task) } catch { return 1 }
    Set-Location -LiteralPath (Join-Path $D 'work')
    # A private temp folder for the task and everything it starts. SYSTEM's
    # default, C:\Windows\Temp, lets ordinary users pre-create folders that
    # Chocolatey's installer and choco's download cache would then unpack and
    # run from as SYSTEM.
    $tmp = Join-Path (Join-Path $D 'work') 'tmp'
    [void][IO.Directory]::CreateDirectory($tmp)
    $env:TEMP = $tmp; $env:TMP = $tmp
    switch -CaseSensitive ($task) {
        'software.install' { return Invoke-SoftwareInstall $ok }
        'software.update' { return Invoke-SoftwareUpdate }
        'system.restart' { return Invoke-SystemRestart $D $ok }
        'logs.errors' { return Invoke-LogsErrors $ok }
        'security.posture' { return Invoke-Posture $Id }
        'security.scan' { return Invoke-SecurityScan $D $Id $ok }
        'client.signed' { return Invoke-ClientSigned $D $Id }
    }
    return 1
}

function Invoke-Main([string[]]$A) {
    $verb = ''; $arg = ''
    if ($A.Count -ge 1) { $verb = [string]$A[0] }
    if ($A.Count -ge 2) { $arg = [string]$A[1] }
    try {
        Add-RhOwnProcess 0
        switch -CaseSensitive ($verb) {
            'run' { $null = Invoke-CmdRun $arg; return 0 }
            'flush' { $null = Invoke-CmdFlush; return 0 }
            'status' { $null = Invoke-CmdStatus; return 0 }
            'history' { $null = Invoke-CmdHistory; return 0 }
            { $_ -in 'enable', 'disable', 'pause', 'resume', 'updates' } { $null = Invoke-CmdSet $verb $arg; return 0 }
            '_exec' { $r = @(Invoke-Exec $arg); return [int]$r[-1] }
            '_stop-update' { $null = Invoke-CmdStopUpdate; return 0 }
            '_guard' { $null = Invoke-CmdGuard; return 0 }
        }
        [Console]::Error.WriteLine('usage: remotehound-tasks.ps1 status | history | enable catalog | disable | pause | resume | updates on | updates off')
        return 2
    } catch {
        $m = $_.Exception.Message
        if ($m.StartsWith('RHT:')) { $m = $m.Substring(4) } else { Write-TLog 'ERROR' ("{0}: {1}" -f $verb, (Clean $m 300)) }
        [Console]::Error.WriteLine('remotehound-tasks: ' + $m)
        return 1
    } finally { Exit-RunLock; Add-RhOwnProcess ([DateTime]::UtcNow.Ticks) }
}

# Dot-sourced (the client tests): define everything, run nothing.
if ($MyInvocation.InvocationName -ne '.') {
    $rc = Invoke-Main $args
    # A step that was given up may still hang, and "exit" would wait for it until the run's time limit.
    if ($script:RhStuck) { [Environment]::Exit([int]@($rc)[-1]) }
    exit $rc
}
'@

# The files a signed update of this client puts in place (protocol 12.14): the
# runner of the installed version reads this table and the here-strings it
# names from this file's syntax tree, and runs none of it.
$RhUpdateFiles = @{ tunnelPs1 = 'tunnel.ps1'; tasksPs1 = 'remotehound-tasks.ps1'; servicesPs1 = 'remotehound-services.ps1'; uninstallPs1 = 'uninstall.ps1' }

Invoke-RemoteHoundEnrol
# Leave nothing behind in the PowerShell session that ran `| iex`.
Remove-Variable -Name tunnelPs1, uninstallPs1, tasksPs1, servicesPs1, RhUpdateFiles -ErrorAction SilentlyContinue
Remove-Item -Path Function:\Invoke-RemoteHoundEnrol -ErrorAction SilentlyContinue

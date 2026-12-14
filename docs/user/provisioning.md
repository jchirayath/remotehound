# Unattended enrollment from a build script

A build pipeline that rebuilds machines — an Azure Virtual Desktop session host redeployed by a script, a Linux server made from a template — can enroll each new machine in RemoteHound without anyone typing a code. It uses a **provisioning code**: a reusable enrollment code an admin creates once on [Enroll](/docs/enroll#provisioning-codes-for-build-scripts).

## Before you start

1. On **Enroll**, choose **Connection type → Provisioning**. Pick the group, the machine type, how many enrollments it allows and how long it is valid. Turn on **Replace the old entry of a rebuilt machine** so each rebuild removes the machine's previous, offline entry.
2. Copy the code (it starts with `rhp_`) into your secret manager, for example an Azure Key Vault secret. It is shown only once.
3. Give your build the code in the environment variable **`RH_PROVISION_CODE`** — from the secret manager, never written into the script itself.

The rules for the script:

- **Never echo the code**, and do not turn on shell tracing (`set -x`, `Set-PSDebug -Trace`) around it.
- **Do not pass the code as a parameter on Windows**, protected or not: Windows logs it. See [Getting the code onto the machine](#getting-the-code-onto-the-machine).
- **Do not put the code in a URL.** The commands below send it in the `X-RemoteHound-Code` header to `/e`. A URL ends up in proxy logs and shell history; RemoteHound and its bundled Caddy mask the code in their logs either way, but other proxies may not.
- **Run as root** (Linux, macOS) or **Administrator / SYSTEM** (Windows), so the tunnel is installed system-wide and starts at boot.
- The script is non-interactive: it asks nothing. It ends with exit status (or `$LASTEXITCODE`) **0** when connected, **2** when enrolled but not online within 60 seconds (its background service keeps trying), and **1** on any other failure.
- Device tasks stay **off** unless the script asks for them: `--tasks=catalog` (Linux, macOS) or `$env:RH_TASKS = 'catalog'` (Windows). The provisioning code's **Device tasks allowed** is the most a device can get.

## Windows (PowerShell, e.g. `az vm run-command`)

The part that runs on the machine:

```powershell
# Runs as SYSTEM / Administrator, with the code already in RH_PROVISION_CODE (see below).
if (-not $env:RH_PROVISION_CODE) { throw 'RH_PROVISION_CODE is not set' }
$env:RH_TASKS = 'catalog'   # leave out to keep device tasks off
irm -Headers @{ 'X-RemoteHound-Code' = $env:RH_PROVISION_CODE } https://rh.example.com/e | iex
$rc = $LASTEXITCODE
Remove-Item Env:RH_PROVISION_CODE
if ($rc -ne 0 -and $rc -ne 2) { throw "RemoteHound enrollment failed (exit $rc)" }
"RemoteHound: this machine is enrolled (exit $rc)"
```

The downloaded script does not contain the code; it reads `RH_PROVISION_CODE` itself, so the variable must have exactly that name.

### Getting the code onto the machine

**Windows logs PowerShell's command lines and script text**, and people signed in to the machine can usually read those logs. So the code must not be:

- a **parameter** of a run command or a Custom Script Extension. *Protected* parameters and `protectedSettings` hide the value in Azure, but the agent still starts PowerShell with it on the command line, and that line is in the **Windows PowerShell** event log;
- written into the **text** of a script, also not one you generate for each build;
- in the **address** (`irm https://…/e/<code> | iex`), which is only for trying a code by hand.

**A new Azure VM: custom data.** Custom data arrives as `C:\AzureData\CustomData.bin`, which only SYSTEM and Administrators can read. Pass it when you create the VM, from a file only you can read (`az vm create … --custom-data <file>`), and delete that file afterwards. With a Bicep template, use a `@secure()` parameter and pass its value in a parameter file or a Key Vault reference, not on the `az` command line, where other users of the build host can see it. The first script on the machine deletes `CustomData.bin`. Put these lines before the ones above:

```powershell
$file = 'C:\AzureData\CustomData.bin'   # holds only the code
$text = [IO.File]::ReadAllText($file).Trim()
Remove-Item $file -Force
if ($text -notmatch '^rhp_') { $text = [Text.Encoding]::ASCII.GetString([Convert]::FromBase64String($text)).Trim() }
$env:RH_PROVISION_CODE = $text
```

**A machine that is already running: encrypt the code to it.** The machine makes a one-time key, and only the encrypted code is sent. Save this as `rh-key.ps1`:

```powershell
# Runs on the machine: makes a key that cannot leave it and prints the public half.
$c = New-SelfSignedCertificate -Subject 'CN=rh-enrol' -CertStoreLocation Cert:\LocalMachine\My -KeyAlgorithm RSA -KeyLength 2048 `
  -KeyExportPolicy NonExportable -KeyUsage KeyEncipherment, DataEncipherment -Provider 'Microsoft Software Key Storage Provider' -NotAfter (Get-Date).AddHours(1)
'CERT ' + $c.Thumbprint + ' ' + [Convert]::ToBase64String($c.RawData)
```

Save this as `rh-enrol.ps1`, followed by the lines that run on the machine from the top of this section:

```powershell
# Runs on the machine: decrypts the code and deletes the key.
$path = 'Cert:\LocalMachine\My\<thumbprint>'
$key = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey((Get-Item $path))
$env:RH_PROVISION_CODE = [Text.Encoding]::ASCII.GetString($key.Decrypt([Convert]::FromBase64String('<encrypted>'), [Security.Cryptography.RSAEncryptionPadding]::OaepSHA256))
Remove-Item $path -DeleteKey
```

Then, on the build host:

```powershell
$vm = @('-g', '<resource-group>', '-n', '<vm>', '--command-id', 'RunPowerShellScript', '--query', 'value[].message', '-o', 'tsv')
$out = (az vm run-command invoke @vm --scripts '@rh-key.ps1') -join "`n"
if ($out -notmatch 'CERT ([0-9A-F]{40}) ([A-Za-z0-9+/=]+)') { throw 'the machine returned no key' }
$thumb = $Matches[1]
$cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($Matches[2]))
$rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert)
# The code goes from Key Vault into a variable; never print it.
$code = az keyvault secret show --vault-name <vault> --name <secret> --query value -o tsv
$enc = [Convert]::ToBase64String($rsa.Encrypt([Text.Encoding]::ASCII.GetBytes($code.Trim()), [Security.Cryptography.RSAEncryptionPadding]::OaepSHA256))
Remove-Variable code
(Get-Content rh-enrol.ps1 -Raw).Replace('<thumbprint>', $thumb).Replace('<encrypted>', $enc) | Set-Content rh-enrol-run.ps1
$out = (az vm run-command invoke @vm --scripts '@rh-enrol-run.ps1') -join "`n"
$out
# az succeeds even when the script on the machine fails, so look for its last line.
if ($out -notmatch 'this machine is enrolled \(exit [02]\)') { throw 'RemoteHound enrollment failed' }
```

**If you used protected parameters before**, as this guide recommended until RemoteHound 0.5.2, or an older RemoteHound, the code is probably in the event logs of the machines it enrolled. Create a new code, store it in place of the old one and revoke the old one. Enrolled machines stay connected.

## Linux (CustomScript, cloud-init)

```sh
#!/bin/sh
# Runs as root. RH_PROVISION_CODE comes from the deployment. Needs curl 7.55 or later.
set -eu
: "${RH_PROVISION_CODE:?RH_PROVISION_CODE is not set}"
printf 'X-RemoteHound-Code: %s\n' "$RH_PROVISION_CODE" | curl -fsSL -H @- https://rh.example.com/e | sh -s -- --tasks=catalog
unset RH_PROVISION_CODE
```

`printf` is built into the shell and `curl -H @-` reads the header from its input, so the code never appears in any process's command line (which other users on the machine could see). Leave out `-s -- --tasks=catalog` to keep device tasks off. A managed run command passes Linux protected parameters as environment variables: name the parameter `RH_PROVISION_CODE`. Run that `az` command on a build host you do not share: the value is in its process list while `az` runs.

The Enroll page shows these commands for your server, ready to copy, when you create the code; the **Provisioning codes** list shows them again later (without the code).

## What happens on each rebuild

- The machine enrolls as a new device named after its hostname, in the code's group, and takes one use of the code. The device page says **Enrolled with provisioning code "<label>"**.
- With **Replace** on, the machine's older entries are deleted — only those that are offline, not disabled, in the same group, report the same hostname and OS, and were enrolled with the same provisioning code or one since revoked. The first switch from a one-time code needs one manual delete; when you move to a new code, revoke the old one.
- With **Keep only the newest machines** set, older machines of the code's pool are deleted too (see the next section).
- Admins get the usual **New device joined** e-mail, naming the provisioning code, the enrollments it has left, and any entry it replaced or removed from the pool.

## Machines that get a new name on every rebuild (AVD)

An Azure Virtual Desktop session host usually gets a new random hostname each time it is rebuilt (for example `avdh3f9a`). **Replace** matches the old entry by hostname, so it never finds one, and every rebuild would leave an offline entry behind. For such machines set **Keep only the newest machines** to the size of the pool (1 to 100) when you create the code:

- After each successful enrollment with the code, RemoteHound ranks the machines **this code** enrolled into its group and machine type by enrollment time, newest first, and deletes those beyond the number you chose.
- It deletes only machines that are **offline**, **not disabled**, and were **not connected or enrolled in the last 15 minutes**. An online machine is never deleted, so the list can show more machines than you chose for a while: an old host that only just went away is removed at the next rebuild. For 15 minutes after RemoteHound itself restarts nothing is removed, while machines reconnect.
- Machines enrolled with another code — including a code you have since revoked — a person's one-time code, or moved to another group are never touched. After you move to a new code, delete the old code's leftover entries by hand once.
- Each deletion is audited as **device.delete** by the system ("pool: kept newest 3 of code AVD pool") and listed in the **New device joined** e-mail under **Removed from the pool (deleted)**.
- You can turn on **Replace** as well: it runs first (same hostname), then the pool is trimmed.
- Every rebuild still uses one enrollment. For a long-lived pool allow plenty, for example **100 enrollments** valid for **365 days**, and replace the code before it runs out.

If the code leaks, its holder could enroll fake machines to push real, offline ones out of the pool. That is why online machines and those active in the last 15 minutes are kept, and why every deletion is e-mailed: revoke the code if you see enrollments you did not expect.

## When something goes wrong

| The build log says | What to do |
|---|---|
| **RH_PROVISION_CODE is not set** / **does not hold a whole provisioning code** | Windows: the script reads the code from that variable. Set it in the same PowerShell process, under exactly that name. |
| **this code is not valid or has expired** | The code was revoked, or `RH_PROVISION_CODE` is empty or cut short. Check the secret. |
| **has reached its limit of enrollments** / **has expired** | Create a new provisioning code, update the secret, revoke the old code. |
| **This provisioning code is for … machines, but this one reports …** | The code was made for another machine type. No use was taken. |
| **RemoteHound is busy** | Too many wrong codes came from this network recently. Wait a minute and run the build step again. |
| exit status **2** | Enrolled, but the tunnel could not connect within 60 seconds (often an outbound firewall on port 2222). The device keeps trying by itself. |

**If the code leaks**, revoke it on Enroll straight away: it stops working at once. Then check **Devices** for machines you did not expect (the device page names the code) and disable them.

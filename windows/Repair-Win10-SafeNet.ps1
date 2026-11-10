<#
Repair-Win10-SafeNet.ps1
Hands-off Windows 10 repair & malware cleanup. Run it ONCE from a normal boot as Administrator.
It asks for your password once (for a single Safe Mode autologon), then needs no user action.

Phase 1 (normal boot, online):
  DISM RestoreHealth -> Defender update + FULL scan -> download & signature-check Safety Scanner,
  Autoruns, Emsisoft Emergency Kit (+ its signature update) -> schedule Phase 3 -> set Safe Mode
  (minimal, no network) + RunOnce + one-time autologon -> Defender Offline scan (reboots into WinRE,
  then into Safe Mode).
Phase 2 (Safe Mode, offline, auto-logon + auto-start):
  turn Safe Mode boot and autologon off -> Safety Scanner full scan + clean -> Emsisoft scan of all
  fixed drives (quarantine) -> Autoruns CSV for manual review -> reboot.
Phase 3 (first normal boot, SYSTEM scheduled task, no logon needed):
  DISM RestoreHealth -> SFC -> task deletes itself.

Logs: C:\RepairLogs (-LogDir). Start with SUMMARY.txt: every phase appends its start/end, each stage's
exit code, warnings/errors, scanner verdicts, Defender detections and the paths of the detailed logs.

-----------------------------------------
References (kept INSIDE FILE as requested)
-----------------------------------------

Safe Mode detection (HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Option exists only in Safe Mode):
- https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/bcdedit--set

Start-Transcript logging:
- https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.host/start-transcript?view=powershell-7.5

DISM global options (/LogPath /LogLevel):
- https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/dism-global-options-for-command-line-syntax?view=windows-11

DISM default log location info:
- C:\Windows\Logs\DISM\dism.log (also discussed here)
  https://learn.microsoft.com/en-us/answers/questions/3905260/how-to-analyze-dism-log

SFC log extraction example (CBS.log [SR] lines):
- https://learn.microsoft.com/en-gb/answers/questions/5543937/how-to-repair-your-system-files-using-dism-and-sfc

Microsoft Safety Scanner (msert.exe, /F:Y /Q; expires 10 days after download):
- https://learn.microsoft.com/en-us/defender-endpoint/safety-scanner-download

Emsisoft Emergency Kit command line scanner (a2cmd):
- https://www.emsisoft.com/en/commandline-scanner/

Autoruns / autorunsc:
- https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns

Autologon registry values (AutoLogonCount wipes DefaultPassword when it hits 0):
- https://learn.microsoft.com/en-us/troubleshoot/windows-server/user-profiles-and-logon/turn-on-automatic-logon

Defender MpCmdRun.exe command line (SignatureUpdate + ScanType 2 = Full):
- https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus

Defender Offline scan (Start-MpWDOScan):
- https://learn.microsoft.com/en-us/powershell/module/defender/start-mpwdoscan

RunOnce '*' prefix runs in Safe Mode:
- https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys

bcdedit safeboot:
- https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/bcdedit--set
#>

[CmdletBinding()]
param(
    [string]$LogDir = "C:\RepairLogs",

    # Controls
    [switch]$SkipDISM,
    [switch]$SkipSFC,
    [switch]$SkipDefender,
    [switch]$SkipSafetyScanner,
    [switch]$SkipEmsisoft,

    # Internal: set by the Phase 3 scheduled task / the Phase 2 RunOnce entry
    [switch]$FinalPhase,
    [switch]$SafeModePhase
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"  # 5.1's download progress bar slows big downloads to a crawl

$TaskName  = "RepairWin10SafeNet-Final"
$SummaryPath = $null
$Winlogon  = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"

# -------------------- Helpers --------------------
# RESULT/WARN/ERROR lines also go to SUMMARY.txt, one file shared by all phases
function Write-Log([string]$Message, [string]$Level = "INFO") {
    $ts = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    Write-Host "[$ts][$Level] $Message"
    if ($script:SummaryPath -and $Level -ne "INFO") {
        Add-Content -Path $script:SummaryPath -Value "[$ts][$Level] $Message" -ErrorAction SilentlyContinue
    }
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-BootMode {
    # 0 normal, 1 Safe Mode minimal, 2 Safe Mode with networking
    $opt = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Option" -Name OptionValue -ErrorAction SilentlyContinue
    if ($opt) { return [int]$opt.OptionValue }
    return 0
}

# Copies a scanner's verdict (the end of its log) into SUMMARY.txt
function Add-LogTail([string]$Path, [int]$Lines = 15) {
    if ($SummaryPath -and (Test-Path $Path)) {
        Get-Content $Path -Tail $Lines -ErrorAction SilentlyContinue | ForEach-Object { "    | $_" } |
            Add-Content -Path $SummaryPath -ErrorAction SilentlyContinue
    }
}

function Clear-AutoLogon {
    Set-ItemProperty $Winlogon -Name AutoAdminLogon -Value "0"
    Remove-ItemProperty $Winlogon -Name DefaultPassword, AutoLogonCount -ErrorAction SilentlyContinue
}

# Rolls back Phase 1's queueing so a failure can't leave the PC booting into Safe Mode with nothing to run
function Undo-SafeModeQueue([bool]$ClearAutoLogon) {
    & "$env:windir\System32\bcdedit.exe" /deletevalue '{current}' safeboot 2>&1 | Out-Null
    Remove-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" -Name "*RepairWin10SafeNet" -ErrorAction SilentlyContinue
    if ($ClearAutoLogon) { Clear-AutoLogon }
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-Log "Rolled back: Safe Mode boot, RunOnce, autologon and the Phase 3 task removed." "WARN"
}

function Test-Publisher([string]$Path, [string]$Publisher) {
    $sig = Get-AuthenticodeSignature -FilePath $Path
    return ($sig.Status -eq "Valid" -and $sig.SignerCertificate.Subject -match "O=$Publisher")
}

function Ensure-Dir([string]$Path) {
    if (-not (Test-Path $Path)) {
        New-Item -Path $Path -ItemType Directory -Force | Out-Null
    }
}

function Read-NewLines {
    param(
        [Parameter(Mandatory=$true)][string]$Path,
        [Parameter(Mandatory=$true)][ref]$LastIndex
    )
    if (-not (Test-Path $Path)) { return @() }

    # Read all lines; return only the new ones since LastIndex
    # @() keeps a 1-line file an array (strict mode + string indexing would break otherwise)
    $lines = @(Get-Content -Path $Path -ErrorAction SilentlyContinue)

    $start = $LastIndex.Value
    if ($start -lt 0) { $start = 0 }
    if ($start -ge $lines.Count) { return @() }

    $new = $lines[$start..($lines.Count-1)]
    $LastIndex.Value = $lines.Count
    return $new
}

function Invoke-ProcessWithLiveLogs {
    param(
        [Parameter(Mandatory=$true)][string]$FilePath,
        [Parameter(Mandatory=$true)][string]$Arguments,
        [Parameter(Mandatory=$true)][string]$StdOutPath,
        [Parameter(Mandatory=$true)][string]$StdErrPath,
        [Parameter(Mandatory=$true)][string]$MergedLogPath,
        [string]$StageName = "Process",
        [int]$HeartbeatSeconds = 15
    )

    # Start process with stdout/stderr redirected to files,
    # and stream NEW lines from those files to console as they appear.
    Write-Log "=== Stage: $StageName ==="
    Write-Log "Running: $FilePath $Arguments"
    Write-Log "StdOut: $StdOutPath"
    Write-Log "StdErr: $StdErrPath"

    # Ensure clean files
    Remove-Item -Force -ErrorAction SilentlyContinue $StdOutPath, $StdErrPath, $MergedLogPath | Out-Null

    $p = Start-Process -FilePath $FilePath -ArgumentList $Arguments `
                       -NoNewWindow -PassThru `
                       -RedirectStandardOutput $StdOutPath `
                       -RedirectStandardError  $StdErrPath
    $null = $p.Handle  # without a cached handle Start-Process leaves ExitCode empty

    $outIdx = 0
    $errIdx = 0
    $lastActivity = Get-Date

    while (-not $p.HasExited) {
        $outNew = @(Read-NewLines -Path $StdOutPath -LastIndex ([ref]$outIdx))
        $errNew = @(Read-NewLines -Path $StdErrPath -LastIndex ([ref]$errIdx))

        foreach ($l in $outNew) { if ($l) { Write-Host $l; Add-Content -Path $MergedLogPath -Value $l } }
        foreach ($l in $errNew) { if ($l) { Write-Host $l; Add-Content -Path $MergedLogPath -Value $l } }

        if (($outNew.Count + $errNew.Count) -gt 0) {
            $lastActivity = Get-Date
        } else {
            $delta = (New-TimeSpan -Start $lastActivity -End (Get-Date)).TotalSeconds
            if ($delta -ge $HeartbeatSeconds) {
                Write-Log "$StageName still running..."
                $lastActivity = Get-Date
            }
        }

        Start-Sleep -Seconds 2
        $p.Refresh()
    }

    # Flush remaining output after exit
    $outNew = Read-NewLines -Path $StdOutPath -LastIndex ([ref]$outIdx)
    $errNew = Read-NewLines -Path $StdErrPath -LastIndex ([ref]$errIdx)
    foreach ($l in $outNew) { if ($l) { Write-Host $l; Add-Content -Path $MergedLogPath -Value $l } }
    foreach ($l in $errNew) { if ($l) { Write-Host $l; Add-Content -Path $MergedLogPath -Value $l } }

    Write-Log "$StageName ExitCode: $($p.ExitCode) (log: $MergedLogPath)" "RESULT"
    return $p.ExitCode
}

# Uses script-scope $LogDir/$stamp; output files are <Tag>_stdout/_stderr/_<stamp>.txt
function Invoke-Stage([string]$Name, [string]$FilePath, [string]$Arguments, [string]$Tag) {
    Invoke-ProcessWithLiveLogs -FilePath $FilePath -Arguments $Arguments `
        -StdOutPath (Join-Path $LogDir "${Tag}_stdout_$stamp.txt") `
        -StdErrPath (Join-Path $LogDir "${Tag}_stderr_$stamp.txt") `
        -MergedLogPath (Join-Path $LogDir "${Tag}_$stamp.txt") -StageName $Name
}

function Invoke-Dism {
    $dismLog = Join-Path $LogDir "dism_$stamp.log"
    Invoke-Stage "DISM RestoreHealth" "$env:windir\System32\DISM.exe" "/Online /Cleanup-Image /RestoreHealth /LogPath:`"$dismLog`" /LogLevel:4" "dism" | Out-Null
    Write-Log "DISM log: $dismLog (default log: C:\Windows\Logs\DISM\dism.log)" "RESULT"
}

function Invoke-Sfc {
    Invoke-Stage "SFC /scannow" "$env:windir\System32\sfc.exe" "/scannow" "sfc" | Out-Null
    # Extract SFC lines from CBS.log (only SFC-tagged entries)
    $sfcExtract = Join-Path $LogDir "sfc_results_$stamp.txt"
    & "$env:windir\System32\cmd.exe" /c ('findstr /c:"[SR]" %windir%\Logs\CBS\CBS.log > "' + $sfcExtract + '"') | Out-Null
    Write-Log "SFC results: $sfcExtract" "RESULT"
}

function Save-SignedFile([string]$Url, [string]$Path, [string]$Publisher) {
    Write-Log "Downloading $Url -> $Path"
    Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Path
    if (-not (Test-Publisher $Path $Publisher)) {
        Remove-Item $Path -Force
        throw "$Path is not validly signed by $Publisher. Refusing to use it."
    }
    Write-Log "Signature OK ($Publisher): $Path"
}

function Find-A2cmd([string]$EekDir) {
    Get-ChildItem $EekDir -Recurse -Filter a2cmd.exe -ErrorAction SilentlyContinue |
        Sort-Object { $_.FullName -notmatch 'bin64' } | Select-Object -First 1 -ExpandProperty FullName
}

function Find-MpCmdRun {
    $mp = Join-Path $env:ProgramFiles "Windows Defender\MpCmdRun.exe"
    if (Test-Path $mp) { return $mp }

    $platRoot = Join-Path $env:ProgramData "Microsoft\Windows Defender\Platform"
    if (Test-Path $platRoot) {
        $latest = Get-ChildItem $platRoot -Directory | Sort-Object Name -Descending | Select-Object -First 1
        if ($latest) {
            $candidate = Join-Path $latest.FullName "MpCmdRun.exe"
            if (Test-Path $candidate) { return $candidate }
        }
    }
    return $null
}

# -------------------- Pre-flight --------------------
if (-not (Test-IsAdmin)) { Write-Host "ERROR: Must run as Administrator."; exit 1 }
# 32-bit PowerShell gets System32 redirected to SysWOW64, which has no bcdedit.exe
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { Write-Host "ERROR: Use 64-bit PowerShell."; exit 1 }
# Windows PowerShell 5.1 may default to TLS 1.0, which Microsoft download servers refuse
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

Ensure-Dir $LogDir
$LogDir = (Resolve-Path $LogDir).ProviderPath
# Later phases run the script copy and tools from here as admin/SYSTEM: only SYSTEM + Administrators may write, Users may read
& icacls.exe $LogDir /setowner "*S-1-5-32-544" /T /C /Q | Out-Null
& icacls.exe $LogDir /reset /T /C /Q | Out-Null
& icacls.exe $LogDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" /Q | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Host "ERROR: Could not lock down $LogDir (icacls exit $LASTEXITCODE)."; exit 1 }

$SummaryPath = Join-Path $LogDir "SUMMARY.txt"
$stamp = (Get-Date).ToString("yyyyMMdd-HHmmss")
$transcript = Join-Path $LogDir "Repair-Win10-$stamp.transcript.log"

Start-Transcript -Path $transcript -Append -Force -IncludeInvocationHeader | Out-Null

$bootMode = $null
$queued = $false
$autoLogonSet = $false
$tools     = Join-Path $LogDir "Tools"
$msert     = Join-Path $tools "msert.exe"
$autorunsc = Join-Path $tools "Autoruns\autorunsc64.exe"
$eekDir    = Join-Path $tools "EEK"
try {
    Write-Log "=== Script started ==="
    Write-Log "Transcript: $transcript"
    Write-Log "LogDir: $LogDir"

    $bootMode = Get-BootMode
    $phase = if ($FinalPhase) { "3 (final DISM + SFC)" } elseif ($bootMode -eq 0 -and -not $SafeModePhase) { "1 (normal boot)" } else { "2 (Safe Mode)" }
    Write-Log "===== Phase $phase started, boot mode $bootMode, transcript: $transcript =====" "RESULT"

    # -------------------- Phase 3: first normal boot after Safe Mode (SYSTEM task) --------------------
    if ($FinalPhase) {
        if ($bootMode -ne 0) { Write-Log "Not a normal boot; Phase 3 will retry on the next boot." "WARN"; return }
        # Unregister at the end (deleting the task first might end this very run); also on failure, so it can't loop every boot
        try {
            if (-not $SkipDISM) { Invoke-Dism } else { Write-Log "Skipping DISM." "WARN" }
            if (-not $SkipSFC)  { Invoke-Sfc }  else { Write-Log "Skipping SFC." "WARN" }
        } finally {
            Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
        }
        # Covers the Phase 1 full scan and the Defender Offline scan (history, so older detections show too)
        try {
            foreach ($d in @(Get-MpThreatDetection)) {
                Write-Log "Defender detection $($d.InitialDetectionTime): ThreatID $($d.ThreatID), $($d.Resources -join '; ')" "RESULT"
            }
        } catch { Write-Log "Could not read Defender detections: $($_.Exception.Message)" "WARN" }
        Write-Log "===== All phases finished. Logs: $LogDir (reboot once if SFC repaired files) =====" "RESULT"
        return
    }

    # RunOnce fires at the next admin logon in any boot mode; in normal boot it means Safe Mode was skipped
    if ($SafeModePhase -and $bootMode -eq 0) {
        Write-Log "Started for Safe Mode but this is a normal boot; Safe Mode scans skipped. Phase 3 (DISM + SFC) still runs from its task." "WARN"
        & "$env:windir\System32\bcdedit.exe" /deletevalue '{current}' safeboot 2>&1 | Out-Null
        Clear-AutoLogon
        return
    }

    # -------------------- Phase 1: normal boot (online) --------------------
    if ($bootMode -eq 0) {
        # Ask up front so everything after this is unattended
        $domain, $user = $env:USERDOMAIN, $env:USERNAME   # local account: COMPUTERNAME\user; domain account: DOMAIN\user
        $localUser = Get-LocalUser -Name $env:USERNAME -ErrorAction SilentlyContinue
        if ($localUser -and "$($localUser.PrincipalSource)" -eq "MicrosoftAccount") {
            $guess = Get-ChildItem "HKCU:\Software\Microsoft\IdentityCRL\UserExtendedProperties" -ErrorAction SilentlyContinue |
                Select-Object -First 1 -ExpandProperty PSChildName
            $email = Read-Host "Microsoft account email for the one-time Safe Mode autologon [$guess]"
            $domain, $user = "MicrosoftAccount", $(if ($email) { $email } else { $guess })
        }
        $isLocal = $domain -eq $env:COMPUTERNAME
        if ($isLocal) {
            Add-Type -AssemblyName System.DirectoryServices.AccountManagement
            $machine = [System.DirectoryServices.AccountManagement.PrincipalContext]::new("Machine")
        }
        $autoPass = New-Object Security.SecureString
        if (-not $user) { Write-Log "No account name: no autologon, log in yourself in Safe Mode." "WARN" }
        for ($try = 1; $user -and $try -le 3; $try++) {
            $autoPass = Read-Host "Password for $domain\$user (leave empty to log in yourself in Safe Mode)" -AsSecureString
            # Only local passwords can be checked offline; a typo would otherwise strand you at the Safe Mode login
            $ok = $autoPass.Length -eq 0 -or -not $isLocal
            if (-not $ok) {
                try { $ok = $machine.ValidateCredentials($user, [Net.NetworkCredential]::new("", $autoPass).Password) }
                catch { Write-Log "Can't check the password ($($_.Exception.Message)); using it unchecked." "WARN"; $ok = $true }
            }
            if ($ok) { break }
            Write-Log "Wrong password for $domain\$user (try $try of 3)." "WARN"
            $autoPass = New-Object Security.SecureString
        }

        if (-not $SkipDISM) { Invoke-Dism } else { Write-Log "Skipping DISM." "WARN" }

        $mp = if ($SkipDefender) { $null } else { Find-MpCmdRun }
        if ($SkipDefender) {
            Write-Log "Skipping Defender." "WARN"
        } elseif (-not $mp) {
            Write-Log "MpCmdRun.exe not found; skipping Defender full scan." "WARN"
        } else {
            Invoke-Stage "Defender SignatureUpdate" $mp "-SignatureUpdate" "defender_signatureupdate" | Out-Null
            # ScanType 2 = Full; exit code 2 means threats were found
            Invoke-Stage "Defender Full Scan" $mp "-Scan -ScanType 2" "defender_scan" | Out-Null
        }

        # Safe Mode has no network: fetch everything now. A failed tool is skipped, not fatal.
        Write-Log "=== Stage: download tools for Safe Mode ==="
        Ensure-Dir $tools
        if (-not $SkipSafetyScanner) {
            try { Save-SignedFile "https://go.microsoft.com/fwlink/?LinkId=212732" $msert "Microsoft Corporation" }
            catch { Write-Log "Safety Scanner download failed: $($_.Exception.Message)" "WARN" }
        }
        try {
            $zip = Join-Path $tools "Autoruns.zip"
            Invoke-WebRequest -UseBasicParsing -Uri "https://download.sysinternals.com/files/Autoruns.zip" -OutFile $zip
            Expand-Archive -Path $zip -DestinationPath (Join-Path $tools "Autoruns") -Force
            if (-not (Test-Publisher $autorunsc "Microsoft Corporation")) {
                Remove-Item (Join-Path $tools "Autoruns") -Recurse -Force
                throw "autorunsc64.exe signature is not valid."
            }
        } catch { Write-Log "Autoruns download failed: $($_.Exception.Message)" "WARN" }
        if (-not $SkipEmsisoft) {
            try {
                $eekSetup = Join-Path $tools "EmsisoftEmergencyKit.exe"
                Save-SignedFile "https://dl.emsisoft.com/EmsisoftEmergencyKit.exe" $eekSetup "Emsisoft"
                # Silent self-extract; /D= must be last and unquoted. Capped so a non-silent extractor can't block the run.
                $p = Start-Process -FilePath $eekSetup -ArgumentList "/S /D=$eekDir" -PassThru
                if (-not $p.WaitForExit(600000)) { $p.Kill(); throw "Extraction did not finish in 10 minutes." }
                $a2cmd = Find-A2cmd $eekDir
                if (-not $a2cmd) { throw "a2cmd.exe not found after extracting to $eekDir." }
                Invoke-Stage "Emsisoft signature update" $a2cmd "/u" "emsisoft_update" | Out-Null
            } catch { Write-Log "Emsisoft setup failed: $($_.Exception.Message)" "WARN" }
        }

        Write-Log "=== Stage: queue Safe Mode + auto-start ==="
        # Run later phases from a local copy: the original may sit on OneDrive/USB/share, and RunOnce caps at 260 chars
        $localScript = Join-Path $LogDir (Split-Path $PSCommandPath -Leaf)
        if ($localScript -ne $PSCommandPath) { Copy-Item -Path $PSCommandPath -Destination $localScript -Force }

        $passArgs = foreach ($kv in $PSBoundParameters.GetEnumerator()) {
            if ($kv.Key -in 'LogDir', 'FinalPhase', 'SafeModePhase') { continue }
            if ($kv.Value -is [switch]) { if ($kv.Value) { "-$($kv.Key)" } }
            else { "-$($kv.Key) `"$($kv.Value -replace '\\$', '\\')`"" }  # trailing \ would escape the closing quote
        }
        $scriptArgs = "-NoProfile -ExecutionPolicy Bypass -File `"$localScript`" -LogDir `"$($LogDir -replace '\\$', '\\')`" $($passArgs -join ' ')"

        # Phase 3: Task Scheduler doesn't run in Safe Mode, so this first fires on the next normal boot
        $trigger = New-ScheduledTaskTrigger -AtStartup
        $trigger.Delay = "PT2M"  # let the network come up for DISM
        Register-ScheduledTask -TaskName $TaskName -Force -User "NT AUTHORITY\SYSTEM" -RunLevel Highest `
            -Action (New-ScheduledTaskAction -Execute "powershell.exe" -Argument "$scriptArgs -FinalPhase") `
            -Trigger $trigger `
            -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 12)) | Out-Null
        Write-Log "Scheduled Phase 3 task: $TaskName"
        $queued = $true

        & "$env:windir\System32\bcdedit.exe" /set '{current}' safeboot minimal
        if ($LASTEXITCODE -ne 0) { throw "bcdedit failed to enable Safe Mode boot (exit $LASTEXITCODE)." }
        # '*' prefix = run even in Safe Mode; written only after bcdedit succeeded
        $runOnceCmd = "powershell.exe $scriptArgs -SafeModePhase"
        Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" -Name "*RepairWin10SafeNet" -Value $runOnceCmd
        Write-Log "RunOnce: $runOnceCmd"

        if ($autoPass.Length -gt 0) {
            # Plain text is how Winlogon autologon works; AutoLogonCount=1 makes Windows wipe it after one logon
            $autoLogonSet = $true
            Set-ItemProperty $Winlogon -Name AutoAdminLogon    -Value "1"
            Set-ItemProperty $Winlogon -Name DefaultUserName   -Value $user
            Set-ItemProperty $Winlogon -Name DefaultDomainName -Value $domain
            Set-ItemProperty $Winlogon -Name DefaultPassword   -Value ([Net.NetworkCredential]::new("", $autoPass).Password)
            New-ItemProperty $Winlogon -Name AutoLogonCount -Value 1 -PropertyType DWord -Force | Out-Null
            Write-Log "One-time autologon set for $domain\$user."
        } else {
            Write-Log "No password given: log in yourself in Safe Mode." "WARN"
        }
        Write-Log "If stuck in Safe Mode, run as admin: bcdedit /deletevalue {current} safeboot  (or msconfig > Boot > untick Safe boot)" "WARN"
        Write-Log "Have your BitLocker recovery key at hand, just in case." "WARN"

        if (-not $SkipDefender) {
            try {
                Write-Log "Starting Defender Offline scan: reboots into WinRE (~15 min), then into Safe Mode." "RESULT"
                Start-MpWDOScan
                # If Defender Offline silently does nothing (e.g. passive mode), fall through to a plain reboot
                Start-Sleep -Seconds 300
                Write-Log "Defender Offline did not reboot the PC." "WARN"
            } catch {
                Write-Log "Defender Offline scan failed: $($_.Exception.Message)." "WARN"
            }
        }
        Write-Log "Rebooting into Safe Mode." "RESULT"
        Restart-Computer -Force
        return
    }

    # -------------------- Phase 2: Safe Mode (offline) --------------------
    Write-Log "Safe Mode confirmed (OptionValue=$bootMode). Don't close this window; the PC reboots when done."

    # Leave Safe Mode boot and autologon first, so a crash or power-off can't trap the PC or leave the password behind
    & "$env:windir\System32\bcdedit.exe" /deletevalue '{current}' safeboot | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Log "bcdedit failed to disable Safe Mode boot (exit $LASTEXITCODE). Run as admin: bcdedit /deletevalue {current} safeboot" "ERROR"
    } else {
        Write-Log "Safe Mode boot disabled; next reboot is normal Windows."
    }
    Clear-AutoLogon

    # Tools are re-checked here: they sat on disk across a reboot
    if ($SkipSafetyScanner) {
        Write-Log "Skipping Safety Scanner." "WARN"
    } elseif ((Test-Path $msert) -and (Test-Publisher $msert "Microsoft Corporation")) {
        Invoke-Stage "Safety Scanner full scan + clean" $msert "/F:Y /Q" "safetyscanner" | Out-Null
        $msertLog = Join-Path $env:windir "debug\msert.log"
        if (Test-Path $msertLog) {
            $msertCopy = Join-Path $LogDir "msert_$stamp.log"
            Copy-Item $msertLog $msertCopy -Force
            Write-Log "Safety Scanner log: $msertCopy (last lines below)" "RESULT"
            Add-LogTail $msertCopy
        }
    } else {
        Write-Log "Safety Scanner missing or its signature is not valid; skipping." "WARN"
    }

    $a2cmd = if ($SkipEmsisoft) { $null } else { Find-A2cmd $eekDir }
    if ($SkipEmsisoft) {
        Write-Log "Skipping Emsisoft." "WARN"
    } elseif ($a2cmd -and (Test-Publisher $a2cmd "Emsisoft")) {
        # Unquoted: "C:\" would turn \" into an escaped quote
        $drives = ([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady } | ForEach-Object { $_.Name }) -join ','
        $quarantine = Join-Path $LogDir "EEK-Quarantine"
        Ensure-Dir $quarantine
        $eekLog = Join-Path $LogDir "emsisoft_$stamp.log"
        $eekArgs = "/f=$drives /pup /a /n /quarantine=`"$quarantine`" /log=`"$eekLog`""
        Invoke-Stage "Emsisoft scan (quarantine)" $a2cmd $eekArgs "emsisoft_scan" | Out-Null
        Write-Log "Emsisoft log: $eekLog (last lines below)" "RESULT"
        Add-LogTail $eekLog
    } else {
        Write-Log "Emsisoft missing or its signature is not valid; skipping." "WARN"
    }

    if ((Test-Path $autorunsc) -and (Test-Publisher $autorunsc "Microsoft Corporation")) {
        # All entries, all users, signatures + hashes; Microsoft-signed entries hidden to keep the review short
        $csv = Join-Path $LogDir "autoruns_$stamp.csv"
        Start-Process -FilePath $autorunsc -ArgumentList "-accepteula -nobanner -a * -c -h -s -m *" `
            -NoNewWindow -Wait -RedirectStandardOutput $csv
        Write-Log "Autoruns report for your review: $csv" "RESULT"
    } else {
        Write-Log "Autoruns missing or its signature is not valid; skipping." "WARN"
    }

    Write-Log "=== Phase 2 finished; DISM + SFC run automatically after this reboot ===" "RESULT"
}
catch {
    Write-Log "Unhandled error: $($_.Exception.Message)" "ERROR"
    Write-Log $_.Exception.ToString() "ERROR"
    if ($queued) { Undo-SafeModeQueue $autoLogonSet }
    exit 99
}
finally {
    Stop-Transcript | Out-Null
    if (-not $FinalPhase -and $bootMode -ge 1) { Restart-Computer -Force }
}

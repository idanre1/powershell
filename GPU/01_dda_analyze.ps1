<#
.SYNOPSIS
    Read-only DDA (Discrete Device Assignment) readiness analyzer for a Windows Server 2019
    Hyper-V host, focused on passing an NVIDIA GPU into a single VM.

.DESCRIPTION
    This script CHANGES NOTHING. It only inspects the host and reports:
      * OS build and confirmation that DDA is supported (WS2016+).
      * Hyper-V role presence and host IOV/IOMMU (SR-IOV) support.
      * VBS / Device Guard status (informational).
      * Target VM configuration relevant to DDA (stop action, cache, MMIO, memory, checkpoints).
      * Every NVIDIA/display PCIe device with the full SurveyDDA eligibility checks:
          RMRR, ACS, PCIe endpoint type, MSI vs line-based interrupts, MMIO requirement,
          and the PCIe Location Path needed for Dismount/Add-VMAssignableDevice.
      * Devices already dismounted and available for assignment.
      * WEDGED/half-dismounted state detection (stale PCIP proxy nodes, Code 43) + recovery hint.
      * A plain-English verdict + recommended MMIO value, and a restart warning when one is needed.

    Run it in an ELEVATED PowerShell window on the HOST. A transcript is written next to the
    script so you can copy the whole report back easily.

.PARAMETER VMName
    Name of the target VM. If omitted, auto-detects (single VM, or one literally named 'ubuntu').

.PARAMETER OutFile
    Path for the saved report transcript. Defaults to a timestamped file beside this script.

.EXAMPLE
    .\01_dda_analyze.ps1
.EXAMPLE
    .\01_dda_analyze.ps1 -VMName ubuntu
#>

[CmdletBinding()]
param(
    [string]$VMName,
    [string]$OutFile
)

# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------
$ErrorActionPreference = 'Continue'

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
if (-not $OutFile) {
    $stamp   = Get-Date -Format 'yyyyMMdd_HHmmss'
    $OutFile = Join-Path $scriptDir "dda_analysis_$stamp.txt"
}

function Write-Section($title) {
    Write-Host ''
    Write-Host ('=' * 78) -ForegroundColor Cyan
    Write-Host ("  $title") -ForegroundColor Cyan
    Write-Host ('=' * 78) -ForegroundColor Cyan
}
function Write-OK($m)    { Write-Host "  [ OK ]  $m" -ForegroundColor Green }
function Write-Warn($m)  { Write-Host "  [WARN]  $m" -ForegroundColor Yellow }
function Write-Fail($m)  { Write-Host "  [FAIL]  $m" -ForegroundColor Red }
function Write-Info($m)  { Write-Host "  [info]  $m" -ForegroundColor Gray }

$script:verdict       = @()     # collected summary lines
$script:vmName        = $null   # resolved target VM name
$script:vmHighMmioMB  = $null   # VM's current High MMIO window (MB)
$script:gpuMmioReqMB  = 0       # GPU's MEASURED MMIO requirement (MB) -- never assumed
$script:gpuVramMB     = 0       # GPU's MEASURED on-board video memory (MB) -- never assumed
$script:needsReboot   = $false  # set when a wedged/dismounted state needs a host restart to clear

# Start transcript (best-effort)
try { Start-Transcript -Path $OutFile -Force | Out-Null; $transcriptOn = $true }
catch { $transcriptOn = $false }

Write-Section "DDA READINESS ANALYSIS  (read-only)"
Write-Host  "  Generated : $(Get-Date)"
Write-Host  "  Report    : $OutFile"

# ---------------------------------------------------------------------------
# 0. Elevation check
# ---------------------------------------------------------------------------
Write-Section "0. Administrator / elevation"
$isAdmin = ([Security.Principal.WindowsPrincipal] `
            [Security.Principal.WindowsIdentity]::GetCurrent()
          ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($isAdmin) {
    Write-OK "Running elevated."
} else {
    Write-Fail "NOT elevated. Some checks (Get-VMHost, PnP properties) will be incomplete."
    Write-Info "Re-run from an Administrator PowerShell prompt."
    $script:verdict += "Run the script elevated for a complete report."
}

# ---------------------------------------------------------------------------
# 1. Operating system / DDA baseline
# ---------------------------------------------------------------------------
Write-Section "1. Operating system"
$os = Get-CimInstance Win32_OperatingSystem
Write-Info "OS      : $($os.Caption)"
Write-Info "Version : $($os.Version)  (Build $($os.BuildNumber))"

$build = [int]$os.BuildNumber
if ($build -ge 14393) {
    Write-OK "Windows Server 2016 or later -> DDA (Discrete Device Assignment) is SUPPORTED."
} else {
    Write-Fail "Build predates Server 2016 -> DDA not available."
    $script:verdict += "OS too old for DDA."
}
Write-Info "Note: GPU Partitioning (GPU-P) and RemoteFX are NOT available on WS2019 -- DDA gives"
Write-Info "      the WHOLE GPU to exactly ONE VM."

# Firmware / secure boot context (informational)
try {
    $sb = Confirm-SecureBootUEFI -ErrorAction Stop
    Write-Info "Secure Boot (host) : $sb   |   Firmware mode: UEFI"
} catch {
    Write-Info "Secure Boot state could not be read (likely BIOS/legacy or restricted)."
}

# ---------------------------------------------------------------------------
# 2. Hyper-V role
# ---------------------------------------------------------------------------
Write-Section "2. Hyper-V role & PowerShell module"
$hvOk = $false
try {
    $feat = Get-WindowsFeature -Name Hyper-V -ErrorAction Stop
    if ($feat.Installed) { Write-OK "Hyper-V role installed."; $hvOk = $true }
    else                 { Write-Fail "Hyper-V role NOT installed."; $script:verdict += "Install the Hyper-V role." }
} catch {
    # Fall back to the optional-feature API (works when ServerManager cmdlets are absent)
    try {
        $of = Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -ErrorAction Stop
        if ($of.State -eq 'Enabled') { Write-OK "Hyper-V (optional feature) enabled."; $hvOk = $true }
        else { Write-Fail "Hyper-V feature state: $($of.State)"; $script:verdict += "Enable Hyper-V." }
    } catch {
        Write-Warn "Could not query Hyper-V feature state: $($_.Exception.Message)"
    }
}
if (-not (Get-Module -ListAvailable -Name Hyper-V)) {
    Write-Warn "Hyper-V PowerShell module not found; VM checks may be skipped."
}

# ---------------------------------------------------------------------------
# 3. Host IOV / IOMMU (SR-IOV) support  -- the make-or-break check
# ---------------------------------------------------------------------------
Write-Section "3. Host IOMMU / IOV support (VT-d + ACS)"
$vmHost = $null
if ($hvOk) {
    try { $vmHost = Get-VMHost -ErrorAction Stop } catch { Write-Warn "Get-VMHost failed: $($_.Exception.Message)" }
}
if ($vmHost) {
    if ($vmHost.IovSupport) {
        Write-OK "IovSupport = True  -> IOMMU/ACS present. DDA can work on this host."
    } else {
        Write-Fail "IovSupport = False -> host cannot assign devices to a VM yet."
        if ($vmHost.IovSupportReasons) {
            foreach ($r in $vmHost.IovSupportReasons) { Write-Info "reason: $r" }
        }
        Write-Info "Fix in BIOS: enable VT-d (Intel Virtualization Technology for Directed I/O),"
        Write-Info "SR-IOV, and Above-4G Decoding; then cold-boot."
        $script:verdict += "Host IovSupport is False -> enable VT-d/SR-IOV in BIOS."
    }
} else {
    Write-Warn "VMHost info unavailable; cannot confirm IOV support."
}

# ---------------------------------------------------------------------------
# 4. VBS / Device Guard (informational)
# ---------------------------------------------------------------------------
Write-Section "4. Virtualization-based security (informational)"
try {
    $dg = Get-CimInstance -ClassName Win32_DeviceGuard `
          -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction Stop
    $running = @($dg.SecurityServicesRunning)
    if ($running -contains 1) { Write-Info "Credential Guard is RUNNING." }
    if ($running -contains 2) { Write-Info "HVCI (memory integrity) is RUNNING." }
    if (-not $running -or $running -eq 0) { Write-Info "No VBS services running." }
    Write-Info "VBS uses the IOMMU but does NOT block DDA. Leave as-is unless IovSupport is False."
} catch {
    Write-Info "Device Guard state not readable (fine)."
}

# ---------------------------------------------------------------------------
# 5. Target VM configuration
# ---------------------------------------------------------------------------
Write-Section "5. Target VM configuration"
$vm = $null
if ($hvOk) {
    $allVMs = @()
    try { $allVMs = @(Get-VM -ErrorAction Stop) } catch { Write-Warn "Get-VM failed: $($_.Exception.Message)" }

    if ($VMName) {
        $vm = $allVMs | Where-Object { $_.Name -eq $VMName } | Select-Object -First 1
        if (-not $vm) { Write-Warn "No VM named '$VMName'. Available: $($allVMs.Name -join ', ')" }
    }
    if (-not $vm) {
        $vm = $allVMs | Where-Object { $_.Name -eq 'ubuntu' } | Select-Object -First 1
        if (-not $vm -and $allVMs.Count -eq 1) { $vm = $allVMs[0] }
    }
    if ($allVMs.Count -gt 0) { Write-Info "VMs on host: $($allVMs.Name -join ', ')" }
}

if ($vm) {
    Write-Info "Analyzing VM : '$($vm.Name)'  (State: $($vm.State), Gen: $($vm.Generation))"

    # AutomaticStopAction
    if ($vm.AutomaticStopAction -eq 'TurnOff') { Write-OK "AutomaticStopAction = TurnOff (required). " }
    else { Write-Warn "AutomaticStopAction = $($vm.AutomaticStopAction) -> set to TurnOff before assigning."
           $script:verdict += "Set-VM -Name $($vm.Name) -AutomaticStopAction TurnOff" }

    # Dynamic memory
    $mem = Get-VMMemory -VMName $vm.Name -ErrorAction SilentlyContinue
    if ($mem) {
        if ($mem.DynamicMemoryEnabled) {
            Write-Warn "Dynamic Memory ENABLED -> DDA requires STATIC memory."
            $script:verdict += "Set-VM -Name $($vm.Name) -StaticMemory"
        } else { Write-OK "Static memory (Dynamic Memory disabled)." }
    }

    # Write-combining cache
    if ($vm.GuestControlledCacheTypes) { Write-OK "GuestControlledCacheTypes = True (write-combining)." }
    else { Write-Warn "GuestControlledCacheTypes = False -> recommended True for GPUs."
           $script:verdict += "Set-VM -Name $($vm.Name) -GuestControlledCacheTypes `$true" }

    # MMIO windows -- adequacy is judged in section 8 against the GPU's MEASURED requirement,
    # never against an assumed card size.
    $lowMB  = [math]::Round($vm.LowMemoryMappedIoSpace  / 1MB)
    $highMB = [math]::Round($vm.HighMemoryMappedIoSpace / 1MB)
    Write-Info ("Low  MMIO window : {0} MB" -f $lowMB)
    Write-Info ("High MMIO window : {0} MB ({1:N1} GB)" -f $highMB, ($highMB/1024))
    Write-Info "Adequacy is evaluated in section 8 against the GPU's actual MMIO need."
    $script:vmName       = $vm.Name
    $script:vmHighMmioMB = $highMB

    # Checkpoints
    $snaps = Get-VMSnapshot -VMName $vm.Name -ErrorAction SilentlyContinue
    if ($snaps) { Write-Warn "VM has $($snaps.Count) checkpoint(s) -> incompatible while a device is attached." }
    else        { Write-OK "No checkpoints." }

    # Already-assigned devices
    $assigned = Get-VMAssignableDevice -VMName $vm.Name -ErrorAction SilentlyContinue
    if ($assigned) {
        Write-Info "This VM already has assigned device(s):"
        foreach ($a in $assigned) { Write-Info "   -> $($a.LocationPath)" }
    } else { Write-Info "No assignable devices currently attached to this VM." }
} else {
    Write-Warn "No target VM resolved. Re-run with -VMName <name> to include VM checks."
}

# ---------------------------------------------------------------------------
# 6. Dismount state / wedged-device check
# ---------------------------------------------------------------------------
Write-Section "6. Dismount state / wedged-device check"
if ($hvOk) {
    $free = Get-VMHostAssignableDevice -ErrorAction SilentlyContinue
    if ($free) {
        Write-Info "Devices currently dismounted (in the host assignable pool, ready to assign):"
        foreach ($d in $free) { Write-Info "   available -> $($d.LocationPath)  [$($d.InstanceID)]" }
    } else {
        Write-Info "No devices in the host assignable pool (GPU still owned by host -- normal until dismount)."
    }

    # Detect leftovers from a previous failed dismount:
    #   * stale 'PCIP\... - Dismounted' proxy nodes -> card is dismounted-but-wedged (mount back + reboot)
    #   * an NVIDIA device at CM_PROB_FAILED_POST_START (Code 43) with NO stubs -> just needs a reset
    $stalePcip = @(Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -like 'PCIP*' })
    $codes43   = @(Get-PnpDevice -ErrorAction SilentlyContinue |
                   Where-Object { $_.InstanceId -like 'PCI\VEN_10DE*' -and $_.ConfigManagerErrorCode -eq 'CM_PROB_FAILED_POST_START' })

    if ($stalePcip.Count -gt 0 -or ($free -and @($free).Count -gt 0)) {
        Write-Warn "DISMOUNTED/WEDGED state detected (leftover from a previous failed dismount):"
        foreach ($s in $stalePcip) { Write-Info "   stale proxy -> $($s.FriendlyName)  [$($s.InstanceId)]" }
        Write-Warn "This is NOT a hardware fault -- pcip.sys didn't finish attaching, leaving the card in limbo."
        Write-Info "Quick recovery (return functions to host, then RESTART the host):"
        Write-Info '     Get-VMHostAssignableDevice | ForEach-Object { Mount-VMHostAssignableDevice -LocationPath $_.LocationPath }'
        Write-Info '     Restart-Computer -Force'
        Write-Info "...or just run 02_dda_fix.ps1, which performs this mount-back recovery automatically."
        Write-Info "If PCIP stubs remain after reboot: Device Manager -> View -> Show hidden devices ->"
        Write-Info "under 'System devices' uninstall the '... - Dismounted' entries, then reboot again."
        $script:needsReboot = $true
        $script:verdict += "DISMOUNTED/WEDGED GPU -- run the mount-back recovery, then RESTART the host (see section 6)."
    } elseif ($codes43.Count -gt 0) {
        Write-Warn "GPU stuck at Code 43 (CM_PROB_FAILED_POST_START), but NO stale PCIP stubs:"
        foreach ($c in $codes43) { Write-Info "   Code 43 -> $($c.FriendlyName)  [$($c.InstanceId)]" }
        Write-Info "This just needs a device RESET (not a mount-back). A multi-function GPU won't start"
        Write-Info "while its sibling functions are disabled -- enabling the whole board usually clears it:"
        Write-Info '     Get-PnpDevice -PresentOnly | ? { $_.InstanceId -like "PCI\VEN_10DE*" } | % { Enable-PnpDevice -InstanceId $_.InstanceId -Confirm:$false }'
        Write-Info "If it stays Code 43: Device Manager -> uninstall it (leave the driver) -> 'Scan for"
        Write-Info "hardware changes'. 02_dda_fix.ps1 performs this reset automatically."
        $script:verdict += "GPU Code 43 -> enable all board functions (or run 02_dda_fix.ps1) to reset it."
    } else {
        Write-OK "No stale PCIP proxy nodes and no Code 43 wedged NVIDIA devices."
    }
}

# ---------------------------------------------------------------------------
# 7. GPU / PCIe eligibility survey (SurveyDDA logic)
# ---------------------------------------------------------------------------
Write-Section "7. NVIDIA GPU eligibility survey"

# DDA device-property keys (from pciprop.h, per Microsoft SurveyDDA.ps1)
$KEY_DeviceType   = "{3AB22E31-8264-4b4e-9AF5-A8D2D8E33E62} 1"
$KEY_BaseClass    = "{3AB22E31-8264-4b4e-9AF5-A8D2D8E33E62} 3"
$KEY_RMRR         = "{3AB22E31-8264-4b4e-9AF5-A8D2D8E33E62} 34"
$KEY_AcsUp        = "{3AB22E31-8264-4b4e-9AF5-A8D2D8E33E62} 31"

$TYPE_ExpressEndpoint          = 2
$TYPE_RootComplexIntegrated    = 4
$TYPE_ExpressLegacyEndpoint    = 3
$TYPE_ExpressTreatedAsPci      = 5
$ACS_NotSupported              = 0
$BASECLASS_Display             = 3

# Known NVIDIA PCI device IDs (so the card can be identified even with NO vendor driver installed,
# when Windows only shows a generic "Microsoft Basic Display Adapter").
$nvKnown = @{
    '1EB1' = 'Quadro RTX 4000  (Turing TU104, 8 GB, no Resizable BAR)'
    '1EB0' = 'Quadro RTX 5000  (Turing TU104, 16 GB)'
    '1EB8' = 'Tesla T4         (Turing TU104, 16 GB)'
    '1E30' = 'Quadro RTX 6000/8000 (Turing TU102)'
    '2204' = 'GeForce RTX 3090 (Ampere GA102, 24 GB)'
    '2203' = 'GeForce RTX 3090 Ti (Ampere GA102, 24 GB)'
    '2206' = 'GeForce RTX 3080 (Ampere GA102, 10 GB)'
    '2230' = 'RTX A6000        (Ampere GA102, 48 GB)'
    '2231' = 'RTX A5000        (Ampere GA102, 24 GB)'
    '1AD8' = 'TU104 USB 3.1 (VirtualLink/USB-C) controller -- on-GPU function'
    '10F8' = 'TU104 HD Audio controller -- on-GPU function'
    '1AD9' = 'TU104 USB Type-C UCSI controller -- on-GPU function'
}

# Locate present NVIDIA / display-class PCI devices (match ALL functions of an NVIDIA board via
# VEN_10DE, so USB-C / HD-Audio functions of a multi-function GPU also show up).
$pnp = Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue
$gpuDevs = $pnp | Where-Object {
    $_.InstanceId -like 'PCI*' -and
    ( $_.InstanceId -like '*VEN_10DE*' -or $_.Class -eq 'Display' -or $_.Manufacturer -like '*NVIDIA*' -or $_.FriendlyName -like '*NVIDIA*' -or $_.FriendlyName -like '*RTX*' )
}

if (-not $gpuDevs) {
    Write-Warn "No present NVIDIA/Display PCI device found."
    Write-Info "If the GPU is already dismounted/disabled it won't appear here -- check section 6."
} else {
    foreach ($dev in $gpuDevs) {
        Write-Host ''
        Write-Host "  ---- $($dev.FriendlyName) ----" -ForegroundColor White
        Write-Info "InstanceId : $($dev.InstanceId)"
        Write-Info "Status     : $($dev.Status)   ErrorCode: $($dev.ConfigManagerErrorCode)"

        # Parse PCI VEN/DEV/SUBSYS and identify the card from its device ID (works with no driver).
        if ($dev.InstanceId -match 'VEN_([0-9A-Fa-f]{4})&DEV_([0-9A-Fa-f]{4})(?:&SUBSYS_([0-9A-Fa-f]{8}))?') {
            $ven = $Matches[1].ToUpper(); $devid = $Matches[2].ToUpper(); $sub = $Matches[3]
            $idLine = "PCI IDs    : VEN_$ven DEV_$devid" + $(if ($sub) { " SUBSYS_$($sub.ToUpper())" } else { "" })
            Write-Info $idLine
            if ($nvKnown.ContainsKey($devid)) { Write-Info "Identified : $($nvKnown[$devid])" }
        }

        $assignable = $true
        $reasons    = @()

        # Actual on-board video memory -- QUERIED from the driver's registry key, not assumed.
        if ($dev.Class -eq 'Display') {
            try {
                $drvKey = ($dev | Get-PnpDeviceProperty 'DEVPKEY_Device_Driver' -ErrorAction Stop).Data
                if ($drvKey) {
                    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\$drvKey"
                    $raw = (Get-ItemProperty -Path $regPath -ErrorAction Stop).'HardwareInformation.qwMemorySize'
                    if ($raw) {
                        if ($raw -is [byte[]]) { $qw = [System.BitConverter]::ToUInt64($raw, 0) }
                        else                   { $qw = [uint64]$raw }
                        $vramMB = [math]::Round($qw / 1MB)
                        Write-Info ("On-board video memory (QUERIED): {0} MB ({1:N1} GB)" -f $vramMB, ($vramMB/1024))
                        if ($vramMB -gt $script:gpuVramMB) { $script:gpuVramMB = $vramMB }
                    } else {
                        Write-Info "VRAM size not in registry (written by the NVIDIA driver; none installed = expected)."
                    }
                }
            } catch {
                Write-Info "Could not read VRAM from registry (device may be disabled/dismounted)."
            }
        }

        # Location path (needed even if other checks fail)
        $locPath = $null
        try { $locPath = ($dev | Get-PnpDeviceProperty DEVPKEY_Device_LocationPaths -ErrorAction Stop).Data[0] } catch {}

        # RMRR
        try {
            $rmrr = ($dev | Get-PnpDeviceProperty $KEY_RMRR -ErrorAction Stop).Data
            if ($rmrr -ne 0) { $assignable = $false; $reasons += "Firmware pins this device to reserved memory (RMRR)."; Write-Fail "RMRR present -> NOT assignable." }
            else { Write-OK "No RMRR." }
        } catch { Write-Warn "RMRR property unreadable." }

        # ACS
        try {
            $acs = ($dev | Get-PnpDeviceProperty $KEY_AcsUp -ErrorAction Stop).Data
            if ($acs -eq $ACS_NotSupported) { $assignable = $false; $reasons += "Traffic can be redirected to other devices (no ACS)."; Write-Fail "ACS not supported -> NOT assignable." }
            else { Write-OK "ACS OK (traffic isolated)." }
        } catch { Write-Warn "ACS property unreadable." }

        # PCIe endpoint type
        try {
            $dt = ($dev | Get-PnpDeviceProperty $KEY_DeviceType -ErrorAction Stop).Data
            switch ($dt) {
                $TYPE_ExpressEndpoint       { Write-OK "PCIe Express Endpoint (more secure)." }
                $TYPE_RootComplexIntegrated { Write-Warn "Embedded endpoint (less secure) -- usually still works." }
                $TYPE_ExpressLegacyEndpoint {
                    $bc = ($dev | Get-PnpDeviceProperty $KEY_BaseClass -ErrorAction SilentlyContinue).Data
                    if ($bc -eq $BASECLASS_Display) { Write-OK "Legacy Express Endpoint (graphics controller)." }
                    else { $assignable = $false; $reasons += "Legacy non-VGA PCI device."; Write-Fail "Legacy non-VGA -> NOT assignable." }
                }
                $TYPE_ExpressTreatedAsPci   { $assignable = $false; $reasons += "BIOS kept PCIe control (treated as PCI)."; Write-Fail "Treated-as-PCI -> NOT assignable." }
                default                     { $assignable = $false; $reasons += "Old-style PCI/switch device (type $dt)."; Write-Fail "Non-endpoint type $dt -> NOT assignable." }
            }
        } catch { Write-Warn "DeviceType property unreadable." }

        # Interrupts: must be message-signaled (MSI), not line-based (INTx)
        if ($dev.ConfigManagerErrorCode -eq 'CM_PROB_DISABLED') {
            Write-Warn "Device is DISABLED -> cannot verify interrupts/MMIO. Enable it and re-run."
        } else {
            try {
                $pnpId = if ($dev.PNPDeviceID) { $dev.PNPDeviceID } else { $dev.InstanceId }
                $devIdLike = "*" + $pnpId.Replace("\","\\") + "*"
                $irq = Get-WmiObject -Query "select * from Win32_PnPAllocatedResource" |
                       Where-Object { $_.__RELPATH -like "*Win32_IRQResource*" -and $_.Dependent -like $devIdLike }
                if (-not $irq -or $irq.Count -eq 0) {
                    Write-OK "No interrupts reported -- assignment can work."
                } else {
                    $msi = $irq | Where-Object { $_.Antecedent -like "*IRQNumber=42949*" }
                    if (-not $msi -or $msi.Count -eq 0) {
                        $assignable = $false; $reasons += "Only line-based (INTx) interrupts."
                        Write-Fail "Line-based interrupts only -> NOT assignable."
                    } else { Write-OK "Message-signaled interrupts (MSI) -- assignment can work." }
                }

                # MMIO requirement
                $mmio = Get-WmiObject -Query "select * from Win32_PnPAllocatedResource" |
                        Where-Object { $_.__RELPATH -like "*Win32_DeviceMemoryAddress*" -and $_.Dependent -like $devIdLike }
                $mmioTotal = 0
                foreach ($m in $mmio) {
                    $baseAdd = $m.Antecedent.SubString($m.Antecedent.IndexOf('"')+1)
                    $baseAdd = $baseAdd.SubString(0, $baseAdd.IndexOf('"'))
                    $range = Get-WmiObject -Query "select * from Win32_DeviceMemoryAddress" |
                             Where-Object { $_.StartingAddress -like $baseAdd }
                    if ($range) { $mmioTotal += ($range.EndingAddress - $range.StartingAddress) }
                }
                if ($mmioTotal -eq 0) {
                    Write-Info "No MMIO space reported for this function."
                } else {
                    $mmioMB = [math]::Ceiling($mmioTotal / 1MB)
                    Write-Info ("Requires at least {0} MB of MMIO gap space (measured)." -f $mmioMB)
                    if ($dev.Class -eq 'Display' -and $mmioMB -gt $script:gpuMmioReqMB) {
                        $script:gpuMmioReqMB = $mmioMB
                    }
                }
            } catch { Write-Warn "Interrupt/MMIO probe failed: $($_.Exception.Message)" }
        }

        # Location path + verdict per device
        if ($locPath) { Write-Host "  LocationPath: $locPath" -ForegroundColor Magenta }
        else          { Write-Warn "Location path could not be read." }

        if ($assignable) {
            Write-OK "=> This device appears DDA-ASSIGNABLE."
            if ($dev.Class -eq 'Display' -and $locPath) {
                $script:verdict += "GPU '$($dev.FriendlyName)' is assignable. LocationPath: $locPath"
            }
        } else {
            Write-Fail "=> NOT assignable. Reasons: $($reasons -join ' ')"
            $script:verdict += "GPU '$($dev.FriendlyName)' NOT assignable: $($reasons -join ' ')"
        }
    }
}

# ---------------------------------------------------------------------------
# 8. Summary / next actions
# ---------------------------------------------------------------------------
Write-Section "8. SUMMARY / NEXT ACTIONS"

# MMIO recommendation from the GPU's MEASURED requirement (no assumed card size).
if ($script:gpuVramMB -gt 0) {
    Write-Info ("GPU video memory (measured)   : {0} MB ({1:N1} GB)" -f $script:gpuVramMB, ($script:gpuVramMB/1024))
}
if ($script:gpuMmioReqMB -gt 0) {
    $needMB = [math]::Ceiling((($script:gpuMmioReqMB + 512) / 128)) * 128   # measured + 512 MB buffer, rounded to 128 MB
    Write-Info ("GPU MMIO requirement (measured): {0} MB" -f $script:gpuMmioReqMB)
    Write-Info ("Recommended VM High MMIO      : >= {0} MB" -f $needMB)
    if ($null -ne $script:vmHighMmioMB) {
        if ($script:vmHighMmioMB -lt $needMB) {
            Write-Warn ("VM High MMIO ({0} MB) is below the {1} MB this GPU needs." -f $script:vmHighMmioMB, $needMB)
            $script:verdict += "Raise High MMIO: Set-VM -Name $($script:vmName) -HighMemoryMappedIoSpace ${needMB}Mb"
        } else {
            Write-OK ("VM High MMIO ({0} MB) already covers the GPU's {1} MB requirement." -f $script:vmHighMmioMB, $needMB)
        }
    } else {
        $script:verdict += "Set VM High MMIO to at least ${needMB}Mb (Set-VM -HighMemoryMappedIoSpace)."
    }
} else {
    Write-Info "GPU MMIO requirement was not measured (device disabled/dismounted?). Enable the GPU"
    Write-Info "and re-run to get the exact MMIO figure instead of guessing."
}

if ($script:verdict.Count -eq 0) {
    Write-OK "No blocking issues detected. If a GPU LocationPath was printed above, you are ready"
    Write-Info "to run 02_dda_fix.ps1 (or follow docs/02-gpu-passthrough-workflow.md) to assign it."
} else {
    Write-Info "Items to review (top = most important):"
    $i = 1
    foreach ($v in $script:verdict) { Write-Host ("   {0}. {1}" -f $i, $v); $i++ }
}

if ($script:needsReboot) {
    Write-Host ''
    Write-Warn "RESTART REQUIRED: a wedged/half-dismounted state was detected. Run the quick mount-back"
    Write-Warn "recovery (section 6) or 02_dda_fix.ps1, then RESTART the host before assigning the GPU."
}

Write-Host ''
Write-Info "This script made NO changes. Report saved to: $OutFile"

if ($transcriptOn) { try { Stop-Transcript | Out-Null } catch {} }

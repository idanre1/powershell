<#
.SYNOPSIS
    Comprehensively configure a Hyper-V host + VM for DDA (Discrete Device Assignment) and hand an
    NVIDIA GPU (the whole multi-function board by default) to a single VM.

    UNLIKE 01_dda_analyze.ps1, THIS SCRIPT MAKES CHANGES. It will edit VM settings and dismount the GPU
    from the host, then assign it to the VM.

.DESCRIPTION
    Given a VM name, the script:
      1. Verifies elevation + host DDA capability (Hyper-V role, IovSupport/IOMMU). Offers to install
         the Hyper-V role if missing (needs a restart).
      2. Ensures the target VM exists and is STOPPED (offers to stop it).
      3. Applies EVERY DDA prerequisite on the VM (idempotent -- not just the items flagged in a
         particular survey run):
            AutomaticStopAction=TurnOff, StaticMemory, GuestControlledCacheTypes=True,
            Low/High MMIO windows (High sized from the GPU's MEASURED MMIO need), checkpoint check.
      4. Detects the NVIDIA GPU, MEASURES its MMIO requirement (temporarily enabling it if needed),
         then disables + dismounts it from the host and assigns it to the VM.
      5. Reports whether a host RESTART is required and prompts accordingly; optionally starts the VM.

    Re-runnable: already-correct settings and already-assigned devices are detected and skipped.

.PARAMETER VMName
    (Required, positional) Name of the target VM. Example:  .\02_dda_fix.ps1 ubuntu

.PARAMETER DisplayOnly
    Assign ONLY the display/GPU function instead of the whole board. NOT recommended: a modern NVIDIA
    GPU is a multi-function PCIe device (GPU + HD-Audio + USB-C + UCSI) and all functions share one
    PCIe endpoint. Dismounting only one function leaves the siblings bound to the host, which is a
    known cause of the pcip.sys proxy failing to attach and wedging the card (Code 43). By DEFAULT the
    script dismounts + assigns EVERY function of the board together. Use -DisplayOnly only for a
    genuinely single-function card or when you deliberately want to keep the sibling functions.

.PARAMETER HighMmioMB
    Override the High MMIO window (MB). Default 0 = auto (measured requirement + 512 MB buffer).

.PARAMETER LowMmioMB
    Low MMIO window (MB). Default 3072 (3 GB).

.PARAMETER VendorFilter
    PnP InstanceId vendor filter. Default 'VEN_10DE' (NVIDIA).

.PARAMETER Yes
    Answer YES to non-destructive prompts automatically (stop VM, apply config, dismount/assign).
    Does NOT auto-restart the host and does NOT auto-start the VM -- those are always confirmed
    separately (use -AutoReboot / -StartVM for those).

.PARAMETER AutoReboot
    If a restart is required, reboot the host without a further prompt.

.PARAMETER StartVM
    Start the VM automatically after a successful assignment (when no restart is required).

.EXAMPLE
    .\02_dda_fix.ps1 ubuntu

.EXAMPLE
    .\02_dda_fix.ps1 -VMName ubuntu -DisplayOnly -Yes -StartVM
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$VMName,

    [switch]$DisplayOnly,
    [int]$HighMmioMB = 0,
    [int]$LowMmioMB  = 3072,
    [string]$VendorFilter = 'VEN_10DE',
    [switch]$Yes,
    [switch]$AutoReboot,
    [switch]$StartVM
)

$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------
function Write-Section($t) {
    Write-Host ''
    Write-Host ('=' * 78) -ForegroundColor Cyan
    Write-Host "  $t"      -ForegroundColor Cyan
    Write-Host ('=' * 78) -ForegroundColor Cyan
}
function Write-OK($m)   { Write-Host "  [ OK ]  $m" -ForegroundColor Green }
function Write-Warn($m) { Write-Host "  [WARN]  $m" -ForegroundColor Yellow }
function Write-Fail($m) { Write-Host "  [FAIL]  $m" -ForegroundColor Red }
function Write-Info($m) { Write-Host "  [info]  $m" -ForegroundColor Gray }
function Write-Do($m)   { Write-Host "  [ >> ]  $m" -ForegroundColor Magenta }

function Confirm-Action([string]$Message) {
    if ($Yes) { Write-Info "$Message  -> auto-yes (-Yes)"; return $true }
    $ans = Read-Host "  [ ?? ]  $Message [y/N]"
    return ($ans -match '^(y|yes)$')
}
# Reboot is always explicitly confirmed (not governed by -Yes) unless -AutoReboot is passed.
function Confirm-Reboot([string]$Message) {
    if ($AutoReboot) { return $true }
    $ans = Read-Host "  [ ?? ]  $Message [y/N]"
    return ($ans -match '^(y|yes)$')
}

$script:needsReboot   = $false
$script:rebootReasons = @()
function Flag-Reboot($reason) {
    $script:needsReboot = $true
    if ($script:rebootReasons -notcontains $reason) { $script:rebootReasons += $reason }
}

# ---------------------------------------------------------------------------
# Device helpers
# ---------------------------------------------------------------------------
function Get-LocPath($dev) {
    try { return ($dev | Get-PnpDeviceProperty DEVPKEY_Device_LocationPaths -ErrorAction Stop).Data[0] }
    catch { return $null }
}

# Measured MMIO (MB) for a device -- device must be ENABLED to have resources allocated.
function Get-DeviceMmioMB($dev) {
    $pnpId = if ($dev.PNPDeviceID) { $dev.PNPDeviceID } else { $dev.InstanceId }
    $like  = "*" + $pnpId.Replace("\", "\\") + "*"
    $mmio  = Get-WmiObject -Query "select * from Win32_PnPAllocatedResource" |
             Where-Object { $_.__RELPATH -like "*Win32_DeviceMemoryAddress*" -and $_.Dependent -like $like }
    $total = 0
    foreach ($m in $mmio) {
        $b = $m.Antecedent.SubString($m.Antecedent.IndexOf('"') + 1)
        $b = $b.SubString(0, $b.IndexOf('"'))
        $r = Get-WmiObject -Query "select * from Win32_DeviceMemoryAddress" |
             Where-Object { $_.StartingAddress -like $b }
        if ($r) { $total += ($r.EndingAddress - $r.StartingAddress) }
    }
    if ($total -le 0) { return 0 }
    return [int][math]::Ceiling($total / 1MB)
}

Write-Section "DDA FIX  --  THIS SCRIPT MAKES CHANGES"
Write-Info "Target VM     : $VMName"
Write-Info "Functions     : $(if ($DisplayOnly) {'display/GPU function ONLY (-DisplayOnly)'} else {'WHOLE board -- all functions (default)'})"
Write-Info "Vendor filter : $VendorFilter"

# ---------------------------------------------------------------------------
# 0. Elevation
# ---------------------------------------------------------------------------
Write-Section "0. Elevation"
$isAdmin = ([Security.Principal.WindowsPrincipal] `
            [Security.Principal.WindowsIdentity]::GetCurrent()
          ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Fail "Not elevated. Re-run from an Administrator PowerShell prompt."; exit 1 }
Write-OK "Running elevated."

# ---------------------------------------------------------------------------
# 1. Host DDA capability
# ---------------------------------------------------------------------------
Write-Section "1. Host DDA capability"

# Hyper-V role
$hvInstalled = $false
try {
    $feat = Get-WindowsFeature -Name Hyper-V -ErrorAction Stop
    $hvInstalled = [bool]$feat.Installed
} catch {
    try {
        $of = Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -ErrorAction Stop
        $hvInstalled = ($of.State -eq 'Enabled')
    } catch { Write-Warn "Could not determine Hyper-V state: $($_.Exception.Message)" }
}
if (-not $hvInstalled) {
    Write-Fail "Hyper-V role is not installed."
    if (Confirm-Action "Install the Hyper-V role now? (requires a restart)") {
        Write-Do "Installing Hyper-V role..."
        try {
            Install-WindowsFeature -Name Hyper-V -IncludeManagementTools -ErrorAction Stop | Out-Null
        } catch {
            Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -All -NoRestart -ErrorAction Stop | Out-Null
        }
        Flag-Reboot "Hyper-V role was just installed"
        Write-Warn "Hyper-V installed. A restart is required before continuing DDA setup."
    } else {
        Write-Info "Install Hyper-V, reboot, then re-run this script."
        exit 1
    }
}
if (-not $script:needsReboot) { Write-OK "Hyper-V role installed." }

# Import module
if (-not (Get-Module -Name Hyper-V)) {
    try { Import-Module Hyper-V -ErrorAction Stop } catch { Write-Warn "Could not import Hyper-V module: $($_.Exception.Message)" }
}

# IOMMU / IOV -- cannot be fixed in software; needs BIOS.
if (-not $script:needsReboot) {
    try {
        $vmHost = Get-VMHost -ErrorAction Stop
        if ($vmHost.IovSupport) {
            Write-OK "IovSupport = True (IOMMU/ACS present)."
        } else {
            Write-Fail "IovSupport = False -- host cannot assign devices."
            foreach ($r in @($vmHost.IovSupportReasons)) { Write-Info "reason: $r" }
            Write-Info "Fix in the P920 BIOS: enable VT-d, SR-IOV, Above-4G Decoding; then cold boot."
            Write-Info "This is a firmware change; software cannot enable it. Aborting."
            exit 1
        }
    } catch { Write-Warn "Get-VMHost failed: $($_.Exception.Message)" }
}

# pcip.sys -- the DDA "PCI Proxy" driver used during dismount. A malformed ImagePath is a known
# cause of "The required virtualization driver (pcip.sys) failed to load." Verify + offer to repair.
if (-not $script:needsReboot) {
    $pcipKey      = 'HKLM:\SYSTEM\CurrentControlSet\Services\pcip'
    $pcipExpected = '\SystemRoot\System32\drivers\pcip.sys'
    $pcipFile     = Join-Path $env:SystemRoot 'System32\drivers\pcip.sys'
    $pcipImage    = $null
    try { $pcipImage = (Get-ItemProperty -Path $pcipKey -ErrorAction Stop).ImagePath } catch {}

    if (-not (Test-Path $pcipFile)) {
        Write-Fail "pcip.sys is MISSING at $pcipFile."
        Write-Info "Repair Windows files first:  sfc /scannow  (then DISM /Online /Cleanup-Image /RestoreHealth),"
        Write-Info "reboot, and re-run this script. See docs/03-troubleshooting-pcip-dismount-error.md"
        exit 1
    } elseif ($pcipImage -ne $pcipExpected) {
        Write-Warn "pcip service ImagePath looks wrong:"
        Write-Info "  found    : '$pcipImage'"
        Write-Info "  expected : '$pcipExpected'"
        Write-Info "This is the classic cause of 'pcip.sys failed to load' during dismount."
        if (Confirm-Action "Correct the pcip ImagePath now?") {
            try {
                & reg.exe add "HKLM\SYSTEM\CurrentControlSet\Services\pcip" /v ImagePath /t REG_EXPAND_SZ /d $pcipExpected /f | Out-Null
                Write-OK "ImagePath corrected."
                Flag-Reboot "pcip ImagePath was corrected (reboot to reload the proxy driver)"
            } catch { Write-Fail "Failed to set ImagePath: $($_.Exception.Message)" }
        } else {
            Write-Warn "Left ImagePath unchanged -- dismount may keep failing. See docs/03-troubleshooting-pcip-dismount-error.md"
        }
    } else {
        Write-OK "pcip proxy driver healthy (ImagePath + file OK)."
    }
}

# Recovery from a previous FAILED dismount:
#   * Stale "PCIP\... - Dismounted" proxy nodes, or devices sitting in the assignable pool, mean the
#     card is dismounted-but-wedged -> mount back to the host + reboot to re-enumerate cleanly.
#   * A GPU merely stuck at CM_PROB_FAILED_POST_START (Code 43) with NO stale stubs is NOT a
#     dismounted state -- it's reset in place during the enable step (section 4), so it does not
#     force a reboot here.
if (-not $script:needsReboot) {
    $stalePcip = @(Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -like 'PCIP*' })
    $poolNow   = @(Get-VMHostAssignableDevice -ErrorAction SilentlyContinue)

    if ($stalePcip.Count -gt 0 -or $poolNow.Count -gt 0) {
        Write-Warn "Detected a dismounted/wedged state from a previous attempt:"
        foreach ($s in $stalePcip) { Write-Info "  stale proxy : $($s.FriendlyName)  [$($s.InstanceId)]" }
        foreach ($p in $poolNow)   { Write-Info "  in pool     : $($p.LocationPath)" }
        Write-Info "Recovery: return the functions to the host, then REBOOT to re-enumerate cleanly."

        if (Confirm-Action "Mount the dismounted device(s) back to the host now?") {
            if ($poolNow.Count -eq 0) {
                Write-Warn "Nothing in the assignable pool to mount back."
                if ($stalePcip.Count -gt 0) {
                    Write-Info "The stale PCIP stubs aren't in the pool -- remove them in Device Manager (View ->"
                    Write-Info "Show hidden devices -> System devices -> uninstall the '... - Dismounted' entries),"
                    Write-Info "then reboot. See docs/03-troubleshooting-pcip-dismount-error.md"
                }
            }
            foreach ($p in $poolNow) {
                try { Write-Do "Mounting back $($p.LocationPath)"; Mount-VMHostAssignableDevice -LocationPath $p.LocationPath -ErrorAction Stop }
                catch { Write-Warn "Mount-back failed for $($p.LocationPath): $($_.Exception.Message)" }
            }
            Flag-Reboot "recovered a dismounted/wedged GPU (reboot to re-enumerate the card cleanly)"
        } else {
            Write-Warn "Skipped mount-back. A reboot is still required before a clean retry."
            Flag-Reboot "a dismounted/wedged GPU state was detected"
        }
        Write-Info "After the reboot, re-run:  .\02_dda_fix.ps1 $VMName   (detaches the whole board by default)."
    }
}

# If Hyper-V was just installed, we must stop here until the host reboots.
if ($script:needsReboot) {
    Write-Section "RESTART REQUIRED"
    Write-Warn "Reason(s): $($script:rebootReasons -join '; ')"
    if (Confirm-Reboot "Restart the host now?") { Write-Do "Restarting..."; Restart-Computer -Force }
    else { Write-Info "Restart the host manually, then re-run:  .\02_dda_fix.ps1 $VMName" }
    exit 0
}

# ---------------------------------------------------------------------------
# 2. Resolve VM and ensure it is STOPPED
# ---------------------------------------------------------------------------
Write-Section "2. Target VM state"
try { $vm = Get-VM -Name $VMName -ErrorAction Stop }
catch {
    Write-Fail "No VM named '$VMName'."
    try { Write-Info "Available VMs: $((Get-VM).Name -join ', ')" } catch {}
    exit 1
}
Write-Info "VM '$($vm.Name)'  State=$($vm.State)  Generation=$($vm.Generation)"

if ($vm.State -ne 'Off') {
    Write-Warn "DDA changes require the VM to be OFF (currently '$($vm.State)')."
    if (Confirm-Action "Stop VM '$VMName' now?") {
        Write-Do "Stopping VM..."
        try { Stop-VM -Name $VMName -Force -ErrorAction Stop }
        catch {
            Write-Warn "Graceful stop failed ($($_.Exception.Message)); forcing power off."
            Stop-VM -Name $VMName -TurnOff -Force -ErrorAction Stop
        }
        $vm = Get-VM -Name $VMName
    } else {
        Write-Info "Aborting -- VM must be Off to continue."
        exit 1
    }
}
if ($vm.State -ne 'Off') { Write-Fail "VM is still '$($vm.State)'. Aborting."; exit 1 }
Write-OK "VM is Off."

# ---------------------------------------------------------------------------
# 3. Detect the GPU + target functions
# ---------------------------------------------------------------------------
Write-Section "3. Detect GPU"
$nvDevs = @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue |
            Where-Object { $_.InstanceId -like "PCI\$VendorFilter*" })
if (-not $nvDevs -or $nvDevs.Count -eq 0) {
    # Maybe it's already assigned to this VM (a completed prior run).
    $onVmAlready = Get-VMAssignableDevice -VMName $VMName -ErrorAction SilentlyContinue
    if ($onVmAlready) {
        Write-OK "'$VMName' already has assigned device(s) -- nothing to detach:"
        foreach ($d in $onVmAlready) { Write-Info "   -> $($d.LocationPath)" }
        Write-Info "If this is the GPU, you're done. Start the VM with:  Start-VM -Name $VMName"
        exit 0
    }
    # Or it may be dismounted into the host assignable pool, ready to add.
    $pool = Get-VMHostAssignableDevice -ErrorAction SilentlyContinue
    if ($pool) {
        Write-Warn "No present $VendorFilter PnP device, but these are already dismounted (in the host pool):"
        foreach ($p in $pool) { Write-Info "   pool -> $($p.LocationPath)" }
        Write-Info "If one of these is your GPU, it only needs Add-VMAssignableDevice (handled below)."
    } else {
        Write-Fail "No $VendorFilter GPU found and none dismounted. Is the card seated/enabled?"
        exit 1
    }
}

$gpu = $nvDevs | Where-Object { $_.Class -eq 'Display' } | Select-Object -First 1
if (-not $gpu) { $gpu = $nvDevs | Select-Object -First 1 }
if ($gpu) {
    Write-Info "GPU function : $($gpu.FriendlyName)"
    Write-Info "InstanceId   : $($gpu.InstanceId)"
}

# Group functions by shared PCIe device base (strip trailing #PCI(func) segment).
$gpuLp = if ($gpu) { Get-LocPath $gpu } else { $null }
$base  = if ($gpuLp) { $gpuLp -replace '#PCI\([0-9A-Fa-f]+\)$', '' } else { $null }

# By DEFAULT, target EVERY function of the board (they share one PCIe endpoint; dismounting only some
# leaves siblings on the host and wedges the pcip proxy). -DisplayOnly narrows to just the GPU fn.
if (-not $DisplayOnly -and $base) {
    $targets = @($nvDevs | Where-Object {
        $lp = Get-LocPath $_
        $lp -and (($lp -replace '#PCI\([0-9A-Fa-f]+\)$', '') -eq $base)
    })
} elseif ($gpu) {
    $targets = @($gpu)
} else {
    $targets = @()
}

# Warn when -DisplayOnly is used on a multi-function board (partial dismount can wedge pcip.sys).
if ($DisplayOnly -and $base) {
    $siblings = @($nvDevs | Where-Object {
        $lp = Get-LocPath $_
        $lp -and (($lp -replace '#PCI\([0-9A-Fa-f]+\)$', '') -eq $base) -and ($_.InstanceId -ne $gpu.InstanceId)
    })
    if ($siblings.Count -gt 0) {
        Write-Warn "-DisplayOnly on a MULTI-FUNCTION board: leaving $($siblings.Count) sibling function(s) on the host."
        foreach ($s in $siblings) { Write-Info "   left on host -> $($s.FriendlyName)  [$(Get-LocPath $s)]" }
        Write-Info "This is a known cause of pcip.sys wedging the card. Prefer the default (whole board)."
    }
}

if ($targets.Count -gt 0) {
    Write-Info "Functions to assign:"
    foreach ($t in $targets) { Write-Info "   -> $($t.FriendlyName)  [$(Get-LocPath $t)]" }
}

# ---------------------------------------------------------------------------
# 4. Measure MMIO (temporarily enable disabled targets so resources exist)
# ---------------------------------------------------------------------------
Write-Section "4. Measure MMIO requirement"
$reEnabled = @()
foreach ($t in $targets) {
    if ($t.ConfigManagerErrorCode -eq 'CM_PROB_DISABLED' -or $t.Status -eq 'Error') {
        try {
            if ($t.ConfigManagerErrorCode -eq 'CM_PROB_FAILED_POST_START') {
                # Code 43 -- reset the function in place (disable -> enable) so it re-initializes.
                Write-Do "Resetting '$($t.FriendlyName)' (Code 43): disable -> enable..."
                Disable-PnpDevice -InstanceId $t.InstanceId -Confirm:$false -ErrorAction SilentlyContinue
            } else {
                Write-Do "Temporarily enabling '$($t.FriendlyName)' to read its MMIO/BAR sizes..."
            }
            Enable-PnpDevice -InstanceId $t.InstanceId -Confirm:$false -ErrorAction Stop
            $reEnabled += $t.InstanceId
            $after = Get-PnpDevice -InstanceId $t.InstanceId -ErrorAction SilentlyContinue
            if ($after -and $after.ConfigManagerErrorCode -eq 'CM_PROB_FAILED_POST_START') {
                Write-Warn "'$($t.FriendlyName)' is STILL Code 43 after reset."
                Write-Info "If dismount fails, uninstall it in Device Manager (leave the driver) + 'Scan for"
                Write-Info "hardware changes', or reboot, then re-run. See docs/03-troubleshooting-pcip-dismount-error.md"
            }
        } catch { Write-Warn "Could not enable/reset '$($t.FriendlyName)': $($_.Exception.Message)" }
    }
}

$measuredTotal = 0
foreach ($t in $targets) {
    try {
        $mb = Get-DeviceMmioMB $t
        if ($mb -gt 0) { Write-Info ("{0}: {1} MB MMIO (measured)" -f $t.FriendlyName, $mb) }
        $measuredTotal += $mb
    } catch { Write-Warn "MMIO probe failed for '$($t.FriendlyName)': $($_.Exception.Message)" }
}

if ($HighMmioMB -gt 0) {
    $highSet = $HighMmioMB
    Write-Info "High MMIO overridden by parameter: $highSet MB."
} elseif ($measuredTotal -gt 0) {
    $highSet = [int]([math]::Ceiling((($measuredTotal + 512) / 128)) * 128)   # measured + 512 MB buffer, 128-aligned
    Write-Info "High MMIO (measured $measuredTotal MB + 512 MB buffer) => $highSet MB."
} else {
    $highSet = 2048
    Write-Warn "Could not measure MMIO; falling back to $highSet MB. Pass -HighMmioMB to override."
}

# ---------------------------------------------------------------------------
# 5. Show plan + confirm
# ---------------------------------------------------------------------------
Write-Section "5. Planned changes"
Write-Info "VM config: AutomaticStopAction=TurnOff, StaticMemory, GuestControlledCacheTypes=True,"
Write-Info "           LowMMIO=$LowMmioMB MB, HighMMIO=$highSet MB."
Write-Info "GPU      : disable -> dismount (host) -> assign to '$VMName' for:"
foreach ($t in $targets) { Write-Info "           - $(Get-LocPath $t)" }
if (-not (Confirm-Action "Apply these changes now?")) { Write-Info "Aborted by user. No changes made in this section."; exit 0 }

# ---------------------------------------------------------------------------
# 6. Apply VM configuration (comprehensive, idempotent)
# ---------------------------------------------------------------------------
Write-Section "6. Apply VM configuration"

if ($vm.AutomaticStopAction -ne 'TurnOff') {
    Write-Do "AutomaticStopAction -> TurnOff"; Set-VM -Name $VMName -AutomaticStopAction TurnOff
} else { Write-OK "AutomaticStopAction already TurnOff." }

$mem = Get-VMMemory -VMName $VMName
if ($mem.DynamicMemoryEnabled) {
    Write-Do "Dynamic memory -> Static"; Set-VM -Name $VMName -StaticMemory
} else { Write-OK "Static memory already set." }

if (-not $vm.GuestControlledCacheTypes) {
    Write-Do "GuestControlledCacheTypes -> True"; Set-VM -Name $VMName -GuestControlledCacheTypes $true
} else { Write-OK "GuestControlledCacheTypes already True." }

Write-Do "LowMemoryMappedIoSpace  -> $LowMmioMB MB"
Set-VM -Name $VMName -LowMemoryMappedIoSpace ([uint64]$LowMmioMB * 1MB)
Write-Do "HighMemoryMappedIoSpace -> $highSet MB"
Set-VM -Name $VMName -HighMemoryMappedIoSpace ([uint64]$highSet * 1MB)

$snaps = Get-VMSnapshot -VMName $VMName -ErrorAction SilentlyContinue
if ($snaps) {
    Write-Warn "VM has $($snaps.Count) checkpoint(s) -- incompatible with an attached device."
    if (Confirm-Action "Remove all checkpoints for '$VMName'?") {
        Write-Do "Removing checkpoints (merging disks)..."
        $snaps | Remove-VMSnapshot -ErrorAction Stop
    } else { Write-Warn "Leaving checkpoints -- assignment may fail while they exist." }
} else { Write-OK "No checkpoints." }

# ---------------------------------------------------------------------------
# 7. Detach GPU from host + assign to VM
# ---------------------------------------------------------------------------
Write-Section "7. Dismount + assign GPU"
$assignedOk = 0
foreach ($t in $targets) {
    $lp = Get-LocPath $t
    if (-not $lp) { Write-Warn "No location path for $($t.FriendlyName); skipping."; continue }
    Write-Host ''
    Write-Info "Function: $($t.FriendlyName)  [$lp]"

    # Already assigned to this VM?
    $onVm = Get-VMAssignableDevice -VMName $VMName -ErrorAction SilentlyContinue | Where-Object { $_.LocationPath -eq $lp }
    if ($onVm) { Write-OK "Already assigned to '$VMName'."; $assignedOk++; continue }

    # Disable (required before dismount). It may already be disabled.
    $cur = Get-PnpDevice -InstanceId $t.InstanceId -ErrorAction SilentlyContinue
    if ($cur -and $cur.Status -ne 'Error' -and $cur.ConfigManagerErrorCode -ne 'CM_PROB_DISABLED') {
        try { Write-Do "Disabling in host..."; Disable-PnpDevice -InstanceId $t.InstanceId -Confirm:$false -ErrorAction Stop }
        catch { Write-Warn "Disable failed: $($_.Exception.Message)"; Flag-Reboot "a GPU function could not be disabled cleanly" }
    } else { Write-OK "Already disabled." }

    # Dismount from host (unless already in the assignable pool).
    $inPool = Get-VMHostAssignableDevice -ErrorAction SilentlyContinue | Where-Object { $_.LocationPath -eq $lp }
    if (-not $inPool) {
        try {
            Write-Do "Dismounting from host (-Force)..."
            Dismount-VMHostAssignableDevice -Force -LocationPath $lp -ErrorAction Stop
        } catch {
            Write-Fail "Dismount failed: $($_.Exception.Message)"
            Flag-Reboot "a GPU function was in use and could not be dismounted"
            Write-Info "After a host restart the device comes up unbound; re-run to finish."
            continue
        }
    } else { Write-OK "Already dismounted (in host pool)." }

    # Assign to the VM.
    try {
        Write-Do "Assigning to VM '$VMName'..."
        Add-VMAssignableDevice -LocationPath $lp -VMName $VMName -ErrorAction Stop
        Write-OK "Assigned."
        $assignedOk++
    } catch { Write-Fail "Assign failed: $($_.Exception.Message)" }
}

# ---------------------------------------------------------------------------
# 8. Verify
# ---------------------------------------------------------------------------
Write-Section "8. Verify"
$final = Get-VMAssignableDevice -VMName $VMName -ErrorAction SilentlyContinue
if ($final) {
    Write-OK "VM '$VMName' now has assigned device(s):"
    foreach ($f in $final) { Write-Info "   -> $($f.LocationPath)" }
} else {
    Write-Warn "No devices are assigned to '$VMName' yet."
}

# ---------------------------------------------------------------------------
# 9. Restart assessment + next step
# ---------------------------------------------------------------------------
Write-Section "9. Restart assessment"
if ($script:needsReboot) {
    Write-Warn "A HOST RESTART IS REQUIRED."
    foreach ($r in $script:rebootReasons) { Write-Info "reason: $r" }
    Write-Info "After the restart, re-run:  .\02_dda_fix.ps1 $VMName   (to finish any pending dismount)."
    if (Confirm-Reboot "Restart the host now? (this will drop your RDP session)") {
        Write-Do "Restarting host..."; Restart-Computer -Force
    } else {
        Write-Info "Restart the host manually when convenient, then re-run this script."
    }
} else {
    Write-OK "NO host restart is required."
    if ($assignedOk -gt 0) {
        if ($StartVM -or (Confirm-Action "Start VM '$VMName' now?")) {
            Write-Do "Starting VM..."
            try { Start-VM -Name $VMName; Write-OK "VM '$VMName' started." }
            catch { Write-Fail "Start-VM failed: $($_.Exception.Message)" }
        } else {
            Write-Info "Start it later with:  Start-VM -Name $VMName"
        }
        Write-Info "Inside Ubuntu: install the NVIDIA Linux driver, then run 'nvidia-smi' to confirm."
    }
}

Write-Host ''
Write-Info "Done."

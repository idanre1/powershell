<#
.SYNOPSIS
    Return all DDA devices assigned to a Hyper-V VM back to the host.

.DESCRIPTION
    Stops the target VM when required, removes each assigned DDA device from the VM, mounts it on
    the host, and enables the matching PCI PnP device. VM memory, MMIO, cache, checkpoint, and stop
    settings are left unchanged.

    The script is safe to rerun when the VM has no assigned DDA devices.

.PARAMETER VMName
    Name of the VM currently holding the DDA GPU functions.

.PARAMETER Yes
    Answer YES to the return-device and VM power-off prompts.

.EXAMPLE
    .\03_dda_retain.ps1 ubuntu

.EXAMPLE
    .\03_dda_retain.ps1 -VMName ubuntu -Yes
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$VMName,

    [switch]$Yes
)

$ErrorActionPreference = 'Stop'

function Write-Section($Message) {
    Write-Host ''
    Write-Host ('=' * 78) -ForegroundColor Cyan
    Write-Host "  $Message" -ForegroundColor Cyan
    Write-Host ('=' * 78) -ForegroundColor Cyan
}
function Write-OK($Message)   { Write-Host "  [ OK ]  $Message" -ForegroundColor Green }
function Write-Warn($Message) { Write-Host "  [WARN]  $Message" -ForegroundColor Yellow }
function Write-Fail($Message) { Write-Host "  [FAIL]  $Message" -ForegroundColor Red }
function Write-Info($Message) { Write-Host "  [info]  $Message" -ForegroundColor Gray }
function Write-Do($Message)   { Write-Host "  [ >> ]  $Message" -ForegroundColor Magenta }

function Confirm-Action([string]$Message) {
    if ($Yes) {
        Write-Info "$Message  -> auto-yes (-Yes)"
        return $true
    }

    $answer = Read-Host "  [ ?? ]  $Message [y/N]"
    return ($answer -match '^(y|yes)$')
}

function Get-LocationPath($Device) {
    try {
        $property = $Device | Get-PnpDeviceProperty DEVPKEY_Device_LocationPaths -ErrorAction Stop
        return @($property.Data)
    } catch {
        return @()
    }
}

function Get-PnpDevicesByLocationPath([string[]]$LocationPaths) {
    $wanted = @{}
    $matches = @{}
    foreach ($locationPath in $LocationPaths) {
        $wanted[$locationPath] = $true
        $matches[$locationPath] = @()
    }

    $pciDevices = @(Get-PnpDevice -ErrorAction SilentlyContinue |
                   Where-Object { $_.InstanceId -like 'PCI\*' })

    foreach ($device in $pciDevices) {
        foreach ($locationPath in @(Get-LocationPath $device)) {
            if ($wanted.ContainsKey($locationPath)) {
                $matches[$locationPath] += $device
            }
        }
    }

    return $matches
}

Write-Section '1. Prerequisites'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Fail 'Run this script from an elevated PowerShell session (Run as Administrator).'
    exit 1
}
Write-OK 'Running as Administrator.'

$requiredCommands = @(
    'Get-VM',
    'Stop-VM',
    'Get-VMAssignableDevice',
    'Remove-VMAssignableDevice',
    'Get-VMHostAssignableDevice',
    'Mount-VMHostAssignableDevice',
    'Get-PnpDevice',
    'Get-PnpDeviceProperty',
    'Enable-PnpDevice'
)
$missingCommands = @($requiredCommands | Where-Object { -not (Get-Command $_ -ErrorAction SilentlyContinue) })
if ($missingCommands.Count -gt 0) {
    Write-Fail "Required command(s) unavailable: $($missingCommands -join ', ')"
    Write-Info 'Install the Hyper-V and PnpDevice PowerShell modules, then rerun this script.'
    exit 1
}
Write-OK 'Required Hyper-V and PnP commands are available.'

Write-Section '2. Target VM and assigned devices'
try {
    $vm = Get-VM -Name $VMName -ErrorAction Stop
} catch {
    Write-Fail "No VM named '$VMName'."
    try { Write-Info "Available VMs: $((Get-VM).Name -join ', ')" } catch {}
    exit 1
}
Write-Info "VM '$($vm.Name)'  State=$($vm.State)  Generation=$($vm.Generation)"

$assignedDevices = @(Get-VMAssignableDevice -VMName $VMName -ErrorAction SilentlyContinue |
                     Where-Object { -not [string]::IsNullOrWhiteSpace($_.LocationPath) })
if ($assignedDevices.Count -eq 0) {
    Write-OK "VM '$VMName' has no assigned DDA devices. Nothing to return."
    exit 0
}

$locationPaths = @($assignedDevices | Select-Object -ExpandProperty LocationPath -Unique)
Write-Info "DDA device function(s) to return: $($locationPaths.Count)"
foreach ($locationPath in $locationPaths) { Write-Info "   -> $locationPath" }

if (-not (Confirm-Action "Return all listed DDA devices from '$VMName' to the host?")) {
    Write-Info 'Aborted. No changes made.'
    exit 0
}

if ($vm.State -ne 'Off') {
    Write-Warn "DDA removal requires the VM to be Off (currently '$($vm.State)')."
    if (-not (Confirm-Action "Power off VM '$VMName' now?")) {
        Write-Info 'Aborting because the VM must be Off.'
        exit 1
    }

    try {
        Write-Do "Stopping VM '$VMName'..."
        Stop-VM -Name $VMName -Force -Confirm:$false -ErrorAction Stop
    } catch {
        Write-Warn "Requested shutdown failed ($($_.Exception.Message)); forcing power off."
        Stop-VM -Name $VMName -TurnOff -Force -Confirm:$false -ErrorAction Stop
    }

    $vm = Get-VM -Name $VMName -ErrorAction Stop
    if ($vm.State -ne 'Off') {
        Write-Fail "VM '$VMName' is still '$($vm.State)'. Aborting."
        exit 1
    }
}
Write-OK 'VM is Off.'

Write-Section '3. Remove from VM and mount on host'
$results = @{}
foreach ($locationPath in $locationPaths) {
    $results[$locationPath] = [pscustomobject]@{
        Removed = $false
        Mounted = $false
        Enabled = $false
        Errors  = @()
    }

    Write-Host ''
    Write-Info "Device: $locationPath"

    try {
        $stillAssigned = @(Get-VMAssignableDevice -VMName $VMName -ErrorAction SilentlyContinue |
                           Where-Object { $_.LocationPath -eq $locationPath }).Count -gt 0
        if ($stillAssigned) {
            Write-Do 'Removing from VM...'
            Remove-VMAssignableDevice -VMName $VMName -LocationPath $locationPath -Confirm:$false -ErrorAction Stop
        }
        $results[$locationPath].Removed = $true
        Write-OK 'Removed from VM.'
    } catch {
        $message = "Remove from VM failed: $($_.Exception.Message)"
        $results[$locationPath].Errors += $message
        Write-Fail $message
        continue
    }

    try {
        $inPool = @(Get-VMHostAssignableDevice -ErrorAction SilentlyContinue |
                    Where-Object { $_.LocationPath -eq $locationPath }).Count -gt 0
        if ($inPool) {
            Write-Do 'Mounting on host...'
            Mount-VMHostAssignableDevice -LocationPath $locationPath -Confirm:$false -ErrorAction Stop
        }

        $stillInPool = @(Get-VMHostAssignableDevice -ErrorAction SilentlyContinue |
                         Where-Object { $_.LocationPath -eq $locationPath }).Count -gt 0
        if ($stillInPool) { throw 'Device remains in the host assignable pool after mount.' }

        $results[$locationPath].Mounted = $true
        Write-OK 'Mounted on host.'
    } catch {
        $message = "Mount on host failed: $($_.Exception.Message)"
        $results[$locationPath].Errors += $message
        Write-Fail $message
    }
}

Write-Section '4. Enable returned PnP devices'
$mountedPaths = @($locationPaths | Where-Object { $results[$_].Mounted })
$pnpByLocationPath = Get-PnpDevicesByLocationPath $mountedPaths

foreach ($locationPath in $mountedPaths) {
    $matches = @($pnpByLocationPath[$locationPath])
    if ($matches.Count -eq 0) {
        $message = 'No host PCI PnP device appeared at this location path.'
        $results[$locationPath].Errors += $message
        Write-Fail "$locationPath : $message"
        continue
    }

    $allEnabled = $true
    foreach ($device in $matches) {
        try {
            Write-Do "Enabling '$($device.FriendlyName)' [$($device.InstanceId)]..."
            Enable-PnpDevice -InstanceId $device.InstanceId -Confirm:$false -ErrorAction Stop
            $current = Get-PnpDevice -InstanceId $device.InstanceId -ErrorAction Stop
            if ($current.Status -ne 'OK') {
                throw "PnP status is '$($current.Status)' ($($current.ConfigManagerErrorCode))."
            }
            Write-OK "Enabled '$($current.FriendlyName)'."
        } catch {
            $allEnabled = $false
            $message = "Enable failed for '$($device.InstanceId)': $($_.Exception.Message)"
            $results[$locationPath].Errors += $message
            Write-Fail $message
        }
    }
    $results[$locationPath].Enabled = $allEnabled
}

Write-Section '5. Verify'
$remainingOnVm = @(Get-VMAssignableDevice -VMName $VMName -ErrorAction SilentlyContinue |
                   Where-Object { $locationPaths -contains $_.LocationPath })
$remainingInPool = @(Get-VMHostAssignableDevice -ErrorAction SilentlyContinue |
                     Where-Object { $locationPaths -contains $_.LocationPath })

foreach ($device in $remainingOnVm) {
    $results[$device.LocationPath].Removed = $false
    $results[$device.LocationPath].Errors += 'Device is still assigned to the VM.'
}
foreach ($device in $remainingInPool) {
    $results[$device.LocationPath].Mounted = $false
    $results[$device.LocationPath].Errors += 'Device is still in the host assignable pool.'
}

$failedPaths = @()
foreach ($locationPath in $locationPaths) {
    $result = $results[$locationPath]
    if ($result.Removed -and $result.Mounted -and $result.Enabled -and $result.Errors.Count -eq 0) {
        Write-OK "$locationPath returned to the host and enabled."
    } else {
        $failedPaths += $locationPath
        Write-Fail "$locationPath was not fully restored."
        foreach ($message in $result.Errors) { Write-Info "   $message" }
    }
}

Write-Host ''
if ($failedPaths.Count -eq 0) {
    Write-OK "All DDA devices from '$VMName' are available to the host."
    exit 0
}

Write-Fail "$($failedPaths.Count) device function(s) require attention."
Write-Info 'Rerun this script for devices still assigned to the VM.'
Write-Info 'For a path left in the host pool, run:'
foreach ($locationPath in $remainingInPool.LocationPath) {
    Write-Info "   Mount-VMHostAssignableDevice -LocationPath '$locationPath'"
}
Write-Info 'If a mounted device does not reappear or remains in an error state, restart the host.'
exit 1
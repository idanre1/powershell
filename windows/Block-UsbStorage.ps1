<#
Block-UsbStorage.ps1
Blocks USB mass storage (flash drives, external HDD/SSD, card readers, USB CD/DVD) on this PC while
keeping keyboards, mice, dongles, headsets, printers etc. working. Run as Administrator.

How it works (two independent layers, so one still holds if the other is bypassed):
  1. Device Installation Restriction policy "Prevent installation of devices that match any of these
     device IDs" with the USB compatible ID USB\Class_08 (= USB mass-storage interface class, covers both
     BOT/usbstor and UAS/uaspstor). Windows refuses to install the device, so no drive letter appears.
     Keyboards/mice are USB\Class_03 (HID) and are not affected. With -IncludePhones, MTP/WPD devices
     (Android phones, media players) are blocked too.
  2. The USBSTOR and UASPStor storage drivers are disabled (Start = 4).
  Matching devices that are already installed (plugged in or not) are removed now and blocked
  retroactively, so reconnecting them is a new install that the policy refuses.
  -NoRetroactive only blocks new installs: installed devices and the storage drivers are left alone.
  "Found New Hardware" balloons are turned off (DisableBalloonTips policy).

Safety:
  - Must run in 64-bit PowerShell on 64-bit Windows (32-bit PowerShell redirects HKLM\SOFTWARE and
    has no pnputil.exe).
  - Refuses to run if Windows boots from a disk that the block would cut off (USB boot disk).
  - Refuses to change the meaning of deny-list entries someone else configured (e.g. enabling a
    disabled list, or making existing entries retroactive).
  - Every change is recorded in HKLM\SOFTWARE\Block-UsbStorage (original value + written value);
    -Undo reverts only recorded changes that still hold the value this script wrote, then deletes
    the record. Repeated blocks keep the first baseline. No record means -Undo does nothing.
  - Device removal needs pnputil /remove-device (Windows 10 2004+). On older builds already-plugged
    devices are removed at the next reboot instead. Any failed step is reported as a partial result
    with exit code 1.

Usage:
  .\Block-UsbStorage.ps1                    # block USB storage
  .\Block-UsbStorage.ps1 -IncludePhones     # also block phones / MTP devices
  .\Block-UsbStorage.ps1 -NoRetroactive     # block new devices only
  .\Block-UsbStorage.ps1 -Undo              # remove the whole block (re-plug devices afterwards)
  .\Block-UsbStorage.ps1 -WhatIf            # show what would change

Notes:
  - Applies to every user, including administrators.
  - Takes effect immediately for newly plugged devices; a reboot is recommended.
  - On a domain-joined PC a domain GPO that configures the same settings will override this.
  - Combo devices that expose a fake "driver CD" (some 4G/Wi-Fi dongles) lose that CD part.
  - Not covered: Thunderbolt/USB4 NVMe enclosures (PCIe, not USB storage), network shares, Bluetooth.

-----------------------------------------
References
-----------------------------------------

Device installation restriction policies (Deny device IDs / classes, retroactive option):
- https://learn.microsoft.com/en-us/windows/client-management/client-tools/manage-device-installation-with-group-policy
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-deviceinstallation

USB class codes (08h = Mass Storage) and Windows USB compatible IDs (USB\Class_xx):
- https://www.usb.org/defined-class-codes
- https://learn.microsoft.com/en-us/windows-hardware/drivers/install/standard-usb-identifiers

"Turn off Found New Hardware balloons" (DeviceInstall\Settings\DisableBalloonTips):
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-devicesetup

WPD (portable devices) setup class GUID:
- https://learn.microsoft.com/en-us/windows-hardware/drivers/install/system-defined-device-setup-classes-available-to-vendors

pnputil /remove-device, /scan-devices (Windows 10 2004+), exit code 3010 = reboot required:
- https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/pnputil-command-syntax
- https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/pnputil-return-values
#>

#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Block')]
param(
    [Parameter(ParameterSetName = 'Undo')]  [switch]$Undo,
    [Parameter(ParameterSetName = 'Block')] [switch]$IncludePhones,
    [Parameter(ParameterSetName = 'Block')] [switch]$NoRetroactive
)

$ErrorActionPreference = 'Stop'

if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    throw 'Run this script in 64-bit PowerShell: 32-bit PowerShell redirects HKLM\SOFTWARE (breaking -Undo) and has no pnputil.exe.'
}

$RestrictKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions'
$SettingsKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Settings'
$DriverKeys  = 'HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR',
               'HKLM:\SYSTEM\CurrentControlSet\Services\UASPStor'

# Undo record. Value names are "<registry key>/<value name>".
$StateKey   = 'HKLM:\SOFTWARE\Block-UsbStorage'
$EntriesRec = "$StateKey\Entries"   # deny-list entries we added: data = entry
$ValuesRec  = "$StateKey\Values"    # values we set: data = [original kind | 'Absent', original data, written data]

$StorageIds   = @('USB\Class_08')
$PhoneIds     = @('USB\MS_COMP_MTP')
$PhoneClasses = @('{eec5ad98-8080-425f-922a-dabf3de3f69a}')   # WPD

$script:Failures       = [System.Collections.Generic.List[string]]::new()
$script:RebootRequired = $false

# ---------------------------------------------------------------- registry helpers

function New-KeyIfMissing([string]$Key) {
    # Never New-Item -Force an existing registry key: it wipes its values.
    if (-not (Test-Path $Key)) { New-Item -Path $Key -Force | Out-Null }
}

function Get-RegValue([string]$Key, [string]$Name) {
    if (-not (Test-Path $Key)) { return $null }
    $item = Get-Item $Key
    if ($item.GetValueNames() -notcontains $Name) { return $null }
    [pscustomobject]@{
        Kind = "$($item.GetValueKind($Name))"
        Data = $item.GetValue($Name, $null, 'DoNotExpandEnvironmentNames')
    }
}

function Get-ValueMap([string]$Key) {
    $map = @{}
    if (Test-Path $Key) {
        $item = Get-Item $Key
        foreach ($n in $item.GetValueNames()) { if ($n) { $map[$n] = $item.GetValue($n) } }
    }
    $map
}

function Split-RecordId([string]$Id) {
    $i = $Id.LastIndexOf('/')
    $Id.Substring(0, $i), $Id.Substring($i + 1)
}

# Sets a DWORD and records its original state (only the first time, so repeated runs keep the baseline).
function Set-TrackedDword([string]$Key, [string]$Name, [int]$Value) {
    $id = "$Key/$Name"
    if (-not $PSCmdlet.ShouldProcess("$Key\$Name", "Set to $Value")) { return }
    if ($null -eq (Get-RegValue $ValuesRec $id)) {
        $orig = Get-RegValue $Key $Name
        $rec  = if ($orig) { $orig.Kind, "$($orig.Data)", "$Value" } else { 'Absent', '-', "$Value" }
        New-KeyIfMissing $ValuesRec
        New-ItemProperty -Path $ValuesRec -Name $id -Value ([string[]]$rec) -PropertyType MultiString -Force | Out-Null
    }
    New-KeyIfMissing $Key
    New-ItemProperty -Path $Key -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
}

# Restores a recorded value, unless someone changed it after we wrote it.
function Restore-TrackedValue([string]$Id, [string[]]$Rec) {
    $key, $name = Split-RecordId $Id
    $kind, $origData, $written = $Rec
    $cur = Get-RegValue $key $name
    if ($null -eq $cur -or "$($cur.Data)" -ne $written) {
        Write-Warning "$key\$name was changed after the block was applied; left as is."
        return
    }
    if (-not $PSCmdlet.ShouldProcess("$key\$name", "Restore original ($kind $origData)")) { return }
    if ($kind -eq 'Absent') {
        Remove-ItemProperty -Path $key -Name $name
        return
    }
    $value = switch ($kind) { 'DWord' { [int]$origData } 'QWord' { [long]$origData } default { $origData } }
    New-ItemProperty -Path $key -Name $name -Value $value -PropertyType $kind -Force | Out-Null
}

# Adds entries to a policy list (e.g. Restrictions\DenyDeviceIDs) and enables the policy.
function Add-PolicyList([string]$Name, [string[]]$Entries) {
    $listKey = Join-Path $RestrictKey $Name
    if (-not $PSCmdlet.ShouldProcess($listKey, "Add $($Entries -join ', ')")) { return }

    New-KeyIfMissing $listKey
    $current = Get-ValueMap $listKey
    $nums = @($current.Keys | Where-Object { $_ -match '^\d+$' } | ForEach-Object { [int]$_ })
    $next = if ($nums) { ($nums | Measure-Object -Maximum).Maximum + 1 } else { 1 }
    foreach ($e in $Entries) {
        if ($current.Values -contains $e) { continue }
        New-KeyIfMissing $EntriesRec
        New-ItemProperty -Path $EntriesRec -Name "$listKey/$next" -Value $e -PropertyType String -Force | Out-Null
        New-ItemProperty -Path $listKey -Name "$next" -Value $e -PropertyType String -Force | Out-Null
        $next++
    }
    Set-TrackedDword $RestrictKey $Name 1
    if (-not $NoRetroactive) { Set-TrackedDword $RestrictKey "${Name}Retroactive" 1 }
}

# Reasons why changing a shared deny list would alter the effect of entries this script doesn't own.
function Get-PolicyListConflict([string]$Name) {
    $listKey = Join-Path $RestrictKey $Name
    $owned   = Get-ValueMap $EntriesRec
    $foreign = @((Get-ValueMap $listKey).Keys | Where-Object { -not $owned.ContainsKey("$listKey/$_") })
    $enabled = (Get-RegValue $RestrictKey $Name).Data -eq 1
    $retro   = (Get-RegValue $RestrictKey "${Name}Retroactive").Data -eq 1

    if ($NoRetroactive -and $retro) {
        "${Name}Retroactive is already on, so -NoRetroactive can't be honoured (run -Undo first if this script set it)."
    }
    if ($foreign.Count -and -not $enabled) {
        "$listKey has existing entries but the policy is off; enabling it would activate them."
    }
    if ($foreign.Count -and -not $NoRetroactive -and -not $retro) {
        "$listKey has existing non-retroactive entries; making the list retroactive would remove those devices too. Use -NoRetroactive."
    }
}

# ---------------------------------------------------------------- device helpers

function Test-DeviceBlocked([string]$InstanceId, [string[]]$Ids, [string[]]$Classes) {
    $props = Get-PnpDeviceProperty -InstanceId $InstanceId -ErrorAction SilentlyContinue -KeyName 'DEVPKEY_Device_HardwareIds', 'DEVPKEY_Device_CompatibleIds', 'DEVPKEY_Device_ClassGuid'
    foreach ($p in $props) {
        foreach ($v in @($p.Data)) {
            if ($Ids -contains "$v" -or $Classes -contains "{$("$v".Trim('{}'))}") { return $true }
        }
    }
    $false
}

# Reason to refuse if Windows boots from a disk that would be blocked (or if that can't be determined).
function Get-BootDiskConflict([string[]]$Ids, [string[]]$Classes) {
    try {
        $disks = @(Get-Disk | Where-Object { $_.IsBoot -or $_.IsSystem })
        $disks += @(Get-Partition -DriveLetter $env:SystemDrive.TrimEnd(':') | Get-Disk)
        if (-not $disks) { return 'Could not identify the boot/system disk.' }
        foreach ($d in ($disks | Sort-Object Number -Unique)) {
            if ("$($d.BusType)" -eq 'USB') { return "Windows disk $($d.Number) ($($d.FriendlyName)) is a USB disk." }
            $id = (Get-CimInstance Win32_DiskDrive -Filter "Index=$($d.Number)").PNPDeviceID
            if (-not $id) { return "Could not find the device of Windows disk $($d.Number)." }
            while ($id -and $id -notlike 'HTREE\ROOT\*') {
                if (Test-DeviceBlocked $id $Ids $Classes) { return "Windows disk $($d.Number) is behind blocked device $id." }
                $id = (Get-PnpDeviceProperty -InstanceId $id -KeyName 'DEVPKEY_Device_Parent').Data
            }
        }
    } catch {
        return "Could not check the boot/system disk: $_"
    }
}

# Includes non-present devices: an already-installed device skips installation on reconnect, so the
# deny policy only catches it once its devnode is gone.
function Get-BlockedInstalledDevice([string[]]$Ids, [string[]]$Classes) {
    Get-PnpDevice | Where-Object {
        ($Classes -contains "$($_.ClassGuid)") -or
        ($_.InstanceId -like 'USB\*' -and (Test-DeviceBlocked $_.InstanceId $Ids $Classes))
    }
}

function Test-PnpUtilModern {
    $ErrorActionPreference = 'Continue'   # PS 5.1 + 'Stop' would throw on native stderr
    $help = & pnputil.exe /? 2>&1 | Out-String
    ($help -match '/remove-device') -and ($help -match '/scan-devices')
}

function Invoke-PnpUtil([string[]]$PnpArgs) {
    $ErrorActionPreference = 'Continue'
    $out = & pnputil.exe @PnpArgs 2>&1 | Out-String
    switch ($LASTEXITCODE) {
        0       { }
        3010    { $script:RebootRequired = $true }
        default { $script:Failures.Add("pnputil $($PnpArgs -join ' ') -> exit $LASTEXITCODE ($($out.Trim()))") }
    }
}

function Write-Result([string]$Done) {
    if ($WhatIfPreference) { return }
    if ($script:Failures.Count) {
        Write-Warning "$Done only PARTIALLY:`n - $($script:Failures -join "`n - ")"
        exit 1
    }
    Write-Host "$Done." -ForegroundColor Green
    if ($script:RebootRequired) { Write-Host 'A reboot is required to finish.' -ForegroundColor Yellow }
}

# ---------------------------------------------------------------- actions

function Invoke-Block([string[]]$Ids, [string[]]$Classes) {
    $problems = @(Get-BootDiskConflict $Ids $Classes) + @(Get-PolicyListConflict 'DenyDeviceIDs')
    if ($Classes) { $problems += @(Get-PolicyListConflict 'DenyDeviceClasses') }
    $problems = @($problems | Where-Object { $_ })
    if ($problems) { throw "Refusing to block USB storage, nothing was changed:`n - $($problems -join "`n - ")" }

    $removeNow = (-not $NoRetroactive) -and (Test-PnpUtilModern)
    if (-not $NoRetroactive -and -not $removeNow) {
        Write-Warning 'This Windows build has no pnputil /remove-device (needs Windows 10 2004+); already-plugged devices are removed at the next reboot.'
        $script:RebootRequired = $true
    }

    Add-PolicyList 'DenyDeviceIDs' $Ids
    if ($Classes) { Add-PolicyList 'DenyDeviceClasses' $Classes }
    Set-TrackedDword $SettingsKey 'DisableBalloonTips' 1
    if (-not $NoRetroactive) {
        foreach ($k in $DriverKeys) { if (Test-Path $k) { Set-TrackedDword $k 'Start' 4 } }
    }

    if ($removeNow) {
        try { $installed = @(Get-BlockedInstalledDevice $Ids $Classes) }
        catch { $installed = @(); $script:Failures.Add("Could not list installed devices: $_") }
        foreach ($d in $installed) {
            # Removing a parent also removes its children; skip those.
            if (-not (Get-PnpDevice -InstanceId $d.InstanceId -ErrorAction SilentlyContinue)) { continue }
            if ($PSCmdlet.ShouldProcess("$($d.FriendlyName) [$($d.InstanceId)]", 'Remove device (unsaved data on it may be lost)')) {
                Invoke-PnpUtil '/remove-device', $d.InstanceId
            }
        }
        if ($installed -and $PSCmdlet.ShouldProcess('PnP', 'Rescan devices')) { Invoke-PnpUtil '/scan-devices' }
    }

    Write-Result "USB storage blocked (IDs: $($Ids -join ', ')$(if ($Classes) { "; classes: $($Classes -join ', ')" }))"
    if (-not $WhatIfPreference) {
        if ($NoRetroactive) { Write-Host 'Already-installed devices were left working; new ones are blocked.' }
        Write-Host 'Keyboards/mice are unaffected. Reboot recommended. Undo with: .\Block-UsbStorage.ps1 -Undo'
    }
}

function Invoke-Undo {
    if (-not (Test-Path $StateKey)) {
        Write-Host "Nothing to undo: no record of a block applied by this script ($StateKey)."
        return
    }

    $entries = Get-ValueMap $EntriesRec
    $ours    = @{}   # list key -> value names of our entries that are (or would be) removed
    foreach ($recId in $entries.Keys) {
        $listKey, $valueName = Split-RecordId $recId
        $cur = Get-RegValue $listKey $valueName
        if ($null -eq $cur -or "$($cur.Data)" -ne "$($entries[$recId])") { continue }
        if (-not $ours.ContainsKey($listKey)) { $ours[$listKey] = @() }
        $ours[$listKey] += $valueName
        if ($PSCmdlet.ShouldProcess("$listKey\$valueName", "Remove $($entries[$recId])")) {
            Remove-ItemProperty -Path $listKey -Name $valueName
        }
    }

    # A list that still holds other entries keeps its enable/retroactive flags.
    $keepFlags = @()
    foreach ($listKey in @($entries.Keys | ForEach-Object { (Split-RecordId $_)[0] } | Sort-Object -Unique)) {
        if (-not (Test-Path $listKey)) { continue }
        $others = @((Get-ValueMap $listKey).Keys | Where-Object { @($ours[$listKey]) -notcontains $_ })
        if ($others) { $keepFlags += Split-Path $listKey -Leaf }
        elseif ($PSCmdlet.ShouldProcess($listKey, 'Remove empty list')) { Remove-Item -Path $listKey }
    }

    $values = Get-ValueMap $ValuesRec
    foreach ($recId in $values.Keys) {
        $key, $name = Split-RecordId $recId
        if ($key -eq $RestrictKey -and $keepFlags -contains ($name -replace 'Retroactive$')) {
            Write-Warning "$key\$name left as is: the $($name -replace 'Retroactive$') list still has other entries."
            continue
        }
        Restore-TrackedValue $recId $values[$recId]
    }

    # Empty policy keys have no effect, so removing them is safe even if they pre-existed.
    foreach ($k in $RestrictKey, $SettingsKey, (Split-Path $RestrictKey)) {
        if (-not (Test-Path $k)) { continue }
        $item = Get-Item $k
        if ($item.ValueCount -eq 0 -and $item.SubKeyCount -eq 0 -and $PSCmdlet.ShouldProcess($k, 'Remove empty key')) {
            Remove-Item -Path $k
        }
    }

    if ($PSCmdlet.ShouldProcess($StateKey, 'Remove undo record')) { Remove-Item -Path $StateKey -Recurse }
    if ((Test-PnpUtilModern) -and $PSCmdlet.ShouldProcess('PnP', 'Rescan devices')) { Invoke-PnpUtil '/scan-devices' }
    Write-Result 'USB storage unblocked. Re-plug devices (or reboot) to reinstall them'
}

# ---------------------------------------------------------------- main

$ids     = $StorageIds
$classes = @()
if ($IncludePhones) { $ids += $PhoneIds; $classes += $PhoneClasses }

if ($Undo) { Invoke-Undo } else { Invoke-Block $ids $classes }

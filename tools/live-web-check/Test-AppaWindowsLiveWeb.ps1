#requires -Version 5.1
<#
.SYNOPSIS
Checks Google and YouTube in the stock Windows x64 Appa Alpha 1 user interface.
.DESCRIPTION
Select the extracted Appa.exe when prompted, pass -AppaExe, or run beside it.
Each site opens in its own temporary Appa session. The test uses Windows UI
Automation on that session only. It sends no global keystrokes and does not
modify the installation. The JSON result is printed in the PowerShell window.
A PASS means a visible website document supplied its expected search control.
Video playback, account sign-in, and search results are outside this check.
#>
[CmdletBinding()]
param([string]$AppaExe, [ValidateRange(15,180)][int]$PageTimeout = 60)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'This test needs an interactive Windows desktop.' }
if (-not [Environment]::UserInteractive) { throw 'Run in an unlocked interactive desktop session.' }
function Select-AppaLauncher {
    # Windows file dialogs need an STA thread, including when called from an MTA host.
    $space = [runspacefactory]::CreateRunspace()
    $picker = [powershell]::Create()
    try {
        $space.ApartmentState = [Threading.ApartmentState]::STA
        $space.ThreadOptions = [System.Management.Automation.Runspaces.PSThreadOptions]::ReuseThread
        $space.Open()
        $picker.Runspace = $space
        $dialogCode = {
            Add-Type -AssemblyName System.Windows.Forms
            $dialog = [System.Windows.Forms.OpenFileDialog]::new()
            try {
                $dialog.Title = 'Choose Appa.exe in the extracted Windows Alpha 1 folder'
                $dialog.Filter = 'Appa launcher (Appa.exe)|Appa.exe'
                $dialog.CheckFileExists = $true
                $dialog.Multiselect = $false
                if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { $dialog.FileName }
            } finally { $dialog.Dispose() }
        }
        [void]$picker.AddScript($dialogCode.ToString())
        $selection = $picker.Invoke()
        if ($picker.HadErrors) { throw 'The Windows file picker could not open. Pass -AppaExe with the extracted launcher path.' }
        if ($selection.Count -eq 1) { return [string]$selection[0] }
    } finally {
        $picker.Dispose()
        $space.Dispose()
    }
}

if (-not $AppaExe) {
    $candidates = @( (Join-Path $PSScriptRoot 'Appa.exe'), (Join-Path $PSScriptRoot 'Appa\Appa.exe') )
    foreach ($candidate in $candidates) {
        $candidateGuest = Join-Path (Split-Path -Parent $candidate) 'runtime\cef\appa-guest.exe'
        if ((Test-Path -LiteralPath $candidate -PathType Leaf) -and (Test-Path -LiteralPath $candidateGuest -PathType Leaf)) {
            $AppaExe = $candidate
            break
        }
    }
    if (-not $AppaExe) { $AppaExe = Select-AppaLauncher }
    if (-not $AppaExe) { Write-Output 'Cancelled before starting Appa.'; exit 2 }
}
$AppaExe = (Get-Item -LiteralPath $AppaExe).FullName
$appDir = Split-Path -Parent $AppaExe
$installedGuest = Join-Path $appDir 'runtime\cef\appa-guest.exe'
# VerifiedRuntime runs the guest from its immutable per-user cache, also in --temporary mode.
$runtimeId = 'd26dd2cf98796589809196d26970ec662ce7fe16ff5bfe7c2abb511276bf1e23'
$guestPin = 'a8b109cd6e5645fa4f1017f3623a97494363f20b2cd02db83a41cca2446070ba'
$local = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
$guest = [IO.Path]::Combine($local,'Appa Chromium','cache',"$runtimeId-lpac1",'cef','appa-guest.exe')
$hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $AppaExe).Hash.ToLowerInvariant()
if ($hash -ne '9bc2f2583dd602e435ff41f7952b5340799ee5526aa683324126438c74269da8') { throw 'The launcher does not match the supplied Windows Alpha 1 release.' }
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $installedGuest).Hash -ne $guestPin) { throw 'The Chromium guest differs from the stock Alpha 1 package.' }
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
if (-not ('AppaWindowIdentity' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class AppaWindowIdentity {
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr hwnd, uint msg, IntPtr w, IntPtr l);
}
'@
}

function Find-UI {
    param($Parent, $Type, [string]$Name, [string]$Id, [switch]$All)
    $conditions = [System.Collections.Generic.List[System.Windows.Automation.Condition]]::new()
    if ($Type) { $conditions.Add([System.Windows.Automation.PropertyCondition]::new([System.Windows.Automation.AutomationElement]::ControlTypeProperty, $Type)) }
    if ($Name) { $conditions.Add([System.Windows.Automation.PropertyCondition]::new([System.Windows.Automation.AutomationElement]::NameProperty, $Name)) }
    if ($Id) { $conditions.Add([System.Windows.Automation.PropertyCondition]::new([System.Windows.Automation.AutomationElement]::AutomationIdProperty, $Id)) }
    if ($conditions.Count -eq 0) { throw 'UI selector is empty.' }
    $condition = $conditions[0]
    if ($conditions.Count -gt 1) { $condition = [System.Windows.Automation.AndCondition]::new($conditions.ToArray()) }
    $scope = [System.Windows.Automation.TreeScope]::Descendants
    if ($All) { return $Parent.FindAll($scope, $condition) }
    return $Parent.FindFirst($scope, $condition)
}

function Is-Shown($Element) {
    if (-not $Element) { return $false }
    try { return (-not $Element.Current.IsOffscreen -and -not $Element.Current.BoundingRectangle.IsEmpty -and $Element.Current.BoundingRectangle.Width -gt 1 -and $Element.Current.BoundingRectangle.Height -gt 1) } catch { return $false }
}

function Find-SessionWindow($Process, [datetime]$Since, [string]$GuestPath) {
    foreach ($entry in @(Get-CimInstance -ClassName Win32_Process -Filter "Name='appa-guest.exe'")) {
        if ($entry.ExecutablePath -ne $GuestPath -or $entry.CreationDate -lt $Since) { continue }
        $ancestor = $entry
        for ($i=0; $i -lt 8 -and $ancestor; $i++) {
            if ([int]$ancestor.ParentProcessId -eq $Process.Id) {
                $proc = Get-Process -Id $entry.ProcessId -ErrorAction SilentlyContinue
                if ($proc -and $proc.MainWindowHandle -ne [IntPtr]::Zero) {
                    return [pscustomobject]@{ Handle=$proc.MainWindowHandle; GuestId=$proc.Id; GuestStart=$proc.StartTime }
                }
                break
            }
            $parentId = [int]$ancestor.ParentProcessId
            if ($parentId -le 0) { break }
            $ancestor = Get-CimInstance Win32_Process -Filter "ProcessId=$parentId"
            if ($ancestor -and $ancestor.CreationDate -lt $Since) { break }
        }
    }
    return $null
}

function Test-WindowIdentity($Session, [string]$GuestPath) {
    if (-not $Session) { return $false }
    [uint32]$owner = 0
    [void][AppaWindowIdentity]::GetWindowThreadProcessId($Session.Handle,[ref]$owner)
    $p = Get-Process -Id $Session.GuestId -ErrorAction SilentlyContinue
    return ($p -and $owner -eq $Session.GuestId -and $p.StartTime -eq $Session.GuestStart -and $p.Path -eq $GuestPath)
}

function Find-Toolbar($Window) {
    $docType = [System.Windows.Automation.ControlType]::Document
    foreach ($doc in @(Find-UI -Parent $Window -Type $docType -Name 'Appa Alpha 1' -All)) {
        if ((Is-Shown $doc) -and (Find-UI -Parent $doc -Type ([System.Windows.Automation.ControlType]::Edit) -Name 'Website address')) { return $doc }
    }
    return $null
}

function New-SiteResult([string]$Site, [string]$Result, [string]$Detail) {
    return [pscustomobject]@{ site=$Site; result=$Result; detail=$Detail }
}

function Observe-Site($Window, $Bar, [string]$HostName, [string]$Brand) {
    $textType = [System.Windows.Automation.ControlType]::Text
    foreach ($label in @('Site could not be opened','Site blocked','The website could not be opened.')) {
        $failure = Find-UI -Parent $Bar -Name $label
        if (-not (Is-Shown $failure)) { continue }
        foreach ($reason in @('The site protection service could not be reached. Try again later.', 'Appa could not refresh phishing protection. Try again later.', 'The site address could not be resolved.', 'Appa blocked a host reported for phishing or scams.', 'The phishing and malware protection service blocked this domain.', 'Appa blocked this advertising or tracking host.', 'Appa blocked a network address on its threat list.', 'This exact address was reported as a verified phishing page.')) {
            if (Is-Shown (Find-UI -Parent $Bar -Name $reason)) { return New-SiteResult $HostName 'BLOCKED_OR_FAILED' $reason }
        }
        return New-SiteResult $HostName 'BLOCKED_OR_FAILED' $label
    }
    $address = Find-UI -Parent $Bar -Type ([System.Windows.Automation.ControlType]::Edit) -Name 'Website address'
    if (-not $address) { return }
    $uri = $null
    $value = $address.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value
    if (-not [Uri]::TryCreate($value,[UriKind]::Absolute,[ref]$uri) -or $uri.Scheme -ne 'https') { return }
    $hostText = Find-UI -Parent $Bar -Type $textType -Name $uri.IdnHost
    $origin = Find-UI -Parent $Bar -Id 'site-origin'
    if (-not ((Is-Shown $hostText) -or ((Is-Shown $origin) -and $origin.Current.Name -eq $uri.IdnHost))) { return }
    $domain = $HostName.Substring(4)
    if ($uri.IdnHost -ne $domain -and -not $uri.IdnHost.EndsWith(".$domain",[StringComparison]::OrdinalIgnoreCase)) { return }
    foreach ($doc in @(Find-UI -Parent $Window -Type ([System.Windows.Automation.ControlType]::Document) -All)) {
        if (-not (Is-Shown $doc)) { continue }
        $title = $doc.Current.Name
        if ($title -match '(?i)Before you continue|Sign in|verify you are human|unusual traffic|consent' -and ($title -match [regex]::Escape($Brand) -or $uri.IdnHost -match '^(consent|accounts)\.')) {
            return New-SiteResult $HostName 'INTERSTITIAL' ("Appa displayed an identity, consent or verification page at " + $uri.IdnHost)
        }
        if ($uri.IdnHost -notin @($domain,$HostName) -or $title -notmatch ('(?i)^' + [regex]::Escape($Brand) + '$')) { continue }
        foreach ($type in @([System.Windows.Automation.ControlType]::Edit, [System.Windows.Automation.ControlType]::ComboBox)) {
            if (Is-Shown (Find-UI -Parent $doc -Type $type -Name 'Search')) {
                return New-SiteResult $HostName 'PASS_HOMEPAGE' ("Committed origin " + $uri.IdnHost + ", visible document " + $title + ", visible search control")
            }
        }
    }
}

function Invoke-SiteTest([string]$HostName, [string]$Brand) {
    $started = [datetime]::Now.AddSeconds(-1)
    $launcher = Start-Process -FilePath $AppaExe -ArgumentList '--temporary' -WorkingDirectory $appDir -PassThru
    $session = $null
    try {
        $until = [datetime]::UtcNow.AddSeconds(70)
        $bar = $null
        do {
            if (-not $session) { $session = Find-SessionWindow $launcher $started $guest }
            if ($session -and (Test-WindowIdentity $session $guest)) {
                $window=[System.Windows.Automation.AutomationElement]::FromHandle($session.Handle)
                $bar = Find-Toolbar $window
            }
            if (-not $bar) { Start-Sleep -Milliseconds 450 }
        } until ($bar -or [datetime]::UtcNow -ge $until)
        if (-not $bar) { return New-SiteResult $HostName 'INCONCLUSIVE' 'Stock Appa did not expose the expected trusted toolbar through Windows UI Automation.' }
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $guest).Hash -ne $guestPin) {
            return New-SiteResult $HostName 'INCONCLUSIVE' 'The running cached guest differs from the pinned stock Windows package.'
        }
        $address = Find-UI -Parent $bar -Type ([System.Windows.Automation.ControlType]::Edit) -Name 'Website address'
        $go = Find-UI -Parent $bar -Type ([System.Windows.Automation.ControlType]::Button) -Name 'Go'
        if (-not ((Is-Shown $address) -and (Is-Shown $go))) { return New-SiteResult $HostName 'INCONCLUSIVE' 'Appa address field or Go button unavailable.' }
        if ([AppaWindowIdentity]::GetForegroundWindow() -ne $session.Handle) { [void][AppaWindowIdentity]::SetForegroundWindow($session.Handle); Start-Sleep -Milliseconds 250 }
        if (-not (Test-WindowIdentity $session $guest) -or [AppaWindowIdentity]::GetForegroundWindow() -ne $session.Handle) { return New-SiteResult $HostName 'INCONCLUSIVE' 'The test window did not receive foreground focus.' }
        $write = $address.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
        $write.SetValue("https://$HostName/")
        if ($write.Current.Value -ne "https://$HostName/") { return New-SiteResult $HostName 'INCONCLUSIVE' 'Appa did not accept the address in its own toolbar.' }
        if (-not (Test-WindowIdentity $session $guest) -or [AppaWindowIdentity]::GetForegroundWindow() -ne $session.Handle) { return New-SiteResult $HostName 'INCONCLUSIVE' 'Focus moved away from the test window.' }
        $go.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
        $until = [datetime]::UtcNow.AddSeconds($PageTimeout)
        do {
            Start-Sleep -Milliseconds 650
            if (-not (Test-WindowIdentity $session $guest)) { return New-SiteResult $HostName 'INCONCLUSIVE' 'The test window closed.' }
            $outcome = Observe-Site $window $bar $HostName $Brand
            if ($outcome) { return $outcome }
        } until ([datetime]::UtcNow -ge $until)
        return New-SiteResult $HostName 'INCONCLUSIVE' 'No verified visible homepage or Appa failure before timeout. A translated search control or unsupported accessibility tree can cause this result.'
    } catch {
        return New-SiteResult $HostName 'INCONCLUSIVE' ('Windows UI Automation: ' + $_.Exception.GetType().Name)
    } finally {
        if (Test-WindowIdentity $session $guest) { [void][AppaWindowIdentity]::PostMessage($session.Handle,0x0010,[IntPtr]::Zero,[IntPtr]::Zero) }
        $launcher.Dispose()
    }
}

$checks = @((Invoke-SiteTest 'www.google.com' 'Google'),(Invoke-SiteTest 'www.youtube.com' 'YouTube'))
[pscustomobject]@{ utc=[datetime]::UtcNow.ToString('o'); launcher_sha256=$hash; tests=$checks } | ConvertTo-Json -Depth 4
if (@($checks | Where-Object { $_.result -ne 'PASS_HOMEPAGE' }).Count) { exit 1 }

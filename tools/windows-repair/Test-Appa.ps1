#requires -Version 5.1
<#
.SYNOPSIS
Checks the rendered Google and YouTube homepages in the rebuilt Windows Appa.
.DESCRIPTION
Use an unlocked Windows desktop. Supply the launcher hash recorded when the trusted
builder finished. BuildDir contains its build.json and runtime-inventory.json.
The test starts a fresh, visible Appa --temporary session for each site.
Only the test guest window is driven or captured. The JSON result and captures
are saved under a new EvidenceDir. Exit 0 requires two verified homepages.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$AppRoot,
    [Parameter(Mandatory)][string]$EvidenceDir,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedLauncherSha256,
    [string]$BuildDir,
    [ValidateRange(15,240)][int]$PageTimeout = 90
)
$ErrorActionPreference = 'Stop'
$trustedPinPath = Join-Path $PSScriptRoot '..\..\source\Windows\build\live-web-inputs.json'
$guestPin = 'a8b109cd6e5645fa4f1017f3623a97494363f20b2cd02db83a41cca2446070ba'
$stockLauncher = '9bc2f2583dd602e435ff41f7952b5340799ee5526aa683324126438c74269da8'

function Get-Digest([string]$Path) {
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

function Get-CacheGuest([string]$LocalAppData, [string]$RuntimeDigest) {
    return [IO.Path]::Combine($LocalAppData,'Appa Chromium','cache',"$RuntimeDigest-lpac1",'cef','appa-guest.exe')
}

function Initialize-NativeUI {
    Add-Type -AssemblyName UIAutomationClient
    Add-Type -AssemblyName UIAutomationTypes
    Add-Type -AssemblyName System.Drawing
    if ('AppaWindowIdentity' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class AppaWindowIdentity {
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr hwnd, uint msg, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hwnd);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr hwnd, StringBuilder value, int count);
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hwnd, IntPtr hdc, uint flags);
    [StructLayout(LayoutKind.Sequential)] public struct Rect { public int left, top, right, bottom; }
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hwnd, out Rect rect);
    public static bool IsAppa(IntPtr hwnd) {
        var s = new StringBuilder(128);
        return IsWindowVisible(hwnd) && !IsIconic(hwnd) && GetClassName(hwnd,s,s.Capacity)>0 && s.ToString()=="AppaChromiumWindow";
    }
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
                if ($proc -and $proc.MainWindowHandle -ne [IntPtr]::Zero -and [AppaWindowIdentity]::IsAppa($proc.MainWindowHandle)) {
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
    return ($p -and $owner -eq $Session.GuestId -and [AppaWindowIdentity]::IsAppa($Session.Handle) -and $p.StartTime -eq $Session.GuestStart -and $p.Path -eq $GuestPath)
}

function Find-Toolbar($Window) {
    $docType = [System.Windows.Automation.ControlType]::Document
    foreach ($doc in @(Find-UI -Parent $Window -Type $docType -Name 'Appa Alpha 1' -All)) {
        if ((Is-Shown $doc) -and (Find-UI -Parent $doc -Type ([System.Windows.Automation.ControlType]::Edit) -Name 'Website address')) { return $doc }
    }
    return $null
}

function New-Observation([string]$Status,[string]$Detail,[string]$CommittedHost='',[string]$Title='',[string]$Control='') {
    return [pscustomobject]@{status=$Status; detail=$Detail; committedHost=$CommittedHost; pageTitle=$Title; visibleControl=$Control}
}

function Test-PointOnControl($Control, $Document) {
    if (-not (Is-Shown $Control) -or -not $Control.Current.IsEnabled) { return $false }
    $b=$Control.Current.BoundingRectangle
    $p=[System.Windows.Point]::new($b.Left+$b.Width/2,$b.Top+$b.Height/2)
    if (-not $Document.Current.BoundingRectangle.Contains($p)) { return $false }
    $hit=[System.Windows.Automation.AutomationElement]::FromPoint($p)
    $walker=[System.Windows.Automation.TreeWalker]::RawViewWalker
    $inControl=$false
    for ($i=0;$i -lt 30 -and $hit;$i++) {
        if ([System.Windows.Automation.Automation]::Compare($hit,$Control)) { $inControl=$true }
        if ([System.Windows.Automation.Automation]::Compare($hit,$Document)) { return $inControl }
        $hit=$walker.GetParent($hit)
    }
    return $false
}

function Observe-Site($Window,$Bar,[string]$HostName,[string]$Brand) {
    $docType=[System.Windows.Automation.ControlType]::Document
    $textType=[System.Windows.Automation.ControlType]::Text
    foreach ($label in @('Site could not be opened','Site blocked','The website could not be opened.','Could not show the page. Select the tab again.')) {
        if (Is-Shown (Find-UI -Parent $Bar -Name $label)) {
            $reason=Find-UI -Parent $Bar -Id 'blocked-reason'
            if ((Is-Shown $reason) -and $reason.Current.Name) { $label += ' ' + $reason.Current.Name }
            return New-Observation 'BLOCKED_OR_FAILED' $label
        }
    }
    $address=Find-UI -Parent $Bar -Type ([System.Windows.Automation.ControlType]::Edit) -Name 'Website address'
    if (-not (Is-Shown $address)) { return }
    $value=$address.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value
    $uri=$null
    if (-not [Uri]::TryCreate($value,[UriKind]::Absolute,[ref]$uri) -or $uri.Scheme -ne 'https' -or -not $uri.IsDefaultPort -or $uri.UserInfo) { return }
    $committed=$uri.IdnHost
    # In chrome.js, the visible site-origin text comes only from committed URL state.
    # Chromium may expose a <bdi> only as a StaticText child without an HTML ID.
    $origin=Find-UI -Parent $Bar -Id 'site-origin'
    if (-not ((Is-Shown $origin) -and $origin.Current.Name -eq $committed)) {
        if (-not (Is-Shown (Find-UI -Parent $Bar -Type $textType -Name $committed))) { return }
    }
    $domain=$HostName.Substring(4)
    if ($committed -notin @($domain,$HostName)) {
        return New-Observation 'OTHER_ORIGIN' 'The trusted address committed a different host.' $committed
    }
    foreach ($doc in @(Find-UI -Parent $Window -Type $docType -All)) {
        if (-not (Is-Shown $doc) -or [System.Windows.Automation.Automation]::Compare($doc,$Bar)) { continue }
        $title=$doc.Current.Name
        if ($title -match '(?i)before you continue|sign in|verify you are human|unusual traffic|consent|captcha|access denied') {
            return New-Observation 'INTERSTITIAL' 'Appa displayed an identity, consent or verification document.' $committed $title
        }
        if ($title -cne $Brand -or $uri.AbsolutePath -ne '/') { continue }
        foreach ($message in @('Before you continue','Before you continue to Google','Before you continue to YouTube','Our systems have detected unusual traffic from your computer network.','Sign in to confirm you are not a bot','Accept all','Reject all','Verify you are human','I am not a robot',"I'm not a robot")) {
            if (Is-Shown (Find-UI -Parent $doc -Name $message)) {
                return New-Observation 'INTERSTITIAL' ('The site displayed ' + $message) $committed $title
            }
        }
        foreach ($kind in @([System.Windows.Automation.ControlType]::Edit,[System.Windows.Automation.ControlType]::ComboBox)) {
            foreach ($control in @(Find-UI -Parent $doc -Type $kind -Name 'Search' -All)) {
                if (Test-PointOnControl $control $doc) {
                    return New-Observation 'PASS_HOMEPAGE' 'The homepage search control was visible at a point within the website document.' $committed $title $control.Current.Name
                }
            }
        }
    }
    return $null
}

function Save-AppaWindow($Session,[string]$Path) {
    if (-not (Test-WindowIdentity $Session $guest) -or [AppaWindowIdentity]::GetForegroundWindow() -ne $Session.Handle) { return $false }
    $rect=[AppaWindowIdentity+Rect]::new()
    if (-not [AppaWindowIdentity]::GetWindowRect($Session.Handle,[ref]$rect)) { return $false }
    $width=$rect.right-$rect.left
    $height=$rect.bottom-$rect.top
    if ($width -lt 300 -or $height -lt 250 -or $width -gt 12000 -or $height -gt 10000) { return $false }
    $bitmap=[Drawing.Bitmap]::new($width,$height)
    $graphics=[Drawing.Graphics]::FromImage($bitmap)
    try {
        $dc=$graphics.GetHdc()
        try { $rendered=[AppaWindowIdentity]::PrintWindow($Session.Handle,$dc,2) } finally { $graphics.ReleaseHdc($dc) }
        if (-not $rendered -or -not (Test-WindowIdentity $Session $guest) -or [AppaWindowIdentity]::GetForegroundWindow() -ne $Session.Handle) { return $false }
        # Detect a missing Chromium surface below the toolbar (for example, an all-black image).
        $colors=[Collections.Generic.HashSet[int]]::new()
        for ($y=[int]($height * .38);$y -lt $height - 20;$y+=7) {
            for ($x=[int]($width * .08);$x -lt $width * .92;$x+=7) {
                [void]$colors.Add($bitmap.GetPixel($x,$y).ToArgb())
            }
            if ($colors.Count -ge 12) { break }
        }
        $bitmap.Save($Path,[Drawing.Imaging.ImageFormat]::Png)
        return $colors.Count -ge 12
    } finally { $graphics.Dispose(); $bitmap.Dispose() }
}

function Invoke-SiteTest([string]$HostName,[string]$Brand) {
    $site=[ordered]@{requestedHost=$HostName; passed=$false; status='INCONCLUSIVE'; detail=''; committedHost=''; pageTitle=''; visibleControl=''; screen=''; launcherProcessId=$null; guestProcessId=$null; guestPath=''; guestSha256=''}
    $launcher=$null
    $session=$null
    $started=[datetime]::Now.AddSeconds(-1)
    try {
        $launcher=Start-Process -FilePath $appExe -WorkingDirectory $appDir -ArgumentList '--temporary' -PassThru
        $site.launcherProcessId=$launcher.Id
        $until=[datetime]::UtcNow.AddSeconds(120)
        $bar=$null
        do {
            if ($launcher.HasExited) { throw "Appa exited before exposing its toolbar (exit $($launcher.ExitCode))." }
            if (-not $session) { $session=Find-SessionWindow $launcher $started $guest }
            if ($session -and (Test-WindowIdentity $session $guest)) {
                $window=[System.Windows.Automation.AutomationElement]::FromHandle($session.Handle)
                $bar=Find-Toolbar $window
            }
            if (-not $bar) { Start-Sleep -Milliseconds 450 }
        } until ($bar -or [datetime]::UtcNow -ge $until)
        if (-not $bar) { throw 'Timed out waiting for the verified native Appa guest and its toolbar.' }
        $site.guestProcessId=$session.GuestId
        $site.guestPath=$guest
        $site.guestSha256=Get-Digest $guest
        if ($site.guestSha256 -ne $guestPin) { throw 'The running cached guest digest differs from the trusted package.' }
        if ([AppaWindowIdentity]::GetForegroundWindow() -ne $session.Handle) { [void][AppaWindowIdentity]::SetForegroundWindow($session.Handle); Start-Sleep -Milliseconds 250 }
        $address=Find-UI -Parent $bar -Type ([System.Windows.Automation.ControlType]::Edit) -Name 'Website address'
        $go=Find-UI -Parent $bar -Type ([System.Windows.Automation.ControlType]::Button) -Name 'Go'
        if (-not ((Is-Shown $address) -and (Is-Shown $go))) { throw 'The Appa address field or Go button was unavailable.' }
        if (-not (Test-WindowIdentity $session $guest) -or [AppaWindowIdentity]::GetForegroundWindow() -ne $session.Handle) { throw 'The native test window did not receive foreground focus.' }
        $field=$address.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
        $field.SetValue("https://$HostName/")
        if ($field.Current.Value -ne "https://$HostName/") { throw 'The Appa toolbar did not accept the address.' }
        if (-not (Test-WindowIdentity $session $guest) -or [AppaWindowIdentity]::GetForegroundWindow() -ne $session.Handle) { throw 'The test window lost focus before navigating.' }
        $go.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
        $until=[datetime]::UtcNow.AddSeconds($PageTimeout)
        $previous=$null
        do {
            Start-Sleep -Milliseconds 650
            if (-not (Test-WindowIdentity $session $guest) -or [AppaWindowIdentity]::GetForegroundWindow() -ne $session.Handle) { throw 'The test window lost focus, closed or changed identity.' }
            try { $obs=Observe-Site $window $bar $HostName $Brand } catch [System.Windows.Automation.ElementNotAvailableException] { $obs=$null }
            if ($obs -and $obs.status -ne 'PASS_HOMEPAGE') { break }
            if ($obs -and $previous -and $obs.committedHost -eq $previous.committedHost -and $obs.pageTitle -eq $previous.pageTitle) { break }
            $previous=$obs
            $obs=$null
        } until ([datetime]::UtcNow -ge $until)
        if (-not $obs) { throw 'No verified, unobstructed English homepage and search control appeared before timeout.' }
        foreach ($key in @('status','detail','committedHost','pageTitle','visibleControl')) { $site[$key]=$obs.$key }
        $site.passed=$obs.status -eq 'PASS_HOMEPAGE'
    } catch { $site.detail=$_.Exception.Message }
    finally {
        if ($session -and (Test-WindowIdentity $session $guest)) {
            $shot=Join-Path $EvidenceDir ($HostName+'.png')
            try {
                $imageOK=Save-AppaWindow $session $shot
                if (Test-Path -LiteralPath $shot -PathType Leaf) { $site.screen=[IO.Path]::GetFileName($shot) }
                if ($site.passed -and -not $imageOK) { $site.passed=$false; $site.status='INCONCLUSIVE'; $site.detail='Could not capture the foreground guest with visible page content.' }
            } catch {
                if ($site.passed) { $site.passed=$false; $site.status='INCONCLUSIVE'; $site.detail='Native window capture failed: '+$_.Exception.Message }
            }
            [void][AppaWindowIdentity]::PostMessage($session.Handle,0x0010,[IntPtr]::Zero,[IntPtr]::Zero)
        } elseif ($site.passed) { $site.passed=$false; $site.status='INCONCLUSIVE'; $site.detail='The test guest lost its window before capture.' }
        if ($launcher) {
            # Appa's own kill-on-close job covers the children of this exact process handle.
            if (-not $launcher.WaitForExit(8000)) { $launcher.Kill(); [void]$launcher.WaitForExit(5000) }
            $launcher.Dispose()
        }
    }
    return [pscustomobject]$site
}

if (Test-Path -LiteralPath $EvidenceDir) { throw 'Choose a new evidence directory.' }
$EvidenceDir=(New-Item -ItemType Directory -Path $EvidenceDir).FullName
$result=[ordered]@{schema=1; startedUtc=[datetime]::UtcNow.ToString('o'); completedUtc=''; passed=$false; launcherSha256=''; guestSha256=''; runtimeSha256=''; guestProcessId=$null; sites=@(); error=''}
try {
    if ($env:OS -ne 'Windows_NT' -or -not [Environment]::UserInteractive) { throw 'Use an unlocked interactive Windows desktop.' }
    $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Start the test from a normal, non-elevated Windows desktop. The Appa launcher rejects elevated tokens.' }
    $appDir=(Get-Item -LiteralPath $AppRoot).FullName
    if (-not $BuildDir) { $BuildDir=Split-Path -Parent $appDir }
    $appExe=Join-Path $appDir 'Appa.exe'
    $result.launcherSha256=Get-Digest $appExe
    $result.guestSha256=Get-Digest (Join-Path $appDir 'runtime\cef\appa-guest.exe')
    $result.runtimeSha256=Get-Digest (Join-Path $BuildDir 'runtime-inventory.json')
    $pins=Get-Content -Raw -LiteralPath $trustedPinPath | ConvertFrom-Json
    $runtimePin=$pins.runtime_sha256
    if ($runtimePin -notmatch '^[0-9a-f]{64}$' -or $runtimePin -eq $pins.base_inventory_sha256) { throw 'The trusted source must identify the reviewed repair runtime.' }
    $receipt=Get-Content -Raw -LiteralPath (Join-Path $BuildDir 'build.json') | ConvertFrom-Json
    if ($result.launcherSha256 -ne $ExpectedLauncherSha256 -or $result.launcherSha256 -eq $stockLauncher -or $receipt.launcher_sha256 -ne $result.launcherSha256) { throw 'The launcher must match the independent repaired build hash and its receipt.' }
    if ($receipt.source_commit -ne $pins.source_commit -or $receipt.input_archive_sha256 -ne $pins.input_archive_sha256 -or $result.guestSha256 -ne $guestPin -or $receipt.runtime_sha256 -ne $runtimePin -or $result.runtimeSha256 -ne $runtimePin) { throw 'The Chromium guest or repaired runtime manifest differs from the reviewed build.' }
    $guest=Get-CacheGuest ([Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)) $runtimePin
    Initialize-NativeUI
    $result.sites=@((Invoke-SiteTest 'www.google.com' 'Google'),(Invoke-SiteTest 'www.youtube.com' 'YouTube'))
    $result.guestProcessId=$result.sites[-1].guestProcessId
    $result.passed=@($result.sites | Where-Object { $_.passed }).Count -eq 2
} catch { $result.error=$_.Exception.Message }
finally {
    $result.completedUtc=[datetime]::UtcNow.ToString('o')
    $json=$result | ConvertTo-Json -Depth 5
    [IO.File]::WriteAllText((Join-Path $EvidenceDir 'result.json'),$json,[Text.UTF8Encoding]::new($false))
    Write-Output $json
}
if (-not $result.passed) { exit 1 }
exit 0

# Check Google and YouTube in Appa for Windows

This check opens the two homepages in the stock Windows x64 Appa Alpha 1 browser. Each site gets a fresh temporary session. The check uses Windows UI Automation to read the page that Appa displays.

1. Extract the [Windows Alpha 1 ZIP](https://github.com/8-bit-riely/Appa-Releases/releases/download/v0.5.0-alpha.1/Appa-Windows-x64-0.5.0.6.zip). Keep the `runtime` folder beside `Appa.exe`.
2. Download [Test-AppaWindowsLiveWeb.ps1](Test-AppaWindowsLiveWeb.ps1) using GitHub's **Download raw file** button.
3. Open Windows PowerShell in the folder where you saved the script. Run the command below and select the extracted `Appa.exe` if the file picker opens. Leave the desktop unlocked and let Appa keep focus while it checks both sites.

```powershell
.\Test-AppaWindowsLiveWeb.ps1
```

The result for each site appears in the PowerShell window. The runner closes each identified test window after checking it.

| Result | Meaning |
| --- | --- |
| `PASS_HOMEPAGE` | Appa displayed the expected site origin, a visible Google or YouTube document, and its visible Search control. |
| `BLOCKED_OR_FAILED` | Appa displayed a protection or navigation error. The result includes the observed reason when available. |
| `INTERSTITIAL` | The site displayed a consent, identity, or verification page. |
| `INCONCLUSIVE` | The runner could not establish what loaded. Window focus, localized controls, missing accessibility information and timeouts can cause this result. |

A homepage pass covers that visit. Search queries, signed-in features and video playback need their own checks. To attach results to a report, copy the JSON printed in PowerShell.

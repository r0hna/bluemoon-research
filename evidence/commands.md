**Evidence-1: Command**

```
mkdir C:\lab
cd C:\lab
git clone --filter=blob:none https://chromium.googlesource.com/v8/v8 v8-src
cd v8-src

# CVE-2026-85046 fix (type confusion)
git show --stat e0562d87ad9c17042b581582c99237d798572e67 > C:\lab\evidence\A1_85046_stat.txt
git show e0562d87ad9c17042b581582c99237d798572e67 > C:\lab\evidence\A1_85046_diff.patch

# CVE-2026-87491 fix (WebAssembly / V8 sandbox)
git show --stat 36079c36283aaf3d0cee0797e46ddc278988f7f2 > C:\lab\evidence\A2_87491_stat.txt
git show 36079c36283aaf3d0cee0797e46ddc278988f7f2 > C:\lab\evidence\A2_87491_diff.patch
```

**Evidence-2: Patch check output**

```
Start-Transcript C:\lab\evidence\C_patchcheck.txt
.\bluemoon-patch-check.ps1
Stop-Transcript
```

**Evidence-3: Sysmon harmless events**

#### Install sysmon
```
.\Sysmon64.exe -accepteula -i .\sysmon-config.xml
```

#### Run shell command
>Copy `powershell.exe` as `chrome.exe`, so the parent process look like a browser process and prints text only.

```
Copy-Item C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe C:\lab\chrome.exe
C:\lab\chrome.exe -NoProfile -Command "cmd /c echo BLUEMOON_TEST"
```

#### Write to `%TEMP%`

```
`Curl.exe` command copies Windows Notepad (notepad.exe) into temporary folder and renames it `bluemoon_test.exe`, using `curl.exe` with a local `file://` URL, no internet download.
```

```
curl.exe -o "$env:TEMP\bluemoon_test.exe" file:///C:/Windows/System32/notepad.exe
```

#### Events logs export

```
wevtutil epl Microsoft-Windows-Sysmon/Operational C:\lab\evidence\D_sysmon.evtx
Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 200 |
  Where-Object { $_.Message -match 'BLUEMOON_TEST|bluemoon_test' } |
  Select-Object TimeCreated, Id, Message | Export-Csv C:\lab\evidence\D_sysmon_hits.csv -NoTypeInformation
```
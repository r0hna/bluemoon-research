# Setup guide for reviewers

You can do parts 1 to 3 on Linux, without a VM. Parts 4 and 5 need a Windows test VM.

| Part | What you check | Where |
| --- | --- | --- |
| 1 | Get the repo and read the report | Any system |
| 2 | V8 patch diffs (Evidence-1) | Linux |
| 3 | Sigma rules | Linux |
| 4 | Patch-check script (Evidence-2) | Windows VM |
| 5 | Sysmon events (Evidence-3) | Windows VM |

## Safety

- Use a test VM for parts 4 and 5, not your own system. Take a snapshot first.
- Do not visit the malicious domains named in the vendor reports.
- The Sysmon test only prints text and copies Notepad into `%TEMP%`.

## 1. Get the repo

You need Git, and Python 3 with `venv` for part 3 (on Debian/ubuntu: `sudo apt install git python3-venv`).

```
git clone https://github.com/r0hna/bluemoon-research.git && cd bluemoon-research
```

Read in this order:

1. [README.md](README.md): Short summary.
2. [bluemoon-report.md](bluemoon-report.md): full report. Section 2.4 explains the labels, section 8 lists what is not verified, and section 10 has the sources.
3. [evidence/commands.md](evidence/commands.md): the commands I ran in the lab.

To check a claim, take its source tag (for example `p1` or `c5`) and open that link in section 10.

## 2. Check the V8 patch diffs

These commands download only the two fix commits, not the full V8 history. Run them from the repo folder.

```
REPO=$(pwd)
mkdir -p /tmp/v8-check && cd /tmp/v8-check
git init -q .
V8=https://chromium.googlesource.com/v8/v8
FIX1=e0562d87ad9c17042b581582c99237d798572e67
FIX2=36079c36283aaf3d0cee0797e46ddc278988f7f2
git fetch -q --depth 2 --filter=blob:none $V8 $FIX1
git fetch -q --depth 2 --filter=blob:none $V8 $FIX2

git show --stat $FIX1
git show --stat $FIX2
```

Compare them with my saved files. The saved diffs are UTF-16 because PowerShell wrote them, so convert them first:

```bash
check() {
  git show $1 | grep '^[+-]' > new.txt
  iconv -f UTF-16 -t UTF-8 "$REPO/evidence/lab/logs/$2" | tr -d '\r' | grep '^[+-]' > saved.txt
  cmp new.txt saved.txt && echo "$2: same changes"
}
check $FIX1 A1_85046_diff.patch
check $FIX2 A2_87491_diff.patch
cd "$REPO"
```

**Expected result:** `Same changes` for both files. The first fix changes 3 files and the second changes 7.

**What this does not prove:** BlueMoon used these bugs, that comes from the CVE records and the researchers.

## 3. Check the Sigma rules

```
python3 -m venv /tmp/sigma-check
/tmp/sigma-check/bin/pip install -q sigma-cli pysigma-backend-splunk pysigma-pipeline-sysmon
/tmp/sigma-check/bin/sigma check detection
/tmp/sigma-check/bin/sigma convert -t splunk -p sysmon detection
```

**Expected result:** 0 errors and 0 condition errors, and five Splunk queries. With sigma-cli 4.2.0 there are also 6 warnings: five about short file names and one about the `attack.defense-evasion` tag in `rule4.yml`.

**What this does not prove:** that the rules detect the real chain. This only checks that they are valid and can be converted. They have not been run against logs in a SIEM.

## 4. Run the patch-check script (Windows VM)

My VM was Windows 11 Pro build 26200.6584 in QEMU/virt-manager with NAT. Any Windows VM with Chrome or Edge will work, but your versions and results can be different.

Copy the repo to `C:\lab\bluemoon-research`, then open PowerShell as administrator:

```
cd C:\lab\bluemoon-research
powershell.exe -ExecutionPolicy Bypass -File .\scripts\bluemoon-patch-check.ps1
$LASTEXITCODE
```

The script only reads version information. It was created using AI, so please review the code before you run it.

| Exit code | Meaning |
| --- | --- |
| 0 | No exposure found |
| 1 | Partial exposure |
| 2 | Full chain possible |
| 3 | Manual review needed |

**My results:**

| Test | Edge version | Result | Saved output |
| --- | --- | --- | --- |
| Old Edge | 140.0.3485.66 | Partial exposure | [vuln-info.txt](evidence/lab/vuln-info.txt) |
| Updated Edge | 159.0.4402.78 | No exposure found | [patch-info.txt](evidence/lab/patch-info.txt) |

Chrome was 159.0.8154.113 (patched) in both tests. The saved output shows the name `patch-check.ps1`, which is the name the script had in my lab folder.

**Not tested:** a vulnerable Windows build, because my VM is Windows 11 and the kit does not target that build.

## 5. Check the Sysmon events (Windows VM)

Download Sysmon from [Microsoft Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) and extract it to `C:\lab`. In PowerShell as administrator:

```
cd C:\lab
.\Sysmon64.exe -accepteula -i .\bluemoon-research\evidence\lab\sysmon-config.xml
```

**Run the two harmless tests:**

```
# Test 1: a copy of PowerShell named chrome.exe starts cmd and prints text
Copy-Item C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe C:\lab\chrome.exe
C:\lab\chrome.exe -NoProfile -Command "cmd /c echo BLUEMOON_TEST"

# Test 2: curl copies Notepad into %TEMP%, with no internet download
curl.exe -o "$env:TEMP\bluemoon_test.exe" file:///C:/Windows/System32/notepad.exe
```

**Look for the events:**

```
Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 200 |
  Where-Object { $_.Message -match 'BLUEMOON_TEST' } |
  Format-List TimeCreated, Id, Message
```

**Expected result for test 2:** event 1 (`curl.exe` started) and event 11 (`bluemoon_test.exe` created in `%TEMP%`). This is the behaviour rule 2 looks for. My saved events are in [D_sysmon_hits.csv](evidence/lab/logs/D_sysmon_hits.csv).

**Known gap in test 1:** the `chrome.exe → cmd` event is not in my saved log, so I do not claim it as evidence.

**Clean up when you finish, or go back to your snapshot:**

```
Remove-Item C:\lab\chrome.exe, "$env:TEMP\bluemoon_test.exe"
C:\lab\Sysmon64.exe -u
```

## What you cannot check from this repo

- The full exploit chain. I did not build or run it, and it was not reproduced in the lab.
- How the kit behaves on a real target. Those claims come from Proofpoint and Volexity and are labelled Reported.
- Detection of the real kit. The five rules are labelled Inferred.

>Sections 5.8 and 8 of the report list the assumptions and unverified points.

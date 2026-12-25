# BlueMoon Research

Defensive analysis of **BlueMoon**, an exploit kit that chains two Chrome V8 flaws and one Windows kernel flaw, going from a phishing link to code running on the host.

BlueMoon was publicly reported by Proofpoint and Volexity on September 9, 2026. This project did not discover the kit or any of its vulnerabilities. It studies the published research, the upstream V8 fixes, patch status checks and detection ideas. No exploit was developed or run.

**Full report:** [bluemoon-report.md](bluemoon-report.md)

## The chain

Phishing URL in email → V8 memory corruption → V8 sandbox escape → Windows privilege escalation → injection into the Chrome browser process → payload download

![BlueMoon attack chain](evidence/diagrams/attack-chain.png)

*Diagram of the chain as reported by the sources. It was not reproduced in the lab.*

| Stage | CVE | Flaw | Role in the chain | Fixed in |
|---|---|---|---|---|
| 1 | [CVE-2026-85046](cves/CVE-2026-85046.md) | V8 type confusion (CWE-843) | Memory read/write inside the V8 sandbox | Chrome 152.0.7977.82, Edge 152.0.4191.62 |
| 2 | [CVE-2026-87491](cves/CVE-2026-87491.md) | V8 out-of-bounds write (CWE-787) | Escape from the V8 sandbox into the renderer process | Chrome 153.0.8010.36, Edge 153.0.4234.32 * |
| 3 | [CVE-2026-85880](cves/CVE-2026-85880.md) | Windows ALPC heap-based buffer overflow (CWE-122, CWE-908) | Kernel read/write and `SeDebugPrivilege` in the renderer's token | September 8, 2026 Windows updates |

>Microsoft's sources disagree: the Security Update Guide gives 153.0.4234.32 and the Edge release notes give 152.0.4191.66. This project uses the higher version as the safe minimum.

All three CVEs are in CISA's Known Exploited Vulnerabilities catalog.

## Key findings

- **The patch gap.** Both V8 fixes were public in the V8 source before they reached stable Chrome: August 7 → September 3 for CVE-2026-85046, and August 11 → September 8 for CVE-2026-87491. Proofpoint and Volexity assess that the developer built the V8 exploits from the public fixes.
- **Who used it.** Proofpoint reported four espionage-motivated clusters. The first use it observed was by the China-aligned actor TA412, on August 28, 2026, 21 days after the first V8 fix and 17 days after the second.
- **Windows targets.** The kit's kernel stage targets builds 17763, 19041–19045, 20348 and 22000. Microsoft does not list 19041, 19042, 19043 or 22000 for CVE-2026-85880, so no fix is published for them.
- **Not established.** Proofpoint and Volexity do not say that BlueMoon obtained a SYSTEM token. Proofpoint found several indicators of AI-assisted development, but no single artifact conclusively confirms it.

## What to do

1. Update Chrome to **153.0.8010.36** or later and Edge to **153.0.4234.32** or later, then **relaunch the browser**. The update only applies after a relaunch.
2. Install the September 8, 2026 or later Windows security updates. Fixed builds are listed in section 4.3 of the [report](bluemoon-report.md).
3. Upgrade hosts on Windows builds that have no published fix.

Containment, incident response and hardening steps are in section 7 of the report.

## Repository contents

| Path | Contents |
|---|---|
| [bluemoon-report.md](bluemoon-report.md) | Full research report with references |
| [cves/](cves/) | One note per CVE |
| [detection/](detection/) | Five experimental Sigma rules |
| [scripts/bluemoon-patch-check.ps1](scripts/bluemoon-patch-check.ps1) | Read-only exposure check for Windows hosts |
| [evidence/environment.md](evidence/environment.md) | Lab summary |
| [evidence/commands.md](evidence/commands.md) | Commands used to collect the evidence |
| [evidence/diagrams/](evidence/diagrams/) | Attack chain diagram |
| [evidence/lab/](evidence/lab/) | System details, patch-check output and Sysmon configuration |
| [evidence/lab/logs/](evidence/lab/logs/) | V8 patch diffs, patch-check transcript and Sysmon events |
| [notes/](notes/) | Working notes: claims and links |


## Lab setup guide
[Open setup-guide](/setup-guide.md)


## Patch-check script

The script checks the Windows build and the installed browsers against the fixed versions. It only reads version information and does not test or trigger any vulnerability. It was created using AI, as noted in the file.

```
# Run as administrator for full coverage
powershell.exe -ExecutionPolicy Bypass -File .\scripts\bluemoon-patch-check.ps1

# JSON output
powershell.exe -ExecutionPolicy Bypass -File .\scripts\bluemoon-patch-check.ps1 -AsJson
```

| Exit code | Meaning |
|---|---|
| 0 | No exposure found |
| 1 | Partial exposure |
| 2 | Full chain possible |
| 3 | Manual review needed |

Brave, Vivaldi and Opera often need manual review because their file versions do not show the full Chromium version. A clean result does not show that a host was never compromised. The remaining limitations are listed at the end of the script.

## Detection rules

| Rule | Detects | Level |
|---|---|---|
| [rule1.yml](detection/rule1.yml) | Chrome browser process starting a shell or downloader | High |
| [rule2.yml](detection/rule2.yml) | `curl.exe` writing an executable to a user-writable folder | High |
| [rule3.yml](detection/rule3.yml) | Process with a Chrome parent running at High or System integrity | Medium |
| [rule4.yml](detection/rule4.yml) | Unsigned DLL loaded by Chrome from a user-writable path | Medium |
| [rule5.yml](detection/rule5.yml) | Chromium `Secure Preferences` or `Preferences` written by a non-browser process | High |

All five are experimental. The repository has no output from running them through a Sigma engine or SIEM. The included Sysmon configuration does not log the image-load events that rule 4 needs, and it has no file-create entry for the preference files in rule 5.

## Lab evidence

The saved logs were captured on December 24, 2026 in a QEMU virtual machine running Windows 11 Pro, build 26200.6584, with NAT network and internet access. The kit does not target this build. The commands I used are in [evidence/commands.md](evidence/commands.md).

| Evidence | Result | What it does not show |
|---|---|---|
| V8 fix for CVE-2026-85046: [summary](evidence/lab/logs/A1_85046_stat.txt), [diff](evidence/lab/logs/A1_85046_diff.patch) | TurboFan and Maglev no longer inline `Array.prototype.sort` when the arrays seen have different elements kinds. A regression test was added. | That a particular Chrome build contains the fix |
| V8 fix for CVE-2026-87491: [summary](evidence/lab/logs/A2_87491_stat.txt), [diff](evidence/lab/logs/A2_87491_diff.patch) | The `WasmGetOwnProperty` builtin was changed so that it does not invoke getters. A regression test was added. | How BlueMoon exploited the flaw |
| [Patch check with Edge 140.0.3485.66](evidence/lab/vuln-info.txt) | Edge reported as vulnerable; result: partial exposure | That the flaws are exploitable on this host |
| [Patch check with Edge 159.0.4402.78](evidence/lab/patch-info.txt) ([transcript](evidence/lab/logs/C_patchcheck.txt)) | Chrome and Edge reported as patched; result: no exposure found | The script's result on a vulnerable Windows build |
| [Sysmon events](evidence/lab/logs/D_sysmon_hits.csv) | A harmless test used `curl.exe` to copy `notepad.exe` to `%TEMP%\bluemoon_test.exe`. Sysmon logged the process (event 1) and the new file (event 11), the behaviour rule 2 describes. | Detection of the real chain: `curl.exe` was started from PowerShell, not Chrome, and the `chrome.exe → cmd` test event is not in the saved log |

## Scope and safety

**In scope:** the three CVEs, how they are chained, the upstream V8 patches, Windows and browser patch status, Sysmon telemetry, detection and mitigation.

**Intentionally not included:** a phishing or landing page, exploit code, a sandbox escape, a Windows privilege escalation exploit, a reflective DLL loader, process injection, session theft and malware samples. No code from the third-party reference repository was run.

## Evidence rules

| Label | Meaning |
|---|---|
| Confirmed | Stated by the vendor or visible in the patch |
| Reported | Stated by credible primary or secondary research |
| Reproduced | Observed by the author in the lab |
| Inferred | The author's reasoning from the facts above |
| Unknown | Not public, or could not be verified |

- A hypothesis is labelled as one and never upgraded to "exploit confirmed".
- A detection match is not proof that any of the three CVEs was exploited.

Unverified points and conflicts between sources are listed in sections 5.8 and 8 of the report.

## Primary sources

- Proofpoint: [Once in a BlueMoon](https://www.proofpoint.com/us/blog/threat-insight/once-bluemoon-multiple-state-aligned-threat-actors-rapidly-adopt-novel-exploit) (September 9, 2026)
- Volexity: Mind the (Patch) Gap, [Part 1](https://www.volexity.com/blog/2026/09/09/mind-the-patch-gap-multiple-chinese-threat-actors-chain-0-day-exploits-in-chrome-windows/) (September 9, 2026), [Part 2](https://www.volexity.com/blog/2026/09/21/mind-the-patch-gap-part-2-fake-websites-used-to-deploy-chrome-windows-0-day-exploits/) (September 21, 2026), [Part 3](https://www.volexity.com/blog/2026/10/16/mind-the-patch-gap-part-3-analysis-with-volexity-volcano-threat-intel-and-mcp/) (October 16, 2026)
- V8 commits: [e0562d87](https://github.com/v8/v8/commit/e0562d87ad9c17042b581582c99237d798572e67) (CVE-2026-85046), [36079c36](https://github.com/v8/v8/commit/36079c36283aaf3d0cee0797e46ddc278988f7f2) (CVE-2026-87491)
- Chrome Releases: [September 3, 2026](https://chromereleases.googleblog.com/2026/09/stable-channel-update-for-desktop_01882797386.html), [September 8, 2026](https://chromereleases.googleblog.com/2026/09/stable-channel-update-for-desktop_0808145027.html)
- Microsoft: [CVE-2026-85880](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-85880)

>The full source list is in section 10 of the report.

## Credits

- Sysmon configuration: [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config), licensed under Creative Commons Attribution 4.0.
- Copyright in linked third-party research remains with its owners.

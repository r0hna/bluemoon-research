# Things that I found and my resoning

| # | Claim | Source | Label |
|---|-------|--------|-------|
| 1 | CVE-2026-85880 is a heap buffer overflow in ALPC | MSRC advisory (link) | Confirmed |
| 2 | Four espionage groups used BlueMoon | Proofpoint (link) | Reported |
| 3 | Stage 2 needed memory access from stage 1 | My reasoning | Inferred |



# Who reported it: [Proofpoint Threat Research Team]
>Date: September 9, 2026

Key Publication & Collaboration Details:
- Collaborating Organizations: Proofpoint noted in the report that it collaborated with the Google Threat Intelligence Group (GTIG), Microsoft Threat Intelligence Center (MSTIC), and Volexity during the investigation.
- Companion Reporting: Volexity also published a separate, parallel report detailing additional BlueMoon exploitation activity involving a threat cluster it tracks as UTA0560



---

# Article: 1
- Author: Bill Toulas, Date: september 10,2026
- https://www.bleepingcomputer.com/news/security/new-bluemoon-kit-exploited-windows-and-chrome-zero-day-flaws/
- Reasoning: the BlueMoon developer maintainers take advantage of the delay between public Chromium fixes and stable Chrome releases, reverse-engineer public code changes, and create exploits to target downstream browser users.

- Claim: Proofpoint says attackers exploited CVE-2026-85880 as a classic zero-day, suspecting it has been leveraged since 2025 and repackaged in    BlueMoon.
- Claim: Multiple cyber-espionage groups deployed an exploit kit dubbed “BlueMoon”

# Article: 2
- Author: Mark Kelly, Greg Lesnewich, Konstantin Klinger, Saher Naumaan, Julia Paluch, David Galazin, Stuart Del Caliz, and the Proofpoint Threat Research Team
- Date: september 9, 2026
- Link: https://www.proofpoint.com/us/blog/threat-insight/once-bluemoon-multiple-state-aligned-threat-actors-rapidly-adopt-novel-exploit

>Source: proofpoint (primary)

### Key Finding:
1. Proofpoint identified four espionage-motivated threat actor employing this new expooit kit that chains chrome browser and windows vulnerabilities. Proofpoint is tracking this vulnerability as bluemoon.
2. The first observerd clusted of using bluemoon was with china-aligned threat actor TA412, followed by several espionage started using it (not limited to china).


### CVEs:
1. A type confusion vulnerability in chromium's v8 javascript engine.
2. V8 engine escape. 
3. A windows kernal local privilege escaltion zero day present in older windows builds.


### Found or publickly known:
Both v8 vulnerabilities were already know and fixed in public upstream chromium source code but remained unpatched in the latest stable release of chrome and chromium-base browsers.

### Expoit:
Several different hacking groups have somehow gotten their hands on a ready-to-use browser attack toolkit.
it is not confirmed yet whether they have bought or stole it, leaked it.
Chromium base browsers rolling out fixes in stages, so unpatched users stay exposed until their specific browser updates and restarts.



chain exploited vulnerabilities present in the latest stable versions of Chrome and Chromium-based browsers (such as Microsoft Edge), it was paired with a Windows LPE vulnerability present only in older Windows builds. it substainally narrowd the pool of viable targets, and reduces the probability of success.

Although no single aritfact conclusively fonfirms AI-assisted development of blueemoon

### Detection opportunity
By default, succesful expoitation result in a `curl` command that downloads and actor provided executable to disk and executes it.
this allow for multiple high-singal detection opportunities.

---


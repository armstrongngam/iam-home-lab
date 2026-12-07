# Phase 1B: Active Directory engineering deep dive

> Status: Core complete (12/6). Done: DC02, replication, FSMO, sites, DNS, time, Group Policy, LDAP signing, AD Recycle Bin, Kerberos/NTLM, PingCastle (50 → 40). Next: Windows LAPS, then Phase 2. Deferred: backup/authoritative restore, WEF/auditing, AD build standard.

Exercises: `..\phase1-ad\05-Invoke-ADDeepDive.ps1 -Exercise Ldap | Kerberos | Ntlm | RecycleBin | Backup`

## Topics
- Second DC (DC02), replication (`repadmin`, `dcdiag`), FSMO roles, sites and subnets
- DNS: AD-integrated zones, reverse zone, conditional forwarder, scavenging, SRV records
- Group Policy: central store, security baseline, filtering, WMI filter, loopback, `gpresult`, GPO backup/restore
- LDAP and LDAPS, LDAP signing (event 2889)
- Kerberos vs NTLM: tickets, SPNs, clock skew, NTLM auditing and restriction
- Backup and restore: AD Recycle Bin, system state backup, authoritative restore runbook
- Auditing: advanced audit policy, Windows Event Forwarding to SRV01
- Security assessment: PingCastle or Purple Knight before and after
- AD build standard (deployment standard document)

## Findings and fixes
| Area | What I found | What I changed | Evidence |
| LDAP signing | Server 2025 DC enforced signing by default (hidden "Enforcement" policy), not visible in the old setting | GPO "DC - LDAP Hardening" on Domain Controllers OU: signing Enforcement = Enabled, channel binding = When Supported | Test-LdapBind.ps1: unsigned FAILED, signed SUCCESS; registry 0x1 / 0x1 |

| Replication after DC outage | Clock skew (5), stale 1256, then 0x80090322 on DC02 | NTP resync on PDC; stopped KDC on DC02 to force ticket from DC01; waited for DFSR to deliver GPO to SYSVOL | `replsummary` clean; DC02 `LDAPServerEnforceIntegrity` = 0x1 |
| AD Recycle Bin | Disabled on a new 2025 forest | Enabled forest-wide | Deleted + restored `test.recycle`; attributes and group membership intact |

## Runbooks
- [ ] Authoritative restore
- [ ] GPO restore
- [ ] Replication troubleshooting

## Interview story
"Adding a second domain controller, replication failed with RPC 1722 even though DNS and the network looked fine. Working layer by layer, I found the new DC's clock had drifted, then that the PDC emulator itself was days off and pushing bad time. After fixing time, the new DC still resolved its partner to a public IP: its empty DNS server forwarded internal names to the internet, where the domain's wildcard record answered. Pointing it at the existing DC, clearing the DNS cache, and re-registering its records gave clean two-way replication. Lesson: check time, then DNS, then connectivity."

(Planned for later in this phase: audit NTLM usage and restrict it.)


## What broke and how I fixed it

### 2026-11-14 — Adding DC02: six problems in one day
| # | Symptom | Root cause | Fix |
|---|---|---|---|
| 1 | Server Manager asked to configure "Certificate Services" | Installed **AD CS** instead of **AD DS** (similar names) | Removed AD CS before configuring it; installed AD DS. Lesson: never run a CA on a DC. |
| 2 | Wizard: "user name or password is incorrect" | Credential format | Used UPN format `administrator@corp.armstrongiam.com` |
| 3 | After promotion: SSPI errors, repadmin 8341 | DC02 clock 42 h behind (Hyper-V time sync off for DCs, VM had been saved) | Set the clock manually, set w32time to `domhier`, purged Kerberos tickets |
| 4 | DC02 then jumped back to Nov 8 | **DC01 (PDC emulator) was 6 days behind** and pushed its time to DC02; w32time won't auto-correct >48 h on a DC | Set DC01's clock manually, resynced with time.windows.com |
| 5 | RPC 1722 to DC01 and to itself; 8440 on ForestDnsZones | **DNS island + public wildcard:** DC02 used its own empty DNS, which forwarded `corp.armstrongiam.com` queries to the internet; the registrar's wildcard `*.armstrongiam.com` returned parking IPs | Pointed DC02 DNS at DC01 only, cleared DNS server cache; plan: remove the public wildcard |
| 6 | DC01 couldn't pull from DC02 (8452) | DC02's records/partitions not yet known to DC01 | `ipconfig /registerdns` + Netlogon restart on DC02, `repadmin /kcc`, restarted DC01 |


### 2026-11-19 — Step 1 completed
- **FSMO:** transferred the RID Master DC01 → DC02 in ADUC (GUI), verified with `netdom query fsmo`, transferred back with `Move-ADDirectoryServerOperationMasterRole`.
- **Sites:** subnet 10.10.10.0/24 → Default-First-Site-Name (`nltest /dsgetsite` confirms).
- **DNS:** DC02 now hosts the AD-integrated zones (`corp` and `_msdcs`); each DC points to its partner first, then itself.
- **Lesson:** VMs left running froze when the laptop slept → fixed both clocks (PDC first), purged Kerberos tickets. `repadmin /replsummary` showed 0 fails but a "largest delta" of 1d10h — replication was stale, not broken. Always read both columns.

**Result:** `repadmin /replsummary` → 0 / 5 fails in both directions; `dcdiag /test:Advertising` passed; SYSVOL and NETLOGON shared on DC02; test user created on DC02 appeared on DC01.

**Prevention:** shut down DC VMs cleanly (never save or pause them); start DC01 first; a new DC points DNS at an existing DC until its zones replicate; don't leave public wildcard records on a domain used internally.

### 2026-11-22 — DNS deep dive + ADMX central store
- Reverse zone 10.10.10.x: AD-integrated, secure dynamic updates; PTRs for DC01/DC02.
- Conditional forwarder aws.armstrongiam.com → 10.10.20.10 (placeholder for Phase 5B), AD-stored, replicated to DC02.
- Scavenging: zone aging 7/7 + server ScavengingInterval was 00:00:00 (never ran) → set to 7 days.
- Central store: copied PolicyDefinitions to SYSVOL (222 ADMX), verified on DC02.

### 2026-11-24 — Microsoft security baseline (Windows 11 24H2)
- Imported 8 MSFT baseline GPOs with Baseline-ADImport.ps1 (unlinked by default).
- Linked only "MSFT Windows 11 24H2 - Computer" to empty pilot OU Corp\Computers\Baseline-Test.
- Reviewed User Rights: network logon limited to Administrators/RDU; local accounts denied network + RDP logon (anti pass-the-hash); audit-log management limited to Administrators.
- Lesson: "Domain Security" GPO only applies at the domain root; group-specific password rules need FGPP.
- Next: move CLIENT01 into Baseline-Test, gpresult, confirm nothing breaks.

### 2026-11-25 — Baseline pilot on CLIENT01
- Moved CLIENT01 into Baseline-Test; gpresult confirms "MSFT Windows 11 24H2 - Computer" applied.
- Verified enforcement with secedit: SeDenyNetworkLogonRight and SeDenyRemoteInteractiveLogonRight = *S-1-5-113 (Local account) → blocks pass-the-hash with local admin accounts.

**What broke**
| Symptom | Root cause | Fix |
|---|---|---|
| gpupdate: "could not resolve computer name" + "LDAP Bind failed" | VMs idle overnight → clock skew → Kerberos failures | PDC (DC01) synced to external NTP, Hyper-V time provider disabled on DC01, DC02 follows domain hierarchy, `klist purge` on client |
| After the OU move, the WKS Local Administrators GPO no longer applied, but its group stayed in local Administrators | GPP Local Users and Groups (Update) tattoos the setting; "Remove this item when no longer applied" was off | Linked WKS Local Administrators to Baseline-Test so the pilot mirrors production |

**Lessons:** a pilot OU must have the production GPOs **plus** the change. Moving an object between OUs is a change with blast radius. Verify controls with evidence (secedit), not just gpresult.

### 2026-11-26 — GPO security filtering + MS16-072
- Created TEST - Logon Banner (computer-side logon banner), linked to Baseline-Test.
- Security filtering: removed Authenticated Users, added GRP-Baseline-Pilot (contains CLIENT01$).
- Purged computer Kerberos tickets (`klist -li 0x3e7 purge`) so CLIENT01's token picked up the new group.

| Test | Result |
|---|---|
| CLIENT01 in group, Authenticated Users removed | Applied (computer GPO reads as itself) |
| CLIENT01 removed, no Authenticated Users Read | Not Applied (Unknown Reason): computer can't read the GPO |
| Authenticated Users = Read, CLIENT01 not in group (old ticket) | Denied (Security) |
| Ticket purged, CLIENT01 back in group | Applied |

**What changed with the baseline:** UAC now prompts admins for credentials on the secure desktop (ConsentPromptBehaviorAdmin = 2).
**Lessons:** keep Authenticated Users with Read when filtering (MS16-072). Group changes need a new Kerberos ticket (reboot or klist purge). GPO permission changes must replicate to the DC the client uses (CLIENT01 used DC02).
### 2026-11-28 - WMI filtering + GPO backup/restore drill
- Fixed 8524 (DC02 -> DC01) after cold start: DC01 tried inbound replication before DC02 (its preferred DNS) was up. `repadmin /syncall DC01 /Ade` (pull; `/P` = push).
- WMI filter "Windows 11 only": `Version LIKE "10.0.2%" AND ProductType = "1"`. Tested the query on CLIENT01 (match) and DC01 (no match) before attaching.
  - Server 2025 and Win11 share version 10.0.26xxx, so ProductType is required. Use LIKE, not an exact build (CLIENT01 is already 10.0.26300).
- Backup-GPO -All -> deleted TEST - Logon Banner -> restored via GPMC Manage Backups.
  - Restored: same GUID, settings, permissions/security filtering. **Not restored: the OU link** (gPLink is stored on the OU).
  - Relinked with New-GPLink. Added Export-GPOLinks.ps1 (includes domain root) to keep a link inventory with every backup.
- Intune mapping: WMI filter -> assignment filters; security filtering -> include/exclude groups; pilot OU -> deployment rings.


## 2026-12-05 — Phase 1B: LDAP signing and channel binding

**Goal:** Block unsigned LDAP binds (NTLM relay / tampering protection) and make the setting an explicit, auditable policy.

**What I found**
- DC01 (Windows Server 2025): `LDAPServerIntegrity = 1` (signing "optional"), but an unsigned simple bind from CLIENT01 still failed with
  *"Strong authentication is required for this operation."*
- Reason: Server 2025 adds **"Domain controller: LDAP server signing requirements Enforcement"**. When Not Configured, it behaves as **Require signing**, overriding the older setting.
- `LDAPServerEnforceIntegrity` and `LdapEnforceChannelBinding` were not set (DC01 was running on built-in defaults).

**What I did**
1. Wrote `scripts/Test-LdapBind.ps1`: tests an unsigned simple bind and a signed/sealed Negotiate bind, and reports SUCCESS/FAILED honestly (try/catch).
2. Created GPO **DC - LDAP Hardening**, linked to the **Domain Controllers** OU:
   - LDAP server signing requirements Enforcement = **Enabled**
   - LDAP server channel binding token requirements = **When Supported**
3. Verified on DC01 after `gpupdate /force`: both registry values = `0x1`.
4. Re-ran the test from CLIENT01: unsigned = FAILED, signed = SUCCESS.

**Production rollout plan (2019/2022 DCs, where signing isn't enforced by default)**
Enable LDAP interface logging (`16 LDAP Interface Events` = 2) on every DC → collect **event 2889** to find each client IP and account doing unsigned binds (event 2887 = daily count) → fix those apps → enforce by GPO, with a rollback plan.

**Lessons**
- A test that prints "OK" after a failure is worse than no test: wrap checks in try/catch.
- Run DC registry checks on the DC: the NTDS key doesn't exist on a client (always run `hostname` first).
- Channel binding only applies to LDAPS (636); it gets a real test once the DCs have certificates (PKI work).
- Lab note: DC02 wouldn't start (0x800705AA, not enough host RAM). It will pick up the GPO at next boot.


## 2026-12-06 — Recovering replication after a week offline + AD Recycle Bin

### Part 1: Replication recovery (three errors in a row)
**Situation:** DC02 had been powered off ~8 days. DC01 was left running overnight while the laptop slept, so its VM was frozen.

| # | Symptom | Root cause | Fix |
|---|---|---|---|
| 1 | `replsummary`: **(5) Access is denied** + **8524**; Start Time showed the previous night | DC01's clock froze ~13 h behind while the host slept (Hyper-V time sync is disabled inside DC01 by design, since it is the PDC) → Kerberos skew > 5 min | `w32tm /resync /rediscover` on DC01 → synced from pool.ntp.org, stratum 3 |
| 2 | DC02 → DC01 OK, but DC01 → DC02: **1256 remote system not available** | Stale failures from attempts made while clocks disagreed | Pull on DC02: `repadmin /syncall DC02 /Ade` |
| 3 | That pull failed: **0x80090322 "The target principal name is incorrect"** | DC02 was offline while DC01's machine-account password could have changed → DC02's KDC issued tickets with DC01's **old key** | On DC02: `net stop kdc` → `klist -li 0x3e7 purge` → `repadmin /syncall DC02 /Ade` (ticket now from DC01's KDC) → `net start kdc` |
| 4 | `gpupdate` on DC02 failed: could not read `gpt.ini` for the new GPO | A GPO has two halves: **GPC** in AD (arrived via AD replication) and **GPT** in SYSVOL (replicated separately by **DFSR**, which hadn't caught up yet) | Waited; the GPO folder appeared in SYSVOL within minutes → `gpupdate` OK |

**Result:** `replsummary` clean, and DC02 applied **DC - LDAP Hardening** (`LDAPServerEnforceIntegrity = 0x1`) with no manual configuration on DC02.

**Lessons**
- Check the **timestamp** on diagnostic output first. A wrong clock explains a lot of "Access denied".
- Never let the host sleep with VMs running. Always `Stop-VM`, and confirm the command actually ran (press Enter!).
- `0x80090322` after a long DC outage → stop the KDC on the lagging DC so it gets tickets from a healthy one.
- GPO problems on one DC can be AD replication **or** SYSVOL (DFSR) replication. Check both halves.

### Part 2: AD Recycle Bin
- Forest functional level **Windows2025Forest**; Recycle Bin was **off** by default, even on a new 2025 forest.
- Enabled (forest-wide, **irreversible**):
  `Enable-ADOptionalFeature -Identity 'Recycle Bin Feature' -Scope ForestOrConfigurationSet -Target 'corp.armstrongiam.com'`
- Test: created `test.recycle` (Title, Department, member of `GRP-RecycleBin-Test`) → deleted → found it as `Test Recycle DEL:<GUID>` with `isDeleted = True` and all attributes intact → `Restore-ADObject` → **Title, Department and group membership all came back**.

**Deleted-object lifecycle**
Live → **Deleted** (Recycle Bin restores everything, default 180 days) → **Recycled** (attributes stripped, Recycle Bin can't help) → garbage-collected (another 180 days). After that, only a **system state backup** can bring it back.

**Interview answer: "A VP's account was deleted by mistake"**
Confirm in Deleted Objects → `Restore-ADObject` → verify group memberships → make sure Entra ID / Okta sync re-links the **same** identity (not a new one) → root cause: help desk delete rights and "Protect from accidental deletion" on high-value accounts.
Without Recycle Bin: a reanimated tombstone keeps its SID but loses its groups. A recreated account gets a **new SID** and loses access to everything.

### Part 3: Kerberos vs NTLM: catching the fallback
- `klist purge` → `dir \\dc01.corp.armstrongiam.com\SYSVOL` → `klist` showed a **TGT** (`krbtgt/CORP.ARMSTRONGIAM.COM`) and a **service ticket** (`cifs/dc01.corp.armstrongiam.com`), AES-256.
- Same share by IP (`\\10.10.10.10\SYSVOL`) → no ticket, and access **failed**: SYSVOL/NETLOGON are **hardened UNC paths** (MS15-011) requiring mutual authentication, which only Kerberos provides.
- `net use \\10.10.10.10\IPC$` (not hardened) → connected over **NTLM**.
- DC01 Security log, event **4624** filtered by CLIENT01's IP: Kerberos for name-based access, **NTLM** for the two IP-based connections. The NTLM logons appeared on **DC01** (the target), not DC02.

**Why IP → NTLM:** Kerberos tickets are issued per service name (SPN). An IP address has no SPN, so the KDC can't issue a ticket and Windows falls back to NTLM.

**NTLM inventory (step 1 of any NTLM reduction project):**
```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} -MaxEvents 200 |
  Where-Object { $_.Properties[10].Value -eq 'NTLM' } |
  Select-Object TimeCreated, @{n='User';e={$_.Properties[5].Value}}, @{n='SourceIP';e={$_.Properties[18].Value}}
```
Run on every DC → group by user and source IP → fix (use names, register SPNs, update apps) → "Restrict NTLM: Audit" → only then restrict.

## 2026-12-06 (evening) — PingCastle assessment: 50 → 40

**Tool:** Netwrix PingCastle Community Edition (from the official GitHub releases), run from CLIENT01 as a normal domain admin account, not on a DC:
`.\PingCastle.exe --healthcheck --server corp.armstrongiam.com --level Full`

**Before: Domain Risk 50/100** (overall = the highest of the 4 categories)
| Category | Score | Main findings |
|---|---|---|
| Privileged Accounts | **50** | Admin account without "sensitive and cannot be delegated" (20); built-in Administrator used recently (20) |
| Anomalies | 40 | No AD backup (15); LAPS not installed (15); audit policy gaps (10) |
| Stale Objects | 21 | 2 service accounts without AES (10); MachineAccountQuota = 10 (10) |
| Trusts | 0 | No trusts |

**Fixes applied**
- `AccountNotDelegated = $true` on all enabled admin accounts, so their Kerberos tickets can't be delegated or stolen from a server trusted for delegation.
- `ms-DS-MachineAccountQuota = 0`: ordinary users can no longer create computer accounts (used in RBCD / noPac escalation).
- Process change: log into DCs with a named admin account; the built-in Administrator is break-glass only.

**After: Domain Risk 40/100.** Privileged Accounts dropped; Anomalies is now the top category.

**Next:** Windows LAPS (15 pts), AD system state backup (15 pts), DC audit policy, AES for service accounts.
# AD Vulnerable Lab — DC01 + WS01 + WS02

Deliberately misconfigured Active Directory lab for pentest / detection-engineering
practice, built with Vagrant + VirtualBox. **For an isolated host-only network only —
never expose this to the internet or a production network.**

## Prerequisites

1. [VirtualBox](https://www.virtualbox.org/)
2. [Vagrant](https://www.vagrantup.com/)
3. Plugin: `vagrant plugin install vagrant-reload`
4. ~10 GB RAM and ~60 GB disk free (3 VMs: 4 GB + 2.5 GB + 2.5 GB)

## Build it

```bash
cd ad-vuln-lab
vagrant up DC01      # promote the DC first, wait for it to fully finish
vagrant up WS01 WS02  # then bring up and join the workstations
```

Full build takes 30-60 minutes depending on your host. `03-populate-vulnerable-ad.ps1`
alone takes several minutes since it creates ~600 objects.

If a box name in the `Vagrantfile` has moved on Vagrant Cloud, search
`vagrantcloud.com` for a current `windows-server-2022` / `windows-10` box and swap it in.

## Topology

| Host  | Role              | IP             |
|-------|-------------------|----------------|
| DC01  | Domain Controller | 192.168.56.10  |
| WS01  | Domain-joined WS  | 192.168.56.21  |
| WS02  | Domain-joined WS  | 192.168.56.22  |

Domain: `vulnlab.local` (NetBIOS `VULNLAB`)

## Credentials

| Account            | Password           | Notes |
|---------------------|--------------------|-------|
| Administrator (DA)  | `P@ssw0rd123!`     | Domain Admin |
| Local Administrator | `LocalAdmin2024!`  | Same on WS01 + WS02, no LAPS |
| svc-* accounts      | `Summer2024!`      | Kerberoastable, shared/reused |
| DSRM (recovery)     | `R3c0veryP@ss123!` | |

~550 regular employee accounts get randomized weak passwords from a small pool
(`Welcome1`, `Password1`, `Company123`, etc. + digits) — good spray targets.

## What's inside (vulnerability -> account map)

- **Weak password policy**: 4-char minimum, no complexity, no lockout threshold (domain-wide)
- **~550 employee accounts** across Employees/Finance/HR/Contractors OUs, weak/reused passwords, ~5% disabled-but-still-grouped
- **15 Kerberoastable accounts** (`svc-sql`, `svc-web`, `svc-backup`, etc.) — SPNs set, crackable passwords, some nested in IT-Support
- **15 AS-REP roastable accounts** (`asrep1`-`asrep15`) — Kerberos pre-auth disabled
- **10 accounts with the password written in the Description field** (`tempuser1`-`tempuser10`)
- **5 stale ex-privileged accounts** (`formeradmin1`-`5`) — briefly added/removed from Domain Admins, left with `adminCount=1` and broken ACL inheritance
- **`backupsvc`** in Backup Operators, **`serveropsvc`** in Server Operators — builtin-group paths toward DA
- **`helpdeskl1`** has `GenericAll` directly over the Domain Admins group
- **`replsvc`** has DCSync rights (Replicating Directory Changes / All) without being an admin
- **`APP01$`** computer configured for Unconstrained Delegation
- **`svc-web`** configured for Constrained Delegation w/ protocol transition to DC01 (cifs/ldap)
- **`APP01$` -> `FILE01$`** Resource-Based Constrained Delegation misconfig
- **Domain Users** granted `GenericAll` over the Contractors OU
- **Anonymous LDAP binds** allowed (`dSHeuristics`)
- **GPP `Groups.xml` with an MS14-025 cpassword** dropped in SYSVOL (decrypts with the public AES key to `P@ssword123!`)
- **DC01**: Print Spooler running, SMB signing not required, SMBv1 enabled, WDigest cleartext caching on, NTLM downgrade allowed
- **WS01/WS02**: shared local admin password (no LAPS), WinRM open + unencrypted, Defender disabled, RDP open, WDigest caching on

## Suggested attack chain to validate the build

1. Password spray the employee list -> land a foothold
2. Kerberoast the `svc-*` accounts -> crack `Summer2024!`
3. AS-REP roast `asrep*` accounts
4. Read `tempuser*` Description fields over LDAP
5. Escalate via `helpdeskl1`'s GenericAll on Domain Admins, or via `backupsvc`/`serveropsvc`
6. DCSync with `replsvc`
7. Chain unconstrained delegation on `APP01` with a coercion technique (e.g. PetitPotam-style, since Spooler/SMB signing are wide open)
8. Pull the GPP cpassword from SYSVOL and decrypt it

## Resetting

```bash
vagrant destroy -f
vagrant up
```

Re-running `vagrant up` re-provisions from scratch; the population script is idempotent
enough to skip existing OUs but will error harmlessly on some already-created objects.

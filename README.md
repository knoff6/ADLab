# ictak.lab: Active Directory training lab on AWS

A small, **deliberately insecure** Windows Active Directory domain that you build in your own AWS account and reach from your own Kali Linux over a WireGuard VPN. It is the lab used in **CSA Online Sessions 32 and 33** (Introduction to Active Directory, and Active Directory Security) at ICT Academy of Kerala.

> ⚠️ **Training use only.** Every weakness in this lab is planted on purpose. Build it only in an AWS account you own, never give the domain controller a public IP, and tear it down when you're finished.

---

## What you get

```
Your Kali (laptop)  ──WireGuard, UDP 51820──▶  ictak-gw (Ubuntu, 10.32.1.5)  ──▶  DC01 (Windows Server 2022, 10.32.1.10)
   10.99.0.11                                      the only way in                     ictak.lab, AD DS + DNS, no public IP
```

| Part | What it is | Size |
| --- | --- | --- |
| `ictak-gw` | Ubuntu 24.04 running WireGuard; the lab's only door | t3.micro |
| `DC01` | Windows Server 2022 domain controller for `ictak.lab` | m7i-flex.large |
| Your Kali | Your attacker machine and RDP client | your laptop |

The domain is filled with invented staff in Kochi and Thiruvananthapuram, groups, service accounts, servers and workstations, plus the findings the two sessions are built around:

| Session 32: find it | Session 33: use it |
| --- | --- |
| Weak password policy, no lockout | Makes every guessing attack safe for the attacker |
| A password in a user's description, and a group nested in Domain Admins | Sign in as a Domain Admin |
| A user account with an SPN | Kerberoasting |
| An account with Kerberos pre-authentication off | AS-REP roasting |
| A password in a NETLOGON script, for an account with replication rights | DCSync, then pass-the-hash |
| An out-of-support server | — |
| | Golden Ticket, with krbtgt's key from DCSync |

## Files

| File | Runs on | What it does |
| --- | --- | --- |
| [`Build_Your_Own_AD_Lab_on_AWS.pdf`](Build_Your_Own_AD_Lab_on_AWS.pdf) | — | Step-by-step guide: AWS account, network, gateway, DC01, practice, costs, teardown, troubleshooting |
| [`wg_gateway_setup.sh`](wg_gateway_setup.sh) | The Ubuntu gateway | Installs WireGuard, enables forwarding and NAT, writes one VPN config per learner plus `trainer.conf` |
| [`ad_lab_populate.ps1`](ad_lab_populate.ps1) | DC01, after the forest is created | Creates the OUs, users, groups, computers and every planted weakness |

> 🔑 `ad_lab_populate.ps1` contains every lab password, so reading it is reading the answer key. Try the labs first.

## Quick start

Full instructions, with every console click, are in the [PDF guide](Build_Your_Own_AD_Lab_on_AWS.pdf). In short:

**1. AWS (Mumbai, `ap-south-1`)**

- A new account on the **Free plan**: its credit covers the lab, and it can run m7i-flex.large.
- A **US$20 budget alert**.
- An **RSA** key pair named `ictak-lab`.
- VPC `ictak-lab` `10.32.0.0/16` with one public subnet `10.32.1.0/24`. No NAT gateway.
- Security group `ictak-wg`: UDP 51820 from anywhere, SSH from your IP.
- Security group `ictak-lab`: all traffic from `ictak-wg` and from itself.

**2. Gateway:** Ubuntu 24.04, t3.micro, private IP `10.32.1.5`, no auto public IP. Allocate an Elastic IP and associate it with the gateway. Then, from Kali:

```bash
EIP=<your Elastic IP>
scp -i ictak-lab.pem wg_gateway_setup.sh ubuntu@$EIP:~
ssh -i ictak-lab.pem ubuntu@$EIP 'sudo bash wg_gateway_setup.sh 1'     # 1 learner: you
scp -i ictak-lab.pem ubuntu@$EIP:/tmp/wg-peers.zip . && unzip wg-peers.zip
sudo cp student01.conf /etc/wireguard/ictak.conf && sudo wg-quick up ictak
```

**3. DC01:** Windows Server 2022 Base, m7i-flex.large, private IP `10.32.1.10`, no public IP, 40 GB gp3. RDP in over the VPN, then in PowerShell as Administrator:

```powershell
Rename-Computer -NewName DC01 -Restart
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
Install-ADDSForest -DomainName ictak.lab -DomainNetbiosName ICTAK -InstallDns `
  -SafeModeAdministratorPassword (Read-Host -AsSecureString 'DSRM password') -Force
# after the reboot, as ICTAK\Administrator:
Set-ExecutionPolicy -Scope Process Bypass -Force
C:\lab\ad_lab_populate.ps1 -StudentCount 1
```

Stop DC01 and snapshot its volume as `ictak-clean`. That's your undo button.

**4. Test from Kali:**

```bash
sudo apt install -y netexec python3-ldapdomaindump impacket-scripts hashcat bloodhound-ce-python
echo '10.32.1.10 dc01.ictak.lab ictak.lab' | sudo tee -a /etc/hosts
nxc smb 10.32.1.10 -u student01 -p 'Learner@32' --shares     # SYSVOL and NETLOGON: READ
```

## Requirements

- An AWS account you own. A new account on the Free plan is best: older accounts can't run m7i-flex.large for free.
- Kali Linux in a VM, with 8 GB RAM if you want BloodHound CE.
- **Windows Server 2022, not 2025.** New 2025 domain controllers require LDAP signing by default, which breaks some of the Session 32 tools.

## Notes on the Kerberos labs

Windows updates from **July 2026** (CVE-2026-20833, Microsoft KB5073381) make domain controllers issue **AES-only** service tickets to accounts with no explicit encryption setting. The populate script deliberately sets `msDS-SupportedEncryptionTypes = 0x1C` (RC4 + AES) on the Kerberoastable and AS-REP-roastable accounts, as admins do when an old application breaks. Without it, impacket's roasting tools fail with `KDC_ERR_ETYPE_NOSUPP`.

## Costs (approximate, Mumbai, December 2026)

| Item | Cost | Billed when |
| --- | --- | --- |
| DC01 (Windows, m7i-flex.large) | ~US$0.20 / hour | Running |
| Gateway (t3.micro) | ~US$0.01 / hour | Running |
| Elastic IP | ~US$3.60 / month | **Always** |
| Disks + snapshot | a few US$ / month | **Always** |

**Stop both instances when you're not practising.** Left running, DC01 alone costs about US$5 a day.

## Teardown

1. `sudo wg-quick down ictak` on Kali.
2. **Terminate** DC01 and the gateway.
3. **Release** the Elastic IP. It's billed even when it isn't attached to anything.
4. Delete the `ictak-clean` snapshot and any leftover volumes.
5. Delete the `ictak-lab` VPC.
6. The next day, check Billing to confirm nothing is still running.

## Rules

- **Your own account and your own lab only.** AWS allows security testing of your own EC2 instances without prior approval. That permission doesn't extend to anyone else's systems.
- **Never on a real network.** Running these tools against a college, an employer or any domain you don't own, without written permission, is an offence under India's IT Act 2000 (Sections 43 and 66).
- **Never expose DC01.** No public IP and no open RDP. The VPN is the only way in.
- **Never commit or share** your `.pem` key, your WireGuard `.conf` files or `wg-peers.zip`. They are the keys to your lab.

```gitignore
# Suggested .gitignore
*.pem
*.conf
wg-peers.zip
dump/
*.ccache
*_bloodhound.zip
```

---

Made for CSA Online learners at [ICT Academy of Kerala](https://ictkerala.org).

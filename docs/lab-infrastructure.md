# CyberLab — Infrastructure Setup and Operations Guide

**Baseline:** December 2026  
**Purpose:** Cybersecurity, Blue Team, SOC and authorized security testing practice.

## 1. Architecture

```mermaid
graph TD
 Internet --> Host[Physical Windows host / VMware Workstation]
 Host --> NAT[VMnet8 NAT - 192.168.224.2]
 NAT --> WAN[pfSense WAN - 192.168.224.130]
 WAN --> LAN[pfSense LAN - 10.10.10.1]
 LAN --> Segment[CyberLab - 10.10.10.0/24]
 Segment --> Kali[Kali Linux - 10.10.10.101]
 Segment --> Windows[Windows 11 Enterprise - 10.10.10.100]
```

The clients use a VMware LAN segment rather than connecting directly to the physical network. pfSense supplies routing, NAT, DHCP, DNS and firewall filtering. VMware NAT provides upstream internet connectivity.

## 2. Network configuration

| Component | Configuration |
|---|---|
| Lab network | 10.10.10.0/24 |
| Subnet mask | 255.255.255.0 |
| LAN gateway, DHCP and DNS | 10.10.10.1 |
| Local domain | cyberlab.home.arpa |
| pfSense WAN | 192.168.224.130 (observed DHCP address) |
| VMware NAT network | VMnet8, 192.168.224.0/24 |
| VMware NAT gateway | 192.168.224.2 |
| Host VMnet8 adapter tested | 192.168.224.1 |
| VMnet1 | Host-only, 192.168.228.0/24; not used for client connectivity |
| Kali Linux | 10.10.10.101 (observed) |
| Windows 11 Enterprise | 10.10.10.100 (observed) |

Client addresses and the WAN address may change with DHCP. Verify them when needed. Exact DHCP pool boundaries and reservations were not established in the available evidence.

### VMware configuration

- pfSense: one WAN adapter connected to VMnet8 NAT and one LAN adapter connected to CyberLab.
- Kali and Windows: connect only to the CyberLab LAN segment. Do not add bridged or direct NAT adapters that bypass pfSense.
- VMware NAT and DHCP services should be running on the physical host.
- pfSense outbound NAT: Automatic outbound NAT rule generation, including the 10.10.10.0/24 network.

## 3. Firewall configuration

### Private network alias

Navigate to **Firewall > Aliases > IP**. Create a Network(s) alias named `PRIVATE_NETWORKS` with:

| Network | Prefix |
|---|---|
| 10.0.0.0 | /8 |
| 172.16.0.0 | /12 |
| 192.168.0.0 | /16 |

These ranges include the lab subnet itself; the alias does not literally exclude CyberLab. Same-subnet traffic normally does not traverse pfSense.

### LAN rule order

Navigate to **Firewall > Rules > LAN**.

| Order | Action | Protocol | Source | Destination | Purpose |
|---|---|---|---|---|---|
| 1 | Pass | Any | Any | LAN address, management ports 80/443 | Automatic anti-lockout rule |
| 2 | Pass | IPv4 any | LAN subnets | LAN address | Allow access to pfSense |
| 3 | Block, log enabled | IPv4 any | LAN subnets | PRIVATE_NETWORKS | Block routed private IPv4 destinations |
| 4 | Pass | IPv4 any | LAN subnets | Any | Allow remaining IPv4 traffic |
| 5 | Disable recommended | IPv6 any | LAN subnets | Any | Avoid unrestricted IPv6 forwarding |

The IPv4 rule order was verified in screenshots. The final IPv6 rule toggle was not independently visible in the available evidence; verify it is disabled if IPv6 is not required. Both clients had only link-local IPv6 routes and no IPv6 default route during testing.

Save and apply changes. pfSense normally evaluates interface rules from top to bottom, first match wins. The private-network block must precede the general IPv4 allow rule.

After significant rule changes, existing states may still permit previously allowed traffic. In this dedicated lab, use **Diagnostics > States > Reset States** if needed. Resetting states interrupts active connections, including management sessions; refresh the browser afterward.

## 4. Troubleshooting history

| Symptom | Investigation and outcome |
|---|---|
| Kali could reach pfSense but internet pings failed | Checked LAN rules, outbound NAT and WAN connectivity. |
| pfSense WAN gateway offline, 100% packet loss | Confirmed VMnet8 subnet and gateway in Virtual Network Editor. |
| VMware NAT Service not running | Started it in Windows Services. Gateway ping subsequently succeeded with 0% loss. |
| Public ICMP still failed | Physical Windows host also failed public pings, but HTTPS returned HTTP 200. Public ping failure alone was not proof of internet failure. Exact cause of public ICMP failure was not established. |
| Kali reached private NAT gateway despite new block | Corrected rule order and reset existing firewall states. Subsequent private gateway pings failed and firewall logs confirmed blocking. |
| Windows had not been independently tested | Verified DHCP, gateway, DNS, HTTPS and blocked private-network pings. |
| Possible IPv6 bypass | Inspected IPv6 routes on both clients; neither had a default IPv6 route. |

## 5. Baseline verification results

| Test | Kali | Windows |
|---|---|---|
| Reach pfSense 10.10.10.1 | Pass, 0% loss | Pass, 0% loss |
| HTTPS to Google | HTTP 200 | HTTP 200 |
| HTTPS to kali.org | HTTP 200 | Not tested |
| DNS resolution | Working during HTTPS and hostname tests | nslookup succeeded using pfSense |
| Ping VMware NAT gateway 192.168.224.2 after state reset | Blocked; logged | Blocked; logged |
| Ping host VMnet8 adapter 192.168.224.1 | Not independently verified | Blocked; logged |
| IPv6 default route | None | None |

Firewall logs showed blocked LAN ICMP traffic from 10.10.10.101 and 10.10.10.100 to the upstream private addresses tested. A blocked TCP packet alone does not establish a general HTTPS problem; HTTPS tests succeeded.

**Conclusion:** The tested baseline provides internet access and blocks the tested upstream private IPv4 destinations. This is not proof of complete isolation against every possible network path or threat.

## 6. Daily startup procedure

1. Start VMware Workstation on the physical Windows host.
2. Start pfSense first and wait until its console menu appears.
3. Start Kali, Windows, or both depending on the exercise.
4. Verify connectivity if needed using the commands below.
5. Begin work. Firewall rules, DHCP, DNS and NAT are persistent; no reconfiguration is normally required.

| Activity | VMs required |
|---|---|
| Linux practice with internet | pfSense + Kali |
| Windows practice with internet | pfSense + Windows |
| Authorized attack and detection exercises | pfSense + Kali + Windows |
| Firewall administration | pfSense + either client |
| Offline OS practice | Relevant client only |

### Firewall management

From a lab client, open `https://10.10.10.1` using the configured administrator credentials. The screenshots also showed HTTP access; prefer HTTPS. Credentials are intentionally not included in this document.

## 7. Quick troubleshooting commands

### Kali Linux

```bash
ip -br addr
ip route
ip -6 route
ping -c 4 10.10.10.1
curl -I --connect-timeout 10 https://www.google.com
nslookup google.com
ping -c 4 192.168.224.2
```

### Windows guest (Command Prompt)

```cmd
ipconfig /all
route print -6
ping 10.10.10.1
curl -I --connect-timeout 10 https://www.google.com
nslookup google.com
ping 192.168.224.2
ping 192.168.224.1
```

Expected: local gateway responds, HTTPS and DNS succeed, and upstream private-network pings fail. Check firewall logs to distinguish filtering from other causes of ping failure.

### If internet access stops working

1. Confirm pfSense is running and the client is attached to CyberLab.
2. Verify the client IP, default gateway and DNS configuration.
3. Check **Status > Gateways** in pfSense.
4. Use **Diagnostics > Ping**, source WAN, to test 192.168.224.2.
5. Test HTTPS from the physical host and guest. Public ICMP may fail even when HTTPS works.
6. On the physical Windows host, press Win+R, enter `services.msc`, and verify VMware NAT Service and VMware DHCP Service are running.
7. Check **Firewall > NAT > Outbound** and confirm automatic rules include the lab subnet.
8. Check **Status > System Logs > Firewall** for blocked traffic. Do not remove isolation rules merely to restore public ping.

## 8. Shutdown procedure

Shut down clients first, then pfSense.

Kali:

```bash
sudo poweroff
```

Windows:

```cmd
shutdown /s /t 0
```

pfSense: use **Diagnostics > Halt System**, or its console halt option. Wait for shutdown before closing VMware. Avoid forcibly powering off a running guest unless necessary.

## 9. Snapshots and recovery

Baseline snapshots were created for all three VMs. Suggested descriptive labels (actual names were not independently verified):

- CyberLab - pfSense Secure Baseline
- CyberLab - Windows 11 Clean Baseline
- CyberLab - Kali Linux Clean Baseline

To restore: select the VM, open **VM > Snapshot > Snapshot Manager**, select the desired snapshot, and choose **Go To**. Restoration discards later changes to the VM. Do not restore on every startup. Coordinate restores across machines when an exercise depends on shared state.

Snapshots are not independent backups. Keep separate backups of important VM files and export pfSense configuration through **Diagnostics > Backup & Restore**. Protect configuration backups because they can contain secrets. Monitor host disk space as snapshots grow.

## 10. Security boundaries and limitations

- Kali and Windows share a LAN and can potentially communicate directly without pfSense inspecting that traffic.
- The RFC1918 block restricts routed private IPv4 traffic; it is not a comprehensive egress allowlist or an air gap.
- Internet access is deliberately enabled. Do not use this baseline for live malware execution.
- Before high-risk exercises, create a separate isolated network, remove internet access, and review VMware shared folders, clipboard, drag-and-drop and USB passthrough settings.
- Restrict pfSense management access further if untrusted guests are introduced. The current explicit LAN-address rule allows broad access to pfSense services.
- Only test systems you own or have authorization to test.

## 11. Roadmap

- [x] Phase 1: VMware, pfSense, Kali, Windows, network filtering, connectivity tests and snapshots.
- [ ] Phase 2: Wazuh SIEM, Sysmon, Windows event logs and endpoint monitoring.
- [ ] Phase 3: Suricata IDS/IPS, network traffic analysis and alerts.
- [ ] Phase 4: Windows Server, Active Directory, domain users and Group Policy.
- [ ] Phase 5: Authorized attack simulations, MITRE ATT&CK mapping and detection engineering.
- [ ] Phase 6: Incident response, digital forensics, investigations and SOC playbooks.
- [ ] Phase 7: Portfolio documentation, sanitized GitHub projects and practical case studies.

The recommended next phase is Wazuh and Sysmon. Review available host RAM, CPU and disk space before adding additional VMs.

## 12. Maintenance checklist

- [ ] Verify VMware NAT and DHCP services after host networking issues.
- [ ] Check client IP addresses and HTTPS connectivity after major changes.
- [ ] Retest private-network blocking after firewall changes.
- [ ] Verify the IPv6 allow rule is disabled if IPv6 is not needed.
- [ ] Export pfSense configuration and maintain independent backups.
- [ ] Create named snapshots before significant experiments.
- [ ] Document new configurations and test results.

---

Documentation basis: the observed screenshots, command outputs and configuration discussion in this CyberLab setup session. Unverified settings and recommended future changes are identified separately from completed tests.

# Building a Public RDP Honeypot in Azure and Visualising Attacks in Microsoft Sentinel

In September 2025 I deployed a deliberately exposed Windows Server 2019 VM in Azure, ingested its Windows Security logs into a Log Analytics Workspace via the Azure Monitor Agent (AMA), onboarded Microsoft Sentinel, and converted raw failed logons into investigations, detections, and a world map view. The VM began receiving automated RDP brute-force within minutes. 

Over the first 48 hours I recorded ~62.7k failed and 79 successful logons, enriched attacker IPs with geolocation, and visualised attack volume by country.


## Contents

- [Architecture](#architecture)
- [What I Built](#what-i-built)
- [Step-by-Step](#step-by-step)
- [KQL Used](#kql-used)
- [Workbook (World Map)](#workbook-world-map)
- [Analytics Rule](#analytics-rule)
- [Costs & Clean-up](#costs--clean-up)
- [What I Learned](#what-i-learned)



## Architecture
- Azure VM: Windows Server 2019 Datacenter (B1s), public IP, RDP (3389) open.
- Log ingestion: Azure Monitor Agent bound by Data Collection Rule to send Windows Security Events to a Log Analytics Workspace (LAW).
- SIEM: Microsoft Sentinel attached to the LAW.
- Detection & Visualisation: KQL queries, a function that enriches IPs with geo data, and a Workbook map.



## What I Built

- A resource group sentinel-honeypot-rg with a Windows Server 2019 Datacenter VM honeypot-rdp (size B1s), public IP, and RDP open on 3389.
- A Log Analytics Workspace Sentinel-Lab-Workspace, with the Azure Monitor Agent (AMA) connected via a Data Collection Rule for Windows Security events.
- Microsoft Sentinel enabled on the workspace.
- VM audit policy updated so both success and failure logons are recorded.
- KQL to quantify failed vs successful logons, identify top attacking IPs and usernames, and separate RDP by Logon Type 10.
- A KQL function to normalise and geo-enrich IPs using geo_info_from_ip_address.
- A Workbook with a world map visual showing attack volume by country.
- A Scheduled Analytics Rule that raises an incident for active brute forcing and optionally escalates if a success follows a burst of failures


## Step-by-Step

### 1. Deploy the Public Honeypot VM

Windows Server 2019 (Gen 2), size **B1s**, new VNet/Subnet, RDP open.
- RG: sentinel-honeypot-rg (UK South)
- VM: honeypot-rdp — Windows Server 2019 Datacenter (Gen2), B1s (1 vCPU, 1 GiB)
- Networking: new VNet/Subnet, public IP, inbound 3389/RDP allowed
- Local admin (lab): admin123 (lab-only, later torn down)
- Result: VM came up with public IP 172.187.224.121 and open RDP.
_Screenshots: VM creation & overview_
![Create VM](https://github.com/user-attachments/assets/a6b9fa41-798e-4e12-9bfa-8c7fd74ab141)
![VM Creation Part 2](https://github.com/user-attachments/assets/c0aa45ec-6a38-4341-be3f-720e7424e994)

### 2. Create a Log Analytics Workspace

The next step, was the creation of the Log Analytics Workspace within the sentinel-honeypot-rg resource group. This would be named "Sentinel-Lab-Workspace"
![Create LAW](https://github.com/user-attachments/assets/d8128cbd-d2bd-4f73-a2ce-005a00f0f120)

### 3. Enable Microsoft Sentinel

Following the prior step, the next was the addition of Sentinel to the newly created Log Analytics Workspace, being "Sentinel-Lab-Workspace"
![Adding Sentinel to Sentinel-Lab-Workspace](https://github.com/user-attachments/assets/75f39d46-0a4a-4cf2-a9cb-ef287444f2c7)

### 4. Install *Windows Security Events via AMA*

From Sentinel → Content hub/Data connectors I enabled Windows Security Events via AMA and created a Data Collection Rule (DCR-Honeypot-SecurityEvents) scoped to honeypot-rdp, sending security events to Sentinel-Lab-Workspace. The connector reported Connected once the rule applied.

![Data connector](https://github.com/user-attachments/assets/31c5721c-b108-41d2-934e-4cd4fdf11958))
![DCR created](https://github.com/user-attachments/assets/8095a7c0-35df-417a-bc1c-3539b4d02da8)

### 5. Verify AMA Extension

After the last step, to ensure that the AMA agent was on the Virtual Machine "Honeypot-RDP", "Extensions + Applications" was accessed within the VM, which then showed AzureMonitorWindowsAgent. This confirmed that the provisioning succeeded.
![AMA extension](https://github.com/user-attachments/assets/3ab9b705-778e-44b2-9ce0-0420dd36e4e4)

### 6. Confirm Data Flow

In Logs I queried Heartbeat and saw rows from honeypot-rdp, then verified the SecurityEvent table was present and queryable, which confirmed events were flowing into the workspace.

![Heartbeat](https://github.com/user-attachments/assets/1483623f-4565-40d6-8b9b-99d075964e60)
![SecurityEvents](https://github.com/user-attachments/assets/13ce91f3-2400-4477-9e72-81c62fe47459)

### 7. Enable Windows Logon Auditing

I RDP’d into honeypot-rdp and enabled auditing for both success and failure logons using:
```powershell
auditpol /set /subcategory:"Logon" /failure:enable /success:enable
```
I then validated the setting so Event IDs 4624 and 4625 would be recorded consistently.

![VM Auditpol Enabled](https://github.com/user-attachments/assets/6569e690-29d4-4a80-9956-e3f9c2d55fc5)

### 8. Deployed a scheduled brute-force detection

I authored a scheduled analytics rule named BruteForce-RDP-Detection that runs every 5 minutes over a 1-hour lookback. The rule groups failed RDP attempts by SourceIP and Account and raises a High severity incident when attempts exceed five within the window, consolidating events into a single alert for triage.

![BruteForce RDP Detection Analytics Scheduling Deployment](https://github.com/user-attachments/assets/af3450f1-b5a9-471f-84d3-4b62781bc7ce)

### 9. Wait for Traffic & Validate with KQL

I left the host online and, within hours, observed large volumes of 4625 (failed logon) events alongside some 4624 (successful logon) entries. I validated this with KQL—first a totals table (failed vs success) and then a time-series chart—to evidence the brute-force pattern and daily spikes.

![Failed Attempts](https://github.com/user-attachments/assets/707bc5bf-2663-4048-80e8-c24c8fabda5b)

### 10. Create the FailedRdpWithGeo() Function | Normalised and geo-enriched attacker IPs

To support investigation and mapping, I implemented a KQL function (FailedRdpWithGeo()) that normalises the attacker SourceIP across schema variants (pulling from IpAddress, parsed EventData, or RenderedDescription) and enriches it with country/city/latitude/longitude. I tested the function to ensure it handled noisy records and private IPs safely. This function would then be saved to be used in Workbooks for a worldmap display.

![FailedRDPWithGeo Function Creation](https://github.com/user-attachments/assets/5574e12e-4122-4b67-bfa6-67c9bc26cd68)

### 11. Built a workbook with a world map visual

I created a Workbook and added a Logs (Analytics) part calling FailedRdpWithGeo(); I summarised attempts by Country and rendered the output as a Map with bubble size proportional to the number of failed logons. During my capture window, the visual showed clear hotspots, with a concentration from a small set of regions.
![Workbook World Map](https://github.com/user-attachments/assets/95eff1e0-164a-443f-b7df-639c1f309b8c)

### 12. Captured evidence and tore the lab down

I recorded screenshots across provisioning, ingestion, queries, the detection rule, and the map visual to document results. Most of the complete step by step screenshots are available in the /screenshots folder. After collection, I stopped the VM and deleted the resource group to avoid ongoing compute, ingestion, and Sentinel charges.

## KQL Used

### 1) Quick totals (failed vs success) per computer
```kusto
SecurityEvent
| where EventID in (4624, 4625)
| summarize Failed = countif(EventID == 4625),
            Success = countif(EventID == 4624)
            by Computer
```

### 2) Trend over time (timechart)
```kusto
SecurityEvent
| where EventID in (4624, 4625)
| summarize Failed = countif(EventID == 4625),
            Success = countif(EventID == 4624)
            by Computer
```

### 3) Top attacking IPs
```kusto
let FailedRdp =
SecurityEvent
| where EventID == 4625
| extend ED  = todynamic(column_ifexists("EventData", dynamic(null)))
| extend ip1 = tostring(column_ifexists("IpAddress","")),
         ip2 = tostring(extract(@'(?i)IpAddress"":\s*""([^""]+)', 1, tostring(ED))),
         ip3 = tostring(extract(@'(?i)Source Network Address:\s*(\S+)', 1, tostring(column_ifexists("RenderedDescription",""))))
| extend SourceIP = trim(" ", coalesce(ip1, ip2, ip3))
| where isnotempty(SourceIP) and SourceIP !in ("-","0.0.0.0","127.0.0.1","::1");
FailedRdp
| summarize Attempts = count() by SourceIP
| order by Attempts desc
| take 20
```

### 4) Top targeted usernames (failed logons)
```kusto
SecurityEvent
| where EventID == 4625
| summarize Attempts = count() by TargetUserName
| top 20 by Attempts desc
```

### 5) Function: Failed RDP with Geo Enrichment (for map/workbook)
```kusto
// Function: FailedRdpWithGeo
let FailedRdpWithGeo = (timeframe:timespan = 7d)
{
  SecurityEvent
  | where TimeGenerated > ago(timeframe) and EventID == 4625
  // Safely handle schema differences across agents
  | extend ED  = todynamic(column_ifexists("EventData", dynamic(null)))
  | extend ip1 = tostring(column_ifexists("IpAddress",""))
  | extend ip2 = tostring(extract(@'(?i)IpAddress"":\s*""([^""]+)', 1, tostring(ED)))
  | extend ip3 = tostring(extract(@'(?i)Source Network Address:\s*(\S+)', 1, tostring(column_ifexists("RenderedDescription",""))))
  | extend SourceIP = trim(" ", coalesce(ip1, ip2, ip3))
  // Filter noise/private
  | where isnotempty(SourceIP) and SourceIP !in ("-","0.0.0.0","127.0.0.1","::1")
  | where ipv4_is_private(SourceIP) == false or isnull(ipv4_is_private(SourceIP))
  // Geo enrichment
  | extend Geo = geo_info_from_ip_address(SourceIP)
  | extend Country  = tostring(Geo.country),
           City     = tostring(Geo.city),
           Latitude = todouble(Geo.latitude),
           Longitude= todouble(Geo.longitude)
  | project TimeGenerated, Account = tostring(TargetUserName), Computer, SourceIP,
            Country, City, Latitude, Longitude
};
```

## Workbook (World Map)
I created a workbook and used the earlier created function "FailedRDPWithGeo" to show attempts by country:
```kusto
FailedRdpWithGeo()
| summarize Attempts = count() by Country
| order by Attempts desc
```
Visualization settings (as per screenshot):
- Visualization: Map
- Location info using: Country or region
- Country/Region field: Country
- Size by: Attempts (aggregation: Sum of values)
![Attack Visualisation](https://github.com/user-attachments/assets/e1772384-17e3-4f06-a615-f3bd6160888e)


## Analytics Rule
I used a scheduled analytics rule to flag active brute forcing:
```kusto
SecurityEvent
| where EventID == 4625
| extend Account = tostring(TargetUserName),
         SourceIP = tostring(coalesce(IpAddress, extract(@'(?i)IpAddress"":\s*""([^""]+)', 1, tostring(todynamic(column_ifexists("EventData", dynamic(null)))))))
| where isnotempty(SourceIP) and SourceIP !in ("127.0.0.1","::1","-")
| summarize Attempts = count(),
          FirstSeen = min(TimeGenerated),
          LastSeen  = max(TimeGenerated)
          by SourceIP, Account, bin(TimeGenerated, 1h)
| where Attempts > 5
| order by Attempts desc
```
- Frequency: every 5 minutes
- Lookback/Period: last 1 hour
- Severity: High
- Threshold: trigger if query returns >5 rows
- Event grouping: group all events into a single alert
![Detection Deployed | Azure Analytics](https://github.com/user-attachments/assets/04919750-dd15-416b-8aa4-64367ec441b0)

## Findings
- Exposing RDP publicly led to immediate abuse; the first night produced ~62.7k failed and **over** 79 successful logons.
- Attackers tried typical usernames: ADMINISTRATOR (~5.9k), USER (~3.2k), ADMIN (~3.1k), plus language variants (ADMINISTRADOR, USUARIO), indicating broad, automated dictionaries. 
- Concentrated sources rotated across a small set of IP ranges (e.g., repeated /24s), with clear geographic clustering (Ukraine, Poland, then a long tail).
- Normalising SourceIP required parsing IpAddress, EventData, and occasionally RenderedDescription to accommodate agent/event format differences.

## Costs & Clean-up
- Costs come from: VM runtime, LAW ingestion, Sentinel.
- To minimise: stop VM when not collecting, keep LAW retention low for the lab, and delete the resource group when done.
- This lab used a small B1s VM; even then, let it run only while you need fresh data.
  
## What I Learned
### Attack reality (not theory).
Exposing RDP publicly wasn’t hypothetical: within hours the host was being hammered. Over my first capture window I saw tens of thousands of 4625s and under a hundred 4624s. Usernames were clearly from automated dictionaries (ADMINISTRATOR, ADMIN, USER, ADMINISTRADOR, USUARIO), matching how tools like Hydra/Ncrack iterate wordlists. This confirmed why perimeter RDP should be eliminated or heavily brokered.

### Event hygiene matters more than people think.
Windows logon auditing wasn’t consistently enabled by default. Running `auditpol /set /subcategory:"Logon" /failure:enable /success:enable` made the difference between partial telemetry and a complete picture of 4624/4625.

### Schema variance is the rule, not the exception.
The attacker IP wasn’t reliably in one field. I had to normalise across:
- IpAddress
- Parsed EventData JSON
- Strings inside RenderedDescription (“Source Network Address”)
- Using column_ifexists(), todynamic(), extract(), and coalesce() was essential to make the query resilient.
What does this mean exactly? In plain english, sometimes Windows writes the attacker’s IP in different places depending on the event/agent version. It’s like your keys not always being in the same drawer.
- Usually it’s in a column called IpAddress.
- Sometimes it’s hidden inside a JSON blob called EventData.
- Other times it only appears as text inside the long description (e.g. “Source Network Address: 203.0.113.7”).
So I made the query (as shown in KQL) look in all three places and take the first real IP it finds. That way the charts and the map don’t miss anything just because the field moved.

### Private/noisy IPs need filtering.
A surprising number of rows had "-", loopback, or RFC1918 values. Filtering with `SourceIP !in ("-","127.0.0.1","::1") and ipv4_is_private(SourceIP) == false` kept the dataset clean for enrichment and mapping.

### KQL craft that actually helped.

- Time binning (bin(TimeGenerated, 1h)) gave clear attack cadence without drowning the chart.
- Targeted summarize + projections cut ingestion/compute cost and made Workbooks snappy.
- A parameterised function FailedRdpWithGeo() made my workbook reusable and fast to tweak.

### Geo enrichment: use what’s available, have a fallback.
geo_info_from_ip_address() worked in my workspace and was “good enough” for country-level visuals; I accepted that IP-to-country is approximate. If it hadn’t been available, the fallback would have been a cheap watchlist-based CSV join.

### Detection tuning beats “spray and pray”.
My first brute-force rule used >5 failures per SourceIP/Account in 1 hour. That caught real spikes without alert storms. Grouping into a single incident per window cut noise. The next iteration I’d add success-after-failures logic to promote risk.

### Visuals for different audiences.
I realised that SOC peers would care about top IPs / usernames and first/last seen, and managers would care about a world map and a simple failed vs successful trend. Having both made the repo usable for technical and non-technical readers.

### Agent and pipeline checks save hours.
I verified AzureMonitorWindowsAgent on the VM, Heartbeat in LAW, and SecurityEvent presence before touching KQL. That sequence avoided chasing “empty query” ghosts.

### Security ethics and scope.
This was a contained lab to observe unsolicited internet traffic. In reality, I would remove public RDP, use Azure Bastion/Just-in-Time, restrict source IPs, and front services with Zero Trust controls.

### If I extended it next.
I’d add success-after-failures correlation, feed indicators into a block list, and test JIT + Bastion side-by-side to quantify the drop in 4625s.


## Notes for Reviewers
- This was intentionally built as a safe lab to observe attacker behaviour against exposed services. Do not replicate on production resources.
- The VM was confined to a dedicated RG and torn down after data collection.
- All screenshots were generated by me during the build in September 2025. Sensitive values (keys, IDs) are redacted


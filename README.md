# Building a Public RDP Honeypot in Azure and Visualising Attacks in Microsoft Sentinel

In September 2025 I deployed a deliberately exposed Windows Server 2019 VM in Azure, ingested its Windows Security logs into a Log Analytics Workspace via the Azure Monitor Agent (AMA), onboarded Microsoft Sentinel, and converted raw failed logons into investigations, detections, and a world map view. The VM began receiving automated RDP brute-force within minutes. Over the first 48 hours I recorded ~62.7k failed and 79 successful logons, enriched attacker IPs with geolocation, and visualised attack volume by country.

---

## Contents

- [Architecture](#architecture)
- [What I Built](#what-i-built)
- [Step-by-Step](#step-by-step)
- [KQL Used](#kql-used)
- [Workbook (World Map)](#workbook-world-map)
- [Analytics Rule](#analytics-rule)
- [Costs & Clean-up](#costs--clean-up)
- [What I Learned](#what-i-learned)

---

## Architecture
- Azure VM: Windows Server 2019 Datacenter (B1s), public IP, RDP (3389) open.
- Log ingestion: Azure Monitor Agent bound by Data Collection Rule to send Windows Security Events to a Log Analytics Workspace (LAW).
- SIEM: Microsoft Sentinel attached to the LAW.
- Detection & Visualisation: KQL queries, a function that enriches IPs with geo data, and a Workbook map.


![VM overview](<img width="1011" height="728" alt="image" src="https://github.com/user-attachments/assets/ce4348f7-cdcb-40df-a456-db23e160d8cc" />
)

---

## What I Built

- A resource group sentinel-honeypot-rg with a Windows Server 2019 Datacenter VM honeypot-rdp (size B1s), public IP, and RDP open on 3389.
- A Log Analytics Workspace Sentinel-Lab-Workspace, with the Azure Monitor Agent (AMA) connected via a Data Collection Rule for Windows Security events.
- Microsoft Sentinel enabled on the workspace.
- VM audit policy updated so both success and failure logons are recorded.
- KQL to quantify failed vs successful logons, identify top attacking IPs and usernames, and separate RDP by Logon Type 10.
- A KQL function to normalise and geo-enrich IPs using geo_info_from_ip_address.
- A Workbook with a world map visual showing attack volume by country.
- A Scheduled Analytics Rule that raises an incident for active brute forcing and optionally escalates if a success follows a burst of failures
---

## Step-by-Step

### 1. Deploy the Honeypot VM

Windows Server 2019 (Gen 2), size **B1s**, new VNet/Subnet, RDP open.

![Create VM](<img width="917" height="657" alt="1 Virtual Machine Creation" src="https://github.com/user-attachments/assets/a6b9fa41-798e-4e12-9bfa-8c7fd74ab141" />)
![VM Creation Part 2](<img width="912" height="901" alt="4 Honeypot-RDP Live" src="https://github.com/user-attachments/assets/c0aa45ec-6a38-4341-be3f-720e7424e994" />)

### 2. Create a Log Analytics Workspace

Region **UK South**, Pay-as-you-go.

![Create LAW](<img width="977" height="954" alt="5 Log Analytics Workspace Creation" src="https://github.com/user-attachments/assets/d8128cbd-d2bd-4f73-a2ce-005a00f0f120" />
)

### 3. Enable Microsoft Sentinel

Attach Sentinel to the workspace created in step 2.

### 4. Install *Windows Security Events via AMA*

Add the data connector and create a Data Collection Rule (DCR) pointing at the VM.

![Data connector](images/05-connector.png)  
![DCR created](images/06-dcr-created.png)

### 5. Verify AMA Extension

VM → **Extensions + applications** should list **AzureMonitorWindowsAgent**.

![AMA extension](<img width="1362" height="856" alt="19 AzureMonitorWindowsAgent attached to Honeypot-RDP" src="https://github.com/user-attachments/assets/3ab9b705-778e-44b2-9ce0-0420dd36e4e4" />
)

### 6. Confirm Data Flow

Query `Heartbeat` and ensure the `SecurityEvent` table exists in Logs.
![Heartbeat](<img width="1883" height="652" alt="21 LAW → Logs Heartbeat table shows AMA telemetry from honeypot-rdp" src="https://github.com/user-attachments/assets/1483623f-4565-40d6-8b9b-99d075964e60" />)
![SecurityEvents](<img width="1076" height="531" alt="22 LAW → Logs ‘SecurityEvent’ table info card (ready to query)" src="https://github.com/user-attachments/assets/13ce91f3-2400-4477-9e72-81c62fe47459" />)

### 7. Enable Windows Logon Auditing

```powershell
auditpol /set /subcategory:"Logon" /failure:enable /success:enable
```
![VM Auditpol Enabled](<img width="1818" height="996" alt="25 (On VM) Using auditpol to enable alerts for logons and failures" src="https://github.com/user-attachments/assets/6569e690-29d4-4a80-9956-e3f9c2d55fc5" />
)

### 8. Wait for Traffic & Validate with KQL

Failed logons appear within minutes. Use the queries in [KQL Used](#kql-used) to explore.

![Failed Attempts](<img width="1902" height="935" alt="28 Per-hour failed attempts" src="https://github.com/user-attachments/assets/707bc5bf-2663-4048-80e8-c24c8fabda5b" />
)

### 9. Create the FailedRdpWithGeo() Function

Save the function under Hunting category.

![FailedRDPWithGeo Function Creation](<img width="1707" height="870" alt="34 FailedRDPWithGeo Function Creation" src="https://github.com/user-attachments/assets/5574e12e-4122-4b67-bfa6-67c9bc26cd68" />
)

### 10. Build the Workbook (World Map)

Create a Workbook, add a Logs (Analytics) visual, and use the function output.
![Workbook World Map](<img width="1718" height="852" alt="35 FailedRDPWithGeo Worldmap attack locations" src="https://github.com/user-attachments/assets/95eff1e0-164a-443f-b7df-639c1f309b8c" />
)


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
I created a workbook and added a Logs (Analytics) part with:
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
![Attack Visualisation](<img width="1718" height="852" alt="35 FailedRDPWithGeo Worldmap attack locations" src="https://github.com/user-attachments/assets/e1772384-17e3-4f06-a615-f3bd6160888e" />)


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
![Detection Deployed | Azure Analytics](<img width="1667" height="794" alt="27 BruteForce-RDP-Detection Analytics Schedule creation" src="https://github.com/user-attachments/assets/04919750-dd15-416b-8aa4-64367ec441b0" />)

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
- Windows Security events via AMA + DCR is the modern, supported path (beats legacy MMA).
- Attack traffic against exposed RDP appears within minutes and ramps to thousands of attempts/day.
- IP extraction in SecurityEvent varies by agent/event format; using coalesce across IpAddress, parsed EventData, and RenderedDescription makes the logic resilient.
- KQL functions + Workbooks make it quick to present executive-friendly visuals from raw telemetry.


## Notes for Reviewers
- This was intentionally built as a safe lab to observe attacker behaviour against exposed services. Do not replicate on production resources.
- The VM was confined to a dedicated RG and torn down after data collection.
- All screenshots were generated by me during the build in September 2025. Sensitive values (keys, IDs) are redacted


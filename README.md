# AstroGuard SIEM: End-to-End Rocket Telemetry Detection Pipeline

AstroGuard SIEM is custom Wazuh telemetry built for rockets and aerospace operational security. It pairs a Windows endpoint baseline with an Ubuntu Wazuh manager (`v4.14.11`) to validate nominal rocket telemetry and detect anomalies such as command injection, sensor spoofing, or orbital drift.

## Project Overview & Problem Statement

Rocket and aerospace telemetry streams face threats including command injection, sensor spoofing, unauthorized uplinks, and abnormal subsystem states. AstroGuard SIEM establishes a repeatable pipeline to:

1. Generate and collect structured rocket telemetry logs (`ASTROGUARD_TLM|[VEH-1]|[ASCENT]|[12000]` and booster descent simulation frames).
2. Extract key telemetry fields through custom Wazuh decoders while avoiding shell and regex parsing errors.
3. Evaluate events against tiered detection rules (Severity 3–12) and capture verifiable baseline evidence for GitHub documentation.

## System Architecture

```text
[Windows Endpoint]                           [Ubuntu Wazuh Manager (v4.14.11)]
C:\logs\astroguard.log                       scripts/astroguard_sim.py
  └─ ASTROGUARD_TLM|[VEH-1]|[ASCENT]|[12000]   └─► /var/log/astroguard/telemetry.log
        │                                                │
        ▼                                                ▼
WazuhSvc (Automatic / Running) ───────────────► Wazuh Manager (wazuh-manager.service)
                                                         │
                                                         ├─► Phase 1: Pre-decoding
                                                         ├─► Phase 2: astroguard_decoder.xml
                                                         ├─► Phase 3: astroguard_rules.xml (Levels 3–12)
                                                         └─► /var/ossec/logs/alerts/alerts.json & Dashboard
Rocket Telemetry Formats
• Baseline Format: ASTROGUARD_TLM|[VEH-1]|[ASCENT]|[12000]
• ASTROGUARD_TLM: Rocket telemetry stream identifier
• [VEH-1]: Launch vehicle ID
• [ASCENT]: Flight phase
• [12000]: Telemetry reading (such as altitude)
• Simulator Descent Format (astroguard_sim.py):
• ASTROGUARD_TLM|<VEHICLE_ID>|<phase>|ALT:<alt>m|VEL:<vel>m/s|PRESS:<press>bar|CMD:<cmd>|SRC:<src>
• Simulates vehicle F9-B1062 across MECO, ENTRY_BURN, AERODYNAMIC_GUIDANCE, LANDING_BURN, and TOUCHDOWN, with optional --attack scenarios (spoof-cmd, spoof-sensor, pressure-flood) during LANDING_BURN.
AstroGuard-SIEM/
├── README.md
├── docs/
│   └── screenshots/
│       ├── 01_simulator_code.png
│       ├── 02_decoder_xml.png
│       ├── 03_rules_xml.png
│       ├── 04_logtest_output.png
│       ├── 05_dashboard_alerts.png
│       ├── 06_win_wazuhsvc_status.png
│       ├── 07_win_ossec_conf.png
│       └── 08_win_astroguard_tlm_baseline.png
├── scripts/
│   └── astroguard_sim.py
└── wazuh-config/
    ├── decoders/
    │   └── astroguard_decoder.xml
    └── rules/
        └── astroguard_rules.xml

Detection Engineering Matrix

Tier                   Severity Level   Trigger Condition             Aerospace / MITRE ATT&CK Context

Baseline / Heartbeat   Level 3          Nominal rocket telemetry      Normal operational baseline: filters
                                        and expected flight phase     routine health frames
                                        status values

Subsystem Warning      Level 5-7        Threshold drift (e.g,          Degraded telemetry / impact on
                                        pressure, altitude or          availability (MITRE T1565/ICS impair
                                        velocity anomalies:            process)
                                        pressure-flood/spoof-sensor

Critical Anomaly       Level 8-12       Unauthorised command           Command injection / unauthorised
                                        uplinks or critical out-of     unauthorised vehicle control
                                        bounds states (e.g CMD:        (MITRE T1059 / T1499 equalivalent)
                                        ABORT_ENGINE from SRC:
                                        UNKNOWN_LINK)

Deployment Runbook
To deploy and verify this pipeline on the Windows endpoint and Ubuntu Wazuh Manager:
1. On the Windows endpoint, confirm WazuhSvc is set to Automatic and Running in services.msc, verify C:\Program Files (x86)\ossec-agent\ossec.conf, and create the baseline log with Get-Content inspection:

$p = "C:\logs\astroguard.log"
New-Item -Path $p -ItemType File -Force | Out-Null
Add-Content -Path $p -Value "ASTROGUARD_TLM|[VEH-1]|[ASCENT]|[12000]"
Get-Content -Path "C:\logs\astroguard.log" -Tail 5

2. On Ubuntu, prepare /var/log/astroguard/telemetry.log (sudo mkdir -p /var/log/astroguard, sudo touch /var/log/astroguard/telemetry.log, sudo chmod 644 /var/log/astroguard/telemetry.log) and add a <localfile> entry in /var/ossec/etc/ossec.conf pointing to /var/log/astroguard/telemetry.log (syslog).
3. Copy wazuh-config/decoders/astroguard_decoder.xml to /var/ossec/etc/decoders/ and wazuh-config/rules/astroguard_rules.xml to /var/ossec/etc/rules/, setting wazuh:wazuh ownership and 660 permissions.
4. Validate syntax, test frames, and restart the manager:

sudo xmllint --noout /var/ossec/etc/decoders/astroguard_decoder.xml
sudo xmllint --noout /var/ossec/etc/rules/astroguard_rules.xml
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
sudo /var/ossec/bin/wazuh-logtest

Fixes & Troubleshooting
• PowerShell bracket/pipe errors: Do not paste raw [ / ] / | telemetry strings directly at the PowerShell prompt as commands; inspect files with Get-Content, replace placeholder paths (DirectoryNotFoundException), avoid single-line multi-command pastes (UnexpectedToken), and include -Path (ParameterBindingException).
• Decoder and manager errors: Resolve offset/configuration errors ((2120), (2107), (1202)) and Phase 2 No decoder matched results in astroguard_decoder.xml before restarting wazuh-manager.
• Simulator log path flag: Pass --log-file /var/log/astroguard/telemetry.log when running scripts/astroguard_sim.py for the manager log file (or specify --udp-host and --udp-port for network streaming).
Validation & Proof of Work
Step 1: Windows Baseline & Simulator Setup
(See wazuhsvc.jpeg file)

![Wazuh Service](https://github.com/SimonArnold007/AstroGuard-SIEM-for-Rockets-and-Aerospace-Operational-Security/blob/main/wazuhsvc.jpeg)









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

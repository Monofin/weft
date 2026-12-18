# Build plan

The full plan, with the Gantt chart, is the document "Weft build plan for
Matter 1.6.1" in the project. This file keeps the parts the code depends on.

## Segments

| Seg | Name | Spec sections |
| --- | --- | --- |
| S00 | Foundations: workspace, CI, TLV, text form | Core 1, 2, App. A, C |
| S01 | Crypto primitives | Core 3 |
| S02 | Message layer: framing, counters, security, privacy, exchanges, MRP, UDP, status reports | Core 1.8.2, 4.4 to 4.10, 4.12, App. D |
| S03 | Sessions: secure channel protocol, unicast, PASE, CASE, resumption | Core 4.11, 4.13, 4.14 |
| S04 | Certificates, attestation, certification declaration | Core 6.1 to 6.5, App. E, F |
| S05 | Discovery and IPv6 reachability | Core 2.3, 2.5.6, 4.2, 4.3, 5.4 |
| S06 | Data model, interaction model, access control, cluster codegen, TLV schemas | Core 1.8.1, 2.11, 6.6, 7, 8, 9.10, 10, App. B |
| S07 | Commissionee and root node clusters | Core 5, 11.1, 11.9, 11.10, 11.18, 11.19, 12.3 to 12.5 |
| S09 | System model and bridge | Core 2.10, 9.2 to 9.9, 9.12 to 9.14; Device Library 1, 2, 11 |
| S10 | Groups and groupcast | Core 2.11.1.2, 2.12, 4.16 to 4.18, 11.2, 11.27; App 1.3 |
| S11 | Diagnostics and utility clusters | Core 11.3 to 11.8, 11.12, 11.13, 11.16 |
| S14 | Application clusters for bridged devices | App 1 to 3, 4.3, 4.5; Device Library 4 to 7, 9.1; Namespaces |
| S15 | Security requirements and certification run | Core 13 |

Out by default (the matrix scope column says `out:<area>`):
S08 controller and commissioner, S12 OTA and BDX, S13 ICD and check-in,
S16 BLE, Wi-Fi PAF, NFC and Thread commissioning transports, S17 Joint
Fabric, Fabric Sync and TLS, S18 other application domains. Further
application clusters are `later:AppClusters`, added as the bridge maps the
matching Zigbee devices.

## Scope defaults

These are recorded in `docs/requirements/requirements.csv` and the build
follows them. Any of them can be changed.

* In: everything a mains-powered, IP-connected bridge node needs, including
  Groups, Groupcast and Scenes Management (the Device Library makes Groups
  and Scenes Management mandatory on light device types, and the Root Node
  must meet the Groupcast listener condition) and the Thermostat cluster.
* Out: controller role, OTA, ICD, TCP, BLE, Wi-Fi PAF, NFC, Thread
  commissioning, Thread and Wi-Fi network features, Time Synchronization,
  Diagnostic Logs, Joint Fabric, Fabric Sync, TLS, and the
  provisional items of Core 2.13.

## Acceptance

A requirement is met when a test names it. A segment is done when every
in-scope SHALL in it is met, every in-scope SHOULD is met or recorded in
`docs/deviations.md`, CI is green, and the CSA test cases mapped to the
segment pass against connectedhomeip v1.6.1.0 (the latest release on
17 December 2026).

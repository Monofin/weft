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
| S14 | Application clusters and device types | App 1 to 11; Device Library 2 to 16; Namespaces |
| S15 | Security requirements and certification run | Core 13 |

Weft implements the whole of Matter 1.6.1. Nothing is left out because
one installation cannot test it or does not use it: others bring their
own devices and testing. A requirement is out only when it is genuinely
impossible to meet in a node core, and the matrix then says why
(`n/a:<reason>`: spec conventions, manufacturer-only facts, deprecated
items, extraction artefacts and the like).

Work not yet done is `later:<area>` in the matrix scope column, done in
waves, each followed by a public cut:

1. App 1 to 5 and their device types (`later:AppClusters`).
2. The other application domains: `later:Media`,
   `later:Appliances`, `later:Energy`, `later:NetworkInfra`,
   `later:Cameras`.
3. The core features: `later:Controller` (S08), `later:OTA` (S12),
   `later:ICD` (S13), `later:TimeSync`, `later:DiagLogs`, `later:TCP`,
   `later:GroupcastSender`, `later:FabricSync`, `later:JointFabric`,
   `later:TLS` (S17), `later:EcosystemInfo`, `later:NetworkRecovery`,
   `later:FirmwareDigests`, `later:ARL`, `later:NTL`,
   `later:NonConcurrent`, and `later:Provisional`: provisional items are
   implemented with their intended conformance and are off unless the
   application turns them on (they are not certifiable).

Deferred (Edwin, 2026-12-18), `deferred:<area>`: still counted in the
whole-spec figure and still to be done, after the waves above. The
transports (S16: `deferred:BLE`, `deferred:WiFiPAF`, `deferred:NFC`,
`deferred:Thread`, `deferred:ThreadCommissioning`, `deferred:WiFi`), each
to sit behind a platform interface so that the core builds without the
hardware, and robot vacuums (`deferred:Robots`).

## Acceptance

A requirement is met when a test names it. A segment is done when every
in-scope SHALL in it is met, every in-scope SHOULD is met or recorded in
`docs/deviations.md`, CI is green, and the CSA test cases mapped to the
segment pass against connectedhomeip v1.6.1.0 (the latest release on
17 December 2026).

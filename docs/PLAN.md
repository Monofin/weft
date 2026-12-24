# Build plan

What Weft covers, in the segments the requirements matrix uses, and what is
still to be done.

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
| S08 | Controller: commissioner, administrator, ledger | Core 5.3 to 5.7, 6.2 to 6.4, 11.23 |
| S09 | System model and bridge | Core 2.10, 9.2 to 9.9, 9.12 to 9.14; Device Library 1, 2, 11 |
| S10 | Groups and groupcast | Core 2.11.1.2, 2.12, 4.16 to 4.18, 11.2, 11.27; App 1.3 |
| S11 | Diagnostics and utility clusters | Core 11.3 to 11.8, 11.12, 11.13, 11.16 |
| S12 | Software updates (OTA) and bulk data exchange | Core 11.20 to 11.22 |
| S13 | Intermittently connected devices | Core 4.22, 9.15, 9.16 |
| S14 | Application clusters and device types | App 1 to 11; Device Library 2 to 16; Namespaces |
| S15 | Security requirements and certification run | Core 13 |
| S16 | Transports and network commissioning, Network Recovery | Core 4.19 to 4.21, 4.23, 5.9, 11.9 |
| S17 | Joint Fabric, Fabric Synchronization, TLS | Core 11.24, 11.25, 12, 14 |
| S18 | Remaining application domains: media, appliances, energy, network infrastructure, cameras | App 6 to 11; Device Library 10, 12 to 16 |

Weft implements the whole of Matter 1.6.1. Nothing is left out because
one installation cannot test it or does not use it: others bring their
own devices and testing. A requirement is out only when it is genuinely
impossible to meet in a node core, and the matrix then says why
(`n/a:<reason>`: spec conventions, manufacturer-only facts, deprecated
items, extraction artefacts and the like).

The matrix scope column says where each requirement stands:

| Scope | Meaning |
| --- | --- |
| `in` | Implemented, and named by a test |
| `later:<area>` | Planned and not yet implemented. No row has this scope since 19 December 2026 |
| `deferred:<area>` | To be done after the rest; counted in the whole-spec figure |
| `n/a:<reason>` | Not Weft's to meet, with the reason |

Provisional items are implemented with their intended conformance and are
off unless the application turns them on (they are not certifiable).

## Still to do

The 384 deferred requirements (deferred on 18 December 2026):

* The transports (S16: `deferred:BLE`, `deferred:WiFiPAF`,
  `deferred:NFC`, `deferred:Thread`, `deferred:ThreadCommissioning`,
  `deferred:WiFi`), each to sit behind a platform interface so that the
  core builds without the hardware.
* Robot vacuums (`deferred:Robots`).

The connectedhomeip test harness was last run on 18 December
(`docs/interop.md`), before much of S08, S12, S13, S16, S17 and S18
existed.

## Acceptance

A requirement is met when a test names it. A segment is done when every
in-scope SHALL in it is met, every in-scope SHOULD is met or recorded in
`docs/deviations.md`, CI is green, and the CSA test cases mapped to the
segment pass against connectedhomeip v1.6.1.0 (the latest release on
17 December 2026).

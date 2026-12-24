# Weft

A Matter implementation in Rust, built from scratch against the Matter 1.6.1
specifications: Core, Application Clusters, Device Library and Standard
Namespaces. Each is treated as a complete, standalone work.

Weft aims at the whole of Matter 1.6.1. Its first user is a bridge for
non-Matter devices (the Zigbee bridge in `zigbee-matter-rs`).

## Status against the whole of Matter 1.6.1

Counted over every requirement of the 1.6.1 matrix (Core, Application
Clusters, Device Library, Standard Namespaces), whatever its scope, as
`cargo xtask trace` prints it:

| Date | Tested | Not yet implemented | Deferred | Not applicable (with reasons) | Total |
| --- | --- | --- | --- | --- | --- |
| 2026-12-18 | 4,666 (38.5%) | 6,991 | 0 | 473 | 12,131 |
| 2026-12-18 (Fan Control) | 4,750 (39.2%) | 6,243 | 662 | 475 | 12,131 |
| 2026-12-18 (Air Quality, Concentration) | 4,785 (39.4%) | 6,194 | 662 | 489 | 12,131 |
| 2026-12-18 (Mode Select) | 4,804 (39.6%) | 6,172 | 662 | 492 | 12,131 |
| 2026-12-18 (Boolean State Configuration, Smoke CO Alarm, Pump, Operational State, Valve, Door Lock, Closures) | 5,773 (47.6%) | 5,185 | 662 | 510 | 12,131 |
| 2026-12-18 (mode clusters, EVSE, Water Heater, metering, price, tariff, appliances, filters, vendor clusters) | 6,577 (54.2%) | 4,363 | 662 | 528 | 12,131 |
| 2026-12-18 (Device Energy Management, Energy Preference) | 6,780 (55.9%) | 4,160 | 662 | 528 | 12,131 |
| 2026-12-18 (no-optimistic-state guard, Time Synchronization, BDX, Diagnostic Logs, media, network infrastructure, OTA, ICD, cameras, TLS, TCP, Service Area, Zone Management, Ecosystem Information, Network Recovery, remaining device types) | 7,684 (63.3%) | 3,355 | 467 | 624 | 12,131 |
| 2026-12-19 (weft-controller: commissioner, attestation verification, IM client, UDC, groups, Fabric Sync, Distributed Compliance Ledger; Joint Fabric; remaining rows) | 10,305 (84.9%) | 439 | 491 | 895 | 12,131 |
| 2026-12-19 (Joint Fabric flows, controller leftovers, Network Commissioning Wi-Fi and Thread interfaces, node-started invokes) | 10,449 (86.1%) | 382 | 391 | 909 | 12,131 |
| 2026-12-19 (Provisional elements behind the off-by-default `provisional` feature: Content Control, provisional app and Core elements, groupcast adoption, MCSP; extraction rows verified) | 10,789 (88.9%) | 40 | 391 | 911 | 12,131 |
| 2026-12-19 (Network Recovery, Groupcast Sender, Network Commissioning client duties: nothing left unimplemented outside the deferred transports) | 10,835 (89.3%) | 0 | 384 | 912 | 12,131 |

Provisional elements of 1.6.1 (conformance P) are implemented behind the
`provisional` cargo feature of `weft-node` and `weft-controller`, off by
default: a default build serves only the non-provisional surface.

Not applicable includes elements deprecated in 1.6.1 (conformance D),
which Weft leaves out. Deferred requirements (the BLE, Wi-Fi PAF, NFC, Thread and Wi-Fi
transports, and robot vacuums) are still to be done, after the rest.
Weft is not done until every requirement is tested or recorded as not
applicable with its reason. The plan is in `docs/PLAN.md`.

## Getting started

[docs/integrating.md](docs/integrating.md) shows how to run the demo
bridge, describes the `weft-node` program and its files, and walks through
building a bridge of your own.

## Layout

| Path | What |
| --- | --- |
| `crates/weft-tlv` | Matter TLV (Core Appendix A, C) |
| `crates/weft-crypto` | Cryptographic primitives (Core 3) |
| `crates/weft-cert` | Certificates, chain validation, certification declarations (Core 6) |
| `crates/weft-message` | Message layer: frames, counters, exchanges, MRP, TCP framing (Core 4) |
| `crates/weft-session` | PASE, CASE and session management (Core 4) |
| `crates/weft-dnssd` | Discovery: DNS-SD over Multicast DNS (Core 4.3) |
| `crates/weft-onboarding` | QR code and manual pairing code (Core 5.1) |
| `crates/weft-im` | Interaction Model, data model, access control (Core 6.6, 7, 8, 10) |
| `crates/weft-node` | A Matter node: runtime, clusters, device types, bridge, and the `weft-node` program |
| `crates/weft-controller` | The controller side: commissioning, administration, ledger, client policy |
| `xtask` | Repository tasks: `cargo xtask trace` |
| `docs/integrating.md` | How to run Weft, build on it, and what it stores |
| `docs/PLAN.md` | Segments, scope and acceptance plan |
| `docs/requirements/` | The requirements matrix and how it was extracted |
| `docs/deviations.md` | Where Weft does not follow a requirement, and why |
| `docs/interop.md` | Checks against connectedhomeip and other controllers |
| `docs/security.md` | Weft's answer to each security practice of Core 13.6 |
| `SECURITY.md` | How to report a vulnerability |

Some comments cite "the development notes". These record how Weft reads
unclear passages of the specifications. They quote the specifications, so
they are kept out of the public repository.

## Rules

* Rust only; dependencies from crates.io only. `cargo deny check` enforces
  the policy in `deny.toml` (no OpenSSL, no git dependencies, no rs-matter,
  embassy or pinned-init; permissive licences only).
* No arbitrary timeouts. Timers exist only where the spec sets them, and
  cite the requirement.
* Every test that proves a requirement names it: `// req: CORE-A.5.2-001`.
  `cargo xtask trace` checks the IDs and reports coverage.

## Checks

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo deny check
cargo xtask trace
```

## Licence

Weft's code is licensed under either of

* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
* MIT licence ([LICENSE-MIT](LICENSE-MIT))

at your option. Unless you state otherwise, any contribution you submit
for inclusion in Weft is dual licensed as above, with no extra terms.

The Matter specifications belong to the Connectivity Standards Alliance
and are not covered by this licence. The public repository's
`docs/requirements/requirements.csv` refers to them by identifier and
section only, and carries none of their text.

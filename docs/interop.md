# Interoperability checks

Weft is checked against connectedhomeip v1.6.1.0. Its tools are built
with the chip-build:200 image and run in it, as they need its libraries:

```sh
docker run --rm --network host -v "$PWD:/chip" -w /chip \
    -u "$(id -u):$(id -g)" -e HOME=/tmp ghcr.io/project-chip/chip-build:200 \
    ./out/linux-x64-chip-tool-no-ble/chip-tool ...
```

The Weft side runs from the examples, each until its stdin closes.

| Date | Check | Weft side | chip side | Result |
| --- | --- | --- | --- | --- |
| 2026-12-18 | Commissionable discovery | `weft-dnssd` example `discovery advertise <if>` | `chip-tool discover commissionables` | Found, with hostname, all addresses, port, MRP values, VID, PID, device type, discriminator, pairing hint and CM=1 |
| 2026-12-18 | Commissionable discovery, reverse | `discovery browse <if> _L3841._sub._matterc._udp.local` | `chip-all-clusters-app --discriminator 3841` | Found and resolved, TXT parsed |
| 2026-12-18 | Discovery and PASE | `weft-session` example `pase_node <if>` | `chip-tool pairing code-paseonly 1 34970112332` | chip-tool found Weft by DNS-SD and established PASE |

Commissioning and CASE are covered by the test harness run below.

## In use with controllers (19 to 21 December 2026)

A Zigbee bridge built on Weft (`zigbee-matter-rs`) has run in a house
since 19 December, on five fabrics at once. This is use, not a test suite.

| Controller | Seen working | Weft faults found and fixed |
| --- | --- | --- |
| Apple Home | Commissioning, control, subscriptions, endpoints added and hidden at run time | A zero-length ICACValue in AddNOC was refused; endpoints added at run time were not reported to wildcard subscriptions; reports stayed on an old session after the hub opened a new one |
| Home Assistant (Matter server) | Commissioning, control, subscriptions | None seen |
| Eve radiator valves (CHIP SDK), as clients of the bridge's temperature sensors | CASE, subscriptions, following the room temperature | Non-negative signed values were sent as unsigned integers, which the valves rejected |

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

Deferred requirements (the BLE, Wi-Fi PAF, NFC, Thread and Wi-Fi
transports, and robot vacuums) are still to be done, after the rest.
Weft is not done until every requirement is tested or recorded as not
applicable with its reason. The plan is in `docs/PLAN.md`.

## Test harness run, S15 (2026-12-18)

The CSA Python test cases of connectedhomeip v1.6.1.0 (`src/python_testing`)
ran in the chip-build:200 image against `weft-node run --demo bridge` on
the LAN, each case on a factory-new node: 120 cases that apply to a
bridge with Weft's clusters. Endpoints of the demo: 0 root, 1
Aggregator, 2 extended color light, 3 dimmable light, 4 thermostat
(presets, schedules, suggestions), 5 temperature, 6 occupancy, 7 contact
with a battery. Cases that need an operator are driven by a signal, a
restart or a factory reset at each prompt, or through the demo's
`--app-pipe` as the harness's own CI does; T&C cases run with
`--terms 1:1` and in-test commissioning.

| Outcome | Cases |
| --- | --- |
| Pass | 95, including all T&C (CGEN 2.5 to 2.11), Device Basic Composition, ACE, ACL, BINFO, CADMIN, DA 1.1, IDM, OPCREDS, SC 3.x, 4.3, 7.1, GC, BRBINFO 2.1, 3.1, 3.2, OnOff, Level, Color Control, Identify, Scenes, TSTAT 2.2, 4.2, 4.3, TMP, OCC 2.x, 3.1, BOOL 2.2, PS 2.3 |
| Spec and harness disagree (Weft follows the spec) | DeviceConformance IDM-10.2, ACE 1.6, SC 5.1, G 2.2 (two runs), ACL 2.4, ACL 2.6, CGEN 2.4, SC 5.2, SC 4.1 |
| Harness limitation | TC_COLORCONTROL (endpoint fixed at 1), OCC 3.2 (pipe endpoint fixed at 1) |
| Not applicable to that run, or the product's | DefaultWarnings, DA 1.2 (test vendor), ACL 2.11 (ARL, not implemented at the time), DA 1.7 (two devices), DA 1.9, SC 3.5, BRBINFO 4.1 (start chip apps), PWRTL 2.1 (the demo has no Power Topology) |
| Harness faults | DD 1.5, DD 3.23, DD 3.24 (`ndef` missing), SC 3.6, RR 1.1 (controller pool, crash) |

The harness has not been run again since. The clusters and roles added
after 18 December (`README.md` lists them by date) rest on Weft's own
tests; the use above covers only what a house bridge needs.

Each disagreement and why it arises is in the development notes, "Interop
findings against test harness v1.6.1.0 (S15 run)". Weft defects the run
found, all fixed: no way to offer T&C, 16 paths per subscription, the
JoinGroup status for endpoint 0xFFFF, and TXT answers without the
records python-zeroconf needs.

# Security best practices (Core 13.6)

Core 13.6-002 asks implementers to say whether they comply with each best
practice of 13.6. This is Weft's answer, as a Matter implementation (a
library and a node binary). Where a practice is a product maker's,
platform's, commissioner's or the Distributed Compliance Ledger's, the
answer is "Not applicable" to Weft and the note says whose it is. A test
(`the_best_practices_are_answered`) keeps this table complete against the
requirements matrix.

| Requirement | Answer | Note |
|---|---|---|
| CORE-13.6-001 | Complies | Each practice below is answered. |
| CORE-13.6-002 | Complies | This statement. |
| CORE-13.6.1-001 | Complies | In software: elliptic curve, AES-CCM and HMAC operations come from the RustCrypto crates, which are constant time; SPAKE2+ confirmations are compared in constant time (`subtle`); key material is zeroized when dropped. Protection against physical and hardware side channels is the platform's. |
| CORE-13.6.1-002 | Not applicable | The DAC private key is provisioned and kept by the product (Weft takes it from factory data and holds it zeroized in memory); a secure element or keystore is the product's choice. |
| CORE-13.6.1-003 | Complies | The node's store, which holds the operational private keys, is a file only its owner may read or write (mode 0600, set again on every save); records are zeroized after loading. |
| CORE-13.6.1-004 | Not applicable | The keystore is the product's. `weft-controller` can act as an operational CA (`issuer`), and keeps its keys in ordinary process memory; a product that needs protected key storage has to provide it. |
| CORE-13.6.1-005 | Complies | Keys and random values come from Crypto_DRBG (3.1), seeded from the operating system's entropy source. |
| CORE-13.6.1-006 | Complies | Nonces are built from the session's message counter, which never repeats for a session key: the key expires when the counter would wrap (4.6.2). |
| CORE-13.6.2-001 | Not applicable | The manufacturer's (DAC issuance). |
| CORE-13.6.2-002 | Not applicable | The product's (how the Onboarding Payload is printed or shown). |
| CORE-13.6.2-003 | Complies | The node opens its initial window at power on (a power cycle) and on the application's user action only, and closes it when the announcement duration ends. |
| CORE-13.6.2-004 | Not applicable | The product's physical design. |
| CORE-13.6.2-005 | Complies | `weft-controller` offers a node only a valid root certificate that is among those the Administrator trusts (`fabric_admin::root_to_add`). Which roots to trust is the Administrator's choice. |
| CORE-13.6.2-006 | Not applicable | The product's: Weft offers the Basic Commissioning Method; whether a product's passcode is secured enough for it is the maker's call. |
| CORE-13.6.2-007 | Complies | `weft-controller` reviews a grant (`fabric_admin::review_grant`) and asks for the user's confirmation when it gives Operate or more on a safety-critical device, or to a whole bridge. Showing the question is the application's. |
| CORE-13.6.2-008 | Not applicable | Weft has no NFC transport yet (deferred, `docs/PLAN.md`). |
| CORE-13.6.2-009 | Not applicable | Weft has no NFC transport yet (deferred, `docs/PLAN.md`). |
| CORE-13.6.2-010 | Not applicable | The product's: where a lock or barrier carries its QR code and power source. Weft implements the clusters, not the housing. |
| CORE-13.6.2-011 | Not applicable | The product's documentation. |
| CORE-13.6.3-001 | Complies | The policy is `SECURITY.md`: reports go through GitHub's private vulnerability reporting. |
| CORE-13.6.3-002 | Not applicable | The platform's (verified boot). |
| CORE-13.6.3-003 | Not applicable | The commissioner's platform. |
| CORE-13.6.3-004 | Not applicable | The product's. Weft's OTA Requestor checks an image's header, digest and applicability, then asks the platform for any further check, such as a signature, before it applies the image (`OtaPlatform`). Verifying the signature is the platform's. |
| CORE-13.6.3-005 | Not applicable | The product's code signing. |
| CORE-13.6.4-001 | Not applicable | The product's manufacturing. |
| CORE-13.6.5-001 | Not applicable | The platform's (secure boot recovery). |
| CORE-13.6.6-001 | Complies | Multicast DNS answers are rate limited (RFC 6762, 6). A battery powered product that needs to limit other traffic does so itself. |
| CORE-13.6.8-001 | Not applicable | The manufacturer's product security programme. |
| CORE-13.6.9-001 | Complies | `weft-controller` asks for the user's confirmation before a bridge is granted Operate or more (`fabric_admin::review_grant`), since every device behind it gains the privilege. |
| CORE-13.6.10-001 | Not applicable | The Distributed Compliance Ledger's and vendors'. |
| CORE-13.6.10-002 | Not applicable | The Distributed Compliance Ledger's. |
| CORE-13.6.10-003 | Not applicable | Vendors' DCL operations. |
| CORE-13.6.10-004 | Not applicable | Vendors' DCL keys. |
| CORE-13.6.10-005 | Not applicable | The DCL implementation's. |
| CORE-13.6.11-001 | Not applicable | The thing's own (behind a bridge, the bridged device's). |
| CORE-13.6.11-002 | Not applicable | The thing's own. |
| CORE-13.6.11-003 | Complies | Settings are checked against their constraints and the cluster's limits before they apply (for example the Thermostat's setpoint limits and Level Control's MinLevel and MaxLevel). |
| CORE-13.6.11-004 | Not applicable | The specification's example. A water heater's maximum temperature is the product's factory setting. |
| CORE-13.6.11-005 | Not applicable | The energy manager's. Weft implements the energy clusters, but makes no energy management decisions of its own. |
| CORE-13.6.11-006 | Not applicable | The energy manager's, as above. |

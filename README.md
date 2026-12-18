# Weft

A Matter implementation in Rust, built from scratch against the Matter 1.6.1
specifications: Core, Application Clusters, Device Library and Standard
Namespaces. Each is treated as a complete, standalone work.

Weft's first target is a mains-powered, IP-connected bridge for non-Matter
devices (the Zigbee bridge in `zigbee-matter-rs`).

## Layout

| Path | What |
| --- | --- |
| `crates/weft-tlv` | Matter TLV (Core Appendix A, C) |
| `xtask` | Repository tasks: `cargo xtask trace` |
| `docs/PLAN.md` | Segments, scope and acceptance plan |
| `docs/requirements/` | The requirements matrix and how it was extracted |
| `docs/deviations.md` | Any SHOULD that Weft does not follow, and why |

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

The quoted requirement text in `docs/requirements/requirements.csv` comes
from the Matter specifications. It belongs to the Connectivity Standards
Alliance and is not covered by this licence. It will be cut down to IDs
before the repository goes public.

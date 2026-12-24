# Requirements matrix

`requirements.csv` lists every normative requirement of the four Matter
1.6.1 documents (Core, Application Clusters, Device Library, Standard
Namespaces) by identifier: each sentence with SHALL, SHALL NOT, SHOULD or
SHOULD NOT, or "is recommended", and each row of the Device Library's
requirement tables. It carries no specification text: read each
requirement in the specification at the section given.

## Columns

| Column | Meaning |
| --- | --- |
| req_id | `<DOC>-<section>-<n>`; DOC is CORE, APP, DEV or NS. Table rows use `T<n>`. |
| doc, section, chapter | Where it sits in the specification |
| level | SHALL, SHOULD, or CONFORMANCE |
| role | node, controller or both |
| segment | The build segment that owns it (see `docs/PLAN.md`) |
| scope | `in`: implemented and tested; `later:<area>`: planned (no row at present); `deferred:<area>`: to be done after the rest; `n/a:<reason>`: not Weft's to meet (reasons below) |
| verification | The planned method |
| status, verified_by | Reserved, and the same on every row (`open`, empty): they do not show progress. `cargo xtask trace` derives coverage from `// req:` markers in tests |

## Reasons a row is not applicable

| Reason | Meaning |
| --- | --- |
| `manufacturer` | The product maker's, not a node core's |
| `spec-convention`, `spec`, `notation`, `front-matter`, `meta`, `sample` | About the specification itself, its notation or its examples |
| `extraction` | Not a requirement: an artefact of extracting the tables |
| `deprecated` | Deprecated in 1.6.1, so left out |
| `none-applied` | Has nothing in Weft to bind: a choice Weft does not make, or another party, such as the operators of the Distributed Compliance Ledger |
| `infrastructure`, `vendor-service` | Network infrastructure or a vendor's online service |
| `no-sleep` | About a sleep state that Weft's node does not have |
| `no-node-in-command-path` | A command path carries no Node field, so the rule has nothing to apply to |

The matrix was extracted from the specifications and checked against them
so that every key word occurrence has a row; the extraction tooling is not
part of this repository.

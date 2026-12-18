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
| scope | `in`; `out:<area>`; `later:<area>`; `n/a:<why>` |
| verification | The planned method |
| status, verified_by | Reserved; `cargo xtask trace` derives coverage from `// req:` markers in tests |

The matrix was extracted from the specifications and checked against them
so that every key word occurrence has a row; the extraction tooling is not
part of this repository.

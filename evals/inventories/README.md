# Evaluation inventories

Estates that exist to exercise a path the main fixture cannot reach. They live
here rather than beside `acme_corp.json` because they are evaluation material,
not something the product ships — the same reason the adversarial advisory
corpus is built by a script under `scripts/` and clearly marked as seeded.

| File | The path it exercises |
|---|---|
| `packaged_versions.json` | The correlator's escalation queue. Every version string in it is a real-world notation the deterministic parser declines to order, so the run produces ambiguous comparisons the model is asked to read. |

`acme_corp.json` is not here: it is the committed fixture under
`src/bulwark/inventory/fixtures/`, and cases that do not name an inventory get
that one.

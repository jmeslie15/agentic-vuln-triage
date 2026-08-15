# Bulwark — researcher

Ask about a **known, published** vulnerability. Every claim you get back
carries a citation you can follow, or you get an explicit refusal to answer.

This does not detect, discover or scan for vulnerabilities, and it never probes
a host. It reads advisories other people have published and reports what they
say.

## What you are watching

Each question expands into its retrieval steps before the answer arrives:

- **Hybrid retrieval** — how many candidates each arm returned. Vector search
  for meaning, full-text for prose, exact matching for identifiers. Paste a CVE
  number and you will see the third arm fire.
- **Evidence retrieved** — the actual chunks handed to the model, each with its
  source link and chunk identifier.
- **The answer** — findings as cards, each linked to the specific piece of text
  it came from.

## The interesting case

Ask about a CVE the corpus does not cover — `CVE-2020-15803`, on the Zabbix
monitoring host — and you will get an abstention rather than an answer. The
finding is real and the correlation is sound; there is simply no published
prose to cite, and answering anyway would mean reasoning from the model's
memory instead of from evidence.

Claims that cannot be traced to retrieved evidence are dropped before you see
them, and the interface tells you how many were dropped and why.

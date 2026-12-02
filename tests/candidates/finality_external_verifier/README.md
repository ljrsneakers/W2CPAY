# Finality external verifier candidate tests

This runner tests only the isolated, offline Stage 1 verifier candidate. It
does not access PostgreSQL, Redis, the network, a TRON provider, or any payment
state, and it does not close H1.

Run from the repository root:

```powershell
pwsh -NoProfile -File tests/candidates/finality_external_verifier/run.ps1
```

The runner requires the pinned Go 1.26.5 image to be present locally. It uses
`--pull=never`, `--network none`, a read-only repository mount, no Linux
capabilities, an executable ephemeral `/tmp` only for Go build/test artifacts,
the repository Docker lifecycle labels, exact-label cleanup, and a zero-residue
assertion. It never creates a PostgreSQL fixture and does not leave a reusable
test container.

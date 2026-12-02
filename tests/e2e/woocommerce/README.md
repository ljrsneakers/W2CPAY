# Isolated WooCommerce E2E Fixture

This fixture runs a pinned WordPress/WooCommerce/MariaDB installation in a
unique Docker Compose project for every run. It mounts the local plugin
read-only, creates a virtual product and a pending test order, and configures an
unresolvable `https://gateway.invalid` endpoint. It never connects to TRON and
never marks the order paid or fulfilled.

Requirements: PowerShell 7 (`pwsh`), Docker Compose, and outbound access during
the first run so WP-CLI can download the pinned WooCommerce release. The
Compose file is runner-owned; do not invoke it directly because the runner
provides the unique project name and required ownership labels.

From the repository root on Windows:

```powershell
pwsh -NoProfile -File ./tests/e2e/woocommerce/run.ps1
```

The runner selects an ephemeral loopback port for every run. Override it only
when a controlled local environment requires a specific free port:

```powershell
$env:W2CPAY_WC_E2E_PORT='18081'
$env:W2CPAY_WC_VERSION='10.0.4'
pwsh -NoProfile -File ./tests/e2e/woocommerce/run.ps1
```

The fixture is removed after every successful or failed run by the repository's
exact-label lifecycle. Before deletion it inspects every resource and verifies
both `w2cpay.test=true` and the exact `w2cpay.test.run=<run-id>` label; it then
removes containers, networks, and volumes and asserts zero residue. On failure,
Compose logs and a failure summary are written below
`test-results/woocommerce-e2e/<run-id>/`. Every resource also carries a creation
timestamp so the stale-test-resource sweeper can recover a run after an
abruptly terminated PowerShell process.

The suite exercises the real REST route and verifies canonical timestamp/Secret
Version parsing, exact local `order_id` binding, Delivery versus Event replay,
paid-only ACK behavior, stale-version non-interference, independent higher-risk
fences, terminal WooCommerce state protection, and full rollback when Projection,
Command, or ACK persistence fails.
It separately proves that a lower stale paid Delivery does not block current
work, while a same-version Event fork and a higher invalid paid Delivery block
only unclaimed READY/PENDING commands and preserve claimed/terminal work.

To preserve one isolated run for debugging, explicitly opt in before starting
it:

```powershell
$env:W2CPAY_KEEP_E2E='1'
pwsh -NoProfile -File ./tests/e2e/woocommerce/run.ps1
```

The script prints the unique run ID, Compose project name, inspection command,
and an exact label-owned cleanup command that does not depend on retained
environment variables. Unset `W2CPAY_KEEP_E2E` afterward. Preserved runs are
never reused by later tests. The stale sweeper skips them while any container
is still running; once stopped, they become eligible after 24 hours. Prefer the
printed exact RunId cleanup command as soon as debugging is complete.

Stale cleanup is never implicit. A CI maintenance run or operator may opt in to
removing only timestamped W2CPay test runs older than 24 hours:

```powershell
$env:W2CPAY_CLEAN_STALE_TEST_RESOURCES='1'
pwsh -NoProfile -File ./tests/e2e/woocommerce/run.ps1
```

# W2CPAY workspace rules

## Docker-backed tests

- Do not start a long-running test container with an ad-hoc `docker run -d`.
  PowerShell tests must use `tests/docker/W2CPayDockerTestLifecycle.psd1`;
  Bash tests must source `tests/docker/w2cpay-docker-test-lifecycle.sh`, or use
  an existing runner that implements the same ownership and cleanup contract.
- Create one PostgreSQL fixture per test suite and reset databases between test
  cases. Use separate containers only for migration, restore, replication, or
  failure-isolation scenarios that require separate clusters.
- Every test-created container, network, volume, and image must carry
  `w2cpay.test=true`, `w2cpay.test.run=<random-32hex-run-id>`, and
  `w2cpay.test.created-at=<Unix timestamp>`.
- Use a random resource suffix for every run. Never add a new fixed-name,
  long-lived database fixture as a test dependency.
- PostgreSQL must use an explicit test-owned data volume. Cleanup must remove
  containers with `docker rm -f -v`, then remove owned networks, volumes, and
  test-only images in a `finally` block or `trap ... EXIT`.
- Cleanup must select by the exact run label, verify both ownership labels with
  `docker inspect`, retry bounded Docker Desktop exit-event delays, and fail if
  any resource owned by the run remains.
- Capture bounded diagnostic logs before cleanup when a test fails. Keeping
  resources for debugging must be an explicit opt-in and must print the exact
  run ID and cleanup command.
- Never use `docker system prune`, broad name-prefix deletion, or deletion of
  resources without verified W2CPAY test ownership.

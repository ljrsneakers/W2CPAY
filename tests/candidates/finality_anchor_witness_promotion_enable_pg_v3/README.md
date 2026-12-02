# Witness promotion-bound enable PG V3 candidate

This isolated add-on removes the restore controller's direct enable capability.
The only runtime enable entry point reloads, locks, and exactly joins the current
RECONCILED restore root, immutable signed-promotion journal and historical key,
current HA fence, and protected principal authorization generation before it
atomically activates the enumerated runtime bindings.
The enable runtime and resolver now revalidate their own role attributes,
direct relation authority, function allowlist, bidirectional membership, TEMP
privilege, and the shared restore owner on every call.

It must be installed after the restore-reenable V2 and promotion PG V3
candidates. It is not a production migration.

Production remains stopped until the witness-enforced epoch protocol, old
primary/application/HSM fencing, synchronous replicated durability, protected
key rotation/provisioning, restore high-water reconciliation, and production
workflow authority are independently closed.

The isolated pure-Go package
`internal/finalityanchorwitnessstartupgatev3` now freezes the missing process
startup boundary. It requires an external monotonic-incarnation authority to
return a lease that keeps the old-primary/application/signer fence held for the
entire mutation-runtime lifetime. It independently requires the current primary
to resolve the same signed promotion evidence as `EXACT_ENABLED` before runtime
assembly can run. Failures before runtime assembly release the lease. A partial
runtime whose shutdown is not proven instead returns a retry handle and retains
the lease. Successful shutdown must stop the runtime and all signer holders
before it releases the external fence; concurrent Close calls cannot observe a
false success or release it early. Database state alone cannot implement the
external authority interface.
The startup contract also freezes `OpenV3` and `Close` to zero retry loops and
zero goroutines, one external-fence acquisition, one evidence read, one current
primary resolution, one runtime assembly, and exactly one cleanup call site for
both the pre-assembly lease and a partially assembled runtime handle.
The same repository-level gate now fixes the complete exported API and exact
signatures of promotion core/PG, promotion-enable core/PG, and startup gate in
one matrix. It rejects new aliases, constructors, public authority fields,
interface methods, signer/lease accessors, alternate enable/resolve paths, or a
runtime handle that could release the external fence before shutdown.
The package is deliberately not wired into `cmd/api` and does not open an HSM
or construct a Dispatcher.

The candidate runner includes this package in its race and atomic-coverage
gate and emits `H1_RESTORE_STARTUP_GATE_CANDIDATE_OK|1`. The production marker
remains `H1_RESTORE_REENABLE_PROTOCOL=ABSENT` until a protected external
incarnation provider, signer fence, shutdown/promotion sequencing, and actual
runtime assembly implement that contract.

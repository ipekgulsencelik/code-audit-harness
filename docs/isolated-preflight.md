# Phase 3.4C.1 — non-consuming isolated preparation observation

The library-only `assess_isolated_preflight(inputs, inspector=...,
trusted_disposable_worker=True)` operation combines existing registered approval,
bundle materialization and read-only Docker prerequisite checks. It is an
explicit opt-in diagnostic dry run, not an execution gate or a runtime
readiness attestation.

The caller supplies `PreflightInputs` containing the manifest bytes, a
separately trusted current approval registry and UTC evaluation time, the
exact candidate request, and immutable target and suite bundles. The inspector
and worker trust assertion also come from trusted deployment code outside the
target. No project configuration, command, path, target-provided inspector,
or arbitrary executable is accepted. The operation never selects a Docker
transport automatically. Use the existing read-only `LocalDockerInspector`
only on an independently trusted disposable Linux worker; tests use fakes
and mocked local read-only commands, not actual Docker.

The operation, in order:

1. Requires an explicit Boolean trusted-worker assertion.
2. Repeats the active registry pin check, exact approved request match, and
   immutable target/suite byte and case-ID verification. Reject before staging
   or asking the inspector if the approval does not match.
3. Creates and verifies an owner-private temporary staging directory via the
   existing materialization adapter.
4. Asks only for daemon prerequisites and the exact approved-image identity.
   Requires the exact non-executing prerequisite report; no container is
   created, mounted, started, pulled, or executed.
5. Rechecks the staged metadata, names, and byte digests after inspection.
6. Exits the staging context and confirms the known staging root is absent.
   No successful observation is returned before cleanup has completed.

Only `preflight-reported` carries an observation with the typed request,
exact manifest digest and local image ID. It reports the checks made, not
permission to run. All other statuses carry no observation; error details
and source paths are not exposed. `worker-untrusted`, `approval-unmatched`,
`staging-unverified`, `prerequisites-unavailable` and `cleanup-unverified`
distinguish the failed stages. If staging fails before exposing its root,
absence cannot be established and the result is `cleanup-unverified`.
An uncertain cleanup requires operator
investigation and discarding the disposable worker if necessary.

The result never grants execution authorization, records actual execution,
marks runtime verification, consumes an approval, or passes a quality gate.
Repeated dry runs do not perform replay claims. A future execution handoff
must independently recheck current registry/time, exact request/bundle/image
identity, effective stopped-container configuration and runtime controls,
then atomically claim the approval at the actual execution boundary.
The preparation result is deliberately not a durable authorization token or
a retained mount path. No target test is imported or executed, no CLI or new
dependency is added.

Limitations: the registry snapshot, clock, daemon/inspector and disposable
host are trusted deployment assertions. Docker-reported prerequisites are
not proof of effective isolation. Staging and absence checks assume no
concurrent hostile same-UID writers, mount actors, or hostile host; absence
of the known root is not proof that no hostile actor copied or moved it.
No actual runtime or live daemon integration has been exercised for this
composition in the local regression suite.

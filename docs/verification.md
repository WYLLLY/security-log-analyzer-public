# Verification

This publication includes the implementation, tests, synthetic fixtures, and CI
workflow. Original workstation transcripts and private review links are omitted.

The maintained suite covers SSH record normalization and UTC interpretation,
deterministic cross-file ordering, correlation-window behavior, explicit resource
limits, and atomic/deterministic report output. All bundled log fixtures are
synthetic. The tool does not send network traffic, take containment actions, or
assert that an alert proves compromise.

Run the suite and static checks using the commands in the [README](../README.md).
The [CI workflow](../.github/workflows/ci.yml) installs the package, checks its
runtime imports and CLI version, then runs tests, lint, formatting, and typing.
The optional benchmark is a benign, bounded-state workload and not a throughput
or detection guarantee.

# JoData guardrails

- This repository contains portable code and synthetic tests only.
- No personal file paths, device identifiers, credentials, data catalogs, backup archives or production journals in Git.
- CI is read-only with respect to user data. No self-hosted production runner, real disk operations, grants or deployment from this workflow.
- Planning and proof are not deletion authority. Retain the local approval, media identity, content verification, dependency and durability checks.
- Every release must match its exact checked commit. Do not equate green tests for extracted modules with acceptance of the full installed application.
- Integrate with the existing JoData scheduler and catalog; avoid duplicate infrastructure.

- Application CI runs ci/run_runtime_tests.py in a synthetic site. Keep host acceptance reports and configuration outside Git; never count synthetic tests as hardware or live deletion approval.
- Keep runtime source synchronized with the exact installed release manifest. No live execution of legacy hardware helpers from CI.

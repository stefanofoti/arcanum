# Arcanum: next steps

**Updated 18 November 2026.** Status in section 0, then open work only. Remove an item in the commit that closes it, and record its evidence in `../prototype/FINDINGS.md` or `phase0-verification.md`. Completed work is in the git history.

Arcanum is built and verified here, then handed over to the consuming project (design decision 51, milestone MH). Section 1 is the work toward the handover; section 4 is what waits for the consuming project.

## 0. Status

Phase 0 is complete (M0 go). Of the *here* part of Phase 1 (design section 9.2), all six work packages are done; Phase 2 here is built (WP 2.1–2.11, 2.16–2.18 here); what remains is reviews and owner decisions.

| WP | State | Where |
| --- | --- | --- |
| 1.2 Realm template, onboarding | Done | `../ops/realm/` (`test.sh`); evidence in `../prototype/FINDINGS.md` |
| 1.4 oauth2-proxy and Caddy templates | Done | `../ops/proxy/` (`test.sh`); the prototype renders application 1 from them |
| 1.5 JWT middleware, npm and Rust | Done | `../modules/jwt/` (`test.sh`, 52-case contract) |
| 1.10 Sessions and offboarding | Done; T5 repeated on the mock in CI | `../ops/offboard.sh`, `../prototype/scripts/t-offboard.sh`, `t-disable.sh` |
| 1.11 Keycloak backup, restore drill, monitoring, upgrade | Done; WAL archiving and Prometheus are production setup | `../ops/keycloak/` (`README.md`, `t-kc-ops.sh`); evidence in `../prototype/FINDINGS.md` |
| 1.12 CI for T1–T6 | Done: green on GitHub (run 4, 16 November 2026), T5 included | `../ci/run.sh`, `../.github/workflows/ci.yml`; evidence in `../prototype/FINDINGS.md` |
| Phase 2 here (2.1–2.11, 2.16–2.18) | WP 2.1–2.11 done; 2.17 drills done, runbooks to review; 2.18 here done (CI for T1–T19, load test); 2.16 shown on the prototype (`t-ops.sh`). Evidence in `../prototype/FINDINGS.md` | section 1 |
| Integration guide | Written, version 1 (`integration-guide.md`); to review with the consuming team | section 1 |

The prototype runs against the provider mock by default; `PROTO_PROVIDER=google` runs it against real Google clients (see `../prototype/README.md`). Scripts that need the provider mock (`t-disable.sh`, `e2e-arcanum.sh`, the Drive connection parts) need `PROTO_PROVIDER=mock` and `docker compose down -v` first. Playwright scripts need `NODE_PATH` to point at a `node_modules` with Playwright; Go and Rust run in Docker images (`golang:1.26`, `rust:1`).

Checks that run without the stack: `../modules/jwt/test.sh`, `../ops/proxy/test.sh`. With the prototype up: `../ops/realm/test.sh`, `../prototype/scripts/t-offboard.sh`, `t-kc-ops.sh` (6 minutes, restores the live Keycloak from its own backup), `t-perimeter.sh`, `t-browser.sh`, `t-session.sh`, `check.sh`.

## 1. Work toward the handover (MH)

M0 is a go (16 November 2026, `phase0-verification.md`). Design section 9.2 lists the *here* part of each work package; they can start now, Track A and Track B in parallel.

- **Phase 1.** Done here, except the Keycloak half of V8 (section 2). The rest of Phase 1 is integration work (design section 9.2).
- **Phase 2.** The service and its API contract are done: WP 2.1–2.11, with `api/openapi.yaml` checked in CI against every call of the acceptance tests (`ci/run.sh api`). No client library: backends write their own calls (base URL on the instance's internal network and the service token, no mutual TLS). WP 2.15 (Google client for connections) and WP 2.16–2.18 remain.
- **Operations and CI.** WP 2.16 here: shown on the prototype, where `t-ops.sh` brings `customer-acme` up with `../ops/onboard.sh` alone beside the running `shared-instance` (the provider console is the mock's); on real hosts it is integration work. WP 2.17: the runbooks reviewed by the operations lead (`../ops/README.md`, E1–E8; rotation drill and key-compromise runbook done 18 November 2026), dashboards on the metrics of WP 2.10. WP 2.18 here is done: the load test runs in process at the OP4 defaults (`ci/run.sh load`, run by hand: not in the GitHub workflow, for its cost), with the peak an assumption until OP4 gives it. T1–T19 run in CI: T7–T18 in process (`api` job), T1–T6, T13, T18 and T19 on the stack (`stack` job), the per-instance ops cycle nightly (`slow`).
- **Native apps (decision 54).** Review of the first consumer's Android sign-in done 18 November 2026: design section 5.8, guide section 3.4, realm template (`native` in the values), `t-native-grant.sh` (T20, mock). The `google` provider type with a real Android ID token, T21 and T22 are integration work.
- **Allowlist (decision 55).** Done 18 November 2026 for the first consumer: `allowlist` in the realm values (`../ops/realm/`), design 5.8 and R36, guide section 3.5, `t-allowlist.sh` (T23, mock). T24, the role check of a native backend, is integration work.
- **nginx as the edge.** Templates (`../ops/proxy`, `EDGE=nginx`), onboarding and decommissioning with nginx, and `t-nginx.sh` done 18 November 2026 for the first consumer; edge checks in the CI `stack` job, the ops cycle in `slow`.
- **Integration guide.** Written (`integration-guide.md`, 18 November 2026), with decision 53 (OP7) in its section 10. To review with the consuming team; fixes go back to it.

## 2. Open from Phase 0

| # | Step | Who | Gate |
| --- | --- | --- | --- |
| 1.7 | V8, Keycloak half (WP 0.8a): register a Microsoft test app in Keycloak and record which identifier it stores as federated id (pairwise `sub` or `oid`). The comparison with the backends' identifiers and the migration path are integration work (section 4) | Developer | Before WP 1.7 |

## 3. Decisions for the owners

Recommended resolutions are in design section 8.2.

| Item | Gate |
| --- | --- |
| Assign the owner roles of design section 8.2 to people | Now |
| OP4: rate-limit values. WP 2.10 implements the design's values as defaults (`rate_limits`, overridable per caller): confirm them, or give others. Also give the expected peak of token requests per caller: the load test of WP 2.18 (`ci/run.sh load`) assumes 10 per second and runs at 5 times that, the most the default limit of 50 allows; it passes (`../prototype/FINDINGS.md`). Decide also whether a refresh storm may queue requests for about 20 s (1000 connections expiring at once with a provider answering in 1 s, at 32 concurrent calls), or `provider_concurrency` goes up | Before rollout (WP 2.18 integration part) |
| OP2: recovery objectives, now used by the Keycloak scripts (RTO 2 h, backup age 26 h). Confirm them; decide the WAL archiving method on the Keycloak Postgres (RPO 5 min) and whether each instance's Postgres backup meets them for Arcanum | Before the runbook of WP 2.17 is final; WAL method before M1 |
| OP3: rotation of the other secrets | MH |
| OP6: consent started from MCP or CLI | WP 3.4 |
| OP1: tenant membership | WP 4.3 |
| JWT middleware in Python: the first consumer's backend is Python (FastAPI), and `../modules/jwt` has only npm and Rust (decision 34). Either it is built here against `contract/cases.json`, or the consumer writes it and runs the same cases | Before WP 1.5 in the first consumer |

## 4. After the handover: integration with the consuming project

Tracked here so that nothing is lost; done with the consuming team (design section 9.2, *integration*).

| Item | Gate |
| --- | --- |
| Google Cloud project dedicated to the consuming project, with OP5 (c): public privacy policy and home page for brand verification. The test clients stay in a separate test project | Start of integration, because brand verification takes weeks |
| WP 2.15 production side: one Arcanum client per application and per instance (`../ops/providers.md`, D2), V15 (D3) before the second instance | Before the first production connection |
| Callback host naming `arcanum.<instance host>` and one DNS record per instance (`../ops/providers.md`, D1) | Before WP 2.16 on a real instance |
| Custody tool for the master keys and the two people who can read it (`../ops/key-custody.md`) | Before WP 2.16 on a real instance |
| V8 comparison with the backends' stored identifiers; migration path (WP 1.7) | Before user migration |
| OP5 (a), (d): audit pseudonymisation, records of processing; the data processing agreement lists Arcanum among the instance's components | M2 |

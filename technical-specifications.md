# CAFE — Technical Specifications

1. [CAFE — Technical Specifications](#cafe--technical-specifications)
   1. [Introduction](#introduction)
      1. [Technical scope](#technical-scope)
      2. [Repositories](#repositories)
   2. [Architecture](#architecture)
      1. [Logical view](#logical-view)
      2. [CPM ↔ Discovery coupling](#cpm--discovery-coupling)
      3. [On-chain indexer gateway](#on-chain-indexer-gateway)
   3. [Public HTTP API](#public-http-api)
   4. [Discovery service](#discovery-service)
      1. [Components](#components)
      2. [Scan persistence model (target)](#scan-persistence-model-target)
      3. [Redis](#redis)
      4. [Error codes (representative)](#error-codes-representative)
      5. [OpenAPI and contracts](#openapi-and-contracts)
   5. [CPM service](#cpm-service)
      1. [Layout](#layout)
      2. [Guard implementation notes](#guard-implementation-notes)
      3. [Assessment pipeline](#assessment-pipeline)
      4. [Deploy version endpoint (CPM-OPS-3)](#deploy-version-endpoint-cpm-ops-3)
      5. [Explore no-deployable-candidate observability (IMM-OPS-1…2)](#explore-no-deployable-candidate-observability-imm-ops-12)
         1. [Hook (IMM-OPS-1)](#hook-imm-ops-1)
         2. [Prometheus counter](#prometheus-counter)
         3. [Structured log (`cpm.explore.no_deployable_candidate`)](#structured-log-cpmexploreno_deployable_candidate)
         4. [Deploy / Grafana (IMM-OPS-2)](#deploy--grafana-imm-ops-2)
   6. [Frontend](#frontend)
      1. [CPM graph workspace (CPM-UI-1…8 / US1–US21)](#cpm-graph-workspace-cpm-ui-18--us1us21)
      2. [Platform Status versions (CPM-UI-7A)](#platform-status-versions-cpm-ui-7a)
      3. [Explore rejection UX (REQ8 / FE-IMM-13)](#explore-rejection-ux-req8--fe-imm-13)
   7. [Infrastructure and deployment](#infrastructure-and-deployment)
   8. [Data storage](#data-storage)
      1. [PostgreSQL (Discovery)](#postgresql-discovery)
      2. [CPM persistence](#cpm-persistence)
   9. [Messaging and scan pipeline](#messaging-and-scan-pipeline)
   10. [Testing and quality assurance](#testing-and-quality-assurance)
       1. [Layers](#layers)
       2. [Product acceptance traceability](#product-acceptance-traceability)
   11. [External tools](#external-tools)
   12. [Glossary](#glossary)
   13. [References](#references)

---

## Introduction

This document describes **how CAFE is built and operated**: services, APIs, persistence, deployment, and verification. Product behavior and governance rules are in [functional-specifications.md](./functional-specifications.md).

### Technical scope

| Area | Technology / pattern |
| --- | --- |
| Discovery API | Go (Fiber), OpenAPI v1, PostgreSQL, Redis cache, NATS events |
| CPM API | Go, durable CP via HTTP → cafe-persistence → **Postgres only** (P0; no Redis CP cache) |
| Scanners | Separate worker images (wallet EVM, TLS) |
| On-chain indexer | `cafe-indexer-gateway`: sole Moralis or Etherscan caller, NATS page subject |
| Frontend | Web SPA (React) |
| Edge | Routing of `/api/discovery/v1`, `/api/cpm/v1` |
| Contracts | Shared wire types in `cafe-contracts` |

Non-goals for this document: line-by-line OpenAPI field lists (see per-repo `openapi/` and developer guide).

### Repositories

| Repository | Role |
| --- | --- |
| `cafe-discovery` | Discovery API and OpenAPI |
| `cafe-persistence` | Scan and policy persistence |
| `cafe-crypto-policy-mgt` | CPM API, policy domain, immutability guards |
| `cafe-frontend` | User interface |
| `cafe-deploy` | Compose, Ansible, smoke scripts, runbooks |
| `cafe-documentation` | Product and integration docs (this directory) |
| `cafe-crypto-backend` | PQC cryptographic tooling |
| `cafe-scanner-wallet` | Address scanner (image `oleglod/cafe-scanner-onchain`). `wallet` is the inherited name of the scan kind, the subjects, the routes, and the repository. |
| `cafe-scanner-tls` | TLS scanner. It still publishes presence with local `ScannerPresenceMessage`. |
| `cafe-scanner-enrichment` | Enrichment service. One image (`oleglod/cafe-scanner-enrichment`), one deployment per family; `ENRICHMENT_FAMILIES` chooses the family. The `history` family is available. |
| `cafe-indexer-gateway` | Only caller of Moralis and Etherscan. Image `oleglod/cafe-indexer-gateway`. Readiness is `GET /health`. |
| `cafe-edge` | PQC-capable reverse proxy images |
| `cafe-contracts` | Shared observation and event schemas |

---

## Architecture

### Logical view

```text
                         ┌──────────────────────────┐
                         │ Edge (routing)           │
                         │ /api/discovery/v1/*      │
                         │ /api/cpm/v1/*            │
                         └────────────┬─────────────┘
                                      │
              ┌───────────────────────┼────────────────────────┐
              ▼                       ▼                        ▼
     ┌─────────────────┐   ┌────────────────────┐   ┌────────────────────┐
     │ cafe-discovery  │   │ cafe-crypto-policy │   │ cafe-indexer-      │
     │ cmd/server      │   │ -mgt               │   │ gateway            │
     └────────┬────────┘   └─────────┬──────────┘   └─────────┬──────────┘
              │                      │                        │
              ▼                      ▼                        ▼
     ┌─────────────────┐   ┌────────────────────┐   ┌────────────────────┐
     │ NATS            │   │ cafe-persistence   │   │ Moralis / Etherscan│
     └────────┬────────┘   │ cmd/persistence    │   └────────────────────┘
              │            └─────────┬──────────┘
              ├──────────────────────┤
              ▼                      ▼
     ┌─────────────────┐   ┌────────────────────┐
     │ cafe-scanner-   │   │ Postgres           │
     │ wallet          │   └────────────────────┘
     │ cafe-scanner-tls│
     └─────────────────┘
```

Discovery publishes scan work and enrichment requests on NATS. `cafe-scanner-wallet` and `cafe-scanner-tls` perform the scans; `cafe-scanner-enrichment` performs the history enrichment. `cafe-persistence` writes scan and policy state to Postgres. `cafe-indexer-gateway` is the only caller of Moralis or Etherscan.

### CPM ↔ Discovery coupling

- **Synchronous:** CPM HTTP handlers call Discovery v1 wallet scan list/detail.
- **Guards:** `internal/app/auth.go` — W2 (`latest=true` completed, owner-scoped), TLS rejection. Legacy W7-only narratives superseded for CPM engagement (ADR_20260824 / RD-P6).
- **Async:** `POST …/policies/assessment/request` loads wallet detail server-side; rejects TLS.

See [docs/architecture/cpm-v1-flow.md](./docs/architecture/cpm-v1-flow.md) and [cafe-crypto-policy-mgt `docs/CP_PERSIST.md`](https://github.com/create2-labs/cafe-crypto-policy-mgt/blob/main/docs/CP_PERSIST.md).

### On-chain indexer gateway

`cafe-indexer-gateway` is the only process that calls Moralis or Etherscan. The history enrichment service is the requester of the page subject; the wallet scanner does not read history. The gateway selects one provider at startup: `etherscan`, `moralis`, or `none`. It does not fail over or mix providers. It does not publish scanner presence. Readiness is `GET /health`: `UP` only when NATS is ready for the current connection generation. The selected name is the startup log and a single `indexer_gateway_provider_info` series set to 1. It is not a field of `/health`, of presence, of the page contract, or of a screen. The TLS scanner still publishes presence with its local `ScannerPresenceMessage`.

The chain file mounted on the gateway is the catalogue. Every page request is checked against it first. An unknown `chain_id` is `unsupported_chain` and the provider is not called. `moralis_chain_name` is required only after that check, and only when Moralis is selected. A known chain without that alias is a configuration error. Etherscan does not use the alias.

The stack runs one replica. The daily counter is in memory and best-effort: it resets on process restart and at UTC midnight, with no shared store. The image is `oleglod/cafe-indexer-gateway`. The cutover is one stack deployment.

`GET /api/indexer-gateway/health` rewrites to `GET /health` and enters `platform_up`. A provider quota, an HTTP failure, or provider `none` does not fail the probe. A failed blackbox probe fails `platform_up`, so `/platform/status` becomes `DOWN`. That page stays one `UP` or `DOWN`. There is no Grafana row and no screen for the provider name. `indexer_gateway_no_provider_total` counts `no_provider` replies.

The page subject is `cafe.indexer.gateway.transactions.page.v1`, queue group `cafe-indexer-gateway`. A requester publishes the request and does not subscribe. The reply inbox is required. A message without one is dropped before decode and before any provider call: no publication and no error envelope. The gateway publishes only on that inbox. Only `/health` is reached through the edge. There is no `GET /provider`.

`GET /discovery/v1/onchainscanner` returns only `scanner_available`. It does not return `onchain_indexer` or a provider name. Networks does not show the provider or a gateway presence.

---

## Public HTTP API

Canonical path prefixes (edge):

| Service | Base path |
| --- | --- |
| Discovery | `/api/discovery/v1` |
| CPM | `/api/cpm/v1` |
| Indexer gateway readiness | `/api/indexer-gateway/health` → service `GET /health` (not `/api/health`; no `GET /provider`) |

**Public deploy version** (outside v1 prefixes):

| Service | Edge | Direct (dev) | Body |
| --- | --- | --- | --- |
| Discovery | `GET /api/version` | `GET :8080/version` | `{"version":"…"}` |
| CPM | `GET /api/cpm/version` | `GET :8082/version` | `{"version":"…"}` |

Edge templates and contract guards: `cafe-deploy` (**CPM-OPS-3**, Discovery **DISC-OPS-1**).

**Route registration order (Discovery):** register `…/wallets/scans` and `…/wallets/scans/{scan_id}` **before** `…/wallets/{wallet_id}` so `scans` is not captured as a wallet id.

Non-canonical public URLs must return **404** at the edge; regression checks live in `cafe-deploy/scripts/lib/discovery-v1-http-smoke.sh`.

Full route tables: [03-cafe-developer-guide.md](./03-cafe-developer-guide.md) and [`WORKPLAN_API.md` §0](https://github.com/create2-labs/cafe-crypto-policy-mgt/blob/main/workplans/WORKPLAN_API.md).

---

## Discovery service

### Components

| Binary / package | Responsibility |
| --- | --- |
| `cmd/server` | HTTP API, scan enqueue, v1 handlers |
| `internal/handler/discovery_v1_*.go` | v1 list/detail/delete/CBOM |
| `openapi/discovery-v1.yaml` | Machine-readable contract |

Scan execution and row writes are not Discovery binaries. `cafe-scanner-wallet` (`cmd/scanner-wallet`) and `cafe-scanner-tls` (`cmd/scanner-tls`) perform the scans. `cafe-persistence` (`cmd/persistence`) is the single writer of `scan.started`, `scan.completed`, and `scan.failed`, and it serves `internal/cp/v1`.

The wallet scanner must gate EIP-7702 designator parsing with an explicit per-chain capability. Missing or unknown capability is disabled; the 23-byte pattern cannot enable the interpretation by itself. The common inventory, official evidence, configuration ownership, parsing rules, and minimum test matrix are defined in [Wallet scanner — EIP-7702 chain activation](./docs/wallet-scanner-eip7702-chain-support.md).

### Address scan and qualification

The scan kind keeps the inherited name `wallet`; it scans any address. Discovery publishes the request on `scan.requested.wallet` with `chain_ids`, the chain identifiers of its chain list. `cafe-scanner-wallet` reads every chain named in the request and publishes one `observation/address/v1` result (`cafe-contracts`). Discovery serves it under `result` of `GET /discovery/v1/wallets/scans/{scan_id}`:

| Field | Meaning |
| --- | --- |
| `account_type` | `eoa`, `contract`, or `blank` (no observed chain shows code or activity). Absent for a failed scan. |
| `chains` | The observed chains, each with its qualification (`eoa`, `contract`, `not_deployed`, `blank`), its nonce, and, for an `eoa`, `key_exposed` |
| `unobserved_chain_ids` | The requested chains that were not observed. They carry no qualification. |
| `related_addresses` | Addresses related to the scanned one, such as an EIP-7702 delegation target (role `delegation_target`). They are never qualified or scanned. |
| `anomalies` | `contract_with_eoa_activity` |
| `observed_at` | When the qualification was observed |
| `enrichments` | The enrichments of the scan, with their status and per-chain outcomes. Detail only, never on a list item. |

A result lists at least one observed chain, or the scan fails and presents no qualification. Contract code on one observed chain decides `contract` for every chain. `cafe-persistence` stores the qualification in `scan_results`, the related addresses in `scan_related_addresses`, and the enrichments in `scan_enrichments`. It publishes `cafe.discovery.wallet.observed` only for an `eoa`. The wallet CBOM route answers `404` unless `account_type` is `eoa`.

### History enrichment

An enrichment extends the visibility of a scan after its qualification. It never changes the qualification.

- **Trigger.** When an `eoa` scan settles, Discovery records one `history` enrichment (`PENDING`), publishes the request, and owns the state machine. The history is included in the scan: it costs no extra credit.
- **Service.** `cafe-scanner-enrichment` (`ENRICHMENT_FAMILIES=history`) consumes the request, reads the history through the indexer gateway page subject, reads the transactions through each chain's RPC endpoint, and publishes `started`, then `completed` or `failed`. It serves `GET /health` and `GET /metrics`.
- **States.** `PENDING`, `RUNNING`, `DONE`, `ERROR`. An enrichment still open after 15 minutes becomes `ERROR` with the cause `timeout`.
- **Per-chain outcomes.** `pending`, `observed` (with the transaction), `not_observed` (the source found no transaction, not proof that the address never transacted), `error` (with a code such as `nonce_unread`, retried only by a new scan).
- **Result fields.** `public_key`, `transaction_hash`, `exposed_network`, and `public_key_recovery` (`not_required`, `recovered`, `unresolved`) stay empty until the history is done.
- **Not available.** Ordered enrichment families, and the `deployer` family, are not available.

### CPM eligibility

Only an `eoa` scan is eligible to CPM. CPM answers `422` `ADDRESS_NOT_EOA` for a scan that is a `contract`, a `blank`, or has no `account_type`, after the W2 check.

### Scan persistence model (target)

- **One Postgres row per execution**; primary key `id` = `scan_id`.
- **Re-scan** = `INSERT` new row; prior row unchanged.
- **Terminal** `result` not updated in place.
- **Indexes:** non-unique `(user_id, address, created_at)` for listing; same pattern for TLS URL.

Gap analysis and migration: [`cafe-discovery/docs/SCAN_IMMUTABILITY_MIGRATION.md`](https://github.com/create2-labs/cafe-discovery/blob/main/docs/SCAN_IMMUTABILITY_MIGRATION.md).

### Redis

Redis is used for **scan** acceleration only — not for durable crypto policies (CP).

| Domain | Postgres | Redis (P0) |
| --- | --- | --- |
| **Wallet/TLS scans** | Source of truth (`scan_results`, `tls_scan_results`) | Optional accelerator: result cache (`wallet:user:…`, `tls:user:…`), pending v1 keys; v1 list/detail authoritative in Postgres |
| **Crypto policies (CP)** | Source of truth (`crypto_policies` only; draft tables dropped RD-P3) | **Not used** — CPM and Discovery W1/W3 call cafe-persistence `internal/cp/v1` → Postgres only |

- Delete wallet scan: evict Redis address key only when **no** remaining Postgres rows for that address.
- Optional Redis CP cache (`cpm:v1:…`) is **P1+** only (ADR §8.2); never replaces Postgres.
- Wallet challenges are stateless (no Redis proof store); signed persist is `POST /policies` — see [docs/architecture/cpm-v1-flow.md](./docs/architecture/cpm-v1-flow.md).

### Error codes (representative)

| Code | HTTP | When |
| --- | --- | --- |
| `SCAN_IN_PROGRESS` | 409 | W8 — newest `requested` or `started` |
| `CPM_EXISTS_FOR_WALLET_TARGET` | 409 | W1 — **persisted policy** on address (prefer `blocking_kind: "policy"`) |
| `SCAN_REFERENCED_BY_POLICY` | 409 | W3 — DELETE scan with CPM reference |
| `chain_id` without `address` | 400 | Invalid list query |

### OpenAPI and contracts

- Discovery v1: `cafe-discovery/openapi/discovery-v1.yaml`
- CPM export projection: `cafe-discovery/docs/CPM_OPTION_A_DISCOVERY_V1_CONTRACT.md`

---

## CPM service

### Layout

| Path | Purpose |
| --- | --- |
| `cmd/cafe-cpm` | Entrypoint |
| `internal/app/auth.go` | Scan immutability guards, Discovery client |
| `internal/app/authz_scan_test.go` | W2 / scan authz tests |
| `internal/api/` | HTTP handlers (read, explore, persist); explore observability hook (**IMM-OPS-1**) |
| `internal/metrics/` | Prometheus registry; `cpm_explore_no_deployable_candidate_total` |
| `internal/domain/policy/` | Policy models and evaluation |
| `internal/persistence/cphttp/` | HTTP client to cafe-persistence `internal/cp/v1` (`CPM_STORE=persistence`; no direct Postgres/Redis) |

### Guard implementation notes

| Guard | Implementation hint |
| --- | --- |
| **W7** | `GET …/wallets/scans?limit=1` + default sort — **not** `latest=true` |
| **W2** | `GET …/wallets/scans?address=&latest=true` — **not** `limit=1` alone |
| **TLS** | Reject `scan_family: tls` in detail JSON → `404 not_found` on explore/persist |

### Assessment pipeline

- Inbound: explicit user trigger via assessment request endpoint.
- `cafe.discovery.wallet.observed` v0.1 remains informational; not a silent DB coupling.

Integrated narrative: [`cafe-crypto-policy-mgt/docs/CPM_OPTION_A_INTEGRATED.md`](https://github.com/create2-labs/cafe-crypto-policy-mgt/blob/main/docs/CPM_OPTION_A_INTEGRATED.md).

### Deploy version endpoint (CPM-OPS-3)

| Endpoint | Auth | Purpose |
| --- | --- | --- |
| `GET /version` | Public | Running CPM image tag (`internal/version`, `APP_VERSION` at build) |
| Edge `GET /api/cpm/version` | Public | Same handler through the edge |

Contract matches Discovery `GET /version` / `GET /api/version`. Consumed by Platform Status (**CPM-UI-7A**) through `platformService.getCpmVersion()`.

### Explore no-deployable-candidate observability (IMM-OPS-1…2)

When explore returns HTTP **200** with empty `scan_compatible_providers` and non-empty `rejected_candidates`, CPM emits **one** structured log and **one** Prometheus increment per qualifying event (dominant `rejection_code` only — not one increment per rejection reason). Admin `curl` workflow and diagnosis checklist: [CPM explore observability runbook](./docs/operations/cpm-explore-no-candidate-observability.md). Catalogue configuration: [04-cafe-admin-guide.md](./04-cafe-admin-guide.md#cpm-catalogue-administration).

| Component | Artifact |
| --- | --- |
| CPM (**IMM-OPS-1**) | `GET /metrics`; log `cpm.explore.no_deployable_candidate`; counter `cpm_explore_no_deployable_candidate_total` |
| `cafe-deploy` (**IMM-OPS-2**) | Prometheus job `cafe-cpm-api` (`PROMETHEUS_CPM_METRICS_TARGET`); Grafana dashboard `dashboard-cpm-explore-rejections.json`; alert `CpmExploreIncompatibleChainScopeSustained` |
| Smokes | `cafe-crypto-policy-mgt/scripts/test-imm-ops-1.sh`, `cafe-deploy/scripts/test-imm-ops-2.sh`, `cafe-deploy/scripts/test-discovery-v1-wallet-scans-to-cpm.sh` (`SKIP_PERSIST=1`) |

#### Hook (IMM-OPS-1)

- **Where:** `internal/api/read_api.go` (`DecisionExplore`) calls `recordExploreNoDeployableCandidate` in `internal/api/explore_observability.go` — after `PolicyDecisionEvaluator.Evaluate`, before `respondJSON(200)`.
- **Condition:** `len(scan_compatible_providers)==0` **and** `len(rejected_candidates)>0` (runtime signal `adr_signal=runtime.no_scan_compatible`).
- **Not instrumented:** HTTP errors (400 W7/W2, auth), explore with a selected candidate, explore with empty `rejected_candidates`.
- **Response body:** unchanged (observability is side-effect only).

#### Prometheus counter

**Name:** `cpm_explore_no_deployable_candidate_total`

**Registry:** dedicated CPM application registry (`internal/metrics`); exposed at `GET /metrics` (public, same route class as `/healthz`). Counter time series appear only after at least one qualifying explore (`CounterVec` with no labels used yet → empty scrape body until first event).

**Allowed labels (low cardinality):**

| Label | Semantics |
| --- | --- |
| `rejection_code` | **Dominant** code for the event. Priority: (1) `incompatible.chain_scope` if present among rejections; (2) else first other stable blocking code; (3) else `unknown`. **One** increment per explore — not per rejection reason. |
| `wallet_type` | Canonical `policy_context.wallet_type` when available; else `unknown`. |
| `binding` | `discovery` when top-level `scan_id` or Discovery-bound `policy_context` is present; else `unknown`. Do not invent `fixture`, `catalog`, or `none`. |
| `missing_chain_count` | Bucket string: `0`, `1`, `2`, `3`, `4_plus`, or `unknown`. For `incompatible.chain_scope`: compute missing chains per rejected candidate (requested `target_chain_ids` not in instance `scope.chain_ids`), take the **minimum** across candidates, then bucketize. |

**Forbidden as Prometheus labels:** `scan_id`, wallet address (raw or hash), individual `chain_ids`, `policy_instance_id`, catalog template ids, `request_id`, `tenant_id`, `owner_id`, and any other high-cardinality or PII-adjacent dimension.

#### Structured log (`cpm.explore.no_deployable_candidate`)

Emitted once per qualifying explore. Investigable fields (non-exhaustive):

| Field | Notes |
| --- | --- |
| `scan_id` | When present on request / `policy_context` |
| `requested_chain_ids`, `observed_chain_ids` | From decision summary / context |
| `candidate_chain_ids`, `missing_chain_ids` | When derivable from rejected candidates + instance scopes |
| `rejection_codes` | Aggregated list |
| `dominant_rejection_code` | Same rule as Prometheus `rejection_code` label |
| `rejected_candidates_count` | Integer |
| Instance / template ids | Per rejected candidate when available |
| `request_id` | From `X-Request-Id` when middleware provides it |
| `wallet_address_hash` | SHA-256 of normalized address, truncated — **never** raw address |

#### Deploy / Grafana (IMM-OPS-2)

- Render: `cafe-deploy/scripts/render-templates.sh env/<env>.env`; restart `prometheus` and `grafana`.
- Dashboard UID: `cafe-cpm-explore-rejections`; datasource Prometheus `uid: prometheus`.
- Alert expr (summary): 15m rate of `incompatible.chain_scope` > 3× 6h baseline (`for: 15m`, severity `warning`).

---

## Frontend

- Repository: `cafe-frontend`
- Consumes `/api/discovery/v1` and `/api/cpm/v1` through edge.
- **Option A flow:** scan selector → detail → `policy_context` → explore (W2) → local composition (NB2) → wallet-challenges → sign → **`POST /policies`** (signed; `payload_sha256`).
- **Scan immutability UX:** W1 rescan guards, W2 scan anchoring, DELETE policy/scan (NB1), quota / integrity mappers — orphan draft rebind **removed** (RD-P10–P12). See [`IMMUTABILITE.md`](https://github.com/create2-labs/cafe-frontend/blob/main/IMMUTABILITE.md) (formal amend → RD-P14) and [ADR_20260824](https://github.com/create2-labs/cafe-adr/blob/main/ADR_20260824_remove_cp_drafts.md).
- **CPM composition workspace:** solution-profile UI in [`CPM-specs-ui.md`](https://github.com/create2-labs/cafe-frontend/blob/main/CPM-specs-ui.md); product summary in [functional-specifications.md — CPM UI](./functional-specifications.md#cpm-user-interface--composition-workspace).

### CPM composition workspace (post–remove drafts)

Delivery history (CPM-UI-1…8) assumed server drafts; **runtime path** after RD-P9–P12 is draft-free. Treat draft lifecycle epics as historical.

| Concern | Current behavior |
| --- | --- |
| Composition | Client editor + optional NB2 `sessionStorage` by `scan_id` |
| Persist | Challenge → EIP-191 → signed `POST /policies` |
| Replace | NB1 DELETE then re-persist |
| Resume | Session / deep link; no server draft CRUD |

**Persist UX:** local structural validation at start of **Persist**; wallet-challenge only after it succeeds. See [docs/architecture/cpm-v1-flow.md](./docs/architecture/cpm-v1-flow.md).

**Entry modes:** cold start scan picker, session resume, Discovery `?scanId=`, in-page scan change with W2 re-anchor.

### Platform Status versions (CPM-UI-7A)

**Platform → Status** (`PlatformStatusContent.vue`) shows:

- Platform health (Prometheus `platform_up` via `/status`). One `UP` or `DOWN`. A failed `cafe-indexer-gateway` blackbox probe sets it to `DOWN`. The page has no gateway row and no provider name.
- **Version Information:** Frontend (`/version.json`), Discovery (`/api/version`), CPM (`/api/cpm/version`)

Service layer: `platformService.getBackendVersion()`, `platformService.getCpmVersion()`. Unreachable backends display **Unknown** (same UX as Discovery).

### Explore rejection UX (REQ8 / FE-IMM-13)

When `POST /api/cpm/v1/policies/decisions/explore` returns HTTP **200** with empty `selected_policy_id` and non-empty `rejected_candidates`, the CPM page shows **`CpmExploreRejectionBanner`** (via `exploreDecisionAdapter`):

- Explains in plain language why no Crypto Policy is deployable.
- Surfaces dominant rejection codes (e.g. `incompatible.chain_scope`) and chain context (requested vs catalog scope) using fields already in the explore response — **no** extra admin API.
- Complements but does **not** replace platform observability (**REQ9** / **IMM-OPS-1…2**): the banner is user-facing; logs, metrics, and Grafana are operator-facing.

**E2E:** `cafe-frontend/e2e/imm-cpm-wallet.spec.ts` (Playwright, `npm run test:e2e:imm`); wrapper `cafe-deploy/scripts/run-frontend-playwright-imm.sh`.

**Out of scope (frontend):** Grafana, Prometheus scrape config, structured log emission, future admin coverage-gap dashboard (**IMM-OPS-3**).

---

## Infrastructure and deployment

- **`cafe-deploy`:** Docker Compose stacks, Ansible, smoke scripts. One `oleglod/cafe-indexer-gateway` replica.
- **Public edge:** the edge modes and their operation are documented in `cafe-deploy`.

- **Immutability smoke suite** (orchestrated by `scripts/tests-scans.sh`):

| Script | Covers |
| --- | --- |
| `test-discovery-imm9-wallet-scan-w1-cpm-block.sh` | W1 |
| `test-cpm-imm10-wallet-scan-w7-w2-guards.sh` | W7, W2 |
| `test-discovery-w3-w4-scan-policy-delete.sh` | W3, W4 |
| `test-discovery-imm12-wallet-scan-cbom.sh` | W6 / CBOM |
| `test-discovery-v1-wallet-scans-to-cpm.sh` | Option A list/detail → explore (use `SKIP_PERSIST=1` to stop on no-candidate) |
| `test-imm-ops-2.sh` | IMM-OPS-2 Prometheus scrape + Grafana config |
| `lib/discovery-v1-http-smoke.sh` | Legacy 404 |

- **Atomic deploy:** IMM-2 (schema/index) + IMM-3 (writers) in same window — see `cafe-deploy/docs/RUNBOOK_SCAN_HISTORY.md`.

---

## Data storage

### PostgreSQL (Discovery)

| Table (conceptual) | Key | Notes |
| --- | --- | --- |
| `scan_results` | `id` = `scan_id` | Wallet executions per user |
| `tls_scan_results` | `id` = `scan_id` | TLS executions per user |

Soft-delete and owner scoping apply per implementation.

### CPM persistence

- Owner-scoped policy persistence via cafe-persistence (`CPM_STORE=persistence`); no draft store.
- Policies reference `scan_id` UUID; no foreign key into Discovery DB.

---

## Messaging and scan pipeline

```mermaid
sequenceDiagram
    participant API as Discovery API
    participant NATS as NATS
    participant PS as persistence-service
    participant PG as Postgres

    API->>NATS: scan.started (scan_id fixed)
    NATS->>PS: scan.started
    PS->>PG: INSERT row (id = scan_id)
    NATS->>PS: scan.completed | scan.failed
    PS->>PG: UPDATE by scan_id (terminal result)
```

Events must not upsert by `(user_id, address)` in a way that replaces `scan_id`.

Wallet history pages use a separate subject, `cafe.indexer.gateway.transactions.page.v1`. A requester publishes; the gateway replies on the request inbox. The history enrichment service publishes it. That subject is not part of the scan lifecycle above.

---

## Testing and quality assurance

### Layers

| Layer | Location | Purpose |
| --- | --- | --- |
| Unit / contract | `cafe-discovery/internal/contract/`, `internal/handler/*_test.go` | API envelopes, guards, immutability |
| CPM authz | `cafe-crypto-policy-mgt/internal/app/authz_scan_test.go` | W2 / scan authz |
| Smoke | `cafe-deploy/scripts/test-*.sh` | Cross-service E2E |
| QA checklist | [docs/api/api-v1-qa-checklist.md](./docs/api/api-v1-qa-checklist.md) | Release sign-off |

### Product acceptance traceability

End-to-end criteria and test mapping: [`cafe-discovery/IMMUTABILITE_PR.md` § product acceptance](https://github.com/create2-labs/cafe-discovery/blob/main/IMMUTABILITE_PR.md) (maintainer table; French labels).

Run all scan immutability smokes:

```bash
cd cafe-deploy/scripts
./tests-scans.sh
```

---

## External tools

| Tool | Use in CAFE |
| --- | --- |
| CycloneDX | CBOM format reference |
| NIST PQC standards | Algorithm classification |
| Ethereum / EVM RPC | Wallet scans |
| TLS 1.3 + hybrid KEM test endpoints | TLS scans |

---

## Glossary

| Term | Definition |
| --- | --- |
| **Edge** | Reverse proxy exposing unified `/api/*` paths |
| **IMM** | Scan immutability implementation milestone (IMM-1 … IMM-12) |
| **NATS** | Message bus for scan lifecycle events and for `cafe.indexer.gateway.transactions.page.v1` |
| **indexer gateway** | Sole Moralis/Etherscan caller. Readiness is `GET /health`. It does not publish presence. |
| **Option A** | CPM integration via Discovery v1 `scan_id` |
| **persistence-service** | Discovery component writing scan rows from NATS |
| **Postgres-first** | v1 reads authoritative from PostgreSQL |

---

## References

| Document | Role |
| --- | --- |
| [functional-specifications.md](./functional-specifications.md) | Product behavior |
| [02-cafe-user-guide.md](./02-cafe-user-guide.md) | End-user CPM graph workflow (**US1–US21**) |
| [cafe-frontend CPM-specs-ui.md](https://github.com/create2-labs/cafe-frontend/blob/main/CPM-specs-ui.md) | Normative CPM UI user stories and epics |
| [03-cafe-developer-guide.md](./03-cafe-developer-guide.md) | curl examples, paths |
| [04-cafe-admin-guide.md](./04-cafe-admin-guide.md) | Platform admin: catalog, deploy, observability |
| [WORKPLAN_API.md](https://github.com/create2-labs/cafe-crypto-policy-mgt/blob/main/workplans/WORKPLAN_API.md) | Normative API workplan |
| [cafe-discovery README](https://github.com/create2-labs/cafe-discovery/blob/main/README.md) | Service operations |
| [cafe-deploy README](https://github.com/create2-labs/cafe-deploy/blob/main/README.md) | Deploy and scripts |

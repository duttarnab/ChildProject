# Admin UI anomaly detection from Cedarling traces: implementation steps

Status: design proposal. Each step lists the goal, the tasks, a "done when" check and a diagram.
Diagrams use Mermaid, which renders on GitHub, GitLab and most Markdown viewers.

## 1. Overview

Goal: detect unusual Admin UI activity from Cedarling authorization traces, store an anomaly score per request, and show it in Admin UI next to the trace.

How to read the images: each step image uses the same four bands (1 Decide, 2 Collect, 3 Score, 4 Use). Items that belong to the step are bright, the rest are dimmed. The Mermaid diagram under each image shows the detail of the step.

![Overview](./images/overview.svg)

Design decisions already taken:

- Cedarling (Java binding, through `jans-core-cedarling`) authorizes Admin UI requests inside the Admin UI plugin of Config API.
- Traces go to the Lock server when enabled in the Admin UI configuration.
- Admin UI reads traces through the Lock plugin endpoints of Config API.
- An external model service ("Facade") is trained on about 30 days of traces and scores new traces.
- Scores are stored in persistence by a Facade plugin in the Janssen server, and read by Admin UI through a new Scores endpoint.
- The policy store stays permit-only. Detection never lives in Cedar policies.

<details>
<summary>Detail diagram (Mermaid)</summary>

```mermaid
flowchart LR
    UI["Admin UI"] -->|"API request"| CA["Config API<br/>Cedarling filter"]
    CA -->|"traces"| LOCK["Lock server"]
    LOCK --> DB[("Jans DB")]
    DB -->|"export"| FP["Facade plugin"]
    FP <-->|"train, score"| FAC["Facade (external)"]
    FP -->|"scores"| DB
    DB -->|"read"| SE["Scores endpoint"]
    SE --> UI
    LOCK -.->|"Lock plugin"| UI
```

</details>

## 2. Findings from the code that shape the design

These come from reading the `JanssenProject/jans`, `GluuFederation/flex` and `GluuFlexAdminUIPolicyStore` repositories.

1. `jans-core/cedarling` (`jans-core-cedarling`) depends on `cedarling-java`. `CedarlingAuthorizationService.authorize(tokens, action, resource, context)` already accepts a `context` map. `CedarlingAuthorizationProcessingFilter` and `@ProtectedCedarlingApi` give a ready JAX-RS filter pattern.
2. Config API `server` already uses it through `CedarlingProtectionService`.
3. The Lock plugin already exposes `GET /trace/records`, `/trace/executions`, `/trace/invocations`. Scopes: `LOCK_TRACE_READ_ACCESS` and `LOCK_TRACE_INVESTIGATE_ACCESS`. Page size is at most 1000.
4. `PolicyToScopeMapper` in the Admin UI plugin turns policies into role-to-scope mappings and throws on `forbid` and `unless`. Do not add `forbid` policies to the synced store.
5. `AuditLogInterceptor` logs the validated subject, client id, HTTP verb and path. It does not log client IP or user agent.
6. `CedarlingProtectionService` contains a `log.debug` that prints the bearer token. Remove it before any log shipping.
7. In the policy store repo, `manifest.json` is stale: it lists a policy file that is not in the repo and its checksums no longer match. Regenerate it on every change.
8. The Admin UI browser build runs Cedarling with JWT signature validation disabled. Treat it as UI gating only.

Not verified, to confirm before building:

- Where Cedarling is configured to send traces to Lock. `LogType` in jans-core has only `off`, `memory`, `std_out`.
- The response schema and supported filters of `GET /trace/records`.
- Lock's trace retention.
- Whether the Facade plugin may read the Lock tables directly or must use the Lock plugin endpoints.

## 3. Steps

### Step 0: Decisions and prerequisites

![Step 0 layout](images/step-0.svg)

Goal: remove blockers before coding.

Tasks:

1. Confirm how Cedarling reports traces to Lock and which setting enables it.
2. Confirm Lock retention is at least 30 days, or plan to copy traces into the Facade's own store.
3. Decide the scope of traced requests: Admin UI plugin endpoints only, or every Config API endpoint that Admin UI calls. Covering every endpoint needs a global filter or reuse of the one in `server`.
4. Decide what Facade is: an external service you run, or a managed Google service behind your own thin API.
5. Decide whether a score may ever block a request. This design only informs.
6. Agree what personal data may leave the Janssen deployment.

Done when: the open items above have written answers.

<details>
<summary>Detail diagram (Mermaid)</summary>

```mermaid
flowchart TD
    A["Open questions"] --> B{"Lock export<br/>configured?"}
    B -->|"no"| B1["Find or add config"]
    B -->|"yes"| C{"Retention 30+ days?"}
    C -->|"no"| C1["Copy traces to<br/>Facade store"]
    C -->|"yes"| D{"Trace scope"}
    D --> E["Plugin only"]
    D --> F["All Config API<br/>global filter"]
```

</details>

### Step 1: Cedarling authorization in the Admin UI plugin

![Step 1 layout](images/step-1.svg)

Goal: every in-scope request is authorized by server-side Cedarling and produces a decision with a `request_id`.

Tasks:

1. Add the `jans-core-cedarling` dependency to the Admin UI plugin if it is not already on the classpath.
2. Add a filter based on `CedarlingAuthorizationProcessingFilter` and register it in the plugin's `ApiApplication`.
3. Use the `admin_ui_2_0` policy store. Map each request to a resource (for example `Users`) and an action (`read`, `write`, `delete`).
4. Build the `context` map from request data: `current_time`, `user_agent`, `operating_system`, `network`. These fields exist in the schema already.
5. Keep the policy store permit-only.
6. Fix the stale `manifest.json` in the policy store repo as part of any policy store change.

Done when: a request from a role without permission gets 403, a permitted request passes, and each decision has a `request_id`.

<details>
<summary>Detail diagram (Mermaid)</summary>

```mermaid
flowchart LR
    R["Request"] --> F["Cedarling filter"]
    F --> T["Read token, map to<br/>resource and action"]
    T --> X["Build context"]
    X --> A["authorize(tokens, action,<br/>resource, context)"]
    A --> D{"Decision"}
    D -->|"permit"| OK["Resource method"]
    D -->|"deny"| NO["403"]
    PS[("admin_ui_2_0<br/>policy store")] -.-> A
```

</details>

### Step 2: Send traces to Lock

![Step 2 layout](images/step-2.svg)

Goal: decisions are stored in Lock when enabled in the Admin UI configuration.

Tasks:

1. Add a setting to the Admin UI configuration (next to the existing `cedarlingLogType`) that turns trace export to Lock on or off.
2. When on, configure Cedarling to report to Lock using the transport (`rest` or `grpc`) that Lock supports.
3. Check what a trace record contains. Tokens must not appear in it. User identifiers should be stable ids.
4. Behave safely when Lock is down: authorization must continue, with a warning log.

Done when: switching the setting on creates trace records in Lock for new requests, and switching it off stops them.

<details>
<summary>Detail diagram (Mermaid)</summary>

```mermaid
flowchart LR
    CFG["Admin UI config<br/>lock export on"] --> C["Cedarling"]
    C -->|"decision + request_id"| L["Lock server"]
    L --> DB[("Jans DB")]
    C -.->|"Lock down"| W["Log warning,<br/>keep authorizing"]
```

</details>

### Step 3: Correlation id and richer audit data

![Step 3 layout](images/step-3.svg)

Goal: one id links the trace, the Config API request and the score. IP and user agent are available as model features.

Tasks:

1. Carry the Cedarling `request_id` in a request attribute and add it to the audit log line.
2. Add client IP and user agent to the audit line. Handle `X-Forwarded-For` only from trusted proxies.
3. Remove the `log.debug` that prints the bearer token in `CedarlingProtectionService`.
4. Check that no sensitive field is logged by the audit interceptor (`logData` setting).

Done when: for any request, the same `request_id` appears in the trace and in the audit log, and no log contains a token.

<details>
<summary>Detail diagram (Mermaid)</summary>

```mermaid
flowchart LR
    REQ["Request"] --> ID["request_id from<br/>Cedarling decision"]
    ID --> TR["Trace record"]
    ID --> AU["Audit log line<br/>+ IP + user agent"]
    TR --> J["Join on request_id"]
    AU --> J
```

</details>

### Step 4: Persistence entry for scores

![Step 4 layout](images/step-4.svg)

Goal: a place to store one score per request.

Tasks:

1. Define an `AnomalyScore` entry under the Admin UI configuration DN with: `requestId`, `score`, `isAnomaly`, `modelVersion`, `scoredAt`, `threshold`.
2. Add an expiry so entries are removed when traces expire.
3. Add the schema for every supported persistence backend.
4. Index `requestId` for lookups.

Done when: an entry can be written and read back by `requestId` on each supported backend.

<details>
<summary>Detail diagram (Mermaid)</summary>

```mermaid
erDiagram
    TRACE_RECORD ||--o| ANOMALY_SCORE : "request_id"
    ANOMALY_SCORE {
        string requestId
        float score
        boolean isAnomaly
        string modelVersion
        string scoredAt
        float threshold
        string expiry
    }
```

</details>

### Step 5: Scores endpoint in the Admin UI plugin

![Step 5 layout](images/step-5.svg)

Goal: Admin UI can read scores, and the Facade plugin can write them, with least privilege.

Tasks:

1. `GET /admin-ui/anomaly/scores?requestIds=...` with a new read scope.
2. `POST /admin-ui/anomaly/scores` (bulk) with a new write scope used only by the Facade plugin client.
3. Validate input: maximum batch size, numeric ranges, known `modelVersion`.
4. Register both scopes in the Admin UI role-to-scope mapping. Give the read scope to admin and auditor as decided in Step 0.
5. Write endpoint tests including missing-scope and oversized-batch cases.

Done when: a client with the write scope can post scores, a client with only the read scope cannot, and reads return scores by `requestId`.

<details>
<summary>Detail diagram (Mermaid)</summary>

```mermaid
flowchart LR
    FP["Facade plugin"] -->|"POST bulk<br/>write scope"| EP["Scores endpoint"]
    UI["Admin UI"] -->|"GET by requestIds<br/>read scope"| EP
    EP --> DB[("AnomalyScore")]
    EP -.-> V["Validate size,<br/>ranges, version"]
```

</details>

### Step 6: Trace viewer and score column in Admin UI

![Step 6 layout](images/step-6.svg)

Goal: users see the trace and the score per request.

Tasks:

1. Call the Lock plugin `GET /trace/records` for a time range and show decision, role, resource and action.
2. Call `GET /admin-ui/anomaly/scores` for the same `request_id` values and join on the client.
3. Show "not scored" when no score exists. Show the model version on hover.
4. Gate the screens with Cedarling resources in the policy store. Use a new feature resource and read permission, and keep investigate-level trace access for admins only.

Done when: an admin sees a table of recent requests with score and "not scored" states, and an auditor sees only what policy allows.

<details>
<summary>Detail diagram (Mermaid)</summary>

```mermaid
flowchart LR
    UI["Admin UI page"] --> T["GET /trace/records"]
    UI --> S["GET /anomaly/scores"]
    T --> M["Join on request_id"]
    S --> M
    M --> TBL["Table: request, decision,<br/>score, model version"]
```

</details>

### Step 7: Facade plugin, export and scoring orchestration

![Step 7 layout](images/step-7.svg)

Goal: a Janssen-side component that moves data to Facade and results back. It does no model work.

Tasks:

1. Create the Facade plugin (new Config API plugin or Jans service, decided in Step 0).
2. Export new traces on a schedule: daily for training data, every few minutes for scoring.
3. Prefer the Lock plugin endpoints for reading. Read the Lock tables directly only if volume forces it and the schema is stable.
4. Call Facade over an authenticated channel. Keep credentials in a secret store, never in config files or source.
5. Write returned scores through the Step 5 endpoint or the ORM.
6. Keep watermarks so no record is exported or scored twice.

Done when: new traces appear at Facade within the schedule, and scores appear in the DB without duplicates after a restart.

<details>
<summary>Detail diagram (Mermaid)</summary>

```mermaid
flowchart TD
    S["Scheduler"] --> E["Export new traces<br/>since watermark"]
    E --> F["Send to Facade<br/>over TLS"]
    F --> R["Receive scores"]
    R --> W["Write scores"]
    W --> U["Update watermark"]
    F -.->|"Facade down"| RT["Retry from old watermark"]
```

</details>

### Step 8: Facade ingest and features

![Step 8 layout](images/step-8.svg)

Goal: clean, joined, privacy-safe training data.

Tasks:

1. Ingest daily and incrementally. Page with `start` and `count`, dedupe by record id, and store as Parquet or similar.
2. Hash user identifiers at the boundary.
3. Join with audit data on `request_id` to add IP, user agent and HTTP verb.
4. Build features: hour of day, role, resource, action, decision, new-IP flag, new-user-agent flag, and per-user rolling counts (requests, denies, writes, distinct resources over one hour).
5. Exclude users with fewer than N events and mark them "baseline building". Drop events from before a policy-store version change.

Done when: a nightly job produces a feature table with no raw tokens or raw user ids.

<details>
<summary>Detail diagram (Mermaid)</summary>

```mermaid
flowchart LR
    LP["Traces"] --> ING["Ingest, dedupe"]
    AUD["Audit data"] --> JN["Join on request_id"]
    ING --> JN
    JN --> H["Hash user ids"]
    H --> FE["Feature table"]
    FE --> CLN["Drop thin users,<br/>old policy versions"]
```

</details>

### Step 9: Train, validate, promote

![Step 9 layout](images/step-9.svg)

Goal: a safe weekly retrain on a rolling 30-day window.

Tasks:

1. Train an unsupervised model, for example an isolation forest, on the last 30 days. Start with one model that uses role as a feature. Move to per-role models when data allows.
2. Store the alert threshold with the model, for example a high percentile of training scores.
3. Validate on a held-out recent week: compare the alert rate with the live model, and require high scores on injected synthetic anomalies (for example an auditor write at night).
4. Run a passing model in shadow beside the live model for a few days, then switch the "current" pointer. Keep the previous version for rollback.
5. Reject a failing model, keep the last good one and raise an alert.
6. Do not train on a window with open security incidents.

Done when: a failed validation never changes the live model, and rollback is a single pointer change.

<details>
<summary>Detail diagram (Mermaid)</summary>

```mermaid
flowchart LR
    FE["30-day features"] --> TR["Train"]
    TR --> VA{"Validate:<br/>alert rate and<br/>injected anomalies"}
    VA -->|"fail"| KEEP["Keep live model,<br/>alert"]
    VA -->|"pass"| SH["Shadow run"]
    SH --> PR["Promote"]
    PR --> RG[("Model registry<br/>versions")]
```

</details>

### Step 10: Continuous scoring

![Step 10 layout](images/step-10.svg)

Goal: every new request gets a score within minutes.

Tasks:

1. Every few minutes, fetch traces since the scoring watermark.
2. Load the last hour of history per user so rolling features are correct.
3. Score with the live model, compare to its stored threshold, and return `score`, `isAnomaly` and `modelVersion`.
4. Post the batch only after the whole batch is scored. Writes overwrite by `requestId`, so retries are safe.
5. Before the first model exists, run a rules-only scorer (off-hours writes, deny bursts) behind the same interface.

Done when: new requests show a score in Admin UI within the scoring interval, and the UI shows "not scored" if Facade is down.

<details>
<summary>Detail diagram (Mermaid)</summary>

```mermaid
flowchart LR
    W["Watermark"] --> N["New traces"]
    N --> HI["Add last-hour history"]
    HI --> FE["Features"]
    FE --> SC["Score with live model"]
    SC --> TH{"Score above<br/>threshold?"}
    TH --> OUT["score, isAnomaly,<br/>modelVersion"]
    OUT --> POST["Post batch"]
```

</details>

### Step 11: Security, privacy and retention

![Step 11 layout](images/step-11.svg)

Goal: the new data and endpoints do not create a new risk.

Tasks:

1. Traces and scores describe user behavior. Limit them by scope, log who views them, and set retention.
2. Use TLS between every pair of components. Give the Facade its own client with only the scopes it needs.
3. Never put tokens or raw personal data into traces, Facade storage or logs.
4. Delete training data after the window plus a short margin. Scores expire with their traces.
5. Treat the score as advice. Do not use it to block requests until false-positive rates are known.
6. Changes to auth code (the new filter, scopes, role mappings) need review by the security owner.

Done when: a review confirms scopes, retention and log contents.

<details>
<summary>Detail diagram (Mermaid)</summary>

```mermaid
flowchart TD
    D["Data: traces, scores"] --> A["Scope-limited access"]
    D --> R["Retention and expiry"]
    D --> L["Access logging"]
    C["Components"] --> T["TLS between all"]
    C --> K["Own client and<br/>minimal scopes"]
    S["Secrets"] --> V["Secret store only"]
```

</details>

### Step 12: Testing and rollout

![Step 12 layout](images/step-12.svg)

Goal: ship in safe stages.

Stages:

1. Shadow: Cedarling filter on, traces on, no scoring. Check volume and fields.
2. Rules only: rule-based scores shown in the UI. Tune with the SOC.
3. Model in shadow: model scores logged, not shown.
4. Model live in the UI, informing only.
5. Optional later: an enforcement filter that reads cached scores. Keep it outside the Cedar policy store.

Tests:

- Unit: feature builders, threshold logic, validation gate.
- Integration: Admin UI to Config API to Lock to DB to Facade to DB to Admin UI, with a replayed fixture.
- Failure: Lock down, Facade down, DB write failure, duplicate batches.
- Security: scope checks on both score endpoints, no tokens in logs.

<details>
<summary>Detail diagram (Mermaid)</summary>

```mermaid
flowchart LR
    S1["1. Traces only"] --> S2["2. Rules scores"]
    S2 --> S3["3. Model in shadow"]
    S3 --> S4["4. Model live, inform only"]
    S4 -.-> S5["5. Optional enforcement<br/>outside Cedar policies"]
```

</details>

## 4. Alternative: OpenSearch anomaly detection instead of Facade

OpenSearch has an anomaly detection plugin based on Random Cut Forest. It detects anomalies in time-bucketed numeric aggregates per detector interval, near real time, and can track many entities (for example per user) by categorical fields.

Replaces: external model, weekly training, validation pipeline, model registry.
Does not replace: per-request scores, sequence or categorical logic, and control over the model.

![OpenSearch variant](images/opensearch.svg)

Extra work: ship traces into OpenSearch with a shipper, create detectors with numeric features (request count, write count, deny count, distinct resources, distinct IPs), and have the Facade plugin copy detector results into the `AnomalyScore` entry. Steps 1 to 7 stay the same; steps 8 to 10 become detector configuration.

<details>
<summary>Detail diagram (Mermaid)</summary>

```mermaid
flowchart LR
    LOCK["Lock / Jans DB"] -->|"shipper"| OS[("OpenSearch<br/>trace index")]
    OS --> DET["Anomaly detectors<br/>per user, per role"]
    DET --> RES[("Result index")]
    RES --> FP["Facade plugin"]
    FP --> DB[("AnomalyScore")]
    DB --> SE["Scores endpoint"] --> UI["Admin UI"]
```

</details>

A hybrid also works: OpenSearch for rate and volume anomalies, plus a few rule checks for categorical cases such as a new IP or a role attempting an unusual action.

## 5. Risks

| Risk | Mitigation |
|---|---|
| Lock down or slow | Authorization never waits for it. Warn and continue. |
| Facade down | Scores show "not scored". Retry from the old watermark. |
| Poisoned baseline | Skip windows with open incidents. Review top-scored users before training. |
| False positives | Inform only. Tune the threshold percentile with the SOC. |
| New policy or release shifts features | Retrain after a policy-store version change. |
| Personal data exposure | Hashing, scopes, retention, access logging. |
| Config API outage from the new filter | Feature flag, staged rollout, tests for filter failure. |

## 6. Open questions

1. Where is Cedarling to Lock export configured, and what does a record contain?
2. What is Lock's retention?
3. Which endpoints are traced?
4. Is Facade self-hosted or a managed Google service?
5. Can the Facade plugin read Lock tables directly?
6. What false-positive rate can the SOC handle?
7. Is OpenSearch already part of the deployment?

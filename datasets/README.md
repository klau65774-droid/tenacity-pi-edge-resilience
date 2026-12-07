# External Sealed Blind Datasets & Local Smoke Samples

## 1. External Sealed Blind Benchmarks (Strictly Outside Repository)

Full 3-tier benchmark evaluation (`benchmarks/run_sealed_benchmarks.py`) reads **20 unique, cryptographically pinned external files (`32,654,685 B`)** from a host directory pointed to by `PI_RES_SEALED_DIR` strictly outside this repository. Every file is verified in memory against its pinned SHA-256 digest before evaluation runs.

### Tier 1A — Real Production Resilience & Circuit-Breaker Policy Specs (`12` files · Apache-2.0)

| Source Repository | Pinned Commit | License | Files |
| :--- | :--- | :--- | :--- |
| `https://github.com/dapr/dapr` | `860dad446d9d307facdbb0e85151834895d91954` | **Apache-2.0** | `charts/dapr/crds/resiliency.yaml`, `pkg/resiliency/testdata/resiliency.yaml`, `pkg/resiliency/testdata/resiliency_scoped.yaml`, `tests/config/pubsub_resiliency.yaml`, `tests/config/resiliency.yaml`, `tests/config/resiliency_kafka_bindings.yaml`, `tests/config/resiliency_kafka_bindings_grpc.yaml`, `tests/config/resiliency_redis_pubsub.yaml`, `tests/config/resiliency_servicebus_pubsub.yaml` |
| `https://github.com/resilience4j/resilience4j` | `87b88b1bcc26f3b89b9804fdf838c0eb42c2158d` | **Apache-2.0** | `resilience4j-commons-configuration/src/test/resources/resilience.yaml`, `resilience4j-spring-boot3/src/test/resources/application.yaml`, `resilience4j-spring-boot4/src/test/resources/application.yaml` |

### Tier 1B — Production Server/Node Multi-Metric Fault Telemetry (`8` files · MIT)

| Source Repository | Pinned Commit | License | Files |
| :--- | :--- | :--- | :--- |
| `https://github.com/NetManAIOps/OmniAnomaly` (`ServerMachineDataset`) | `7fb0e0acf89ea49908896bcc9f9e80fcfff6baf4` | **MIT** (`Copyright (c) 2021 NetManAIOps-SMD`) | `ServerMachineDataset/test/machine-1-{2,3,4,5}.txt` paired with ground-truth `ServerMachineDataset/test_label/machine-1-{2,3,4,5}.txt` (`94,760+` labeled telemetry rows) |

---

## 2. Deterministic In-Repo Smoke Samples (`datasets/sample/`)

`datasets/sample/` contains 10 tiny (`< 15 KB` total), synthetic smoke fixtures mirrored byte-for-byte into `backend/pi_edge_resilience/bundled_samples/` for offline wheel self-checks. They are strictly separate from the 20 external sealed blind datasets above.

# smsc

An open-source (Apache 2.0), carrier-grade **SMSC & SMS LCR Router** written in Go, built on [`roaming-core`](https://github.com/Swift-Mobile-Solutions-Dev/roaming-core).

`smsc` bridges mobile-originated (MO) and application-originated SMS across SS7 MAP, SMPP, 4G IMS SIP `MESSAGE`, and HTTPS webhooks, applies per-destination SMS Least-Cost Routing (LCR) with sponsor CLI policy enforcement, and maintains a persistent store-and-forward queue for offline SIMs and binary OTA delivery.

## Key Capabilities

- **Multi-Protocol Ingress:**
  - **MAP `MO-ForwardSM`** via [`ss7-stp`](https://github.com/Swift-Mobile-Solutions-Dev/ss7-stp)
  - **SMPP v3.4 / v5.0** server & client binds (transceiver, transmitter, receiver, TLS/mTLS)
  - **SIP `MESSAGE`** (3GPP TS 24.341 `application/vnd.3gpp.sms` `RP-DATA` & plain-text SIP-SMS for 4G IMS / IP-SM-GW & SIP-SMS sponsors)
  - **HTTPS Webhook** JSON ingress with authentication, idempotency keys, and DLR callbacks
- **Per-Destination SMS LCR & Multi-Protocol Egress:**
  - **SMPP terminators** with per-sponsor CLI policy enforcement (`any_cli` vs `sponsor_dids_only`, configurable fallback rewrite or fail-closed rejection)
  - **SS7 MAP P2P** (`SRI-for-SM` + `MT-ForwardSM` via `ss7-stp` / IPX hub) for true P2P delivery where SMPP routes trigger A2P filtering or block personal mobile CLIs
  - **HTTPS / SIP** delivery into an application core
- **Store-and-Forward & Mobile-Terminated (MT) / OTA Delivery:**
  - Persistent retry queue (SQLite / PostgreSQL / in-memory) with backoff, validity period expiry, and DLR tracking
  - `AlertServiceCentre` wake trigger for immediate redelivery when offline/unreachable SIMs return
  - MT delivery to SIMs including 3GPP TS 23.040 / TS 23.048 **binary OTA** (preserving TON/NPI, PID, DCS, UDHI) and optional MT forking to an app endpoint
- **Shared Operations Platform (via `roaming-core`):**
  - Single Go binary, Docker container, systemd unit, and Helm chart
  - Hot-reloaded YAML, SQL, or HTTP config-pull backends
  - Embedded Web Config GUI with RBAC/OIDC, audit log, and dry-run SMS LCR route simulator
  - PII-masked structured logging, Prometheus metrics, and Grafana dashboards

## Packaging & Deployment

All examples use RFC 5737 documentation addresses and test numbers only.

| Artifact | Path | Notes |
| --- | --- | --- |
| Docker image | [`Dockerfile`](Dockerfile) | Multi-stage, static binary, distroless, runs as non-root (UID 65532) |
| Docker Compose | [`docker-compose.yaml`](docker-compose.yaml) | YAML config, persistent SQLite queue volume, Prometheus scrape of `/metrics` |
| systemd | [`deploy/systemd/smsc.service`](deploy/systemd/smsc.service) | `DynamicUser`, `ProtectSystem=strict`, empty capability set, syscall filter |
| Helm chart | [`deploy/helm/smsc`](deploy/helm/smsc) | StatefulSet (PVC queue), Service, ConfigMap, optional ServiceMonitor, probes (`/healthz`, `/readyz`), resource limits |
| Example config | [`configs/smsc.example.yaml`](configs/smsc.example.yaml), [`configs/policy.example.yaml`](configs/policy.example.yaml) | roaming-core config + SMS sponsor/egress policy |

```sh
docker compose up --build          # admin/metrics on :9090 (set SMSC_ADMIN_TOKEN first)
helm install smsc deploy/helm/smsc # see values.yaml: config, policy, existingSecret, serviceMonitor
```

Secrets (`SMSC_ADMIN_TOKEN`, `SMSC_QUEUE_DSN`, `SMSC_CONFIG_DSN`) are read from the environment, never from flags.

## Zero-GT MO-SMS Hairpin (`map_mo_relay`)

`smsc` can serve a sponsor without owning an IR.21-routable Global Title:

1. A subscriber's native `MAP MO-ForwardSM` reaches `ss7-stp`, addressed to the sponsor's existing SMSC GT, and is handed to `smsc` through the MAP ingress.
2. With `ModeBoth`, `smsc` forks a copy to the application endpoint (HTTPS webhook, SIP or SMPP); a failed app copy is logged and never fails the relay.
3. The B-leg is relayed back to the sponsor's SMSC over outbound `MAP MO-ForwardSM` (`mapout.MORelaySender`): `RP-DA` is the configured `target_smsc_gt`, `RP-OA` is the (CLI-checked) subscriber MSISDN, and the original TPDU (TON/NPI, PID, DCS, UDHI, binary/concatenated/OTA) is passed through untouched. `SRI-for-SM` and `MT-ForwardSM` are skipped, so the sponsor's SMSC does the HLR lookup and termination with its own GT.

```yaml
egress:
  - {peer: sponsor-smsc, protocol: map_mo_relay, target_smsc_gt: "15550199"}  # documentation test GT
```

Retry classes match MAP P2P: system failure, SC congestion, equipment protocol error and transport errors are transient; other MAP errors are permanent. Set `Delivery.MORelay` when building the delivery so the SMS-SUBMIT TPDU is carried verbatim.

## End-to-End Interop Tests

`go test -race -count=1 ./test/e2e/...` runs the full ingress → policy → queue → LCR → egress pipeline in-process with simulated far-end peers:

- MO-SMS over MAP `MO-ForwardSM` and SIP `MESSAGE` (`RP-DATA`) routed to SMPP (`any_cli`, and `sponsor_dids_only` pass / rewrite / reject) and to MAP P2P (`SRI-for-SM` + `MT-ForwardSM`)
- Zero-GT MO hairpin: inbound `MO-ForwardSM` forked to an HTTPS app webhook and relayed over outbound `MO-ForwardSM` to the sponsor SMSC GT, with no `SRI-for-SM` / `MT-ForwardSM`
- Offline SIM store-and-forward: `AbsentSubscriberSM`, then `AlertServiceCentre` triggers immediate redelivery and DLR completion
- Binary OTA (PID, DCS, UDHI, TON/NPI and payload preserved byte-for-byte) via HTTPS and SMPP, plus MT fork to an application endpoint
- Live config hot-reload (YAML file, HTTP config-pull and LCR table swap) with no dropped messages

## Open-Source Roaming & Breakout Suite

`smsc` is part of a clean-room, Apache 2.0 Go mobile core breakout suite:

| Repository | Role |
| --- | --- |
| [`roaming-core`](https://github.com/Swift-Mobile-Solutions-Dev/roaming-core) | Shared Go library & unified `roaming-console` Web GUI (YAML/SQL/HTTP config, RBAC, audit, simulator, telemetry) |
| [`gtp-proxy`](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy) | S8 GTPv2-C / GTPv1-U roaming data breakout proxy |
| [`diameter-dra`](https://github.com/Swift-Mobile-Solutions-Dev/diameter-dra) | S6a/S6d Diameter Routing Agent (4G roaming auth & location) |
| [`ss7-stp`](https://github.com/Swift-Mobile-Solutions-Dev/ss7-stp) | SIGTRAN (`M3UA`/`SCCP`/`TCAP`/`MAP`) Signaling Transfer Point & MAP Router |
| [`smsc`](https://github.com/Swift-Mobile-Solutions-Dev/smsc) | Carrier-grade SMSC & SMS LCR Router (MAP/SMPP/SIP/HTTPS) |

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).

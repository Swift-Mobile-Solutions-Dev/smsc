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

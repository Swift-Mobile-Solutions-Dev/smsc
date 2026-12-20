# smsc monitoring pack

| File | Purpose |
| --- | --- |
| `grafana-dashboard.json` | Import in Grafana (Dashboards → Import); pick your Prometheus datasource. |
| `alertmanager-rules.yml` | Prometheus alerting rules; add to `rule_files:` and route by `severity` in Alertmanager. |

Metrics are served by the admin listener at `/metrics` (`-admin-addr`). Labels
never contain MSISDNs, IMSIs, CLIs or message bodies.

| Series | Meaning |
| --- | --- |
| `smsc_ingress_messages_total{protocol,result}` | Messages offered to the sink (accepted, rate_limited, overloaded, draining, forbidden, ...) |
| `smsc_ingress_drops_total{protocol,reason}` | Drop/throttle telemetry from every adapter |
| `smsc_cli_policy_decisions_total{sponsor,policy,decision}` | `any_cli` / `sponsor_dids_only` pass, rewrite, reject |
| `smsc_egress_messages_total{protocol,route,result}` | Delivery outcomes per egress protocol and route |
| `smsc_lcr_failover_total{route}` | LCR failovers to the next candidate |
| `smsc_queue_messages{state}` | Queue depth by state |
| `smsc_queue_wait_seconds` | Message age when claimed for delivery |
| `smsc_dlr_latency_seconds{result}` | Acceptance to terminal state |
| `smsc_ingress_inflight`, `smsc_draining` | Concurrency gate and drain state |
| `smsc_drain_requeued_total` | In-flight messages returned to the queue by a drain timeout |

Runtime limits (flags): `-rate-sponsor`, `-rate-originator`, `-rate-burst`,
`-max-pending`, `-max-inflight`, `-drain-timeout`.

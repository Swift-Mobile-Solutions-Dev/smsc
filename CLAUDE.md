# CLAUDE.md — Repository Engineering Rules

## Overview
`smsc` is an open-source (Apache 2.0) carrier-grade **Short Message Service Center (SMSC) & SMS Least-Cost Routing (LCR) daemon** written in Go, importing [`roaming-core`](https://github.com/Swift-Mobile-Solutions-Dev/roaming-core) for configuration, Web GUI, RBAC/audit, dry-run route simulation, and observability.

## Language & Build Standards
- **Go version:** Go 1.23+.
- **Module path:** `github.com/Swift-Mobile-Solutions-Dev/smsc`
- **Required checks before opening or updating any PR:**
  - `go vet ./...`
  - `go test -race -count=1 ./...`
- Keep packages clean, idiomatic, and modular (`cmd/`, `internal/`, `pkg/`).
- Keep individual source files concise and focused (target **under ~500 lines** per file; split cohesive helpers when a file grows beyond that).
- Prefer standard library (`log/slog`, `net/netip`, `crypto/tls`, `sync`, `context`) and minimal, well-maintained dependencies.

## Concurrency, Protocol & Security Hygiene
- All shared state (SMPP sessions, LCR routing tables, store-and-forward queues, rate limiters, hot-reloaded configs) must be race-free under `go test -race`.
- Use `atomic.Pointer` for lock-free config snapshots on the hot path.
- Preserve SMS TPDU metadata end-to-end (TON/NPI, PID, DCS, UDHI, binary OTA payloads per 3GPP TS 23.040 / TS 23.048).
- Enforce fail-closed peer allowlists and per-sponsor CLI policies (`any_cli` vs `sponsor_dids_only`).
- Mask PII (MSISDNs, IMSIs, SMS message bodies) in logs using `roaming-core` telemetry/masking helpers.
- Never panic on malformed SMPP, TPDU/UDH, SIP `MESSAGE` (`RP-DATA`), MAP, or HTTP payloads; reject cleanly and increment drop telemetry.

## Open-Source Hygiene
- This repository is **100% public under Apache 2.0**.
- Never commit private IPs, customer/operator names, credentials, internal URLs, or proprietary schemas. Use RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), test IMSIs (`00101...`, `99999...`), and documentation MSISDNs (e.g. `+15550100`–`+15550199`, `+447700900000`–`+447700900999`) in examples and tests.

## Workflow & Merge Rules
- **NEVER edit `.github/workflows/*`** unless an issue explicitly instructs you to do so.
- Open all pull requests against `main`.
- If a PR is closed, stop immediately — do not reopen or create a duplicate PR.

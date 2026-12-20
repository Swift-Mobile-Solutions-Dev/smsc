// Package app wires the SMSC daemon: configuration providers, the store and
// forward queue, the dry-run simulator, the admin GUI and health endpoints.
package app

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// Options is the daemon's startup configuration. Secrets (DSNs, tokens) are
// read from environment variables so they never appear in process listings.
type Options struct {
	// Config source: exactly one of ConfigFile, ConfigURL or ConfigSQLDriver.
	ConfigFile      string
	ConfigURL       string // bearer token from SMSC_CONFIG_TOKEN
	ConfigSQLDriver string // "pgx" or "sqlite"; DSN from SMSC_CONFIG_DSN
	PolicyFile      string

	QueueDriver string // memory (default), sqlite, pgx; DSN from SMSC_QUEUE_DSN
	// QueueRetry* configure exponential backoff.
	RetryInitial     time.Duration
	RetryMax         time.Duration
	RetryMaxAttempts int
	Validity         time.Duration

	// Rate limits (token buckets, messages per second; 0 disables). Burst
	// defaults to the rate. They can be changed at runtime via App.SetRateLimits.
	SponsorRate    float64
	OriginatorRate float64
	RateBurst      int
	// Overload backpressure: queue depth (QUEUED+IN_FLIGHT) and concurrent
	// ingress requests; 0 disables.
	MaxPending  int
	MaxInFlight int
	// DrainTimeout bounds graceful SIGTERM/SIGINT drain (default 30s).
	DrainTimeout time.Duration

	AdminAddr string // health, metrics, GUI and simulator
	LogLevel  string

	// Admin authentication: "disabled" (loopback only), "token" (SMSC_ADMIN_TOKEN)
	// or "oidc".
	AuthMode     string
	OIDCIssuer   string
	OIDCAudience string
	OIDCRoleMap  string // "group=role,group2=role2"

	// Env lets tests inject environment variables; defaults to os.Getenv.
	Env func(string) string
}

func (o *Options) getenv(k string) string {
	if o.Env != nil {
		return o.Env(k)
	}
	return os.Getenv(k)
}

// ParseFlags parses command-line flags.
func ParseFlags(args []string, out io.Writer) (*Options, error) {
	o := &Options{}
	fs := flag.NewFlagSet("smsc", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.StringVar(&o.ConfigFile, "config", "", "roaming-core YAML config file (peers, GT routes, allowlist)")
	fs.StringVar(&o.ConfigURL, "config-url", "", "poll roaming-core config from this HTTP(S) URL")
	fs.StringVar(&o.ConfigSQLDriver, "config-sql-driver", "", "load config from SQL: pgx or sqlite (DSN in SMSC_CONFIG_DSN)")
	fs.StringVar(&o.PolicyFile, "policy", "", "SMS policy YAML file (sponsors, egress protocols)")
	fs.StringVar(&o.QueueDriver, "queue-driver", "memory", "queue backend: memory, sqlite or pgx (DSN in SMSC_QUEUE_DSN)")
	fs.DurationVar(&o.RetryInitial, "retry-initial", time.Minute, "first retry delay")
	fs.DurationVar(&o.RetryMax, "retry-max", time.Hour, "maximum retry delay")
	fs.IntVar(&o.RetryMaxAttempts, "retry-max-attempts", 20, "attempts before FAILED (0 = unlimited)")
	fs.DurationVar(&o.Validity, "validity", 24*time.Hour, "default message validity period")
	fs.Float64Var(&o.SponsorRate, "rate-sponsor", 0, "per-sponsor token-bucket rate, messages/s (0 = unlimited)")
	fs.Float64Var(&o.OriginatorRate, "rate-originator", 0, "per-originator token-bucket rate, messages/s (0 = unlimited)")
	fs.IntVar(&o.RateBurst, "rate-burst", 0, "token-bucket burst (default: the rate)")
	fs.IntVar(&o.MaxPending, "max-pending", 0, "reject new messages once QUEUED+IN_FLIGHT reaches this depth (0 = unlimited)")
	fs.IntVar(&o.MaxInFlight, "max-inflight", 0, "cap on concurrent ingress requests (0 = unlimited)")
	fs.DurationVar(&o.DrainTimeout, "drain-timeout", 30*time.Second, "graceful shutdown drain budget")
	fs.StringVar(&o.AdminAddr, "admin-addr", "127.0.0.1:9090", "admin listen address")
	fs.StringVar(&o.LogLevel, "log-level", "info", "debug, info, warn or error")
	fs.StringVar(&o.AuthMode, "auth", "disabled", "admin auth: disabled (loopback only), token or oidc")
	fs.StringVar(&o.OIDCIssuer, "oidc-issuer", "", "OIDC issuer URL")
	fs.StringVar(&o.OIDCAudience, "oidc-audience", "", "OIDC audience")
	fs.StringVar(&o.OIDCRoleMap, "oidc-role-map", "", "claim value to role map, e.g. noc=viewer,ops=operator,sre=admin")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	return o, o.Validate()
}

// Validate checks option consistency.
func (o *Options) Validate() error {
	n := 0
	for _, s := range []string{o.ConfigFile, o.ConfigURL, o.ConfigSQLDriver} {
		if s != "" {
			n++
		}
	}
	if n != 1 {
		return errors.New("exactly one of -config, -config-url or -config-sql-driver is required")
	}
	if o.PolicyFile == "" {
		return errors.New("-policy is required")
	}
	switch o.QueueDriver {
	case "memory", "sqlite", "pgx":
	default:
		return fmt.Errorf("unknown -queue-driver %q", o.QueueDriver)
	}
	switch o.AuthMode {
	case "disabled", "token", "oidc":
	default:
		return fmt.Errorf("unknown -auth %q", o.AuthMode)
	}
	if o.RetryInitial <= 0 || o.Validity <= 0 {
		return errors.New("-retry-initial and -validity must be positive")
	}
	if o.SponsorRate < 0 || o.OriginatorRate < 0 || o.RateBurst < 0 || o.MaxPending < 0 || o.MaxInFlight < 0 || o.DrainTimeout < 0 {
		return errors.New("rate, burst, queue-depth, in-flight and drain-timeout limits must not be negative")
	}
	return nil
}

func parseRoleMap(s string) ([][2]string, error) {
	var out [][2]string
	for _, kv := range strings.Split(s, ",") {
		if strings.TrimSpace(kv) == "" {
			continue
		}
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" || v == "" {
			return nil, fmt.Errorf("invalid role map entry %q", kv)
		}
		out = append(out, [2]string{strings.TrimSpace(k), strings.TrimSpace(v)})
	}
	return out, nil
}

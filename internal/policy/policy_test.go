package policy

import "testing"

func TestApplyCLI(t *testing.T) {
	base := Sponsor{Name: "s", Ingress: "smpp", CLIPolicy: SponsorDIDsOnly, DIDs: []string{"+15550101"}}
	if cli, rw, ok := base.ApplyCLI("15550101"); !ok || rw || cli != "15550101" {
		t.Fatal("pass", cli, rw, ok)
	}
	if _, _, ok := base.ApplyCLI("15550999"); ok {
		t.Fatal("default mismatch must reject")
	}
	rewr := base
	rewr.OnCLIMismatch, rewr.FallbackDID = MismatchRewrite, "+15550101"
	if cli, rw, ok := rewr.ApplyCLI("15550999"); !ok || !rw || cli != "15550101" {
		t.Fatal("rewrite", cli, rw, ok)
	}
	if cli, rw, ok := (Sponsor{CLIPolicy: AnyCLI}).ApplyCLI("anything"); !ok || rw || cli != "anything" {
		t.Fatal("any_cli")
	}
}

func TestMismatchValidation(t *testing.T) {
	good := Sponsor{Name: "s", Ingress: "smpp", CLIPolicy: SponsorDIDsOnly, DIDs: []string{"15550101"}, OnCLIMismatch: MismatchRewrite, FallbackDID: "15550101"}
	if err := (&Policy{Sponsors: []Sponsor{good}}).Validate(); err != nil {
		t.Fatal(err)
	}
	bad := good
	bad.FallbackDID = "15550999" // not one of the sponsor's DIDs
	if (&Policy{Sponsors: []Sponsor{bad}}).Validate() == nil {
		t.Fatal("fallback outside DID pool must be invalid")
	}
	bad = good
	bad.OnCLIMismatch = "bogus"
	if (&Policy{Sponsors: []Sponsor{bad}}).Validate() == nil {
		t.Fatal("bogus action must be invalid")
	}
}

func TestParseAndValidate(t *testing.T) {
	good := `
sponsors:
  - {name: a, ingress: smpp, cli_policy: any_cli}
  - {name: b, ingress: sip, cli_policy: sponsor_dids_only, dids: ["+15550100"]}
egress:
  - {peer: p1, protocol: smpp}
`
	p, err := Parse([]byte(good))
	if err != nil || p.Validate() != nil {
		t.Fatalf("good policy rejected: %v %v", err, p.Validate())
	}
	b, _ := p.Sponsor("b")
	if !b.AllowsCLI("15550100") || !b.AllowsCLI("+1 555-0100") || b.AllowsCLI("15550101") || b.AllowsCLI("") {
		t.Fatal("DID matching wrong")
	}
	a, _ := p.Sponsor("a")
	if !a.AllowsCLI("anything") {
		t.Fatal("any_cli must allow")
	}
	if proto, ok := p.EgressProtocol("p1"); !ok || proto != "smpp" {
		t.Fatal("egress lookup")
	}
	if _, ok := p.EgressProtocol("zz"); ok {
		t.Fatal("unknown peer")
	}

	if _, err := Parse([]byte("bogus: 1")); err == nil {
		t.Fatal("unknown field must fail")
	}
	bad := []string{
		"sponsors: [{name: '', ingress: smpp, cli_policy: any_cli}]",
		"sponsors: [{name: a, ingress: smpp, cli_policy: any_cli},{name: a, ingress: smpp, cli_policy: any_cli}]",
		"sponsors: [{name: a, ingress: carrier-pigeon, cli_policy: any_cli}]",
		"sponsors: [{name: a, ingress: smpp, cli_policy: whatever}]",
		"sponsors: [{name: a, ingress: smpp, cli_policy: sponsor_dids_only}]",
		"egress: [{peer: '', protocol: smpp}]",
		"egress: [{peer: p, protocol: nope}]",
		"egress: [{peer: p, protocol: map_mo_relay}]",
		"egress: [{peer: p, protocol: smpp},{peer: p, protocol: sip}]",
	}
	for _, y := range bad {
		p, err := Parse([]byte(y))
		if err != nil {
			t.Fatalf("%s: %v", y, err)
		}
		if p.Validate() == nil {
			t.Errorf("accepted invalid policy: %s", y)
		}
	}
}

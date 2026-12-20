// Package policy defines the SMS-specific control-plane configuration that
// complements roaming-core's shared schema: ingress sponsors with their CLI
// policy, and the egress protocol of each routing peer.
package policy

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// CLI policies.
const (
	AnyCLI          = "any_cli"
	SponsorDIDsOnly = "sponsor_dids_only"
)

var protocols = map[string]bool{"smpp": true, "sip": true, "map": true, "http": true}

// Sponsor is an authorised ingress customer.
type Sponsor struct {
	Name      string   `yaml:"name" json:"name"`
	Ingress   string   `yaml:"ingress" json:"ingress"` // smpp, sip, map, http
	CLIPolicy string   `yaml:"cli_policy" json:"cli_policy"`
	DIDs      []string `yaml:"dids,omitempty" json:"dids,omitempty"`
}

// Egress states which protocol reaches a routing peer (by roaming-core peer name).
type Egress struct {
	Peer     string `yaml:"peer" json:"peer"`
	Protocol string `yaml:"protocol" json:"protocol"`
}

// Policy is the SMS policy document. It implements config.Validator.
type Policy struct {
	Sponsors []Sponsor `yaml:"sponsors" json:"sponsors"`
	Egress   []Egress  `yaml:"egress" json:"egress"`
}

// Parse strictly decodes YAML; unknown fields are errors.
func Parse(data []byte) (*Policy, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("policy: decode: %w", err)
	}
	return &p, nil
}

// Normalize strips '+', spaces and dashes from an E.164 style number.
func Normalize(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '+' || r == ' ' || r == '-' {
			return -1
		}
		return r
	}, s)
}

// Validate implements config.Validator.
func (p *Policy) Validate() error {
	seen := map[string]bool{}
	for _, s := range p.Sponsors {
		switch {
		case s.Name == "":
			return errors.New("policy: sponsor name required")
		case seen[s.Name]:
			return fmt.Errorf("policy: duplicate sponsor %q", s.Name)
		case !protocols[s.Ingress]:
			return fmt.Errorf("policy: sponsor %q has invalid ingress protocol %q", s.Name, s.Ingress)
		case s.CLIPolicy != AnyCLI && s.CLIPolicy != SponsorDIDsOnly:
			return fmt.Errorf("policy: sponsor %q has invalid cli_policy %q", s.Name, s.CLIPolicy)
		case s.CLIPolicy == SponsorDIDsOnly && len(s.DIDs) == 0:
			return fmt.Errorf("policy: sponsor %q needs dids for sponsor_dids_only", s.Name)
		}
		seen[s.Name] = true
	}
	eg := map[string]bool{}
	for _, e := range p.Egress {
		switch {
		case e.Peer == "":
			return errors.New("policy: egress peer required")
		case eg[e.Peer]:
			return fmt.Errorf("policy: duplicate egress for peer %q", e.Peer)
		case !protocols[e.Protocol]:
			return fmt.Errorf("policy: egress %q has invalid protocol %q", e.Peer, e.Protocol)
		}
		eg[e.Peer] = true
	}
	return nil
}

// Sponsor looks up a sponsor by name.
func (p *Policy) Sponsor(name string) (Sponsor, bool) {
	for _, s := range p.Sponsors {
		if s.Name == name {
			return s, true
		}
	}
	return Sponsor{}, false
}

// EgressProtocol returns the egress protocol configured for a peer.
func (p *Policy) EgressProtocol(peer string) (string, bool) {
	for _, e := range p.Egress {
		if e.Peer == peer {
			return e.Protocol, true
		}
	}
	return "", false
}

// AllowsCLI applies the sponsor's CLI policy to an originator address.
func (s Sponsor) AllowsCLI(originator string) bool {
	if s.CLIPolicy == AnyCLI {
		return true
	}
	o := Normalize(originator)
	if o == "" {
		return false
	}
	for _, d := range s.DIDs {
		if Normalize(d) == o {
			return true
		}
	}
	return false
}

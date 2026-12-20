package guard

import (
	"crypto/sha256"
	"crypto/subtle"
	"strings"
)

// IdentitySet is a fail-closed allowlist of non-IP peer identities: SIP peer
// URIs, MAP global titles or point codes, mTLS certificate subjects. An empty
// set admits nobody. Matching is case-insensitive and ignores surrounding space.
type IdentitySet struct{ m map[string]struct{} }

// NewIdentitySet builds a set from items; blank items are ignored.
func NewIdentitySet(items ...string) IdentitySet {
	s := IdentitySet{m: make(map[string]struct{}, len(items))}
	for _, it := range items {
		if k := canon(it); k != "" {
			s.m[k] = struct{}{}
		}
	}
	return s
}

func canon(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// Contains reports whether id is allowlisted. The zero value denies everything.
func (s IdentitySet) Contains(id string) bool {
	k := canon(id)
	if k == "" {
		return false
	}
	_, ok := s.m[k]
	return ok
}

// Len returns the number of entries.
func (s IdentitySet) Len() int { return len(s.m) }

// KeySet is a fail-closed allowlist of HTTPS API keys. Only SHA-256 digests are
// retained, and lookups compare every digest in constant time so response timing
// does not reveal which entry matched.
type KeySet struct{ digests [][32]byte }

// NewKeySet builds a set from plaintext keys; blank keys are ignored.
func NewKeySet(keys ...string) KeySet {
	var ks KeySet
	for _, k := range keys {
		if k != "" {
			ks.digests = append(ks.digests, sha256.Sum256([]byte(k)))
		}
	}
	return ks
}

// Contains reports whether key is allowlisted. The zero value denies everything.
func (k KeySet) Contains(key string) bool {
	if key == "" {
		return false
	}
	d := sha256.Sum256([]byte(key))
	ok := 0
	for i := range k.digests {
		ok |= subtle.ConstantTimeCompare(d[:], k.digests[i][:])
	}
	return ok == 1
}

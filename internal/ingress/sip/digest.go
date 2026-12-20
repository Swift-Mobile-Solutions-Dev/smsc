package sip

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const nonceTTL = 5 * time.Minute

// nonceKey is the HMAC key binding nonces to a peer address and time. It is
// random per Server so nonces do not survive restarts.
func newNonceKey() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic("sip: entropy source failed: " + err.Error())
	}
	return k
}

func makeNonce(key []byte, peer string, now time.Time) string {
	ts := strconv.FormatInt(now.Unix(), 16)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(ts + "|" + peer))
	return ts + "." + hex.EncodeToString(m.Sum(nil))
}

func validNonce(key []byte, peer, nonce string, now time.Time) bool {
	ts, _, ok := strings.Cut(nonce, ".")
	if !ok {
		return false
	}
	sec, err := strconv.ParseInt(ts, 16, 64)
	if err != nil || now.Sub(time.Unix(sec, 0)) > nonceTTL || time.Unix(sec, 0).After(now.Add(time.Minute)) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(nonce), []byte(makeNonce(key, peer, time.Unix(sec, 0)))) == 1
}

func challenge(realm, nonce string) string {
	return fmt.Sprintf(`WWW-Authenticate: Digest realm=%q, nonce=%q, algorithm=SHA-256, qop="auth"`, realm, nonce)
}

// parseAuth parses the parameters of an "Authorization: Digest ..." header.
func parseAuth(h string) map[string]string {
	rest, ok := strings.CutPrefix(strings.TrimSpace(h), "Digest ")
	if !ok {
		return nil
	}
	out := map[string]string{}
	for rest != "" {
		rest = strings.TrimLeft(rest, ", ")
		k, v, ok := strings.Cut(rest, "=")
		if !ok {
			break
		}
		k = strings.ToLower(strings.TrimSpace(k))
		if strings.HasPrefix(v, `"`) {
			end := strings.IndexByte(v[1:], '"')
			if end < 0 {
				return nil
			}
			out[k], rest = v[1:1+end], v[2+end:]
		} else {
			val, r, _ := strings.Cut(v, ",")
			out[k], rest = strings.TrimSpace(val), r
		}
	}
	return out
}

func h256(s string) string {
	d := sha256.Sum256([]byte(s))
	return hex.EncodeToString(d[:])
}

// DigestResponse computes the RFC 8760 SHA-256 digest response with qop=auth.
func DigestResponse(user, realm, pass, method, uri, nonce, nc, cnonce string) string {
	ha1 := h256(user + ":" + realm + ":" + pass)
	ha2 := h256(method + ":" + uri)
	return h256(ha1 + ":" + nonce + ":" + nc + ":" + cnonce + ":auth:" + ha2)
}

// checkDigest verifies an Authorization header and returns the username.
func (s *Server) checkDigest(r *Request, peer string, now time.Time) (user string, ok bool) {
	p := parseAuth(r.Get("authorization"))
	if p == nil || !strings.EqualFold(p["algorithm"], "sha-256") || p["qop"] != "auth" || p["realm"] != s.cfg.Realm {
		return "", false
	}
	cred, found := s.cfg.Users[p["username"]]
	if !found || !validNonce(s.nonceKey, peer, p["nonce"], now) {
		return "", false
	}
	want := DigestResponse(p["username"], s.cfg.Realm, cred.Password, r.Method, p["uri"], p["nonce"], p["nc"], p["cnonce"])
	if subtle.ConstantTimeCompare([]byte(want), []byte(p["response"])) != 1 {
		return "", false
	}
	return p["username"], true
}

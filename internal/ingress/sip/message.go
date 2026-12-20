// Package sip implements SIP MESSAGE ingress (RFC 3428) over UDP, TCP and TLS
// for 3GPP TS 24.341 application/vnd.3gpp.sms (RP-DATA wrapping an SMS-SUBMIT
// TPDU) and text/plain SIP-SMS from SIP sponsors.
package sip

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Size limits keep hostile peers from forcing large allocations.
const (
	maxHeaderBytes = 16 * 1024
	maxBodyBytes   = 64 * 1024
)

var compact = map[string]string{"v": "via", "f": "from", "t": "to", "i": "call-id", "l": "content-length", "c": "content-type"}

// Request is a parsed SIP request. Header names are lower-case, compact forms
// expanded.
type Request struct {
	Method, URI string
	Header      map[string][]string
	Body        []byte
}

// Get returns the first value of a header.
func (r *Request) Get(name string) string {
	if v := r.Header[strings.ToLower(name)]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// ParseRequest decodes one SIP request from a datagram.
func ParseRequest(b []byte) (*Request, error) {
	return readRequest(bufio.NewReader(bytes.NewReader(b)), true)
}

// readRequest reads one request. When datagram is true a missing
// Content-Length means "rest of the datagram".
func readRequest(br *bufio.Reader, datagram bool) (*Request, error) {
	line, err := readLine(br, maxHeaderBytes)
	for err == nil && line == "" { // RFC 3261 7.5: ignore leading CRLFs
		line, err = readLine(br, maxHeaderBytes)
	}
	if err != nil {
		return nil, err
	}
	parts := strings.Split(line, " ")
	if len(parts) != 3 || parts[2] != "SIP/2.0" || parts[0] == "" || parts[1] == "" {
		return nil, errors.New("sip: malformed request line")
	}
	r := &Request{Method: strings.ToUpper(parts[0]), URI: parts[1], Header: map[string][]string{}}
	total := len(line)
	var last string
	for {
		l, err := readLine(br, maxHeaderBytes)
		if err != nil {
			return nil, err
		}
		total += len(l)
		if total > maxHeaderBytes {
			return nil, errors.New("sip: headers too large")
		}
		if l == "" {
			break
		}
		if (l[0] == ' ' || l[0] == '\t') && last != "" { // folded continuation
			v := r.Header[last]
			v[len(v)-1] += " " + strings.TrimSpace(l)
			continue
		}
		name, val, ok := strings.Cut(l, ":")
		if !ok {
			return nil, errors.New("sip: malformed header")
		}
		name = strings.ToLower(strings.TrimSpace(name))
		if full, ok := compact[name]; ok {
			name = full
		}
		r.Header[name] = append(r.Header[name], strings.TrimSpace(val))
		last = name
	}
	n := -1
	if cl := r.Get("content-length"); cl != "" {
		n, err = strconv.Atoi(cl)
		if err != nil || n < 0 || n > maxBodyBytes {
			return nil, errors.New("sip: invalid Content-Length")
		}
	} else if !datagram {
		n = 0
	}
	if n >= 0 {
		r.Body = make([]byte, n)
		if _, err := io.ReadFull(br, r.Body); err != nil {
			return nil, errors.New("sip: truncated body")
		}
		return r, nil
	}
	r.Body, err = io.ReadAll(io.LimitReader(br, maxBodyBytes+1))
	if err != nil || len(r.Body) > maxBodyBytes {
		return nil, errors.New("sip: body too large")
	}
	return r, nil
}

func readLine(br *bufio.Reader, max int) (string, error) {
	var sb strings.Builder
	for {
		c, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		if c == '\n' {
			return strings.TrimSuffix(sb.String(), "\r"), nil
		}
		if sb.Len() >= max {
			return "", errors.New("sip: line too long")
		}
		sb.WriteByte(c)
	}
}

// Response builds a response to r with the given status. extra headers are
// appended as "Name: value" lines.
func (r *Request) Response(code int, reason string, extra ...string) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "SIP/2.0 %d %s\r\n", code, reason)
	for _, v := range r.Header["via"] {
		fmt.Fprintf(&b, "Via: %s\r\n", v)
	}
	fmt.Fprintf(&b, "From: %s\r\n", r.Get("from"))
	to := r.Get("to")
	if !strings.Contains(strings.ToLower(to), ";tag=") && code != 100 {
		to += ";tag=smsc" + strconv.Itoa(code)
	}
	fmt.Fprintf(&b, "To: %s\r\n", to)
	fmt.Fprintf(&b, "Call-ID: %s\r\nCSeq: %s\r\n", r.Get("call-id"), r.Get("cseq"))
	for _, e := range extra {
		b.WriteString(e + "\r\n")
	}
	b.WriteString("Content-Length: 0\r\n\r\n")
	return b.Bytes()
}

// userPart returns the user portion of a SIP/tel URI found in a header value
// or Request-URI, without parameters ("+15550100" from
// "<sip:+15550100@example.com;user=phone>" or "tel:+15550100;phone-context=x").
func userPart(v string) string {
	if i := strings.IndexByte(v, '<'); i >= 0 {
		if j := strings.IndexByte(v[i:], '>'); j > 0 {
			v = v[i+1 : i+j]
		}
	}
	v = strings.TrimSpace(v)
	switch {
	case strings.HasPrefix(v, "tel:"):
		v = v[4:]
	case strings.HasPrefix(v, "sip:"):
		v = v[4:]
	case strings.HasPrefix(v, "sips:"):
		v = v[5:]
	default:
		return ""
	}
	if i := strings.IndexAny(v, "@;?"); i >= 0 {
		if v[i] != '@' {
			return v[:i]
		}
		v = v[:i]
	}
	if i := strings.IndexByte(v, ':'); i >= 0 { // user:password
		v = v[:i]
	}
	return v
}

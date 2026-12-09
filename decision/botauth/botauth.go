// Package botauth implements Web Bot Auth request verification: RFC 9421 HTTP
// Message Signatures (Ed25519 only) with the "web-bot-auth" tag and the
// Signature-Agent header, plus the agent's key directory
// (/.well-known/http-message-signatures-directory, a JWKS) with a Redis cache
// that is filled in the background and never blocks a request (architecture 16.3).
package botauth

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Tag is the signature tag that marks a Web Bot Auth signature.
const Tag = "web-bot-auth"

// ClockSkew is the tolerance applied to created/expires.
const ClockSkew = 60 * time.Second

// Message is the part of an HTTP request the signature base is built from.
type Message struct {
	Method    string
	Scheme    string // "https" or "http"
	Authority string // Host header value
	Path      string
	Query     string // raw query without the leading '?'
	// Header maps a lowercase field name to its values in wire order.
	Header map[string][]string
}

func (m *Message) header(name string) (string, bool) {
	v, ok := m.Header[name]
	if !ok || len(v) == 0 {
		return "", false
	}
	if len(v) == 1 {
		return strings.TrimSpace(v[0]), true
	}
	parts := make([]string, len(v))
	for i, s := range v {
		parts[i] = strings.TrimSpace(s)
	}
	return strings.Join(parts, ", "), true
}

// Signature is one parsed (Signature-Input, Signature) pair.
type Signature struct {
	Label      string
	Components []string // lowercase component names, in signed order
	Created    int64    // 0 when absent
	Expires    int64    // 0 when absent
	KeyID      string
	Alg        string
	Tag        string
	Nonce      string
	paramsRaw  string // serialized inner list with parameters (the @signature-params value)
	Value      []byte // decoded signature
}

// Errors returned by parsing and verification.
var (
	ErrNoSignature   = errors.New("botauth: no signature")
	ErrUnsupported   = errors.New("botauth: unsupported signature component or algorithm")
	ErrBadSignature  = errors.New("botauth: signature does not verify")
	ErrMissingCover  = errors.New("botauth: required component not covered")
	ErrTimeWindow    = errors.New("botauth: created/expires outside the allowed window")
	ErrMissingKey    = errors.New("botauth: missing created or keyid")
	ErrBadComponents = errors.New("botauth: cannot build signature base")
)

// ParseSignatures parses the Signature-Input and Signature field values (each
// may be the comma-joined value of several header lines) and returns the
// signatures that have both parts.
func ParseSignatures(signatureInput, signature string) ([]Signature, error) {
	if signatureInput == "" || signature == "" {
		return nil, ErrNoSignature
	}
	inputs, err := parseDict(signatureInput)
	if err != nil {
		return nil, err
	}
	sigs, err := parseDict(signature)
	if err != nil {
		return nil, err
	}
	var out []Signature
	for _, in := range inputs {
		if !in.IsList {
			return nil, errSF
		}
		var sv *sfMember
		for i := range sigs {
			if sigs[i].Name == in.Name {
				sv = &sigs[i]
			}
		}
		if sv == nil || sv.IsList || sv.Item.Kind != 'x' {
			continue
		}
		s := Signature{Label: in.Name, paramsRaw: in.rawList, Value: []byte(sv.Item.Str)}
		for _, c := range in.List {
			if c.Kind != 's' {
				return nil, errSF
			}
			for _, p := range c.Params {
				// Only plain components are supported; name/key/sf/bs/req/tr params change the value.
				_ = p
				return nil, ErrUnsupported
			}
			s.Components = append(s.Components, strings.ToLower(c.Str))
		}
		for _, p := range in.Params {
			switch p.Name {
			case "created":
				s.Created = p.Int
			case "expires":
				s.Expires = p.Int
			case "keyid":
				s.KeyID = p.Str
			case "alg":
				s.Alg = p.Str
			case "tag":
				s.Tag = p.Str
			case "nonce":
				s.Nonce = p.Str
			}
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil, ErrNoSignature
	}
	return out, nil
}

// Covers reports whether the signature covers component name (lowercase).
func (s *Signature) Covers(name string) bool {
	for _, c := range s.Components {
		if c == name {
			return true
		}
	}
	return false
}

// Base builds the RFC 9421 section 2.5 signature base for s over m.
func (s *Signature) Base(m *Message) ([]byte, error) {
	var b strings.Builder
	seen := map[string]bool{}
	for _, c := range s.Components {
		if seen[c] {
			return nil, ErrBadComponents
		}
		seen[c] = true
		var v string
		switch c {
		case "@method":
			v = m.Method
		case "@authority":
			v = strings.ToLower(m.Authority)
		case "@scheme":
			v = strings.ToLower(m.Scheme)
		case "@path":
			v = m.Path
			if v == "" {
				v = "/"
			}
		case "@query":
			v = "?" + m.Query
		case "@target-uri":
			q := ""
			if m.Query != "" {
				q = "?" + m.Query
			}
			p := m.Path
			if p == "" {
				p = "/"
			}
			v = strings.ToLower(m.Scheme) + "://" + strings.ToLower(m.Authority) + p + q
		case "@request-target":
			p := m.Path
			if p == "" {
				p = "/"
			}
			v = p
			if m.Query != "" {
				v += "?" + m.Query
			}
		default:
			if strings.HasPrefix(c, "@") {
				return nil, ErrUnsupported
			}
			h, ok := m.header(c)
			if !ok {
				return nil, ErrBadComponents
			}
			if strings.ContainsAny(h, "\r\n") {
				return nil, ErrBadComponents
			}
			v = h
		}
		b.WriteByte('"')
		b.WriteString(c)
		b.WriteString("\": ")
		b.WriteString(v)
		b.WriteByte('\n')
	}
	b.WriteString("\"@signature-params\": ")
	b.WriteString(s.paramsRaw)
	return []byte(b.String()), nil
}

// Verify checks the Ed25519 signature of s over m with pub. alg, when present,
// must be "ed25519".
func (s *Signature) Verify(m *Message, pub ed25519.PublicKey) error {
	if s.Alg != "" && s.Alg != "ed25519" {
		return ErrUnsupported
	}
	if len(pub) != ed25519.PublicKeySize || len(s.Value) != ed25519.SignatureSize {
		return ErrBadSignature
	}
	base, err := s.Base(m)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, base, s.Value) {
		return ErrBadSignature
	}
	return nil
}

// CheckWebBotAuth applies the Web Bot Auth policy that needs no key: tag,
// created and keyid present, @authority covered (and signature-agent when the
// request carries that header), and created/expires within ClockSkew of now.
func (s *Signature) CheckWebBotAuth(m *Message, now time.Time) error {
	if s.Tag != Tag {
		return ErrUnsupported
	}
	if s.Created == 0 || s.KeyID == "" {
		return ErrMissingKey
	}
	if !s.Covers("@authority") {
		return fmt.Errorf("%w: @authority", ErrMissingCover)
	}
	if _, has := m.Header["signature-agent"]; has && !s.Covers("signature-agent") {
		return fmt.Errorf("%w: signature-agent", ErrMissingCover)
	}
	skew := int64(ClockSkew / time.Second)
	n := now.Unix()
	if s.Created > n+skew {
		return ErrTimeWindow
	}
	if s.Expires != 0 {
		if n > s.Expires+skew {
			return ErrTimeWindow
		}
	} else if n-s.Created > skew {
		return ErrTimeWindow
	}
	return nil
}

// AgentHost extracts the agent host from a Signature-Agent field value: an
// sf-string ("https://agent.example"), a dictionary member (sig1="https://...")
// or a bare URL / host. It returns a lowercase hostname without port, or an
// error for IP literals, userinfo, ports and anything that is not a DNS name.
func AgentHost(v string) (string, error) {
	v = strings.TrimSpace(v)
	raw := v
	switch {
	case strings.HasPrefix(v, `"`):
		p := &sfParser{s: v}
		it, err := p.item()
		if err != nil || it.Kind != 's' || p.i != len(v) {
			return "", errSF
		}
		raw = it.Str
	case strings.Contains(v, `="`):
		d, err := parseDict(v)
		if err != nil || len(d) == 0 || d[0].IsList || d[0].Item.Kind != 's' {
			return "", errSF
		}
		raw = d[0].Item.Str
	}
	raw = strings.TrimPrefix(raw, "https://")
	if i := strings.IndexAny(raw, "/?#"); i >= 0 {
		raw = raw[:i]
	}
	return ValidHost(raw)
}

// ValidHost lowercases h and checks that it is a plausible public DNS name:
// labels of [a-z0-9-], at least one dot, no port, no userinfo, not an IP literal.
func ValidHost(h string) (string, error) {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if h == "" || len(h) > 253 || !strings.Contains(h, ".") {
		return "", errors.New("botauth: invalid agent host")
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return "", errors.New("botauth: agent host is an IP literal")
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("botauth: invalid agent host")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", errors.New("botauth: invalid agent host")
			}
		}
	}
	return h, nil
}

// JWK is an Ed25519 public key (RFC 8037) of a key directory.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Kid string `json:"kid,omitempty"`
}

// Public returns the Ed25519 public key.
func (k JWK) Public() (ed25519.PublicKey, error) {
	if k.Kty != "OKP" || k.Crv != "Ed25519" {
		return nil, ErrUnsupported
	}
	b, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, ErrBadSignature
	}
	return ed25519.PublicKey(b), nil
}

// Thumbprint returns the RFC 7638 JWK thumbprint (base64url SHA-256), which is the
// keyid Web Bot Auth signers use.
func (k JWK) Thumbprint() string {
	in := `{"crv":"` + k.Crv + `","kty":"` + k.Kty + `","x":"` + k.X + `"}`
	sum := sha256.Sum256([]byte(in))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// FindKey returns the key of keys whose thumbprint or kid equals keyID.
func FindKey(keys []JWK, keyID string) (ed25519.PublicKey, bool) {
	for _, k := range keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" {
			continue
		}
		if k.Kid == keyID || k.Thumbprint() == keyID {
			if pub, err := k.Public(); err == nil {
				return pub, true
			}
		}
	}
	return nil, false
}

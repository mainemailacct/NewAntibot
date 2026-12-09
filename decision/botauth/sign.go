package botauth

import (
	"crypto/ed25519"
	"encoding/base64"
	"strconv"
	"strings"
)

// SignParams describes a signature to create (used by tests and the harness).
type SignParams struct {
	Label      string
	Components []string // lowercase; e.g. "@authority", "signature-agent"
	Created    int64
	Expires    int64 // 0 = omit
	KeyID      string
	Tag        string // "" = Tag (web-bot-auth)
	Alg        string // "" = omit
}

// Sign returns the Signature-Input and Signature field values for m.
func Sign(m *Message, p SignParams, priv ed25519.PrivateKey) (signatureInput, signature string, err error) {
	var b strings.Builder
	b.WriteByte('(')
	for i, c := range p.Components {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(`"` + c + `"`)
	}
	b.WriteByte(')')
	b.WriteString(";created=" + strconv.FormatInt(p.Created, 10))
	if p.Expires != 0 {
		b.WriteString(";expires=" + strconv.FormatInt(p.Expires, 10))
	}
	b.WriteString(`;keyid="` + p.KeyID + `"`)
	if p.Alg != "" {
		b.WriteString(`;alg="` + p.Alg + `"`)
	}
	tag := p.Tag
	if tag == "" {
		tag = Tag
	}
	b.WriteString(`;tag="` + tag + `"`)
	s := Signature{Components: p.Components, paramsRaw: b.String()}
	base, err := s.Base(m)
	if err != nil {
		return "", "", err
	}
	label := p.Label
	if label == "" {
		label = "sig1"
	}
	sig := ed25519.Sign(priv, base)
	return label + "=" + b.String(), label + "=:" + base64.StdEncoding.EncodeToString(sig) + ":", nil
}

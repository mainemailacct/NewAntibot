package botauth

import (
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
)

// A minimal RFC 8941 Structured Field parser, just enough for the Signature,
// Signature-Input and Signature-Agent dictionaries.

var errSF = errors.New("botauth: malformed structured field")

// sfParam is one parameter; exactly one of Str/Int/Bool/Bytes is meaningful per Kind.
type sfParam struct {
	Name string
	Kind byte // 's' string, 'i' integer, 't' token, 'b' boolean, 'x' byte sequence
	Str  string
	Int  int64
}

// sfItem is a bare item with parameters.
type sfItem struct {
	Kind   byte
	Str    string // string, token or decoded bytes
	Int    int64
	Params []sfParam
}

// sfMember is a dictionary member: either a single Item or an inner list.
type sfMember struct {
	Name    string
	IsList  bool
	Item    sfItem
	List    []sfItem
	Params  []sfParam // parameters of the inner list
	rawList string    // the serialized inner list incl. parameters (signature-params value)
}

type sfParser struct {
	s string
	i int
}

func (p *sfParser) skipSP() {
	for p.i < len(p.s) && p.s[p.i] == ' ' {
		p.i++
	}
}

func (p *sfParser) skipOWS() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

func isKeyStart(c byte) bool { return c == '*' || (c >= 'a' && c <= 'z') }
func isKeyChar(c byte) bool {
	return isKeyStart(c) || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
}

func (p *sfParser) key() (string, error) {
	if p.i >= len(p.s) || !isKeyStart(p.s[p.i]) {
		return "", errSF
	}
	st := p.i
	for p.i < len(p.s) && isKeyChar(p.s[p.i]) {
		p.i++
	}
	return p.s[st:p.i], nil
}

func (p *sfParser) bareItem() (sfItem, error) {
	if p.i >= len(p.s) {
		return sfItem{}, errSF
	}
	c := p.s[p.i]
	switch {
	case c == '"':
		p.i++
		var b strings.Builder
		for p.i < len(p.s) {
			ch := p.s[p.i]
			p.i++
			switch {
			case ch == '\\':
				if p.i >= len(p.s) || (p.s[p.i] != '"' && p.s[p.i] != '\\') {
					return sfItem{}, errSF
				}
				b.WriteByte(p.s[p.i])
				p.i++
			case ch == '"':
				return sfItem{Kind: 's', Str: b.String()}, nil
			case ch < 0x20 || ch > 0x7e:
				return sfItem{}, errSF
			default:
				b.WriteByte(ch)
			}
		}
		return sfItem{}, errSF
	case c == ':':
		p.i++
		end := strings.IndexByte(p.s[p.i:], ':')
		if end < 0 {
			return sfItem{}, errSF
		}
		raw := p.s[p.i : p.i+end]
		p.i += end + 1
		b, err := base64.StdEncoding.DecodeString(raw)
		if err != nil {
			return sfItem{}, errSF
		}
		return sfItem{Kind: 'x', Str: string(b)}, nil
	case c == '?':
		if p.i+1 >= len(p.s) || (p.s[p.i+1] != '0' && p.s[p.i+1] != '1') {
			return sfItem{}, errSF
		}
		v := int64(0)
		if p.s[p.i+1] == '1' {
			v = 1
		}
		p.i += 2
		return sfItem{Kind: 'b', Int: v}, nil
	case c == '-' || (c >= '0' && c <= '9'):
		st := p.i
		p.i++
		for p.i < len(p.s) && ((p.s[p.i] >= '0' && p.s[p.i] <= '9') || p.s[p.i] == '.') {
			p.i++
		}
		n, err := strconv.ParseInt(p.s[st:p.i], 10, 64)
		if err != nil {
			return sfItem{}, errSF // decimals are not used by any field we parse
		}
		return sfItem{Kind: 'i', Int: n}, nil
	case c == '*' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
		st := p.i
		for p.i < len(p.s) && (p.s[p.i] == ':' || p.s[p.i] == '/' || isTchar(p.s[p.i])) {
			p.i++
		}
		return sfItem{Kind: 't', Str: p.s[st:p.i]}, nil
	}
	return sfItem{}, errSF
}

func isTchar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

func (p *sfParser) params() ([]sfParam, error) {
	var out []sfParam
	for p.i < len(p.s) && p.s[p.i] == ';' {
		p.i++
		p.skipSP()
		k, err := p.key()
		if err != nil {
			return nil, err
		}
		pr := sfParam{Name: k, Kind: 'b', Int: 1}
		if p.i < len(p.s) && p.s[p.i] == '=' {
			p.i++
			it, err := p.bareItem()
			if err != nil {
				return nil, err
			}
			pr.Kind, pr.Str, pr.Int = it.Kind, it.Str, it.Int
		}
		out = append(out, pr)
	}
	return out, nil
}

func (p *sfParser) item() (sfItem, error) {
	it, err := p.bareItem()
	if err != nil {
		return it, err
	}
	it.Params, err = p.params()
	return it, err
}

func (p *sfParser) innerList() ([]sfItem, error) {
	if p.i >= len(p.s) || p.s[p.i] != '(' {
		return nil, errSF
	}
	p.i++
	var out []sfItem
	for {
		p.skipSP()
		if p.i >= len(p.s) {
			return nil, errSF
		}
		if p.s[p.i] == ')' {
			p.i++
			return out, nil
		}
		it, err := p.item()
		if err != nil {
			return nil, err
		}
		out = append(out, it)
	}
}

// parseDict parses an RFC 8941 dictionary. Duplicate keys: the last wins.
func parseDict(s string) ([]sfMember, error) {
	p := &sfParser{s: s}
	p.skipSP()
	var out []sfMember
	for p.i < len(p.s) {
		k, err := p.key()
		if err != nil {
			return nil, err
		}
		m := sfMember{Name: k}
		if p.i < len(p.s) && p.s[p.i] == '=' {
			p.i++
			if p.i < len(p.s) && p.s[p.i] == '(' {
				st := p.i
				m.IsList = true
				if m.List, err = p.innerList(); err != nil {
					return nil, err
				}
				if m.Params, err = p.params(); err != nil {
					return nil, err
				}
				m.rawList = p.s[st:p.i]
			} else if m.Item, err = p.item(); err != nil {
				return nil, err
			}
		} else {
			m.Item = sfItem{Kind: 'b', Int: 1}
			if m.Params, err = p.params(); err != nil {
				return nil, err
			}
		}
		replaced := false
		for i := range out {
			if out[i].Name == k {
				out[i], replaced = m, true
			}
		}
		if !replaced {
			out = append(out, m)
		}
		p.skipOWS()
		if p.i >= len(p.s) {
			break
		}
		if p.s[p.i] != ',' {
			return nil, errSF
		}
		p.i++
		p.skipOWS()
		if p.i >= len(p.s) {
			return nil, errSF
		}
	}
	return out, nil
}

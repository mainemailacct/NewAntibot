// Package variant is the edge side of the polymorphic sensor (architecture 16.3). A sensor build ships N variants; every variant renames
// every payload key path and carries its own bytecode-VM program. The server-only files variants/<id>.json hold the field-name map and the
// canonical program; this package loads them, maps a variant's wire payload back to the canonical names, and checks the VM token the sensor
// computed over SHA-256 of the canonical payload JSON and the ticket id. Nothing here is ever served to a client.
package variant

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

// DynamicPaths are containers whose member names are data (probe timings): their children are neither renamed nor validated.
var DynamicPaths = map[string]bool{"perf.probes": true}

// Errors returned by Check; any of them makes the sensor phase `sensor_status = invalid`.
var (
	ErrPayload  = errors.New("variant: malformed payload")
	ErrUnmapped = errors.New("variant: unknown field name for this variant")
	ErrNoToken  = errors.New("variant: missing vm token")
	ErrWrongVar = errors.New("variant: vm variant does not match the ticket")
	ErrBadToken = errors.New("variant: bad vm token")
)

// File is the on-disk form of variants/<id>.json.
type File struct {
	ID      int               `json:"id"`
	Seed    uint32            `json:"seed"`
	Map     map[string]string `json:"map"`     // original dotted key path -> variant field name
	Program []int64           `json:"program"` // canonical opcodes (the shipped encoding differs per variant; see Perm)
	Perm    []int             `json:"perm"`    // perm[canonical] = shipped opcode (informational)
}

// Variant is a loaded variant.
type Variant struct {
	ID      int
	program []int64
	// rev[parentPath][wireName] = original key, for every object path.
	rev map[string]map[string]string
}

// New validates f and builds the reverse tables. Two paths of one parent mapping to the same name is an error.
func New(f File) (*Variant, error) {
	if len(f.Map) == 0 || len(f.Program) == 0 || len(f.Program) > 1<<16 {
		return nil, fmt.Errorf("variant %d: empty map or program", f.ID)
	}
	v := &Variant{ID: f.ID, program: f.Program, rev: make(map[string]map[string]string, 32)}
	for path, name := range f.Map {
		if name == "" || len(name) > 32 {
			return nil, fmt.Errorf("variant %d: bad name for %q", f.ID, path)
		}
		parent, key := "", path
		if i := strings.LastIndexByte(path, '.'); i >= 0 {
			parent, key = path[:i], path[i+1:]
		}
		m := v.rev[parent]
		if m == nil {
			m = make(map[string]string, 8)
			v.rev[parent] = m
		}
		if _, dup := m[name]; dup {
			return nil, fmt.Errorf("variant %d: duplicate name %q under %q", f.ID, name, parent)
		}
		m[name] = key
	}
	// Sanity: the program must run on a typical input (catches a corrupt file at load time, not on the first visitor).
	if _, err := RunVM(v.program, make([]byte, 54), identityDecode(f.Perm)); err != nil {
		return nil, fmt.Errorf("variant %d: program does not run: %w", f.ID, err)
	}
	return v, nil
}

// identityDecode: the stored program is canonical, so no decoding is needed.
func identityDecode(_ []int) []int { return nil }

// Load reads variants/<id>.json for the given ids from dir (the sensor dist directory). A missing or invalid file is an error: the
// manifest promised the variant, so the edge must not serve a script it cannot validate.
func Load(dir string, ids []int) (map[int]*Variant, error) {
	out := make(map[int]*Variant, len(ids))
	for _, id := range ids {
		raw, err := os.ReadFile(filepath.Join(dir, "variants", fmt.Sprintf("%d.json", id)))
		if err != nil {
			return nil, err
		}
		var f File
		if err := json.Unmarshal(raw, &f); err != nil {
			return nil, fmt.Errorf("variant %d: %w", id, err)
		}
		if f.ID != id {
			return nil, fmt.Errorf("variant %d: file declares id %d", id, f.ID)
		}
		v, err := New(f)
		if err != nil {
			return nil, err
		}
		out[id] = v
	}
	return out, nil
}

// Check maps the variant's wire payload (decrypted JSON, renamed keys) back to the canonical field names, verifies `vm` (variant id and
// token over SHA-256 of the canonical payload without `vm`, plus the ticket id tid) and returns the original-name payload JSON, ready for the
// usual decoder. Unknown field names, a missing/wrong `vm` or a bad token return an error.
func (v *Variant) Check(wire []byte, tid string) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(wire))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, ErrPayload
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, ErrPayload
	}
	obj, ok := root.(map[string]any)
	if !ok {
		return nil, ErrPayload
	}
	orig, err := v.unmap(obj, "", 0)
	if err != nil {
		return nil, err
	}
	om := orig.(map[string]any)
	vm, _ := om["vm"].(map[string]any)
	if vm == nil {
		return nil, ErrNoToken
	}
	tok, _ := vm["tok"].(string)
	id, _ := vm["var"].(json.Number)
	if tok == "" {
		return nil, ErrNoToken
	}
	if id.String() != fmt.Sprint(v.ID) {
		return nil, ErrWrongVar
	}
	want, err := v.Token(om, tid)
	if err != nil {
		return nil, ErrBadToken
	}
	if subtle.ConstantTimeCompare([]byte(tok), []byte(want)) != 1 {
		return nil, ErrBadToken
	}
	b, err := json.Marshal(om)
	if err != nil {
		return nil, ErrPayload
	}
	return b, nil
}

// Token computes vm.tok for an original-name payload tree (its `vm` member is ignored) and a ticket id.
func (v *Variant) Token(payload map[string]any, tid string) (string, error) {
	var cb bytes.Buffer
	cb.Grow(4096)
	if err := writeCanonical(&cb, payload, true); err != nil {
		return "", err
	}
	d := sha256.Sum256(cb.Bytes())
	mem := make([]byte, 0, len(d)+len(tid))
	mem = append(mem, d[:]...)
	mem = append(mem, tid...)
	out, err := RunVM(v.program, mem, nil)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(out[:])[:22], nil
}

// maxDepth bounds recursion (the real payload is ~5 deep).
const maxDepth = 8

func (v *Variant) unmap(x any, path string, depth int) (any, error) {
	if depth > maxDepth {
		return nil, ErrPayload
	}
	switch t := x.(type) {
	case map[string]any:
		if DynamicPaths[path] {
			return t, nil
		}
		rev := v.rev[path]
		out := make(map[string]any, len(t))
		for k, c := range t {
			orig, ok := rev[k]
			if !ok {
				return nil, ErrUnmapped
			}
			p := orig
			if path != "" {
				p = path + "." + orig
			}
			uc, err := v.unmap(c, p, depth+1)
			if err != nil {
				return nil, err
			}
			out[orig] = uc
		}
		return out, nil
	case []any:
		out := make([]any, len(t))
		for i, c := range t {
			uc, err := v.unmap(c, path, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = uc
		}
		return out, nil
	default:
		return x, nil
	}
}

// writeCanonical writes the canonical payload JSON (see sensor/src/poly/canon.ts): keys sorted by UTF-16 code units, no whitespace,
// numbers as sent, JSON.stringify string escaping, no `vm` member at the top level.
func writeCanonical(b *bytes.Buffer, x any, top bool) error {
	switch t := x.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if t {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case json.Number:
		b.WriteString(string(t))
	case string:
		writeString(b, t)
	case []any:
		b.WriteByte('[')
		for i, c := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanonical(b, c, false); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			if top && k == "vm" {
				continue
			}
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return lessUTF16(keys[i], keys[j]) })
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeString(b, k)
			b.WriteByte(':')
			if err := writeCanonical(b, t[k], false); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return ErrPayload
	}
	return nil
}

const hexDigits = "0123456789abcdef"

func writeString(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20:
			b.WriteString(`\u00`)
			b.WriteByte(hexDigits[r>>4])
			b.WriteByte(hexDigits[r&15])
		default:
			var buf [utf8.UTFMax]byte
			n := utf8.EncodeRune(buf[:], r)
			b.Write(buf[:n])
		}
	}
	b.WriteByte('"')
}

// lessUTF16 orders strings by UTF-16 code units (JavaScript's default sort).
func lessUTF16(a, b string) bool {
	ai, bi := 0, 0
	for ai < len(a) && bi < len(b) {
		ra, na := utf8.DecodeRuneInString(a[ai:])
		rb, nb := utf8.DecodeRuneInString(b[bi:])
		ai, bi = ai+na, bi+nb
		if ra == rb {
			continue
		}
		ua, ub := firstUnit(ra), firstUnit(rb)
		if ua != ub {
			return ua < ub
		}
		return ra < rb // same lead surrogate: the trail decides, and runes order like their trails
	}
	return len(a)-ai < len(b)-bi
}

func firstUnit(r rune) rune {
	if r > 0xFFFF {
		return 0xD800 + ((r - 0x10000) >> 10)
	}
	return r
}

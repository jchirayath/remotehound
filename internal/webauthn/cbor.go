package webauthn

import (
	"errors"
	"fmt"
	"math"
	"unicode/utf8"
)

// CBOR (RFC 8949) decoder for the subset WebAuthn uses: attestationObject,
// COSE_Key and authenticator extension maps. It is deliberately strict and
// small, because its input comes from the browser:
//
//   - major types 0–5 and the simple values false/true/null/undefined;
//     tags, floats, indefinite lengths and reserved encodings are refused;
//   - every integer must fit in an int64;
//   - map keys must be integers or text strings, and must not repeat;
//   - text strings must be valid UTF-8;
//   - nesting depth, items per container and total input size are bounded,
//     and a declared length is checked against the bytes actually left
//     before anything is allocated, so a 9-byte header cannot ask for 2^64.
//
// Decoded values are: int64, []byte, string, []any, map[any]any (keys int64
// or string), bool, nil (null) and Undefined.

// Limits (all inputs are small: a COSE key is ~77 bytes, an attestation
// object with "none" ~300).
const (
	MaxCBORInput = 16 << 10 // bytes
	maxCBORDepth = 8
	maxCBORItems = 128 // entries in one array or map
)

// Undefined is CBOR's "undefined" simple value.
type undefined struct{}

// Undefined is the decoded value of CBOR simple value 23.
var Undefined = undefined{}

// ErrCBOR wraps every decoding failure.
var ErrCBOR = errors.New("cbor")

func cborErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrCBOR, fmt.Sprintf(format, a...))
}

type cborDecoder struct {
	b   []byte
	off int
}

// DecodeCBOR decodes the first CBOR data item in b and returns it with the
// number of bytes it occupied (the caller decides whether trailing bytes are
// allowed).
func DecodeCBOR(b []byte) (any, int, error) {
	if len(b) == 0 {
		return nil, 0, cborErr("empty input")
	}
	if len(b) > MaxCBORInput {
		return nil, 0, cborErr("input too large (%d bytes)", len(b))
	}
	d := &cborDecoder{b: b}
	v, err := d.item(0)
	if err != nil {
		return nil, 0, err
	}
	return v, d.off, nil
}

// DecodeCBORExact decodes b, which must hold exactly one data item.
func DecodeCBORExact(b []byte) (any, error) {
	v, n, err := DecodeCBOR(b)
	if err != nil {
		return nil, err
	}
	if n != len(b) {
		return nil, cborErr("%d trailing bytes", len(b)-n)
	}
	return v, nil
}

func (d *cborDecoder) left() int { return len(d.b) - d.off }

// head reads the initial byte and its argument.
func (d *cborDecoder) head() (major byte, arg uint64, info byte, err error) {
	if d.left() < 1 {
		return 0, 0, 0, cborErr("unexpected end of input")
	}
	ib := d.b[d.off]
	d.off++
	major, info = ib>>5, ib&0x1f
	switch {
	case info < 24:
		return major, uint64(info), info, nil
	case info <= 27:
		n := 1 << (info - 24) // 1, 2, 4, 8 bytes
		if d.left() < n {
			return 0, 0, 0, cborErr("truncated argument")
		}
		for i := 0; i < n; i++ {
			arg = arg<<8 | uint64(d.b[d.off+i])
		}
		d.off += n
		return major, arg, info, nil
	case info == 31:
		return 0, 0, 0, cborErr("indefinite-length items are not supported")
	default:
		return 0, 0, 0, cborErr("reserved additional information %d", info)
	}
}

func (d *cborDecoder) item(depth int) (any, error) {
	if depth > maxCBORDepth {
		return nil, cborErr("nesting deeper than %d", maxCBORDepth)
	}
	major, arg, info, err := d.head()
	if err != nil {
		return nil, err
	}
	switch major {
	case 0: // unsigned integer
		if arg > math.MaxInt64 {
			return nil, cborErr("integer out of range")
		}
		return int64(arg), nil
	case 1: // negative integer: -1 - arg
		if arg > math.MaxInt64 {
			return nil, cborErr("integer out of range")
		}
		return -1 - int64(arg), nil
	case 2, 3: // byte string, text string
		if arg > uint64(d.left()) {
			return nil, cborErr("string length %d exceeds the %d bytes left", arg, d.left())
		}
		n := int(arg)
		raw := d.b[d.off : d.off+n]
		d.off += n
		if major == 3 {
			if !utf8.Valid(raw) {
				return nil, cborErr("text string is not valid UTF-8")
			}
			return string(raw), nil
		}
		return append(make([]byte, 0, n), raw...), nil
	case 4: // array
		n, err := d.count(arg, 1)
		if err != nil {
			return nil, err
		}
		out := make([]any, 0, n)
		for i := 0; i < n; i++ {
			v, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case 5: // map
		n, err := d.count(arg, 2)
		if err != nil {
			return nil, err
		}
		out := make(map[any]any, n)
		for i := 0; i < n; i++ {
			k, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			switch k.(type) {
			case int64, string:
			default:
				return nil, cborErr("map key of type %T is not supported", k)
			}
			if _, dup := out[k]; dup {
				return nil, cborErr("duplicate map key %v", k)
			}
			v, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			out[k] = v
		}
		return out, nil
	case 6:
		return nil, cborErr("tags are not supported")
	default: // 7: simple values and floats
		if info >= 24 {
			if info == 24 {
				return nil, cborErr("extended simple values are not supported")
			}
			return nil, cborErr("floating-point values are not supported")
		}
		switch arg {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22:
			return nil, nil
		case 23:
			return Undefined, nil
		}
		return nil, cborErr("unassigned simple value %d", arg)
	}
}

// count bounds a container's declared item count by the limit and by the
// bytes left (each entry needs at least perItem bytes).
func (d *cborDecoder) count(arg uint64, perItem int) (int, error) {
	if arg > maxCBORItems {
		return 0, cborErr("container with %d entries exceeds %d", arg, maxCBORItems)
	}
	if arg*uint64(perItem) > uint64(d.left()) {
		return 0, cborErr("container with %d entries cannot fit in %d bytes", arg, d.left())
	}
	return int(arg), nil
}

// ---- typed accessors ---------------------------------------------------------

func mapInt(m map[any]any, k int64) (int64, bool) {
	v, ok := m[k].(int64)
	return v, ok
}

func mapBytes(m map[any]any, k any) ([]byte, bool) {
	v, ok := m[k].([]byte)
	return v, ok
}

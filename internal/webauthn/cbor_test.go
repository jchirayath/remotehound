// @kind:unit
// @feature:passkeys
package webauthn

import (
	"bytes"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/jchirayath/remotehound/internal/webauthn/webauthntest"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 8949 Appendix A vectors for the subset we support.
func TestCBORAppendixAVectors(t *testing.T) {
	cases := []struct {
		hex  string
		want any
	}{
		{"00", int64(0)},
		{"01", int64(1)},
		{"0a", int64(10)},
		{"17", int64(23)},
		{"1818", int64(24)},
		{"1819", int64(25)},
		{"1864", int64(100)},
		{"1903e8", int64(1000)},
		{"1a000f4240", int64(1000000)},
		{"1b000000e8d4a51000", int64(1000000000000)},
		{"20", int64(-1)},
		{"29", int64(-10)},
		{"3863", int64(-100)},
		{"3903e7", int64(-1000)},
		{"f4", false},
		{"f5", true},
		{"f6", nil},
		{"f7", Undefined},
		{"40", []byte{}},
		{"4401020304", []byte{1, 2, 3, 4}},
		{"60", ""},
		{"6161", "a"},
		{"6449455446", "IETF"},
		{"62225c", "\"\\"},
		{"62c3bc", "ü"},
		{"63e6b0b4", "水"},
		{"80", []any{}},
		{"83010203", []any{int64(1), int64(2), int64(3)}},
		{"8301820203820405", []any{int64(1), []any{int64(2), int64(3)}, []any{int64(4), int64(5)}}},
		{"a0", map[any]any{}},
		{"a201020304", map[any]any{int64(1): int64(2), int64(3): int64(4)}},
		{"a26161016162820203", map[any]any{"a": int64(1), "b": []any{int64(2), int64(3)}}},
		{"826161a161626163", []any{"a", map[any]any{"b": "c"}}},
	}
	for _, c := range cases {
		got, err := DecodeCBORExact(unhex(t, c.hex))
		if err != nil {
			t.Errorf("%s: %v", c.hex, err)
			continue
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %#v, want %#v", c.hex, got, c.want)
		}
	}
}

func TestCBORRefusesWhatItDoesNotSupport(t *testing.T) {
	cases := map[string]string{
		"empty":                     "",
		"uint64 beyond int64":       "1bffffffffffffffff",
		"negint beyond int64":       "3bffffffffffffffff",
		"half float":                "f93c00",
		"single float":              "fa47c35000",
		"double float":              "fb3ff199999999999a",
		"tag (date string)":         "c074323031332d30332d32315432303a30343a30305a",
		"indefinite byte string":    "5f42010243030405ff",
		"indefinite array":          "9fff",
		"indefinite map":            "bf6346756ef563416d7421ff",
		"reserved info 28":          "1c",
		"extended simple value":     "f820",
		"unassigned simple value":   "f0",
		"truncated argument":        "19 01",
		"string longer than input":  "4501020304",
		"text not UTF-8":            "62c328",
		"array cannot fit":          "8505",
		"map cannot fit":            "a3 0102",
		"map key is a byte string":  "a1 4101 02",
		"map key is an array":       "a1 80 02",
		"duplicate map key":         "a2 0102 0103",
		"duplicate text key":        "a2 616101 616102",
		"huge declared byte length": "5bffffffffffffffff",
		"huge declared array":       "9bffffffffffffffff",
		"too many array entries":    "9900ff" + strings.Repeat("00", 255),
	}
	for name, h := range cases {
		if _, err := DecodeCBORExact(unhex(t, h)); err == nil || !errors.Is(err, ErrCBOR) {
			t.Errorf("%s: want a CBOR error, got %v", name, err)
		}
	}
}

func TestCBORTrailingBytesAndConsumedLength(t *testing.T) {
	b := unhex(t, "a201020304 ff")
	if _, err := DecodeCBORExact(b); err == nil {
		t.Fatal("trailing byte accepted by DecodeCBORExact")
	}
	_, n, err := DecodeCBOR(b)
	if err != nil || n != 5 {
		t.Fatalf("DecodeCBOR consumed %d, err %v; want 5", n, err)
	}
}

func TestCBORDepthIsBounded(t *testing.T) {
	ok := bytes.Repeat([]byte{0x81}, maxCBORDepth)
	ok = append(ok, 0x00)
	if _, err := DecodeCBORExact(ok); err != nil {
		t.Fatalf("depth %d refused: %v", maxCBORDepth, err)
	}
	deep := append(bytes.Repeat([]byte{0x81}, maxCBORDepth+1), 0x00)
	if _, err := DecodeCBORExact(deep); err == nil {
		t.Fatal("over-deep nesting accepted")
	}
	// Deep maps too (each level a one-entry map keyed 0).
	m := []byte{}
	for i := 0; i < 50; i++ {
		m = append(m, 0xa1, 0x00)
	}
	m = append(m, 0x00)
	if _, err := DecodeCBORExact(m); err == nil {
		t.Fatal("deep map nesting accepted")
	}
}

func TestCBORInputSizeIsBounded(t *testing.T) {
	big := append(webauthntest.Head(2, MaxCBORInput), make([]byte, MaxCBORInput)...)
	if _, err := DecodeCBORExact(big); err == nil {
		t.Fatal("oversize input accepted")
	}
}

func TestCBORRoundTripsTheTestEncoder(t *testing.T) {
	v := map[any]any{int64(1): int64(2), int64(-3): []byte{9, 9}, "fmt": "none", "n": []any{true, false, nil, int64(-1000)}}
	got, err := DecodeCBORExact(webauthntest.Encode(v))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, v) {
		t.Fatalf("got %#v", got)
	}
}

// FuzzDecodeCBOR: never panics, never reads past the input, and anything it
// accepts re-encodes (via the test encoder) to something it accepts again
// with the same value.
func FuzzDecodeCBOR(f *testing.F) {
	for _, s := range []string{"00", "a201020304", "a26161016162820203", "5f42010243030405ff", "9bffffffffffffffff", "f7", "62c3bc"} {
		f.Add(unhex(f, s))
	}
	a := webauthntest.New(webauthntest.ES256)
	f.Add(a.COSEKey())
	_, att := a.Create(webauthntest.Options{Origin: "https://rh.example.com", RPID: "rh.example.com", Challenge: []byte("c")})
	f.Add(att)
	f.Fuzz(func(t *testing.T, b []byte) {
		v, n, err := DecodeCBOR(b)
		if err != nil {
			return
		}
		if n <= 0 || n > len(b) {
			t.Fatalf("consumed %d of %d", n, len(b))
		}
		if !encodable(v) {
			return
		}
		again, err := DecodeCBORExact(webauthntest.Encode(v))
		if err != nil {
			t.Fatalf("re-encoded value refused: %v", err)
		}
		if !reflect.DeepEqual(again, v) {
			t.Fatalf("round trip changed the value: %#v vs %#v", v, again)
		}
	})
}

func encodable(v any) bool {
	switch x := v.(type) {
	case undefined:
		return false
	case []any:
		for _, e := range x {
			if !encodable(e) {
				return false
			}
		}
	case map[any]any:
		for _, e := range x {
			if !encodable(e) {
				return false
			}
		}
	}
	return true
}

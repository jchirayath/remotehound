package integrity

// @feature:security

import (
	"crypto/hmac"
	"crypto/sha256"
	"slices"
	"strings"
	"testing"
)

func testMAC(key string) MAC {
	return func(b []byte) []byte { m := hmac.New(sha256.New, []byte(key)); m.Write(b); return m.Sum(nil) }
}

// @kind:unit
// A fingerprint never shows the value, differs for set-but-empty and unset,
// and Compare names exactly what changed; a new key changes everything and
// says so.
func TestFingerprintAndCompare(t *testing.T) {
	env := map[string]string{"RH_A": "secret-value", "RH_B": "", "RH_C": "x", "RH_D": "y"}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	names := []string{"RH_A", "RH_B", "RH_C", "RH_D", "RH_UNSET"}
	a := Fingerprint(names, lookup, testMAC("k1"), map[string][]byte{"guacamole key (resolved)": []byte("g")})
	for n, v := range a {
		if strings.Contains(v, "secret") || len(v) != 24 {
			t.Fatalf("%s fingerprint %q", n, v)
		}
	}
	if a["RH_B"] == a["RH_UNSET"] {
		t.Fatal("set-but-empty and unset look the same")
	}
	if d := Compare(a, a); !d.Empty() || d.AllChanged {
		t.Fatalf("same start differs: %+v", d)
	}

	env["RH_A"] = "rotated"
	delete(env, "RH_C")
	b := Fingerprint(append(names, "RH_NEW"), lookup, testMAC("k1"), nil)
	d := Compare(a, b)
	if !slices.Equal(d.Changed, []string{"RH_A", "RH_C"}) || !slices.Equal(d.Added, []string{"RH_NEW"}) ||
		!slices.Equal(d.Removed, []string{"guacamole key (resolved)"}) || d.AllChanged {
		t.Fatalf("diff: %+v", d)
	}
	if d := Compare(b, Fingerprint(append(names, "RH_NEW"), lookup, testMAC("k2"), nil)); !d.AllChanged {
		t.Fatalf("a new server key is not reported as such: %+v", d)
	}
}

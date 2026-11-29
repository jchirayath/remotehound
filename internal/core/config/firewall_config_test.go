package config

// @feature:firewall

import (
	"strings"
	"testing"
)

func fwEnv(kv map[string]string) func(string) (string, bool) {
	base := map[string]string{"RH_FIREWALL_TOKEN": strings.Repeat("ab", 32)}
	for k, v := range kv {
		base[k] = v
	}
	return func(k string) (string, bool) { v, ok := base[k]; return v, ok }
}

func TestLoadFirewallDefaultsAreSafe(t *testing.T) {
	c, err := LoadFirewall(fwEnv(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != "monitor" || c.Listen != "172.29.0.1:9092" || c.Profiles != "tunnel=tcp/2222" {
		t.Fatalf("defaults: %+v", c)
	}
}

func TestLoadFirewallRefuses(t *testing.T) {
	for name, kv := range map[string]map[string]string{
		"wildcard v4":  {"RH_FIREWALL_LISTEN": "0.0.0.0:9092"},
		"wildcard v6":  {"RH_FIREWALL_LISTEN": "[::]:9092"},
		"port only":    {"RH_FIREWALL_LISTEN": ":9092"},
		"host name":    {"RH_FIREWALL_LISTEN": "localhost:9092"},
		"bad mode":     {"RH_FIREWALL_MODE": "block"},
		"relative nft": {"RH_FIREWALL_NFT": "nft"},
		"no token":     {"RH_FIREWALL_TOKEN": ""},
	} {
		if _, err := LoadFirewall(fwEnv(kv)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

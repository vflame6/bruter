package utils

import "testing"

// Modules set fields of the configuration they are given, a server name for
// one, and run side by side: each has to get a copy of its own.
func TestGetTLSConfigHandsOutACopy(t *testing.T) {
	cfg1 := GetTLSConfig()
	cfg1.ServerName = "example.com"

	cfg2 := GetTLSConfig()
	if cfg2.ServerName == "example.com" {
		t.Error("mutating a clone should not affect subsequent clones")
	}
}

package main

import (
	"strings"
	"testing"

	"github.com/vflame6/bruter/scanner/modules"
)

func TestMissingCredentialsAsksOnlyForWhatTheModuleReads(t *testing.T) {
	cases := []struct {
		name    string
		command string
		have    credentialInputs
		want    string // a fragment of the complaint; "" means the inputs are enough
	}{
		// Ordinary modules need both halves, or something that supplies them.
		{"ssh with both", "ssh", credentialInputs{username: "root", password: "toor"}, ""},
		{"ssh with only a password", "ssh", credentialInputs{password: "toor"}, "--username and --password"},
		{"ssh with only a username", "ssh", credentialInputs{username: "root"}, "--username and --password"},
		{"ssh with a combo file", "ssh", credentialInputs{combo: "pairs.txt"}, ""},
		{"ssh with defaults", "ssh", credentialInputs{defaults: true}, ""},
		{"ssh with vulns only", "ssh", credentialInputs{vulns: true}, ""},
		{"ssh with a mutation and users", "ssh", credentialInputs{username: "users.txt", mutation: true}, ""},
		{"ssh with a mutation and no users", "ssh", credentialInputs{password: "toor", mutation: true}, "require --username"},

		// A protocol without user names must not ask for one.
		{"snmp with only a password", "snmp", credentialInputs{password: "public"}, ""},
		{"vnc with only a password", "vnc", credentialInputs{password: "passwords.txt"}, ""},
		{"vnc with nothing", "vnc", credentialInputs{}, "has no usernames and needs --password"},
		{"vnc with only a username", "vnc", credentialInputs{username: "root"}, "has no usernames and needs --password"},
		{"vnc with defaults", "vnc", credentialInputs{defaults: true}, ""},
		// Mutations turn usernames into passwords, so a username list plus a
		// mutation flag is a password source for these modules too.
		{"snmp with users as passwords", "snmp", credentialInputs{username: "words.txt", mutation: true}, ""},
		{"vnc with a mutation and no users", "vnc", credentialInputs{password: "x", mutation: true}, "require --username"},

		// An enumeration module reads only the account.
		{"kerberos-enum with only users", "kerberos-enum", credentialInputs{username: "users.txt"}, ""},
		{"kerberos-enum with nothing", "kerberos-enum", credentialInputs{}, "enumerates accounts"},
		{"kerberos-enum with only a password", "kerberos-enum", credentialInputs{password: "x"}, "enumerates accounts"},

		// "all" runs whatever the scan file names, so it takes the general rule.
		{"all with defaults", "all", credentialInputs{defaults: true}, ""},
		{"all with nothing", "all", credentialInputs{}, "--username and --password"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := missingCredentials(tc.command, modules.Modules[tc.command], tc.have)
			switch {
			case tc.want == "" && got != "":
				t.Errorf("complained %q, want the inputs accepted", got)
			case tc.want != "" && !strings.Contains(got, tc.want):
				t.Errorf("complaint = %q, want it to contain %q", got, tc.want)
			}
		})
	}
}

// Every module flagged as having no user names really is one of the protocols
// that authenticate with a shared secret alone.
func TestPasswordOnlyModulesAreTheOnesWithoutUserNames(t *testing.T) {
	want := map[string]bool{"cobaltstrike": true, "radmin": true, "s7": true, "snmp": true, "vnc": true}

	for name, module := range modules.Modules {
		if module.PasswordOnly != want[name] {
			t.Errorf("%s: PasswordOnly = %v, want %v", name, module.PasswordOnly, want[name])
		}
		if module.PasswordOnly && module.DefaultUsername != "" {
			t.Errorf("%s has no user names but a default username %q", name, module.DefaultUsername)
		}
	}
}

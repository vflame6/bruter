package modules

import (
	"net"
	"strings"
	"testing"
)

func TestValidRealmRejectsConfigInjection(t *testing.T) {
	// The realm is interpolated into a generated krb5.conf, so a value
	// carrying a newline could append directives of its own.
	bad := []string{
		"",
		"CORP.LOCAL\n kdc = attacker.example",
		"CORP LOCAL",
		"CORP.LOCAL}",
		"CORP.LOCAL\r\n[realms]",
		"CORP=LOCAL",
		"CORP/LOCAL",
		strings.Repeat("A", 256),
	}
	for _, realm := range bad {
		if validRealm(realm) {
			t.Errorf("validRealm(%q) = true, want false", realm)
		}
	}

	good := []string{"CORP.LOCAL", "corp-ad.example.com", "AD_1.TEST", "EXAMPLE"}
	for _, realm := range good {
		if !validRealm(realm) {
			t.Errorf("validRealm(%q) = false, want true", realm)
		}
	}
}

func TestSplitPrincipal(t *testing.T) {
	withDomain := &Target{IP: net.ParseIP("10.0.0.1"), Port: 88}
	withDomain.SetExtra(TargetDomainKey, "corp.local")

	bare := &Target{IP: net.ParseIP("10.0.0.1"), Port: 88}

	cases := []struct {
		name      string
		username  string
		target    *Target
		wantUser  string
		wantRealm string
		wantErr   bool
	}{
		{name: "user@realm, the realm in capitals", username: "alice@corp.local", target: bare, wantUser: "alice", wantRealm: "CORP.LOCAL"},
		{name: "realm backslash user", username: `CORP.LOCAL\alice`, target: bare, wantUser: "alice", wantRealm: "CORP.LOCAL"},
		{name: "bare name uses --domain", username: "alice", target: withDomain, wantUser: "alice", wantRealm: "CORP.LOCAL"},
		{name: "username realm wins over --domain", username: "alice@other.example", target: withDomain, wantUser: "alice", wantRealm: "OTHER.EXAMPLE"},
		// A UPN can contain more than one @; the realm is what follows the last.
		{name: "the realm follows the last @", username: "first.last@sub@corp.local", target: bare, wantUser: "first.last@sub", wantRealm: "CORP.LOCAL"},
		{name: "bare name without --domain fails", username: "alice", target: bare, wantErr: true},
		{name: "empty username fails", username: "@corp.local", target: bare, wantErr: true},
		{name: "unsafe realm fails", username: "alice@corp local", target: bare, wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			user, realm, err := splitPrincipal(tc.username, tc.target)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("splitPrincipal(%q) = (%q, %q, nil), want an error", tc.username, user, realm)
				}
				return
			}
			if err != nil {
				t.Fatalf("splitPrincipal(%q): %v", tc.username, err)
			}
			if user != tc.wantUser || realm != tc.wantRealm {
				t.Errorf("splitPrincipal(%q) = (%q, %q), want (%q, %q)",
					tc.username, user, realm, tc.wantUser, tc.wantRealm)
			}
		})
	}
}

package scanner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/vflame6/bruter/scanner/modules"
	"github.com/vflame6/bruter/wordlists"
)

// writeList writes a wordlist file and returns its path.
func writeList(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

func pair(username, password string) modules.Credential {
	return modules.Credential{Username: username, Password: password}
}

// loaded runs loadCredentials on the given options and returns them.
func loaded(opts Options) *Options {
	s := newTestScanner(&opts)
	s.loadCredentials()
	return s.Opts
}

func TestLoadCredentialsReadsFilesAndLiterals(t *testing.T) {
	users := writeList(t, "users.txt", "root\nadmin\n")
	passwords := writeList(t, "passwords.txt", "toor\nhunter2\n")

	fromFiles := loaded(Options{Usernames: users, Passwords: passwords})
	if want := []string{"root", "admin"}; !reflect.DeepEqual(fromFiles.UsernameList, want) {
		t.Errorf("usernames from a file = %v, want %v", fromFiles.UsernameList, want)
	}
	if want := []string{"toor", "hunter2"}; !reflect.DeepEqual(fromFiles.PasswordList, want) {
		t.Errorf("passwords from a file = %v, want %v", fromFiles.PasswordList, want)
	}

	// A value that names no file is the credential itself.
	literal := loaded(Options{Usernames: "root", Passwords: "toor"})
	if want := []string{"root"}; !reflect.DeepEqual(literal.UsernameList, want) {
		t.Errorf("literal username = %v, want %v", literal.UsernameList, want)
	}
	if want := []string{"toor"}; !reflect.DeepEqual(literal.PasswordList, want) {
		t.Errorf("literal password = %v, want %v", literal.PasswordList, want)
	}
}

func TestLoadCredentialsAppendsBuiltInsAfterTheSuppliedOnes(t *testing.T) {
	opts := loaded(Options{Usernames: "svc-backup", Passwords: "Winter2026", Defaults: true})

	wantUsers := slices.Concat([]string{"svc-backup"}, wordlists.DefaultUsernames)
	if !reflect.DeepEqual(opts.UsernameList, wantUsers) {
		t.Errorf("usernames = %d entries starting %v, want the supplied one followed by the %d built-ins",
			len(opts.UsernameList), head(opts.UsernameList), len(wordlists.DefaultUsernames))
	}
	wantPasswords := slices.Concat([]string{"Winter2026"}, wordlists.DefaultPasswords)
	if !reflect.DeepEqual(opts.PasswordList, wantPasswords) {
		t.Errorf("passwords = %d entries starting %v, want the supplied one followed by the %d built-ins",
			len(opts.PasswordList), head(opts.PasswordList), len(wordlists.DefaultPasswords))
	}
}

func head(list []string) []string {
	if len(list) > 3 {
		return list[:3]
	}
	return list
}

func TestLoadCredentialsParsesComboLines(t *testing.T) {
	combo := writeList(t, "combo.txt", "root:toor\nno-separator\nadmin:pa:ss\n:onlypass\nuser:\n")

	opts := loaded(Options{Combo: combo})

	// Only the first colon separates, so a password may contain one; a line
	// with no colon at all is not a pair.
	want := []modules.Credential{
		pair("root", "toor"),
		pair("admin", "pa:ss"),
		pair("", "onlypass"),
		pair("user", ""),
	}
	if !reflect.DeepEqual(opts.ComboList, want) {
		t.Errorf("combo pairs = %+v, want %+v", opts.ComboList, want)
	}
}

func TestLoadCredentialsPutsMutationsAheadOfTheComboFile(t *testing.T) {
	combo := writeList(t, "combo.txt", "svc:Winter2026\n")

	opts := loaded(Options{
		Usernames: writeList(t, "users.txt", "root\nadmin\n"),
		Combo:     combo,
		Blank:     true, UserAsPass: true, Reversed: true,
	})

	want := []modules.Credential{
		pair("root", ""), pair("root", "root"), pair("root", "toor"),
		pair("admin", ""), pair("admin", "admin"), pair("admin", "nimda"),
		pair("svc", "Winter2026"),
	}
	if !reflect.DeepEqual(opts.ComboList, want) {
		t.Errorf("combo pairs = %+v, want %+v", opts.ComboList, want)
	}
}

func TestLoadCredentialsTreatsSSHKeyPasswordsAsKeyFiles(t *testing.T) {
	key := writeList(t, "id_test", "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n")
	keyList := writeList(t, "keys.txt", "/keys/a\n/keys/b\n")

	// A key file is one credential: the path, not its lines.
	single := loaded(Options{Command: "sshkey", Usernames: "root", Passwords: key})
	if want := []string{key}; !reflect.DeepEqual(single.PasswordList, want) {
		t.Errorf("key file loaded as %v, want %v", single.PasswordList, want)
	}

	// Any other file is a list of key paths.
	list := loaded(Options{Command: "sshkey", Usernames: "root", Passwords: keyList})
	if want := []string{"/keys/a", "/keys/b"}; !reflect.DeepEqual(list.PasswordList, want) {
		t.Errorf("key list loaded as %v, want %v", list.PasswordList, want)
	}

	// --defaults adds the embedded known-bad keys, not the password wordlist.
	withDefaults := loaded(Options{Command: "sshkey", Usernames: "root", Passwords: key, Defaults: true})
	wantKeys := slices.Concat([]string{key}, wordlists.DefaultSSHKeys)
	if !reflect.DeepEqual(withDefaults.PasswordList, wantKeys) {
		t.Errorf("sshkey with defaults loaded %d entries, want the key file followed by %d embedded keys",
			len(withDefaults.PasswordList), len(wordlists.DefaultSSHKeys))
	}
}

// TestLoadCredentialsIsTheSameInVulnsOnlyMode: --vulns without --defaults skips
// the wordlist pass, but what it loads has to match every other mode, because
// the dashboard and the probe read the same lists.
func TestLoadCredentialsIsTheSameInVulnsOnlyMode(t *testing.T) {
	key := writeList(t, "id_test", "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n")
	combo := writeList(t, "combo.txt", "svc:Winter2026\n")

	base := Options{Command: "sshkey", Usernames: "root", Passwords: key, Combo: combo, Blank: true}
	plain := loaded(base)

	vulnsOnly := base
	vulnsOnly.Vulns = true
	got := loaded(vulnsOnly)

	if !reflect.DeepEqual(got.UsernameList, plain.UsernameList) {
		t.Errorf("usernames = %v, want %v", got.UsernameList, plain.UsernameList)
	}
	if !reflect.DeepEqual(got.PasswordList, plain.PasswordList) {
		t.Errorf("passwords = %v, want %v", got.PasswordList, plain.PasswordList)
	}
	if !reflect.DeepEqual(got.ComboList, plain.ComboList) {
		t.Errorf("combo pairs = %+v, want %+v", got.ComboList, plain.ComboList)
	}
}

func TestAllModeKeepsKeysAndPasswordsApart(t *testing.T) {
	key := writeList(t, "id_test", "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n")

	// In all mode one -p value serves every module: password modules read it
	// as a wordlist, sshkey reads it as a key file.
	s := newTestScanner(&Options{Passwords: key, Defaults: true})
	s.loadCredentials()
	passwords, keys := s.Opts.PasswordList, s.sshKeyList()

	keyLines := []string{"-----BEGIN OPENSSH PRIVATE KEY-----", "AAAA", "-----END OPENSSH PRIVATE KEY-----"}
	if want := slices.Concat(keyLines, wordlists.DefaultPasswords); !reflect.DeepEqual(passwords, want) {
		t.Errorf("password list has %d entries starting %v, want the file's lines followed by the built-ins", len(passwords), head(passwords))
	}
	if want := slices.Concat([]string{key}, wordlists.DefaultSSHKeys); !reflect.DeepEqual(keys, want) {
		t.Errorf("key list has %d entries, want the key file followed by %d embedded keys", len(keys), len(wordlists.DefaultSSHKeys))
	}

	// Nothing supplied and no defaults: both lists are empty.
	empty := newTestScanner(&Options{})
	empty.loadCredentials()
	if passwords, keys := empty.Opts.PasswordList, empty.sshKeyList(); len(passwords) != 0 || len(keys) != 0 {
		t.Errorf("with no -p and no --defaults got %d passwords and %d keys, want none", len(passwords), len(keys))
	}
}

func TestCredentialPairsCountsTheMatrixPlusComboPairs(t *testing.T) {
	opts := &Options{
		UsernameList: []string{"a", "b", "c"},
		PasswordList: []string{"1", "2"},
		ComboList:    []modules.Credential{pair("x", "y")},
	}
	if got := opts.credentialPairs(); got != 7 {
		t.Errorf("credentialPairs() = %d, want 7 (3 users x 2 passwords + 1 combo)", got)
	}
}

// TestCollapseCredentials: a module reads the username, the password or
// both. A protocol with no user names (a VNC password, an SNMP community
// string) ignores the username, so each password is worth exactly one
// attempt however many usernames were loaded; a module that is given no
// password is the same the other way round.
func TestCollapseCredentials(t *testing.T) {
	cases := []struct {
		name          string
		module        modules.Module
		users         []string
		passwords     []string
		combos        []modules.Credential
		wantUsers     []string
		wantPasswords []string
		wantCombos    []modules.Credential // nil: folded into the lists
	}{
		{
			name:      "a password-only module",
			module:    modules.Module{PasswordOnly: true},
			users:     []string{"root", "admin"},
			passwords: []string{"p1", "p2", "p1"},
			combos:    []modules.Credential{pair("svc", "p3"), pair("ops", "p2")},
			wantUsers: []string{""}, wantPasswords: []string{"p1", "p2", "p3"},
		},
		{
			name:      "a username-only module",
			module:    modules.Module{UsernameOnly: true},
			users:     []string{"alice", "bob", "alice"},
			passwords: []string{"p1", "p2"},
			combos:    []modules.Credential{pair("carol", "p3"), pair("bob", "p4")},
			wantUsers: []string{"alice", "bob", "carol"}, wantPasswords: []string{""},
		},
		{
			name:      "a module that reads both is left alone",
			users:     []string{"root", "root"},
			passwords: []string{"p1"},
			combos:    []modules.Credential{pair("svc", "p3")},
			wantUsers: []string{"root", "root"}, wantPasswords: []string{"p1"},
			wantCombos: []modules.Credential{pair("svc", "p3")},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := &Options{UsernameList: tc.users, PasswordList: tc.passwords, ComboList: tc.combos}
			collapseCredentials(opts, &tc.module)

			if !reflect.DeepEqual(opts.UsernameList, tc.wantUsers) {
				t.Errorf("usernames = %q, want %q", opts.UsernameList, tc.wantUsers)
			}
			if !reflect.DeepEqual(opts.PasswordList, tc.wantPasswords) {
				t.Errorf("passwords = %q, want %q", opts.PasswordList, tc.wantPasswords)
			}
			if !reflect.DeepEqual(opts.ComboList, tc.wantCombos) {
				t.Errorf("combo pairs = %+v, want %+v", opts.ComboList, tc.wantCombos)
			}
		})
	}
}

// TestRunTriesEachPasswordOnceForAPasswordOnlyModule goes through Run, the way
// `bruter vnc -p passwords.txt` does: no usernames at all.
func TestRunTriesEachPasswordOnceForAPasswordOnlyModule(t *testing.T) {
	rec := &recorder{}
	registerTestModule(t, "runtest-passwordonly", modules.Module{
		DefaultPort: 9, Handler: rec.handler(), DefaultPassword: "factory",
		PasswordOnly: true,
	})

	s := newSprayScanner(&Options{
		Parallel: 1, Threads: 1, Timeout: time.Second, NoStats: true,
		Passwords: writeList(t, "passwords.txt", "p1\np2\n"),
		// Built-in usernames must not multiply the attempts either.
		Defaults: true,
	})
	if err := s.Run(context.Background(), "runtest-passwordonly", "127.0.0.1:9"); err != nil {
		t.Fatalf("Run: %v", err)
	}

	tried := map[string]int{}
	for _, attempt := range rec.snapshot() {
		if attempt.Username != "" {
			t.Fatalf("a username was sent to a module that has none: %+v", attempt)
		}
		tried[attempt.Password]++
	}
	for _, password := range []string{"p1", "p2"} {
		if tried[password] != 1 {
			t.Errorf("password %q was tried %d time(s), want 1", password, tried[password])
		}
	}
}

// TestCollapseCredentialsKeepsUpWithLargeComboFiles: folding combo pairs into a
// list has to stay linear, because a combo file of a few hundred thousand lines
// is ordinary input.
func TestCollapseCredentialsKeepsUpWithLargeComboFiles(t *testing.T) {
	const pairs = 300_000
	combos := make([]modules.Credential, pairs)
	for i := range combos {
		combos[i] = pair("user"+strconv.Itoa(i), "pass"+strconv.Itoa(i))
	}

	for _, module := range []modules.Module{{UsernameOnly: true}, {PasswordOnly: true}} {
		opts := &Options{UsernameList: []string{"root"}, PasswordList: []string{"toor"}, ComboList: combos}

		done := make(chan struct{})
		go func() {
			collapseCredentials(opts, &module)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("collapsing %d combo pairs (enum: %v) was still running after 5s", pairs, module.UsernameOnly)
		}

		kept := opts.UsernameList
		if module.PasswordOnly {
			kept = opts.PasswordList
		}
		if len(kept) != pairs+1 {
			t.Errorf("kept %d values, want %d", len(kept), pairs+1)
		}
	}
}

// TestRunLeavesItsFilesComplete: when Run returns the caller is done with the
// scanner, so the hits file has to be closed and the checkpoint written out
// without anyone calling Stop.
func TestRunLeavesItsFilesComplete(t *testing.T) {
	registerTestModule(t, "runtest-files", modules.Module{
		DefaultPort: 9, Handler: mockHandler("admin", "secret"),
	})

	dir := t.TempDir()
	hits, checkpoint := filepath.Join(dir, "hits.txt"), filepath.Join(dir, "run.state")
	s, err := NewScanner(&Options{
		ConcurrentServices: 1, Parallel: 1, Threads: 1, Timeout: time.Second, NoStats: true,
		Usernames: "admin", Passwords: writeList(t, "passwords.txt", "wrong\nsecret\n"),
		OutputFileName: hits, ResumeFile: checkpoint,
	})
	if err != nil {
		t.Fatalf("NewScanner: %v", err)
	}
	output := s.Opts.OutputFile

	if err := s.Run(context.Background(), "runtest-files", "127.0.0.1:9"); err != nil {
		t.Fatalf("Run: %v", err)
	}

	written, err := os.ReadFile(hits)
	if err != nil {
		t.Fatal(err)
	}
	if want := "[runtest-files] 127.0.0.1:9 [admin] [secret]\n"; string(written) != want {
		t.Errorf("hits file = %q, want %q", written, want)
	}
	if _, err := output.WriteString("x"); !errors.Is(err, os.ErrClosed) {
		t.Errorf("the hits file is still open after Run (write error: %v)", err)
	}

	// Both pairs were answered, so a second run has nothing left to try.
	resumed, err := OpenStateStore(checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resumed.Close() }()
	for _, password := range []string{"wrong", "secret"} {
		if !resumed.Done("127.0.0.1:9", "runtest-files", "admin", password) {
			t.Errorf("the checkpoint on disk does not hold admin:%s", password)
		}
	}
}

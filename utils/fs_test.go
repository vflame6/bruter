package utils

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

func writeTempFile(t *testing.T, content string) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "bruter_*.txt")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	if _, err := f.WriteString(content); err != nil {
		t.Fatalf("failed to write temp file: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("failed to close temp file: %v", err)
	}
	return f.Name()
}

// sameLines compares two lists of lines, an empty one being the same as none.
func sameLines(got, want []string) bool {
	return len(got) == len(want) && (len(got) == 0 || reflect.DeepEqual(got, want))
}

func TestCountLinesInFile(t *testing.T) {
	// Several times the 32 KiB read buffer, so that the count is carried
	// across reads, with the last line left unterminated.
	const many = 20000
	long := strings.Repeat("line\n", many-1) + "last"
	if len(long) < 3*32*1024 {
		t.Fatalf("the long file is %d bytes, too small to span several reads", len(long))
	}

	tests := []struct {
		name    string
		content string
		want    int
	}{
		{"empty file", "", 0},
		{"one line no trailing newline", "hello", 1},
		{"one line with trailing newline", "hello\n", 1},
		{"a newline and nothing else", "\n", 1},
		{"multiple lines", "line1\nline2\nline3\n", 3},
		{"multiple lines last line no newline", "line1\nline2\nline3", 3},
		{"larger than one read", long, many},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := CountLinesInFile(writeTempFile(t, tt.content))
			if err != nil {
				t.Fatalf("CountLinesInFile error: %v", err)
			}
			if got != tt.want {
				t.Errorf("CountLinesInFile = %d, want %d", got, tt.want)
			}
		})
	}

	t.Run("a file that is not there", func(t *testing.T) {
		if _, err := CountLinesInFile(t.TempDir() + "/missing.txt"); err == nil {
			t.Error("expected error for nonexistent file, got nil")
		}
	})
}

// A -t, -u or -p value is a file where a file of that name exists, and the
// value itself otherwise.
func TestParseFileByLine(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{"a file, one value per line", writeTempFile(t, "alpha\nbeta\ngamma\n"), []string{"alpha", "beta", "gamma"}},
		{"empty lines are skipped", writeTempFile(t, "first\n\nsecond\n\nthird\n"), []string{"first", "second", "third"}},
		{"whitespace is kept", writeTempFile(t, "  hello  \nworld\n"), []string{"  hello  ", "world"}},
		{"an empty file", writeTempFile(t, ""), nil},
		{"not a file: the value itself", "not_a_real_file_path_xyz", []string{"not_a_real_file_path_xyz"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for line := range ParseFileByLine(tt.input) {
				got = append(got, line)
			}
			if !sameLines(got, tt.want) {
				t.Errorf("ParseFileByLine = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestLoadLines(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{"a file, one value per line", writeTempFile(t, "alpha\nbeta\ngamma\n"), []string{"alpha", "beta", "gamma"}},
		// Unlike ParseFileByLine: an empty line is an empty password.
		{"empty lines are kept", writeTempFile(t, "first\n\nsecond\n"), []string{"first", "", "second"}},
		{"an empty file", writeTempFile(t, ""), nil},
		{"not a file: the value itself", "not_a_real_file_12345", []string{"not_a_real_file_12345"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := LoadLines(tt.input); !sameLines(got, tt.want) {
				t.Errorf("LoadLines = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestLoadSSHKeyPaths(t *testing.T) {
	key := writeTempFile(t, "-----BEGIN OPENSSH TEST KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ\n-----END OPENSSH TEST KEY-----\n")

	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{"a key file is its own path", key, []string{key}},
		{"a list of key paths", writeTempFile(t, "/home/user/.ssh/id_rsa\n/home/user/.ssh/id_ed25519\n"), []string{"/home/user/.ssh/id_rsa", "/home/user/.ssh/id_ed25519"}},
		{"an empty file", writeTempFile(t, ""), nil},
		{"not a file: the value itself", "/tmp/bruter_noexist_key_xyz", []string{"/tmp/bruter_noexist_key_xyz"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := LoadSSHKeyPaths(tt.input); !sameLines(got, tt.want) {
				t.Errorf("LoadSSHKeyPaths = %q, want %q", got, tt.want)
			}
		})
	}
}

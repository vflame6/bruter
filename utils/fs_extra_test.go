package utils

import (
	"strings"
	"testing"
)

// --- CountLinesInFile error cases ---

func TestCountLinesInFile_NonexistentFile(t *testing.T) {
	_, err := CountLinesInFile("/tmp/bruter_nonexistent_file_xyz.txt")
	if err == nil {
		t.Error("expected error for nonexistent file, got nil")
	}
}

// TestCountLinesInFile_LargerThanOneRead uses a file several times the size of
// the 32 KiB read buffer, so the count has to be carried across reads, and
// leaves the last line unterminated so the tail is counted too.
func TestCountLinesInFile_LargerThanOneRead(t *testing.T) {
	const lines = 20000
	content := strings.Repeat("line\n", lines-1) + "last"
	if len(content) < 3*32*1024 {
		t.Fatalf("test file is %d bytes, too small to span several reads", len(content))
	}

	got, err := CountLinesInFile(writeTempFile(t, content))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != lines {
		t.Errorf("got %d lines, want %d", got, lines)
	}
}

func TestCountLinesInFile_SingleNewline(t *testing.T) {
	path := writeTempFile(t, "\n")
	got, err := CountLinesInFile(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != 1 {
		t.Errorf("got %d, want 1", got)
	}
}

// --- LoadLines ---

func TestLoadLines_FileWithLines(t *testing.T) {
	path := writeTempFile(t, "alpha\nbeta\ngamma\n")
	lines := LoadLines(path)
	if len(lines) != 3 {
		t.Fatalf("expected 3 lines, got %d: %v", len(lines), lines)
	}
	want := []string{"alpha", "beta", "gamma"}
	for i, w := range want {
		if lines[i] != w {
			t.Errorf("lines[%d] = %q, want %q", i, lines[i], w)
		}
	}
}

func TestLoadLines_EmptyFile(t *testing.T) {
	path := writeTempFile(t, "")
	lines := LoadLines(path)
	if len(lines) != 0 {
		t.Errorf("expected 0 lines for empty file, got %d: %v", len(lines), lines)
	}
}

func TestLoadLines_NonexistentPath(t *testing.T) {
	input := "not_a_real_file_12345"
	lines := LoadLines(input)
	if len(lines) != 1 || lines[0] != input {
		t.Errorf("expected [%q], got %v", input, lines)
	}
}

func TestLoadLines_IncludesEmptyLines(t *testing.T) {
	// LoadLines does NOT skip empty lines (unlike ParseFileByLine)
	path := writeTempFile(t, "first\n\nsecond\n")
	lines := LoadLines(path)
	if len(lines) != 3 {
		t.Fatalf("expected 3 lines (including blank), got %d: %v", len(lines), lines)
	}
	if lines[1] != "" {
		t.Errorf("expected empty string at index 1, got %q", lines[1])
	}
}

// --- LoadSSHKeyPaths ---

func TestLoadSSHKeyPaths_NonexistentPath(t *testing.T) {
	input := "/tmp/bruter_noexist_key_xyz"
	paths := LoadSSHKeyPaths(input)
	if len(paths) != 1 || paths[0] != input {
		t.Errorf("expected [%q], got %v", input, paths)
	}
}

func TestLoadSSHKeyPaths_PEMFile(t *testing.T) {
	pemContent := `-----BEGIN OPENSSH TEST KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn
-----END OPENSSH TEST KEY-----
`
	path := writeTempFile(t, pemContent)
	paths := LoadSSHKeyPaths(path)
	if len(paths) != 1 {
		t.Fatalf("expected 1 path for PEM file, got %d: %v", len(paths), paths)
	}
	if paths[0] != path {
		t.Errorf("expected path %q, got %q", path, paths[0])
	}
}

func TestLoadSSHKeyPaths_ListOfPaths(t *testing.T) {
	content := "/home/user/.ssh/id_rsa\n/home/user/.ssh/id_ed25519\n"
	path := writeTempFile(t, content)
	paths := LoadSSHKeyPaths(path)
	if len(paths) != 2 {
		t.Fatalf("expected 2 paths, got %d: %v", len(paths), paths)
	}
	if paths[0] != "/home/user/.ssh/id_rsa" {
		t.Errorf("paths[0] = %q", paths[0])
	}
	if paths[1] != "/home/user/.ssh/id_ed25519" {
		t.Errorf("paths[1] = %q", paths[1])
	}
}

func TestLoadSSHKeyPaths_EmptyFile(t *testing.T) {
	path := writeTempFile(t, "")
	paths := LoadSSHKeyPaths(path)
	// Empty non-PEM file → LoadLines returns nil slice
	if len(paths) != 0 {
		t.Errorf("expected 0 paths for empty file, got %d: %v", len(paths), paths)
	}
}

func TestLoadSSHKeyPaths_RSAPEMFile(t *testing.T) {
	pemContent := `-----BEGIN RSA TEST KEY-----
MIIEpAIBAAKCAQEA2Z3qX2BTLS4e0ek55tFNFVhDMkMOKj0g/HVXhU3kn5MF
-----END RSA TEST KEY-----
`
	path := writeTempFile(t, pemContent)
	paths := LoadSSHKeyPaths(path)
	if len(paths) != 1 || paths[0] != path {
		t.Errorf("expected PEM file to return its own path, got %v", paths)
	}
}

// --- ParseFileByLine extra cases ---

func TestParseFileByLine_EmptyFile(t *testing.T) {
	path := writeTempFile(t, "")
	lines := collectLines(ParseFileByLine(path))
	if len(lines) != 0 {
		t.Errorf("expected 0 lines for empty file, got %d: %v", len(lines), lines)
	}
}

func TestParseFileByLine_WhitespaceLines(t *testing.T) {
	path := writeTempFile(t, "  hello  \nworld\n")
	lines := collectLines(ParseFileByLine(path))
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines, got %d: %v", len(lines), lines)
	}
	if lines[0] != "  hello  " {
		t.Errorf("lines[0] = %q, expected whitespace preserved", lines[0])
	}
}

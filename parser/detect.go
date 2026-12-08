package parser

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// Format represents a recognized scan output format.
type Format int

const (
	FormatUnknown Format = iota
	FormatGNMAP
	FormatXML
	FormatNessus
	FormatNexpose
)

// DetectFormat sniffs the first few lines of a file to tell which scan format
// it is. A readable file it does not recognize is FormatUnknown, not an error.
func DetectFormat(path string) (Format, error) {
	f, err := os.Open(path)
	if err != nil {
		return FormatUnknown, err
	}
	defer func() { _ = f.Close() }()

	scanner := bufio.NewScanner(f)
	var xmlDetected bool
	for i := 0; i < 20 && scanner.Scan(); i++ {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "# Nmap") && strings.Contains(line, "scan") {
			return FormatGNMAP, nil
		}
		if strings.HasPrefix(line, "Host:") {
			return FormatGNMAP, nil
		}
		if strings.HasPrefix(line, "<?xml") || strings.HasPrefix(line, "<!DOCTYPE") {
			xmlDetected = true
			continue
		}
		if strings.HasPrefix(line, "<nmaprun") {
			return FormatXML, nil
		}
		if strings.HasPrefix(line, "<NessusClientData") {
			return FormatNessus, nil
		}
		if strings.HasPrefix(line, "<NexposeReport") || strings.HasPrefix(line, "<NeXposeSimpleXML") {
			return FormatNexpose, nil
		}
	}
	if xmlDetected {
		// XML but unknown root — could be nmap XML without nmaprun in first lines
		return FormatXML, nil
	}
	return FormatUnknown, nil
}

// ParseFile parses a scan output file. Pass FormatUnknown to have the format
// detected from the content, or the format itself when the caller has already
// run DetectFormat and has no need for the file to be sniffed twice.
func ParseFile(path string, format Format) ([]Target, error) {
	if format == FormatUnknown {
		var err error
		format, err = DetectFormat(path)
		if err != nil {
			return nil, err
		}
	}

	switch format {
	case FormatGNMAP:
		return ParseGNMAP(path)
	case FormatXML:
		return ParseXML(path)
	case FormatNessus:
		return ParseNessus(path)
	case FormatNexpose:
		return ParseNexpose(path)
	default:
		return nil, fmt.Errorf("unable to detect scan output format for %s; supported: nmap (GNMAP/XML), Nessus (.nessus), Nexpose XML", path)
	}
}

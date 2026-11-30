package machined

import (
	_ "embed"
	"strings"
)

//go:embed guest_services.py
var guestServicePolicy string

// Compose trusted embedded declarations after the recipe's first header line.
// Identity script replacement recognises that unchanged ownership header.
// The complete program participates in the existing bound recipe fingerprint.
func withGuestServices(source string) string {
	header, body, _ := strings.Cut(source, "\n")
	return header + "\n" + guestServicePolicy + "\n" + body
}

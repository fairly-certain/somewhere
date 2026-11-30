// Package reference normalizes the short ticket and machine references accepted by Forge.
package reference

import (
	"regexp"
	"strings"
)

var (
	digitsPattern = regexp.MustCompile(`^[0-9]+$`)
	ticketPattern = regexp.MustCompile(`(?i)^int-([0-9]+)$`)
	branchPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$`)
)

// SafeBranch reports whether value is a branch or ref name Forge passes to Git
// as an argument: it cannot start with "-", and it avoids the ".." range, "@{"
// reflog and ".lock" forms Git would read as something other than a name.
func SafeBranch(value string) bool {
	return branchPattern.MatchString(value) && !strings.Contains(value, "..") &&
		!strings.Contains(value, "@{") && !strings.HasSuffix(value, ".lock")
}

// Machine expands a numeric ticket or ticket key into its Forge machine name.
func Machine(value string) string {
	value = strings.TrimSpace(value)
	if digitsPattern.MatchString(value) {
		return "int-" + value
	}
	if match := ticketPattern.FindStringSubmatch(value); match != nil {
		return "int-" + match[1]
	}
	return strings.ToLower(value)
}

// Ticket expands a numeric ticket or normalizes an INT ticket key.
func Ticket(value string) string {
	value = strings.TrimSpace(value)
	if digitsPattern.MatchString(value) {
		return "INT-" + value
	}
	if match := ticketPattern.FindStringSubmatch(value); match != nil {
		return "INT-" + match[1]
	}
	return value
}

// IsMachineShorthand reports whether a root argument can safely introduce the run shorthand.
func IsMachineShorthand(value string) bool {
	value = strings.TrimSpace(value)
	return value == "base" || digitsPattern.MatchString(value) || ticketPattern.MatchString(value)
}

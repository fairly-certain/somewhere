//go:build !linux && !darwin

package scorecard

// FilesystemOf is empty where the scorecard cannot read a filesystem's type.
func FilesystemOf(string) string { return "" }

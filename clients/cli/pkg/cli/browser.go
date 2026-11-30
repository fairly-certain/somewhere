package cli

import (
	"context"
	"os"
	"runtime"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// BrowserOpener opens a URL in the user's default browser. It reports whether
// it tried, so callers can tell "no browser available" from "opened".
type BrowserOpener func(ctx context.Context, url string) (bool, error)

// defaultBrowserOpener uses the platform launcher: open on macOS, xdg-open on
// Linux when a graphical session is present. Over plain SSH there is no display,
// so it declines rather than blocking on a terminal browser.
func defaultBrowserOpener(commandRunner runner.Runner, hostOS string, lookPath func(string) (string, error), getenv func(string) string) BrowserOpener {
	onPath := func(name string) bool {
		_, err := lookPath(name)
		return err == nil
	}
	return func(ctx context.Context, url string) (bool, error) {
		var command runner.Command
		switch hostOS {
		case "darwin":
			if !onPath("open") {
				return false, nil
			}
			command = runner.Command{Name: "open", Args: []string{url}}
		case "linux":
			if getenv("DISPLAY") == "" && getenv("WAYLAND_DISPLAY") == "" {
				return false, nil
			}
			if !onPath("xdg-open") {
				return false, nil
			}
			command = runner.Command{Name: "xdg-open", Args: []string{url}}
		default:
			return false, nil
		}
		_, err := commandRunner.Run(ctx, command)
		return true, err
	}
}

func hostBrowserOpener(lookPath func(string) (string, error)) BrowserOpener {
	return defaultBrowserOpener(runner.ExecRunner{}, runtime.GOOS, lookPath, os.Getenv)
}

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/fairly-certain/somewhere-net/pkg/driver"
	"github.com/fairly-certain/somewhere-net/pkg/helper"
)

// helperSystemOps allows unit tests to inject a mock helper.SystemOps without root execution.
var helperSystemOps helper.SystemOps

// legacyVPNDUnitPathFn returns the legacy sw-vpnd service path for targetOS (overridable in tests).
var legacyVPNDUnitPathFn = defaultLegacyVPNDUnitPath

func defaultLegacyVPNDUnitPath(targetOS string) string {
	if targetOS == "darwin" {
		return "/Library/LaunchDaemons/dev.fairlycertain.somewhere.multi-vpn.plist"
	}
	return "/etc/systemd/system/sw-vpnd-multi.service"
}

func checkLegacyVPNDConflict(targetOS string) error {
	legacyPath := legacyVPNDUnitPathFn(targetOS)
	if legacyPath == "" {
		return nil
	}
	if _, err := os.Stat(legacyPath); err == nil {
		return driver.NewError(
			driver.ReasonConflict,
			fmt.Sprintf("legacy sw-vpnd service %q is still installed and would contend for the compat control socket", legacyPath),
			"run `sudo sw admin vpn multi-helper uninstall` first, or omit --compat-vpnd",
		)
	}
	return nil
}

func runHelper(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return driver.NewError(driver.ReasonInvalidArgument, "helper subcommand required (plan|verify|install|uninstall)", "run sw-netd helper plan")
	}
	sub := args[0]
	fs := flag.NewFlagSet("helper "+sub, flag.ContinueOnError)
	var req helper.PlanRequest
	var dryRun bool
	fs.StringVar(&req.TargetOS, "os", runtime.GOOS, "Target OS (linux|darwin)")
	fs.IntVar(&req.OwnerUID, "owner-uid", os.Geteuid(), "Authorized non-root owner UID")
	fs.StringVar(&req.OwnerGroup, "owner-group", "", "Optional socket owner group")
	fs.BoolVar(&req.CompatVPND, "compat-vpnd", false, "Enable legacy --compat-vpnd bridge")
	fs.StringVar(&req.ProfileID, "profile-id", "", "Optional enrolled profile identifier")
	fs.BoolVar(&dryRun, "dry-run", false, "Print the install/uninstall plan without executing privileged host changes")
	fs.StringVar(&req.BinaryPath, "binary-path", "", "Forbidden override (always rejected)")
	fs.StringVar(&req.ConfigPath, "config-path", "", "Forbidden override (always rejected)")
	fs.StringVar(&req.StatePath, "state-path", "", "Forbidden override (always rejected)")
	fs.StringVar(&req.SocketPath, "socket-path", "", "Forbidden override (always rejected)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	plan, err := helper.Plan(req)
	if err != nil {
		return err
	}

	switch sub {
	case "plan":
		var unit string
		if plan.TargetOS == "linux" {
			unit, err = helper.RenderSystemdUnit(plan)
		} else {
			unit, err = helper.RenderLaunchDaemonPlist(plan)
		}
		if err != nil {
			return err
		}
		return writeJSONOut(stdout, map[string]any{
			"plan":         plan,
			"service_unit": unit,
		})
	case "verify":
		return writeJSONOut(stdout, helper.VerifyStatus(plan))
	case "install":
		if dryRun {
			return writeJSONOut(stdout, map[string]any{
				"status":  "install_planned",
				"dry_run": true,
				"plan":    plan,
			})
		}
		if req.CompatVPND {
			if err := checkLegacyVPNDConflict(plan.TargetOS); err != nil {
				return err
			}
		}
		if helperSystemOps == nil && os.Geteuid() != 0 {
			return driver.NewError(
				driver.ReasonHelperRequired,
				"sw-netd helper install requires root privileges",
				fmt.Sprintf("re-run with sudo sw-netd helper install --owner-uid %d", plan.OwnerUID),
			)
		}
		rep, err := helper.Install(ctx, plan, helperSystemOps)
		if err != nil {
			return err
		}
		return writeJSONOut(stdout, map[string]any{
			"status": "installed",
			"plan":   plan,
			"report": rep,
		})
	case "uninstall":
		if dryRun {
			return writeJSONOut(stdout, map[string]any{
				"status":  "uninstall_planned",
				"dry_run": true,
				"plan":    plan,
			})
		}
		if helperSystemOps == nil && os.Geteuid() != 0 {
			return driver.NewError(
				driver.ReasonHelperRequired,
				"sw-netd helper uninstall requires root privileges",
				fmt.Sprintf("re-run with sudo sw-netd helper uninstall --owner-uid %d", plan.OwnerUID),
			)
		}
		if err := helper.Uninstall(ctx, plan, helperSystemOps); err != nil {
			return err
		}
		return writeJSONOut(stdout, map[string]any{
			"status": "uninstalled",
			"plan":   plan,
		})
	default:
		return driver.NewError(driver.ReasonInvalidArgument, fmt.Sprintf("unknown helper subcommand %q", sub), "use plan, verify, install, or uninstall")
	}
}

func writeJSONOut(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/spf13/cobra"
)

type attachCommandResult struct {
	Enrolled     bool                   `json:"enrolled" yaml:"enrolled"`
	Machine      string                 `json:"machine" yaml:"machine"`
	Service      string                 `json:"service" yaml:"service"`
	Port         int                    `json:"port" yaml:"port"`
	LocalURL     string                 `json:"local_url,omitempty" yaml:"local_url,omitempty"`
	TailscaleURL string                 `json:"tailscale_url,omitempty" yaml:"tailscale_url,omitempty"`
	Incarnation  string                 `json:"incarnation,omitempty" yaml:"incarnation,omitempty"`
	Endpoint     ingressServiceEndpoint `json:"endpoint" yaml:"endpoint"`
}

func parseAttachPort(raw string) (int, error) {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.TrimPrefix(trimmed, ":")
	port, err := strconv.Atoi(trimmed)
	if err != nil || port < 1024 || port > 65535 {
		return 0, clierror.New("SW_INTENT_ARGUMENTS", fmt.Sprintf("port %q must be an integer between 1024 and 65535", raw))
	}
	return port, nil
}

func sanitizeMachineName(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	prevDash := false
	for _, r := range lower {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if b.Len() > 0 && !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
		if b.Len() >= 63 {
			break
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "app"
	}
	return out
}

func canonicalPath(p string) string {
	cleaned := filepath.Clean(strings.TrimSpace(p))
	if cleaned == "" {
		return ""
	}
	if canon, err := filepath.EvalSymlinks(cleaned); err == nil {
		return filepath.Clean(canon)
	}
	return cleaned
}

type attachMachineViewRow struct {
	Owner   string `json:"owner"`
	Current struct {
		Machine          string            `json:"machine"`
		ProviderInstance string            `json:"provider_instance"`
		Metadata         map[string]string `json:"metadata"`
		Fleet            *struct {
			Name     string `json:"name"`
			Provider string `json:"provider"`
		} `json:"fleet"`
	} `json:"current"`
}

// lookupLocalHostdirMatch reads the local machines View best-effort to find an already-enrolled
// local hostdir folder matching cwd (by metadata.root) and all enrolled local hostdir names.
func lookupLocalHostdirMatch(ctx context.Context, client daemonClient, localAuthority, cwd string) (matchedRootName string, existingNames map[string]bool) {
	existingNames = map[string]bool{}
	view, err := readObserved(ctx, client, viewMachines, nil)
	if err != nil {
		return "", existingNames
	}
	canonCWD := canonicalPath(cwd)
	for _, raw := range view.Rows {
		var row attachMachineViewRow
		if err := json.Unmarshal(raw, &row); err != nil {
			continue
		}
		if owner := strings.TrimSpace(row.Owner); owner != "" && localAuthority != "" && !strings.EqualFold(owner, localAuthority) {
			continue
		}
		isHostdir := row.Current.ProviderInstance == "hostdir" ||
			strings.HasPrefix(row.Current.ProviderInstance, "hostdir-") ||
			strings.HasPrefix(row.Current.Machine, "hostdir/") ||
			(row.Current.Fleet != nil && (row.Current.Fleet.Provider == "hostdir" || strings.HasPrefix(row.Current.Fleet.Provider, "hostdir-")))
		if !isHostdir {
			continue
		}
		rowName := strings.TrimSpace(row.Current.Machine)
		if _, bare, ok := strings.Cut(rowName, "/"); ok && bare != "" {
			rowName = bare
		} else if rowName == "" && row.Current.Fleet != nil {
			rowName = strings.TrimSpace(row.Current.Fleet.Name)
		}
		if rowName == "" {
			continue
		}
		existingNames[strings.ToLower(rowName)] = true
		if matchedRootName == "" && canonCWD != "" {
			if root := row.Current.Metadata["root"]; root != "" && canonicalPath(root) == canonCWD {
				matchedRootName = rowName
			}
		}
	}
	return matchedRootName, existingNames
}

func deriveAttachIntentKeys(prefix string) (enrollKey, attachKey string, err error) {
	trimmed := strings.TrimSpace(prefix)
	if trimmed == "" {
		return "", "", nil
	}
	if !intentKeyPattern.MatchString(trimmed) {
		return "", "", clierror.New("SW_INTENT_KEY", "--key takes 1 to 128 letters, digits, dots, dashes and underscores, starting with a letter or digit")
	}
	enrollKey = trimmed + "-enroll"
	attachKey = trimmed + "-attach"
	if !intentKeyPattern.MatchString(enrollKey) || !intentKeyPattern.MatchString(attachKey) {
		return "", "", clierror.New("SW_INTENT_KEY", "--key prefix is too long (max 121 characters so -enroll and -attach suffixes fit within 128)")
	}
	return enrollKey, attachKey, nil
}

func newAttachCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		name        string
		service     string
		hostRewrite string
		realm       string
		noEnroll    bool
		asJSON      bool
		key         string
		noWait      bool
	)
	cmd := &cobra.Command{
		Use:   "attach <:port|port>",
		Short: "Expose a local dev server port on *.sw.localhost without taking over the process",
		Long: "Enrols the current directory as a hostdir folder if not already enrolled (unless --no-enroll\n" +
			"is set), attaches the loopback TCP listener on <port> to swd's local ingress mux proxy, and\n" +
			"prints both the local and Tailscale peer URLs.",
		Args: cobra.ExactArgs(1),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			format := effectiveIngressFormat(options.format, asJSON)
			port, err := parseAttachPort(args[0])
			if err != nil {
				return printRefusal(cmd, format, err)
			}
			trimmedService := strings.TrimSpace(service)
			if err := validateServiceLabel(trimmedService); err != nil {
				return printRefusal(cmd, format, err)
			}
			rewrite := strings.ToLower(strings.TrimSpace(hostRewrite))
			if rewrite != "localhost" && rewrite != "preserve" {
				return printRefusal(cmd, format, clierror.New("SW_INTENT_ARGUMENTS", fmt.Sprintf("invalid --host-rewrite %q: must be \"localhost\" or \"preserve\"", hostRewrite)))
			}
			trimmedRealm := strings.TrimSpace(realm)
			if trimmedRealm != "" {
				if err := validateMachineName(trimmedRealm); err != nil {
					return printRefusal(cmd, format, clierror.New("SW_INTENT_ARGUMENTS", fmt.Sprintf("realm %q must match [a-z0-9][a-z0-9-]{0,62}", trimmedRealm)))
				}
			}
			enrollKey, attachKey, err := deriveAttachIntentKeys(key)
			if err != nil {
				return printRefusal(cmd, format, err)
			}
			explicitName := cmd.Flags().Changed("name")
			targetName := strings.TrimSpace(name)
			if explicitName {
				if err := validateMachineName(targetName); err != nil {
					return printRefusal(cmd, format, err)
				}
			}

			cwd := ""
			if !noEnroll || !explicitName {
				cwd, err = os.Getwd()
				if err != nil {
					return printRefusal(cmd, format, clierror.New("SW_MACHINE_PATH_INVALID", "cannot determine current working directory").WithCause(err))
				}
				cwd = canonicalPath(cwd)
			}
			if !explicitName {
				targetName = sanitizeMachineName(filepath.Base(cwd))
			}

			access, err := daemon.open(cmd)
			if err != nil {
				return printRefusal(cmd, format, err)
			}

			enrolled := false
			alreadyEnrolled := false
			var enrolledResult cliEnrollResult
			if !noEnroll {
				localAuthority := localHostName(options.config)
				matchedRootName, existingNames := lookupLocalHostdirMatch(cmd.Context(), access.client, localAuthority, cwd)
				if !explicitName && matchedRootName != "" {
					targetName = matchedRootName
					alreadyEnrolled = true
				} else if existingNames[strings.ToLower(targetName)] {
					alreadyEnrolled = true
				}
				if !alreadyEnrolled {
					explicitEnrollKey := enrollKey != ""
					if !explicitEnrollKey {
						enrollKey, err = newIntentKey()
						if err != nil {
							return printRefusal(cmd, format, err)
						}
					}
					enrollArgs := map[string]any{
						"path": cwd,
						"name": targetName,
					}
					if trimmedRealm != "" {
						enrollArgs["realm"] = trimmedRealm
					}
					enrollAccess := access.withWriteIntent()
					op, _, authority, err := enrollAccess.submitRoot(cmd.Context(), capability.MachineEnrollV1, enrollKey, explicitEnrollKey, enrollArgs)
					if err != nil {
						return printRefusal(cmd, format, refusedAt(err))
					}
					if !terminal(op.State) {
						op, err = followWithApproval(cmd.Context(), cmd, enrollAccess.client, op.ID, authority, nil)
						if err != nil {
							return printRefusal(cmd, format, refusedAt(err))
						}
					}
					if op.State != contract.OperationStateSucceeded {
						return printRefusal(cmd, format, operationFailureError(op))
					}
					op, _, err = enrollAccess.client.hydrateOutputPointer(cmd.Context(), op)
					if err != nil {
						return printRefusal(cmd, format, err)
					}
					if op.Result != nil {
						if raw, mErr := json.Marshal(*op.Result); mErr == nil {
							_ = json.Unmarshal(raw, &enrolledResult)
						}
					}
					enrolled = true
				}
			}

			attachArgs := map[string]any{
				"machine":      targetName,
				"service":      trimmedService,
				"port":         port,
				"host_rewrite": rewrite,
			}
			if trimmedRealm != "" {
				attachArgs["realm"] = trimmedRealm
			}
			settled, client, done, err := submitAndFollowIngress(cmd, options, daemon, capability.IngressAttachV1, attachKey, noWait, attachArgs)
			if err != nil || done {
				return err
			}
			var attachRes ingressAttachResult
			if err := decodeIngressResult(cmd.Context(), client, settled, &attachRes); err != nil {
				return printRefusal(cmd, format, err)
			}
			localURL := ""
			tailscaleURL := ""
			if attachRes.MuxPort != nil && *attachRes.MuxPort > 0 {
				localURL = projectMuxEndpointURL(attachRes.Endpoint, *attachRes.MuxPort, true)
				if localTailnetLabel := localTailscalePeerLabel(cmd.Context(), client); localTailnetLabel != "" {
					tailscaleURL = projectPeerMuxEndpointURL(attachRes.Endpoint, localTailnetLabel, *attachRes.MuxPort)
				}
			}
			out := attachCommandResult{
				Enrolled:     enrolled,
				Machine:      firstNonEmpty(attachRes.Endpoint.Machine, targetName),
				Service:      firstNonEmpty(attachRes.Endpoint.Service, trimmedService),
				Port:         port,
				LocalURL:     localURL,
				TailscaleURL: tailscaleURL,
				Incarnation:  attachRes.Endpoint.Incarnation,
				Endpoint:     attachRes.Endpoint,
			}
			if structured(format) {
				return encodeOutput(cmd.OutOrStdout(), format, out)
			}
			return renderAttachOutput(cmd.OutOrStdout(), out, alreadyEnrolled, enrolledResult)
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "Target label (defaults to existing enrolled folder name for cwd, else sanitized folder name)")
	cmd.Flags().StringVar(&service, "service", "web", "Service label")
	cmd.Flags().StringVar(&hostRewrite, "host-rewrite", "localhost", "Upstream Host header mode: localhost or preserve")
	cmd.Flags().StringVar(&realm, "realm", "", "Optional realm label for <service>--<machine>.<realm>.sw.localhost")
	cmd.Flags().BoolVar(&noEnroll, "no-enroll", false, "Skip folder enrolment and attach standalone observed port only")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Emit structured JSON output")
	cmd.Flags().StringVar(&key, "key", "", "Explicit Intent key prefix (derives <key>-enroll and <key>-attach)")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return once swd accepts the attach Intent")
	return cmd
}

func renderAttachOutput(w io.Writer, out attachCommandResult, alreadyEnrolled bool, enrolled cliEnrollResult) error {
	if out.Enrolled {
		line := fmt.Sprintf("Enrolled %s", out.Machine)
		if enrolled.Root != "" {
			line += fmt.Sprintf(" at %s", enrolled.Root)
		}
		if enrolled.Generation > 0 {
			line += fmt.Sprintf(" (generation %d)", enrolled.Generation)
		}
		if _, err := fmt.Fprintln(w, line); err != nil {
			return err
		}
	} else if alreadyEnrolled {
		if _, err := fmt.Fprintf(w, "Folder %s is already enrolled\n", out.Machine); err != nil {
			return err
		}
	}
	if out.LocalURL != "" {
		line := fmt.Sprintf("%s -> 127.0.0.1:%d", out.LocalURL, out.Port)
		if out.Incarnation != "" {
			line += fmt.Sprintf(" (incarnation %s)", out.Incarnation)
		}
		if _, err := fmt.Fprintln(w, line); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintf(w, "127.0.0.1:%d (warning: mux listener is unavailable; check sw ingress status)\n", out.Port); err != nil {
			return err
		}
	}
	if out.TailscaleURL != "" {
		if _, err := fmt.Fprintf(w, "Tailscale: %s\n", out.TailscaleURL); err != nil {
			return err
		}
	}
	return nil
}

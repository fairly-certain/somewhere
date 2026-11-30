package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

type tailnetCheckReport struct {
	OK               bool            `json:"ok"`
	Hostname         string          `json:"hostname"`
	SyntheticPrefix  string          `json:"synthetic_prefix"`
	ApprovedRoutes   []string        `json:"approved_routes"`
	UnapprovedRoutes []string        `json:"unapproved_routes,omitempty"`
	RuleDiff         []vpnRuleChange `json:"rule_diff,omitempty"`
	Problems         []string        `json:"problems,omitempty"`
	Hints            []string        `json:"hints,omitempty"`
}

func (v *vpnOptions) tailnetCommand(options *globalOptions) *cobra.Command {
	command := &cobra.Command{
		Use:   "tailnet",
		Short: "Inspect live Tailscale route approval and rule drift against local gateway settings",
		Args:  cobra.NoArgs,
	}
	var rulesPath string
	check := &cobra.Command{
		Use:         "check",
		Short:       "Compare live Tailscale approved routes and rules.yaml against native gateway settings",
		Args:        cobra.NoArgs,
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			report, err := runTailnetCheck(cmd.Context(), runner.ExecRunner{}, v.nativeSettingsPath(), rulesPath)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, report)
			}
			status := "ok"
			if !report.OK {
				status = "drift detected"
			}
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "tailnet check (%s): %s\nsynthetic prefix: %s\napproved routes: %s\n",
				report.Hostname, status, report.SyntheticPrefix, strings.Join(report.ApprovedRoutes, ", ")); err != nil {
				return err
			}
			for _, p := range report.Problems {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "problem: %s\n", p); err != nil {
					return err
				}
			}
			for _, h := range report.Hints {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "hint: %s\n", h); err != nil {
					return err
				}
			}
			return nil
		},
	}
	check.Flags().StringVar(&rulesPath, "rules", "", "Optional rules.yaml file to compare against gateway settings")
	command.AddCommand(check)

	var syncOpts tailnetSyncOptions
	syncCmd := &cobra.Command{
		Use:         "sync",
		Short:       "Validate and optionally sync a local HuJSON tailnet policy with ETag locking",
		Args:        cobra.NoArgs,
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			report, err := runTailnetSync(cmd.Context(), syncOpts)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, report)
			}
			mode := "dry-run (validated; pass --apply to update Tailscale)"
			if report.Applied {
				mode = "applied"
			} else if !report.Changed {
				mode = "already in sync"
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "tailnet sync (%s): %s\npolicy: %s\netag: %s -> %s\n",
				report.Tailnet, mode, report.PolicyFile, report.PreviousETag, report.ETag)
			return err
		},
	}
	syncCmd.Flags().StringVar(&syncOpts.PolicyFile, "policy-file", filepath.Join("config", "work-vpn", "tailnet-policy.hujson"), "Local Tailscale HuJSON policy file containing a \"tests\" block")
	syncCmd.Flags().StringVar(&syncOpts.Tailnet, "tailnet", "-", "Tailscale tailnet name (default '-' for the token's tailnet)")
	syncCmd.Flags().StringVar(&syncOpts.TokenFile, "token-file", "", "File containing a policy_file-scoped Tailscale API token (or set TAILSCALE_API_KEY)")
	syncCmd.Flags().BoolVar(&syncOpts.Apply, "apply", false, "Apply the validated policy to Tailscale with If-Match ETag locking (default: dry-run validate only)")
	command.AddCommand(syncCmd)
	return command
}

type tailnetSyncOptions struct {
	PolicyFile string
	Tailnet    string
	TokenFile  string
	Apply      bool
	APIBase    string
	HTTPClient *http.Client
}

type tailnetSyncReport struct {
	Tailnet      string `json:"tailnet"`
	PolicyFile   string `json:"policy_file"`
	Validated    bool   `json:"validated"`
	Changed      bool   `json:"changed"`
	Applied      bool   `json:"applied"`
	PreviousETag string `json:"previous_etag,omitempty"`
	ETag         string `json:"etag,omitempty"`
}

func runTailnetSync(ctx context.Context, opts tailnetSyncOptions) (tailnetSyncReport, error) {
	if strings.TrimSpace(opts.PolicyFile) == "" {
		return tailnetSyncReport{}, errors.New("--policy-file is required")
	}
	policy, err := os.ReadFile(opts.PolicyFile)
	if err != nil {
		return tailnetSyncReport{}, fmt.Errorf("read tailnet policy %s: %w", opts.PolicyFile, err)
	}
	hasTests, err := policyHasACLTests(policy)
	if err != nil {
		return tailnetSyncReport{}, fmt.Errorf("invalid policy %s: %w", opts.PolicyFile, err)
	}
	if !hasTests {
		return tailnetSyncReport{}, fmt.Errorf("refusing to sync %s: policy must include a non-empty \"tests\" block", opts.PolicyFile)
	}
	token, err := loadTailscaleSyncToken(opts.TokenFile)
	if err != nil {
		return tailnetSyncReport{}, err
	}
	base := strings.TrimRight(strings.TrimSpace(opts.APIBase), "/")
	if base == "" {
		base = "https://api.tailscale.com"
	}
	tailnet := strings.TrimSpace(opts.Tailnet)
	if tailnet == "" {
		tailnet = "-"
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	aclURL := fmt.Sprintf("%s/api/v2/tailnet/%s/acl", base, url.PathEscape(tailnet))
	live, etag, err := tailnetACLRequest(ctx, client, http.MethodGet, aclURL, token, "", nil)
	if err != nil {
		return tailnetSyncReport{}, err
	}
	if _, _, err := tailnetACLRequest(ctx, client, http.MethodPost, aclURL+"/validate", token, "", policy); err != nil {
		return tailnetSyncReport{}, err
	}
	changed := !bytes.Equal(bytes.TrimSpace(live), bytes.TrimSpace(policy))
	report := tailnetSyncReport{
		Tailnet:      tailnet,
		PolicyFile:   opts.PolicyFile,
		Validated:    true,
		Changed:      changed,
		PreviousETag: etag,
		ETag:         etag,
	}
	if !opts.Apply || !changed {
		return report, nil
	}
	_, newETag, err := tailnetACLRequest(ctx, client, http.MethodPost, aclURL, token, etag, policy)
	if err != nil {
		return tailnetSyncReport{}, err
	}
	report.Applied = true
	if newETag != "" {
		report.ETag = newETag
	}
	return report, nil
}

func tailnetACLRequest(ctx context.Context, client *http.Client, method, endpoint, token, ifMatch string, body []byte) ([]byte, string, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/hujson")
	if body != nil {
		req.Header.Set("Content-Type", "application/hujson")
	}
	if ifMatch != "" {
		req.Header.Set("If-Match", ifMatch)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", fmt.Errorf("tailscale API %s %s: HTTP %d: %s", method, endpoint, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return data, resp.Header.Get("ETag"), nil
}

func policyHasACLTests(policy []byte) (bool, error) {
	cleaned := stripHuJSONCommentsAndCommas(policy)
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(cleaned, &doc); err != nil {
		return false, fmt.Errorf("parse HuJSON policy: %w", err)
	}
	raw, ok := doc["tests"]
	if !ok {
		return false, nil
	}
	var tests []json.RawMessage
	if err := json.Unmarshal(raw, &tests); err != nil {
		return false, fmt.Errorf("parse policy \"tests\" array: %w", err)
	}
	return len(tests) > 0, nil
}

func stripHuJSONCommentsAndCommas(in []byte) []byte {
	var noComments []byte
	inString, escaped := false, false
	for i := 0; i < len(in); i++ {
		c := in[i]
		if inString {
			noComments = append(noComments, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			noComments = append(noComments, c)
			continue
		}
		if c == '/' && i+1 < len(in) && in[i+1] == '/' {
			for i < len(in) && in[i] != '\n' {
				i++
			}
			if i < len(in) {
				noComments = append(noComments, '\n')
			}
			continue
		}
		if c == '/' && i+1 < len(in) && in[i+1] == '*' {
			i += 2
			for i+1 < len(in) && (in[i] != '*' || in[i+1] != '/') {
				i++
			}
			i++
			continue
		}
		noComments = append(noComments, c)
	}
	var out []byte
	inString, escaped = false, false
	for i := 0; i < len(noComments); i++ {
		c := noComments[i]
		if inString {
			out = append(out, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			out = append(out, c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(noComments) && (noComments[j] == ' ' || noComments[j] == '\t' || noComments[j] == '\n' || noComments[j] == '\r') {
				j++
			}
			if j < len(noComments) && (noComments[j] == '}' || noComments[j] == ']') {
				continue
			}
		}
		out = append(out, c)
	}
	return out
}

func loadTailscaleSyncToken(tokenFile string) (string, error) {
	if strings.TrimSpace(tokenFile) != "" {
		raw, err := os.ReadFile(tokenFile)
		if err != nil {
			return "", fmt.Errorf("read --token-file: %w", err)
		}
		if tok := strings.TrimSpace(string(raw)); tok != "" {
			return tok, nil
		}
		return "", errors.New("--token-file is empty")
	}
	if tok := strings.TrimSpace(os.Getenv("TAILSCALE_API_KEY")); tok != "" {
		return tok, nil
	}
	return "", errors.New("tailnet sync requires a policy_file-scoped token via --token-file or TAILSCALE_API_KEY")
}

func (v *vpnOptions) nativeSettingsPath() string {
	if v.nativeSettings != "" {
		return v.nativeSettings
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".local", "state", "somewhere", "vpn-native", "profile", "settings.json")
}

func runTailnetCheck(ctx context.Context, run runner.Runner, settingsPath, rulesPath string) (tailnetCheckReport, error) {
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		return tailnetCheckReport{}, fmt.Errorf("read native gateway settings %s: %w", settingsPath, err)
	}
	var cfg struct {
		Hostname string `json:"hostname"`
		Gateway  struct {
			SyntheticPrefix string   `json:"synthetic_prefix"`
			ProxyDomains    []string `json:"proxy_domains"`
			PreferDomains   []string `json:"prefer_domains"`
			DirectDomains   []string `json:"direct_domains"`
			DirectDNSServer string   `json:"direct_dns_server"`
			DNSDomains      []string `json:"dns_domains"`
			Routes          []string `json:"routes"`
		} `json:"gateway"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return tailnetCheckReport{}, fmt.Errorf("parse native gateway settings %s: %w", settingsPath, err)
	}
	prefix := strings.TrimSpace(cfg.Gateway.SyntheticPrefix)
	if prefix == "" {
		prefix = defaultSyntheticPrefix
	}
	report := tailnetCheckReport{
		OK:              true,
		Hostname:        cfg.Hostname,
		SyntheticPrefix: prefix,
		ApprovedRoutes:  []string{},
	}
	result, err := run.Run(ctx, runner.Command{Name: "tailscale", Args: []string{"status", "--json"}})
	if err != nil {
		return tailnetCheckReport{}, fmt.Errorf("read tailscale status: %w", err)
	}
	var ts struct {
		Peer map[string]struct {
			HostName      string   `json:"HostName"`
			PrimaryRoutes []string `json:"PrimaryRoutes"`
		} `json:"Peer"`
	}
	if err := json.Unmarshal(result.Stdout, &ts); err != nil {
		return tailnetCheckReport{}, fmt.Errorf("parse tailscale status: %w", err)
	}
	foundPeer := false
	for _, peer := range ts.Peer {
		if peer.HostName == cfg.Hostname {
			foundPeer = true
			report.ApprovedRoutes = append([]string{}, peer.PrimaryRoutes...)
			break
		}
	}
	if !foundPeer {
		report.OK = false
		report.Problems = append(report.Problems, fmt.Sprintf("tailnet peer %q not found in tailscale status", cfg.Hostname))
		report.Hints = append(report.Hints, "start the native gateway or run sw vpn setup")
	} else if !slices.Contains(report.ApprovedRoutes, report.SyntheticPrefix) {
		report.OK = false
		report.UnapprovedRoutes = []string{report.SyntheticPrefix}
		report.Problems = append(report.Problems, fmt.Sprintf("Tailscale has not approved %s on %s (live PrimaryRoutes: %v)", report.SyntheticPrefix, cfg.Hostname, report.ApprovedRoutes))
		report.Hints = append(report.Hints, "update autoApprovers and grants in https://login.tailscale.com/admin/acls/file")
	}
	if rulesPath != "" {
		set, err := loadVPNRuleSet(rulesPath)
		if err != nil {
			return tailnetCheckReport{}, err
		}
		current := vpnRules{
			ProxyDomains:    cfg.Gateway.ProxyDomains,
			PreferDomains:   cfg.Gateway.PreferDomains,
			DirectDomains:   cfg.Gateway.DirectDomains,
			DirectDNSServer: cfg.Gateway.DirectDNSServer,
			DNSDomains:      cfg.Gateway.DNSDomains,
			Routes:          cfg.Gateway.Routes,
			SyntheticPrefix: prefix,
		}
		if diff := diffVPNRules(current, set.desired()); len(diff) > 0 {
			report.OK = false
			report.RuleDiff = diff
			report.Problems = append(report.Problems, fmt.Sprintf("%d hostname rule difference(s) between %s and settings.json", len(diff), rulesPath))
			report.Hints = append(report.Hints, "run sw vpn rules sync")
		}
	}
	return report, nil
}

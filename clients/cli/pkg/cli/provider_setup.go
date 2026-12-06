package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

const (
	gcloudInstallDocsURL = "https://cloud.google.com/sdk/docs/install"
	defaultGCPZone       = "europe-west1-b"
)

// conflictingGCPEnvVars lists known ambient Google Cloud overrides stripped even
// when os.Environ() is not scanned; buildUnsetGCPEnv also dynamically strips every
// ambient CLOUDSDK_* variable (including CLOUDSDK_AUTH_ACCESS_TOKEN and
// CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE) so only our pinned CLOUDSDK_CONFIG and
// CLOUDSDK_CORE_DISABLE_PROMPTS survive.
var conflictingGCPEnvVars = []string{
	"CLOUDSDK_AUTH_ACCESS_TOKEN",
	"CLOUDSDK_AUTH_ACCESS_TOKEN_FILE",
	"CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE",
	"CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT",
	"CLOUDSDK_ACTIVE_CONFIG_NAME",
	"CLOUDSDK_CORE_ACCOUNT",
	"CLOUDSDK_CONFIG",
	"GOOGLE_APPLICATION_CREDENTIALS",
	"GCP_ACCESS_TOKEN",
}

func buildUnsetGCPEnv() []string {
	seen := make(map[string]struct{}, len(conflictingGCPEnvVars)+8)
	unset := make([]string, 0, len(conflictingGCPEnvVars)+8)
	add := func(k string) {
		if _, ok := seen[k]; !ok {
			seen[k] = struct{}{}
			unset = append(unset, k)
		}
	}
	for _, k := range conflictingGCPEnvVars {
		add(k)
	}
	for _, entry := range os.Environ() {
		k, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if strings.HasPrefix(k, "CLOUDSDK_") && k != "CLOUDSDK_PYTHON" {
			add(k)
		}
	}
	return unset
}

type providerSetupTier string

const (
	providerSetupTierKey       providerSetupTier = "key"
	providerSetupTierBootstrap providerSetupTier = "bootstrap"
	providerSetupTierLogin     providerSetupTier = "login"
)

type providerSetupSpec struct {
	Kind       string            `json:"kind" yaml:"kind"`
	Tier       providerSetupTier `json:"tier" yaml:"tier"`
	CLI        string            `json:"cli,omitempty" yaml:"cli,omitempty"`
	DocsURL    string            `json:"docs_url" yaml:"docs_url"`
	Summary    string            `json:"summary" yaml:"summary"`
	NextAction string            `json:"next_action" yaml:"next_action"`
}

var providerSetupCatalog = []providerSetupSpec{
	{
		Kind:       "gcp",
		Tier:       providerSetupTierLogin,
		CLI:        "gcloud",
		DocsURL:    gcloudInstallDocsURL,
		Summary:    "Context-isolated gcloud login (CLOUDSDK_CONFIG) + pinned gcp_account",
		NextAction: "sw provider setup gcp --context <ctx> --project <id>",
	},
	{
		Kind:       "aws",
		Tier:       providerSetupTierLogin,
		CLI:        "aws",
		DocsURL:    awsCLIInstallDocsURL,
		Summary:    "Context-scoped AWS CLI v2 login / SSO / STS MFA",
		NextAction: "sw aws login --profile <profile>",
	},
	{
		Kind:       "modal",
		Tier:       providerSetupTierBootstrap,
		CLI:        "modal",
		DocsURL:    "https://modal.com/docs/reference/cli",
		Summary:    "One-time Modal bridge deploy -> stateless MODAL_BRIDGE_TOKEN in sw-broker",
		NextAction: "modal deploy providers/compute/modal/bridge/app.py && sw secrets bind MODAL_BRIDGE_TOKEN ...",
	},
	{
		Kind:       "fly-machines",
		Tier:       providerSetupTierBootstrap,
		CLI:        "flyctl",
		DocsURL:    "https://fly.io/docs/flyctl/install/",
		Summary:    "One-time attenuated deploy token -> stateless FLY_API_TOKEN in sw-broker",
		NextAction: "fly tokens create deploy -a <app> && sw secrets bind FLY_API_TOKEN ...",
	},
	{
		Kind:       "lima",
		Tier:       providerSetupTierBootstrap,
		CLI:        "limactl",
		DocsURL:    "https://lima-vm.io/docs/",
		Summary:    "Local Lima VM bridge setup backed by limactl on host",
		NextAction: "Install limactl (https://lima-vm.io/docs/) and start the local Lima bridge before adding a lima instance",
	},
	{
		Kind:       "daytona",
		Tier:       providerSetupTierKey,
		DocsURL:    "https://www.daytona.io/docs/",
		Summary:    "Zero-CLI Bearer API key bound through sw secrets",
		NextAction: "sw secrets bind DAYTONA_API_KEY --provider <op|bw|keychain|env_file> ...",
	},
	{
		Kind:       "e2b",
		Tier:       providerSetupTierKey,
		DocsURL:    "https://e2b.dev/docs",
		Summary:    "Zero-CLI X-API-Key bound through sw secrets (also supports Novita Sandbox via api_base / SW_E2B_API_BASE)",
		NextAction: "sw secrets bind E2B_API_KEY --provider <op|bw|keychain|env_file> ...",
	},
	{
		Kind:       "freestyle",
		Tier:       providerSetupTierKey,
		DocsURL:    "https://docs.freestyle.sh",
		Summary:    "Zero-CLI Bearer API key bound through sw secrets",
		NextAction: "sw secrets bind FREESTYLE_API_KEY --provider <op|bw|keychain|env_file> ...",
	},
	{
		Kind:       "fly-sprites",
		Tier:       providerSetupTierKey,
		DocsURL:    "https://sprites.dev/docs",
		Summary:    "Zero-CLI Bearer token bound through sw secrets",
		NextAction: "sw secrets bind SPRITES_TOKEN --provider <op|bw|keychain|env_file> ...",
	},
	{
		Kind:       "blaxel",
		Tier:       providerSetupTierKey,
		DocsURL:    "https://docs.blaxel.ai",
		Summary:    "Zero-CLI Bearer API key bound through sw secrets",
		NextAction: "sw secrets bind BL_API_KEY --provider <op|bw|keychain|env_file> ...",
	},
	{
		Kind:       "unikraft-cloud",
		Tier:       providerSetupTierKey,
		DocsURL:    "https://unikraft.cloud/docs",
		Summary:    "Zero-CLI Bearer token bound through sw secrets",
		NextAction: "sw secrets bind UKC_TOKEN --provider <op|bw|keychain|env_file> ...",
	},
	{
		Kind:       "vercel",
		Tier:       providerSetupTierKey,
		DocsURL:    "https://vercel.com/docs/rest-api",
		Summary:    "Zero-CLI Bearer token bound through sw secrets",
		NextAction: "sw secrets bind VERCEL_TOKEN --provider <op|bw|keychain|env_file> ...",
	},
	{
		Kind:       "boat",
		Tier:       providerSetupTierKey,
		DocsURL:    "https://boat.dev/docs",
		Summary:    "Zero-CLI Bearer API key bound through sw secrets",
		NextAction: "sw secrets bind BOAT_API_KEY --provider <op|bw|keychain|env_file> ...",
	},
	{
		Kind:       "runpod",
		Tier:       providerSetupTierKey,
		DocsURL:    "https://docs.runpod.io/",
		Summary:    "Zero-CLI Bearer API key bound through sw secrets",
		NextAction: "sw secrets bind RUNPOD_API_KEY --provider <op|bw|keychain|env_file> ...",
	},
	{
		Kind:       "hetzner",
		Tier:       providerSetupTierKey,
		DocsURL:    "https://docs.hetzner.cloud/",
		Summary:    "Zero-CLI Bearer API token bound through sw secrets",
		NextAction: "sw secrets bind HCLOUD_TOKEN --provider <op|bw|keychain|env_file> ...",
	},
}

type providerSetupEnv struct {
	homeDir   func() (string, error)
	lookPath  func(string) (string, error)
	stat      func(string) (os.FileInfo, error)
	mkdirAll  func(string, os.FileMode) error
	getenv    func(string) string
	run       func(context.Context, runner.Command) (runner.Result, error)
	canPrompt func() bool
}

func defaultProviderSetupEnv(stdin io.Reader) providerSetupEnv {
	return providerSetupEnv{
		homeDir:  os.UserHomeDir,
		lookPath: exec.LookPath,
		stat:     os.Stat,
		mkdirAll: os.MkdirAll,
		getenv:   os.Getenv,
		run:      (runner.ExecRunner{}).Run,
		canPrompt: func() bool {
			return hasInteractiveTerminal(stdin)
		},
	}
}

type providerSetupGCPRequest struct {
	contextName    string
	instanceID     string
	project        string
	zone           string
	account        string
	headless       bool
	checkOnly      bool
	nonInteractive bool
	configPath     string
	socket         string
}

type providerSetupGCPResult struct {
	Kind              string   `json:"kind" yaml:"kind"`
	Tier              string   `json:"tier" yaml:"tier"`
	Context           string   `json:"context" yaml:"context"`
	Instance          string   `json:"instance,omitempty" yaml:"instance,omitempty"`
	Account           string   `json:"account,omitempty" yaml:"account,omitempty"`
	ConfigDir         string   `json:"config_dir" yaml:"config_dir"`
	Project           string   `json:"project,omitempty" yaml:"project,omitempty"`
	Zone              string   `json:"zone,omitempty" yaml:"zone,omitempty"`
	GCloudPath        string   `json:"gcloud_path,omitempty" yaml:"gcloud_path,omitempty"`
	CheckOnly         bool     `json:"check_only" yaml:"check_only"`
	Ready             bool     `json:"ready" yaml:"ready"`
	TokenOK           bool     `json:"token_ok" yaml:"token_ok"`
	ComputeAPIEnabled *bool    `json:"compute_api_enabled,omitempty" yaml:"compute_api_enabled,omitempty"`
	ConfigUpdated     bool     `json:"config_updated" yaml:"config_updated"`
	DaemonReloaded    bool     `json:"daemon_reloaded" yaml:"daemon_reloaded"`
	Warnings          []string `json:"warnings,omitempty" yaml:"warnings,omitempty"`
}

func newProviderSetupCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		instance  string
		project   string
		zone      string
		account   string
		headless  bool
		checkOnly bool
	)
	cmd := &cobra.Command{
		Use:   "setup [kind]",
		Short: "Guide tiered onboarding and context-isolated authentication for cloud compute providers",
		Long: "Lists provider onboarding tiers (key, bootstrap, login) when called with no arguments, or sets up\n" +
			"a specific provider kind. For `gcp`, creates an isolated per-context CLOUDSDK_CONFIG directory\n" +
			"(never importing or modifying ~/.config/gcloud), signs in with `gcloud`, verifies project access,\n" +
			"and pins `contexts.<ctx>.integrations.{gcp_account,gcp_config_dir}` in config.toml.",
		Args:        cobra.MaximumNArgs(1),
		Annotations: map[string]string{skipConfigAnnotation: "true", optionalConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			env := defaultProviderSetupEnv(cmd.InOrStdin())
			if len(args) == 0 {
				return renderProviderSetupCatalog(cmd.OutOrStdout(), options, env)
			}
			kind := strings.ToLower(strings.TrimSpace(args[0]))
			switch kind {
			case "gcp":
				cfgPath, err := resolveProviderConfigPath(options)
				if err != nil {
					return err
				}
				ctxName := resolveSetupContextName(options, env)
				req := providerSetupGCPRequest{
					contextName:    ctxName,
					instanceID:     instance,
					project:        project,
					zone:           zone,
					account:        account,
					headless:       headless,
					checkOnly:      checkOnly,
					nonInteractive: options.nonInteractive,
					configPath:     cfgPath,
					socket:         daemon.socket,
				}
				res, runErr := runProviderSetupGCP(cmd.Context(), req, env, cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr())
				if renderErr := renderProviderSetupGCPResult(cmd.OutOrStdout(), options, res); renderErr != nil && runErr == nil {
					return renderErr
				}
				return runErr
			default:
				for _, spec := range providerSetupCatalog {
					if spec.Kind == kind {
						return renderSingleProviderSetupGuide(cmd.OutOrStdout(), options, spec)
					}
				}
				return clierror.New(
					"SW_PROVIDER_KIND_UNKNOWN",
					fmt.Sprintf("unknown provider setup kind %q", args[0]),
				).WithHint("Run `sw provider setup` to list supported provider kinds and tiers.")
			}
		},
	}
	cmd.Flags().StringVar(&instance, "instance", "", "Provider instance ID to register (defaults to gcp for default context, or gcp-<context>)")
	cmd.Flags().StringVar(&project, "project", "", "Google Cloud project ID to bind to this provider instance")
	cmd.Flags().StringVar(&zone, "zone", "", "Google Compute Engine zone (default "+defaultGCPZone+")")
	cmd.Flags().StringVar(&account, "account", "", "Expected Google account email to pin for this context")
	cmd.Flags().BoolVar(&headless, "headless", false, "Use browserless login flow (`gcloud auth login --no-launch-browser`)")
	cmd.Flags().BoolVar(&checkOnly, "check", false, "Read-only readiness verification; never sign in or mutate config.toml")
	return cmd
}

func resolveSetupContextName(options *globalOptions, env providerSetupEnv) string {
	if options != nil {
		if ctx := strings.TrimSpace(options.resolveContextOnce("", "")); ctx != "" {
			return ctx
		}
	}
	if ctx := strings.TrimSpace(env.getenv("SOMEWHERE_CONTEXT")); ctx != "" {
		return ctx
	}
	return "default"
}

func defaultContextGCloudConfigDir(home, contextName string) string {
	return filepath.Join(home, ".local", "state", "somewhere", "contexts", contextName, "cli", "gcloud")
}

func contractHomePrefix(home, path string) string {
	cleanHome := filepath.Clean(home)
	cleanPath := filepath.Clean(path)
	if cleanHome != "" && strings.HasPrefix(cleanPath, cleanHome+string(filepath.Separator)) {
		return "~/" + strings.TrimPrefix(cleanPath, cleanHome+string(filepath.Separator))
	}
	return cleanPath
}

func expandHomePrefix(home, raw string) string {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "~/") && home != "" {
		return filepath.Join(home, strings.TrimPrefix(trimmed, "~/"))
	}
	return trimmed
}

func findGCloudCLI(env providerSetupEnv) (string, bool) {
	if p, err := env.lookPath("gcloud"); err == nil && strings.TrimSpace(p) != "" {
		return p, true
	}
	home, err := env.homeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", false
	}
	candidates := []string{
		filepath.Join(home, ".local", "bin", "gcloud"),
		filepath.Join(home, "google-cloud-sdk", "bin", "gcloud"),
		"/opt/homebrew/bin/gcloud",
		"/usr/local/bin/gcloud",
	}
	for _, c := range candidates {
		if info, statErr := env.stat(c); statErr == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return c, true
		}
	}
	return "", false
}

func isHeadlessEnv(explicit bool, env providerSetupEnv) bool {
	if explicit {
		return true
	}
	if strings.TrimSpace(env.getenv("SSH_CONNECTION")) != "" || strings.TrimSpace(env.getenv("SSH_TTY")) != "" {
		if strings.TrimSpace(env.getenv("DISPLAY")) == "" && strings.TrimSpace(env.getenv("WAYLAND_DISPLAY")) == "" {
			return true
		}
	}
	return false
}

var forbiddenGCloudAuthKeys = map[string]bool{
	"impersonate_service_account": true,
	"access_token_file":           true,
	"credential_file_override":    true,
}

func checkPersistedGCloudAuthOverrides(configDir string) error {
	active := "default"
	activePath := filepath.Join(filepath.Clean(configDir), "active_config")
	if data, err := os.ReadFile(activePath); err == nil { // #nosec G304 -- isolated gcloud config directory validated by caller
		if trimmed := strings.TrimSpace(string(data)); trimmed != "" {
			active = trimmed
		}
	}
	if strings.ContainsAny(active, "/\\") || active == "." || active == ".." {
		return clierror.New(
			"SW_PROVIDER_NOT_READY",
			fmt.Sprintf("invalid gcloud active_config name %q in %s", active, configDir),
		)
	}
	cfgPath := filepath.Join(filepath.Clean(configDir), "configurations", "config_"+active)
	data, err := os.ReadFile(cfgPath) // #nosec G304 G703 -- active validated as single path segment inside configDir
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return clierror.New(
			"SW_PROVIDER_NOT_READY",
			fmt.Sprintf("cannot read gcloud configuration %s", cfgPath),
		).WithCause(err)
	}
	inAuth := false
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inAuth = strings.EqualFold(strings.TrimSpace(line[1:len(line)-1]), "auth")
			continue
		}
		if !inAuth {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		if forbiddenGCloudAuthKeys[key] && strings.TrimSpace(v) != "" {
			return clierror.New(
				"SW_PROVIDER_NOT_READY",
				fmt.Sprintf("gcloud configuration %s sets auth/%s, which overrides the pinned account", cfgPath, key),
			).WithHint(fmt.Sprintf("Unset auth/%s in %s before using this context.", key, cfgPath))
		}
	}
	return nil
}

func isolatedGCloudCmd(gcloudPath, configDir string, args []string, interactive bool, stdin io.Reader, stdout, stderr io.Writer) runner.Command {
	envMap := map[string]string{
		"CLOUDSDK_CORE_DISABLE_PROMPTS": "1",
	}
	publicEnv := map[string]bool{
		"CLOUDSDK_CORE_DISABLE_PROMPTS": true,
	}
	if strings.TrimSpace(configDir) != "" {
		envMap["CLOUDSDK_CONFIG"] = configDir
		publicEnv["CLOUDSDK_CONFIG"] = true
	}
	cmd := runner.Command{
		Name:        gcloudPath,
		Args:        args,
		Env:         envMap,
		UnsetEnv:    buildUnsetGCPEnv(),
		PublicEnv:   publicEnv,
		Interactive: interactive,
	}
	if interactive {
		cmd.Stdin = stdin
		cmd.Stdout = stdout
		cmd.Stderr = stderr
	}
	return cmd
}

func runProviderSetupGCP(
	ctx context.Context,
	req providerSetupGCPRequest,
	env providerSetupEnv,
	stdin io.Reader,
	stdout, stderr io.Writer,
) (providerSetupGCPResult, error) {
	ctxName := strings.TrimSpace(req.contextName)
	if ctxName == "" {
		ctxName = "default"
	}
	if !config.ValidContextName(ctxName) {
		return providerSetupGCPResult{Kind: "gcp", Tier: string(providerSetupTierLogin), Context: ctxName, CheckOnly: req.checkOnly},
			clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("invalid context name %q", ctxName))
	}

	home, err := env.homeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return providerSetupGCPResult{Kind: "gcp", Tier: string(providerSetupTierLogin), Context: ctxName, CheckOnly: req.checkOnly},
			clierror.New("SW_PROVIDER_SETUP_FAILED", "cannot determine home directory for isolated gcloud config")
	}

	// Load existing host config strictly when the file already exists so invalid config
	// is never silently discarded and omitted flags preserve prior instance/context pins.
	var loadedCfg *config.Config
	var existingCtx *config.ContextConfig
	if req.configPath != "" {
		if _, stErr := env.stat(req.configPath); stErr == nil {
			loaded, loadErr := config.Load(config.Options{ExplicitPath: req.configPath, HomeDir: home})
			if loadErr != nil {
				return providerSetupGCPResult{Kind: "gcp", Tier: string(providerSetupTierLogin), Context: ctxName, CheckOnly: req.checkOnly}, loadErr
			}
			loadedCopy := loaded
			loadedCfg = &loadedCopy
			if c, ok := loaded.Contexts[ctxName]; ok {
				copyCfg := c
				existingCtx = &copyCfg
			}
		}
	}

	storedAccount := ""
	storedConfigDir := ""
	if existingCtx != nil && existingCtx.Integrations != nil {
		storedAccount = strings.TrimSpace(existingCtx.Integrations.GCPAccount)
		storedConfigDir = strings.TrimSpace(existingCtx.Integrations.GCPConfigDir)
	}

	rawConfigDir := defaultContextGCloudConfigDir(home, ctxName)
	useSharedHostDir := false
	if storedConfigDir != "" {
		rawConfigDir = expandHomePrefix(home, storedConfigDir)
	} else if req.checkOnly && storedAccount != "" {
		// Account-only pin without gcp_config_dir runs against the host default store (~/.config/gcloud)
		// in swd and doctor; match that directory during --check instead of probing an unused path.
		rawConfigDir = filepath.Join(home, ".config", "gcloud")
		useSharedHostDir = true
	}

	expectedAccount := strings.TrimSpace(req.account)
	if req.checkOnly && expectedAccount != "" && storedAccount != "" && !strings.EqualFold(expectedAccount, storedAccount) {
		return providerSetupGCPResult{Kind: "gcp", Tier: string(providerSetupTierLogin), Context: ctxName, Account: storedAccount, ConfigDir: rawConfigDir, CheckOnly: true},
			clierror.New(
				"SW_PROVIDER_NOT_READY",
				fmt.Sprintf("--account %q does not match stored contexts.%s.integrations.gcp_account %q", expectedAccount, ctxName, storedAccount),
			).WithHint(fmt.Sprintf("Omit --account to check the stored pin, or re-run `sw provider setup gcp --context %s --account %s` to re-pin.", ctxName, expectedAccount))
	}
	if expectedAccount == "" {
		expectedAccount = storedAccount
	}
	if expectedAccount != "" && !config.ValidGCPAccount(expectedAccount) {
		return providerSetupGCPResult{Kind: "gcp", Tier: string(providerSetupTierLogin), Context: ctxName, ConfigDir: rawConfigDir, CheckOnly: req.checkOnly},
			clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("invalid --account %q; expected a Google account email without flags or spaces", expectedAccount))
	}

	instanceID := strings.TrimSpace(req.instanceID)
	if instanceID == "" {
		if ctxName == "default" {
			instanceID = "gcp"
		} else {
			instanceID = "gcp-" + ctxName
		}
	}
	if !kindName.MatchString(instanceID) {
		return providerSetupGCPResult{Kind: "gcp", Tier: string(providerSetupTierLogin), Context: ctxName, ConfigDir: rawConfigDir, CheckOnly: req.checkOnly},
			clierror.New("SW_PROVIDER_INSTANCE_INVALID", fmt.Sprintf("--instance %q is not a valid instance ID", instanceID))
	}

	// Refuse cross-context instance collisions up front before reading or mutating another context's instance.
	if loadedCfg != nil {
		otherNames := make([]string, 0, len(loadedCfg.Contexts))
		for other := range loadedCfg.Contexts {
			if other != ctxName {
				otherNames = append(otherNames, other)
			}
		}
		slices.Sort(otherNames)
		for _, other := range otherNames {
			if slices.Contains(loadedCfg.Contexts[other].Providers, instanceID) {
				return providerSetupGCPResult{Kind: "gcp", Tier: string(providerSetupTierLogin), Context: ctxName, Instance: instanceID, ConfigDir: rawConfigDir, CheckOnly: req.checkOnly},
					clierror.New(
						"SW_PROVIDER_INSTANCE_CONFLICT",
						fmt.Sprintf("instance %q is already owned by context %q", instanceID, other),
					).WithHint("Pass --instance <id> to register GCP under a distinct instance ID.")
			}
		}
	}

	// Preserve existing registered instance project/zone when omitted on re-run or --check.
	existingProject := ""
	existingZone := ""
	if req.configPath != "" {
		if instKind, instCfg, found, instErr := config.InstanceConfigValues(req.configPath, instanceID); instErr == nil && found && instKind == "gcp" {
			existingProject = strings.TrimSpace(instCfg["project"])
			existingZone = strings.TrimSpace(instCfg["zone"])
		}
	}

	zone := strings.TrimSpace(req.zone)
	if zone == "" {
		if existingZone != "" {
			zone = existingZone
		} else {
			zone = defaultGCPZone
		}
	}
	project := strings.TrimSpace(req.project)
	if project == "" {
		project = existingProject
	}

	res := providerSetupGCPResult{
		Kind:      "gcp",
		Tier:      string(providerSetupTierLogin),
		Context:   ctxName,
		Instance:  instanceID,
		Account:   expectedAccount,
		ConfigDir: rawConfigDir,
		Project:   project,
		Zone:      zone,
		CheckOnly: req.checkOnly,
	}

	gcloudPath, found := findGCloudCLI(env)
	if !found {
		return res, clierror.New(
			"SW_GCLOUD_CLI_NOT_INSTALLED",
			"official Google Cloud CLI (gcloud) was not found in PATH or standard locations",
		).WithHint(fmt.Sprintf("Install the official Google Cloud CLI (%s) and re-run `sw provider setup gcp --context %s`.", gcloudInstallDocsURL, ctxName))
	}
	res.GCloudPath = gcloudPath

	info, statErr := env.stat(rawConfigDir)
	dirExists := statErr == nil && info.IsDir()
	if req.checkOnly {
		if ctxName != "default" && storedAccount == "" {
			return res, clierror.New(
				"SW_PROVIDER_NOT_READY",
				fmt.Sprintf("context %q has no stored contexts.%s.integrations.gcp_account pin (swd fails closed without an explicit pin)", ctxName, ctxName),
			).WithHint(fmt.Sprintf("Run `sw provider setup gcp --context %s` to pin an account.", ctxName))
		}
		if !dirExists {
			return res, clierror.New(
				"SW_PROVIDER_NOT_READY",
				fmt.Sprintf("isolated gcloud config directory %s does not exist for context %q", rawConfigDir, ctxName),
			).WithHint(fmt.Sprintf("Run `sw provider setup gcp --context %s --project <project-id>` to sign in inside an isolated home.", ctxName))
		}
	} else if !dirExists {
		if mkErr := env.mkdirAll(rawConfigDir, 0o700); mkErr != nil {
			return res, clierror.New("SW_PROVIDER_SETUP_FAILED", fmt.Sprintf("cannot create isolated gcloud directory %s", rawConfigDir)).WithCause(mkErr)
		}
	}

	if overrideErr := checkPersistedGCloudAuthOverrides(rawConfigDir); overrideErr != nil {
		return res, overrideErr
	}

	// Probe currently active account inside the isolated CLOUDSDK_CONFIG (never global ~/.config/gcloud).
	activeAccount := queryIsolatedGCloudActiveAccount(ctx, env, gcloudPath, rawConfigDir)

	needsLogin := activeAccount == "" || (expectedAccount != "" && !strings.EqualFold(activeAccount, expectedAccount))
	if req.checkOnly {
		if activeAccount == "" {
			return res, clierror.New(
				"SW_PROVIDER_NOT_READY",
				fmt.Sprintf("no active gcloud login found in isolated home %s for context %q", rawConfigDir, ctxName),
			).WithHint(fmt.Sprintf("Run `sw provider setup gcp --context %s` to sign in.", ctxName))
		}
		if expectedAccount != "" && !strings.EqualFold(activeAccount, expectedAccount) {
			res.Account = activeAccount
			return res, clierror.New(
				"SW_PROVIDER_NOT_READY",
				fmt.Sprintf("isolated gcloud home %s is signed in as %q, expected %q for context %q", rawConfigDir, activeAccount, expectedAccount, ctxName),
			).WithHint(fmt.Sprintf("Run `sw provider setup gcp --context %s --account %s` to re-authenticate.", ctxName, expectedAccount))
		}
		res.Account = activeAccount
	} else if needsLogin {
		if req.nonInteractive || !env.canPrompt() {
			return res, clierror.New(
				"SW_INTERACTION_REQUIRED",
				fmt.Sprintf("interactive gcloud sign-in is required for context %q in %s", ctxName, rawConfigDir),
			).WithHint(fmt.Sprintf("Run `sw provider setup gcp --context %s` in an interactive terminal (pass `--headless` over SSH).", ctxName))
		}
		loginArgs := []string{"auth", "login", "--brief"}
		if isHeadlessEnv(req.headless, env) {
			loginArgs = append(loginArgs, "--no-launch-browser")
		}
		if _, err := env.run(ctx, isolatedGCloudCmd(gcloudPath, rawConfigDir, loginArgs, true, stdin, stdout, stderr)); err != nil {
			return res, clierror.New("SW_PROVIDER_SETUP_FAILED", "gcloud auth login failed").WithCause(err)
		}
		activeAccount = queryIsolatedGCloudActiveAccount(ctx, env, gcloudPath, rawConfigDir)
		if activeAccount == "" {
			return res, clierror.New("SW_PROVIDER_SETUP_FAILED", fmt.Sprintf("gcloud login completed but no active account was found in %s", rawConfigDir))
		}
		if expectedAccount != "" && !strings.EqualFold(activeAccount, expectedAccount) {
			res.Account = activeAccount
			return res, clierror.New(
				"SW_PROVIDER_SETUP_FAILED",
				fmt.Sprintf("signed in as %q, which does not match requested --account %q", activeAccount, expectedAccount),
			).WithHint("Sign in with the intended Google account or omit --account to pin the signed-in identity.")
		}
		res.Account = activeAccount
	} else {
		res.Account = activeAccount
	}

	if !config.ValidGCPAccount(res.Account) {
		return res, clierror.New("SW_PROVIDER_SETUP_FAILED", fmt.Sprintf("unexpected gcloud account value %q", res.Account))
	}

	// Verify short-lived bearer token minting for the exact pinned account in this isolated home.
	tokRes, tokErr := env.run(ctx, isolatedGCloudCmd(
		gcloudPath,
		rawConfigDir,
		[]string{"auth", "print-access-token", "--quiet", "--account=" + res.Account},
		false, nil, nil, nil,
	))
	if tokErr != nil || strings.TrimSpace(string(tokRes.Stdout)) == "" {
		return res, clierror.New(
			"SW_PROVIDER_NOT_READY",
			fmt.Sprintf("gcloud could not mint an access token for %s in %s", res.Account, rawConfigDir),
		).WithCause(tokErr).WithHint(fmt.Sprintf("Re-run `sw provider setup gcp --context %s --account %s`.", ctxName, res.Account))
	}
	res.TokenOK = true

	// Resolve default project from isolated config if omitted on CLI.
	if project == "" {
		if projRes, projErr := env.run(ctx, isolatedGCloudCmd(
			gcloudPath, rawConfigDir, []string{"config", "get-value", "core/project", "--quiet"}, false, nil, nil, nil,
		)); projErr == nil {
			cand := strings.TrimSpace(string(projRes.Stdout))
			if cand != "" && cand != "(unset)" {
				project = cand
			}
		}
	}
	res.Project = project

	// Verify project accessibility and Compute Engine API status (read-only; never auto-enable APIs/billing).
	if project != "" {
		if _, descErr := env.run(ctx, isolatedGCloudCmd(
			gcloudPath, rawConfigDir, []string{"projects", "describe", project, "--account=" + res.Account, "--format=value(projectId)"}, false, nil, nil, nil,
		)); descErr != nil {
			return res, clierror.New(
				"SW_PROVIDER_NOT_READY",
				fmt.Sprintf("account %s cannot access GCP project %q", res.Account, project),
			).WithCause(descErr).WithHint("Pass `--project <id>` for a project accessible to this Google account.")
		}
		svcRes, svcErr := env.run(ctx, isolatedGCloudCmd(
			gcloudPath, rawConfigDir,
			[]string{"services", "list", "--enabled", "--project=" + project, "--account=" + res.Account, "--filter=config.name:compute.googleapis.com", "--format=value(config.name)"},
			false, nil, nil, nil,
		))
		if svcErr == nil {
			enabled := strings.Contains(string(svcRes.Stdout), "compute.googleapis.com")
			res.ComputeAPIEnabled = &enabled
			if !enabled {
				res.Warnings = append(res.Warnings, fmt.Sprintf("Compute Engine API (compute.googleapis.com) is not enabled on project %q; enable it explicitly before allocating GCE VMs", project))
			}
		} else {
			res.Warnings = append(res.Warnings, fmt.Sprintf("could not verify compute.googleapis.com status on project %q", project))
		}
	} else {
		res.Warnings = append(res.Warnings, "no --project specified; pass --project <id> to register a gcp compute instance alongside the context pin")
	}

	if req.checkOnly {
		if useSharedHostDir {
			res.Warnings = append(res.Warnings, "context pins gcp_account without gcp_config_dir (using shared ~/.config/gcloud); run setup without --check to migrate into a per-context isolated home")
		}
		if res.ComputeAPIEnabled != nil && !*res.ComputeAPIEnabled {
			res.Ready = false
			return res, clierror.New(
				"SW_PROVIDER_NOT_READY",
				fmt.Sprintf("Compute Engine API (compute.googleapis.com) is disabled on project %q", project),
			).WithHint(fmt.Sprintf("Enable compute.googleapis.com on project %q before allocating GCE VMs.", project))
		}
		res.Ready = res.TokenOK && project != ""
		if project == "" {
			return res, clierror.New(
				"SW_PROVIDER_NOT_READY",
				fmt.Sprintf("gcloud auth for %s is valid, but no GCP project is configured for instance %q", res.Account, instanceID),
			).WithHint(fmt.Sprintf("Run `sw provider setup gcp --context %s --project <project-id>` to bind a project.", ctxName))
		}
		return res, nil
	}

	// Persist defaults inside the isolated CLOUDSDK_CONFIG (never touching ~/.config/gcloud).
	if project != "" {
		_, _ = env.run(ctx, isolatedGCloudCmd(gcloudPath, rawConfigDir, []string{"config", "set", "project", project, "--quiet"}, false, nil, nil, nil))
		_, _ = env.run(ctx, isolatedGCloudCmd(gcloudPath, rawConfigDir, []string{"config", "set", "compute/zone", zone, "--quiet"}, false, nil, nil, nil))
	}

	storedDir := contractHomePrefix(home, rawConfigDir)
	if project != "" {
		if existingKind, found, kindErr := config.InstanceKind(req.configPath, instanceID); kindErr == nil && found && existingKind != "" && existingKind != "gcp" {
			return res, clierror.New(
				"SW_PROVIDER_INSTANCE_CONFLICT",
				fmt.Sprintf("%s already defines instance %q with kind %q (cannot overwrite with \"gcp\")", req.configPath, instanceID, existingKind),
			).WithHint("Pass `--instance <id>` to register GCP under a distinct instance ID.")
		}
	}
	if err := config.UpsertGCPProviderSetup(req.configPath, ctxName, res.Account, storedDir, instanceID, project, zone); err != nil {
		return res, err
	}
	res.ConfigUpdated = true
	daemonRunning := strings.TrimSpace(req.socket) != ""
	if daemonRunning {
		if _, sockErr := env.stat(req.socket); sockErr != nil {
			daemonRunning = false
		}
	}
	res.DaemonReloaded = notifyDaemonConfigReload(ctx, req.socket)
	if daemonRunning && !res.DaemonReloaded {
		res.Warnings = append(res.Warnings, "running swd did not acknowledge reload; restart swd before relying on the updated GCP context pin")
	}
	res.Ready = res.TokenOK && (!daemonRunning || res.DaemonReloaded) && (res.ComputeAPIEnabled == nil || *res.ComputeAPIEnabled)
	return res, nil
}

func queryIsolatedGCloudActiveAccount(ctx context.Context, env providerSetupEnv, gcloudPath, configDir string) string {
	out, err := env.run(ctx, isolatedGCloudCmd(
		gcloudPath, configDir,
		[]string{"auth", "list", "--filter=status:ACTIVE", "--format=value(account)", "--quiet"},
		false, nil, nil, nil,
	))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out.Stdout), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && trimmed != "(unset)" {
			return trimmed
		}
	}
	return ""
}

func renderProviderSetupCatalog(out io.Writer, options *globalOptions, env providerSetupEnv) error {
	type catalogRow struct {
		providerSetupSpec
		CLIStatus string `json:"cli_status" yaml:"cli_status"`
	}
	rows := make([]catalogRow, 0, len(providerSetupCatalog))
	for _, spec := range providerSetupCatalog {
		status := "not required"
		if spec.CLI != "" {
			if p, err := env.lookPath(spec.CLI); err == nil && p != "" {
				status = "found"
			} else if spec.CLI == "gcloud" {
				if _, ok := findGCloudCLI(env); ok {
					status = "found"
				} else {
					status = "missing"
				}
			} else {
				status = "missing"
			}
		}
		rows = append(rows, catalogRow{providerSetupSpec: spec, CLIStatus: status})
	}
	if options != nil && structured(options.format) {
		return output.Encode(out, options.format, rows)
	}
	noColor := options != nil && options.noColor
	table := output.NewHumanTable(out, noColor, "KIND", "TIER", "CLI", "STATUS", "NEXT STEP")
	for _, r := range rows {
		cliName := r.CLI
		if cliName == "" {
			cliName = "-"
		}
		table.AddRow(r.Kind, string(r.Tier), cliName, r.CLIStatus, r.NextAction)
	}
	return table.Render()
}

func renderSingleProviderSetupGuide(out io.Writer, options *globalOptions, spec providerSetupSpec) error {
	if options != nil && structured(options.format) {
		return output.Encode(out, options.format, spec)
	}
	_, err := fmt.Fprintf(out, "%s (tier: %s)\n  %s\n  next: %s\n  docs: %s\n", spec.Kind, spec.Tier, spec.Summary, spec.NextAction, spec.DocsURL)
	return err
}

func renderProviderSetupGCPResult(out io.Writer, options *globalOptions, res providerSetupGCPResult) error {
	if options != nil && structured(options.format) {
		return output.Encode(out, options.format, res)
	}
	if !res.Ready && res.GCloudPath == "" {
		return nil
	}
	mode := "setup"
	if res.CheckOnly {
		mode = "check"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "gcp (%s, tier: %s, context: %s)\n", mode, res.Tier, res.Context)
	if res.GCloudPath != "" {
		fmt.Fprintf(&b, "  gcloud:  %s\n", res.GCloudPath)
	}
	fmt.Fprintf(&b, "  home:    %s\n", res.ConfigDir)
	if res.Account != "" {
		fmt.Fprintf(&b, "  account: %s\n", res.Account)
	}
	if res.Project != "" {
		fmt.Fprintf(&b, "  project: %s (zone %s)\n", res.Project, res.Zone)
	}
	if res.TokenOK {
		fmt.Fprintf(&b, "  token:   ok\n")
	}
	if res.ComputeAPIEnabled != nil {
		if *res.ComputeAPIEnabled {
			fmt.Fprintf(&b, "  compute: compute.googleapis.com enabled\n")
		} else {
			fmt.Fprintf(&b, "  compute: compute.googleapis.com disabled\n")
		}
	}
	if res.ConfigUpdated {
		fmt.Fprintf(&b, "  config:  pinned contexts.%s.integrations.{gcp_account,gcp_config_dir}", res.Context)
		if res.Project != "" {
			fmt.Fprintf(&b, " and registered instance %s", res.Instance)
		}
		b.WriteString("\n")
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(&b, "  warn:    %s\n", w)
	}
	_, err := io.WriteString(out, b.String())
	return err
}

// doctorGCPContextChecks performs fast, read-only local checks for every context
// declaring GCP integration settings (zero network calls, zero mutations).
func doctorGCPContextChecks(cfg config.Config, home string, lookPath func(string) (string, error), stat func(string) (os.FileInfo, error)) []cliHostCheck {
	if len(cfg.Contexts) == 0 {
		return nil
	}
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if stat == nil {
		stat = os.Stat
	}
	env := providerSetupEnv{
		homeDir:  func() (string, error) { return home, nil },
		lookPath: lookPath,
		stat:     stat,
	}
	names := make([]string, 0, len(cfg.Contexts))
	for name := range cfg.Contexts {
		names = append(names, name)
	}
	sort.Strings(names)

	var checks []cliHostCheck
	_, hasGCloud := findGCloudCLI(env)
	for _, name := range names {
		ctxCfg := cfg.Contexts[name]
		if ctxCfg.Integrations == nil {
			continue
		}
		acct := strings.TrimSpace(ctxCfg.Integrations.GCPAccount)
		rawDir := strings.TrimSpace(ctxCfg.Integrations.GCPConfigDir)
		if acct == "" && rawDir == "" {
			continue
		}
		checkName := "gcp-context-" + name
		fix := fmt.Sprintf("sw provider setup gcp --context %s", name)
		if !hasGCloud {
			checks = append(checks, cliHostCheck{
				Subject: "host",
				Name:    checkName,
				Level:   "fail",
				Message: fmt.Sprintf("context %q pins GCP (%s) but gcloud CLI was not found", name, acct),
				Fix:     fmt.Sprintf("Install gcloud (%s), then run `%s`", gcloudInstallDocsURL, fix),
			})
			continue
		}
		if acct == "" {
			checks = append(checks, cliHostCheck{
				Subject: "host",
				Name:    checkName,
				Level:   "fail",
				Message: fmt.Sprintf("context %q sets integrations.gcp_config_dir without integrations.gcp_account", name),
				Fix:     fix,
			})
			continue
		}
		if rawDir != "" {
			expanded := expandHomePrefix(home, rawDir)
			info, err := stat(expanded)
			if err != nil || !info.IsDir() {
				checks = append(checks, cliHostCheck{
					Subject: "host",
					Name:    checkName,
					Level:   "fail",
					Message: fmt.Sprintf("context %q isolated gcloud home %s is missing", name, expanded),
					Fix:     fix,
				})
				continue
			}
			// Check whether credentials DB exists inside the isolated config dir.
			if _, credErr := stat(filepath.Join(expanded, "credentials.db")); credErr != nil {
				checks = append(checks, cliHostCheck{
					Subject: "host",
					Name:    checkName,
					Level:   "warn",
					Message: fmt.Sprintf("context %q isolated gcloud home %s has no credentials.db yet (account %s)", name, expanded, acct),
					Fix:     fix,
				})
				continue
			}
			checks = append(checks, cliHostCheck{
				Subject: "host",
				Name:    checkName,
				Level:   "ok",
				Message: fmt.Sprintf("context %q pinned to %s in isolated home %s", name, acct, rawDir),
			})
			continue
		}
		checks = append(checks, cliHostCheck{
			Subject: "host",
			Name:    checkName,
			Level:   "ok",
			Message: fmt.Sprintf("context %q pinned to %s (shared host gcloud store)", name, acct),
		})
	}
	return checks
}

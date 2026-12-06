package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func TestProviderSetupGCPFullFlowAndIsolation(t *testing.T) {
	home := t.TempDir()
	cfgPath := filepath.Join(home, ".config", "somewhere", "config.toml")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}

	var ran []runner.Command
	loggedIn := false
	env := providerSetupEnv{
		homeDir: func() (string, error) { return home, nil },
		lookPath: func(name string) (string, error) {
			if name == "gcloud" {
				return "/usr/bin/gcloud", nil
			}
			return "", errors.New("missing")
		},
		stat:      os.Stat,
		mkdirAll:  os.MkdirAll,
		getenv:    func(string) string { return "" },
		canPrompt: func() bool { return true },
		run: func(_ context.Context, cmd runner.Command) (runner.Result, error) {
			ran = append(ran, cmd)
			joined := strings.Join(cmd.Args, " ")
			switch {
			case strings.HasPrefix(joined, "auth list"):
				if loggedIn {
					return runner.Result{Stdout: []byte("ratmreilly@gmail.com\n")}, nil
				}
				return runner.Result{}, nil
			case strings.HasPrefix(joined, "auth login"):
				loggedIn = true
				return runner.Result{}, nil
			case strings.HasPrefix(joined, "auth print-access-token"):
				return runner.Result{Stdout: []byte("ya29.isolated-token\n")}, nil
			case strings.HasPrefix(joined, "projects describe"):
				return runner.Result{Stdout: []byte("my-personal-proj\n")}, nil
			case strings.HasPrefix(joined, "services list"):
				return runner.Result{Stdout: []byte("compute.googleapis.com\n")}, nil
			default:
				return runner.Result{}, nil
			}
		},
	}

	req := providerSetupGCPRequest{
		contextName: "personal",
		project:     "my-personal-proj",
		zone:        "europe-west1-b",
		account:     "ratmreilly@gmail.com",
		headless:    true,
		configPath:  cfgPath,
	}
	res, err := runProviderSetupGCP(context.Background(), req, env, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	wantDir := filepath.Join(home, ".local", "state", "somewhere", "contexts", "personal", "cli", "gcloud")
	if !res.Ready || !res.TokenOK || !res.ConfigUpdated {
		t.Fatalf("expected ready & updated result, got: %+v", res)
	}
	if res.Account != "ratmreilly@gmail.com" || res.ConfigDir != wantDir || res.Instance != "gcp-personal" {
		t.Fatalf("unexpected result fields (expected non-default context to register gcp-personal): %+v", res)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("expected no warnings when registering non-default context gcp instance, got: %+v", res.Warnings)
	}
	if res.ComputeAPIEnabled == nil || !*res.ComputeAPIEnabled {
		t.Fatalf("expected ComputeAPIEnabled=true, got: %+v", res)
	}

	// Verify every gcloud invocation pinned CLOUDSDK_CONFIG and stripped conflicting ambient env vars.
	if len(ran) < 5 {
		t.Fatalf("expected at least 5 gcloud calls, got %d", len(ran))
	}
	sawHeadlessLogin := false
	for _, cmd := range ran {
		if cmd.Env["CLOUDSDK_CONFIG"] != wantDir {
			t.Fatalf("gcloud cmd %v did not pin CLOUDSDK_CONFIG=%q (got %q)", cmd.Args, wantDir, cmd.Env["CLOUDSDK_CONFIG"])
		}
		for _, stripped := range conflictingGCPEnvVars {
			if !slices.Contains(cmd.UnsetEnv, stripped) {
				t.Fatalf("gcloud cmd %v did not unset %s", cmd.Args, stripped)
			}
		}
		if slices.Contains(cmd.Args, "login") && slices.Contains(cmd.Args, "--no-launch-browser") {
			sawHeadlessLogin = true
		}
	}
	if !sawHeadlessLogin {
		t.Fatalf("expected --no-launch-browser on headless login")
	}

	// Verify config.toml was updated with both the context pin and gcp instance.
	loaded, err := config.Load(config.Options{ExplicitPath: cfgPath, HomeDir: home})
	if err != nil {
		t.Fatalf("load config.toml: %v", err)
	}
	personalCtx, ok := loaded.Contexts["personal"]
	if !ok || personalCtx.Integrations == nil {
		t.Fatalf("expected personal context integrations in config.toml, got: %+v", loaded.Contexts)
	}
	if personalCtx.Integrations.GCPAccount != "ratmreilly@gmail.com" {
		t.Fatalf("gcp_account = %q, want ratmreilly@gmail.com", personalCtx.Integrations.GCPAccount)
	}
	if personalCtx.Integrations.GCPConfigDir != "~/.local/state/somewhere/contexts/personal/cli/gcloud" {
		t.Fatalf("gcp_config_dir = %q", personalCtx.Integrations.GCPConfigDir)
	}
	// Non-default contexts register their isolated gcp-<context> instance directly AND bind it
	// under contexts.<ctx>.providers so swd routes it to that context's bundle session.
	personalInstKind, found, err := config.InstanceKind(cfgPath, "gcp-personal")
	if err != nil || !found || personalInstKind != "gcp" {
		t.Fatalf("expected gcp-personal instance of kind gcp, got found=%v kind=%q err=%v", found, personalInstKind, err)
	}
	if !slices.Equal(personalCtx.Providers, []string{"gcp-personal"}) {
		t.Fatalf("expected fresh non-default context providers=[gcp-personal], got %v", personalCtx.Providers)
	}

	// Non-default `work` context with an explicit providers allowlist registers `gcp-work`
	// in both `instances[]` and `contexts.work.providers` with no skip warning.
	workCfgPath := filepath.Join(home, ".config", "somewhere", "work-config.toml")
	if err := os.WriteFile(workCfgPath, []byte("[contexts.work]\nproviders = [\"docker\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	workRes, err := runProviderSetupGCP(context.Background(), providerSetupGCPRequest{
		contextName: "work",
		project:     "my-work-proj",
		zone:        "europe-west1-b",
		account:     "ratmreilly@gmail.com",
		headless:    true,
		configPath:  workCfgPath,
	}, env, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("work context setup error: %v", err)
	}
	if workRes.Instance != "gcp-work" || len(workRes.Warnings) != 0 {
		t.Fatalf("expected gcp-work with zero warnings, got instance=%q warnings=%+v", workRes.Instance, workRes.Warnings)
	}
	workKind, workFound, err := config.InstanceKind(workCfgPath, "gcp-work")
	if err != nil || !workFound || workKind != "gcp" {
		t.Fatalf("expected gcp-work in instances[], got found=%v kind=%q err=%v", workFound, workKind, err)
	}
	workLoaded, err := config.Load(config.Options{ExplicitPath: workCfgPath, HomeDir: home})
	if err != nil {
		t.Fatalf("load work config.toml: %v", err)
	}
	if !slices.Contains(workLoaded.Contexts["work"].Providers, "gcp-work") {
		t.Fatalf("expected gcp-work in contexts.work.providers, got %v", workLoaded.Contexts["work"].Providers)
	}

	// Default context registers the gcp instance directly.
	defRes, err := runProviderSetupGCP(context.Background(), providerSetupGCPRequest{
		contextName: "default",
		project:     "my-personal-proj",
		zone:        "europe-west1-b",
		account:     "ratmreilly@gmail.com",
		headless:    true,
		configPath:  cfgPath,
	}, env, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("default context setup error: %v", err)
	}
	if defRes.Instance != "gcp" {
		t.Fatalf("expected default instance gcp, got %q", defRes.Instance)
	}
	instKind, found, err := config.InstanceKind(cfgPath, "gcp")
	if err != nil || !found || instKind != "gcp" {
		t.Fatalf("expected gcp instance of kind gcp, got found=%v kind=%q err=%v", found, instKind, err)
	}
}

func TestProviderSetupGCPCheckOnlyFailsClosedWhenMissingOrMismatched(t *testing.T) {
	home := t.TempDir()
	cfgPath := filepath.Join(home, "config.toml")
	env := providerSetupEnv{
		homeDir: func() (string, error) { return home, nil },
		lookPath: func(name string) (string, error) {
			if name == "gcloud" {
				return "/usr/bin/gcloud", nil
			}
			return "", errors.New("missing")
		},
		stat:      os.Stat,
		mkdirAll:  os.MkdirAll,
		getenv:    func(string) string { return "" },
		canPrompt: func() bool { return false },
		run: func(_ context.Context, cmd runner.Command) (runner.Result, error) {
			if strings.HasPrefix(strings.Join(cmd.Args, " "), "auth list") {
				return runner.Result{Stdout: []byte("wrong@example.com\n")}, nil
			}
			return runner.Result{}, nil
		},
	}

	t.Run("missing isolated dir fails closed without creating dir", func(t *testing.T) {
		_, err := runProviderSetupGCP(context.Background(), providerSetupGCPRequest{
			contextName: "work",
			checkOnly:   true,
			configPath:  cfgPath,
		}, env, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
		var ce *clierror.Error
		if !errors.As(err, &ce) || ce.Code != "SW_PROVIDER_NOT_READY" {
			t.Fatalf("expected SW_PROVIDER_NOT_READY, got: %v", err)
		}
		if _, statErr := os.Stat(defaultContextGCloudConfigDir(home, "work")); !os.IsNotExist(statErr) {
			t.Fatalf("--check must never create missing isolated dir")
		}
	})

	t.Run("account mismatch fails closed", func(t *testing.T) {
		misCfg := filepath.Join(home, "mismatch.toml")
		if err := config.UpsertContextGCPIntegration(misCfg, "work", "expected@example.com", "~/.local/state/somewhere/contexts/work/cli/gcloud", ""); err != nil {
			t.Fatal(err)
		}
		dir := defaultContextGCloudConfigDir(home, "work")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		_, err := runProviderSetupGCP(context.Background(), providerSetupGCPRequest{
			contextName: "work",
			account:     "expected@example.com",
			checkOnly:   true,
			configPath:  misCfg,
		}, env, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
		var ce *clierror.Error
		if !errors.As(err, &ce) || ce.Code != "SW_PROVIDER_NOT_READY" || !strings.Contains(ce.Message, "wrong@example.com") {
			t.Fatalf("expected mismatch SW_PROVIDER_NOT_READY, got: %v", err)
		}
	})

	t.Run("disabled compute API fails --check cleanly", func(t *testing.T) {
		noAPICfg := filepath.Join(home, "noapi.toml")
		if err := config.UpsertContextGCPIntegration(noAPICfg, "noapi", "dev@example.com", "~/.local/state/somewhere/contexts/noapi/cli/gcloud", ""); err != nil {
			t.Fatal(err)
		}
		dir := defaultContextGCloudConfigDir(home, "noapi")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		noAPIEnv := env
		noAPIEnv.run = func(_ context.Context, cmd runner.Command) (runner.Result, error) {
			joined := strings.Join(cmd.Args, " ")
			switch {
			case strings.HasPrefix(joined, "auth list"):
				return runner.Result{Stdout: []byte("dev@example.com\n")}, nil
			case strings.HasPrefix(joined, "auth print-access-token"):
				return runner.Result{Stdout: []byte("ya29.tok\n")}, nil
			case strings.HasPrefix(joined, "projects describe"):
				return runner.Result{Stdout: []byte("proj-1\n")}, nil
			case strings.HasPrefix(joined, "services list"):
				return runner.Result{Stdout: []byte("\n")}, nil
			default:
				return runner.Result{}, nil
			}
		}
		res, err := runProviderSetupGCP(context.Background(), providerSetupGCPRequest{
			contextName: "noapi",
			project:     "proj-1",
			checkOnly:   true,
			configPath:  noAPICfg,
		}, noAPIEnv, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
		var ce *clierror.Error
		if !errors.As(err, &ce) || ce.Code != "SW_PROVIDER_NOT_READY" || res.Ready {
			t.Fatalf("expected disabled compute API to fail --check with SW_PROVIDER_NOT_READY, got res=%+v err=%v", res, err)
		}
	})

	t.Run("persisted gcloud auth override fails closed", func(t *testing.T) {
		ovCfg := filepath.Join(home, "override.toml")
		if err := config.UpsertContextGCPIntegration(ovCfg, "ovctx", "dev@example.com", "~/.local/state/somewhere/contexts/ovctx/cli/gcloud", ""); err != nil {
			t.Fatal(err)
		}
		dir := defaultContextGCloudConfigDir(home, "ovctx")
		if err := os.MkdirAll(filepath.Join(dir, "configurations"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "configurations", "config_default"), []byte("[auth]\nimpersonate_service_account = evil@other.iam.gserviceaccount.com\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := runProviderSetupGCP(context.Background(), providerSetupGCPRequest{
			contextName: "ovctx",
			checkOnly:   true,
			configPath:  ovCfg,
		}, env, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
		var ce *clierror.Error
		if !errors.As(err, &ce) || ce.Code != "SW_PROVIDER_NOT_READY" || !strings.Contains(ce.Message, "impersonate_service_account") {
			t.Fatalf("expected persisted auth override refusal, got: %v", err)
		}
	})

	t.Run("validation parity rejects malformed emails and double-slash tilde paths", func(t *testing.T) {
		for _, bad := range []string{"", "-flag@example.com", "a@b@", "a@b@c", "has space@example.com"} {
			if config.ValidGCPAccount(bad) {
				t.Fatalf("expected ValidGCPAccount(%q) == false", bad)
			}
		}
		for _, badDir := range []string{"", "relative/path", "~//etc/gcloud", "~/bad\npath"} {
			if config.ValidGCPConfigDir(badDir) {
				t.Fatalf("expected ValidGCPConfigDir(%q) == false", badDir)
			}
		}
	})

	t.Run("re-run preserves existing instance zone and fails on corrupt config.toml", func(t *testing.T) {
		corruptPath := filepath.Join(home, "corrupt.toml")
		if err := os.WriteFile(corruptPath, []byte("instances = [not-valid\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := runProviderSetupGCP(context.Background(), providerSetupGCPRequest{
			contextName: "personal",
			checkOnly:   true,
			configPath:  corruptPath,
		}, env, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
			t.Fatal("expected corrupt config.toml to fail instead of being silently ignored")
		}

		// Preserve existing zone when omitted on re-run.
		preservePath := filepath.Join(home, "preserve.toml")
		if err := config.UpsertGCPProviderSetup(preservePath, "personal", "dev@example.com", "~/.local/state/somewhere/contexts/personal/cli/gcloud", "gcp-personal", "proj-keep", "us-central1-a"); err != nil {
			t.Fatal(err)
		}
		pEnv := env
		pEnv.run = func(_ context.Context, cmd runner.Command) (runner.Result, error) {
			joined := strings.Join(cmd.Args, " ")
			switch {
			case strings.HasPrefix(joined, "auth list"):
				return runner.Result{Stdout: []byte("dev@example.com\n")}, nil
			case strings.HasPrefix(joined, "auth print-access-token"):
				return runner.Result{Stdout: []byte("ya29.tok\n")}, nil
			case strings.HasPrefix(joined, "projects describe"):
				return runner.Result{Stdout: []byte("proj-keep\n")}, nil
			case strings.HasPrefix(joined, "services list"):
				return runner.Result{Stdout: []byte("compute.googleapis.com\n")}, nil
			default:
				return runner.Result{}, nil
			}
		}
		res, err := runProviderSetupGCP(context.Background(), providerSetupGCPRequest{
			contextName: "personal",
			configPath:  preservePath,
		}, pEnv, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Zone != "us-central1-a" || res.Project != "proj-keep" {
			t.Fatalf("expected preserved project=proj-keep zone=us-central1-a, got project=%q zone=%q", res.Project, res.Zone)
		}
	})
}

func TestDoctorGCPContextChecks(t *testing.T) {
	home := t.TempDir()
	readyDir := filepath.Join(home, ".local", "state", "somewhere", "contexts", "personal", "cli", "gcloud")
	if err := os.MkdirAll(readyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(readyDir, "credentials.db"), []byte("sqlite"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := config.Config{
		Contexts: map[string]config.ContextConfig{
			"personal": {
				Integrations: &config.ContextIntegrationsConfig{
					GCPAccount:   "ratmreilly@gmail.com",
					GCPConfigDir: "~/.local/state/somewhere/contexts/personal/cli/gcloud",
				},
			},
			"work": {
				Integrations: &config.ContextIntegrationsConfig{
					GCPAccount:   "work@example.com",
					GCPConfigDir: "~/.local/state/somewhere/contexts/work/cli/gcloud",
				},
			},
		},
	}

	checks := doctorGCPContextChecks(cfg, home, func(name string) (string, error) {
		if name == "gcloud" {
			return "/usr/bin/gcloud", nil
		}
		return "", errors.New("missing")
	}, os.Stat)
	if len(checks) != 2 {
		t.Fatalf("expected 2 checks, got %d: %+v", len(checks), checks)
	}
	if checks[0].Name != "gcp-context-personal" || checks[0].Level != "ok" {
		t.Fatalf("unexpected personal check: %+v", checks[0])
	}
	if checks[1].Name != "gcp-context-work" || checks[1].Level != "fail" {
		t.Fatalf("unexpected work check: %+v", checks[1])
	}
}

func TestProviderSetupCatalogIncludesNewProvidersAndNovitaNote(t *testing.T) {
	byKind := make(map[string]providerSetupSpec, len(providerSetupCatalog))
	for _, spec := range providerSetupCatalog {
		byKind[spec.Kind] = spec
	}
	for kind, want := range map[string]struct {
		tier    providerSetupTier
		cli     string
		docsURL string
		needle  string
	}{
		"freestyle":      {providerSetupTierKey, "", "https://docs.freestyle.sh", "FREESTYLE_API_KEY"},
		"fly-sprites":    {providerSetupTierKey, "", "https://sprites.dev/docs", "SPRITES_TOKEN"},
		"blaxel":         {providerSetupTierKey, "", "https://docs.blaxel.ai", "BL_API_KEY"},
		"unikraft-cloud": {providerSetupTierKey, "", "https://unikraft.cloud/docs", "UKC_TOKEN"},
		"lima":           {providerSetupTierBootstrap, "limactl", "https://lima-vm.io/docs/", "limactl"},
	} {
		spec, ok := byKind[kind]
		if !ok {
			t.Fatalf("providerSetupCatalog missing %q", kind)
		}
		if spec.Tier != want.tier || spec.CLI != want.cli || spec.DocsURL != want.docsURL {
			t.Errorf("%s catalog entry = %+v, want tier=%q cli=%q docs=%q", kind, spec, want.tier, want.cli, want.docsURL)
		}
		if !strings.Contains(spec.NextAction, want.needle) && !strings.Contains(spec.Summary, want.needle) {
			t.Errorf("%s catalog entry missing %q in summary/next_action: %+v", kind, want.needle, spec)
		}
	}
	e2b, ok := byKind["e2b"]
	if !ok {
		t.Fatal("providerSetupCatalog missing e2b")
	}
	if !strings.Contains(e2b.Summary, "Novita") || !strings.Contains(e2b.Summary, "SW_E2B_API_BASE") {
		t.Errorf("e2b summary should mention Novita Sandbox and SW_E2B_API_BASE, got %q", e2b.Summary)
	}
}

func TestProviderSetupGCPBindsFreshContextProvidersAndRejectsCollisions(t *testing.T) {
	home := t.TempDir()
	cfgPath := filepath.Join(home, ".config", "somewhere", "config.toml")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}

	env := providerSetupEnv{
		homeDir: func() (string, error) { return home, nil },
		lookPath: func(name string) (string, error) {
			if name == "gcloud" {
				return "/usr/bin/gcloud", nil
			}
			return "", errors.New("missing")
		},
		stat:      os.Stat,
		mkdirAll:  os.MkdirAll,
		getenv:    func(string) string { return "" },
		canPrompt: func() bool { return true },
		run: func(_ context.Context, cmd runner.Command) (runner.Result, error) {
			joined := strings.Join(cmd.Args, " ")
			switch {
			case strings.HasPrefix(joined, "auth list"):
				return runner.Result{Stdout: []byte("dev@example.com\n")}, nil
			case strings.HasPrefix(joined, "auth print-access-token"):
				return runner.Result{Stdout: []byte("ya29.tok\n")}, nil
			case strings.HasPrefix(joined, "projects describe"):
				return runner.Result{Stdout: []byte("ok\n")}, nil
			case strings.HasPrefix(joined, "services list"):
				return runner.Result{Stdout: []byte("compute.googleapis.com\n")}, nil
			default:
				return runner.Result{}, nil
			}
		},
	}

	// (a) Fresh `work` context with NO pre-existing contexts.work section writes contexts.work.providers = ["gcp-work"].
	freshWorkPath := filepath.Join(home, ".config", "somewhere", "fresh-work.toml")
	workRes, err := runProviderSetupGCP(context.Background(), providerSetupGCPRequest{
		contextName: "work",
		project:     "work-proj-1",
		zone:        "europe-west1-b",
		account:     "dev@example.com",
		headless:    true,
		configPath:  freshWorkPath,
	}, env, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("fresh work setup failed: %v", err)
	}
	if workRes.Instance != "gcp-work" {
		t.Fatalf("expected gcp-work, got %q", workRes.Instance)
	}
	workLoaded, err := config.Load(config.Options{ExplicitPath: freshWorkPath, HomeDir: home})
	if err != nil {
		t.Fatalf("load fresh-work.toml: %v", err)
	}
	if !slices.Equal(workLoaded.Contexts["work"].Providers, []string{"gcp-work"}) {
		t.Fatalf("expected contexts.work.providers=[gcp-work], got %v", workLoaded.Contexts["work"].Providers)
	}

	// Empty providers = [] on a non-default context is also populated with the registered instance.
	emptyProvPath := filepath.Join(home, ".config", "somewhere", "empty-prov.toml")
	if err := os.WriteFile(emptyProvPath, []byte("[contexts.staging]\nproviders = []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := config.UpsertGCPProviderSetup(emptyProvPath, "staging", "dev@example.com", "~/.local/state/somewhere/contexts/staging/cli/gcloud", "gcp-staging", "staging-proj", "us-central1-a"); err != nil {
		t.Fatalf("empty providers upsert failed: %v", err)
	}
	emptyLoaded, err := config.Load(config.Options{ExplicitPath: emptyProvPath, HomeDir: home})
	if err != nil {
		t.Fatalf("load empty-prov.toml: %v", err)
	}
	if !slices.Equal(emptyLoaded.Contexts["staging"].Providers, []string{"gcp-staging"}) {
		t.Fatalf("expected contexts.staging.providers=[gcp-staging], got %v", emptyLoaded.Contexts["staging"].Providers)
	}

	// (b) Cross-context instance collision: `personal` owns `gcp-personal`; setting up `work`
	// with `--instance gcp-personal` refuses with SW_PROVIDER_INSTANCE_CONFLICT without modifying
	// `gcp-personal`'s project.
	if err := config.UpsertGCPProviderSetup(cfgPath, "personal", "personal@example.com", "~/.local/state/somewhere/contexts/personal/cli/gcloud", "gcp-personal", "personal-proj-keep", "europe-west1-b"); err != nil {
		t.Fatalf("seed personal context: %v", err)
	}
	_, err = runProviderSetupGCP(context.Background(), providerSetupGCPRequest{
		contextName: "work",
		instanceID:  "gcp-personal",
		project:     "work-proj-overwrite",
		zone:        "us-east1-b",
		account:     "dev@example.com",
		headless:    true,
		configPath:  cfgPath,
	}, env, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	var ce *clierror.Error
	if !errors.As(err, &ce) || ce.Code != "SW_PROVIDER_INSTANCE_CONFLICT" {
		t.Fatalf("expected SW_PROVIDER_INSTANCE_CONFLICT from runProviderSetupGCP, got: %v", err)
	}
	// Also verify the atomic config.UpsertGCPProviderSetup guard directly.
	err = config.UpsertGCPProviderSetup(cfgPath, "work", "dev@example.com", "~/.local/state/somewhere/contexts/work/cli/gcloud", "gcp-personal", "work-proj-overwrite", "us-east1-b")
	if !errors.As(err, &ce) || ce.Code != "SW_PROVIDER_INSTANCE_CONFLICT" {
		t.Fatalf("expected SW_PROVIDER_INSTANCE_CONFLICT from UpsertGCPProviderSetup, got: %v", err)
	}
	// Confirm gcp-personal's project was NOT modified.
	kind, vals, found, instErr := config.InstanceConfigValues(cfgPath, "gcp-personal")
	if instErr != nil || !found || kind != "gcp" {
		t.Fatalf("expected gcp-personal to remain intact, got found=%v kind=%q err=%v", found, kind, instErr)
	}
	if vals["project"] != "personal-proj-keep" {
		t.Fatalf("gcp-personal project was mutated to %q, want personal-proj-keep", vals["project"])
	}
}

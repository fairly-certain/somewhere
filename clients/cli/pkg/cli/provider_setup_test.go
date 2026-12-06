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
	if res.Account != "ratmreilly@gmail.com" || res.ConfigDir != wantDir || res.Instance != "" {
		t.Fatalf("unexpected result fields (non-default context should skip shared-bundle instance): %+v", res)
	}
	if len(res.Warnings) == 0 || !strings.Contains(strings.Join(res.Warnings, "\n"), "shares one daemon bundle grant") {
		t.Fatalf("expected warning about shared default-context bundle, got: %+v", res.Warnings)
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
	// Non-default contexts pin integrations without registering into the shared default-context bundle.
	if _, found, err := config.InstanceKind(cfgPath, "gcp-personal"); err != nil || found {
		t.Fatalf("expected non-default context not to register gcp-personal into shared bundle, got found=%v err=%v", found, err)
	}

	// Default context registers the gcp instance directly (matches sw-kind-gcp's default grant context).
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

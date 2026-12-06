package cli

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type fakeFileInfo struct {
	mode fs.FileMode
}

func (f fakeFileInfo) Name() string       { return "aws" }
func (f fakeFileInfo) Size() int64        { return 1 }
func (f fakeFileInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeFileInfo) Sys() any           { return nil }

// forge aws sync names one machine or --all, and an ambiguous target reaches neither the
// daemon nor a machine.
func TestAWSSyncCLIRequiresOneTarget(t *testing.T) {
	for _, args := range [][]string{{"aws", "sync"}, {"aws", "sync", "int-1001", "--all"}} {
		if _, _, err := executeMachine(t, &fakeMachine{}, "", args...); err == nil || reason(err) != "SW_AWS_TARGET_REQUIRED" {
			t.Fatalf("%v: %v", args, err)
		}
	}
}

func TestAWSLoginDiscoversDefaultLocationAndRunsOfficialCLI(t *testing.T) {
	var ran []runner.Command
	env := awsLoginEnv{
		goos:    "linux",
		goarch:  "amd64",
		homeDir: func() (string, error) { return "/home/dev", nil },
		lookPath: func(string) (string, error) {
			return "", errors.New("not in PATH")
		},
		stat: func(path string) (os.FileInfo, error) {
			if path == "/usr/local/aws-cli/v2/current/bin/aws" {
				return fakeFileInfo{mode: 0o755}, nil
			}
			return nil, os.ErrNotExist
		},
		readFile: func(string) ([]byte, error) { return nil, os.ErrNotExist },
		getenv:   func(string) string { return "" },
		run: func(_ context.Context, cmd runner.Command) (runner.Result, error) {
			ran = append(ran, cmd)
			return runner.Result{}, nil
		},
		canPrompt: func() bool { return false },
	}
	var cfg config.Config
	cfg.AWS.Profile = "vsm-qa-mfa"
	var stderr bytes.Buffer
	if err := runAWSLoginWithEnv(context.Background(), cfg, awsLoginRequest{}, env, strings.NewReader(""), &bytes.Buffer{}, &stderr); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ran) != 1 {
		t.Fatalf("expected 1 command, got %d: %+v", len(ran), ran)
	}
	if ran[0].Name != "/usr/local/aws-cli/v2/current/bin/aws" {
		t.Fatalf("executable = %q, want default install path", ran[0].Name)
	}
	wantArgs := []string{"login", "--profile", "vsm-qa-mfa"}
	if !slices.Equal(ran[0].Args, wantArgs) {
		t.Fatalf("args = %v, want %v", ran[0].Args, wantArgs)
	}
	if !ran[0].Interactive {
		t.Fatal("expected interactive execution")
	}
}

func TestAWSLoginUsesSSOLoginForSSOProfile(t *testing.T) {
	var ran []runner.Command
	env := awsLoginEnv{
		goos:    "darwin",
		goarch:  "arm64",
		homeDir: func() (string, error) { return "/Users/dev", nil },
		lookPath: func(name string) (string, error) {
			if name == "aws" {
				return "/opt/homebrew/bin/aws", nil
			}
			return "", errors.New("missing")
		},
		stat: func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
		readFile: func(path string) ([]byte, error) {
			if path == "/Users/dev/.aws/config" {
				return []byte("[profile work-sso]\nsso_session = my-sso\nregion = eu-west-1\n"), nil
			}
			return nil, os.ErrNotExist
		},
		getenv: func(string) string { return "" },
		run: func(_ context.Context, cmd runner.Command) (runner.Result, error) {
			ran = append(ran, cmd)
			return runner.Result{}, nil
		},
		canPrompt: func() bool { return false },
	}
	var cfg config.Config
	cfg.AWS.Profile = "ignored-by-flag"
	if err := runAWSLoginWithEnv(context.Background(), cfg, awsLoginRequest{profileFlag: "work-sso"}, env, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ran) != 1 {
		t.Fatalf("expected 1 command, got %d", len(ran))
	}
	wantArgs := []string{"sso", "login", "--profile", "work-sso"}
	if !slices.Equal(ran[0].Args, wantArgs) {
		t.Fatalf("args = %v, want %v", ran[0].Args, wantArgs)
	}
}

func TestAWSLoginPromptsToInstallOfficialCLIAndContinues(t *testing.T) {
	installed := false
	var prompts []string
	var ran []runner.Command
	env := awsLoginEnv{
		goos:    "linux",
		goarch:  "amd64",
		homeDir: func() (string, error) { return "/home/dev", nil },
		lookPath: func(name string) (string, error) {
			switch name {
			case "curl", "unzip", "gpg":
				return "/usr/bin/" + name, nil
			default:
				return "", errors.New("missing")
			}
		},
		stat: func(path string) (os.FileInfo, error) {
			if installed && path == "/home/dev/.local/bin/aws" {
				return fakeFileInfo{mode: 0o755}, nil
			}
			return nil, os.ErrNotExist
		},
		readFile:  func(string) ([]byte, error) { return nil, os.ErrNotExist },
		getenv:    func(string) string { return "" },
		canPrompt: func() bool { return true },
		promptYes: func(prompt string) (bool, error) {
			prompts = append(prompts, prompt)
			return true, nil
		},
		run: func(_ context.Context, cmd runner.Command) (runner.Result, error) {
			ran = append(ran, cmd)
			if cmd.Name == "/bin/sh" {
				installed = true
			}
			return runner.Result{}, nil
		},
	}
	var stderr bytes.Buffer
	if err := runAWSLoginWithEnv(context.Background(), config.Config{}, awsLoginRequest{}, env, strings.NewReader(""), &bytes.Buffer{}, &stderr); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(prompts) != 1 || !strings.Contains(prompts[0], "Install the official AWS CLI v2") {
		t.Fatalf("unexpected prompts: %v", prompts)
	}
	if len(ran) != 2 {
		t.Fatalf("expected install + login commands, got %d: %+v", len(ran), ran)
	}
	if ran[0].Name != "/bin/sh" || !strings.Contains(strings.Join(ran[0].Args, " "), "awscli-exe-linux-x86_64.zip") {
		t.Fatalf("unexpected install cmd: %+v", ran[0])
	}
	installScript := strings.Join(ran[0].Args, " ")
	for _, want := range []string{"awscli-exe-linux-x86_64.zip.sig", "gpg --batch --verify", awsCLITeamPGPFingerprint} {
		if !strings.Contains(installScript, want) {
			t.Fatalf("expected Linux AWS CLI install script to contain %q, got: %s", want, installScript)
		}
	}
	if ran[1].Name != "/home/dev/.local/bin/aws" || !slices.Equal(ran[1].Args, []string{"login"}) {
		t.Fatalf("unexpected login cmd after install: %+v", ran[1])
	}
}

func TestBuildAWSCLIInstallPlanSignatureVerification(t *testing.T) {
	t.Run("linux fails closed when gpg is missing", func(t *testing.T) {
		env := awsLoginEnv{
			goos:   "linux",
			goarch: "amd64",
			lookPath: func(name string) (string, error) {
				if name == "curl" || name == "unzip" {
					return "/usr/bin/" + name, nil
				}
				return "", errors.New("missing")
			},
		}
		plan := buildAWSCLIInstallPlan(env)
		if plan == nil {
			t.Fatal("expected linux install plan")
		}
		if _, err := plan.cmd(strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "gpg") {
			t.Fatalf("expected missing gpg error, got: %v", err)
		}
	})

	t.Run("macos pkg verifies Apple and Amazon developer signature before installer", func(t *testing.T) {
		env := awsLoginEnv{
			goos:   "darwin",
			goarch: "arm64",
			lookPath: func(name string) (string, error) {
				if name == "curl" || name == "pkgutil" {
					return "/usr/bin/" + name, nil
				}
				return "", errors.New("missing")
			},
			stat: func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
		}
		plan := buildAWSCLIInstallPlan(env)
		if plan == nil {
			t.Fatal("expected darwin pkg install plan")
		}
		cmd, err := plan.cmd(strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		script := strings.Join(cmd.Args, " ")
		for _, want := range []string{
			"pkgutil --check-signature",
			"1. Developer ID Installer: AMZN Mobile LLC (94KV3E626L)",
			"Status: signed by a developer certificate issued by Apple for distribution",
		} {
			if !strings.Contains(script, want) {
				t.Fatalf("expected macOS pkg install script to contain %q, got: %s", want, script)
			}
		}
	})
}

func TestAWSLoginMissingCLINonInteractiveAndDeclined(t *testing.T) {
	baseEnv := func(canPrompt, answer bool) awsLoginEnv {
		return awsLoginEnv{
			goos:    "darwin",
			goarch:  "arm64",
			homeDir: func() (string, error) { return "/Users/dev", nil },
			lookPath: func(name string) (string, error) {
				if name == "brew" {
					return "/opt/homebrew/bin/brew", nil
				}
				return "", errors.New("missing")
			},
			stat:      func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
			readFile:  func(string) ([]byte, error) { return nil, os.ErrNotExist },
			getenv:    func(string) string { return "" },
			canPrompt: func() bool { return canPrompt },
			promptYes: func(string) (bool, error) { return answer, nil },
			run: func(context.Context, runner.Command) (runner.Result, error) {
				t.Fatal("runner must not be called when install is skipped")
				return runner.Result{}, nil
			},
		}
	}

	t.Run("non-interactive fails fast with brew hint", func(t *testing.T) {
		err := runAWSLoginWithEnv(context.Background(), config.Config{}, awsLoginRequest{nonInteractive: true}, baseEnv(true, true), strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
		if reason(err) != "SW_AWS_CLI_NOT_INSTALLED" {
			t.Fatalf("got %v, want SW_AWS_CLI_NOT_INSTALLED", err)
		}
		var ce *clierror.Error
		if !errors.As(err, &ce) || !strings.Contains(ce.Hint, "brew install awscli") {
			t.Fatalf("expected brew install hint, got %+v", ce)
		}
	})

	t.Run("interactive decline fails cleanly", func(t *testing.T) {
		err := runAWSLoginWithEnv(context.Background(), config.Config{}, awsLoginRequest{}, baseEnv(true, false), strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
		if reason(err) != "SW_AWS_CLI_NOT_INSTALLED" {
			t.Fatalf("got %v, want SW_AWS_CLI_NOT_INSTALLED", err)
		}
	})
}

func TestAWSLoginOlderCLIVersionGivesUpgradeHint(t *testing.T) {
	env := awsLoginEnv{
		goos:    "linux",
		goarch:  "amd64",
		homeDir: func() (string, error) { return "/home/dev", nil },
		lookPath: func(name string) (string, error) {
			if name == "aws" {
				return "/usr/local/bin/aws", nil
			}
			return "", errors.New("missing")
		},
		stat:     func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
		readFile: func(string) ([]byte, error) { return nil, os.ErrNotExist },
		getenv:   func(string) string { return "" },
		run: func(_ context.Context, cmd runner.Command) (runner.Result, error) {
			if slices.Equal(cmd.Args, []string{"--version"}) {
				return runner.Result{Stdout: []byte("aws-cli/2.15.40 Python/3.11.8 Linux/6.8 exe/x86_64\n")}, nil
			}
			return runner.Result{ExitCode: 2}, errors.New("invalid choice: 'login'")
		},
		canPrompt: func() bool { return false },
	}
	err := runAWSLoginWithEnv(context.Background(), config.Config{}, awsLoginRequest{}, env, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	if reason(err) != "SW_AWS_LOGIN_FAILED" {
		t.Fatalf("got %v, want SW_AWS_LOGIN_FAILED", err)
	}
	var ce *clierror.Error
	if !errors.As(err, &ce) || !strings.Contains(ce.Message, "2.15.40") || !strings.Contains(ce.Hint, "2.32+") {
		t.Fatalf("expected upgrade hint, got %+v", ce)
	}
}

func TestAWSLoginExplicitCommandAndRemoteDefaultFallback(t *testing.T) {
	t.Run("explicit login_command runs verbatim", func(t *testing.T) {
		var ran runner.Command
		env := awsLoginEnv{
			run: func(_ context.Context, cmd runner.Command) (runner.Result, error) {
				ran = cmd
				return runner.Result{}, nil
			},
		}
		var cfg config.Config
		cfg.AWS.LoginCommand = []string{"aws-mfa-helper", "--profile", "dev"}
		if err := runAWSLoginWithEnv(context.Background(), cfg, awsLoginRequest{}, env, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ran.Name != "aws-mfa-helper" || !slices.Equal(ran.Args, []string{"--profile", "dev"}) {
			t.Fatalf("unexpected cmd: %+v", ran)
		}
	})

	t.Run("remote source_ssh without login_command probes default paths over ssh", func(t *testing.T) {
		var ran runner.Command
		env := awsLoginEnv{
			getenv: func(string) string { return "" },
			run: func(_ context.Context, cmd runner.Command) (runner.Result, error) {
				ran = cmd
				return runner.Result{}, nil
			},
		}
		var cfg config.Config
		cfg.AWS.SourceSSH = "mac"
		cfg.AWS.Profile = "vsm-qa-mfa"
		if err := runAWSLoginWithEnv(context.Background(), cfg, awsLoginRequest{}, env, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ran.Name != "ssh" || len(ran.Args) != 3 || ran.Args[0] != "-t" || ran.Args[1] != "mac" || !strings.Contains(ran.Args[2], "--profile vsm-qa-mfa") {
			t.Fatalf("unexpected remote ssh cmd: %+v", ran)
		}
	})
}

func TestAWSLoginContextIntegrationsAndIAMMFAExchange(t *testing.T) {
	initialCreds := strings.Join([]string{
		"[default]",
		"aws_access_key_id = AKIA_DEFAULT",
		"",
		"[acme-qa]",
		"aws_access_key_id = AKIA_BASE",
		"aws_secret_access_key = BASE_SECRET",
		"",
		"[acme-qa-mfa]",
		"aws_access_key_id = ASIA_EXPIRED",
		"aws_secret_access_key = EXPIRED_SECRET",
		"aws_session_token = EXPIRED_TOKEN",
		"",
		"[other]",
		"aws_access_key_id = AKIA_OTHER",
		"",
	}, "\n")

	var ran []runner.Command
	var writtenPath string
	var writtenBytes []byte
	var writtenMode os.FileMode
	env := awsLoginEnv{
		goos:    "linux",
		goarch:  "amd64",
		homeDir: func() (string, error) { return "/home/dev", nil },
		lookPath: func(name string) (string, error) {
			if name == "aws" {
				return "/usr/local/bin/aws", nil
			}
			return "", errors.New("missing")
		},
		stat: func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
		readFile: func(path string) ([]byte, error) {
			if path == "/home/dev/.aws/credentials" {
				return []byte(initialCreds), nil
			}
			return nil, os.ErrNotExist
		},
		writeFile: func(path string, data []byte, mode, _ os.FileMode) error {
			writtenPath = path
			writtenBytes = append([]byte(nil), data...)
			writtenMode = mode
			return nil
		},
		getenv:    func(string) string { return "" },
		canPrompt: func() bool { return true },
		promptSecret: func(prompt string) (string, error) {
			if !strings.Contains(prompt, "acme-qa -> acme-qa-mfa") {
				t.Errorf("unexpected prompt: %q", prompt)
			}
			return "123 456", nil
		},
		run: func(_ context.Context, cmd runner.Command) (runner.Result, error) {
			ran = append(ran, cmd)
			if len(cmd.Args) >= 2 && cmd.Args[0] == "iam" && cmd.Args[1] == "list-mfa-devices" {
				// Return U2F keys before the TOTP :mfa/ device to verify :u2f/ is skipped.
				return runner.Result{Stdout: []byte(`{"MFADevices":[
					{"SerialNumber":"arn:aws:iam::123456789012:u2f/user/dev/key-1"},
					{"SerialNumber":"arn:aws:iam::123456789012:mfa/dev"}
				]}`)}, nil
			}
			if len(cmd.Args) >= 2 && cmd.Args[0] == "sts" && cmd.Args[1] == "get-session-token" {
				return runner.Result{Stdout: []byte(`{"Credentials":{
					"AccessKeyId":"ASIA_FRESH",
					"SecretAccessKey":"FRESH_SECRET",
					"SessionToken":"FRESH_TOKEN",
					"Expiration":"2026-12-02T09:00:00+00:00"
				}}`)}, nil
			}
			return runner.Result{}, errors.New("unexpected aws command")
		},
	}

	cfg := config.Config{
		AWS: config.AWS{
			Profile:         "fallback-profile",
			Region:          "us-east-1",
			CredentialsFile: "~/.aws/credentials",
		},
		Contexts: map[string]config.ContextConfig{
			"acme": {
				Integrations: &config.ContextIntegrationsConfig{
					AWSProfile:       "acme-qa-mfa",
					AWSSourceProfile: "acme-qa",
					AWSRegion:        "eu-west-1",
				},
			},
		},
	}

	var stderr bytes.Buffer
	err := runAWSLoginWithEnv(context.Background(), cfg, awsLoginRequest{activeContext: "acme"}, env, strings.NewReader(""), &bytes.Buffer{}, &stderr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ran) != 2 {
		t.Fatalf("expected list-mfa-devices + get-session-token, got %d: %+v", len(ran), ran)
	}
	wantList := []string{"iam", "list-mfa-devices", "--profile", "acme-qa", "--output", "json", "--region", "eu-west-1"}
	if !slices.Equal(ran[0].Args, wantList) {
		t.Fatalf("list-mfa-devices args = %v, want %v", ran[0].Args, wantList)
	}
	wantSTS := []string{
		"sts", "get-session-token",
		"--profile", "acme-qa",
		"--serial-number", "arn:aws:iam::123456789012:mfa/dev",
		"--token-code", "123456",
		"--output", "json",
		"--region", "eu-west-1",
	}
	if !slices.Equal(ran[1].Args, wantSTS) {
		t.Fatalf("get-session-token args = %v, want %v", ran[1].Args, wantSTS)
	}
	if !ran[1].SensitiveArgs[7] {
		t.Fatalf("expected token-code arg index 7 to be marked sensitive: %+v", ran[1].SensitiveArgs)
	}
	if writtenPath != "/home/dev/.aws/credentials" || writtenMode != 0o600 {
		t.Fatalf("written path=%q mode=%o", writtenPath, writtenMode)
	}
	got := string(writtenBytes)
	for _, want := range []string{
		"[default]\naws_access_key_id = AKIA_DEFAULT",
		"[acme-qa]\naws_access_key_id = AKIA_BASE",
		"[acme-qa-mfa]\naws_access_key_id = ASIA_FRESH\naws_secret_access_key = FRESH_SECRET\naws_session_token = FRESH_TOKEN\nexpiration = 2026-12-02T09:00:00+00:00",
		"[other]\naws_access_key_id = AKIA_OTHER",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("credentials missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "ASIA_EXPIRED") || strings.Contains(stderr.String(), "FRESH_SECRET") || strings.Contains(stderr.String(), "123456") {
		t.Fatalf("stale or secret values leaked; creds:\n%s\nstderr:\n%s", got, stderr.String())
	}
}

func TestAWSLoginIAMMFAAutoDetectsBaseProfileAndUsesConfigMFASerial(t *testing.T) {
	var ran []runner.Command
	var written []byte
	env := awsLoginEnv{
		goos:    "linux",
		goarch:  "amd64",
		homeDir: func() (string, error) { return "/home/dev", nil },
		lookPath: func(name string) (string, error) {
			if name == "aws" {
				return "/usr/local/bin/aws", nil
			}
			return "", errors.New("missing")
		},
		stat: func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
		readFile: func(path string) ([]byte, error) {
			switch path {
			case "/home/dev/.aws/config":
				return []byte("[profile team-mfa]\nmfa_serial = arn:aws:iam::111122223333:mfa/alice\n"), nil
			case "/home/dev/.aws/credentials":
				return []byte("[team]\naws_access_key_id = AKIA_TEAM\n"), nil
			default:
				return nil, os.ErrNotExist
			}
		},
		writeFile: func(_ string, data []byte, _, _ os.FileMode) error {
			written = append([]byte(nil), data...)
			return nil
		},
		getenv:       func(string) string { return "" },
		canPrompt:    func() bool { return true },
		promptSecret: func(string) (string, error) { return "654321", nil },
		run: func(_ context.Context, cmd runner.Command) (runner.Result, error) {
			ran = append(ran, cmd)
			return runner.Result{Stdout: []byte(`{"Credentials":{"AccessKeyId":"ASIA_1","SecretAccessKey":"SEC_1","SessionToken":"TOK_1","Expiration":"2026-12-02T10:00:00Z"}}`)}, nil
		},
	}

	var cfg config.Config
	cfg.AWS.Profile = "team-mfa"
	if err := runAWSLoginWithEnv(context.Background(), cfg, awsLoginRequest{}, env, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ran) != 1 || ran[0].Args[0] != "sts" {
		t.Fatalf("expected only sts get-session-token (mfa_serial from config skips list-mfa-devices), got %+v", ran)
	}
	if !strings.Contains(string(written), "[team-mfa]\naws_access_key_id = ASIA_1") {
		t.Fatalf("expected appended [team-mfa] section, got:\n%s", string(written))
	}
}

func TestAWSLoginIAMMFAErrorCases(t *testing.T) {
	baseEnv := awsLoginEnv{
		goos:     "linux",
		goarch:   "amd64",
		homeDir:  func() (string, error) { return "/home/dev", nil },
		lookPath: func(string) (string, error) { return "/usr/local/bin/aws", nil },
		stat:     func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
		readFile: func(string) ([]byte, error) { return nil, os.ErrNotExist },
		getenv:   func(string) string { return "" },
	}
	cfg := config.Config{AWS: config.AWS{Profile: "qa-mfa", SourceProfile: "qa", CredentialsFile: "~/.aws/credentials"}}

	t.Run("non-interactive refuses cleanly", func(t *testing.T) {
		env := baseEnv
		env.canPrompt = func() bool { return true }
		env.promptSecret = func(string) (string, error) { return "123456", nil }
		err := runAWSLoginWithEnv(context.Background(), cfg, awsLoginRequest{nonInteractive: true}, env, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
		if reason(err) != "SW_AWS_MFA_CODE_REQUIRED" {
			t.Fatalf("got %v, want SW_AWS_MFA_CODE_REQUIRED", err)
		}
	})

	t.Run("only U2F devices fails with SW_AWS_MFA_DEVICE_NOT_FOUND", func(t *testing.T) {
		env := baseEnv
		env.canPrompt = func() bool { return true }
		env.promptSecret = func(string) (string, error) { return "123456", nil }
		env.run = func(context.Context, runner.Command) (runner.Result, error) {
			return runner.Result{Stdout: []byte(`{"MFADevices":[{"SerialNumber":"arn:aws:iam::123:u2f/user/a/k"}]}`)}, nil
		}
		err := runAWSLoginWithEnv(context.Background(), cfg, awsLoginRequest{}, env, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
		if reason(err) != "SW_AWS_MFA_DEVICE_NOT_FOUND" {
			t.Fatalf("got %v, want SW_AWS_MFA_DEVICE_NOT_FOUND", err)
		}
	})

	t.Run("identical source and target profiles are refused", func(t *testing.T) {
		sameCfg := config.Config{AWS: config.AWS{Profile: "qa", SourceProfile: "qa", CredentialsFile: "~/.aws/credentials"}}
		err := runAWSLoginWithEnv(context.Background(), sameCfg, awsLoginRequest{}, baseEnv, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
		if reason(err) != "SW_AWS_LOGIN_FAILED" {
			t.Fatalf("got %v, want SW_AWS_LOGIN_FAILED", err)
		}
	})
}

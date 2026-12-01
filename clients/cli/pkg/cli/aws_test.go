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
	if err := runAWSLoginWithEnv(context.Background(), cfg, "", false, env, strings.NewReader(""), &bytes.Buffer{}, &stderr); err != nil {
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
	if err := runAWSLoginWithEnv(context.Background(), cfg, "work-sso", false, env, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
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
			case "curl", "unzip":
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
	if err := runAWSLoginWithEnv(context.Background(), config.Config{}, "", false, env, strings.NewReader(""), &bytes.Buffer{}, &stderr); err != nil {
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
	if ran[1].Name != "/home/dev/.local/bin/aws" || !slices.Equal(ran[1].Args, []string{"login"}) {
		t.Fatalf("unexpected login cmd after install: %+v", ran[1])
	}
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
		err := runAWSLoginWithEnv(context.Background(), config.Config{}, "", true, baseEnv(true, true), strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
		if reason(err) != "SW_AWS_CLI_NOT_INSTALLED" {
			t.Fatalf("got %v, want SW_AWS_CLI_NOT_INSTALLED", err)
		}
		var ce *clierror.Error
		if !errors.As(err, &ce) || !strings.Contains(ce.Hint, "brew install awscli") {
			t.Fatalf("expected brew install hint, got %+v", ce)
		}
	})

	t.Run("interactive decline fails cleanly", func(t *testing.T) {
		err := runAWSLoginWithEnv(context.Background(), config.Config{}, "", false, baseEnv(true, false), strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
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
	err := runAWSLoginWithEnv(context.Background(), config.Config{}, "", false, env, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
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
		if err := runAWSLoginWithEnv(context.Background(), cfg, "", false, env, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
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
		if err := runAWSLoginWithEnv(context.Background(), cfg, "", false, env, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ran.Name != "ssh" || len(ran.Args) != 3 || ran.Args[0] != "-t" || ran.Args[1] != "mac" || !strings.Contains(ran.Args[2], "--profile vsm-qa-mfa") {
			t.Fatalf("unexpected remote ssh cmd: %+v", ran)
		}
	})
}

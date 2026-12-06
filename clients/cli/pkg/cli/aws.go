package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

type awsStatus struct {
	Machine    string `json:"machine,omitempty" yaml:"machine,omitempty"`
	Profile    string `json:"profile" yaml:"profile"`
	State      string `json:"state" yaml:"state"`
	Message    string `json:"message" yaml:"message"`
	Expiration string `json:"expiration,omitempty" yaml:"expiration,omitempty"`
}

const (
	awsCLIInstallDocsURL = "https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html"
	// Official AWS CLI Team PGP public key and fingerprint published at awsCLIInstallDocsURL.
	awsCLITeamPGPFingerprint = "FB5DB77FD5C118B80511ADA8A6310ACC4672475C"
	awsCLITeamPGPPublicKey   = `-----BEGIN PGP PUBLIC KEY BLOCK-----

mQINBF2Cr7UBEADJZHcgusOJl7ENSyumXh85z0TRV0xJorM2B/JL0kHOyigQluUG
ZMLhENaG0bYatdrKP+3H91lvK050pXwnO/R7fB/FSTouki4ciIx5OuLlnJZIxSzx
PqGl0mkxImLNbGWoi6Lto0LYxqHN2iQtzlwTVmq9733zd3XfcXrZ3+LblHAgEt5G
TfNxEKJ8soPLyWmwDH6HWCnjZ/aIQRBTIQ05uVeEoYxSh6wOai7ss/KveoSNBbYz
gbdzoqI2Y8cgH2nbfgp3DSasaLZEdCSsIsK1u05CinE7k2qZ7KgKAUIcT/cR/grk
C6VwsnDU0OUCideXcQ8WeHutqvgZH1JgKDbznoIzeQHJD238GEu+eKhRHcz8/jeG
94zkcgJOz3KbZGYMiTh277Fvj9zzvZsbMBCedV1BTg3TqgvdX4bdkhf5cH+7NtWO
lrFj6UwAsGukBTAOxC0l/dnSmZhJ7Z1KmEWilro/gOrjtOxqRQutlIqG22TaqoPG
fYVN+en3Zwbt97kcgZDwqbuykNt64oZWc4XKCa3mprEGC3IbJTBFqglXmZ7l9ywG
EEUJYOlb2XrSuPWml39beWdKM8kzr1OjnlOm6+lpTRCBfo0wa9F8YZRhHPAkwKkX
XDeOGpWRj4ohOx0d2GWkyV5xyN14p2tQOCdOODmz80yUTgRpPVQUtOEhXQARAQAB
tCFBV1MgQ0xJIFRlYW0gPGF3cy1jbGlAYW1hem9uLmNvbT6JAlQEEwEIAD4CGwMF
CwkIBwIGFQoJCAsCBBYCAwECHgECF4AWIQT7Xbd/1cEYuAURraimMQrMRnJHXAUC
akV0ygUJDqP4lQAKCRCmMQrMRnJHXFHjD/9eyZLYcKuQOlLvtqSDtUBiEZf6ZZjM
i3ygYH8rJNtuToUH+HvSpe819urJCquXhDrlK6N+aqW0hCLtNABJG/vsafIgvIYJ
hSGgpgtNnQyMV1jViRWqPjbouw8OkYKBThUfT1i2Y+wn58ifs6ODBCmTexWtXspA
Si+Gt49xDOW0APmbOPnI+a4HJW6tVEo6MWS0WjzpiBayR3d1A4pt4YrPfSdDgpLo
h2SLQqlRqvvVZJaWBjhkErNFpfsBA06sDcPEOb0G8LBUbR4WOcdvhe5LubJbZuxC
AG9kNPCVeQP1ixwjgjXKysaxeQ6rv0VzIQgRp6tLVLWhy6AKDNvLjFSsmXZ1Wl08
Y/RlOHXlzLuQMRE6sR1wOdRxc9TsrNWTGiBK65cvSWOy03JeBkQQ8pesqltiyxI9
U21kkgiXtTSKNGfKK8pO27D81YANhRqPK7iTp6kuFiY2WtOg90KTMNlIT+Ff85Y2
b1rHj6Z0SrCkJujhWk3IBPic/wJgz01LEc/OAdUPlby90RJZcIBhSlWhT7mXnXIO
c0HWlNQrns2s3CTyYwZSiSlYe9ApeLwhjDo8NhbFuCAy61l6O5UsR4AfZxx/rGKv
2wFb1/RN/P4gNe6vmxZAPjR0AQcwD3tc2McimOLr/22kmPz8IH3I0X7WoSFr0Biz
E91G7bb0hOb/cA==
=knv7
-----END PGP PUBLIC KEY BLOCK-----`
)

type awsLoginEnv struct {
	goos         string
	goarch       string
	homeDir      func() (string, error)
	lookPath     func(string) (string, error)
	stat         func(string) (os.FileInfo, error)
	readFile     func(string) ([]byte, error)
	writeFile    func(path string, data []byte, mode, dirMode os.FileMode) error
	getenv       func(string) string
	run          func(context.Context, runner.Command) (runner.Result, error)
	promptYes    func(prompt string) (bool, error)
	promptSecret func(prompt string) (string, error)
	canPrompt    func() bool
}

type awsLoginRequest struct {
	activeContext  string
	profileFlag    string
	sourceFlag     string
	nonInteractive bool
}

func defaultAWSLoginEnv(stdin io.Reader, stderr io.Writer) awsLoginEnv {
	return awsLoginEnv{
		goos:      runtime.GOOS,
		goarch:    runtime.GOARCH,
		homeDir:   os.UserHomeDir,
		lookPath:  exec.LookPath,
		stat:      os.Stat,
		readFile:  os.ReadFile,
		writeFile: atomicfile.Write,
		getenv:    os.Getenv,
		run:       (runner.ExecRunner{}).Run,
		canPrompt: func() bool {
			return hasInteractiveTerminal(stdin)
		},
		promptYes: func(prompt string) (bool, error) {
			return promptYesNo(stdin, stderr, prompt)
		},
		promptSecret: func(prompt string) (string, error) {
			return promptHiddenTTY(stdin, stderr, prompt)
		},
	}
}

func promptHiddenTTY(stdin io.Reader, stderr io.Writer, prompt string) (string, error) {
	var tty *os.File
	closeTTY := false
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		tty = f
	} else {
		opened, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if err != nil {
			return "", fmt.Errorf("run this command in an interactive terminal: %w", err)
		}
		tty = opened
		closeTTY = true
	}
	if closeTTY {
		defer func() { _ = tty.Close() }()
	}
	_, _ = fmt.Fprint(stderr, prompt)
	value, err := term.ReadPassword(int(tty.Fd()))
	_, _ = fmt.Fprintln(stderr)
	if err != nil {
		return "", fmt.Errorf("reading MFA code from terminal: %w", err)
	}
	return strings.TrimSpace(string(value)), nil
}

func hasInteractiveTerminal(stdin io.Reader) bool {
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		return true
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	_ = tty.Close()
	return true
}

func promptYesNo(stdin io.Reader, stderr io.Writer, prompt string) (bool, error) {
	var reader io.Reader
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		reader = f
	} else {
		tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if err != nil {
			return false, err
		}
		defer func() { _ = tty.Close() }()
		reader = tty
	}
	_, _ = fmt.Fprint(stderr, prompt)
	line, err := bufio.NewReader(reader).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes", nil
}

func defaultAWSCLICandidates(env awsLoginEnv) []string {
	home, _ := env.homeDir()
	switch env.goos {
	case "darwin":
		out := []string{
			"/opt/homebrew/bin/aws",
			"/usr/local/bin/aws",
			"/usr/local/aws-cli/v2/current/bin/aws",
		}
		if home != "" {
			out = append(out, filepath.Join(home, ".local", "bin", "aws"))
		}
		return append(out, "/usr/bin/aws")
	case "linux":
		out := []string{
			"/usr/local/bin/aws",
			"/usr/local/aws-cli/v2/current/bin/aws",
		}
		if home != "" {
			out = append(out, filepath.Join(home, ".local", "bin", "aws"))
		}
		return append(out, "/usr/bin/aws", "/snap/bin/aws")
	case "windows":
		var out []string
		if pf := env.getenv("ProgramFiles"); pf != "" {
			out = append(out, filepath.Join(pf, "Amazon", "AWSCLIV2", "aws.exe"))
		} else {
			out = append(out, `C:\Program Files\Amazon\AWSCLIV2\aws.exe`)
		}
		if localApp := env.getenv("LOCALAPPDATA"); localApp != "" {
			out = append(out, filepath.Join(localApp, "Programs", "Amazon", "AWSCLIV2", "aws.exe"))
		}
		return out
	default:
		out := []string{"/usr/local/bin/aws"}
		if home != "" {
			out = append(out, filepath.Join(home, ".local", "bin", "aws"))
		}
		return append(out, "/usr/bin/aws")
	}
}

func findAWSCLI(env awsLoginEnv) (string, bool) {
	if p, err := env.lookPath("aws"); err == nil && strings.TrimSpace(p) != "" {
		return p, true
	}
	for _, candidate := range defaultAWSCLICandidates(env) {
		info, err := env.stat(candidate)
		if err != nil || info.IsDir() {
			continue
		}
		if env.goos != "windows" && info.Mode()&0o111 == 0 {
			continue
		}
		return candidate, true
	}
	return "", false
}

type effectiveAWSSettings struct {
	profile         string
	sourceProfile   string
	region          string
	credentialsFile string
}

func expandHomePath(path string, env awsLoginEnv) string {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return ""
	}
	if trimmed == "~" || strings.HasPrefix(trimmed, "~/") {
		if env.homeDir != nil {
			if home, err := env.homeDir(); err == nil && home != "" {
				if trimmed == "~" {
					return home
				}
				return filepath.Join(home, trimmed[2:])
			}
		}
	}
	return trimmed
}

func resolveAWSCredentialsPath(configured string, env awsLoginEnv) string {
	if expanded := expandHomePath(configured, env); expanded != "" {
		return expanded
	}
	if env.getenv != nil {
		if explicit := expandHomePath(env.getenv("AWS_SHARED_CREDENTIALS_FILE"), env); explicit != "" {
			return explicit
		}
	}
	if env.homeDir == nil {
		return ""
	}
	home, err := env.homeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".aws", "credentials")
}

func resolveEffectiveAWSSettings(cfg config.Config, req awsLoginRequest, env awsLoginEnv) effectiveAWSSettings {
	var ctxProfile, ctxSource, ctxRegion string
	if name := strings.TrimSpace(req.activeContext); name != "" {
		if ctxCfg, ok := cfg.Contexts[name]; ok && ctxCfg.Integrations != nil {
			ctxProfile = ctxCfg.Integrations.AWSProfile
			ctxSource = ctxCfg.Integrations.AWSSourceProfile
			ctxRegion = ctxCfg.Integrations.AWSRegion
		}
	}
	getenv := func(key string) string {
		if env.getenv == nil {
			return ""
		}
		return env.getenv(key)
	}
	return effectiveAWSSettings{
		profile: strings.TrimSpace(firstNonEmpty(
			req.profileFlag,
			ctxProfile,
			cfg.AWS.Profile,
			getenv("AWS_PROFILE"),
			getenv("AWS_DEFAULT_PROFILE"),
		)),
		sourceProfile: strings.TrimSpace(firstNonEmpty(
			req.sourceFlag,
			ctxSource,
			cfg.AWS.SourceProfile,
			getenv("SOMEWHERE_AWS_SOURCE_PROFILE"),
		)),
		region: strings.TrimSpace(firstNonEmpty(
			ctxRegion,
			cfg.AWS.Region,
			getenv("AWS_REGION"),
			getenv("AWS_DEFAULT_REGION"),
		)),
		credentialsFile: resolveAWSCredentialsPath(cfg.AWS.CredentialsFile, env),
	}
}

func awsConfigPath(env awsLoginEnv) string {
	if env.getenv != nil {
		if explicit := expandHomePath(env.getenv("AWS_CONFIG_FILE"), env); explicit != "" {
			return explicit
		}
	}
	if env.homeDir == nil {
		return ""
	}
	home, err := env.homeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".aws", "config")
}

type awsConfigProfile struct {
	usesSSO       bool
	mfaSerial     string
	sourceProfile string
	roleARN       string
}

func readAWSConfigProfile(profile string, env awsLoginEnv) awsConfigProfile {
	var out awsConfigProfile
	if env.readFile == nil {
		return out
	}
	path := awsConfigPath(env)
	if path == "" {
		return out
	}
	raw, err := env.readFile(path)
	if err != nil {
		return out
	}
	wantSection := "default"
	if profile != "" && profile != "default" {
		wantSection = profile
	}
	inTarget := false
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			header := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
			if header == "default" {
				inTarget = wantSection == "default"
				continue
			}
			if rest, ok := strings.CutPrefix(header, "profile"); ok && len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t') {
				inTarget = strings.TrimSpace(rest) == wantSection
				continue
			}
			inTarget = false
			continue
		}
		if !inTarget {
			continue
		}
		key, val, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		k := strings.TrimSpace(key)
		v := strings.TrimSpace(val)
		switch k {
		case "sso_session", "sso_start_url":
			if v != "" {
				out.usesSSO = true
			}
		case "mfa_serial":
			if v != "" {
				out.mfaSerial = v
			}
		case "source_profile":
			if v != "" {
				out.sourceProfile = v
			}
		case "role_arn":
			if v != "" {
				out.roleARN = v
			}
		}
	}
	return out
}

func awsCredentialsHasSection(credsPath, section string, env awsLoginEnv) bool {
	if credsPath == "" || section == "" || env.readFile == nil {
		return false
	}
	raw, err := env.readFile(credsPath)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			if strings.TrimSpace(trimmed[1:len(trimmed)-1]) == section {
				return true
			}
		}
	}
	return false
}

type iamMFADevice struct {
	SerialNumber string `json:"SerialNumber"`
}

func selectTOTPMFADevice(devices []iamMFADevice) (string, bool) {
	fallback := ""
	for _, dev := range devices {
		serial := strings.TrimSpace(dev.SerialNumber)
		if serial == "" || strings.Contains(serial, ":u2f/") {
			continue
		}
		if strings.Contains(serial, ":mfa/") {
			return serial, true
		}
		if fallback == "" {
			fallback = serial
		}
	}
	return fallback, fallback != ""
}

func normalizeTOTPCode(raw string) (string, bool) {
	cleaned := strings.ReplaceAll(strings.TrimSpace(raw), " ", "")
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	if len(cleaned) < 6 || len(cleaned) > 8 {
		return "", false
	}
	for _, r := range cleaned {
		if r < '0' || r > '9' {
			return "", false
		}
	}
	return cleaned, true
}

func upsertAWSCredentialsProfile(existing []byte, profile, accessKeyID, secretAccessKey, sessionToken, expiration string) []byte {
	block := []string{
		fmt.Sprintf("[%s]", profile),
		"aws_access_key_id = " + accessKeyID,
		"aws_secret_access_key = " + secretAccessKey,
		"aws_session_token = " + sessionToken,
	}
	if strings.TrimSpace(expiration) != "" {
		block = append(block, "expiration = "+strings.TrimSpace(expiration))
	}

	var out []string
	replaced := false
	inTarget := false
	if len(existing) > 0 {
		rawLines := strings.Split(strings.ReplaceAll(string(existing), "\r\n", "\n"), "\n")
		for len(rawLines) > 0 && rawLines[len(rawLines)-1] == "" {
			rawLines = rawLines[:len(rawLines)-1]
		}
		for _, line := range rawLines {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
				header := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
				if header == profile {
					if !replaced {
						out = append(out, block...)
						replaced = true
					}
					inTarget = true
					continue
				}
				if inTarget {
					inTarget = false
					if len(out) > 0 && out[len(out)-1] != "" {
						out = append(out, "")
					}
				}
			}
			if inTarget {
				continue
			}
			out = append(out, line)
		}
	}
	if !replaced {
		for len(out) > 0 && out[len(out)-1] == "" {
			out = out[:len(out)-1]
		}
		if len(out) > 0 {
			out = append(out, "")
		}
		out = append(out, block...)
	}
	return []byte(strings.Join(out, "\n") + "\n")
}

func discoverMFASerial(ctx context.Context, awsPath string, settings effectiveAWSSettings, targetCfg awsConfigProfile, env awsLoginEnv) (string, error) {
	if serial := strings.TrimSpace(targetCfg.mfaSerial); serial != "" && !strings.Contains(serial, ":u2f/") {
		return serial, nil
	}
	sourceCfg := readAWSConfigProfile(settings.sourceProfile, env)
	if serial := strings.TrimSpace(sourceCfg.mfaSerial); serial != "" && !strings.Contains(serial, ":u2f/") {
		return serial, nil
	}
	args := []string{"iam", "list-mfa-devices", "--profile", settings.sourceProfile, "--output", "json"}
	if settings.region != "" {
		args = append(args, "--region", settings.region)
	}
	res, err := env.run(ctx, runner.Command{Name: awsPath, Args: args})
	if err != nil {
		return "", clierror.New("SW_AWS_MFA_DEVICE_LOOKUP_FAILED", fmt.Sprintf("could not list IAM MFA devices for source profile %q", settings.sourceProfile)).
			WithCause(err).
			WithHint(fmt.Sprintf("Verify that [%s] in %s holds valid long-lived IAM credentials and can call iam:ListMFADevices.", settings.sourceProfile, settings.credentialsFile))
	}
	var payload struct {
		MFADevices []iamMFADevice `json:"MFADevices"`
	}
	if err := json.Unmarshal(res.Stdout, &payload); err != nil {
		return "", clierror.New("SW_AWS_MFA_DEVICE_LOOKUP_FAILED", fmt.Sprintf("could not parse iam list-mfa-devices response for %q", settings.sourceProfile)).
			WithCause(err)
	}
	serial, ok := selectTOTPMFADevice(payload.MFADevices)
	if !ok {
		return "", clierror.New("SW_AWS_MFA_DEVICE_NOT_FOUND", fmt.Sprintf("no TOTP MFA device found for IAM profile %q (FIDO/U2F keys cannot be used with sts get-session-token)", settings.sourceProfile)).
			WithHint("Register a virtual authenticator (TOTP) MFA device on your IAM user, or configure aws.login_command in ~/.config/somewhere/config.toml.")
	}
	return serial, nil
}

func runIAMMFALogin(ctx context.Context, awsPath string, settings effectiveAWSSettings, targetCfg awsConfigProfile, nonInteractive bool, env awsLoginEnv, stderr io.Writer) error {
	if settings.profile == "" {
		return clierror.New("SW_AWS_PROFILE_REQUIRED", "aws.source_profile requires a target AWS profile to write temporary session credentials into").
			WithHint("Set contexts.<name>.integrations.aws_profile, aws.profile, or pass --profile.")
	}
	if settings.sourceProfile == settings.profile {
		return clierror.New("SW_AWS_LOGIN_FAILED", fmt.Sprintf("source profile and target profile are both %q; they must differ so temporary session tokens do not overwrite long-lived IAM keys", settings.profile)).
			WithHint("Set a distinct target profile (for example <base>-mfa) and source_profile (<base>).")
	}
	if settings.credentialsFile == "" {
		return clierror.New("SW_AWS_LOGIN_FAILED", "could not determine AWS credentials file path").
			WithHint("Set aws.credentials_file in ~/.config/somewhere/config.toml or AWS_SHARED_CREDENTIALS_FILE.")
	}
	if nonInteractive || env.canPrompt == nil || !env.canPrompt() || env.promptSecret == nil {
		return clierror.New("SW_AWS_MFA_CODE_REQUIRED", fmt.Sprintf("an interactive terminal is required to enter the MFA code for %s -> %s", settings.sourceProfile, settings.profile)).
			WithHint("Run 'sw aws login' in your own terminal.")
	}

	serial, err := discoverMFASerial(ctx, awsPath, settings, targetCfg, env)
	if err != nil {
		return err
	}

	rawCode, err := env.promptSecret(fmt.Sprintf("Enter 6-digit MFA code for %s -> %s: ", settings.sourceProfile, settings.profile))
	if err != nil {
		return clierror.New("SW_AWS_MFA_CODE_REQUIRED", "could not read MFA code from terminal").WithCause(err)
	}
	code, ok := normalizeTOTPCode(rawCode)
	if !ok {
		return clierror.New("SW_AWS_MFA_CODE_INVALID", "MFA code must be a 6 to 8 digit TOTP code")
	}

	args := []string{
		"sts", "get-session-token",
		"--profile", settings.sourceProfile,
		"--serial-number", serial,
		"--token-code", code,
		"--output", "json",
	}
	tokenCodeIdx := 7
	if settings.region != "" {
		args = append(args, "--region", settings.region)
	}
	res, err := env.run(ctx, runner.Command{
		Name:          awsPath,
		Args:          args,
		SensitiveArgs: map[int]bool{tokenCodeIdx: true},
	})
	if err != nil {
		return clierror.New("SW_AWS_LOGIN_FAILED", fmt.Sprintf("aws sts get-session-token failed for source profile %q", settings.sourceProfile)).
			WithCause(err).
			WithHint("Check that your authenticator code is current and that the source IAM credentials are valid.")
	}
	var tokenResp struct {
		Credentials struct {
			AccessKeyID     string `json:"AccessKeyId"`
			SecretAccessKey string `json:"SecretAccessKey"`
			SessionToken    string `json:"SessionToken"`
			Expiration      string `json:"Expiration"`
		} `json:"Credentials"`
	}
	if err := json.Unmarshal(res.Stdout, &tokenResp); err != nil {
		return clierror.New("SW_AWS_LOGIN_FAILED", "could not parse aws sts get-session-token response").WithCause(err)
	}
	c := tokenResp.Credentials
	if strings.TrimSpace(c.AccessKeyID) == "" || strings.TrimSpace(c.SecretAccessKey) == "" || strings.TrimSpace(c.SessionToken) == "" {
		return clierror.New("SW_AWS_LOGIN_FAILED", "aws sts get-session-token returned incomplete session credentials")
	}

	var existing []byte
	if env.readFile != nil {
		data, readErr := env.readFile(settings.credentialsFile)
		if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
			return clierror.New("SW_AWS_LOGIN_FAILED", fmt.Sprintf("could not read %s", settings.credentialsFile)).WithCause(readErr)
		}
		existing = data
	}
	updated := upsertAWSCredentialsProfile(existing, settings.profile, c.AccessKeyID, c.SecretAccessKey, c.SessionToken, c.Expiration)
	if env.writeFile == nil {
		return clierror.New("SW_AWS_LOGIN_FAILED", "no credentials file writer configured")
	}
	if err := env.writeFile(settings.credentialsFile, updated, 0o600, 0o700); err != nil {
		return clierror.New("SW_AWS_LOGIN_FAILED", fmt.Sprintf("could not write %s", settings.credentialsFile)).WithCause(err)
	}
	if strings.TrimSpace(c.Expiration) != "" {
		_, _ = fmt.Fprintf(stderr, "sw: updated AWS profile %s from %s (expires %s)\n", settings.profile, settings.sourceProfile, strings.TrimSpace(c.Expiration))
	} else {
		_, _ = fmt.Fprintf(stderr, "sw: updated AWS profile %s from %s\n", settings.profile, settings.sourceProfile)
	}
	return nil
}

func awsLoginArgs(profile string, usesSSO bool) []string {
	args := []string{"login"}
	if usesSSO {
		args = []string{"sso", "login"}
	}
	if profile != "" {
		args = append(args, "--profile", profile)
	}
	return args
}

type awsCLIInstallPlan struct {
	label       string
	commandHint string
	cmd         func(stdin io.Reader, stdout, stderr io.Writer) (runner.Command, error)
}

func buildAWSCLIInstallPlan(env awsLoginEnv) *awsCLIInstallPlan {
	switch env.goos {
	case "darwin":
		brewPath := ""
		if p, err := env.lookPath("brew"); err == nil && p != "" {
			brewPath = p
		} else {
			for _, c := range []string{"/opt/homebrew/bin/brew", "/usr/local/bin/brew"} {
				if info, err := env.stat(c); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
					brewPath = c
					break
				}
			}
		}
		if brewPath != "" {
			return &awsCLIInstallPlan{
				label:       "Homebrew (brew install awscli)",
				commandHint: "brew install awscli",
				cmd: func(stdin io.Reader, stdout, stderr io.Writer) (runner.Command, error) {
					return runner.Command{
						Name:        brewPath,
						Args:        []string{"install", "awscli"},
						Stdin:       stdin,
						Stdout:      stdout,
						Stderr:      stderr,
						Interactive: true,
					}, nil
				},
			}
		}
		const macCmd = `tmp="$(mktemp -d)" && trap 'rm -rf "$tmp"' EXIT && curl -fsSL https://awscli.amazonaws.com/AWSCLIV2.pkg -o "$tmp/AWSCLIV2.pkg" && sig="$(pkgutil --check-signature "$tmp/AWSCLIV2.pkg")" && printf '%s\n' "$sig" | grep -Fq "Status: signed by a developer certificate issued by Apple for distribution" && printf '%s\n' "$sig" | grep -Fq "Developer ID Installer: AMZN Mobile LLC" && sudo installer -pkg "$tmp/AWSCLIV2.pkg" -target /`
		return &awsCLIInstallPlan{
			label:       "the official AWS CLI v2 macOS package installer (AWSCLIV2.pkg, signature-verified)",
			commandHint: "curl -fsSL https://awscli.amazonaws.com/AWSCLIV2.pkg -o /tmp/AWSCLIV2.pkg && pkgutil --check-signature /tmp/AWSCLIV2.pkg && sudo installer -pkg /tmp/AWSCLIV2.pkg -target /",
			cmd: func(stdin io.Reader, stdout, stderr io.Writer) (runner.Command, error) {
				for _, tool := range []string{"curl", "pkgutil"} {
					if _, err := env.lookPath(tool); err != nil {
						return runner.Command{}, fmt.Errorf("%s is required to download and verify AWSCLIV2.pkg: %w", tool, err)
					}
				}
				return runner.Command{
					Name:        "/bin/sh",
					Args:        []string{"-eu", "-c", macCmd},
					Stdin:       stdin,
					Stdout:      stdout,
					Stderr:      stderr,
					Interactive: true,
				}, nil
			},
		}
	case "linux":
		var arch string
		switch env.goarch {
		case "amd64":
			arch = "x86_64"
		case "arm64":
			arch = "aarch64"
		default:
			return nil
		}
		url := fmt.Sprintf("https://awscli.amazonaws.com/awscli-exe-linux-%s.zip", arch)
		sigURL := url + ".sig"
		linuxScript := fmt.Sprintf(
			`tmp="$(mktemp -d)" && trap 'rm -rf "$tmp"' EXIT && mkdir -p "$HOME/.local/bin" && mkdir -m 700 "$tmp/gnupg" && export GNUPGHOME="$tmp/gnupg" && printf '%%s\n' %s > "$tmp/aws-cli-team.asc" && gpg --batch --quiet --import "$tmp/aws-cli-team.asc" && gpg --batch --with-colons --fingerprint | grep -Fq ":%s:" && curl -fsSL %s -o "$tmp/awscliv2.zip" && curl -fsSL %s -o "$tmp/awscliv2.zip.sig" && gpg --batch --verify "$tmp/awscliv2.zip.sig" "$tmp/awscliv2.zip" && unzip -q "$tmp/awscliv2.zip" -d "$tmp" && "$tmp/aws/install" --install-dir "$HOME/.local/aws-cli" --bin-dir "$HOME/.local/bin" --update`,
			runner.ShellQuote(awsCLITeamPGPPublicKey),
			awsCLITeamPGPFingerprint,
			runner.ShellQuote(url),
			runner.ShellQuote(sigURL),
		)
		return &awsCLIInstallPlan{
			label:       "the official AWS CLI v2 Linux installer into ~/.local/bin (GPG-verified, no sudo required)",
			commandHint: fmt.Sprintf(`curl -fsSL %s -o /tmp/awscliv2.zip && curl -fsSL %s -o /tmp/awscliv2.zip.sig && gpg --verify /tmp/awscliv2.zip.sig /tmp/awscliv2.zip && unzip -q /tmp/awscliv2.zip -d /tmp/awscli-install && /tmp/awscli-install/aws/install --install-dir "$HOME/.local/aws-cli" --bin-dir "$HOME/.local/bin" --update`, url, sigURL),
			cmd: func(stdin io.Reader, stdout, stderr io.Writer) (runner.Command, error) {
				for _, tool := range []string{"curl", "unzip", "gpg"} {
					if _, err := env.lookPath(tool); err != nil {
						return runner.Command{}, fmt.Errorf("%s is required to verify and install AWS CLI v2: %w", tool, err)
					}
				}
				return runner.Command{
					Name:        "/bin/sh",
					Args:        []string{"-eu", "-c", linuxScript},
					Stdin:       stdin,
					Stdout:      stdout,
					Stderr:      stderr,
					Interactive: true,
				}, nil
			},
		}
	default:
		return nil
	}
}

func ensureAWSCLI(ctx context.Context, nonInteractive bool, env awsLoginEnv, stdin io.Reader, stdout, stderr io.Writer) (string, error) {
	if awsPath, ok := findAWSCLI(env); ok {
		return awsPath, nil
	}
	plan := buildAWSCLIInstallPlan(env)
	hint := fmt.Sprintf("Install the official AWS CLI v2 (%s), or set aws.login_command in ~/.config/somewhere/config.toml.", awsCLIInstallDocsURL)
	if plan != nil {
		hint = fmt.Sprintf("Install the official AWS CLI v2 with:\n  %s\nOr set aws.login_command in ~/.config/somewhere/config.toml.", plan.commandHint)
	}
	if plan == nil || nonInteractive || !env.canPrompt() {
		return "", clierror.New("SW_AWS_CLI_NOT_INSTALLED", "the official AWS CLI (aws) was not found in PATH or default install locations").
			WithHint(hint)
	}

	prompt := fmt.Sprintf("AWS CLI (aws) was not found in PATH or default install locations.\nInstall the official AWS CLI v2 now via %s? [y/N] ", plan.label)
	confirmed, err := env.promptYes(prompt)
	if err != nil {
		return "", clierror.New("SW_AWS_CLI_NOT_INSTALLED", "could not prompt to install the official AWS CLI").
			WithCause(err).WithHint(hint)
	}
	if !confirmed {
		return "", clierror.New("SW_AWS_CLI_NOT_INSTALLED", "the official AWS CLI (aws) is required for default AWS login").
			WithHint(hint)
	}

	installCmd, err := plan.cmd(stdin, stdout, stderr)
	if err != nil {
		return "", clierror.New("SW_AWS_CLI_INSTALL_FAILED", err.Error()).WithHint(hint)
	}
	_, _ = fmt.Fprintf(stderr, "sw: installing official AWS CLI v2 via %s...\n", plan.label)
	if _, err := env.run(ctx, installCmd); err != nil {
		return "", clierror.New("SW_AWS_CLI_INSTALL_FAILED", "installing the official AWS CLI v2 failed").
			WithCause(err).WithHint(hint)
	}
	if awsPath, ok := findAWSCLI(env); ok {
		return awsPath, nil
	}
	return "", clierror.New("SW_AWS_CLI_NOT_INSTALLED", "AWS CLI v2 finished installing but aws was still not found in PATH or default install locations").
		WithHint(hint)
}

// awsCLISupportsLogin checks `aws --version` output (e.g. "aws-cli/2.32.19 ...") to see if
// the binary predates `aws login` (added in AWS CLI v2.32.0). Returns (supported, versionString).
func awsCLISupportsLogin(ctx context.Context, awsPath string, env awsLoginEnv) (bool, string) {
	res, err := env.run(ctx, runner.Command{Name: awsPath, Args: []string{"--version"}})
	if err != nil {
		return true, ""
	}
	text := strings.TrimSpace(string(res.Stdout) + " " + string(res.Stderr))
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return true, ""
	}
	ver, ok := strings.CutPrefix(fields[0], "aws-cli/")
	if !ok {
		return true, ""
	}
	parts := strings.Split(ver, ".")
	if len(parts) < 2 {
		return true, ver
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return true, ver
	}
	return major > 2 || (major == 2 && minor >= 32), ver
}

func runRemoteDefaultAWSLogin(ctx context.Context, sshTarget, profile string, env awsLoginEnv, stdin io.Reader, stdout, stderr io.Writer) error {
	profileFlag := ""
	if profile != "" {
		profileFlag = " --profile " + runner.ShellQuote(profile)
	}
	remoteScript := fmt.Sprintf(
		`aws_bin=$(command -v aws 2>/dev/null || true); `+
			`if [ -z "$aws_bin" ]; then for p in /usr/local/bin/aws /usr/local/aws-cli/v2/current/bin/aws /opt/homebrew/bin/aws "$HOME/.local/bin/aws" /usr/bin/aws; do [ -x "$p" ] && aws_bin="$p" && break; done; fi; `+
			`if [ -z "$aws_bin" ]; then echo "sw: aws CLI not found on remote host" >&2; exit 127; fi; `+
			`exec "$aws_bin" login%s`,
		profileFlag,
	)
	res, err := env.run(ctx, runner.Command{
		Name:        "ssh",
		Args:        []string{"-t", sshTarget, remoteScript},
		Stdin:       stdin,
		Stdout:      stdout,
		Stderr:      stderr,
		Interactive: true,
	})
	if err != nil {
		if res.ExitCode == 127 {
			return clierror.New("SW_AWS_CLI_NOT_INSTALLED", fmt.Sprintf("the official AWS CLI (aws) was not found on %s", sshTarget)).
				WithHint(fmt.Sprintf("Install the official AWS CLI v2 on %s (%s), or set aws.login_command in ~/.config/somewhere/config.toml.", sshTarget, awsCLIInstallDocsURL))
		}
		return clierror.New("SW_AWS_LOGIN_FAILED", fmt.Sprintf("the AWS CLI login command failed on %s", sshTarget)).WithCause(err)
	}
	return nil
}

func runConfiguredAWSLogin(ctx context.Context, cfg config.Config, req awsLoginRequest, stdin io.Reader, stdout, stderr io.Writer) error {
	return runAWSLoginWithEnv(ctx, cfg, req, defaultAWSLoginEnv(stdin, stderr), stdin, stdout, stderr)
}

func runAWSLoginWithEnv(ctx context.Context, cfg config.Config, req awsLoginRequest, env awsLoginEnv, stdin io.Reader, stdout, stderr io.Writer) error {
	sshTarget := strings.TrimSpace(cfg.AWS.SourceSSH)
	if len(cfg.AWS.LoginCommand) > 0 {
		if sshTarget != "" {
			words := make([]string, 0, len(cfg.AWS.LoginCommand))
			for _, word := range cfg.AWS.LoginCommand {
				words = append(words, runner.ShellQuote(word))
			}
			cmd := runner.Command{Name: "ssh", Args: []string{"-t", sshTarget, strings.Join(words, " ")}, Stdin: stdin, Stdout: stdout, Stderr: stderr, Interactive: true}
			if _, err := env.run(ctx, cmd); err != nil {
				return clierror.New("SW_AWS_LOGIN_FAILED", "the configured AWS login command failed").WithCause(err)
			}
			return nil
		}
		exe := cfg.AWS.LoginCommand[0]
		if exe == "aws" {
			resolved, err := ensureAWSCLI(ctx, req.nonInteractive, env, stdin, stdout, stderr)
			if err != nil {
				return err
			}
			exe = resolved
		}
		cmd := runner.Command{Name: exe, Args: cfg.AWS.LoginCommand[1:], Stdin: stdin, Stdout: stdout, Stderr: stderr, Interactive: true}
		if _, err := env.run(ctx, cmd); err != nil {
			return clierror.New("SW_AWS_LOGIN_FAILED", "the configured AWS login command failed").WithCause(err)
		}
		return nil
	}

	settings := resolveEffectiveAWSSettings(cfg, req, env)
	if sshTarget != "" {
		return runRemoteDefaultAWSLogin(ctx, sshTarget, settings.profile, env, stdin, stdout, stderr)
	}

	awsPath, err := ensureAWSCLI(ctx, req.nonInteractive, env, stdin, stdout, stderr)
	if err != nil {
		return err
	}
	targetCfg := readAWSConfigProfile(settings.profile, env)
	if !targetCfg.usesSSO {
		if settings.sourceProfile == "" && targetCfg.roleARN == "" {
			if targetCfg.mfaSerial != "" && targetCfg.sourceProfile != "" && targetCfg.sourceProfile != settings.profile {
				settings.sourceProfile = targetCfg.sourceProfile
			} else if base, ok := strings.CutSuffix(settings.profile, "-mfa"); ok && base != "" && awsCredentialsHasSection(settings.credentialsFile, base, env) {
				settings.sourceProfile = base
			}
		}
		if settings.sourceProfile != "" {
			return runIAMMFALogin(ctx, awsPath, settings, targetCfg, req.nonInteractive, env, stderr)
		}
	}

	args := awsLoginArgs(settings.profile, targetCfg.usesSSO)
	_, _ = fmt.Fprintf(stderr, "sw: running %s %s\n", awsPath, strings.Join(args, " "))
	cmd := runner.Command{Name: awsPath, Args: args, Stdin: stdin, Stdout: stdout, Stderr: stderr, Interactive: true}
	if _, err := env.run(ctx, cmd); err != nil {
		if !targetCfg.usesSSO {
			if supported, ver := awsCLISupportsLogin(ctx, awsPath, env); !supported {
				return clierror.New("SW_AWS_LOGIN_FAILED", fmt.Sprintf("AWS CLI %s does not support 'aws login' (introduced in 2.32.0)", ver)).
					WithCause(err).
					WithHint("Upgrade to AWS CLI v2.32+, configure IAM Identity Center ('aws configure sso'), or set aws.login_command in ~/.config/somewhere/config.toml.")
			}
		}
		return clierror.New("SW_AWS_LOGIN_FAILED", "the AWS CLI login command failed").
			WithCause(err).
			WithHint("Check your AWS profile configuration, or set a custom aws.login_command in ~/.config/somewhere/config.toml.")
	}
	return nil
}

func newAWSCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	command := &cobra.Command{Use: "aws", Short: "Authenticate and synchronize one temporary AWS profile", Args: cobra.NoArgs}
	var profile, sourceProfile string
	login := &cobra.Command{Use: "login", Short: "Log in with aws.login_command, IAM TOTP MFA, or the official AWS CLI, then answer swd's AWS login request",
		Long: `Runs aws.login_command when configured in ~/.config/somewhere/config.toml. Otherwise discovers the official AWS CLI
(aws) in PATH or default install locations, offers to install AWS CLI v2 if missing, and authenticates the active context's
or global AWS profile:
- IAM TOTP MFA session exchange (aws sts get-session-token -> ~/.aws/credentials with expiration) when aws_source_profile /
  aws.source_profile is configured or <base>-mfa has a matching <base> profile in ~/.aws/credentials;
- 'aws sso login' for IAM Identity Center (SSO) profiles;
- 'aws login' for standard profiles.
Once the session is valid, an aws.login.v1 Operation waiting for login is answered and followed until swd verifies it.`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
			req := awsLoginRequest{
				activeContext:  options.resolveContextOnce("", commandWorkingDir(cmd)),
				profileFlag:    profile,
				sourceFlag:     sourceProfile,
				nonInteractive: options.nonInteractive,
			}
			if err := runConfiguredAWSLogin(cmd.Context(), options.config, req, cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr()); err != nil {
				return err
			}
			answerAWSLogin(cmd, daemon.clientForCmd(cmd))
			return nil
		}}
	login.Flags().StringVar(&profile, "profile", "", "AWS profile to authenticate (defaults to context aws_profile, aws.profile, or AWS_PROFILE)")
	login.Flags().StringVar(&sourceProfile, "source-profile", "", "Long-lived IAM source profile used to mint a temporary MFA session")
	command.AddCommand(login)
	var refresh bool
	session := &cobra.Command{Use: "session", Aliases: []string{"status"}, Short: "Show the configured session as swd last verified it with AWS STS", Args: cobra.NoArgs,
		Long:        "Reads the aws View from swd, which verifies the session with AWS STS every five minutes and as soon as a login or a sync settles. --refresh asks swd to verify it now and waits for that read. The exit status says whether the session is valid.",
		Annotations: map[string]string{skipConfigAnnotation: "true", optionalConfigAnnotation: "true", streamsAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			view, err := observe(cmd, daemon, viewAWS, refresh)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			sessions, err := values[contract.AWSSession](view)
			if err != nil {
				return err
			}
			if err := printObserved(cmd, options.format, view, func(w io.Writer) error { return awsRows(w, sessions) }); err != nil {
				return err
			}
			for _, s := range sessions {
				if s.State != contract.AWSStateValid {
					return clierror.New("SW_AWS_SESSION_INVALID", s.Message)
				}
			}
			if len(sessions) == 0 {
				return clierror.New("SW_AWS_SESSION_UNCHECKED", "swd has not checked the AWS session yet")
			}
			return nil
		}}
	session.Flags().BoolVar(&refresh, "refresh", false, "Ask swd to verify the session now and wait for that read")
	command.AddCommand(session)
	var all, dryRun bool
	sync := &cobra.Command{Use: "sync [machine]", Short: "Merge the selected temporary profile into running ticket guests, through swd", Args: cobra.MaximumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		if all == (len(args) == 1) {
			return clierror.New("SW_AWS_TARGET_REQUIRED", "name one machine or use --all")
		}
		arguments := map[string]any{"all": all, "dry_run": dryRun}
		if len(args) == 1 {
			arguments["machine"] = args[0]
		}
		result, err := syncAWS(cmd, daemon, arguments)
		if encodedData(options.format) {
			if err != nil {
				_ = encodeOutput(cmd.OutOrStdout(), options.format, structuredError(err))
				return err
			}
			if encodeErr := encodeOutput(cmd.OutOrStdout(), options.format, result); encodeErr != nil {
				return encodeErr
			}
		} else if err != nil {
			return err
		} else if options.format != output.Quiet {
			writer := output.NewHumanTable(cmd.OutOrStdout(), options.noColor, "MACHINE", "PROFILE", "STATE", "DETAIL")
			for _, m := range result.Machines {
				writer.AddRow(m.Machine, m.Profile, string(m.State), m.Message)
			}
			if err := writer.Render(); err != nil {
				return err
			}
		}
		for _, m := range result.Machines {
			if m.State == contract.AWSStateFailed {
				return clierror.New("SW_AWS_SYNC_FAILED", m.Machine+": "+m.Message)
			}
		}
		return nil
	}}
	sync.Flags().BoolVar(&all, "all", false, "Synchronize every running ticket machine; skip seeds and stopped machines")
	sync.Flags().BoolVar(&dryRun, "dry-run", false, "Validate the source and targets without writing credentials")
	command.AddCommand(sync)
	return command
}

func syncAWS(cmd *cobra.Command, daemon daemonPaths, arguments map[string]any) (contract.AWSSync, error) {
	access, err := daemon.open(cmd)
	if err != nil {
		return contract.AWSSync{}, err
	}
	key, err := newIntentKey()
	if err != nil {
		return contract.AWSSync{}, err
	}
	op, _, authority, err := access.submitRoot(cmd.Context(), capabilityAWSSync, key, false, arguments)
	if err != nil {
		return contract.AWSSync{}, refusedAt(err)
	}
	settled, err := followWrite(cmd, access, op, authority, func(interaction *contract.Interaction) (map[string]any, error) {
		return nil, clierror.New("SW_AWS_SYNC_INTERACTION", "aws.sync.v1 asked for "+interaction.Purpose)
	})
	if err != nil {
		return contract.AWSSync{}, err
	}
	var result contract.AWSSync
	return result, settledResult(settled, &result)
}

func renderAWS(cmd *cobra.Command, options *globalOptions, results []awsStatus) error {
	if options.format == output.Quiet {
		return nil
	}
	if structured(options.format) {
		return encodeOutput(cmd.OutOrStdout(), options.format, results)
	}
	writer := output.NewHumanTable(cmd.OutOrStdout(), options.noColor, "MACHINE", "PROFILE", "STATE", "DETAIL")
	for _, status := range results {
		writer.AddRow(orDash(status.Machine), status.Profile, status.State, status.Message)
	}
	return writer.Render()
}

const awsLoginCapability = capability.AwsLoginV1
const awsLoginFollow = time.Minute

func answerAWSLogin(cmd *cobra.Command, client daemonClient) {
	ctx, cancel := context.WithTimeout(cmd.Context(), awsLoginFollow)
	defer cancel()
	report := func(err error) {
		var typed *clierror.Error
		if errors.As(err, &typed) && typed.Code == "SW_DAEMON_NOT_INSTALLED" {
			return
		}
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "sw: swd's AWS login request was not answered: %v\n", err)
	}
	row, found, err := client.pendingAsk(ctx, awsLoginCapability)
	if err != nil || !found {
		if err != nil {
			report(err)
		}
		return
	}
	authority, err := client.authority(ctx)
	if err == nil {
		err = client.answer(ctx, row.Operation, row.AnswerKey, map[string]any{})
	}
	if err != nil {
		report(err)
		return
	}
	settled, err := followWithApproval(ctx, cmd, client, row.Operation, authority, func(string, json.RawMessage) error { return nil })
	if err != nil {
		report(err)
		return
	}
	_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "sw: %s %s\n", row.Operation, settled.State)
}

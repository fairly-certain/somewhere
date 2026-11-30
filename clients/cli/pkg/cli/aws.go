package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

type awsStatus struct {
	Machine    string `json:"machine,omitempty" yaml:"machine,omitempty"`
	Profile    string `json:"profile" yaml:"profile"`
	State      string `json:"state" yaml:"state"`
	Message    string `json:"message" yaml:"message"`
	Expiration string `json:"expiration,omitempty" yaml:"expiration,omitempty"`
}

func runConfiguredAWSLogin(ctx context.Context, cfg config.Config, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(cfg.AWS.LoginCommand) == 0 {
		return clierror.New("SW_AWS_LOGIN_NOT_CONFIGURED", "set aws.login_command to the authentication executable and arguments on the source host").
			WithHint("Set aws.login_command in ~/.config/somewhere/config.toml, or sign in with your AWS CLI profile directly.")
	}
	cmd := runner.Command{Name: cfg.AWS.LoginCommand[0], Args: cfg.AWS.LoginCommand[1:], Stdin: stdin, Stdout: stdout, Stderr: stderr, Interactive: true}
	if sshTarget := strings.TrimSpace(cfg.AWS.SourceSSH); sshTarget != "" {
		words := make([]string, 0, len(cfg.AWS.LoginCommand))
		for _, word := range cfg.AWS.LoginCommand {
			words = append(words, runner.ShellQuote(word))
		}
		cmd = runner.Command{Name: "ssh", Args: []string{"-t", sshTarget, strings.Join(words, " ")}, Stdin: stdin, Stdout: stdout, Stderr: stderr, Interactive: true}
	}
	if _, err := (runner.ExecRunner{}).Run(ctx, cmd); err != nil {
		return clierror.New("SW_AWS_LOGIN_FAILED", "the configured AWS login command failed").WithCause(err)
	}
	return nil
}

func newAWSCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	command := &cobra.Command{Use: "aws", Short: "Authenticate and synchronize one temporary AWS profile", Args: cobra.NoArgs}
	command.AddCommand(&cobra.Command{Use: "login", Short: "Run the configured authentication command on the local or SSH source, then answer swd's AWS login request",
		Long: `Runs the configured login helper in this terminal, where it asks for your MFA code; Somewhere never sees the code. Once
the session is valid, an aws.login.v1 Operation of yours that waits for the login is answered, and this command
follows it until swd's own check of the session settles it.`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
			if err := runConfiguredAWSLogin(cmd.Context(), options.config, cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr()); err != nil {
				return err
			}
			answerAWSLogin(cmd, newDaemonClient(daemon.socket))
			return nil
		}})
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
		if structured(options.format) && options.format != output.Quiet {
			if err != nil {
				_ = encodeStructuredError(cmd.OutOrStdout(), options.format, structuredError(err))
				return err
			}
			if encodeErr := output.Encode(cmd.OutOrStdout(), options.format, result); encodeErr != nil {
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
		return output.Encode(cmd.OutOrStdout(), options.format, results)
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
	settled, err := client.follow(ctx, row.Operation, authority, func(string, json.RawMessage) error { return nil })
	if err != nil {
		report(err)
		return
	}
	_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "sw: %s %s\n", row.Operation, settled.State)
}

package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

func readTTY(cmd *cobra.Command, prompt string, hidden bool) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", fmt.Errorf("run this command in your own terminal: %w", err)
	}
	defer func() { _ = tty.Close() }()
	_, _ = fmt.Fprint(cmd.ErrOrStderr(), prompt)
	var value []byte
	if hidden {
		value, err = term.ReadPassword(int(tty.Fd()))
		_, _ = fmt.Fprintln(cmd.ErrOrStderr())
	} else {
		var line string
		line, err = bufio.NewReader(tty).ReadString('\n')
		value = []byte(line)
	}
	return strings.TrimSpace(string(value)), err
}

type accountFieldSpec struct {
	name   string
	label  string
	secret bool
	defVal string
}

type accountSpec struct {
	id     string
	title  string
	fields []accountFieldSpec
	login  string
}

var knownAccountSpecs = []accountSpec{
	{id: "gitlab", title: "GitLab", fields: []accountFieldSpec{
		{name: "url", label: "GitLab URL"},
		{name: "token", label: "GitLab personal access token", secret: true},
	}},
	{id: "jenkins", title: "Jenkins", fields: []accountFieldSpec{
		{name: "url", label: "Jenkins URL"},
		{name: "user", label: "Jenkins user"},
		{name: "token", label: "Jenkins API token", secret: true},
	}},
	{id: "youtrack", title: "YouTrack", fields: []accountFieldSpec{
		{name: "url", label: "YouTrack URL"},
		{name: "token", label: "YouTrack token", secret: true},
	}},
	{id: "aws", title: "AWS", login: capability.AwsLoginV1},
	{id: "gcloud", title: "Google Cloud", login: capability.GcloudLoginV1},
}

func lookupAccountSpec(id string) (accountSpec, bool) {
	for _, spec := range knownAccountSpecs {
		if spec.id == id {
			return spec, true
		}
	}
	return accountSpec{id: id, title: id}, false
}

// newAccountsCommand is forge accounts: reads forged's accounts View and submits
// accounts.set.v1 / login Intents through forged.
func newAccountsCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var refresh bool
	command := &cobra.Command{Use: "accounts", Short: "List, check and set up the external accounts Somewhere uses", Args: cobra.NoArgs,
		Long: "Reads the accounts View from swd, which checks every account with its service every two minutes and as soon as an account is set. --refresh asks swd to check now and waits for that check.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			view, err := observe(cmd, daemon, viewAccounts, refresh)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			list, err := values[contract.Account](view)
			if err != nil {
				return err
			}
			return printObserved(cmd, options.format, view, func(w io.Writer) error { return accountRows(w, list) })
		}}
	command.Flags().BoolVar(&refresh, "refresh", false, "Ask swd to check every account now and wait for that check")

	check := &cobra.Command{Use: "check ACCOUNT", Short: "Check one account with its service now, through swd", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		return showAccount(cmd, options, daemon, args[0])
	}}

	var fields []string
	var fromStdin bool
	set := &cobra.Command{Use: "set ACCOUNT", Short: "Store an account's values through swd, asking for each at a prompt (secrets hidden), then check them", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		spec, _ := lookupAccountSpec(args[0])
		vals, err := readAccountValues(cmd, spec, fields, fromStdin)
		if err == nil && len(vals) == 0 {
			err = errors.New("no values given")
		}
		if err == nil {
			var row contract.Account
			row, err = setAccount(cmd, daemon, spec, vals)
			clear(vals)
			if err == nil {
				return reportAccount(cmd, options, row)
			}
		}
		if encodedData(options.format) {
			_ = encodeOutput(cmd.OutOrStdout(), options.format, structuredError(err))
		}
		return err
	}}
	set.Flags().StringArrayVar(&fields, "field", nil, "A non-secret value as name=value, such as url=https://gitlab.example.com; repeatable")
	set.Flags().BoolVar(&fromStdin, "values-stdin", false, `Read {"values": {"name": "value"}} from stdin, for apps; secrets travel only this way or at the prompt`)

	login := &cobra.Command{Use: "login ACCOUNT", Short: "Sign in to an account through swd, then check it", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		spec, known := lookupAccountSpec(args[0])
		if known && spec.login == "" {
			return fmt.Errorf("%s signs in with values, not a CLI login; run sw accounts set %s", spec.title, spec.id)
		}
		switch spec.id {
		case "aws":
			req := awsLoginRequest{
				activeContext:  options.resolveContextOnce("", commandWorkingDir(cmd)),
				nonInteractive: options.nonInteractive,
			}
			if err := runConfiguredAWSLogin(cmd.Context(), options.config, req, cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr()); err != nil {
				return err
			}
			answerAWSLogin(cmd, daemon.clientForCmd(cmd))
		case "gcloud":
			v := &vpnOptions{options: options, daemon: daemon}
			if err := v.runGCloudLogin(cmd); err != nil {
				return err
			}
		default:
			if _, err := (runner.ExecRunner{}).Run(cmd.Context(), runner.Command{
				Name: spec.id, Args: []string{"login"}, Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Interactive: true,
			}); err != nil {
				return fmt.Errorf("%s login: %w", spec.title, err)
			}
		}
		return showAccount(cmd, options, daemon, spec.id)
	}}

	remove := &cobra.Command{Use: "remove ACCOUNT", Short: "Clear stored values for an account through swd", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		spec, _ := lookupAccountSpec(args[0])
		plain := map[string]any{}
		for _, f := range spec.fields {
			if !f.secret {
				plain[f.name] = ""
			}
		}
		if _, err := submitSimpleOperation[contract.Account](cmd, daemon, capabilityAccountsSet, map[string]any{
			"account": spec.id,
			"values":  plain,
		}); err != nil {
			return err
		}
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "Cleared %s in swd's configured store.\n", spec.title)
		return err
	}}

	command.AddCommand(check, set, login, remove)
	return command
}

func showAccount(cmd *cobra.Command, options *globalOptions, daemon daemonPaths, id string) error {
	view, err := observe(cmd, daemon, viewAccounts, true)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	list, err := values[contract.Account](view)
	if err != nil {
		return err
	}
	for _, a := range list {
		if a.ID == id {
			return reportAccount(cmd, options, a)
		}
	}
	return clierror.New("SW_ACCOUNT_UNKNOWN", "swd's accounts View has no "+id)
}

func setAccount(cmd *cobra.Command, daemon daemonPaths, spec accountSpec, vals map[string]string) (contract.Account, error) {
	plain, secret, secretValue := map[string]any{}, "", ""
	secretField := map[string]bool{"token": true, "password": true, "secret": true, "api_key": true}
	for _, f := range spec.fields {
		secretField[f.name] = f.secret
	}
	for name, value := range vals {
		if secretField[name] {
			secret, secretValue = name, value
		} else {
			plain[name] = value
		}
	}
	arguments := map[string]any{"account": spec.id, "values": plain}
	if secret != "" {
		arguments["secret"] = secret
	}
	access, err := daemon.open(cmd)
	if err != nil {
		return contract.Account{}, err
	}
	key, err := newIntentKey()
	if err != nil {
		return contract.Account{}, err
	}
	op, _, authority, err := access.submitRoot(cmd.Context(), capabilityAccountsSet, key, false, arguments)
	if err != nil {
		return contract.Account{}, refusedAt(err)
	}
	answered := false
	settled, err := followWrite(cmd, access, op, authority, func(interaction *contract.Interaction) (map[string]any, error) {
		if secretValue == "" || answered {
			return nil, clierror.New("SW_ACCOUNT_SECRET", "swd asked again for the "+spec.title+" secret: "+interaction.Purpose).
				WithHint("Run sw accounts set " + spec.id + " again.")
		}
		answered = true
		return map[string]any{"code": secretValue}, nil
	})
	if err != nil {
		return contract.Account{}, err
	}
	var row contract.Account
	return row, settledResult(settled, &row)
}

func readAccountValues(cmd *cobra.Command, spec accountSpec, fields []string, fromStdin bool) (map[string]string, error) {
	known := map[string]accountFieldSpec{}
	for _, field := range spec.fields {
		known[field.name] = field
	}
	vals := map[string]string{}
	for _, pair := range fields {
		name, value, ok := strings.Cut(pair, "=")
		if !ok || strings.TrimSpace(name) == "" {
			return nil, fmt.Errorf("--field %q: use name=value", pair)
		}
		if field, exists := known[name]; exists && field.secret {
			return nil, fmt.Errorf("%s is secret; give it at the prompt or on stdin, never in arguments", name)
		}
		vals[name] = value
	}
	if fromStdin {
		var body struct {
			Values map[string]string `json:"values"`
		}
		decoder := json.NewDecoder(io.LimitReader(cmd.InOrStdin(), 64<<10))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&body); err != nil {
			return nil, fmt.Errorf(`--values-stdin needs {"values": {"name": "value"}}: %w`, err)
		}
		for name, value := range body.Values {
			if len(known) > 0 {
				if _, exists := known[name]; !exists {
					return nil, fmt.Errorf("%s has no field %q", spec.title, name)
				}
			}
			if value = strings.TrimSpace(value); value != "" {
				vals[name] = value
			}
		}
		return vals, nil
	}
	if len(vals) > 0 {
		return vals, nil
	}
	for _, field := range spec.fields {
		prompt := field.label + ": "
		if field.defVal != "" && !field.secret {
			prompt = fmt.Sprintf("%s [%s]: ", field.label, field.defVal)
		}
		value, err := readTTY(cmd, prompt, field.secret)
		if err != nil {
			return nil, err
		}
		if value != "" {
			vals[field.name] = value
		}
	}
	return vals, nil
}

func reportAccount(cmd *cobra.Command, options *globalOptions, account contract.Account) error {
	if structured(options.format) {
		return encodeOutput(cmd.OutOrStdout(), options.format, account)
	}
	if err := accountRows(cmd.OutOrStdout(), []contract.Account{account}); err != nil {
		return err
	}
	if account.State != contract.AccountStateOk {
		message := string(account.State)
		if account.Problem != nil {
			message = account.Problem.Message
		}
		return clierror.New("SW_ACCOUNT_"+strings.ToUpper(string(account.State)), account.Title+": "+message)
	}
	return nil
}

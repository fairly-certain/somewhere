// Package problems describes errors for apps: a plain sentence, the core's code kept
// apart, the hint, and buttons for the commands an error suggests. The terminal keeps
// clierror's own rendering; apps get the parts.
package problems

import (
	"errors"
	"regexp"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

// codePrefix matches a core code at the start of a message or after a wrapping prefix.
var codePrefix = regexp.MustCompile(`\bSW_[A-Z0-9_]+: `)

// Detail describes err. Joined errors become one detail whose message joins theirs.
func Detail(err error) contract.ErrorDetail {
	parts := Details(err)
	if len(parts) == 1 {
		return parts[0]
	}
	out := contract.ErrorDetail{Code: contract.ErrorCodeFailed}
	var messages, hints []string
	var actions []contract.ErrorAction
	for _, part := range parts {
		messages = append(messages, part.Message)
		if part.Hint != nil {
			hints = append(hints, *part.Hint)
		}
		if part.Actions != nil {
			actions = append(actions, *part.Actions...)
		}
	}
	out.Message = strings.Join(messages, " ")
	if len(hints) > 0 {
		hint := strings.Join(hints, " ")
		out.Hint = &hint
	}
	if len(actions) > 0 {
		out.Actions = &actions
	}
	return out
}

// Details describes each error that errors.Join combined, or err alone.
func Details(err error) []contract.ErrorDetail {
	if err == nil {
		return nil
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		var out []contract.ErrorDetail
		for _, part := range joined.Unwrap() {
			out = append(out, Details(part)...)
		}
		return out
	}
	return []contract.ErrorDetail{describe(err)}
}

func describe(err error) contract.ErrorDetail {
	out := contract.ErrorDetail{Code: contract.ErrorCodeFailed, Message: Message(err)}
	var cli *clierror.Error
	if !errors.As(err, &cli) {
		return out
	}
	if cli.Code != "" {
		out.Reason = &cli.Code
	}
	if cli.Hint != "" {
		hint := sentence(cli.Hint)
		out.Hint = &hint
	}
	var actions []contract.ErrorAction
	for _, suggestion := range cli.Suggestions {
		actions = append(actions, action(suggestion))
	}
	if len(actions) > 0 {
		out.Actions = &actions
	}
	return out
}

// Message is err as one sentence: without core codes, the hint or suggestions.
func Message(err error) string {
	text := err.Error()
	for _, marker := range []string{"\n\nHint:", "\n\nTry:"} {
		if i := strings.Index(text, marker); i >= 0 {
			text = text[:i]
		}
	}
	return sentence(codePrefix.ReplaceAllString(text, ""))
}

// logins are the commands that log in to an account, by the account they log in to.
var logins = map[string]string{
	"sw aws login":    "aws",
	"sw vpn login":    "gcloud",
	"forge aws login": "aws",
	"forge vpn login": "gcloud",
}

// AccountTitles names the accounts that account commands set up or log in to. The
// accounts package fills it from its providers, so a new provider needs no change here.
var AccountTitles = map[string]string{}

// action turns a suggested command into a button: an account command, or a command that
// logs in to an account, opens that account's settings or login; anything else is copied,
// the fallback, since no app runs a command for the person.
func action(suggestion string) contract.ErrorAction {
	fields := strings.Fields(suggestion)
	if len(fields) == 4 && (fields[0] == "sw" || fields[0] == "forge") && fields[1] == "accounts" {
		if title, known := AccountTitles[fields[3]]; known {
			account, args := fields[3], fields[1:]
			switch fields[2] {
			case "set":
				return contract.ErrorAction{Kind: contract.ErrorActionKindSettings, Title: "Set up " + title, Account: &account, Args: &args}
			case "login":
				return contract.ErrorAction{Kind: contract.ErrorActionKindLogin, Title: "Log in to " + title, Account: &account, Args: &args}
			}
		}
	}
	if account, ok := logins[strings.Join(fields, " ")]; ok {
		if title, known := AccountTitles[account]; known {
			return contract.ErrorAction{Kind: contract.ErrorActionKindLogin, Title: "Log in to " + title, Account: &account}
		}
	}
	args := []string{suggestion}
	return contract.ErrorAction{Kind: contract.ErrorActionKindCopy, Title: "Copy " + suggestion, Args: &args}
}

// sentence capitalises text and ends it with a full stop.
func sentence(text string) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return text
	}
	text = strings.ToUpper(text[:1]) + text[1:]
	if !strings.HasSuffix(text, ".") && !strings.HasSuffix(text, "?") {
		text += "."
	}
	return text
}

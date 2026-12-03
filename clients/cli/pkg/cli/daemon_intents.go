package cli

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

// Root Intents as the client-runtime contract keeps them (core-and-federation.md,
// "Clients"; kernel.md, "Intent"). Before the CLI sends a root Intent it writes it, with
// the accepting authority from the daemon View, the capability, the schema digest, the
// payload digest and the arguments, to intents/<key>.json under its state directory.
// The daemon's answer removes the file, whether it accepted the Intent or refused it,
// since either way the CLI then knows what happened. A file left behind is an Intent
// whose answer was lost, because the CLI or the daemon stopped mid-request; the next
// command that opens the daemon reconciles it by key at the recorded authority only. A
// key the daemon holds names its Operation, and one it does not was never accepted; both
// are reported and the file removed, and neither is sent again. Another daemon answering
// is reconciliation_required: reported, the file kept, nothing sent.
//
// The readings picked where the plan is open:
//
//   - A key is cli-<ULID>, or --key, which a person repeats to retry: a command with an
//     explicit key first asks the daemon for the Operation that key names and follows it,
//     so a retry after the first command was killed never submits again, even when the
//     machine's resource Generation moved because the first command's wake ran.
//   - The input schema digest is negotiated before anything is sent: the CLI reads the
//     capability's schema_in from the daemon's registry View, fetches that schema
//     document, checks its digest and that it declares every argument the CLI sends and
//     that the arguments hold every member it requires, and sends the Intent with it. A
//     capability the registry does not list is unknown-capability, and nothing is sent.
//   - A request that does not reach the daemon, or whose answer is lost, is retried by
//     key at the same authority for daemonRetryWait: the key is looked up, and the Intent
//     is sent again only when the daemon answers that it does not hold it.

// daemonAccess is how a command reaches forged: the socket, the directory the root
// Intents are persisted in, and where reconciliation reports go.
type daemonAccess struct {
	intents     string
	report      io.Writer
	client      daemonClient
	contextName string
}

func newDaemonAccess(socket, intents string, report io.Writer) daemonAccess {
	return daemonAccess{intents: intents, report: report, client: newDaemonClient(socket)}
}

// withWriteIntent returns a copy whose client preserves write-safe daemon-unavailable
// hints across all pre-flight GETs and follow calls performed by a write command.
func (d daemonAccess) withWriteIntent() daemonAccess {
	d.client = d.client.withWriteIntent()
	return d
}

// defaultIntentDir is intents/ beside the daemon's store and socket.
func defaultIntentDir() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "somewhere", "intents")
}

// pendingIntent is a root Intent as the CLI persists it before sending.
type pendingIntent struct {
	Intent  contract.Intent `json:"intent"`
	Written time.Time       `json:"written_at"`
}

// intentKeyPattern is what --key accepts: a filename and an Intent key at once.
var intentKeyPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// newIntentKey is cli-<ULID>.
func newIntentKey() (string, error) {
	id, err := kernel.NewIDs(time.Now, rand.Reader).New("cli")
	if err != nil {
		return "", err
	}
	return "cli-" + strings.TrimPrefix(id, "cli_"), nil
}

func (d daemonAccess) intentPath(key string) string { return filepath.Join(d.intents, key+".json") }

func (d daemonAccess) persist(in contract.Intent) error {
	data, err := json.MarshalIndent(pendingIntent{Intent: in, Written: time.Now().UTC()}, "", "  ")
	if err != nil {
		return err
	}
	if err := atomicfile.Write(d.intentPath(in.Key), append(data, '\n'), 0o600, 0o700); err != nil {
		return clierror.New("SW_INTENT_PERSIST_FAILED", "cannot record the Intent before sending it").WithCause(err)
	}
	return nil
}

func (d daemonAccess) forget(key string) {
	_ = os.Remove(d.intentPath(key))
}

// pending is every persisted root Intent, oldest first.
func (d daemonAccess) pending() ([]pendingIntent, error) {
	names, err := filepath.Glob(filepath.Join(d.intents, "*.json"))
	if err != nil {
		return nil, err
	}
	var out []pendingIntent
	for _, name := range names {
		data, err := os.ReadFile(name) // #nosec G304 -- the CLI's own state directory.
		if err != nil {
			return nil, err
		}
		var p pendingIntent
		if err := json.Unmarshal(data, &p); err != nil || p.Intent.Key == "" {
			_, _ = fmt.Fprintf(d.report, "sw: %s is not a persisted Intent; left as it is\n", name)
			continue
		}
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b pendingIntent) int { return a.Written.Compare(b.Written) })
	return out, nil
}

// reconcile settles every persisted root Intent whose answer was lost, by key at its
// recorded authority, and reports each. It sends nothing.
func (d daemonAccess) reconcile(ctx context.Context) error {
	pending, err := d.pending()
	if err != nil || len(pending) == 0 {
		return err
	}
	d = d.withWriteIntent()
	now, err := d.client.freshAuthority(ctx)
	if err != nil {
		return err
	}
	for _, p := range pending {
		in := p.Intent
		if in.Authority != now {
			_, _ = fmt.Fprintf(d.report, "sw: reconciliation_required: the Intent %s belongs to %s, and %s answers on the socket now; it was not sent, and %s is kept\n",
				in.Key, in.Authority, now, d.intentPath(in.Key))
			continue
		}
		op, found, err := d.client.lookup(ctx, in.Key)
		if err != nil {
			return err
		}
		if found {
			_, _ = fmt.Fprintf(d.report, "sw: the Intent %s (%s) whose answer was lost names %s, %s\n", in.Key, in.Capability, op.ID, op.State)
		} else {
			_, _ = fmt.Fprintf(d.report, "sw: the Intent %s (%s) was never accepted by %s; it was not sent again\n", in.Key, in.Capability, now)
		}
		d.forget(in.Key)
	}
	return nil
}

// errIntentKeyUsed reports an explicit key that already names another Intent.
func errIntentKeyUsed(key string, op contract.Operation) error {
	return clierror.New("SW_INTENT_KEY_USED", fmt.Sprintf("the key %s already names %s, a %s Intent for other arguments", key, op.ID, op.Capability)).
		WithOperation(op.ID).
		WithHint("Choose another --key, or leave it out for a fresh one.")
}

// intentArgumentsMatch reports whether an existing Operation's arguments match incoming
// arguments by canonical JSON digest. The auto-populated optimistic-concurrency
// `resource_generation` precondition is ignored ONLY when both maps carry it, so a
// --key retry of `fleet wake` after the machine's Generation moved still follows the
// original Operation, while any differing user argument (port, share_id, machine, etc.)
// is rejected as SW_INTENT_KEY_USED.
func intentArgumentsMatch(existing *map[string]any, incoming map[string]any) bool {
	if existing == nil {
		return false
	}
	a := make(map[string]any, len(*existing))
	for k, v := range *existing {
		a[k] = v
	}
	b := make(map[string]any, len(incoming))
	for k, v := range incoming {
		b[k] = v
	}
	_, hasGenA := a["resource_generation"]
	_, hasGenB := b["resource_generation"]
	if hasGenA && hasGenB {
		delete(a, "resource_generation")
		delete(b, "resource_generation")
	}
	da, errA := kernel.DigestOf(a)
	db, errB := kernel.DigestOf(b)
	return errA == nil && errB == nil && da == db
}

// submitRoot sends a root Intent for capability with arguments under key, persisting it
// first, and returns the Operation it names, whether it was accepted now, and the
// authority that holds it. With explicit, a key the daemon already holds for the same
// capability and canonical arguments names that Operation without sending anything.
func (d daemonAccess) submitRoot(ctx context.Context, capability, key string, explicit bool, arguments map[string]any) (contract.Operation, bool, string, error) {
	d = d.withWriteIntent()
	authority, err := d.client.authority(ctx)
	if err != nil {
		return contract.Operation{}, false, "", err
	}
	if explicit {
		op, found, err := d.client.lookup(ctx, key)
		if err != nil {
			return contract.Operation{}, false, "", err
		}
		if found {
			if op.Capability != capability || !intentArgumentsMatch(op.Arguments, arguments) {
				return contract.Operation{}, false, "", errIntentKeyUsed(key, op)
			}
			return op, false, authority, nil
		}
	}
	raw, err := json.Marshal(arguments)
	if err != nil {
		return contract.Operation{}, false, "", err
	}
	payload, err := kernel.DigestOf(json.RawMessage(raw))
	if err != nil {
		return contract.Operation{}, false, "", err
	}
	schema, err := d.negotiate(ctx, capability, arguments)
	if err != nil {
		return contract.Operation{}, false, "", err
	}
	in := contract.Intent{
		ContractVersion: contract.ContractVersionV9, Key: key, Capability: capability, Authority: authority,
		Schema: schema, Arguments: arguments, PayloadDigest: string(payload),
	}
	if err := d.persist(in); err != nil {
		return contract.Operation{}, false, "", err
	}
	op, accepted, err := d.send(ctx, in)
	if err == nil || !d.client.retryable(err) {
		// The daemon answered: the file has done its work.
		d.forget(key)
	}
	return op, accepted, authority, err
}

// send sends the persisted Intent, and retries a request that did not reach the daemon by
// key at the same authority.
func (d daemonAccess) send(ctx context.Context, in contract.Intent) (contract.Operation, bool, error) {
	lost := time.Time{}
	for {
		op, accepted, err := d.client.submit(ctx, in)
		var refused *daemonRefusal
		switch {
		case err == nil:
			return op, accepted, nil
		case errors.As(err, &refused):
			return contract.Operation{}, false, refused.asCLIError()
		case !d.client.retryable(err):
			return contract.Operation{}, false, err
		}
		if lost.IsZero() {
			lost = time.Now()
		}
		if time.Since(lost) > d.client.retry {
			return contract.Operation{}, false, err
		}
		select {
		case <-ctx.Done():
			return contract.Operation{}, false, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
		now, err := d.client.freshAuthority(ctx)
		if err != nil {
			continue
		}
		if now != in.Authority {
			return contract.Operation{}, false, errReconciliationRequired("the Intent "+in.Key, in.Authority, now)
		}
		op, found, err := d.client.lookup(ctx, in.Key)
		if err == nil && found {
			return op, false, nil
		}
	}
}

// negotiate is the input schema digest the daemon's registry View names for capability,
// once its schema document is checked against the arguments.
func (d daemonAccess) negotiate(ctx context.Context, capability string, arguments map[string]any) (string, error) {
	digest, err := d.client.schemaIn(ctx, capability)
	if err != nil {
		return "", refusedAt(err)
	}
	document, err := d.client.schema(ctx, digest)
	if err != nil {
		return "", refusedAt(err)
	}
	if err := checkSchema(document, digest, arguments); err != nil {
		return "", clierror.New("SW_SCHEMA_MISMATCH", capability+": "+err.Error()).
			WithHint("This sw and the running swd disagree about the capability; install matching builds with `sw daemon install`.")
	}
	return digest, nil
}

// checkSchema checks a schema document against its digest and the arguments: every
// argument is a declared property and every required member is present.
func checkSchema(document contract.SchemaDocument, digest string, arguments map[string]any) error {
	sum, err := kernel.DigestOf(document.Schema)
	if err != nil {
		return err
	}
	if document.Digest != digest || string(sum) != digest {
		return fmt.Errorf("the schema document served for %s is not that document", digest)
	}
	properties, _ := document.Schema["properties"].(map[string]any)
	for name := range arguments {
		if _, ok := properties[name]; !ok {
			return fmt.Errorf("the input schema declares no %s", name)
		}
	}
	required, _ := document.Schema["required"].([]any)
	for _, member := range required {
		name, _ := member.(string)
		if _, ok := arguments[name]; !ok {
			return fmt.Errorf("the input schema requires %s", name)
		}
	}
	return nil
}

// refusedAt converts a daemon refusal to forge's error, leaving any other error as it is.
func refusedAt(err error) error {
	var refused *daemonRefusal
	var typed *clierror.Error
	if errors.As(err, &refused) && !errors.As(err, &typed) {
		return refused.asCLIError()
	}
	return err
}

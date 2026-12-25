package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

// machineURLPoll is the pause between two tries of --wait. Tests shorten it.
var machineURLPoll = time.Second

const machineURLProbeTimeout = 5 * time.Second

type machineURLLookup struct {
	access                daemonAccess
	name, host, localHost string
	port                  int
	open, token           bool
}

// resolve looks the address up once.
func (l machineURLLookup) resolve(ctx context.Context) (machineURLResult, string, viewMachine, error) {
	view, err := l.access.machines(ctx)
	if err != nil {
		return machineURLResult{}, "", viewMachine{}, err
	}
	row, err := view.resolve(l.name, l.host, l.localHost)
	if err != nil {
		return machineURLResult{}, "", row, err
	}
	result, launchURL, usedServer, err := resolveServerPreviewURL(ctx, l.access.client, row, l.port, l.token)
	if err == nil && !usedServer {
		result, launchURL, err = resolveMachineURL(ctx, row, l.port, l.open, l.token)
	}
	return result, launchURL, row, err
}

// waitFor looks the address up until it exists and, when answers is set, until something
// answers there. It gives up after limit and says what was still missing.
func (l machineURLLookup) waitFor(ctx context.Context, limit time.Duration, answers bool) (machineURLResult, string, error) {
	waitCtx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	var missing error
	for {
		result, launchURL, row, err := l.resolve(waitCtx)
		switch {
		case err != nil:
			if !addressMayAppear(err) {
				return machineURLResult{}, "", err
			}
		case remoteWithoutAddress(row, result):
			err = clierror.New("SW_MACHINE_URL_UNAVAILABLE", fmt.Sprintf("machine %q has no address yet", l.name))
		case answers:
			err = l.probe(waitCtx, row, result, launchURL)
		}
		if err == nil {
			return result, launchURL, nil
		}
		// A try the limit cut short says less than the one before it.
		if missing == nil || waitCtx.Err() == nil {
			missing = err
		}
		if sleepContext(waitCtx, machineURLPoll) != nil {
			break
		}
	}
	if ctx.Err() != nil {
		return machineURLResult{}, "", clierror.New("SW_OPERATION_CANCELLED", "stopped waiting for the machine's address").WithExitCode(exitOperationCancelled)
	}
	return machineURLResult{}, "", clierror.New("SW_MACHINE_URL_WAIT_TIMEOUT", fmt.Sprintf("%s was not reachable within %s: %s", l.name, limit, oneLineError(missing))).
		WithHint(fmt.Sprintf("Check it with `sw machine inspect %s`. A service must listen on 0.0.0.0:%d inside the machine, not 127.0.0.1.", l.name, l.port))
}

// addressMayAppear reports whether a failed lookup can pass by itself: anything but a
// request that names the wrong thing or lacks a credential.
func addressMayAppear(err error) bool {
	switch cliErrorCode(err) {
	case "SW_MACHINE_AMBIGUOUS", "SW_FLEET_HOST_INVALID", "SW_FLEET_HOST_UNKNOWN", "SW_PROVIDER_CREDENTIALS_MISSING", "SW_MACHINE_INSTANCE_UNKNOWN", "SW_MACHINE_NAME_INVALID":
		return false
	default:
		return true
	}
}

// remoteWithoutAddress reports whether the lookup fell back to this host's *.sw.localhost
// name for a machine that runs elsewhere, as it does before the provider lists an address.
func remoteWithoutAddress(row viewMachine, result machineURLResult) bool {
	parsed, err := url.Parse(result.URL)
	return err == nil && strings.HasSuffix(parsed.Hostname(), ".sw.localhost") &&
		strings.TrimSpace(cmpOr(row.Address, row.Fleet.Address)) == "" && !isLocalComputeProvider(row.Fleet.Provider)
}

// guestPortAnswersScript exits 0 when something accepts a connection on port $1 of the guest. A
// database or an SSH server counts too, so an HTTP answer is not needed: curl reports the time
// it took to connect whatever came after, and a guest without curl opens the port another way.
const guestPortAnswersScript = `if command -v curl >/dev/null 2>&1; then ` +
	`set -- "$1" $(curl -s -o /dev/null -w '%{http_code} %{time_connect}' --max-time 3 "http://127.0.0.1:$1/"); ` +
	`case "${2:-000}" in 000) ;; *) exit 0 ;; esac; ` +
	`case "${3:-0}" in *[1-9]*) exit 0 ;; esac; exit 1; ` +
	`elif command -v bash >/dev/null 2>&1; then exec bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$1"' sw-url-wait "$1" 2>/dev/null; ` +
	`elif command -v python3 >/dev/null 2>&1; then exec python3 -c 'import socket,sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), 3)' "$1" 2>/dev/null; ` +
	`else exec nc -z -w 3 127.0.0.1 "$1"; fi`

// probe returns nil once something answers at the address.
func (l machineURLLookup) probe(ctx context.Context, row viewMachine, result machineURLResult, launchURL string) error {
	silent := func(why string) error {
		return clierror.New("SW_MACHINE_URL_NO_ANSWER", fmt.Sprintf("nothing answers on port %d (%s)", l.port, why))
	}
	if result.requiresForward {
		res, err := runDaemonExec(ctx, l.access, daemonExecRequest{
			Machine: execTargetForRow(row), Argv: []string{"sh", "-c", guestPortAnswersScript, "sw-url-wait", strconv.Itoa(l.port)}, TimeoutSeconds: 15, LocalHost: l.localHost,
		})
		if err != nil {
			return err
		}
		if res.Status != 0 {
			return silent("asked from inside the machine")
		}
		return nil
	}
	probeCtx, cancel := context.WithTimeout(ctx, machineURLProbeTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(probeCtx, http.MethodGet, cmpOr(launchURL, result.URL), nil)
	if err != nil {
		return silent("the address is not a URL")
	}
	// Boat answers a tokenised address with a cookie and a redirect to the same host before it
	// asks the machine at all, so the first answer proves nothing.
	jar, err := cookiejar.New(nil)
	if err != nil {
		return err
	}
	client := &http.Client{Jar: jar, Transport: machineURLProbeTransport, CheckRedirect: followOnSameHost}
	response, err := client.Do(request)
	if err != nil {
		// The address can hold a token, and *url.Error prints it.
		var failed *url.Error
		if errors.As(err, &failed) {
			err = failed.Err
		}
		if strings.Contains(err.Error(), "malformed HTTP") {
			return nil // A service that speaks something other than HTTP did answer.
		}
		return silent(err.Error())
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.CopyN(io.Discard, response.Body, 512)
	switch response.StatusCode {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return silent(fmt.Sprintf("HTTP %d", response.StatusCode))
	default:
		return nil
	}
}

// followOnSameHost stops at a redirect to another host: the machine sent it, so it answered.
func followOnSameHost(next *http.Request, via []*http.Request) error {
	if len(via) >= 10 || next.URL.Host != via[0].URL.Host {
		return http.ErrUseLastResponse
	}
	return nil
}

var machineURLProbeTransport = &http.Transport{
	DisableKeepAlives: true,
	DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		// Not every resolver knows that *.localhost is this host.
		if host, port, err := net.SplitHostPort(address); err == nil && strings.HasSuffix(host, ".localhost") {
			address = net.JoinHostPort("127.0.0.1", port)
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	},
}

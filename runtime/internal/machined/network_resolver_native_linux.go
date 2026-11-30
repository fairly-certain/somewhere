package machined

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/godbus/dbus/v5"
)

type nativeResolver struct{ runner runner.Runner }

func nativeNetworkResolver() networkResolverHost { return nativeResolver{runner: runner.ExecRunner{}} }
func (n nativeResolver) Ensure(ctx context.Context, plan NetworkResolverPlan, topology NetworkTopology, leases []NetworkLease) (NetworkResolverObservation, error) {
	return n.observe(ctx, plan, topology, leases, true)
}
func (n nativeResolver) Inspect(ctx context.Context, plan NetworkResolverPlan, topology NetworkTopology, leases []NetworkLease) (NetworkResolverObservation, error) {
	return n.observe(ctx, plan, topology, leases, false)
}
func (n nativeResolver) observe(ctx context.Context, plan NetworkResolverPlan, topology NetworkTopology, leases []NetworkLease, apply bool) (NetworkResolverObservation, error) {
	expected, err := resolverPlan(topology, NetworkServicePlan{NetworkID: plan.NetworkID, HostBootID: plan.HostBootID, Generation: plan.DNSGeneration})
	if err != nil || expected != plan {
		return NetworkResolverObservation{}, ErrNetworkConflict
	}
	guard := func(ctx context.Context) error {
		return nativeNetwork(n).InspectBridge(ctx, topology, leases)
	}
	if err := guard(ctx); err != nil {
		return NetworkResolverObservation{}, err
	}
	// Never follow an environment-selected session, remote bus or user socket.
	conn, err := dbus.Connect("unix:path=/run/dbus/system_bus_socket", dbus.WithContext(ctx), dbus.WithAuth(dbus.AuthExternal(strconv.Itoa(os.Geteuid()))))
	if err != nil {
		return NetworkResolverObservation{}, err
	}
	defer func() { _ = conn.Close() }()
	account, err := n.runner.Run(ctx, runner.Command{Name: "/usr/bin/getent", Args: []string{"passwd", "systemd-resolve"}, Env: map[string]string{"LC_ALL": "C"}})
	if err != nil {
		return NetworkResolverObservation{}, errors.New("the host systemd-resolve service account is unavailable") //nolint:gocritic // debt(cause): drops the getent systemd-resolve error
	}
	fields := strings.Split(strings.TrimSpace(string(account.Stdout)), ":")
	if len(fields) != 7 || fields[0] != "systemd-resolve" {
		return NetworkResolverObservation{}, errors.New("invalid host resolver service account")
	}
	uid, err := strconv.ParseUint(fields[2], 10, 32)
	if err != nil || uid == 0 {
		return NetworkResolverObservation{}, errors.New("invalid host resolver service UID")
	}
	session, err := bindResolved(ctx, conn, uid)
	if err != nil {
		return NetworkResolverObservation{}, err
	}
	var state resolvedState
	if apply {
		state, err = session.configure(ctx, plan, guard)
	} else {
		state, err = session.read(ctx, plan)
	}
	if err != nil {
		return NetworkResolverObservation{}, err
	}
	if !resolvedReady(state, plan) {
		return NetworkResolverObservation{}, errors.New("owned host DNS route is unavailable")
	}
	probe, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if !networkServiceGeneration(probe, "127.0.0.53:53", plan.DNSGeneration) {
		return NetworkResolverObservation{}, errors.New("host resolver stub did not return the expected Forge DNS generation")
	}
	if err := guard(ctx); err != nil {
		return NetworkResolverObservation{}, err
	}
	if err := session.currentOwner(ctx); err != nil {
		return NetworkResolverObservation{}, err
	}
	return NetworkResolverObservation{ServiceOwner: session.owner, ResolverMode: state.Mode, DNSGeneration: plan.DNSGeneration}, nil
}

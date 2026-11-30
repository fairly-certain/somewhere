package runtimecli

import (
	"fmt"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeNetwork(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "network", Short: "Inspect or prepare Forge bridge topology and address reservations", Args: cobra.NoArgs}
	command.PersistentFlags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	status := &cobra.Command{Use: "status", Short: "Read retained topology and leases without changing links", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		result, err := client.NetworkInventory(cmd.Context())
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, result)
		}
		if result.Topology == nil {
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "Forge network topology is not configured.")
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Bridge %s: %s, subnet %s, MTU %d, error %s\n", result.Topology.Bridge, result.Topology.Stage, result.Topology.Spec.Subnet, result.Topology.Spec.MTU, result.Topology.ErrorCode)
		if err != nil {
			return err
		}
		if result.Service != nil {
			if _, err = fmt.Fprintf(cmd.OutOrStdout(), "DHCP/DNS: %s, desired %s, observed %s, error %s\n", result.Service.Stage, result.Service.ConfigSHA256, result.Service.Observation.ConfigSHA256, result.Service.ErrorCode); err != nil {
				return err
			}
		}
		if result.Firewall != nil {
			if _, err = fmt.Fprintf(cmd.OutOrStdout(), "Firewall: %s, desired %s, observed %s, error %s\n", result.Firewall.Stage, result.Firewall.DesiredSHA256, result.Firewall.ObservedSHA256, result.Firewall.ErrorCode); err != nil {
				return err
			}
		}
		if result.Resolver != nil {
			if _, err = fmt.Fprintf(cmd.OutOrStdout(), "Host DNS: %s, %s on %s, error %s\n", result.Resolver.Stage, result.Resolver.Plan.Domain, result.Resolver.Plan.Bridge, result.Resolver.ErrorCode); err != nil {
				return err
			}
		}
		for _, lease := range result.Leases {
			if _, err = fmt.Fprintf(cmd.OutOrStdout(), "%s: %s, TAP %s, %s, error %s\n", lease.Name, lease.Address, lease.Tap, lease.Stage, lease.ErrorCode); err != nil {
				return err
			}
		}
		return nil
	}}
	var spec machined.NetworkRequest
	var apply bool
	initialise := &cobra.Command{Use: "init", Short: "Review or prepare an owned bridge; forwarding and guest wiring remain pending", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		if apply {
			result, err := client.InitialiseNetwork(cmd.Context(), spec)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, result)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Prepared %s, gateway %s, MTU %d. Use network services for DHCP/DNS. Forwarding and guest wiring remain pending.\n", result.Bridge, result.Gateway, result.Spec.MTU)
			return err
		}
		result, err := client.NetworkPlan(cmd.Context(), spec)
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, result)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Bridge: %s\nSubnet: %s\nGateway: %s\nMTU: %d\nAdd --apply to prepare the bridge topology.\n", result.Bridge, result.Spec.Subnet, result.Gateway, result.Spec.MTU)
		return err
	}}
	initialise.Flags().StringVar(&spec.Subnet, "subnet", "", "Private IPv4 /24 (default: choose a non-conflicting preferred range)")
	initialise.Flags().Uint32Var(&spec.MTU, "mtu", 0, "Link MTU (default: at most 1400 and the observed uplink limit)")
	initialise.Flags().BoolVar(&apply, "apply", false, "Prepare the owned bridge through the host service")
	command.AddCommand(status, initialise, newRuntimeNetworkServices(options, &socket), newRuntimeNetworkFirewall(options, &socket), newRuntimeNetworkResolver(options, &socket), newRuntimeGateway(options, &socket))
	return command
}
func newRuntimePrepareNetwork(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "prepare-network ID", Short: "Reserve an address and prepare an owned TAP for a defined machine", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		result, err := client.PrepareNetworkLease(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, result)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Reserved %s for %s, TAP %s. Guest connectivity remains pending.\n", result.Address, result.Name, result.Tap)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	return command
}

func newRuntimeNetworkServices(options *globalOptions, socket *string) *cobra.Command {
	var apply bool
	command := &cobra.Command{Use: "services", Short: "Review or prepare the shared bridge DHCP and DNS service", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		client := machined.NewClient(*socket)
		defer client.Close()
		if apply {
			result, err := client.EnsureNetworkService(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, result)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "DHCP/DNS acknowledged configuration %s. Forwarding and guest wiring remain pending.\n", result.ConfigSHA256)
			return err
		}
		result, err := client.NetworkServicePlan(cmd.Context())
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, result)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Unit: %s\nConfiguration SHA-256: %s\nListen address: %s\nUpstream: host systemd-resolved\nAdd --apply to prepare the shared service.\n", result.UnitName, result.ConfigSHA256, result.Gateway)
		return err
	}}
	command.Flags().BoolVar(&apply, "apply", false, "Prepare the derived service and check its configuration acknowledgement")
	return command
}

func newRuntimeNetworkFirewall(options *globalOptions, socket *string) *cobra.Command {
	var apply bool
	command := &cobra.Command{Use: "firewall", Short: "Review or prepare Forge-owned NAT and source guards", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		client := machined.NewClient(*socket)
		defer client.Close()
		if apply {
			result, err := client.EnsureNetworkFirewall(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, result)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Firewall readback matches policy %s. Native packet qualification and guest wiring remain pending.\n", result.ObservedSHA256)
			return err
		}
		result, err := client.NetworkFirewallPlan(cmd.Context())
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, result)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Policy SHA-256: %s\nOwned IPv4 chain: %s\nRequires existing host IPv4 forwarding.\nAdd --apply to prepare the scoped firewall policy.\n", result.PolicySHA256, result.IPTablesChain)
		return err
	}}
	command.Flags().BoolVar(&apply, "apply", false, "Prepare the owned policy and verify kernel readback")
	return command
}

func newRuntimeNetworkResolver(options *globalOptions, socket *string) *cobra.Command {
	var apply bool
	command := &cobra.Command{Use: "resolver", Short: "Review or prepare host DNS routing for forge.test on the owned bridge", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		client := machined.NewClient(*socket)
		defer client.Close()
		if apply {
			result, err := client.EnsureNetworkResolver(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, result)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Host DNS routes %s through %s. Stub acknowledged generation %s.\n", result.Plan.Domain, result.Plan.Bridge, result.Observation.DNSGeneration)
			return err
		}
		result, err := client.NetworkResolverPlan(cmd.Context())
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, result)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Routing-only domain: %s\nOwned bridge: %s (index %d)\nDNS server: %s\nDefault DNS routing: disabled on this bridge\nAdd --apply to prepare and check the route.\n", result.Domain, result.Bridge, result.BridgeIndex, result.Gateway)
		return err
	}}
	command.Flags().BoolVar(&apply, "apply", false, "Configure only the checked bridge's DNS route and verify host resolution")
	return command
}

package onboarding

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

// FirecrackerSettings selects artifacts explicitly. Empty digests never select
// the first available artifact. No private credential contents belong here.
type FirecrackerSettings struct {
	ImportedBaseGenerations              []string
	Socket, HostAddress                  string
	ImageSHA256, KernelSHA256, VMMSHA256 string
}

func checkFirecracker(ctx context.Context, r runner.Runner, settings Settings) (Plan, error) {
	plan := newPlan(backend.Firecracker)
	plan.Step("prerequisites").Detail = "Host package readiness has not been checked."
	if settings.Prerequisites != nil {
		plan.Step("prerequisites").Ready, plan.Step("prerequisites").Detail = settings.Prerequisites(ctx)
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	membership, err := machined.ReadAdminMembership(ctx, r)
	if err != nil {
		return plan, err
	}
	account, err := r.Run(ctx, runner.Command{Name: "id", Args: []string{"-un"}})
	if err != nil {
		return plan, err
	}
	member := contains(membership.Members, strings.TrimSpace(string(account.Stdout)))
	if !membership.Active() {
		plan.FreshLogin = member
		plan.Step("bootstrap").Detail = "Install the service and configure sw-admin, then start a fresh login. A configured membership absent from this process must not be bypassed. " + membership.Detail()
		return plan, nil
	}
	client := machined.NewClient(settings.Runtime.Socket)
	defer client.Close()
	status, err := client.Status(ctx)
	if err != nil {
		plan.Step("bootstrap").Detail = err.Error()
		return plan, nil
	}
	missing := status.MissingApplicationCapabilities()
	if status.Protocol != machined.ProtocolVersion || len(missing) > 0 {
		plan.Step("bootstrap").Detail = fmt.Sprintf("Runtime protocol %d, schema %d. Required protocol %d; missing capabilities: %s. Review a qualified service update before applying it.", status.Protocol, status.RegistrySchema, machined.ProtocolVersion, strings.Join(missing, ", "))
		return plan, nil
	}
	plan.Step("bootstrap").Ready = true
	plan.Step("bootstrap").Detail = fmt.Sprintf("Runtime protocol %d, schema %d is reachable with active sw-admin membership. Kernel, native guest and application qualification remain separate checks.", status.Protocol, status.RegistrySchema)
	storage, err := client.StorageStatus(ctx)
	plan.Step("storage").Ready = err == nil && storage.PoolOnline()
	plan.Step("storage").Detail = "Readiness requires a current healthy observation of the separately owned pool. Choose explicit --capacity-gib and --state-quota-gib before applying this step. Pool free space is not a complete conversion peak-storage budget."
	if err != nil {
		plan.Step("storage").Detail = err.Error()
	}
	artifacts, err := client.Artifacts(ctx)
	plan.Step("artifacts").Ready = err == nil && (machined.ArtifactSelection{ImageSHA256: settings.Runtime.ImageSHA256, KernelSHA256: settings.Runtime.KernelSHA256, VMMSHA256: settings.Runtime.VMMSHA256, Architecture: runtime.GOARCH}).Imported(artifacts)
	plan.Step("artifacts").Detail = "Configure all three firecracker.base artifact digests. Import their checked directories using --image-directory, --kernel-directory and --vmm-directory. Imported receipts do not prove a qualified boot."
	if err != nil {
		plan.Step("artifacts").Detail = err.Error()
	}
	network, err := client.NetworkInventory(ctx)
	boot, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	plan.Step("network").Ready = err == nil && network.ConfiguredForBoot(settings.Runtime.HostAddress, strings.TrimSpace(string(boot)))
	plan.Step("network").Detail = "Retained bridge, DHCP/DNS, firewall and resolver records must agree with this boot and configured gateway. Startup independently checks live ownership and health; this checklist does not repair networking."
	if err != nil {
		plan.Step("network").Detail = err.Error()
	}
	head, err := client.ApplicationBase(ctx)
	plan.Step("seed").Ready = err == nil && head.Publication != nil
	plan.Step("seed").Detail = "No published application base. Explicit --refresh-db builds and verifies its own prepared database before publication. Ticket creation inherits that data without implicit QA refresh."
	if err != nil {
		plan.Step("seed").Detail = err.Error()
	} else if head.Publication != nil {
		plan.Step("seed").Detail = "Published application base: " + head.Publication.ID + ". Real application, SQL and recovery qualification remain required."
	}
	if err == nil && head.Publication == nil && len(settings.Runtime.ImportedBaseGenerations) > 0 {
		generations, readErr := client.DiskGenerations(ctx)
		plan.Step("seed").Detail = "Configured imported seed generation is unavailable or incomplete."
		if readErr != nil {
			plan.Step("seed").Detail = readErr.Error()
		} else {
			for _, g := range generations {
				if g.ID == settings.Runtime.ImportedBaseGenerations[0] && g.Stage == "ready" && g.SuspensionID == "" && g.Machine.Spec.Purpose == "" {
					plan.Step("seed").Ready = true
					plan.Step("seed").Detail = "Imported seed generation: " + g.ID + ". Explicitly selected existing data; no public build certificate is claimed."
					break
				}
			}
		}
	}
	inspectUserSetup(ctx, r, settings, &plan)
	if settings.SSHConfig != nil {
		path, block, err := settings.SSHConfig()
		if err == nil {
			data, readErr := os.ReadFile(path)
			plan.Step("ssh").Ready = readErr == nil && block != "" && strings.HasPrefix(string(data), block)
		}
	}
	return plan, nil
}

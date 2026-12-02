package cli

import (
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
)

// The capabilities the CLI submits and the Views it reads, by the names forged registers
// them under (daemon/swd and its family crates). The daemon defines them; these are the
// CLI's spellings, which the gates (cli/internal/gates) exercise against the daemon.

// Capabilities the CLI submits.
const (
	capabilityStart                  = capability.MachineStartV1
	capabilityFactsObserve           = capability.FactsObserveV1
	capabilityDiagnoseNetwork        = capability.DiagnosisNetworkV1
	capabilityAccountsSet            = capability.AccountsSetV1
	capabilityAWSSync                = capability.AwsSyncV1
	capabilityRuleChange             = capability.VpnRuleChangeV1
	capabilityVPNOff                 = capability.VpnOffV1
	capabilityVPNOn                  = capability.VpnOnV1
	capabilityVPNSetup               = capability.VpnSetupV1
	capabilityGatewayUpgrade         = capability.GatewayUpgradeV1
	capabilityEnroll                 = capability.KernelDaemonEnrollV1
	capabilityRevoke                 = capability.KernelDaemonRevokeV1
	capabilityRevert                 = capability.MachineRevertV1
	capabilityFork                   = capability.MachineForkV1
	capabilityCheckpoint             = capability.MachineCheckpointV1
	capabilityRetire                 = capability.MachineCheckpointRetireV1
	capabilityAccessGrant            = capability.AccessGrantV1
	capabilityAccessRevoke           = capability.AccessRevokeV1
	capabilityPoolFill               = capability.PoolFillV1
	capabilityPoolBorrow             = capability.PoolBorrowV1
	capabilityPoolReturn             = capability.PoolReturnV1
	capabilityClaimsAssert           = capability.ClaimsAssertV1
	capabilityClaimsRetract          = capability.ClaimsRetractV1
	capabilityIngressObserve         = capability.IngressObserveV1
	capabilityIngressPin             = capability.IngressPinV1
	capabilityIngressUnpin           = capability.IngressUnpinV1
	capabilityIngressShare           = capability.IngressShareV1
	capabilityIngressForkShare       = capability.IngressForkShareV1
	capabilityIngressRevoke          = capability.IngressRevokeV1
	capabilityIngressGrant           = capability.IngressGrantV1
	capabilityIngressGrantRevoke     = capability.IngressGrantRevokeV1
	capabilityIngressPersonasObserve = capability.IngressPersonasObserveV1
	capabilityIngressPersonaSet      = capability.IngressPersonaSetV1
	capabilityIngressPersonaClear    = capability.IngressPersonaClearV1
)

// Views the CLI reads.
const (
	viewMachines       = "machines"
	viewMachineSummary = "machine-summary"
	viewClaims         = "claims"
	viewWork           = "work"
	viewFacts          = "facts"
	viewDiagnosis      = "diagnosis"
	viewReadiness      = "readiness"
	viewPipelines      = "pipelines"
	viewAccounts       = "accounts"
	viewAWS            = "aws"
	viewRules          = "rules"
	viewVPN            = "vpn"
	viewPeers          = "peers"
	viewAccess         = "access"
	viewPool           = "pool"
	viewEndpoints      = "endpoints"
	viewShares         = "shares"
	viewGrants         = "grants"
)

// The diagnosis profiles and the work VPN's readiness subject, as the daemon names them.
const (
	diagnosisNetwork = "network"

	readinessSubjectVPN = "vpn"
)

// stepSlug is a step's name as a capability segment: lower case, words joined by hyphens.
func stepSlug(name string) string {
	var b strings.Builder
	hyphen := false
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9' && b.Len() > 0:
			if hyphen && b.Len() > 0 {
				b.WriteByte('-')
			}
			b.WriteRune(r)
			hyphen = false
		default:
			hyphen = true
		}
	}
	return b.String()
}

// readinessCapability is the check capability of a readiness step.
func readinessCapability(step string) string { return "readiness.check." + stepSlug(step) + ".v1" }

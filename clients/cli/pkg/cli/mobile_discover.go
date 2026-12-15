package cli

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/spf13/cobra"
)

// resolveMobileContext binds mobile sessions to the current Git worktree when
// inside a Git repository, or falls back to the user's Somewhere state directory
// so `sw mobile` commands also work from outside any repository.
func (m mobileCLI) resolveMobileContext(ctx context.Context) (root, stateFile string, inGit bool, err error) {
	root, gitDir, _, err := resolveGitContext(ctx, m.runner)
	if err == nil {
		return root, filepath.Join(gitDir, mobileStateFile), true, nil
	}
	if cliErrorCode(err) != "SW_DEV_NOT_GIT" {
		return "", "", false, err
	}
	stateDir, err := m.mobileUserStateDir()
	if err != nil {
		return "", "", false, err
	}
	return stateDir, filepath.Join(stateDir, mobileStateFile), false, nil
}

func (m mobileCLI) mobileUserStateDir() (string, error) {
	if explicit := firstNonEmpty(m.daemon.stateDir, os.Getenv("SW_STATE_DIR")); explicit != "" {
		return explicit, nil
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" {
		return filepath.Join(xdg, "somewhere"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "state", "somewhere"), nil
}

func isAndroidSnapshotInstance(instance string) bool {
	lower := strings.ToLower(strings.TrimSpace(instance))
	return strings.HasSuffix(lower, "-android-emu") || strings.Contains(lower, "android-emu")
}

func isKVMProviderRow(row contract.ProviderRow) bool {
	if strings.TrimSpace(row.Instance) == "" || validateMobileProvider(row.Kind) != nil {
		return false
	}
	switch row.Kind {
	case "boat", "gcp":
		return true
	default:
		return row.Tags != nil && slices.Contains(*row.Tags, "kvm")
	}
}

func isEligibleMobileRow(row contract.ProviderRow, allowPayg bool) bool {
	return isKVMProviderRow(row) && checkMobileCapacity(row, allowPayg) == nil
}

func mobileProviderRank(row contract.ProviderRow) (int, int, string) {
	billingRank := 2
	if row.Economics != nil {
		switch row.Economics.BillingModel {
		case contract.ProviderEconomicsBillingModelLocalFree:
			billingRank = 0
		case contract.ProviderEconomicsBillingModelIncludedPool:
			billingRank = 1
		case contract.ProviderEconomicsBillingModelPayg:
			billingRank = 2
		}
	}
	kindRank := 2
	switch row.Kind {
	case "boat":
		kindRank = 0
	case "gcp":
		kindRank = 1
	}
	return billingRank, kindRank, row.Instance
}

func sortMobileCandidates(rows []contract.ProviderRow) {
	sort.Slice(rows, func(i, j int) bool {
		bi, ki, ni := mobileProviderRank(rows[i])
		bj, kj, nj := mobileProviderRank(rows[j])
		if bi != bj {
			return bi < bj
		}
		if ki != kj {
			return ki < kj
		}
		return ni < nj
	})
}

// resolveMobileProvider selects the best Android KVM provider instance:
//   - When --provider is omitted, prefer boat-android-emu, then any healthy
//     *-android-emu snapshot instance, then any healthy KVM provider (boat/gcp/kvm).
//   - When --provider <base> is passed explicitly (for example --provider boat),
//     automatically upgrade to a healthy sibling <base>-android-emu (or same-kind
//     android-emu snapshot instance) if one is already configured.
func (m mobileCLI) resolveMobileProvider(cmd *cobra.Command, requested string, explicit, allowPayg bool) (string, error) {
	access, err := m.daemon.open(cmd)
	if err != nil {
		return "", err
	}
	rows, err := readProviderRows(cmd.Context(), access)
	if err != nil {
		return "", err
	}
	if explicit {
		var matched *contract.ProviderRow
		for i := range rows {
			if rows[i].Instance == requested {
				matched = &rows[i]
				break
			}
		}
		if matched == nil {
			return "", clierror.New("SW_MOBILE_PROVIDER", "no configured instance "+requested+" in the providers view")
		}
		if err := validateMobileProvider(matched.Kind); err != nil {
			return "", err
		}
		if !isKVMProviderRow(*matched) {
			return "", clierror.New("SW_MOBILE_KVM", "provider kind "+matched.Kind+" requires a KVM-capable profile tagged kvm")
		}
		if err := checkMobileCapacity(*matched, allowPayg); err != nil {
			return "", err
		}
		if !isAndroidSnapshotInstance(matched.Instance) {
			preferred := matched.Instance + "-android-emu"
			var siblings []contract.ProviderRow
			for _, row := range rows {
				if row.Kind != matched.Kind || !isEligibleMobileRow(row, allowPayg) || !isAndroidSnapshotInstance(row.Instance) {
					continue
				}
				if row.Instance == preferred {
					return row.Instance, nil
				}
				siblings = append(siblings, row)
			}
			if len(siblings) > 0 {
				sortMobileCandidates(siblings)
				return siblings[0].Instance, nil
			}
		}
		return matched.Instance, nil
	}

	var snapshots, bases []contract.ProviderRow
	for _, row := range rows {
		if !isEligibleMobileRow(row, allowPayg) {
			continue
		}
		if row.Instance == mobileDefaultProvider {
			return row.Instance, nil
		}
		if isAndroidSnapshotInstance(row.Instance) {
			snapshots = append(snapshots, row)
		} else {
			bases = append(bases, row)
		}
	}
	if len(snapshots) > 0 {
		sortMobileCandidates(snapshots)
		return snapshots[0].Instance, nil
	}
	if len(bases) > 0 {
		sortMobileCandidates(bases)
		return bases[0].Instance, nil
	}
	return "", clierror.New("SW_MOBILE_PROVIDER", "no healthy KVM provider instance available in the providers view")
}

func isMissingMobileHelper(err error) bool {
	if err == nil || cliErrorCode(err) != "SW_MOBILE_GUEST" {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "exited 127") ||
		strings.Contains(msg, "no such file or directory") ||
		strings.Contains(msg, "not found")
}

func readLocalLinuxBridge() []byte {
	if runtime.GOOS != "linux" {
		return nil
	}
	p, err := exec.LookPath("sw-emu-bridge")
	if err != nil {
		return nil
	}
	data, err := os.ReadFile(p)
	if err != nil || len(data) < 4 || !bytes.Equal(data[:4], []byte{0x7f, 'E', 'L', 'F'}) {
		return nil
	}
	return data
}

// provisionAndroidGuest installs Android 15, ADB, agent-device, and the guest
// helper on a fresh KVM sandbox that was not booted from a golden snapshot.
func (m mobileCLI) provisionAndroidGuest(cmd *cobra.Command, target string) error {
	dir := "/tmp/" + randomUploadNonce()
	if bridge := readLocalLinuxBridge(); len(bridge) > 0 {
		if err := m.upload(cmd, target, dir+"/sw-emu-bridge", bridge); err != nil {
			return err
		}
	}
	for _, name := range []string{"sw-android-provision.sh", "sw-android-emu.sh"} {
		data, err := assets.ProvisionBundle.ReadFile("provision/guest/" + name)
		if err != nil {
			return err
		}
		if err := m.upload(cmd, target, dir+"/"+name, data); err != nil {
			return err
		}
	}
	_, err := m.exec(cmd, target, "bash", "-c", `set -e
bash "$1/sw-android-provision.sh" --seal-disposable
rm -f "$1/sw-android-provision.sh" "$1/sw-android-emu.sh" "$1/sw-emu-bridge"
rmdir "$1"`, "--", dir)
	return err
}

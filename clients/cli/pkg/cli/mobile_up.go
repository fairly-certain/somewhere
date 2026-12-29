package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/edgeio"
	"github.com/fairly-certain/somewhere/clients/cli/internal/reference"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

type mobileUpFlags struct {
	platform, provider, prefix, branch, branches, repoDir, apk, build, buildAPK string
	count, reserveMiB                                                           int
	dry, allowPayg, providerExplicit, reserveSet, disposable                    bool
}

func (m mobileCLI) upCommand() *cobra.Command {
	var f mobileUpFlags
	cmd := &cobra.Command{
		Use:         "up",
		Short:       "Launch Android 15 sandboxes or a headless iOS Simulator on a Mac",
		Args:        cobra.NoArgs,
		Annotations: devCommandAnnotations(),
		RunE: func(cmd *cobra.Command, _ []string) error {
			f.providerExplicit = cmd.Flags().Changed("provider")
			f.reserveSet = cmd.Flags().Changed("reserve-mib")
			if f.branches != "" && !cmd.Flags().Changed("count") {
				f.count = len(strings.Split(f.branches, ","))
			}
			if f.platform == "ios" {
				if !cmd.Flags().Changed("provider") {
					f.provider = "local"
				}
				if !cmd.Flags().Changed("name-prefix") {
					f.prefix = "ios"
				}
				if cmd.Flags().Changed("build-apk") {
					return clierror.New("SW_USAGE", "--build-apk requires Android")
				}
			}
			return m.up(cmd, f)
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&f.platform, "platform", "android", "Device platform (android or ios)")
	flags.StringVar(&f.provider, "provider", mobileDefaultProvider, "KVM image instance, or Mac provider instance (default local for iOS) or enrolled Mac peer name over SSH")
	flags.IntVar(&f.count, "count", 1, "Sandbox count (defaults to the number of --branches)")
	flags.StringVar(&f.prefix, "name-prefix", "android", "Lowercase sandbox prefix")
	flags.StringVar(&f.branch, "branch", "", "Local Git branch to export to every sandbox (default: current worktree)")
	flags.StringVar(&f.branches, "branches", "", "Comma-separated local branches, one per sandbox")
	flags.StringVar(&f.repoDir, "repo-dir", "", "Guest checkout path (default: ~/workspace/<repo>)")
	flags.StringVar(&f.apk, "apk", "", "Prebuilt local APK to upload, verify and install")
	flags.StringVar(&f.build, "build-cmd", "", "Guest shell command to build and install a debug APK")
	flags.StringVar(&f.buildAPK, "build-apk", mobileDefaultAPK, "APK produced by --build-cmd, relative to --repo-dir")
	flags.BoolVar(&f.dry, "dry-run", false, "Print the plan without contacting swd or writing a binding")
	flags.BoolVar(&f.allowPayg, "allow-payg", false, "Allow a paid or unpriced instance")
	flags.IntVar(&f.reserveMiB, "reserve-mib", 0, "Host RAM reserve in MiB enforced before launching Android emulators (guest default: 768)")
	flags.BoolVar(&f.disposable, "disposable", false, "Launch Android emulators with -read-only for disposable shared Quick Boot pools")
	cmd.MarkFlagsMutuallyExclusive("branch", "branches")
	cmd.MarkFlagsMutuallyExclusive("apk", "build-cmd")
	return cmd
}

func validateMobileProvider(instance string) error {
	if !mobileProfile.MatchString(instance) {
		return clierror.New("SW_USAGE", "invalid mobile provider instance: "+instance)
	}
	kind, _, _ := strings.Cut(strings.ToLower(instance), "-")
	switch kind {
	case "daytona", "modal", "vercel", "e2b", "apple", "macos", "direct":
		return clierror.New("SW_MOBILE_KVM", instance+" cannot supply an isolated x86_64 Android guest with /dev/kvm. Use a KVM-enabled Boat, GCP or local Linux profile.")
	}
	return nil
}

func (m mobileCLI) preflight(cmd *cobra.Command, provider string, allowPayg bool) error {
	access, err := m.daemon.open(cmd)
	if err != nil {
		return err
	}
	rows, err := readProviderRows(cmd.Context(), access)
	if err != nil {
		return err
	}
	for _, row := range rows {
		if row.Instance != provider {
			continue
		}
		if err := validateMobileProvider(row.Kind); err != nil {
			return err
		}
		switch row.Kind {
		case "boat", "gcp":
		default:
			if row.Tags == nil || !slices.Contains(*row.Tags, "kvm") {
				return clierror.New("SW_MOBILE_KVM", "provider kind "+row.Kind+" requires a KVM-capable profile tagged kvm")
			}
		}
		return checkMobileCapacity(row, allowPayg)
	}
	return clierror.New("SW_MOBILE_PROVIDER", "no configured instance "+provider+" in the providers view")
}

func checkMobileCapacity(row contract.ProviderRow, allowPayg bool) error {
	provider := row.Instance
	if !isStartableProviderRow(row) || isIncludedPoolExhausted(row) {
		return clierror.New("SW_MOBILE_PROVIDER", "provider is unhealthy or exhausted: "+provider)
	}
	if !allowPayg && (row.Economics == nil || (row.Economics.BillingModel != contract.ProviderEconomicsBillingModelLocalFree && row.Economics.BillingModel != contract.ProviderEconomicsBillingModelIncludedPool)) {
		return clierror.New("SW_MOBILE_PROVIDER", "paid or unpriced instance "+provider+" requires --allow-payg")
	}
	return nil
}

func (f mobileUpFlags) plan(root string) (mobileManifest, error) {
	st := mobileManifest{Worktree: root}
	f.platform = orDefault(f.platform, "android")
	if f.platform == "ios" {
		if f.reserveSet || f.disposable {
			return st, clierror.New("SW_USAGE", "--reserve-mib and --disposable require Android")
		}
		if err := f.validateIOSPlan(); err != nil {
			return st, err
		}
	} else if f.platform != "android" {
		return st, clierror.New("SW_USAGE", "--platform must be android or ios")
	} else if err := validateMobileProvider(f.provider); err != nil {
		return st, err
	}
	if (f.reserveSet && (f.reserveMiB <= 0 || f.reserveMiB > mobileMaxRAMMiB)) || f.reserveMiB < 0 || f.reserveMiB > mobileMaxRAMMiB {
		return st, clierror.New("SW_USAGE", fmt.Sprintf("--reserve-mib must be between 1 and %d", mobileMaxRAMMiB))
	}
	if f.count < 1 || f.count > 10 {
		return st, clierror.New("SW_USAGE", "--count must be between 1 and 10")
	}
	branches := strings.Split(f.branches, ",")
	if f.branches != "" && len(branches) != f.count {
		return st, clierror.New("SW_USAGE", "--branches must name exactly one branch per sandbox")
	}
	dir := orDefault(f.repoDir, defaultDevRepoDir(root))
	if (!path.IsAbs(dir) && !strings.HasPrefix(dir, "~/")) || dir == "/" || path.Clean(dir) != dir || (f.platform == "android" && (!filepath.IsLocal(f.buildAPK) || !strings.HasSuffix(f.buildAPK, ".apk"))) {
		return st, clierror.New("SW_USAGE", "use a clean absolute or ~/ guest directory and a relative --build-apk path ending in .apk")
	}
	now := time.Now().UTC()
	nonce := randomUploadNonce()
	for i := range f.count {
		branch := strings.TrimSpace(f.branch)
		if f.branches != "" {
			branch = strings.TrimSpace(branches[i])
		}
		if (f.branch != "" || f.branches != "") && !reference.SafeBranch(branch) {
			return st, clierror.New("SW_USAGE", "invalid Git branch: "+branch)
		}
		name := fmt.Sprintf("%s-swm-%s-%d", f.prefix, nonce, i+1)
		if !mobileName.MatchString(name) || isDevSandboxName(name) {
			return st, clierror.New("SW_USAGE", "use a lowercase --name-prefix starting with a letter, up to 35 letters, digits or dashes, outside dev GC prefixes")
		}
		apk := path.Join(dir, f.buildAPK)
		if f.apk != "" {
			apk = "~/sw-mobile/app.apk"
		}
		emu := mobileEmulator{ID: "emu-5554", Platform: "android", Serial: "emulator-5554", Headless: true, State: "booting", Controller: "idle", ADBPort: 5555, UpdatedAt: now}
		if f.platform == "ios" {
			apk, dir = "", ""
			emu = mobileEmulator{ID: "sw-ios-sim", Platform: "ios", Headless: true, State: "booting", Controller: "idle", UpdatedAt: now}
		}
		st.Sessions = append(st.Sessions, mobileSession{Platform: f.platform, Target: f.provider + "/" + name, Provider: f.provider, Branch: branch, RepoDir: dir, APKPath: apk, CreatedAt: now, Emulators: []mobileEmulator{emu}})
	}
	return st, nil
}

func (m mobileCLI) up(cmd *cobra.Command, f mobileUpFlags) error {
	root, file, inGit, err := m.resolveMobileContext(cmd.Context())
	if err != nil {
		return err
	}
	if !inGit && (f.branch != "" || f.branches != "" || f.build != "") {
		return clierror.New("SW_DEV_NOT_GIT", "--branch, --branches and --build-cmd require running inside a Git repository")
	}
	plan, err := f.plan(root)
	if err != nil {
		return err
	}
	res := mobileResult{mobileManifest: plan, StateFile: file, DryRun: f.dry, Action: "up", Build: f.build != ""}
	var apk []byte
	if f.apk != "" {
		apk, err = os.ReadFile(f.apk)
		if err != nil {
			return err
		}
		if len(apk) == 0 {
			return clierror.New("SW_USAGE", "empty APK")
		}
		res.APKHash = sha256HexBytes(apk)
	}
	if f.dry {
		return m.render(cmd, res)
	}
	unlock, err := flockPath(file + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	st, err := loadMobileManifest(file, root)
	if err != nil {
		return err
	}
	if len(st.Sessions) > 0 {
		return clierror.New("SW_MOBILE_BOUND", "run sw mobile down before starting another group in this worktree")
	}
	if f.platform == "ios" {
		return m.startIOS(cmd, res, f.allowPayg)
	}
	resolved, err := m.resolveMobileProvider(cmd, f.provider, f.providerExplicit, f.allowPayg)
	if err != nil {
		return err
	}
	if resolved != f.provider {
		f.provider = resolved
		plan, err = f.plan(root)
		if err != nil {
			return err
		}
		res.mobileManifest = plan
	}
	// A failed submit or follow can leave a create in flight. Keep that
	// journal entry for down and roll back only verified machines.
	rollback := func(cause error) error {
		for i := len(st.Sessions) - 1; i >= 0; i-- {
			s := st.Sessions[i]
			if s.ResourceID == "" {
				continue
			}
			if delErr := m.destroy(cmd, s); delErr != nil {
				cause = errors.Join(cause, fmt.Errorf("cleanup unconfirmed for %s: %w", s.Target, delErr))
				continue
			}
			st.Sessions = slices.Delete(st.Sessions, i, i+1)
			cause = errors.Join(cause, st.save(file))
		}
		return cause
	}
	var data []byte
	for i := range plan.Sessions {
		s := &plan.Sessions[i]
		if inGit && (i == 0 || s.Branch != plan.Sessions[i-1].Branch) {
			data, err = m.archive(cmd, root, s.Branch)
			if err != nil {
				if f.branch == "" && f.branches == "" && f.build == "" && cliErrorCode(err) == "SW_MOBILE_SYNC" {
					data = nil
				} else {
					return rollback(err)
				}
			}
		}
		if len(data) > 0 {
			s.SourceSHA = sha256HexBytes(data)
		}
		s.Pending = true
		s.CreateIntentKey = mobileCreateKey(s.Target)
		st.Sessions = plan.Sessions[:i+1]
		if err = st.save(file); err != nil {
			st.Sessions = st.Sessions[:i]
			return rollback(err)
		}
		if err = m.create(cmd, s, func() error { return st.save(file) }); err != nil {
			return rollback(err)
		}
		if err = st.save(file); err == nil {
			err = m.prepare(cmd, s, data, apk, f.build, f.reserveMiB, f.disposable)
		}
		if err != nil {
			return rollback(fmt.Errorf("setting up %s: %w", s.Target, err))
		}
		s.Pending = false
		if err = st.save(file); err != nil {
			return rollback(err)
		}
	}
	return m.render(cmd, res)
}

// Branch exports never check out files over the user's working tree. Uncommitted
// work includes untracked files unless ignored. Use the same Git pathspecs
// for both, excluding common Android signing and local credential files.
func (m mobileCLI) archive(cmd *cobra.Command, root, branch string) ([]byte, error) {
	paths := []string{"--", "."}
	for _, name := range []string{"*.jks", "*.keystore", "local.properties", ".env", ".env.*", ".npmrc", ".netrc", ".git-credentials"} {
		paths = append(paths, ":(exclude,glob)**/"+name)
	}
	if branch != "" {
		result, err := m.runner.Run(cmd.Context(), runner.Command{Name: "git", Dir: root, Args: append([]string{"archive", "--format=tar.gz", "refs/heads/" + branch}, paths...)})
		if err != nil {
			return nil, fmt.Errorf("export local branch %s: %w", branch, err)
		}
		return result.Stdout, nil
	}
	result, err := m.runner.Run(cmd.Context(), runner.Command{Name: "git", Dir: root, Args: append([]string{"ls-files", "-z", "--cached", "--others", "--exclude-standard"}, paths...)})
	if err != nil {
		return nil, fmt.Errorf("list mobile sources: %w", err)
	}
	var files []string
	for rel := range strings.SplitSeq(string(result.Stdout), "\x00") {
		if rel == "" {
			continue
		}
		if strings.TrimSpace(rel) != rel {
			return nil, fmt.Errorf("cannot safely archive filename %q", rel)
		}
		info, statErr := os.Lstat(filepath.Join(root, rel))
		if errors.Is(statErr, os.ErrNotExist) {
			continue
		}
		if statErr != nil {
			return nil, statErr
		}
		if !info.IsDir() {
			files = append(files, rel)
		}
	}
	if len(files) == 0 {
		return nil, clierror.New("SW_MOBILE_SYNC", "no files to sync from "+root)
	}
	var buf bytes.Buffer
	if _, err := edgeio.PackFiles(&buf, root, files); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func mobileCreateKey(target string) string {
	// Intent keys double as filenames. Qualified targets contain a slash.
	return "mobile-create-" + sha256HexBytes([]byte(target))
}

func (s mobileSession) createArgs() map[string]any {
	return map[string]any{
		"machine": s.Target, "instance": s.Provider, "no_credentials": true,
	}
}

func (m mobileCLI) create(cmd *cobra.Command, s *mobileSession, record func() error) error {
	access, err := m.daemon.open(cmd)
	if err != nil {
		return err
	}
	key := s.CreateIntentKey
	if key == "" {
		key, err = newIntentKey()
		if err != nil {
			return err
		}
	}
	op, _, authority, err := access.submitRoot(cmd.Context(), capability.MachineCreateV1, key, s.CreateIntentKey != "", s.createArgs())
	if err != nil {
		return fmt.Errorf("creating %s (check the operation before retrying): %w", s.Target, refusedAt(err))
	}
	s.CreateOperationID = op.ID
	if record != nil {
		if err := record(); err != nil {
			return err
		}
	}
	if !terminal(op.State) {
		op, err = followWithApproval(cmd.Context(), cmd, access.client, op.ID, authority, nil)
		if err != nil {
			return refusedAt(err)
		}
	}
	if op.State != contract.OperationStateSucceeded {
		return operationFailureError(op)
	}
	row, err := m.waitMachine(cmd, s.Target, "")
	if err != nil {
		return fmt.Errorf("created %s but cannot verify its identity, inspect before cleanup: %w", s.Target, err)
	}
	s.ResourceID, s.ExternalID, s.Generation = row.Resource.ID, row.ExternalID, row.Resource.Generation
	return nil
}

var (
	mobileWaitMachinePoll  = 2 * time.Second
	mobileWaitObservedPoll = 3 * time.Second
)

func (m mobileCLI) waitMachine(cmd *cobra.Command, target, wantObserved string) (viewMachine, error) {
	attempts := 6
	poll := mobileWaitMachinePoll
	if wantObserved != "" {
		// Boat transitions stopped KVM builders through "archiving" for up to ~60-90s.
		attempts = 30
		poll = mobileWaitObservedPoll
	}
	var row viewMachine
	var err error
	for attempt := range attempts {
		row, err = m.machine(cmd, target, false)
		if err == nil && (wantObserved == "" || row.Observed == wantObserved) {
			return row, nil
		}
		if attempt == attempts-1 {
			break
		}
		var typed *clierror.Error
		if err != nil && (!errors.As(err, &typed) || typed.Code != "SW_RESOURCE_UNKNOWN") {
			return row, err
		}
		select {
		case <-cmd.Context().Done():
			return row, cmd.Context().Err()
		case <-time.After(poll):
		}
	}
	return row, err
}

func (m mobileCLI) machine(cmd *cobra.Command, target string, requireCoverage bool) (viewMachine, error) {
	access, err := m.daemon.open(cmd)
	if err != nil {
		return viewMachine{}, err
	}
	provider, name := splitTargetProvider(target)
	// Do not pass bare name as ?machine=... because swd filters ?machine= against
	// qualified `<kind>/<name>` values (which can also differ from instance names).
	read, err := access.client.viewWithArgs(cmd.Context(), "machines", map[string]string{"max_age": "0", "wait": "15"})
	if err != nil {
		if requireCoverage {
			return viewMachine{}, clierror.New("SW_MOBILE_BINDING", "cannot confirm current machine inventory for "+provider).WithCause(err)
		}
		return viewMachine{}, err
	}
	view, err := newMachinesView(read, nil, nil)
	if err != nil {
		return viewMachine{}, err
	}
	// A stale or incomplete provider view cannot confirm either identity or
	// absence. Older daemons may omit coverage altogether.
	coverage, covered := view.coverage[provider]
	if read.Cursor == "" || (!covered && (requireCoverage || len(read.Coverage) != 0)) ||
		(covered && (coverage.Status != contract.CoverageEntryStatusChecked || coverage.Freshness != contract.CoverageEntryFreshnessCurrent)) {
		return viewMachine{}, clierror.New("SW_MOBILE_BINDING", "cannot confirm current machine inventory for "+provider)
	}
	var matched []viewMachine
	for _, r := range view.rows {
		if !strings.Contains(r.Source, "/") && r.ProviderInstance == provider && r.Fleet.Name == name {
			matched = append(matched, r)
		}
	}
	if len(matched) == 0 {
		return viewMachine{}, clierror.New("SW_RESOURCE_UNKNOWN", "the machines View has no machine "+target)
	}
	if len(matched) > 1 {
		return viewMachine{}, clierror.New("SW_MOBILE_BINDING", "multiple local machines matched "+target)
	}
	row := matched[0]
	if row.Resource.ID == "" || (row.OwnerFreshness != "" && row.OwnerFreshness != "current") {
		return row, clierror.New("SW_MOBILE_BINDING", "unverified machine identity for "+target)
	}
	return row, nil
}

func (m mobileCLI) checkBinding(cmd *cobra.Command, s mobileSession) error {
	row, err := m.machine(cmd, s.Target, s.Pending)
	if err != nil {
		return err
	}
	if row.Resource.ID != s.ResourceID || row.ExternalID != s.ExternalID || row.Resource.Generation != s.Generation {
		return clierror.New("SW_MOBILE_BINDING", "machine identity or generation changed for "+s.Target)
	}
	return nil
}

// A current but empty inventory is not proof of absence while the daemon
// is still creating the machine. Look up the original intent without sending it.
func (m mobileCLI) reconcileCreate(cmd *cobra.Command, s *mobileSession) (bool, error) {
	access, err := m.daemon.open(cmd)
	if err != nil {
		return false, err
	}
	key := orDefault(s.CreateIntentKey, mobileCreateKey(s.Target))
	op, found, err := access.client.lookup(cmd.Context(), key)
	if err != nil {
		return false, err
	}
	if found {
		if op.Capability != capability.MachineCreateV1 || !intentArgumentsMatch(op.Arguments, s.createArgs()) ||
			(s.CreateOperationID != "" && s.CreateOperationID != op.ID) {
			return false, errIntentKeyUsed(key, op)
		}
		if !terminal(op.State) || op.State == contract.OperationStateOutcomeUnknown {
			return false, clierror.New("SW_MOBILE_BINDING", "create operation "+op.ID+" is unresolved for "+s.Target)
		}
		s.CreateOperationID = op.ID
	}
	row, err := m.machine(cmd, s.Target, true)
	if err != nil {
		switch cliErrorCode(err) {
		case "SW_RESOURCE_UNKNOWN", "SW_MACHINE_NOT_FOUND":
			return false, nil
		default:
			return false, err
		}
	}
	s.ResourceID, s.ExternalID, s.Generation = row.Resource.ID, row.ExternalID, row.Resource.Generation
	return true, nil
}

func (m mobileCLI) refreshMobile(cmd *cobra.Command, s mobileSession) (mobileEmulator, error) {
	if s.Platform == "ios" {
		return m.runIOS(cmd, &s, "status", false)
	}
	if err := m.checkBinding(cmd, s); err != nil {
		return mobileEmulator{}, err
	}
	return m.emulator(cmd, s.Target, "status")
}

func (m mobileCLI) destroy(cmd *cobra.Command, s mobileSession) error {
	if err := m.checkBinding(cmd, s); err != nil {
		return err
	}
	return deleteMachineViaDaemon(cmd, m.daemon, s.Target, s.Generation)
}

func (m mobileCLI) exec(cmd *cobra.Command, target string, args ...string) (string, error) {
	access, err := m.daemon.open(cmd)
	if err != nil {
		return "", err
	}
	out, err := runDaemonExec(cmd.Context(), access, daemonExecRequest{Machine: target, LocalHost: localHostName(m.options.config), Argv: args, TimeoutSeconds: 1800})
	if err != nil {
		return "", err
	}
	if out.Status != 0 {
		return "", clierror.New("SW_MOBILE_GUEST", fmt.Sprintf("%s exited %d: %s", target, out.Status, strings.TrimSpace(out.Stderr)))
	}
	return strings.TrimSpace(out.Stdout), nil
}

func (m mobileCLI) upload(cmd *cobra.Command, target, dst string, data []byte) error {
	access, err := m.daemon.open(cmd)
	if err != nil {
		return err
	}
	return pushFileBytesViaDaemonExec(cmd.Context(), access, localHostName(m.options.config), target, data, dst, 0o600, sha256HexBytes(data), 0)
}

func (m mobileCLI) emulator(cmd *cobra.Command, target, action string, args ...string) (mobileEmulator, error) {
	argv := append([]string{mobileHelper, action}, args...)
	out, err := m.exec(cmd, target, argv...)
	if err != nil {
		return mobileEmulator{}, err
	}
	return decodeMobile(out, target, action, "android")
}

func decodeMobile(out, target, action, platform string) (mobileEmulator, error) {
	return decodeMobileSlot(out, target, action, platform, 0)
}

func decodeMobileSlot(out, target, action, platform string, slot int) (mobileEmulator, error) {
	var rows []mobileEmulator
	if err := json.Unmarshal([]byte(out), &rows); err != nil || len(rows) != 1 {
		return mobileEmulator{}, clierror.New("SW_MOBILE_GUEST", "expected one emulator on "+target)
	}
	e := rows[0]
	var valid bool
	bridgePort := mobileBaseBridgePort + slot
	if platform == "ios" {
		if slot != 0 {
			return e, clierror.New("SW_USAGE", "iOS simulator does not support non-zero emulator slots")
		}
		valid = validIOSBinding(e)
	} else {
		consolePort, adbPort, err := AllocateEmulatorSlotPort(slot)
		if err != nil {
			return e, err
		}
		valid = e.Serial == fmt.Sprintf("emulator-%d", consolePort) &&
			e.ID == fmt.Sprintf("emu-%d", consolePort) &&
			e.ADBPort == adbPort
	}
	if e.Platform != platform || !valid || !e.Headless || e.UpdatedAt.IsZero() ||
		(e.StreamPort != nil && *e.StreamPort != bridgePort) ||
		!slices.Contains([]string{"ready", "booting", "adb_ready", "degraded", "stopped"}, e.State) || !slices.Contains([]string{"agent", "idle", "human"}, e.Controller) ||
		(e.State == "ready" && e.BootID == "") || (action == "stop" && e.State != "stopped") || (action != "status" && action != "stop" && e.State != "ready") {
		return e, clierror.New("SW_MOBILE_GUEST", "invalid emulator identity or readiness on "+target)
	}
	return e, nil
}

func (m mobileCLI) startEmulator(cmd *cobra.Command, target string, reserveMiB int, disposable bool) (mobileEmulator, error) {
	if reserveMiB == 0 && !disposable {
		return m.emulator(cmd, target, "start")
	}
	argv := []string{"env"}
	if reserveMiB > 0 {
		argv = append(argv, "SW_ANDROID_RESERVE_MIB="+strconv.Itoa(reserveMiB))
	}
	if disposable {
		argv = append(argv, "SW_ANDROID_DISPOSABLE=1")
	}
	argv = append(argv, mobileHelper, "start")
	out, err := m.exec(cmd, target, argv...)
	if err != nil {
		return mobileEmulator{}, err
	}
	return decodeMobile(out, target, "start", "android")
}

func (m mobileCLI) prepare(cmd *cobra.Command, s *mobileSession, data, apk []byte, build string, reserveMiB int, disposable bool) error {
	e, err := m.startEmulator(cmd, s.Target, reserveMiB, disposable)
	if err != nil && isMissingMobileHelper(err) {
		if provErr := m.provisionAndroidGuest(cmd, s.Target); provErr != nil {
			return provErr
		}
		e, err = m.startEmulator(cmd, s.Target, reserveMiB, disposable)
	}
	if err != nil {
		return err
	}
	s.Emulators[0] = e
	if len(data) > 0 {
		if err = m.upload(cmd, s.Target, "~/sw-mobile/source.tar.gz", data); err != nil {
			return err
		}
		script := "set -euo pipefail\nsource /etc/profile.d/sw-android.sh\nmkdir -p " + shellQuoteRemotePath(s.RepoDir) + "\ncd " + shellQuoteRemotePath(s.RepoDir) + `
tar -xzf "$HOME/sw-mobile/source.tar.gz"
rm "$HOME/sw-mobile/source.tar.gz"
` + build
		if _, err = m.exec(cmd, s.Target, "bash", "-c", script); err != nil {
			return err
		}
	}
	if build == "" && len(apk) == 0 {
		return nil
	}
	digest := sha256HexBytes(apk)
	if len(apk) > 0 {
		if err = m.upload(cmd, s.Target, s.APKPath, apk); err != nil {
			return err
		}
	} else {
		digest, err = m.exec(cmd, s.Target, "bash", "-o", "pipefail", "-c", "sha256sum < "+shellQuoteRemotePath(s.APKPath)+" | cut -d ' ' -f1")
		if err != nil {
			return err
		}
	}
	installed, err := m.emulator(cmd, s.Target, "install", s.APKPath, digest, e.BootID)
	if err != nil {
		return err
	}
	if installed.BootID != e.BootID || installed.APKHash != digest || installed.AppPackage == "" {
		return clierror.New("SW_MOBILE_APK", "installed APK digest, package or boot ID mismatch")
	}
	s.Emulators[0] = installed
	return nil
}

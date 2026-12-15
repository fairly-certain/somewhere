package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

// artifactViewRow matches ArtifactRow in families/compute/src/artifact_verbs.rs.
type artifactViewRow struct {
	ArtifactID string `json:"artifact_id" yaml:"artifact_id"`
	Path       string `json:"path" yaml:"path"`
	SHA256     string `json:"sha256" yaml:"sha256"`
	SizeBytes  uint64 `json:"size_bytes" yaml:"size_bytes"`
	State      string `json:"state" yaml:"state"`
	Instance   string `json:"instance,omitempty" yaml:"instance,omitempty"`
	Machine    string `json:"machine,omitempty" yaml:"machine,omitempty"`
}

type artifactGetRecord struct {
	ArtifactID string `json:"artifact_id" yaml:"artifact_id"`
	DestPath   string `json:"dest_path" yaml:"dest_path"`
	SizeBytes  int64  `json:"size_bytes" yaml:"size_bytes"`
	SHA256     string `json:"sha256" yaml:"sha256"`
	SourcePath string `json:"source_path,omitempty" yaml:"source_path,omitempty"`
}

func newArtifactsCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "artifacts",
		Aliases: []string{"artifact"},
		Short:   "List, download, publish, materialize, and retire Context-scoped durable artefacts",
		Long: "Manages Context-scoped durable artefacts backed by swd's artifacts View, /v1/offload/artifacts/{id} " +
			"streaming endpoint, and artifacts.{publish,materialize,retire}.v1 capabilities.",
		Args: cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
		},
	}
	cmd.AddCommand(
		newArtifactsListCommand(options, daemon),
		newArtifactsGetCommand(options, daemon),
		newArtifactsPublishCommand(options, daemon),
		newArtifactsMaterializeCommand(options, daemon),
		newArtifactsRetireCommand(options, daemon),
	)
	return cmd
}

func newArtifactsListCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		refresh     bool
		stateFilter string
	)
	cmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List durable artefacts from swd's artifacts View",
		Args:    cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			view, err := observeQuery(cmd, daemon, viewArtifacts, nil, refresh)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			rows, err := values[artifactViewRow](view)
			if err != nil {
				return printRefusal(cmd, options.format, clierror.New("SW_RUN_ARTIFACT_INVALID", "invalid artifacts View row").WithCause(err))
			}
			wantState := strings.ToLower(strings.TrimSpace(stateFilter))
			filtered := make([]artifactViewRow, 0, len(rows))
			for _, r := range rows {
				if wantState != "" && strings.ToLower(strings.TrimSpace(r.State)) != wantState {
					continue
				}
				filtered = append(filtered, r)
			}
			return renderArtifactList(cmd, options, filtered)
		},
	}
	cmd.Flags().BoolVar(&refresh, "refresh", false, "Ask swd to refresh the artifacts View before reading")
	cmd.Flags().StringVar(&stateFilter, "state", "", "Filter rows by state (active or retired)")
	return cmd
}

func newArtifactsGetCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var expectedSHA256 string
	cmd := &cobra.Command{
		Use:   "get <artifact-id> <dest-path>",
		Short: "Stream a verified Context-scoped artefact to a local file or directory",
		Long: "Streams GET /v1/offload/artifacts/<artifact-id> through swd into private sibling staging, " +
			"verifies exact byte count and SHA-256 before fsync and atomic rename, and leaves any existing target untouched on mismatch.",
		Args: cobra.ExactArgs(2),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			artifactID := strings.TrimSpace(args[0])
			if !isValidOffloadArtifactID(artifactID) {
				return printRefusal(cmd, options.format, clierror.New("SW_RUN_ARTIFACT_INVALID", fmt.Sprintf("invalid artifact_id %q", artifactID)))
			}
			rawDest := strings.TrimSpace(args[1])
			if rawDest == "" {
				return printRefusal(cmd, options.format, clierror.New("SW_TRANSFER_PATH_UNSAFE", "destination path is required"))
			}

			view, err := observeQuery(cmd, daemon, viewArtifacts, nil, false)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			rows, err := values[artifactViewRow](view)
			if err != nil {
				return printRefusal(cmd, options.format, clierror.New("SW_RUN_ARTIFACT_INVALID", "invalid artifacts View row").WithCause(err))
			}
			var row artifactViewRow
			var found bool
			for _, r := range rows {
				if r.ArtifactID == artifactID {
					row = r
					found = true
					break
				}
			}
			if !found {
				return printRefusal(cmd, options.format, clierror.New("SW_RUN_ARTIFACT_MISSING", fmt.Sprintf("artifact %s was not found in the active Context", artifactID)))
			}
			if strings.EqualFold(strings.TrimSpace(row.State), "retired") {
				return printRefusal(cmd, options.format, clierror.New("SW_RUN_ARTIFACT_MISSING", fmt.Sprintf("artifact %s has been retired", artifactID)))
			}
			wantSHA := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(row.SHA256), "sha256:"))
			if !isValidSHA256Hex(wantSHA) {
				return printRefusal(cmd, options.format, clierror.New("SW_RUN_ARTIFACT_INVALID", fmt.Sprintf("artifact %s row has invalid SHA-256", artifactID)))
			}
			if override := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(expectedSHA256), "sha256:")); override != "" {
				if !isValidSHA256Hex(override) {
					return printRefusal(cmd, options.format, clierror.New("SW_RUN_ARTIFACT_INVALID", "--expected-sha256 must be 64 hex characters"))
				}
				if override != wantSHA {
					return printRefusal(cmd, options.format, clierror.New("SW_RUN_ARTIFACT_DIGEST", fmt.Sprintf("artifact %s digest %s does not match --expected-sha256 %s", artifactID, wantSHA, override)))
				}
			}
			if row.SizeBytes >= uint64(math.MaxInt64) {
				return printRefusal(cmd, options.format, clierror.New("SW_RUN_ARTIFACT_INVALID", fmt.Sprintf("artifact %s reports unbounded size_bytes", artifactID)))
			}

			root, relTarget, finalDest, err := openPinnedArtifactDestination(rawDest, row.Path, artifactID)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			defer func() { _ = root.Close() }()

			access, err := daemon.open(cmd)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			stream, err := access.client.openOffloadArtifact(cmd.Context(), artifactID, wantSHA)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			defer func() { _ = stream.Close() }()

			rec := reportedArtifactRecord{
				sha256Hex:  wantSHA,
				artifactID: artifactID,
				sizeBytes:  int64(row.SizeBytes),
				hasSize:    true,
			}
			if err := materializeStreamedArtifactInRoot(root, relTarget, rec, stream); err != nil {
				return printRefusal(cmd, options.format, err)
			}
			out := artifactGetRecord{
				ArtifactID: artifactID,
				DestPath:   finalDest,
				SizeBytes:  int64(row.SizeBytes),
				SHA256:     wantSHA,
				SourcePath: row.Path,
			}
			if options.format == output.Quiet {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), finalDest)
				return err
			}
			if encodedData(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, out)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "downloaded artifact %s (%d bytes, sha256:%s) to %s\n",
				out.ArtifactID, out.SizeBytes, out.SHA256[:12], out.DestPath)
			return err
		},
	}
	cmd.Flags().StringVar(&expectedSHA256, "expected-sha256", "", "Optional expected SHA-256 digest to verify before writing")
	return cmd
}

// openPinnedArtifactDestination validates every directory component of rawDest
// through pinned *os.Root handles (never following parent symlinks), creates
// missing directories inside those pinned handles, and returns the pinned
// parent *os.Root, clean target filename, and final resolved path.
func openPinnedArtifactDestination(rawDest, rowPath, artifactID string) (parentRoot *os.Root, relTarget, finalDest string, err error) {
	if strings.TrimSpace(rawDest) == "" {
		return nil, "", "", clierror.New("SW_TRANSFER_PATH_UNSAFE", "destination path is empty")
	}
	endsWithSep := strings.HasSuffix(rawDest, "/") || strings.HasSuffix(rawDest, string(filepath.Separator))
	absDest, absErr := filepath.Abs(filepath.Clean(rawDest))
	if absErr != nil {
		return nil, "", "", clierror.New("SW_TRANSFER_PATH_UNSAFE", fmt.Sprintf("cannot resolve destination %q", rawDest)).WithCause(absErr)
	}
	// On macOS, /var, /tmp, and /etc are OS-owned symlinks to /private/*.
	if runtime.GOOS == "darwin" {
		for _, pair := range [][2]string{{"/var/", "/private/var/"}, {"/tmp/", "/private/tmp/"}, {"/etc/", "/private/etc/"}} {
			if strings.HasPrefix(absDest, pair[0]) {
				absDest = pair[1] + strings.TrimPrefix(absDest, pair[0])
				break
			}
			if absDest == strings.TrimSuffix(pair[0], "/") {
				absDest = strings.TrimSuffix(pair[1], "/")
				break
			}
		}
	}

	vol := filepath.VolumeName(absDest)
	anchor := vol + string(filepath.Separator)
	rest := strings.TrimPrefix(absDest, anchor)
	var parts []string
	for _, p := range strings.Split(filepath.ToSlash(rest), "/") {
		if p == "" || p == "." {
			continue
		}
		if p == ".." {
			return nil, "", "", clierror.New("SW_TRANSFER_PATH_UNSAFE", fmt.Sprintf("unsafe destination path %q", rawDest))
		}
		parts = append(parts, p)
	}
	if len(parts) == 0 {
		return nil, "", "", clierror.New("SW_TRANSFER_PATH_UNSAFE", fmt.Sprintf("invalid destination %q", rawDest))
	}

	// Walk every parent directory component through pinned *os.Root handles so
	// no symlinked parent directory can ever be traversed or created through.
	cur, err := os.OpenRoot(anchor)
	if err != nil {
		return nil, "", "", clierror.New("SW_RUN_ARTIFACT_MISSING", fmt.Sprintf("cannot open root %q", anchor)).WithCause(err)
	}
	closeCur := true
	defer func() {
		if closeCur && cur != nil {
			_ = cur.Close()
		}
	}()

	walkDir := func(name string) error {
		info, statErr := cur.Lstat(name)
		if statErr != nil {
			if !os.IsNotExist(statErr) {
				return clierror.New("SW_RUN_ARTIFACT_MISSING", fmt.Sprintf("cannot inspect destination component %q", name)).WithCause(statErr)
			}
			if mkErr := cur.Mkdir(name, 0o755); mkErr != nil {
				return clierror.New("SW_RUN_ARTIFACT_MISSING", fmt.Sprintf("cannot create destination directory %q", name)).WithCause(mkErr)
			}
		} else {
			if info.Mode()&os.ModeSymlink != 0 {
				return clierror.New("SW_RUN_ARTIFACT_UNDECLARED", fmt.Sprintf("refusing symlinked destination component %q in %q", name, rawDest))
			}
			if !info.IsDir() {
				return clierror.New("SW_RUN_ARTIFACT_UNDECLARED", fmt.Sprintf("destination parent component %q in %q is not a directory", name, rawDest))
			}
		}
		next, openErr := cur.OpenRoot(name)
		if openErr != nil {
			return clierror.New("SW_RUN_ARTIFACT_UNDECLARED", fmt.Sprintf("refusing unsafe destination directory %q", name)).WithCause(openErr)
		}
		_ = cur.Close()
		cur = next
		return nil
	}

	for _, comp := range parts[:len(parts)-1] {
		if err := walkDir(comp); err != nil {
			return nil, "", "", err
		}
	}

	last := parts[len(parts)-1]
	lastInfo, lastErr := cur.Lstat(last)
	if lastErr == nil {
		if lastInfo.Mode()&os.ModeSymlink != 0 {
			return nil, "", "", clierror.New("SW_RUN_ARTIFACT_UNDECLARED", fmt.Sprintf("refusing symlink destination %q", rawDest))
		}
		if lastInfo.IsDir() {
			if err := walkDir(last); err != nil {
				return nil, "", "", err
			}
			base := safeArtifactBasename(rowPath, artifactID)
			if finfo, fstatErr := cur.Lstat(base); fstatErr == nil && !finfo.Mode().IsRegular() {
				return nil, "", "", clierror.New("SW_RUN_ARTIFACT_UNDECLARED", fmt.Sprintf("refusing non-regular target %q", base))
			}
			closeCur = false
			return cur, base, filepath.Join(absDest, base), nil
		}
		if endsWithSep {
			return nil, "", "", clierror.New("SW_RUN_ARTIFACT_UNDECLARED", fmt.Sprintf("destination %q is not a directory", rawDest))
		}
		if !lastInfo.Mode().IsRegular() {
			return nil, "", "", clierror.New("SW_RUN_ARTIFACT_UNDECLARED", fmt.Sprintf("refusing non-regular destination %q", rawDest))
		}
		closeCur = false
		return cur, last, absDest, nil
	}
	if !os.IsNotExist(lastErr) {
		return nil, "", "", clierror.New("SW_RUN_ARTIFACT_MISSING", fmt.Sprintf("cannot inspect destination %q", rawDest)).WithCause(lastErr)
	}
	if endsWithSep {
		if err := walkDir(last); err != nil {
			return nil, "", "", err
		}
		base := safeArtifactBasename(rowPath, artifactID)
		closeCur = false
		return cur, base, filepath.Join(absDest, base), nil
	}
	closeCur = false
	return cur, last, absDest, nil
}

func safeArtifactBasename(rowPath, fallback string) string {
	clean := path.Clean("/" + strings.ReplaceAll(strings.TrimSpace(rowPath), "\\", "/"))
	base := path.Base(clean)
	if base == "" || base == "." || base == ".." || base == "/" || strings.ContainsAny(base, `/\`) {
		return fallback
	}
	return base
}

func newArtifactsPublishCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		expectedSHA256 string
		noWait         bool
	)
	cmd := &cobra.Command{
		Use:   "publish <instance/machine> <guest-path>",
		Short: "Publish a regular file from a running machine into durable artefact storage",
		Args:  cobra.ExactArgs(2),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			inst, machine, err := splitInstanceMachine(args[0])
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			guestPath := strings.TrimSpace(args[1])
			if guestPath == "" {
				return printRefusal(cmd, options.format, clierror.New("SW_TRANSFER_PATH_UNSAFE", "guest path is required"))
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			opArgs := map[string]any{
				"instance": inst,
				"machine":  machine,
				"path":     guestPath,
			}
			if s := strings.TrimSpace(expectedSHA256); s != "" {
				opArgs["expected_sha256"] = s
			}
			op, err := submitAndFollowUp(cmd, options, access, capability.ArtifactsPublishV1, "", noWait, opArgs)
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			if noWait {
				return renderOperationRecord(cmd, options, op)
			}
			if op.State != contract.OperationStateSucceeded {
				return printRefusal(cmd, options.format, operationFailureError(op))
			}
			if row, ok := decodeArtifactRowFromResult(op.Result); ok {
				return renderArtifactRow(cmd, options, row)
			}
			return renderOperation(cmd, options, op)
		},
	}
	cmd.Flags().StringVar(&expectedSHA256, "expected-sha256", "", "Optional expected SHA-256 digest")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return immediately after submitting artifacts.publish.v1")
	return cmd
}

func newArtifactsMaterializeCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		modeText string
		noWait   bool
	)
	cmd := &cobra.Command{
		Use:   "materialize <artifact-id> <instance/machine> <guest-path>",
		Short: "Verify and stream a durable artefact into a running target machine",
		Args:  cobra.ExactArgs(3),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			artifactID := strings.TrimSpace(args[0])
			if !isValidOffloadArtifactID(artifactID) {
				return printRefusal(cmd, options.format, clierror.New("SW_RUN_ARTIFACT_INVALID", fmt.Sprintf("invalid artifact_id %q", artifactID)))
			}
			inst, machine, err := splitInstanceMachine(args[1])
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			guestPath := strings.TrimSpace(args[2])
			if guestPath == "" {
				return printRefusal(cmd, options.format, clierror.New("SW_TRANSFER_PATH_UNSAFE", "guest path is required"))
			}
			opArgs := map[string]any{
				"artifact_id": artifactID,
				"instance":    inst,
				"machine":     machine,
				"path":        guestPath,
			}
			if rawMode := strings.TrimSpace(modeText); rawMode != "" {
				parsed, parseErr := strconv.ParseUint(rawMode, 8, 32)
				if parseErr != nil || parsed > 0o777 {
					return printRefusal(cmd, options.format, clierror.New("SW_TRANSFER_PATH_UNSAFE", fmt.Sprintf("invalid octal --mode %q (expected 0000..0777)", rawMode)))
				}
				opArgs["mode"] = uint32(parsed)
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			op, err := submitAndFollowUp(cmd, options, access, capability.ArtifactsMaterializeV1, "", noWait, opArgs)
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			if noWait {
				return renderOperationRecord(cmd, options, op)
			}
			if op.State != contract.OperationStateSucceeded {
				return printRefusal(cmd, options.format, operationFailureError(op))
			}
			return renderOperation(cmd, options, op)
		},
	}
	cmd.Flags().StringVar(&modeText, "mode", "", "Optional POSIX permission mode in octal (e.g. 0644 or 0755)")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return immediately after submitting artifacts.materialize.v1")
	return cmd
}

func newArtifactsRetireCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var noWait bool
	cmd := &cobra.Command{
		Use:   "retire <artifact-id>",
		Short: "Retire and unlink a Context-owned artefact from durable storage",
		Args:  cobra.ExactArgs(1),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			artifactID := strings.TrimSpace(args[0])
			if !isValidOffloadArtifactID(artifactID) {
				return printRefusal(cmd, options.format, clierror.New("SW_RUN_ARTIFACT_INVALID", fmt.Sprintf("invalid artifact_id %q", artifactID)))
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			op, err := submitAndFollowUp(cmd, options, access, capability.ArtifactsRetireV1, "", noWait, map[string]any{
				"artifact_id": artifactID,
			})
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			if noWait {
				return renderOperationRecord(cmd, options, op)
			}
			if op.State != contract.OperationStateSucceeded {
				return printRefusal(cmd, options.format, operationFailureError(op))
			}
			if row, ok := decodeArtifactRowFromResult(op.Result); ok {
				return renderArtifactRow(cmd, options, row)
			}
			return renderOperation(cmd, options, op)
		},
	}
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return immediately after submitting artifacts.retire.v1")
	return cmd
}

func splitInstanceMachine(raw string) (instance, machine string, err error) {
	inst, mach, ok := strings.Cut(strings.TrimSpace(raw), "/")
	inst = strings.TrimSpace(inst)
	mach = strings.TrimSpace(mach)
	if !ok || inst == "" || mach == "" || strings.Contains(mach, "/") {
		return "", "", clierror.New("SW_MACHINE_NAME_INVALID", fmt.Sprintf("expected <instance>/<machine>, got %q", raw))
	}
	return inst, mach, nil
}

func decodeArtifactRowFromResult(res *map[string]any) (artifactViewRow, bool) {
	if res == nil || len(*res) == 0 {
		return artifactViewRow{}, false
	}
	raw, err := json.Marshal(*res)
	if err != nil {
		return artifactViewRow{}, false
	}
	var wrap struct {
		Artifact *artifactViewRow `json:"artifact"`
	}
	if err := json.Unmarshal(raw, &wrap); err == nil && wrap.Artifact != nil && wrap.Artifact.ArtifactID != "" {
		return *wrap.Artifact, true
	}
	var direct artifactViewRow
	if err := json.Unmarshal(raw, &direct); err == nil && direct.ArtifactID != "" {
		return direct, true
	}
	return artifactViewRow{}, false
}

func renderArtifactList(cmd *cobra.Command, options *globalOptions, rows []artifactViewRow) error {
	if options.format == output.Quiet {
		out := cmd.OutOrStdout()
		for _, r := range rows {
			_, _ = fmt.Fprintln(out, r.ArtifactID)
		}
		return nil
	}
	if encodedData(options.format) {
		return encodeOutput(cmd.OutOrStdout(), options.format, map[string]any{"artifacts": rows})
	}
	return writeArtifactsTable(cmd.OutOrStdout(), rows)
}

func writeArtifactsTable(w io.Writer, rows []artifactViewRow) error {
	if len(rows) == 0 {
		_, err := fmt.Fprintln(w, "No artefacts recorded.")
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ARTIFACT_ID\tSTATE\tSIZE\tSHA256\tMACHINE\tPATH")
	for _, r := range rows {
		shortSHA := strings.TrimPrefix(r.SHA256, "sha256:")
		if len(shortSHA) > 12 {
			shortSHA = shortSHA[:12]
		}
		target := r.Machine
		if r.Instance != "" && r.Machine != "" {
			target = r.Instance + "/" + r.Machine
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\n",
			r.ArtifactID, r.State, r.SizeBytes, shortSHA, target, r.Path)
	}
	return tw.Flush()
}

func renderArtifactRow(cmd *cobra.Command, options *globalOptions, row artifactViewRow) error {
	if options.format == output.Quiet {
		_, err := fmt.Fprintln(cmd.OutOrStdout(), row.ArtifactID)
		return err
	}
	if encodedData(options.format) {
		return encodeOutput(cmd.OutOrStdout(), options.format, row)
	}
	tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintf(tw, "artifact_id\t%s\n", row.ArtifactID)
	_, _ = fmt.Fprintf(tw, "state\t%s\n", row.State)
	_, _ = fmt.Fprintf(tw, "size_bytes\t%d\n", row.SizeBytes)
	_, _ = fmt.Fprintf(tw, "sha256\t%s\n", row.SHA256)
	_, _ = fmt.Fprintf(tw, "path\t%s\n", row.Path)
	if row.Instance != "" {
		_, _ = fmt.Fprintf(tw, "instance\t%s\n", row.Instance)
	}
	if row.Machine != "" {
		_, _ = fmt.Fprintf(tw, "machine\t%s\n", row.Machine)
	}
	return tw.Flush()
}

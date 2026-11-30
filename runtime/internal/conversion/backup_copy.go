package conversion

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

var ErrBackupCopy = errors.New("backup copy requires matching source evidence, a generic VM archive and an unchanged private workspace")

var backupDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)
var backupName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

// BackupCopyRequest binds an approved archive to one captured source. BudgetBytes
// bounds destination archive plus logical disks, without credit for sparse data.
// It neither reserves capacity nor establishes the fleet's export peak budget.
type BackupCopyRequest struct {
	Inventory     Inventory `json:"inventory"`
	Project       string    `json:"project"`
	SourceUUID    string    `json:"source_uuid"`
	ArchiveSHA256 string    `json:"archive_sha256"`
	BudgetBytes   int64     `json:"budget_bytes"`
}

type BackupDiskCopy struct {
	Snapshot string `json:"snapshot,omitempty"`
	File     string `json:"file"`
	Bytes    int64  `json:"bytes"`
	SHA256   string `json:"sha256"`
}

// BackupCopy acknowledges copied bytes only. Guest adaptation, filesystem and
// application checks, source fencing and runtime admission remain separate.
type BackupCopy struct {
	Stage           string           `json:"stage"`
	SourceHost      string           `json:"source_host"`
	Project         string           `json:"project"`
	Source          Machine          `json:"source"`
	InventorySHA256 string           `json:"inventory_sha256"`
	ArchiveSHA256   string           `json:"archive_sha256"`
	ArchiveBytes    int64            `json:"archive_bytes"`
	Disks           []BackupDiskCopy `json:"disks"`
}

func (q BackupCopyRequest) source() (Machine, error) {
	if q.Inventory.Schema != InventorySchema || q.Inventory.Source != "incus-local" || q.Inventory.CapturedAt.IsZero() || q.Inventory.Server.Name == "" || !backupDigest.MatchString(q.ArchiveSHA256) || q.BudgetBytes <= 16<<20 {
		return Machine{}, ErrBackupCopy
	}
	var found []Machine
	for _, project := range q.Inventory.Projects {
		if project.Name == q.Project {
			for _, machine := range project.Machines {
				if machine.UUID == q.SourceUUID && machine.UUID != "" {
					found = append(found, machine)
				}
			}
		}
	}
	if len(found) != 1 {
		return Machine{}, ErrBackupCopy
	}
	m := found[0]
	if !backupName.MatchString(m.Name) || m.Type != "virtual-machine" || m.State != "stopped" || m.Stateful || m.Ephemeral || m.CPU == "" || m.Memory == "" || !rootOnly(m.Devices) {
		return Machine{}, ErrBackupCopy
	}
	seen := map[string]bool{}
	for _, s := range m.Snapshots {
		if !backupName.MatchString(s.Name) || seen[s.Name] || s.Stateful || !rootOnly(s.Devices) {
			return Machine{}, ErrBackupCopy
		}
		seen[s.Name] = true
	}
	return m, nil
}

func rootOnly(devices []Device) bool {
	roots := 0
	for _, d := range devices {
		if d.Type != "disk" && d.Type != "nic" {
			return false
		}
		if d.Type == "disk" {
			if d.Path != "/" || d.Source != "" || d.Pool == "" || d.Opaque || d.ReadOnly == "true" {
				return false
			}
			roots++
		}
	}
	return roots == 1
}

// PrepareBackupCopy retains the original tar/gzip archive, including configuration
// metadata, and copies every declared generic raw root/snapshot image. No archive
// metadata is extracted, mounted or executed on the host. Retried writes compare
// existing prefixes and never replace conflicting evidence.
func PrepareBackupCopy(ctx context.Context, archive, directory string, q BackupCopyRequest) (BackupCopy, error) {
	m, err := q.source()
	if err != nil {
		return BackupCopy{}, fmt.Errorf("review source inventory: %w", err)
	}
	w, err := openCopyWorkspace(directory, q)
	if err != nil {
		return BackupCopy{}, fmt.Errorf("open copy workspace: %w", err)
	}
	defer w.close()
	file, err := w.archive(ctx, archive, q.ArchiveSHA256, q.BudgetBytes)
	if err != nil {
		return BackupCopy{}, fmt.Errorf("retain approved source archive: %w", err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return BackupCopy{}, err
	}
	raw, err := json.Marshal(q.Inventory)
	if err != nil {
		return BackupCopy{}, err
	}
	result := BackupCopy{Stage: "copied", SourceHost: q.Inventory.Server.Name, Project: q.Project, Source: m, InventorySHA256: copyDigest(raw), ArchiveSHA256: q.ArchiveSHA256, ArchiveBytes: info.Size()}
	if err := w.scan(ctx, file, q, &result); err != nil {
		return BackupCopy{}, fmt.Errorf("inspect archive and copy disks: %w", err)
	}
	if err := w.finishFile(file, "source.backup"); err != nil {
		return BackupCopy{}, err
	}
	if err := w.publishJSON("copy.json", result); err != nil {
		return BackupCopy{}, err
	}
	return result, nil
}

func copyDigest(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }

type backupIndex struct {
	Name      string   `yaml:"name"`
	Type      string   `yaml:"type"`
	Optimized *bool    `yaml:"optimized"`
	Snapshots []string `yaml:"snapshots"`
	Config    struct {
		Instance struct {
			Name           string            `yaml:"name"`
			Config         map[string]string `yaml:"config"`
			ExpandedConfig map[string]string `yaml:"expanded_config"`
		} `yaml:"container"`
	} `yaml:"config"`
}

func checkBackupIndex(raw []byte, m Machine) error {
	var index backupIndex
	if err := yaml.Unmarshal(raw, &index); err != nil {
		return ErrBackupCopy // Do not echo potentially private configuration.
	}
	config := index.Config.Instance.Config
	effective := index.Config.Instance.ExpandedConfig
	if effective == nil {
		effective = config
	}
	if index.Name != m.Name || index.Type != "virtual-machine" || index.Optimized == nil || *index.Optimized || index.Config.Instance.Name != m.Name || config["volatile.uuid"] != m.UUID || effective["limits.cpu"] != m.CPU || effective["limits.memory"] != m.Memory {
		return ErrBackupCopy
	}
	want := make([]string, 0, len(m.Snapshots))
	for _, s := range m.Snapshots {
		want = append(want, s.Name)
	}
	slices.Sort(want)
	slices.Sort(index.Snapshots)
	if !slices.Equal(want, index.Snapshots) {
		return ErrBackupCopy
	}
	return nil
}

func (w *copyWorkspace) scan(ctx context.Context, file *os.File, q BackupCopyRequest, result *BackupCopy) error {
	hash := sha256.New()
	input := bufio.NewReader(io.TeeReader(file, hash))
	var stream io.Reader = input
	if magic, _ := input.Peek(2); len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gzipReader, err := gzip.NewReader(input)
		if err != nil {
			return ErrBackupCopy
		}
		defer func() { _ = gzipReader.Close() }()
		stream = gzipReader
	}
	counted := &copyCountReader{input: stream}
	reader := tar.NewReader(counted)
	disks := map[string]string{"backup/virtual-machine.img": ""}
	for _, s := range result.Source.Snapshots {
		disks["backup/virtual-machine-snapshots/"+s.Name+".img"] = s.Name
	}
	seen := map[string]bool{}
	var index []byte
	used, metadata := result.ArchiveBytes+(16<<20), int64(0)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		before := counted.bytes
		h, err := reader.Next()
		if errors.Is(err, io.EOF) {
			if counted.bytes-before < 1024 || !allZero(counted.tail[:]) {
				return ErrBackupCopy
			}
			break
		}
		if err != nil {
			return ErrBackupCopy
		}
		name := strings.TrimSuffix(h.Name, "/")
		if path.Clean(name) != name || !strings.HasPrefix(name, "backup/") && name != "backup" || strings.ContainsAny(name, "\\\x00") || len(name) > 4096 || seen[name] || len(seen) >= 100000 {
			return ErrBackupCopy
		}
		seen[name] = true
		if snapshot, disk := disks[name]; disk {
			if h.Typeflag != tar.TypeReg || h.Size < 512 || h.Size%512 != 0 || h.Size > q.BudgetBytes-used || h.Linkname != "" {
				return ErrBackupCopy
			}
			used += h.Size
			target := "root.raw"
			if snapshot != "" {
				target = "snapshot-" + snapshot + ".raw"
			}
			diskCopy, err := w.disk(ctx, reader, target, h.Size)
			if err != nil {
				return err
			}
			diskCopy.Snapshot = snapshot
			result.Disks = append(result.Disks, diskCopy)
			continue
		}
		if name != "backup" && name != "backup/index.yaml" && name != "backup/virtual-machine-snapshots" && name != "backup/virtual-machine" && !strings.HasPrefix(name, "backup/virtual-machine/") && !snapshotMetadata(name, result.Source) {
			return ErrBackupCopy
		}
		if h.Size < 0 || h.Size > 256<<20-metadata {
			return ErrBackupCopy
		}
		metadata += h.Size
		if name == "backup/index.yaml" {
			if h.Typeflag != tar.TypeReg || h.Size > 8<<20 {
				return ErrBackupCopy
			}
			index, err = io.ReadAll(reader)
		} else {
			_, err = io.Copy(io.Discard, &copyContextReader{ctx: ctx, input: reader})
		}
		if err != nil {
			return ErrBackupCopy
		}
	}
	if err := checkBackupIndex(index, result.Source); err != nil || len(result.Disks) != len(disks) {
		return ErrBackupCopy
	}
	// Finish gzip checksums and require any tar padding to be bounded zeroes.
	padding, err := io.ReadAll(io.LimitReader(&copyContextReader{ctx: ctx, input: counted}, (1<<20)+1))
	if err != nil || len(padding) > 1<<20 || !allZero(padding) {
		return ErrBackupCopy
	}
	if _, err := io.Copy(io.Discard, input); err != nil || hex.EncodeToString(hash.Sum(nil)) != q.ArchiveSHA256 {
		return ErrBackupCopy
	}
	slices.SortFunc(result.Disks, func(a, b BackupDiskCopy) int { return strings.Compare(a.Snapshot, b.Snapshot) })
	return w.checkMembers(*result)
}

func snapshotMetadata(name string, source Machine) bool {
	for _, s := range source.Snapshots {
		prefix := "backup/virtual-machine-snapshots/" + s.Name
		if name == prefix || strings.HasPrefix(name, prefix+"/") {
			return true
		}
	}
	return false
}

func (w *copyWorkspace) checkMembers(result BackupCopy) error {
	allowed := map[string]bool{".lock": true, "intent.json": true, "source.backup": true, "copy.json": true, "copy.json.partial": true}
	for _, disk := range result.Disks {
		allowed[disk.File] = true
	}
	entries, err := fs.ReadDir(w.root.FS(), ".")
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !allowed[e.Name()] || e.IsDir() {
			return ErrBackupCopy
		}
	}
	return nil
}

type copyContextReader struct {
	ctx   context.Context
	input io.Reader
}

type copyCountReader struct {
	input io.Reader
	bytes int64
	tail  [1024]byte
}

func (r *copyCountReader) Read(p []byte) (int, error) {
	n, err := r.input.Read(p)
	if n >= len(r.tail) {
		copy(r.tail[:], p[n-len(r.tail):n])
	} else if n > 0 {
		copy(r.tail[:], r.tail[n:])
		copy(r.tail[len(r.tail)-n:], p[:n])
	}
	r.bytes += int64(n)
	return n, err
}

func (r *copyContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.input.Read(p)
}

func allZero(data []byte) bool {
	return bytes.Count(data, []byte{0}) == len(data)
}

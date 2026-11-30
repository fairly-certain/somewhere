// Package runtimebackup owns the portable Linux disk/archive representation.
// Integrity checks do not certify complete source discovery, a boot or recovery.
package runtimebackup

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"time"
)

const ChunkBytes = 4 << 20
const maxManifestBytes = 1 << 20
const maxVolumeBytes = int64(65536) << 30
const maxArtifactBytes = int64(16) << 30
const magic = "FORGEBKP\x01"

var ErrArchive = errors.New("portable backup is incomplete or differs from its checked representation")
var idPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)
var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
var userPattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,30}$`)

type Machine struct {
	SourceID      string `json:"source_id"`
	Name          string `json:"name"`
	Architecture  string `json:"architecture"`
	CPUs          uint32 `json:"cpus"`
	MemoryMiB     uint32 `json:"memory_mib"`
	GuestUser     string `json:"guest_user"`
	GuestProtocol int    `json:"guest_protocol"`
	KernelRelease string `json:"kernel_release"`
}
type Volume struct {
	ID         string `json:"id"`
	Role       string `json:"role"`
	SourceGUID string `json:"source_guid"`
	Bytes      int64  `json:"bytes"`
}

// Artifact carries an entire original runtimeimage bundle, not a host path.
// Import must still apply the target runtime's approved artifact catalog.
type Artifact struct {
	Kind           string `json:"kind"`
	ManifestSHA256 string `json:"manifest_sha256"`
	Bytes          int64  `json:"bytes"`
}
type Manifest struct {
	Schema     int            `json:"schema"`
	ID         string         `json:"id"`
	CapturedAt time.Time      `json:"captured_at"`
	Machine    Machine        `json:"machine"`
	Artifacts  []Artifact     `json:"artifacts"`
	Volumes    []Volume       `json:"volumes"`
	Storage    *StorageLayout `json:"storage,omitempty"`
}
type Member struct {
	Name   string `json:"name"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}
type Receipt struct {
	Manifest      Manifest `json:"manifest"`
	ArchiveSHA256 string   `json:"archive_sha256"`
	ArchiveBytes  int64    `json:"archive_bytes"`
	Members       []Member `json:"members"`
}

// Validate checks the complete declared shape before a receiver reserves space
// or writes bytes. Actual archive integrity still requires Verify or Receive.
func (r Receipt) Validate() error {
	limit, err := r.Manifest.ArchiveLimit()
	if err != nil || !digestPattern.MatchString(r.ArchiveSHA256) || r.ArchiveBytes < 1 || r.ArchiveBytes > limit {
		return ErrArchive
	}
	members, err := r.Manifest.members()
	if err != nil || len(members) != len(r.Members) {
		return ErrArchive
	}
	for i, member := range members {
		actual := r.Members[i]
		if member.Name != actual.Name || member.Bytes != actual.Bytes || !digestPattern.MatchString(actual.SHA256) {
			return ErrArchive
		}
	}
	return nil
}

type seal struct {
	ManifestSHA256 string   `json:"manifest_sha256"`
	StreamSHA256   string   `json:"stream_sha256"`
	Members        []Member `json:"members"`
}

func (m Manifest) members() ([]Member, error) {
	machine := m.Machine
	if m.Schema != 1 && m.Schema != 2 || !idPattern.MatchString(m.ID) || m.CapturedAt.IsZero() || len(m.Artifacts) != 3 || len(m.Volumes) < 1 || len(m.Volumes) > 128 {
		return nil, ErrArchive
	}
	if err := m.validateStorage(); err != nil {
		return nil, err
	}
	if !idPattern.MatchString(machine.SourceID) || !namePattern.MatchString(machine.Name) || (machine.Architecture != "amd64" && machine.Architecture != "arm64") {
		return nil, ErrArchive
	}
	if machine.CPUs < 1 || machine.CPUs > 32 || machine.MemoryMiB < 128 || machine.MemoryMiB > 1<<20 {
		return nil, ErrArchive
	}
	if !userPattern.MatchString(machine.GuestUser) || machine.GuestUser == "root" || machine.GuestProtocol != 1 || len(machine.KernelRelease) < 1 || len(machine.KernelRelease) > 128 {
		return nil, ErrArchive
	}
	result := []Member{}
	for i, kind := range []string{"image", "kernel", "vmm"} {
		a := m.Artifacts[i]
		if a.Kind != kind || !digestPattern.MatchString(a.ManifestSHA256) || a.Bytes < 1 || a.Bytes > maxArtifactBytes {
			return nil, ErrArchive
		}
		result = append(result, Member{Name: "artifacts/" + kind + ".tar", Bytes: a.Bytes})
	}
	ids, guids := map[string]bool{}, map[string]bool{}
	var total int64
	for i, v := range m.Volumes {
		guid, err := strconv.ParseUint(v.SourceGUID, 10, 64)
		if !idPattern.MatchString(v.ID) || ids[v.ID] || err != nil || guid == 0 || strconv.FormatUint(guid, 10) != v.SourceGUID || guids[v.SourceGUID] {
			return nil, ErrArchive
		}
		if v.Bytes < 512 || v.Bytes%512 != 0 || v.Bytes > maxVolumeBytes || m.Schema == 1 && v.Bytes > maxVolumeBytes-total {
			return nil, ErrArchive
		}
		if i == 0 && v.Role != "root" || i > 0 && v.Role != "data" {
			return nil, ErrArchive
		}
		if i > 1 && v.ID <= m.Volumes[i-1].ID {
			return nil, ErrArchive
		}
		ids[v.ID], guids[v.SourceGUID] = true, true
		total += v.Bytes
		result = append(result, Member{Name: "volumes/" + v.ID + ".raw", Bytes: v.Bytes})
	}
	return result, nil
}
func decode(raw []byte, value any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(value); err != nil {
		return ErrArchive
	}
	if err := d.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ErrArchive
	}
	return nil
}
func manifestBytes(m Manifest) ([]byte, error) {
	if _, err := m.members(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(m)
	if err != nil || len(raw) > maxManifestBytes {
		return nil, ErrArchive
	}
	return raw, nil
}

// ArchiveLimit bounds archives produced by this format's writer. Runtime space
// admission includes staging separately and must still retain host headroom.
func (m Manifest) ArchiveLimit() (int64, error) {
	members, err := m.members()
	if err != nil {
		return 0, err
	}
	total := int64(2*maxManifestBytes + len(magic) + 9)
	for _, member := range members {
		total += member.Bytes + (member.Bytes+ChunkBytes-1)/ChunkBytes*frameHeaderBytes
	}
	return total, nil
}

package machined

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc32"
)

// CleanRoot describes checked ext4 shutdown metadata, not a full filesystem
// scan or an application consistency certificate. No volume is mounted or repaired.
type CleanRoot struct {
	UUID             string `json:"uuid" yaml:"uuid"`
	Bytes            int64  `json:"bytes" yaml:"bytes"`
	BlockSize        uint32 `json:"block_size" yaml:"block_size"`
	SuperblockSHA256 string `json:"superblock_sha256" yaml:"superblock_sha256"`
}

var errUncleanRoot = errors.New("root lacks supported clean ext4 shutdown metadata")

// Offsets and CRC32C semantics follow the ext4 on-disk superblock contract:
// https://docs.kernel.org/filesystems/ext4/super.html
func inspectExt4Superblock(data []byte, capacity int64) (CleanRoot, error) {
	var result CleanRoot
	if len(data) != 1024 || capacity <= 0 {
		return result, errUncleanRoot
	}
	u16 := func(offset int) uint16 { return binary.LittleEndian.Uint16(data[offset:]) }
	u32 := func(offset int) uint32 { return binary.LittleEndian.Uint32(data[offset:]) }
	compat, incompat, readonly := u32(0x5c), u32(0x60), u32(0x64)
	// Require an internal journal, metadata checksum, clean unmount and no
	// recovery/orphan/error indication. Admit only understood incompat features.
	if u16(0x38) != 0xef53 || u16(0x3a) != 1 || compat&4 == 0 || incompat & ^uint32(0x22c2) != 0 || readonly&0x400 == 0 || readonly&0x10000 != 0 || u32(0xe0) == 0 || u32(0xe4) != 0 || u32(0xe8) != 0 || u32(0x194) != 0 || data[0x175] != 1 || u32(0x18) > 6 {
		return result, errUncleanRoot
	}
	if u32(0x3fc) != ^crc32.Checksum(data[:0x3fc], crc32.MakeTable(crc32.Castagnoli)) {
		return result, errUncleanRoot
	}
	blockSize := uint32(1024) << u32(0x18)
	blocks := uint64(u32(4))
	if incompat&0x80 != 0 {
		blocks |= uint64(u32(0x150)) << 32
	} else if u32(0x150) != 0 {
		return result, errUncleanRoot
	}
	if blocks != uint64(capacity)/uint64(blockSize) || capacity%int64(blockSize) != 0 || u32(0) == 0 || u32(0xe0) >= u32(0) {
		return result, errUncleanRoot
	}
	uuid := hex.EncodeToString(data[0x68:0x78])
	if uuid == "00000000000000000000000000000000" {
		return result, errUncleanRoot
	}
	digest := sha256.Sum256(data)
	return CleanRoot{UUID: uuid, Bytes: capacity, BlockSize: blockSize, SuperblockSHA256: hex.EncodeToString(digest[:])}, nil
}

func (n nativeDisks) InspectCleanRoot(ctx context.Context, store StoragePool, template diskOrigin, root RootDisk) (CleanRoot, error) {
	if _, err := n.InspectRoot(ctx, store, template, root); err != nil {
		return CleanRoot{}, err
	}
	name, err := rootVolumeName(n.storage.pool, root)
	if err != nil {
		return CleanRoot{}, err
	}
	device, err := n.openVolume(ctx, name, root.CapacityBytes, volumeReadExclusive)
	if err != nil {
		return CleanRoot{}, err
	}
	defer func() { _ = device.Close() }()
	// The descriptor pins the device. Recheck the physical lineage after opening.
	if _, err := n.InspectRoot(ctx, store, template, root); err != nil {
		return CleanRoot{}, err
	}
	data := make([]byte, 1024)
	if _, err := device.ReadAt(data, 1024); err != nil {
		return CleanRoot{}, err
	}
	return inspectExt4Superblock(data, root.CapacityBytes)
}

// InspectCleanData pins the checked owned device before reading its ext4
// shutdown metadata. It does not mount, repair or change ZFS properties.
func (n nativeDisks) InspectCleanData(ctx context.Context, store StoragePool, volume DataVolume) (CleanRoot, error) {
	if _, err := n.InspectDataVolume(ctx, store, volume); err != nil {
		return CleanRoot{}, err
	}
	name, err := dataVolumeName(n.storage.pool, volume)
	if err != nil {
		return CleanRoot{}, err
	}
	device, err := n.openVolume(ctx, name, volume.CapacityBytes, volumeReadExclusive)
	if err != nil {
		return CleanRoot{}, err
	}
	defer func() { _ = device.Close() }()
	if _, err := n.InspectDataVolume(ctx, store, volume); err != nil {
		return CleanRoot{}, err
	}
	data := make([]byte, 1024)
	if _, err := device.ReadAt(data, 1024); err != nil {
		return CleanRoot{}, err
	}
	return inspectExt4Superblock(data, volume.CapacityBytes)
}

func validCleanFilesystem(fs CleanRoot, capacity int64) bool {
	return importIDPattern.MatchString(fs.UUID) && fs.UUID != "00000000000000000000000000000000" && artifactDigestPattern.MatchString(fs.SuperblockSHA256) && fs.Bytes == capacity && capacity > 0 && fs.BlockSize >= 1024 && fs.BlockSize <= 65536 && fs.BlockSize&(fs.BlockSize-1) == 0 && capacity%int64(fs.BlockSize) == 0
}

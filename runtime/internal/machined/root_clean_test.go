package machined

import (
	"encoding/binary"
	"hash/crc32"
	"os"
	"testing"
)

// The binary fixture is the 1024-byte superblock of a 32 MiB ext4 filesystem
// made by /sbin/mkfs.ext4 -b 4096 -O metadata_csum with a fixed UUID. It gives
// checksum/offset semantics an independent producer, without invoking mkfs in CI.
func TestCleanRootReadsExt4ContractAndRejectsDirtyOrUnsupportedMetadata(t *testing.T) {
	t.Parallel()
	clean, err := os.ReadFile("testdata/ext4/clean-superblock.bin")
	if err != nil {
		t.Fatal(err)
	}
	observed, err := inspectExt4Superblock(clean, 32<<20)
	if err != nil || observed.UUID != "11111111222233334444555555555555" || observed.Bytes != 32<<20 || observed.BlockSize != 4096 {
		t.Fatal("rejected independent clean ext4 fixture", observed, err)
	}
	for _, failure := range []string{"state", "recovery", "external-journal", "orphan", "orphan-file", "errors", "unsupported-feature", "checksum", "geometry", "capacity", "truncated"} {
		t.Run(failure, func(t *testing.T) {
			t.Parallel()
			data := append([]byte(nil), clean...)
			capacity := int64(32 << 20)
			set := func(offset int, value uint32) { binary.LittleEndian.PutUint32(data[offset:], value) }
			switch failure {
			case "state":
				data[0x3a] = 3
			case "recovery":
				data[0x60] |= 4
			case "external-journal":
				set(0xe4, 1)
			case "orphan":
				set(0xe8, 12)
			case "orphan-file":
				data[0x66] |= 1
			case "errors":
				set(0x194, 1)
			case "unsupported-feature":
				data[0x63] |= 0x80
			case "geometry":
				set(4, 8193)
			case "capacity":
				capacity++
			case "checksum":
				data[0x70] ^= 1
			case "truncated":
				data = data[:1000]
			}
			// Recompute CRC for semantic damage so another guard cannot mask
			// a missing recovery, geometry or error-state check.
			if failure != "checksum" && failure != "truncated" {
				set(0x3fc, ^crc32.Checksum(data[:0x3fc], crc32.MakeTable(crc32.Castagnoli)))
			}
			if _, err := inspectExt4Superblock(data, capacity); err == nil {
				t.Fatal("accepted unsafe filesystem metadata", failure)
			}
		})
	}
}

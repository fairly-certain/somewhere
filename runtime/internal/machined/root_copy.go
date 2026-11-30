package machined

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
)

// RootCopyEvidence records a fully checked copy when Bytes and SHA256 are set.
// WrittenBytes can also describe work before an interrupted copy.
type RootCopyEvidence struct {
	Bytes        int64  `json:"bytes" yaml:"bytes"`
	WrittenBytes int64  `json:"written_bytes" yaml:"written_bytes"`
	SHA256       string `json:"sha256" yaml:"sha256"`
}

// copyRootBytes replaces complete logical contents, including differing zero
// ranges. Unlike sparse-file creation, an existing block device retains old
// bytes when writes are skipped. A second full read verifies the flushed copy.
func copyRootBytes(ctx context.Context, source, destination *os.File, capacity int64) (RootCopyEvidence, error) {
	return copyRootBytesChecked(ctx, source, destination, capacity, "")
}

// An approved checksum comes from the already verified portable member. The
// complete flushed destination is still hashed and compared with that checksum.
func copyRootBytesChecked(ctx context.Context, source, destination *os.File, capacity int64, approved string) (RootCopyEvidence, error) {
	result := RootCopyEvidence{}
	if capacity <= 0 || capacity > 65536<<30 || approved != "" && !artifactDigestPattern.MatchString(approved) {
		return result, errors.New("invalid root copy capacity")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	sourceInfo, err := source.Stat()
	if err != nil {
		return result, err
	}
	destinationInfo, err := destination.Stat()
	if err != nil {
		return result, err
	}
	if os.SameFile(sourceInfo, destinationInfo) {
		return result, errors.New("root copy source and destination are the same device")
	}
	const bufferBytes = 8 << 20
	input, previous := make([]byte, bufferBytes), make([]byte, bufferBytes)
	digest := sha256.New()
	for offset := int64(0); offset < capacity; {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		length := min(int64(bufferBytes), capacity-offset)
		block, current := input[:length], previous[:length]
		if _, err := source.ReadAt(block, offset); err != nil {
			return result, err
		}
		if _, err := destination.ReadAt(current, offset); err != nil {
			return result, err
		}
		if approved == "" {
			_, _ = digest.Write(block)
		}
		if !bytes.Equal(block, current) {
			n, err := destination.WriteAt(block, offset)
			result.WrittenBytes += int64(n)
			if err != nil {
				return result, err
			}
			if int64(n) != length {
				return result, io.ErrShortWrite
			}
		}
		offset += length
	}
	if err := destination.Sync(); err != nil {
		return result, err
	}
	verified := sha256.New()
	for offset := int64(0); offset < capacity; {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		length := min(int64(bufferBytes), capacity-offset)
		block := input[:length]
		if _, err := destination.ReadAt(block, offset); err != nil {
			return result, err
		}
		_, _ = verified.Write(block)
		offset += length
	}
	actual := hex.EncodeToString(verified.Sum(nil))
	if approved == "" {
		approved = hex.EncodeToString(digest.Sum(nil))
	}
	if actual != approved {
		return result, errors.New("restored root differs from its complete source digest")
	}
	result.Bytes, result.SHA256 = capacity, actual
	return result, nil
}

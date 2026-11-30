package machined

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func rootCopyFile(t *testing.T, name string, data []byte) *os.File {
	t.Helper()
	file, err := os.OpenFile(filepath.Join(t.TempDir(), name), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	if _, err := file.Write(data); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestRootCopyReplacesZeroRangesAndChecksCompleteContents(t *testing.T) {
	data := make([]byte, (1<<20)+17)
	copy(data[511:], "retained checkpoint bytes")
	source := rootCopyFile(t, "source", data)
	destination := rootCopyFile(t, "destination", bytes.Repeat([]byte{0xff}, len(data)))
	result, err := copyRootBytes(t.Context(), source, destination, int64(len(data)))
	digest := sha256.Sum256(data)
	if err != nil || result.Bytes != int64(len(data)) || result.WrittenBytes != int64(len(data)) || result.SHA256 != hex.EncodeToString(digest[:]) {
		t.Fatal("root copy did not attest to the complete source", result, err)
	}
	actual := make([]byte, len(data))
	if _, err := destination.ReadAt(actual, 0); err != nil || !bytes.Equal(data, actual) {
		t.Fatal("zero ranges retained old destination bytes", err)
	}
	replayed, err := copyRootBytes(t.Context(), source, destination, int64(len(data)))
	if err != nil || replayed.WrittenBytes != 0 || replayed.SHA256 != result.SHA256 {
		t.Fatal("unchanged data caused writes or changed the content digest", replayed, err)
	}
}

func TestRootCopyDoesNotAcknowledgePartialSourceAndCanRetry(t *testing.T) {
	const capacity = 16 << 20
	source := rootCopyFile(t, "source", bytes.Repeat([]byte{0x3a}, (8<<20)+17))
	destination := rootCopyFile(t, "destination", bytes.Repeat([]byte{0xff}, capacity))
	partial, err := copyRootBytes(t.Context(), source, destination, capacity)
	if !errors.Is(err, io.EOF) || partial.Bytes != 0 || partial.SHA256 != "" || partial.WrittenBytes == 0 {
		t.Fatal("short source became a verified complete copy", partial, err)
	}
	if err := source.Truncate(capacity); err != nil {
		t.Fatal(err)
	}
	complete, err := copyRootBytes(t.Context(), source, destination, capacity)
	if err != nil || complete.Bytes != capacity || complete.SHA256 == "" {
		t.Fatal("retry could not replace the partial copy", complete, err)
	}
	actual := make([]byte, capacity)
	if _, err := destination.ReadAt(actual, 0); err != nil {
		t.Fatal(err)
	}
	expected := make([]byte, capacity)
	if _, err := source.ReadAt(expected, 0); err != nil || !bytes.Equal(actual, expected) {
		t.Fatal("retry retained partial or old trailing data", err)
	}
}

func TestRootCopyCancellationAndSameDeviceRefuseBeforeWrite(t *testing.T) {
	source := rootCopyFile(t, "source", []byte("source"))
	destination := rootCopyFile(t, "destination", []byte("target"))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if result, err := copyRootBytes(ctx, source, destination, 6); !errors.Is(err, context.Canceled) || result.WrittenBytes != 0 {
		t.Fatal("cancelled copy wrote data", result, err)
	}
	if _, err := copyRootBytes(t.Context(), source, source, 6); err == nil {
		t.Fatal("copy accepted the same source and destination")
	}
	if _, err := copyRootBytesChecked(t.Context(), source, destination, 6, "not-a-checksum"); err == nil {
		t.Fatal("invalid approved digest reached a destination write")
	}
	actual := make([]byte, 6)
	if _, err := destination.ReadAt(actual, 0); err != nil || string(actual) != "target" {
		t.Fatal("refused operation changed the destination", err)
	}
}

// A portable member already has an approved source digest. Completion must
// attest to a new full read of the flushed destination, including on retry.
func TestApprovedRootCopyDoesNotAcknowledgeAnotherChecksum(t *testing.T) {
	t.Parallel()
	data := make([]byte, (16<<20)+17)
	copy(data[511:], "public checkpoint marker")
	copy(data[(8<<20)+3:], "second chunk marker")
	source := rootCopyFile(t, "approved-source", data)
	destination := rootCopyFile(t, "approved-destination", bytes.Repeat([]byte{0xff}, len(data)))
	wrong := sha256.Sum256([]byte("another approved member"))
	partial, err := copyRootBytesChecked(t.Context(), source, destination, int64(len(data)), hex.EncodeToString(wrong[:]))
	if err == nil || partial.Bytes != 0 || partial.SHA256 != "" {
		t.Fatal("wrong approved checksum became completed copy evidence", partial, err)
	}
	expected := sha256.Sum256(data)
	complete, err := copyRootBytesChecked(t.Context(), source, destination, int64(len(data)), hex.EncodeToString(expected[:]))
	if err != nil || complete.Bytes != int64(len(data)) || complete.SHA256 != hex.EncodeToString(expected[:]) || complete.WrittenBytes != 0 {
		t.Fatal("checked destination did not recover against the actual approved member", complete, err)
	}
	actual := make([]byte, len(data))
	if _, err := destination.ReadAt(actual, 0); err != nil || !bytes.Equal(actual, data) {
		t.Fatal("approved copy lost full logical bytes", err)
	}
}

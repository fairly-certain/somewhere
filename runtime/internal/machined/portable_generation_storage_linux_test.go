package machined

import (
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestCompleteExportSpaceCreditsAllOwnedFilesAndRefusesUndeclaredVolumes(t *testing.T) {
	t.Parallel()
	r, _, g, _, _, _ := generationExportFixture(t)
	defer func() { _ = r.Close() }()
	p, err := r.reservePortableExport(t.Context(), PortableExport{Disks: &g}, strings.Repeat("e", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	stage, err := r.openExportStage(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stage.Close() }()
	volume := p.Storage.Volumes[1]
	name := "source/volumes/" + volume.ID + ".raw"
	file, err := exportFile(stage, name, os.O_RDWR, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(volume.Bytes); err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteAt([]byte("retained partial data"), 4096); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	var allocated int64
	for _, name := range []string{".owner.json", name} {
		info, err := stage.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		allocated += info.Sys().(*syscall.Stat_t).Blocks * 512
	}
	remaining, err := r.remainingExportBytes(p)
	if err != nil || int64(remaining) != p.RequiredHostBytes-allocated || allocated <= 0 || allocated >= volume.Bytes {
		t.Fatal("complete export lost physical credit or credited sparse logical bytes", remaining, allocated, err)
	}
	unknown := "source/volumes/" + strings.Repeat("0", 32) + ".raw"
	if err := stage.WriteFile(unknown, []byte("retain unknown user data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.remainingExportBytes(p); err == nil {
		t.Fatal("complete export credited an undeclared volume")
	}
	if data, err := stage.ReadFile(unknown); err != nil || string(data) != "retain unknown user data" {
		t.Fatal("space inspection changed an undeclared file", err)
	}
}

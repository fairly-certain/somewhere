package cli

import (
	"bytes"
	"encoding/json"
	"math"
	"path/filepath"
	"strings"
	"testing"
)

func TestMobileAllocateEmulatorSlotPort(t *testing.T) {
	tests := []struct {
		slot        int
		wantConsole int
		wantADB     int
		wantErr     bool
	}{
		{slot: -1, wantErr: true},
		{slot: 0, wantConsole: 5554, wantADB: 5555},
		{slot: 1, wantConsole: 5556, wantADB: 5557},
		{slot: 15, wantConsole: 5584, wantADB: 5585},
		{slot: 16, wantConsole: 5586, wantADB: 5587},
		{slot: 17, wantConsole: 5588, wantADB: 5589},
		{slot: 63, wantConsole: 5680, wantADB: 5681},
		{slot: 64, wantErr: true},
	}
	for _, tt := range tests {
		consolePort, adbPort, err := AllocateEmulatorSlotPort(tt.slot)
		if tt.wantErr {
			if err == nil {
				t.Errorf("slot %d: expected error, got (%d, %d)", tt.slot, consolePort, adbPort)
			}
			continue
		}
		if err != nil || consolePort != tt.wantConsole || adbPort != tt.wantADB {
			t.Errorf("slot %d: got (%d, %d, %v), want (%d, %d, nil)", tt.slot, consolePort, adbPort, err, tt.wantConsole, tt.wantADB)
		}
	}
}

func TestMobileEvaluatePoolAdmission(t *testing.T) {
	tests := []struct {
		name      string
		avail     int
		reserve   int
		perEmu    int
		requested int
		wantValid bool
		wantMax   int
		wantNow   bool
		wantGroup bool
		wantReq   int
		wantRem   int
	}{
		{name: "exact-fit-one", avail: 1792, reserve: 768, perEmu: 1024, requested: 1, wantValid: true, wantMax: 1, wantNow: true, wantGroup: true, wantReq: 1792, wantRem: 0},
		{name: "group-fits-with-headroom", avail: 8192, reserve: 768, perEmu: 1024, requested: 4, wantValid: true, wantMax: 7, wantNow: true, wantGroup: true, wantReq: 4864, wantRem: 3328},
		{name: "partial-fit-not-group", avail: 2048, reserve: 768, perEmu: 1024, requested: 2, wantValid: true, wantMax: 1, wantNow: true, wantGroup: false, wantReq: 2816, wantRem: -768},
		{name: "below-reserve", avail: 512, reserve: 768, perEmu: 1024, requested: 1, wantValid: true, wantMax: 0, wantNow: false, wantGroup: false, wantReq: 1792, wantRem: -1280},
		{name: "zero-available", avail: 0, reserve: 768, perEmu: 1024, requested: 1, wantValid: true, wantMax: 0, wantNow: false, wantGroup: false, wantReq: 1792, wantRem: -1792},
		{name: "negative-available", avail: -1, reserve: 768, perEmu: 1024, requested: 1, wantValid: false},
		{name: "zero-reserve", avail: 4096, reserve: 0, perEmu: 1024, requested: 1, wantValid: false},
		{name: "zero-ram", avail: 4096, reserve: 768, perEmu: 0, requested: 1, wantValid: false},
		{name: "over-max-reserve", avail: 4096, reserve: mobileMaxRAMMiB + 1, perEmu: 1024, requested: 1, wantValid: false},
		{name: "over-max-ram", avail: 4096, reserve: 768, perEmu: mobileMaxRAMMiB + 1, requested: 1, wantValid: false},
		{name: "zero-requested", avail: 4096, reserve: 768, perEmu: 1024, requested: 0, wantValid: false},
		{name: "overflow", avail: 4096, reserve: 768, perEmu: math.MaxInt / 2, requested: 4, wantValid: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := EvaluatePoolAdmission(tt.avail, tt.reserve, tt.perEmu, tt.requested)
			if got.Valid != tt.wantValid {
				t.Fatalf("Valid=%t want %t (%+v)", got.Valid, tt.wantValid, got)
			}
			if !tt.wantValid {
				if got.Reason == "" || got.FitsNow || got.FitsGroup || got.MaxFit != 0 {
					t.Fatalf("invalid admission must explain failure and refuse fit: %+v", got)
				}
				return
			}
			if got.MaxFit != tt.wantMax || got.FitsNow != tt.wantNow || got.FitsGroup != tt.wantGroup || got.RequiredMiB != tt.wantReq || got.RemainingAfterMiB != tt.wantRem {
				t.Fatalf("got %+v, want max=%d now=%t group=%t req=%d rem=%d", got, tt.wantMax, tt.wantNow, tt.wantGroup, tt.wantReq, tt.wantRem)
			}
		})
	}
}

func TestMobileEffectiveLaunchParallelism(t *testing.T) {
	tests := []struct {
		count    int
		explicit int
		want     int
	}{
		{count: 0, explicit: 0, want: 0},
		{count: 1, explicit: 0, want: 1},
		{count: 3, explicit: 0, want: 3},
		{count: 4, explicit: 0, want: 4},
		{count: 8, explicit: 0, want: 4},
		{count: 9, explicit: 0, want: 2},
		{count: 16, explicit: 0, want: 2},
		{count: 12, explicit: 6, want: 6},
		{count: 12, explicit: 8, want: 8},
		{count: 3, explicit: 6, want: 3},
		{count: 10, explicit: -1, want: 2},
		{count: 10, explicit: 9, want: 2},
	}
	for _, tt := range tests {
		if got := EffectiveLaunchParallelism(tt.count, tt.explicit); got != tt.want {
			t.Errorf("EffectiveLaunchParallelism(%d, %d) = %d, want %d", tt.count, tt.explicit, got, tt.want)
		}
	}
}

func TestMobilePlanAndroidPool(t *testing.T) {
	plan, err := PlanAndroidPool(PoolPlanOptions{
		Count:        18,
		StartSlot:    0,
		AvailableMiB: 24576,
		ReserveMiB:   768,
		PerEmuMiB:    1024,
		Disposable:   true,
	})
	if err != nil {
		t.Fatalf("PlanAndroidPool: %v", err)
	}
	if plan.ParallelLaunches != 2 || !plan.ThrottledForBootStorm || plan.LaunchBatches != 9 || !plan.Admission.FitsGroup {
		t.Fatalf("unexpected plan summary: %+v", plan)
	}
	if len(plan.Slots) != 18 {
		t.Fatalf("got %d slots, want 18", len(plan.Slots))
	}
	if plan.Slots[0].Serial != "emulator-5554" || plan.Slots[0].BridgePort != 27183 || plan.Slots[0].StateDir != "~/.local/state/sw-android" {
		t.Fatalf("slot 0 mismatch: %+v", plan.Slots[0])
	}
	if plan.Slots[15].Serial != "emulator-5584" || plan.Slots[16].Serial != "emulator-5586" || plan.Slots[16].BridgePort != 27199 || plan.Slots[16].StateDir != "~/.local/state/sw-android/slot-16" {
		t.Fatalf("slot boundary mismatch: slot15=%+v slot16=%+v", plan.Slots[15], plan.Slots[16])
	}
	seenConsole, seenADB, seenBridge, seenDir := map[int]bool{}, map[int]bool{}, map[int]bool{}, map[string]bool{}
	for _, s := range plan.Slots {
		if seenConsole[s.ConsolePort] || seenADB[s.ADBPort] || seenBridge[s.BridgePort] || seenDir[s.StateDir] {
			t.Fatalf("collision detected in slot %+v", s)
		}
		if !s.ReadOnlyQuickBoot || !s.FreshBootID || !s.IsolatedRoutes || !s.IsolatedFence {
			t.Fatalf("isolation invariant broken in slot %+v", s)
		}
		seenConsole[s.ConsolePort] = true
		seenADB[s.ADBPort] = true
		seenBridge[s.BridgePort] = true
		seenDir[s.StateDir] = true
	}

	// Invalid inputs fail loudly.
	for _, bad := range []PoolPlanOptions{
		{Count: 0, AvailableMiB: 4096, ReserveMiB: 768, PerEmuMiB: 1024},
		{Count: 65, AvailableMiB: 4096, ReserveMiB: 768, PerEmuMiB: 1024},
		{Count: 2, StartSlot: 63, AvailableMiB: 4096, ReserveMiB: 768, PerEmuMiB: 1024},
		{Count: 1, StartSlot: -1, AvailableMiB: 4096, ReserveMiB: 768, PerEmuMiB: 1024},
		{Count: 2, AvailableMiB: 4096, ReserveMiB: 768, PerEmuMiB: 1024, ParallelLaunches: 9},
		{Count: 2, AvailableMiB: 4096, ReserveMiB: 0, PerEmuMiB: 1024},
	} {
		if _, err := PlanAndroidPool(bad); err == nil {
			t.Errorf("expected error for %+v", bad)
		}
	}

	// Non-disposable multi-slot emits warning rather than hard-failing.
	warnPlan, err := PlanAndroidPool(PoolPlanOptions{Count: 2, AvailableMiB: 1024, ReserveMiB: 768, PerEmuMiB: 1024, Disposable: false})
	if err != nil {
		t.Fatalf("warnPlan: %v", err)
	}
	if warnPlan.Admission.FitsGroup || len(warnPlan.Warnings) < 2 {
		t.Fatalf("expected RAM and disposable warnings, got %+v", warnPlan)
	}
}

func TestMobilePoolPlanCLI(t *testing.T) {
	root := t.TempDir()
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		cmd := NewRootCommand(Dependencies{DevRunner: &devHybridRunner{}, Out: &out, ErrOut: &out, DaemonSocket: filepath.Join(root, "absent.sock")})
		cmd.SetArgs(append([]string{"mobile", "--non-interactive"}, args...))
		err := cmd.Execute()
		return out.String(), err
	}

	stdout, err := run("-o", "json", "pool", "plan", "--count", "3", "--start-slot", "15", "--available-mib", "8192", "--ram-mib", "1024", "--reserve-mib", "768", "--disposable", "--parallel-launches", "2")
	if err != nil {
		t.Fatalf("pool plan json: %v (%s)", err, stdout)
	}
	var plan PoolPlan
	if err := json.Unmarshal([]byte(stdout), &plan); err != nil {
		t.Fatalf("decode pool plan: %v (%s)", err, stdout)
	}
	if len(plan.Slots) != 3 || plan.Slots[0].Serial != "emulator-5584" || plan.Slots[1].Serial != "emulator-5586" || plan.ParallelLaunches != 2 || plan.LaunchBatches != 2 {
		t.Fatalf("unexpected CLI plan: %+v", plan)
	}

	table, err := run("pool", "plan", "--count", "2", "--available-mib", "1024", "--disposable")
	if err != nil || !strings.Contains(table, "emulator-5554") || !strings.Contains(table, "emulator-5556") || !strings.Contains(table, "fits_group=false") {
		t.Fatalf("pool plan table: err=%v out=%s", err, table)
	}

	for _, bad := range [][]string{
		{"pool", "plan", "--available-mib", "-5"},
		{"pool", "plan", "--count", "0", "--available-mib", "4096"},
		{"pool", "plan", "--parallel-launches", "9", "--available-mib", "4096"},
		{"up", "--platform", "ios", "--reserve-mib", "1024", "--dry-run"},
		{"up", "--platform", "ios", "--disposable", "--dry-run"},
		{"up", "--reserve-mib", "0", "--dry-run"},
		{"up", "--reserve-mib", "-1", "--dry-run"},
		{"up", "--reserve-mib", "1048577", "--dry-run"},
		{"pool", "plan", "--ram-mib", "1048577", "--available-mib", "4096"},
		{"pool", "plan", "--reserve-mib", "1048577", "--available-mib", "4096"},
	} {
		if out, err := run(bad...); err == nil {
			t.Errorf("%v unexpectedly succeeded: %s", bad, out)
		}
	}

	// parseMemAvailableMiB edge cases.
	if got, err := parseMemAvailableMiB([]byte("MemTotal:       16384000 kB\nMemAvailable:    8388608 kB\n")); err != nil || got != 8192 {
		t.Fatalf("parseMemAvailableMiB: got %d err %v", got, err)
	}
	if _, err := parseMemAvailableMiB([]byte("MemTotal: 1000 kB\n")); err == nil {
		t.Fatal("expected error when MemAvailable missing")
	}

	// decodeMobileSlot rejects out-of-range slots and non-zero iOS slots.
	slot1JSON := `[{"id":"emu-5556","platform":"android","serial":"emulator-5556","boot_id":"b1","state":"ready","headless":true,"controller":"agent","adb_port":5557,"stream_port":27184,"app_package":"","apk_sha256":"","js_revision":"","updated_at":"2026-12-29T00:00:00Z"}]`
	if _, err := decodeMobileSlot(slot1JSON, "demo", "status", "android", -1); err == nil {
		t.Fatal("expected error for slot -1")
	}
	if _, err := decodeMobileSlot(slot1JSON, "demo", "status", "android", 64); err == nil {
		t.Fatal("expected error for slot 64")
	}
	if _, err := decodeMobileSlot(slot1JSON, "demo", "status", "ios", 1); err == nil {
		t.Fatal("expected error for non-zero iOS slot")
	}
}

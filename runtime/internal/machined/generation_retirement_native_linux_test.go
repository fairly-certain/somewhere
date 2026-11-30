package machined

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func retirementNativeFixture(t *testing.T) (nativeDisks, GenerationRetirementPlan, string) {
	t.Helper()
	native, cleanup, g, path := generationNativeFixture(t)
	g.Stage = "ready"
	for i := range g.Snapshots {
		g.Snapshots[i].GUID = fmt.Sprint(9001 + i)
	}
	plan := GenerationRetirementPlan{Generation: g, Store: *cleanup.Store}
	for i, s := range g.Snapshots {
		v := g.Layout.Storage.Volumes[i]
		plan.Objects = append(plan.Objects, StorageCleanupObject{ID: s.ID, Name: "forge/machines/" + v.ID + "@forge-" + s.ID, Role: "volume-checkpoint", GUID: s.GUID, Bytes: v.Bytes})
	}
	return native, plan, path
}

func retirementNativeReplies(p GenerationRetirementPlan, path string, present []bool, variant string) []runner.FakeResult {
	replies := diskParentFixture(p.Store, path, "machines")
	for i, v := range p.Generation.Layout.Storage.Volumes {
		image := p.Generation.Machine.Spec.ImageSHA256
		if v.Role == "data" {
			image = "none"
		}
		properties := map[string]string{"type": "volume", "guid": v.GUID, "volsize": fmt.Sprint(v.Bytes), "readonly": "off", "volmode": "dev", "sync": "standard", "dev.fairlycertain.somewhere:store": p.Store.ID, "dev.fairlycertain.somewhere:role": v.Role, "dev.fairlycertain.somewhere:resource": v.ID, "dev.fairlycertain.somewhere:machine": p.Generation.Machine.ID, "dev.fairlycertain.somewhere:image": image}
		if i == 0 && variant == "parent-guid" {
			properties["guid"] = "99999"
		}
		replies = append(replies, diskPropertiesFixture(properties))
	}
	lines := []string{"forge\t101\tfilesystem\t-\t-\t-"}
	for i, o := range p.Objects {
		if !present[i] {
			continue
		}
		name, guid := o.Name, o.GUID
		if i == 0 && variant == "renamed" {
			name += "-renamed"
		}
		if i == 0 && variant == "replaced" {
			guid = "99999"
		}
		lines = append(lines, fmt.Sprintf("%s\t%s\tsnapshot\t%s\t%s\t%s", name, guid, p.Generation.ID, p.Generation.Machine.ID, o.ID))
	}
	if variant == "bookmark" {
		lines = append(lines, fmt.Sprintf("forge/machines/foreign#kept\t%s\tbookmark\t-\t-\t-", p.Objects[0].GUID))
	}
	if variant == "extra-generation-object" {
		lines = append(lines, fmt.Sprintf("forge/machines/foreign@unknown\t99999\tsnapshot\t%s\t%s\t%s", p.Generation.ID, p.Generation.Machine.ID, strings.Repeat("9", 32)))
	}
	replies = append(replies, networkReplies(strings.Join(lines, "\n")+"\n")...)
	for i, o := range p.Objects {
		if !present[i] {
			continue
		}
		replies = append(replies, diskParentFixture(p.Store, path, "machines")...)
		v := p.Generation.Layout.Storage.Volumes[i]
		properties := map[string]string{"type": "snapshot", "guid": o.GUID, "volsize": fmt.Sprint(o.Bytes), "dev.fairlycertain.somewhere:store": p.Store.ID, "dev.fairlycertain.somewhere:role": "volume-checkpoint", "dev.fairlycertain.somewhere:resource": o.ID, "dev.fairlycertain.somewhere:machine": p.Generation.Machine.ID, "dev.fairlycertain.somewhere:source-volume": v.GUID, "dev.fairlycertain.somewhere:disk-generation": p.Generation.ID, "dev.fairlycertain.somewhere:storage-layout": p.Generation.Layout.ID}
		if i == 0 && variant == "snapshot-layout" {
			properties["dev.fairlycertain.somewhere:storage-layout"] = strings.Repeat("9", 32)
		}
		if i == 0 && variant == "snapshot-source" {
			properties["dev.fairlycertain.somewhere:source-volume"] = "99999"
		}
		replies = append(replies, diskPropertiesFixture(properties))
		holds := map[string]string{"clones": "-", "userrefs": "0", "defer_destroy": "off"}
		if i == 0 {
			switch variant {
			case "clone":
				holds["clones"] = "forge/machines/other"
			case "hold":
				holds["userrefs"] = "1"
			case "deferred":
				holds["defer_destroy"] = "on"
			}
		}
		replies = append(replies, diskPropertiesFixture(holds))
	}
	return replies
}

func TestNativeGenerationRetirementChecksEveryIdentityAndDependency(t *testing.T) {
	t.Parallel()
	for _, variant := range []string{"valid", "parent-guid", "renamed", "replaced", "bookmark", "extra-generation-object", "snapshot-layout", "snapshot-source", "clone", "hold", "deferred"} {
		t.Run(variant, func(t *testing.T) {
			t.Parallel()
			native, p, path := retirementNativeFixture(t)
			fake := &runner.Fake{Responses: retirementNativeReplies(p, path, []bool{true, true}, variant)}
			native.storage.runner = fake
			objects, err := native.ReviewGenerationRetirement(t.Context(), p)
			if variant == "valid" {
				if err != nil || !reflect.DeepEqual(objects, p.Objects) {
					t.Fatal("valid complete review refused or changed its objects", objects, err)
				}
			} else if err == nil {
				t.Fatal("unsafe native graph accepted", variant, objects)
			}

			for _, call := range fake.Calls {
				if len(call.Args) > 0 && call.Args[0] == "destroy" {
					t.Fatal("review or refused graph deleted storage", call)
				}
			}
		})
	}
}

func TestNativeGenerationRetirementRecoversLostDeleteAndSyncReplies(t *testing.T) {
	t.Parallel()
	native, p, path := retirementNativeFixture(t)
	replies := retirementNativeReplies(p, path, []bool{true, true}, "")
	replies = append(replies, runner.FakeResult{Err: errors.New("delete applied, reply lost")})
	first := &runner.Fake{Responses: replies}
	native.storage.runner = first
	if err := native.RemoveGenerationRetirement(t.Context(), p); err == nil {
		t.Fatal("lost reply was acknowledged")
	}
	last := first.Calls[len(first.Calls)-1]
	if last.Name != "/usr/sbin/zfs" || !reflect.DeepEqual(last.Args, []string{"destroy", p.Objects[0].Name}) || len(first.Responses) != 0 {
		t.Fatal("failure did not occur at the intended exact deletion", last)
	}
	// The first snapshot is positively absent on retry. Only its sibling may be removed.
	replies = retirementNativeReplies(p, path, []bool{false, true}, "")
	replies = append(replies, retirementNativeReplies(p, path, []bool{false, true}, "")...)
	replies = append(replies, runner.FakeResult{}, runner.FakeResult{}, runner.FakeResult{Err: errors.New("final sync reply lost")})
	second := &runner.Fake{Responses: replies}
	native.storage.runner = second
	if err := native.RemoveGenerationRetirement(t.Context(), p); err == nil {
		t.Fatal("lost final sync was acknowledged")
	}
	last = second.Calls[len(second.Calls)-1]
	if last.Name != "/usr/sbin/zpool" || !reflect.DeepEqual(last.Args, []string{"sync", "forge"}) || len(second.Responses) != 0 {
		t.Fatal("failure did not occur at the intended final sync", last)
	}
	var destroyed []string
	for _, call := range append(first.Calls, second.Calls...) {
		if len(call.Args) > 0 && call.Args[0] == "destroy" {
			if call.Name != "/usr/sbin/zfs" || len(call.Args) != 2 {
				t.Fatal("deletion widened beyond one snapshot", call)
			}
			destroyed = append(destroyed, call.Args[1])
		}
	}
	if !reflect.DeepEqual(destroyed, []string{p.Objects[0].Name, p.Objects[1].Name}) {
		t.Fatal("retry repeated deletion or selected foreign storage", destroyed)
	}
	replies = retirementNativeReplies(p, path, []bool{false, false}, "")
	replies = append(replies, retirementNativeReplies(p, path, []bool{false, false}, "")...)
	replies = append(replies, runner.FakeResult{})
	replies = append(replies, retirementNativeReplies(p, path, []bool{false, false}, "")...)
	final := &runner.Fake{Responses: replies}
	native.storage.runner = final
	if err := native.RemoveGenerationRetirement(t.Context(), p); err != nil {
		t.Fatal("positive absence could not complete durable deletion", err)
	}
	syncs := 0
	for _, call := range final.Calls {
		if len(call.Args) > 0 && call.Args[0] == "destroy" {
			t.Fatal("absent snapshot was deleted again", call)
		}
		if call.Name == "/usr/sbin/zpool" && reflect.DeepEqual(call.Args, []string{"sync", "forge"}) {
			syncs++
		}
	}
	if syncs != 1 {
		t.Fatal("recovery omitted the final durable pool sync", syncs)
	}
}

func TestNativeGenerationRetirementRechecksChangedGraphBeforeDeletion(t *testing.T) {
	t.Parallel()
	native, p, path := retirementNativeFixture(t)
	fake := &runner.Fake{Responses: retirementNativeReplies(p, path, []bool{true, true}, "")}
	native.storage.runner = fake
	if _, err := native.ReviewGenerationRetirement(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	fake.Responses = retirementNativeReplies(p, path, []bool{true, true}, "hold")
	if err := native.RemoveGenerationRetirement(t.Context(), p); err == nil {
		t.Fatal("new native hold was ignored after review")
	}
	for _, call := range fake.Calls {
		if len(call.Args) > 0 && call.Args[0] == "destroy" {
			t.Fatal("changed graph was deleted", call)
		}
	}
}

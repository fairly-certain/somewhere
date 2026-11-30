package baseinputs

import (
	"encoding/json"
	"strings"
	"testing"
)

func deliveryPlan(t *testing.T, schema int, delivery Delivery, mirror string) Plan {
	t.Helper()
	catalog := testCatalog(t)
	plan := Plan{Schema: schema, GitLabBaseURL: fixtureBase, RepositoryManifest: testManifestData, ProvisionSHA256: strings.Repeat("a", 64), Delivery: delivery, MirrorURL: mirror}
	for _, entry := range catalog.Entries() {
		plan.Repositories = append(plan.Repositories, Revision{Path: entry.Path, Branch: "master", Commit: strings.Repeat("b", 40)})
	}
	return plan
}

// A plan names exactly one delivery; a schema 1 plan is the bundle plan it was.
func TestInputPlanNamesOneDelivery(t *testing.T) {
	for _, scenario := range []struct {
		name     string
		schema   int
		delivery Delivery
		mirror   string
		valid    bool
		bundles  bool
	}{
		{"schema 1 bundles", 1, "", "", true, true},
		{"bundles", 2, DeliverBundles, "", true, true},
		{"mirror", 2, DeliverMirror, "git://172.31.240.1", true, false},
		{"mirror with a port", 2, DeliverMirror, "git://127.0.0.1:9418", true, false},
		{"schema 1 naming a delivery", 1, DeliverMirror, "git://172.31.240.1", false, false},
		{"no delivery", 2, "", "", false, false},
		{"unknown delivery", 2, "rsync", "", false, false},
		{"mirror without its URL", 2, DeliverMirror, "", false, false},
		{"bundles with a mirror URL", 2, DeliverBundles, "git://172.31.240.1", false, false},
		{"mirror by name", 2, DeliverMirror, "git://host.forge.internal", false, false},
		{"mirror with a path", 2, DeliverMirror, "git://172.31.240.1/mirrors", false, false},
		{"mirror over another protocol", 2, DeliverMirror, "https://172.31.240.1", false, false},
		{"mirror with a user", 2, DeliverMirror, "git://git@172.31.240.1", false, false},
		{"mirror on port 0", 2, DeliverMirror, "git://172.31.240.1:0", false, false},
		{"mirror on IPv6", 2, DeliverMirror, "git://[fd00::1]", false, false},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			plan := deliveryPlan(t, scenario.schema, scenario.delivery, scenario.mirror)
			_, err := validatePlan(plan)
			if (err == nil) != scenario.valid {
				t.Fatalf("valid=%t, err=%v", scenario.valid, err)
			}
			if scenario.valid && (plan.bundles() == len(plan.Repositories)) != scenario.bundles {
				t.Fatalf("plan carries %d bundles", plan.bundles())
			}
		})
	}
	// The JSON of a schema 1 plan is unchanged: no delivery member appears.
	data, err := json.Marshal(deliveryPlan(t, 1, "", ""))
	if err != nil || strings.Contains(string(data), "delivery") || strings.Contains(string(data), "mirror_url") {
		t.Fatal("a schema 1 plan's bytes changed", string(data), err)
	}
}

func TestMirrorDeliveryNamesTheRepositoryAndTheBuildersHost(t *testing.T) {
	plan := deliveryPlan(t, 2, DeliverMirror, "git://172.31.240.1")
	catalog := testCatalog(t)
	entry := catalog.Entries()[0]
	origin, mirror := plan.remotes(entry)
	if origin != fixtureBase+"/"+entry.GitLabPath+".git" || mirror != "git://172.31.240.1/"+entry.GitLabPath+".git" {
		t.Fatal("mirror delivery names the wrong remotes", origin, mirror)
	}
	if _, mirror := deliveryPlan(t, 2, DeliverBundles, "").remotes(entry); mirror != "" {
		t.Fatal("bundle delivery named a mirror", mirror)
	}
	if err := CheckMirrorHost(plan, "172.31.240.1"); err != nil {
		t.Fatal(err)
	}
	if err := CheckMirrorHost(plan, "172.31.241.1"); err == nil {
		t.Fatal("a builder on another bridge accepted the mirror")
	}
	if err := CheckMirrorHost(deliveryPlan(t, 1, "", ""), "172.31.241.1"); err != nil {
		t.Fatal("bundle delivery depends on the builder's host", err)
	}
	if MirrorURL("172.31.240.1") != "git://172.31.240.1" || ValidateMirrorURL(MirrorURL("172.31.240.1")) != nil {
		t.Fatal("the bridge address does not make a valid mirror URL")
	}
	for _, value := range []string{"mirror", "bundles"} {
		if parsed, err := ParseDelivery(value); err != nil || string(parsed) != value {
			t.Fatal(value, err)
		}
	}
	if _, err := ParseDelivery("rsync"); err == nil {
		t.Fatal("an unknown delivery parsed")
	}
	// A mirror input set is the plan and the provisioning recipe alone.
	manifest := Manifest{Schema: 1, Files: []File{{Name: planName, Bytes: 10, SHA256: strings.Repeat("c", 64)}, {Name: provisionName, Bytes: 10, SHA256: strings.Repeat("d", 64)}}}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := decodeInputManifest(data); err != nil {
		t.Fatal("a mirror input set's manifest does not decode", err)
	}
}

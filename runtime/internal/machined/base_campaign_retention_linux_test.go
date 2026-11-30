package machined

import (
	"reflect"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
)

// The certificate outlives the disposable test machines. Exercise the actual
// destruction owner, rather than editing its journals to imitate retirement.
// Application receipts and native VM/storage effects remain component doubles.
func TestCompleteCampaignSurvivesVerificationCloneDestruction(t *testing.T) {
	t.Parallel()
	r, plan, _, directory := campaignFixture(t, true, baseverify.CompleteVolumePolicy)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer func() { client.Close() }()
	request := BaseCampaignRequest{PlanID: plan.ID, StorageLayoutID: plan.StorageLayoutID, RequestID: strings.Repeat("3", 32)}
	certificate, err := client.CertifyBaseCampaign(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.AbandonBaseVerification(t.Context(), plan.ID); err != nil {
		t.Fatal("certified plan could not release its test-clone retention", err)
	}
	for i, clone := range plan.Clones {
		id := strings.Repeat([]string{"4", "5"}[i], 32)
		retired, err := client.DestroyMachine(t.Context(), clone.Machine.ID, id, false)
		if err != nil || retired.Retirement.Machine != clone.Machine {
			t.Fatal("verification clone could not retire", err)
		}
		if _, err := client.DestroyMachine(t.Context(), clone.Machine.ID, id, false); err != nil {
			t.Fatal("completed destruction could not replay", err)
		}
		items, err := client.BaseCampaignCertificates(t.Context())
		if err != nil || len(items) != 1 || !reflect.DeepEqual(items[0], certificate) {
			t.Fatal("destruction invalidated retained campaign evidence", err)
		}
	}
	disks := r.diskHost.(*diskHostDouble)
	for _, clone := range plan.Clones {
		for _, volume := range clone.Storage.Layout.Storage.Volumes {
			_, rootExists := disks.roots[volume.ID]
			_, dataExists := disks.data[volume.ID]
			if rootExists || dataExists {
				t.Fatal("destroyed verification volume remains allocated", volume.ID)
			}
		}
	}
	client.Close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	client = registryTestClient(t, r)
	again, err := client.CertifyBaseCampaign(t.Context(), request)
	if err != nil || !reflect.DeepEqual(again, certificate) {
		t.Fatal("retained campaign replay needs destroyed native devices", err)
	}
}

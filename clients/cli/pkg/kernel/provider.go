package kernel

import (
	"context"
	"encoding/json"
)

// Inventory is a provider's repeatable read of resource identities.
type Inventory interface {
	Observe(ctx context.Context, query InventoryQuery) (InventoryPage, error)
}

// InventoryQuery names the resources to read; empty reads every resource.
type InventoryQuery struct {
	Names []string
}

// InventoryPage is one read of the inventory. A name the provider does not know is
// absent from Resources.
type InventoryPage struct {
	Resources []InventoryResource
}

// InventoryResource is one resource's identity: its provider-shaped ID, its name, its
// observed state and its Generation.
type InventoryResource struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	State      string `json:"state"`
	Generation int64  `json:"generation"`
}

// TransitionRequest names the resource and the action, such as start or stop.
type TransitionRequest struct {
	Name   string
	Action string
}

// TransitionReceipt is the provider's native answer and the resource after it.
type TransitionReceipt struct {
	Native   json.RawMessage
	Resource InventoryResource
}

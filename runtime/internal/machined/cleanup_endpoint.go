package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"
)

const (
	accountCleanupCapability    = "machine-account-cleanup"
	fileCleanupCapability       = "machine-file-cleanup"
	networkCleanupCapability    = "machine-network-cleanup"
	storageCleanupCapability    = "machine-storage-cleanup"
	processRetirementCapability = "machine-process-retirement"
	machineRetirementCapability = "machine-retirement"
	memoryCleanupCapability     = "machine-memory-cleanup"
)

type cleanupStageRequest struct {
	RequestID string `json:"request_id"`
}

type AccountCleanupRequest = cleanupStageRequest
type FileCleanupRequest = cleanupStageRequest
type NetworkCleanupRequest = cleanupStageRequest
type StorageCleanupRequest = cleanupStageRequest
type MachineRetirementRequest = cleanupStageRequest

type ProcessRetirementRequest struct {
	RequestID string `json:"request_id"`
	Force     bool   `json:"force"`
}

// CleanupStageSpec describes a capability-gated GET list + optional POST stage
// transition endpoint on machined's local protocol.
type CleanupStageSpec[In any, Out any] struct {
	Capability     string
	MissingMessage string
	ListPath       string
	List           func(*Registry, context.Context) ([]Out, error)
	OnListError    func(http.ResponseWriter)
	ValidateItem   func(Out) error
	// Post fields remain zero for read-only cleanup history endpoints.
	PostRoute    string
	PostPath     func(parentID string) string
	Timeout      time.Duration
	RequestID    func(In) string
	Run          func(*Registry, context.Context, string, In, uint32) (Out, error)
	VerifyOutput func(parentID string, req In, item Out) bool
}

func (s CleanupStageSpec[In, Out]) require(ctx context.Context, c *Client) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, s.Capability) {
		return errors.New(s.MissingMessage)
	}
	return nil
}

func (s CleanupStageSpec[In, Out]) list(ctx context.Context, c *Client) ([]Out, error) {
	if err := s.require(ctx, c); err != nil {
		return nil, err
	}
	var items []Out
	if err := c.request(ctx, http.MethodGet, s.ListPath, nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if err := s.ValidateItem(item); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func (s CleanupStageSpec[In, Out]) execute(ctx context.Context, c *Client, parentID string, req In) (Out, error) {
	var item Out
	if !importIDPattern.MatchString(parentID) || !importIDPattern.MatchString(s.RequestID(req)) {
		return item, ErrMachineDestruction
	}
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	if err := s.require(ctx, c); err != nil {
		return item, err
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, s.PostPath(parentID), req, &item); err != nil {
		return item, err
	}
	if s.ValidateItem(item) != nil || !s.VerifyOutput(parentID, req, item) {
		return item, ErrMachineDestruction
	}
	return item, nil
}

var (
	processRetirementSpec = CleanupStageSpec[ProcessRetirementRequest, MachineProcessRetirement]{
		Capability:     processRetirementCapability,
		MissingMessage: "install a runtime supporting checked machine process retirement",
		ListPath:       "/v1/machine-process-retirements",
		List:           (*Registry).ProcessRetirements,
		ValidateItem:   validateProcessRetirement,
		PostRoute:      "/v1/machine-destruction-reservations/{id}/retire-processes",
		PostPath:       func(id string) string { return "/v1/machine-destruction-reservations/" + id + "/retire-processes" },
		Timeout:        launchTimeout,
		RequestID:      func(req ProcessRetirementRequest) string { return req.RequestID },
		Run: func(r *Registry, ctx context.Context, id string, req ProcessRetirementRequest, actor uint32) (MachineProcessRetirement, error) {
			return r.RetireMachineProcesses(ctx, id, req.RequestID, actor, req.Force)
		},
		VerifyOutput: func(parentID string, req ProcessRetirementRequest, item MachineProcessRetirement) bool {
			return item.ReservationID == parentID && item.RequestID == req.RequestID && item.Force == req.Force && item.Stage == "inactive" && item.ErrorCode == ""
		},
	}

	fileCleanupSpec = CleanupStageSpec[FileCleanupRequest, MachineFileCleanup]{
		Capability:     fileCleanupCapability,
		MissingMessage: "install a runtime supporting checked machine file cleanup",
		ListPath:       "/v1/machine-file-cleanups",
		List:           (*Registry).FileCleanups,
		ValidateItem:   validateFileCleanup,
		PostRoute:      "/v1/machine-process-retirements/{id}/file-cleanup",
		PostPath:       func(id string) string { return "/v1/machine-process-retirements/" + id + "/file-cleanup" },
		Timeout:        fileCleanupTimeout,
		RequestID:      func(req FileCleanupRequest) string { return req.RequestID },
		Run: func(r *Registry, ctx context.Context, id string, req FileCleanupRequest, actor uint32) (MachineFileCleanup, error) {
			return r.CleanupMachineFiles(ctx, id, req.RequestID, actor)
		},
		VerifyOutput: func(parentID string, req FileCleanupRequest, item MachineFileCleanup) bool {
			return item.RetirementID == parentID && item.RequestID == req.RequestID && item.Stage == "ready" && item.ErrorCode == ""
		},
	}

	networkCleanupSpec = CleanupStageSpec[NetworkCleanupRequest, MachineNetworkCleanup]{
		Capability:     networkCleanupCapability,
		MissingMessage: "install a runtime supporting checked machine network cleanup",
		ListPath:       "/v1/machine-network-cleanups",
		List:           (*Registry).NetworkCleanups,
		ValidateItem:   validateNetworkCleanup,
		PostRoute:      "/v1/machine-file-cleanups/{id}/network-cleanup",
		PostPath:       func(id string) string { return "/v1/machine-file-cleanups/" + id + "/network-cleanup" },
		Timeout:        networkCleanupTimeout,
		RequestID:      func(req NetworkCleanupRequest) string { return req.RequestID },
		Run: func(r *Registry, ctx context.Context, id string, req NetworkCleanupRequest, actor uint32) (MachineNetworkCleanup, error) {
			return r.CleanupMachineNetwork(ctx, id, req.RequestID, actor)
		},
		VerifyOutput: func(parentID string, req NetworkCleanupRequest, item MachineNetworkCleanup) bool {
			return item.FileCleanupID == parentID && item.RequestID == req.RequestID && item.Stage == "ready" && item.ErrorCode == ""
		},
	}

	storageCleanupSpec = CleanupStageSpec[StorageCleanupRequest, MachineStorageCleanup]{
		Capability:     storageCleanupCapability,
		MissingMessage: "install a runtime supporting checked machine storage cleanup",
		ListPath:       "/v1/machine-storage-cleanups",
		List:           (*Registry).StorageCleanups,
		ValidateItem:   validateStorageCleanup,
		PostRoute:      "/v1/machine-network-cleanups/{id}/storage-cleanup",
		PostPath:       func(id string) string { return "/v1/machine-network-cleanups/" + id + "/storage-cleanup" },
		Timeout:        storageCleanupTimeout,
		RequestID:      func(req StorageCleanupRequest) string { return req.RequestID },
		Run: func(r *Registry, ctx context.Context, id string, req StorageCleanupRequest, actor uint32) (MachineStorageCleanup, error) {
			return r.CleanupMachineStorage(ctx, id, req.RequestID, actor)
		},
		VerifyOutput: func(parentID string, req StorageCleanupRequest, item MachineStorageCleanup) bool {
			return item.NetworkCleanupID == parentID && item.RequestID == req.RequestID && item.Stage == "ready" && item.ErrorCode == ""
		},
	}

	accountCleanupSpec = CleanupStageSpec[AccountCleanupRequest, MachineAccountCleanup]{
		Capability:     accountCleanupCapability,
		MissingMessage: "install a runtime supporting checked machine account cleanup",
		ListPath:       "/v1/machine-account-cleanups",
		List:           (*Registry).AccountCleanups,
		ValidateItem:   validateAccountCleanup,
		PostRoute:      "/v1/machine-storage-cleanups/{id}/account-cleanup",
		PostPath:       func(id string) string { return "/v1/machine-storage-cleanups/" + id + "/account-cleanup" },
		Timeout:        accountCleanupTimeout,
		RequestID:      func(req AccountCleanupRequest) string { return req.RequestID },
		Run: func(r *Registry, ctx context.Context, id string, req AccountCleanupRequest, actor uint32) (MachineAccountCleanup, error) {
			return r.CleanupMachineAccount(ctx, id, req.RequestID, actor)
		},
		VerifyOutput: func(parentID string, req AccountCleanupRequest, item MachineAccountCleanup) bool {
			return item.StorageCleanupID == parentID && item.RequestID == req.RequestID && item.Stage == "ready" && item.ErrorCode == ""
		},
	}

	machineRetirementSpec = CleanupStageSpec[MachineRetirementRequest, MachineRetirement]{
		Capability:     machineRetirementCapability,
		MissingMessage: "install a runtime supporting terminal machine retirement",
		ListPath:       "/v1/machine-retirements",
		List:           (*Registry).MachineRetirements,
		ValidateItem:   validateMachineRetirement,
		PostRoute:      "/v1/machine-account-cleanups/{id}/retirement",
		PostPath:       func(id string) string { return "/v1/machine-account-cleanups/" + id + "/retirement" },
		Timeout:        accountCleanupTimeout,
		RequestID:      func(req MachineRetirementRequest) string { return req.RequestID },
		Run: func(r *Registry, ctx context.Context, id string, req MachineRetirementRequest, actor uint32) (MachineRetirement, error) {
			return r.RetireMachine(ctx, id, req.RequestID, actor)
		},
		VerifyOutput: func(parentID string, req MachineRetirementRequest, item MachineRetirement) bool {
			return item.AccountCleanupID == parentID && item.RequestID == req.RequestID
		},
	}

	memoryCleanupSpec = CleanupStageSpec[struct{}, MachineMemoryCleanup]{
		Capability:     memoryCleanupCapability,
		MissingMessage: "install a runtime supporting saved-memory cleanup",
		ListPath:       "/v1/machine-memory-cleanups",
		List:           (*Registry).MemoryCleanups,
		OnListError: func(w http.ResponseWriter) {
			writeJSON(w, http.StatusInternalServerError, apiError{Code: "machine-memory-cleanup-read-failed", Message: "cannot read memory cleanup history"})
		},
		ValidateItem: validateMemoryCleanup,
	}
)

func (c *Client) ProcessRetirements(ctx context.Context) ([]MachineProcessRetirement, error) {
	return processRetirementSpec.list(ctx, c)
}

func (c *Client) RetireMachineProcesses(ctx context.Context, reservation, request string, force bool) (MachineProcessRetirement, error) {
	return processRetirementSpec.execute(ctx, c, reservation, ProcessRetirementRequest{RequestID: request, Force: force})
}

func (c *Client) FileCleanups(ctx context.Context) ([]MachineFileCleanup, error) {
	return fileCleanupSpec.list(ctx, c)
}

func (c *Client) CleanupMachineFiles(ctx context.Context, retirement, request string) (MachineFileCleanup, error) {
	return fileCleanupSpec.execute(ctx, c, retirement, FileCleanupRequest{RequestID: request})
}

func (c *Client) NetworkCleanups(ctx context.Context) ([]MachineNetworkCleanup, error) {
	return networkCleanupSpec.list(ctx, c)
}

func (c *Client) CleanupMachineNetwork(ctx context.Context, files, request string) (MachineNetworkCleanup, error) {
	return networkCleanupSpec.execute(ctx, c, files, NetworkCleanupRequest{RequestID: request})
}

func (c *Client) StorageCleanups(ctx context.Context) ([]MachineStorageCleanup, error) {
	return storageCleanupSpec.list(ctx, c)
}

func (c *Client) CleanupMachineStorage(ctx context.Context, network, request string) (MachineStorageCleanup, error) {
	return storageCleanupSpec.execute(ctx, c, network, StorageCleanupRequest{RequestID: request})
}

func (c *Client) AccountCleanups(ctx context.Context) ([]MachineAccountCleanup, error) {
	return accountCleanupSpec.list(ctx, c)
}

func (c *Client) CleanupMachineAccount(ctx context.Context, storage, request string) (MachineAccountCleanup, error) {
	return accountCleanupSpec.execute(ctx, c, storage, AccountCleanupRequest{RequestID: request})
}

func (c *Client) MachineRetirements(ctx context.Context) ([]MachineRetirement, error) {
	return machineRetirementSpec.list(ctx, c)
}

func (c *Client) RetireMachine(ctx context.Context, account, request string) (MachineRetirement, error) {
	return machineRetirementSpec.execute(ctx, c, account, MachineRetirementRequest{RequestID: request})
}

func (c *Client) MemoryCleanups(ctx context.Context) ([]MachineMemoryCleanup, error) {
	return memoryCleanupSpec.list(ctx, c)
}

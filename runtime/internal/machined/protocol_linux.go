package machined

import (
	"net/http"
	"strconv"
)

type peerKey struct{}

func runtimeHandler(registry *Registry) http.Handler {
	mux := http.NewServeMux()
	registerArtifactRoutes(mux, registry)
	registerMachineRoutes(mux, registry)
	registerBuilderStorageRoutes(mux, registry)
	registerBuilderSealRoutes(mux, registry)
	registerDestructionReservationRoutes(mux, registry)
	registerCleanupStageRoutesAll(mux, registry)
	registerMachineDestructionRoutes(mux, registry)
	registerSuspensionRoutes(mux, registry)
	registerResumeRoutes(mux, registry)
	registerBuilderPreparationRoutes(mux, registry)
	registerBuilderCaptureRoutes(mux, registry)
	registerBaseGenerationRoutes(mux, registry)
	registerBaseVerificationRoutes(mux, registry)
	registerBaseInspectionRoutes(mux, registry)
	registerBaseProbeRoutes(mux, registry)
	registerBaseCampaignRoutes(mux, registry)
	registerBasePublicationRoutes(mux, registry)
	registerPublishedCloneRoutes(mux, registry)
	registerPublicBuildRoutes(mux, registry)
	registerPublicDataRoutes(mux, registry)
	registerGuestIdentityRoutes(mux, registry)
	registerStorageRoutes(mux, registry)
	registerDiskRoutes(mux, registry)
	registerDataVolumeRoutes(mux, registry)
	registerStorageLayoutRoutes(mux, registry)
	registerDiskGenerationRoutes(mux, registry)
	registerGenerationRetirementRoutes(mux, registry)
	registerGenerationCloneRoutes(mux, registry)
	registerCheckpointRoutes(mux, registry)
	registerCaptureRoutes(mux, registry)
	registerRootRestoreRoutes(mux, registry)
	registerPersistentStorageRoutes(mux, registry)
	registerIdentityRoutes(mux, registry)
	registerNetworkRoutes(mux, registry)
	registerLaunchReviewRoutes(mux, registry)
	registerLifecycleRoutes(mux, registry)
	registerBootLogRoutes(mux, registry)
	registerExitStatusRoutes(mux, registry)
	registerColdMachineRoutes(mux, registry)
	registerObservationRoutes(mux, registry)
	registerGuestRoutes(mux, registry)
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, request *http.Request) {
		status := ReleaseStatus()
		// The registry's identity lets a client tell that an absence was read
		// from the same registry. A registry before schema 72 has none.
		if id, err := registry.RegistryIdentity(request.Context()); err == nil {
			status.RegistryID = id
		}
		writeJSON(w, http.StatusOK, status)
	})
	return logRequests(registry, http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		// Binary request bodies remain open while responses stream. Enable this
		// before any rejection too, so an error never waits to drain the body.
		if request.Header.Get("Content-Type") == guestStreamType {
			if err := http.NewResponseController(w).EnableFullDuplex(); err != nil {
				writeJSON(w, http.StatusInternalServerError, apiError{Code: "guest-stream-unavailable", Message: "full-duplex local HTTP is required"})
				return
			}
		}

		// Socket directory and file permissions enforce the connecting
		// process's effective group membership. SO_PEERCRED supplies the
		// audit identity. There is no TCP or browser-facing listener.
		if _, ok := request.Context().Value(peerKey{}).(uint32); !ok || request.Header.Get("Origin") != "" {
			writeJSON(w, http.StatusForbidden, apiError{Code: "local-peer-required", Message: "runtime requests require an authorised local Unix peer"})
			return
		}
		if request.Header.Get(protocolHeader) != strconv.Itoa(ProtocolVersion) {
			writeJSON(w, http.StatusUpgradeRequired, apiError{Code: "protocol-mismatch", Message: "client and runtime protocols differ"})
			return
		}
		mux.ServeHTTP(w, request)
	}))
}

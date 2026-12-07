package machined

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

const artifactCapability = "artifact-store"
const artifactImportTimeout = 15 * time.Minute

func (c *Client) Artifacts(ctx context.Context) ([]Artifact, error) {
	var result []Artifact
	err := c.request(ctx, http.MethodGet, "/v1/artifacts", nil, &result)
	return result, err
}

func (c *Client) ArtifactImports(ctx context.Context) ([]ArtifactImport, error) {
	var result []ArtifactImport
	err := c.request(ctx, http.MethodGet, "/v1/artifacts/imports", nil, &result)
	return result, err
}

// ImportArtifact sends bytes rather than a host pathname. Closing the pipe on
// every response releases the archive producer even when the server rejects an
// upload before reading it. Ordinary reads retain the client's short timeout.
func (c *Client) ImportArtifact(ctx context.Context, kind runtimeimage.Kind, directory, approved string) (ArtifactReceipt, error) {
	bundle, err := runtimeimage.ReadBundle(directory, kind)
	if err != nil {
		return ArtifactReceipt{}, err
	}
	if bundle.Description().ManifestSHA256 != approved {
		return ArtifactReceipt{}, fmt.Errorf("source manifest differs from the approved SHA-256")
	}
	status, err := c.Status(ctx)
	if err != nil {
		return ArtifactReceipt{}, err
	}
	if !slices.Contains(status.Capabilities, artifactCapability) {
		return ArtifactReceipt{}, fmt.Errorf("installed runtime does not support artifact import; install a compatible management service")
	}
	if kind == runtimeimage.VMMKind && !slices.Contains(status.Capabilities, vmmCapability) {
		return ArtifactReceipt{}, fmt.Errorf("installed runtime does not support approved host executables; install a compatible management service")
	}
	ctx, cancel := context.WithTimeout(ctx, artifactImportTimeout)
	defer cancel()
	reader, writer := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := bundle.WriteArchive(ctx, directory, writer)
		_ = writer.CloseWithError(err)
		done <- err
	}()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://forge/v1/artifacts/"+string(kind)+"/"+approved, reader)
	if err != nil {
		_ = reader.CloseWithError(err)
		_ = <-done
		return ArtifactReceipt{}, err
	}
	request.ContentLength = bundle.ArchiveSize()
	request.Header.Set("Content-Type", "application/x-tar")
	stream := *c.http
	stream.Timeout = 0
	var receipt ArtifactReceipt
	requestErr := c.do(request, &stream, &receipt)
	_ = reader.CloseWithError(requestErr)
	produceErr := <-done
	if produceErr != nil && !errors.Is(produceErr, io.ErrClosedPipe) && !errors.Is(produceErr, context.Canceled) {
		return ArtifactReceipt{}, produceErr
	}
	if requestErr != nil {
		return ArtifactReceipt{}, requestErr
	}
	if receipt.Artifact.Description.Kind != kind || receipt.Artifact.Description.ManifestSHA256 != approved || receipt.Artifact.Validation != "offline-verified" || receipt.Artifact.BootTested {
		return ArtifactReceipt{}, fmt.Errorf("runtime returned an inconsistent artifact receipt")
	}
	return receipt, nil
}

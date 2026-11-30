// Command forge-testconn is the read-only test connector (internal/extensions/testconn): a
// subprocess bundle forged supervises, speaking the extension host protocol on its stdin
// and stdout. Its manifest and schemas are the files beside it, manifest.json and
// schemas.json, which forged discovers in a bundle directory; the manifest is also built
// in, so the digest its hello states is the one it was built as. It takes no arguments
// and reads no environment.
package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/tools/internal/extensions/testconn"
)

//go:embed manifest.json
var manifest []byte

func main() {
	if len(os.Args) > 1 {
		_, _ = fmt.Fprintln(os.Stderr, "forge-testconn takes no arguments: forged starts it and speaks to it on stdin and stdout")
		os.Exit(2)
	}
	var m capability.Manifest
	decoder := json.NewDecoder(bytes.NewReader(manifest))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&m); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "forge-testconn: its built-in manifest does not decode:", err)
		os.Exit(1)
	}
	if err := testconn.Run(os.Stdin, os.Stdout, testconn.Config{Manifest: m}); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "forge-testconn:", err)
		os.Exit(1)
	}
}

// Package contract holds the Go types generated from contract/openapi.yaml, the
// contract between the Forge core and every Forge app.
package contract

//go:generate go run github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@v2.8.1 -config oapi-codegen.yaml ../../../../contract/openapi.yaml
//go:generate go run github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@v2.8.1 -config oapi-codegen-server.yaml ../../../../contract/openapi.yaml

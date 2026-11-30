# Capability registration and transport

## Registration and discovery

The daemon registry supplies capability descriptors, including input and output shapes. The CLI reads the registry for generated commands and skills.

## Module lifecycle

Bundle Protocol 2 defines registration and invocation at the daemon boundary. See the [provider SDK](../../../../sdk/ts/provider-sdk/GUIDE.md) and the [wire contract](../../../../contract/README.md).

## The protocol edge

The CLI, MCP and client libraries use the daemon interfaces. The kernel owns policy decisions, operation transitions and durable state.

## Readiness checklists

Providers report readiness and limitations. Inspect the provider instance before submitting a workload.

## Information sources

Connector capabilities expose information through declared interfaces in the registry.

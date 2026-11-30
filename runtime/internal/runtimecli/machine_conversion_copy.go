package runtimecli

import (
	"fmt"
	"path/filepath"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/conversion"
	"github.com/spf13/cobra"
)

func newConversionBackupCopy(options *globalOptions) *cobra.Command {
	var inventory, project, name, approved, directory string
	var budget int64
	command := &cobra.Command{
		Use: "copy-backup ARCHIVE", Short: "Prepare independent raw disk copies from an approved generic Incus VM backup without contacting a provider", Args: cobra.ExactArgs(1),
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			paths := []*string{&inventory, &directory, &args[0]}
			for _, p := range paths {
				value, err := filepath.Abs(*p)
				if err != nil {
					return err
				}
				*p = value
			}
			source, err := conversion.ReadInventory(inventory)
			if err != nil {
				return err
			}
			q := conversion.BackupCopyRequest{Inventory: source, Project: project, ArchiveSHA256: approved, BudgetBytes: budget}
			matches := 0
			for _, p := range source.Projects {
				if p.Name != project {
					continue
				}
				for _, m := range p.Machines {
					if m.Name == name {
						q.SourceUUID = m.UUID
						matches++
					}
				}
			}
			if matches != 1 {
				return conversion.ErrBackupCopy
			}
			result, err := conversion.PrepareBackupCopy(cmd.Context(), args[0], directory, q)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, result)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Copied %s/%s: %d raw disks and the original archive retained. Guest adaptation, application verification and conversion remain pending.\n", project, result.Source.Name, len(result.Disks))
			return err
		},
	}
	command.Flags().StringVar(&inventory, "inventory", "", "Private schema-2 inventory containing the exact source UUID and complete snapshot/device list")
	command.Flags().StringVar(&project, "project", "", "Exact captured source project")
	command.Flags().StringVar(&name, "name", "", "Exact captured VM name")
	command.Flags().StringVar(&approved, "sha256", "", "Independently retained SHA-256 of the complete source archive")
	command.Flags().StringVar(&directory, "directory", "", "New or matching private copy workspace beneath an owned mode-0700 parent")
	command.Flags().Int64Var(&budget, "budget-bytes", 0, "Destination archive plus logical raw disks and 16MiB metadata allowance; no sparse credit")
	for _, flag := range []string{"inventory", "project", "name", "sha256", "directory", "budget-bytes"} {
		_ = command.MarkFlagRequired(flag)
	}
	return command
}

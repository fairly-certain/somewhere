package runtimecli

import (
	"fmt"
	"os"
	"os/user"
	"strconv"

	"github.com/fairly-certain/somewhere/runtime/internal/guestfiles"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newInternalReceive(directory bool) *cobra.Command {
	var size int64
	var digest, mode string
	name, defaultMode := "receive-file", "0600"
	if directory {
		name, defaultMode = "receive-directory", "0700"
	}
	command := &cobra.Command{Use: name + " PATH", Hidden: true, Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		account, err := user.LookupId(strconv.Itoa(os.Geteuid()))
		if err != nil {
			return err
		}
		permissions, err := fileTransferMode(mode)
		if err != nil {
			return err
		}
		metadata := guestfiles.Metadata{Size: size, SHA256: digest, Mode: permissions}
		if directory {
			return guestfiles.ReceiveDirectory(cmd.Context(), account.HomeDir, args[0], metadata, cmd.InOrStdin())
		}
		return guestfiles.Receive(cmd.Context(), account.HomeDir, args[0], metadata, cmd.InOrStdin())
	}}
	command.Flags().Int64Var(&size, "size", -1, "Exact file size in bytes")
	command.Flags().StringVar(&digest, "sha256", "", "Exact lowercase SHA-256 digest")
	command.Flags().StringVar(&mode, "mode", defaultMode, "Guest permission bits in octal")
	return command
}

func newInternalSend(directory bool) *cobra.Command {
	name := "send-file"
	if directory {
		name = "send-directory"
	}
	return &cobra.Command{
		Use:         name + " PATH",
		Hidden:      true,
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			account, err := user.LookupId(strconv.Itoa(os.Geteuid()))
			if err != nil {
				return err
			}
			if directory {
				return guestfiles.SendDirectory(cmd.Context(), account.HomeDir, args[0], cmd.OutOrStdout())
			}
			return guestfiles.Send(cmd.Context(), account.HomeDir, args[0], cmd.OutOrStdout())
		},
	}
}

func newRuntimeDownload(operation string) *cobra.Command {
	var socket string
	description := "Atomically download a file from a running guest user's home"
	if operation == "pull-directory" {
		description = "Atomically download and replace a directory from a running guest user's home"
	}
	command := &cobra.Command{
		Use:         operation + " ID REMOTE LOCAL",
		Short:       description,
		Args:        cobra.ExactArgs(3),
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			client := machined.NewClient(socket)
			defer client.Close()
			if operation == "pull-directory" {
				return client.PullDirectory(cmd.Context(), args[0], args[1], args[2])
			}
			return client.PullFile(cmd.Context(), args[0], args[1], args[2])
		},
	}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	return command
}

func newRuntimeUpload(operation string) *cobra.Command {
	var socket, mode string
	description := "Atomically deliver a file to a running guest user's home"
	switch operation {
	case "push-directory":
		description = "Atomically replace a directory in a running guest user's home"
	case "push-credential":
		description = "Deliver a private credential file after checking that the destination is not a base builder"
	}
	command := &cobra.Command{Use: operation + " ID LOCAL REMOTE", Short: description, Args: cobra.ExactArgs(3), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		if operation == "push-directory" {
			return client.PushDirectory(cmd.Context(), args[0], args[1], args[2])
		}
		if operation == "push-credential" {
			return client.PushCredentialFile(cmd.Context(), args[0], args[1], args[2])
		}
		permissions, err := fileTransferMode(mode)
		if err != nil {
			return err
		}
		return client.PushFile(cmd.Context(), args[0], args[1], args[2], permissions)
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	if operation == "push-file" {
		command.Flags().StringVar(&mode, "mode", "0600", "Guest permission bits in octal")
	}
	return command
}
func fileTransferMode(value string) (os.FileMode, error) {
	mode, err := strconv.ParseUint(value, 8, 32)
	if err != nil || mode > 0o777 {
		return 0, fmt.Errorf("file mode must contain only octal permission bits from 0000 to 0777")
	}
	return os.FileMode(mode), nil
}

package runtimecli

import (
	"bufio"
	"fmt"
	"io"
	"strconv"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeBootLog(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "boot-log ATTEMPT-ID", Short: "Read one private boot log without starting or probing a machine", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		result, err := client.BootLog(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, result)
		}
		if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Capture: %s; available: %t; truncated: %t\n", result.CaptureState, result.Available, result.Truncated); err != nil {
			return err
		}
		return writeBootText(cmd.OutOrStdout(), result.Data)
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	return command
}

// Keep newlines readable, but never interpret untrusted terminal controls.
func writeBootText(writer io.Writer, data []byte) error {
	buffer := bufio.NewWriter(writer)
	for _, b := range data {
		value := string([]byte{b})
		if b != '\n' && b != '\t' && (b < 32 || b > 126) {
			value = strconv.QuoteToASCII(string([]byte{b}))
			value = value[1 : len(value)-1]
		}
		if _, err := io.WriteString(buffer, value); err != nil {
			return err
		}
	}
	return buffer.Flush()
}

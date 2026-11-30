package cli

import (
	"encoding/json"
	"net/url"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

// MachineDiagnosisSchema versions the document forge machine diagnose prints.
const MachineDiagnosisSchema = "sw.machine-diagnosis/1"

// diagnosisResult is what forge machine diagnose prints: the diagnosis Operation and the
// diagnosis View, every page of it.
type diagnosisResult struct {
	Schema  string          `json:"schema" yaml:"schema"`
	Machine string          `json:"machine" yaml:"machine"`
	Profile string          `json:"profile" yaml:"profile"`
	Actions []factsAction   `json:"actions" yaml:"actions"`
	View    json.RawMessage `json:"view" yaml:"view"`
}

// newMachineDiagnose asks swd for a diagnosis (diagnosis.network.v1) and prints
// the diagnosis View: the evidence, the inferred causes kept apart from it, and
// the recoveries as next actions, none of which it runs.
func newMachineDiagnose(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var profile string
	command := &cobra.Command{
		Use:   "diagnose <machine>",
		Short: "Diagnose a network symptom for a machine without changing anything",
		Long: "Asks swd for a diagnosis and prints the diagnosis View. --profile network separates the accounts, the VPN tunnel, the route, DNS and each " +
			"destination. Evidence and inferred causes are shown apart, checks that need an authorised input Somewhere does not hold are unchecked, and the " +
			"recoveries are printed as next actions: diagnosing starts no machine and changes no data, credential or network setting. It exits nonzero " +
			"when it found a cause or when evidence it needs was missing.",
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{skipConfigAnnotation: "true", optionalConfigAnnotation: "true", streamsAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			capability := map[string]string{diagnosisNetwork: capabilityDiagnoseNetwork}[profile]
			if capability == "" {
				return printRefusal(cmd, options.format, clierror.New("SW_DIAGNOSIS_PROFILE", "--profile must be network, not "+profile))
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			machine, subject := args[0], diagnosisNetwork+":"+args[0]
			action, err := runCapability(cmd, access, capability, map[string]any{"machine": machine})
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			view, err := readPages(cmd.Context(), access.client, viewDiagnosis, url.Values{"subject": {subject}})
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			result := diagnosisResult{Schema: MachineDiagnosisSchema, Machine: args[0], Profile: profile, Actions: []factsAction{action}, View: view.raw}
			if structured(options.format) || options.format == output.JSONL {
				err = output.Encode(cmd.OutOrStdout(), jsonForStream(options.format), result)
			} else if options.format != output.Quiet {
				err = printPacket(cmd.OutOrStdout(), result.Actions, result.View)
			}
			if err != nil {
				return err
			}
			var verdict struct {
				Arguments struct {
					Verdict string `json:"verdict"`
				} `json:"arguments"`
			}
			_ = json.Unmarshal(view.raw, &verdict)
			switch verdict.Arguments.Verdict {
			case "fault_found":
				return clierror.New("SW_DIAGNOSIS_FAULT", "the "+profile+" diagnosis of "+args[0]+" found a cause").
					WithOperation(action.Operation)
			case "unknown":
				return clierror.New("SW_DIAGNOSIS_INCOMPLETE", "the "+profile+" diagnosis of "+args[0]+" is missing evidence it needs").
					WithOperation(action.Operation)
			}
			return nil
		},
	}
	command.Flags().StringVar(&profile, "profile", diagnosisNetwork, "diagnosis profile (network)")
	return command
}

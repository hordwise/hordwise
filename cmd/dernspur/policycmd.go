package main

// "dernspur policy": the built-in security policy, and which rules of
// another one are used.

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/dernspur/dernspur/internal/data/results"
	"github.com/dernspur/dernspur/internal/judge/policy"
	"github.com/dernspur/dernspur/internal/util/textfile"
	"github.com/dernspur/dernspur/internal/util/wording"
)

// policyCommand makes "dernspur policy" and the commands under it.
func policyCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "policy",
		Short: "Print or check a security policy",
		Long: "Print a built-in security policy, or check one of your own.\n\n" +
			"A policy says which cryptography is compliant. Dernspur judges every report\n" +
			"with its standard policy, unless you choose another with --policy.",
		// Without this, Cobra answers a misspelt command with help and
		// exit code 0.
		RunE: func(command *cobra.Command, args []string) error {
			if len(args) > 0 {
				return fmt.Errorf("there is no command \"policy %s\". Use \"policy write\" or \"policy check\"", args[0])
			}
			return command.Help()
		},
	}
	command.AddCommand(policyWriteCommand(), policyCheckCommand())
	return command
}

// policyWriteCommand makes "dernspur policy write".
func policyWriteCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "write [standard|strict]",
		Short: "Print a built-in policy, as a start for your own",
		Long: "Print a built-in policy, which you can save and change to make your own. This is\n" +
			"the standard policy, unless you ask for strict. The strict policy is a short\n" +
			"list of changes to standard.",
		Example: "  dernspur policy write > my-policy.json\n  dernspur policy write strict",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 1 || len(args) == 1 && !policy.IsBuiltIn(args[0]) {
				return fmt.Errorf("\"policy write\" takes only the name of a built-in policy (%s). To write to a file, add > and the name of the file", strings.Join(policy.BuiltInNames, " or "))
			}
			return nil
		},
		RunE: func(_ *cobra.Command, args []string) error {
			name := policy.Standard
			if len(args) == 1 {
				name = args[0]
			}
			if _, err := os.Stdout.Write(policy.BuiltInJSON(name)); err != nil {
				return failure{err}
			}
			return nil
		},
	}
}

// policyCheckCommand makes "dernspur policy check".
func policyCheckCommand() *cobra.Command {
	var site string
	command := &cobra.Command{
		Use:   "check POLICY FILE",
		Short: "List the rules of your policy that have no effect",
		Long: "Check a policy of your own against saved results, and list the rules that did\n" +
			"not affect any of them. A rule may have no effect because a name in it is\n" +
			"misspelt.",
		Example: "  dernspur policy check my-policy.json dernspur.jsonl",
		Args:    exactArguments(2, "give your policy file and then a results file, such as: dernspur policy check my-policy.json dernspur.jsonl"),
	}
	command.RunE = func(_ *cobra.Command, args []string) error {
		if policy.IsBuiltIn(args[0]) {
			return fmt.Errorf("policy check is for a policy file of your own, and %s is a built-in policy", args[0])
		}
		options := printOptions{policyFile: args[0]}
		securityPolicy, err := options.loadPolicy()
		if err != nil {
			return err
		}
		if err := checkPolicyUse(args[0], args[1], site, securityPolicy); err != nil {
			return failure{err}
		}
		return nil
	}
	newFlags(command).StringVar(&site, "site", "", "check only against the results saved with this site `NAME`")
	return command
}

// checkPolicyUse is "dernspur policy check my.json results.jsonl":
// it classifies the newest saved result of every server, client and host
// with the policy again, and lists the rules of the policy file that
// decided nothing. Such a rule is often a misspelt name, or one for
// something the environment does not use; it can also be a rule for
// something the results simply do not show, so the list is a prompt to look,
// not a list of mistakes.
func checkPolicyUse(policyFile, path, site string, pol *policy.Policy) error {
	records, warnings, err := results.Read(path)
	for _, warning := range warnings {
		complain("warning", warning)
	}
	if notResults := (*results.NotResultsError)(nil); errors.As(err, &notResults) {
		return err
	}
	if err != nil {
		return textfile.Unreadable(path, err)
	}
	read := len(records)
	if site != "" {
		records = results.BySite(records, site)
	}
	servers, clients, hosts, _ := results.Latest(records)
	if len(servers)+len(clients)+len(hosts) == 0 {
		return noResults(path, site, read, len(warnings))
	}

	pol.TrackUse()
	judgeRecords(servers, clients, hosts, pol)

	fmt.Fprintf(stdout, "Checked %s against the newest results in %s, for %s.\n", policyFile, path, countKinds(servers, clients, hosts))
	if pol.Extends != "" {
		fmt.Fprintf(stdout, "Only the rules in %s were checked, not those of the %s policy that it extends.\n", policyFile, pol.Extends)
	}
	fmt.Fprintln(stdout)
	unused := pol.UnusedRules()
	if len(unused) == 0 {
		fmt.Fprintln(stdout, "Every rule affected at least one of these results.")
		return nil
	}
	fmt.Fprintf(stdout, "%s did not affect any of these results:\n", wording.Count(len(unused), "rule"))
	for _, rule := range unused {
		fmt.Fprintln(stdout, "  "+rule)
	}
	fmt.Fprintln(stdout, "\nThis can be because a name is misspelt, because no result has that algorithm, or because a\nmore specific rule takes its place.")
	return nil
}

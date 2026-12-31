package main

// "hordwise completion": Cobra makes the scripts, and the help pages here are ours.

import (
	"fmt"

	"github.com/spf13/cobra"
)

// shellHelp is what the help page of each shell's command says, after the first
// sentence: how to try its script, and how to keep it.
var shellHelp = map[string]struct{ name, setUp string }{
	"bash": {"bash", ` It needs the package
bash-completion, which you can install with your system's package manager.

To try it in this window only:
  source <(hordwise completion bash)

To set it up for every new window, run one of these once.
On Linux, as root:
  hordwise completion bash > /etc/bash_completion.d/hordwise
On macOS, with Homebrew:
  hordwise completion bash > $(brew --prefix)/etc/bash_completion.d/hordwise`},
	"zsh": {"zsh", `

If zsh does not complete commands yet, run this once:
  echo "autoload -U compinit; compinit" >> ~/.zshrc

To try it in this window only:
  source <(hordwise completion zsh)

To set it up for every new window, run one of these once.
On Linux:
  hordwise completion zsh > "${fpath[1]}/_hordwise"
On macOS, with Homebrew:
  hordwise completion zsh > $(brew --prefix)/share/zsh/site-functions/_hordwise`},
	"fish": {"fish", `

To try it in this window only:
  hordwise completion fish | source

To set it up for every new window, run this once:
  hordwise completion fish > ~/.config/fish/completions/hordwise.fish`},
	"powershell": {"PowerShell", `

To try it in this window only:
  hordwise completion powershell | Out-String | Invoke-Expression

To set it up for every new window, add that same command to your PowerShell
profile, which is the file that $PROFILE names.`},
}

// wordCompletion puts the help pages and messages of Cobra's "completion" command
// into Hordwise's words.
func wordCompletion(command *cobra.Command) {
	command.Short = "Print a script that lets your shell complete commands with the Tab key"
	command.Long = "Print a script for your shell. With it, the Tab key completes Hordwise's commands\n" +
		"and options as you type them. The help of each command below says how to set it up."
	command.Args = cobra.ArbitraryArgs // for a message of our own
	command.RunE = func(command *cobra.Command, args []string) error {
		if len(args) > 0 {
			return fmt.Errorf("there is no script for %q. Use bash, zsh, fish or powershell", args[0])
		}
		return command.Help()
	}
	for _, shell := range command.Commands() {
		help, known := shellHelp[shell.Name()]
		if !known {
			continue // TestCompletionHelp fails if a new version of Cobra has another
		}
		shell.Short = "Print the script for " + help.name
		shell.Long = "Print the script that completes Hordwise's commands in " + help.name + "." + help.setUp
		shell.DisableFlagsInUseLine = false
		shell.Args = nothingMore
		if option := shell.Flags().Lookup("no-descriptions"); option != nil {
			option.Usage = "leave out the short description beside each suggestion"
		}
	}
}

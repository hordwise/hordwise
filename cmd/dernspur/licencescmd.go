package main

// This file runs "dernspur licences".

import (
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/dernspur/dernspur/internal/licences"
)

// licencesCommand makes "dernspur licences". It answers to the American
// spelling too.
func licencesCommand() *cobra.Command {
	return &cobra.Command{
		Use:     "licences",
		Aliases: []string{"licenses"},
		Short:   "Show the licences of Dernspur and the libraries in it",
		Args:    nothingMore,
		RunE: func(*cobra.Command, []string) error {
			if _, err := io.WriteString(os.Stdout, licences.Text()); err != nil {
				return failure{err}
			}
			return nil
		},
	}
}

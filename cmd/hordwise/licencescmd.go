package main

// This file runs "hordwise licences".

import (
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/hordwise/hordwise/internal/licences"
)

// licencesCommand makes "hordwise licences". It answers to the American
// spelling too.
func licencesCommand() *cobra.Command {
	return &cobra.Command{
		Use:     "licences",
		Aliases: []string{"licenses"},
		Short:   "Show the licences of Hordwise and the libraries in it",
		Args:    nothingMore,
		RunE: func(*cobra.Command, []string) error {
			if _, err := io.WriteString(os.Stdout, licences.Text()); err != nil {
				return failure{err}
			}
			return nil
		},
	}
}

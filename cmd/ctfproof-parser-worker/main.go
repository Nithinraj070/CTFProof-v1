package main

import (
	"context"
	"os"

	"ctfproof.local/ctfproof/internal/parserworker"
)

func main() {
	if len(os.Args) != 1 {
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), parserworker.MaxProcessingTime)
	defer cancel()
	if err := parserworker.Run(ctx, os.Stdin, os.Stdout); err != nil {
		// Never send protocol bytes or raw parser errors to stderr.
		os.Exit(1)
	}
}

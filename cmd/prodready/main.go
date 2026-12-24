package main

import (
	"github.com/2KAY-kat/prodready/internal/cli"
	"os"
)

func main() { os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr)) }

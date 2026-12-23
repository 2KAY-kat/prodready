package main

import (
	"os"
	"github.com/2KAY-kat/prodready/internal/cli"
)

func main() { os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr)) }

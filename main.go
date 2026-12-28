package main

import (
	"os"

	"github.com/simonostendorf/kubelet-credential-provider-vault/cmd"
)

func main() {
	os.Exit(cmd.Execute())
}

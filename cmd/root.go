// Package cmd is the program's one command.
package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/communicationInterface"
	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/config"
	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/confine"
	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/credentialFetcher"
	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/outcome"
	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/provider"
)

const version = "0.1.0"

// Execute runs the program and returns its exit code: 0 when the kubelet got
// an answer, 1 when it got none, 2 for a command line that is none.
//
//	kubelet-credential-provider-vault --config /absolute/path.json
//	kubelet-credential-provider-vault --version
func Execute() int {
	start := time.Now() // before anything else: the program's time is counted from here
	confined := confine.Start()
	switch {
	case len(os.Args) == 2 && os.Args[1] == "--version":
		fmt.Println(version)
		return 0
	case len(os.Args) != 3 || os.Args[1] != "--config":
		fmt.Fprintln(os.Stderr, "usage: "+outcome.Name+" --config /absolute/path.json | --version")
		return 2
	}
	logSocket := ""
	o := run(start, confined, os.Args[2], &logSocket)
	o.Took = time.Since(start)
	logged := logSocket != "" && o.Log(logSocket)
	failed := o.Reason.Kind() == outcome.Refused
	// The kubelet writes a failed run's standard error into its own log and
	// drops a good run's. So the reason is there too when the run failed, and
	// when the machine's log did not take the line.
	if failed || !logged {
		fmt.Fprintln(os.Stderr, o.Line())
	}
	if failed {
		return 1
	}
	return 0
}

func run(start time.Time, confined bool, configFile string, logSocket *string) (o outcome.Outcome) {
	defer func() {
		if recover() != nil { // what was recovered may hold anything, and is dropped
			o = outcome.Outcome{Reason: outcome.InternalError}
		}
	}()
	if !confined {
		return outcome.Outcome{Reason: outcome.InternalError}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	cfg, refused := config.New(configFile)
	if refused != (outcome.Setting{}) {
		return outcome.Outcome{Reason: outcome.SettingsRefused, Setting: refused}
	}
	*logSocket = cfg.LogSocket
	return provider.NewKubeletCredentialProvider(
		communicationInterface.NewStdIOCommunicationInterface(),
		credentialFetcher.NewStoreCredentialFetcher(cfg, outcome.Name+"/"+version),
	).Run(ctx, start)
}

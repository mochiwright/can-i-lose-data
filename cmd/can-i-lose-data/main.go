// Command can-i-lose-data reports which PersistentVolumeClaims a Kubernetes
// ServiceAccount can destroy beyond recovery.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mokshitha-y/can-i-lose-data/internal/analyze"
	"github.com/mokshitha-y/can-i-lose-data/internal/inventory"
	"github.com/mokshitha-y/can-i-lose-data/internal/rbac"
	"github.com/mokshitha-y/can-i-lose-data/internal/report"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

// Exit codes.
const (
	exitOK       = 0
	exitFindings = 1
	exitUsage    = 2
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("can-i-lose-data", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		sa          = fs.String("serviceaccount", "", "ServiceAccount to analyse, as namespace/name (required)")
		from        multiFlag
		namespaces  multiFlag
		kubeconfig  = fs.String("kubeconfig", "", "path to a kubeconfig (default: $KUBECONFIG or ~/.kube/config)")
		kubeContext = fs.String("context", "", "kubeconfig context to use")
		output      = fs.String("output", "text", "output format: text or json")
		failOn      = fs.String("fail-on", "unrecoverable", "exit 1 when a claim is at least this bad: unrecoverable, recoverable, or never")
		timeout     = fs.Duration("timeout", 60*time.Second, "time limit for reading a live cluster")
		showVersion = fs.Bool("version", false, "print the version and exit")
	)
	fs.Var(&from, "from", "read manifests from this file or directory instead of a cluster (repeatable)")
	fs.Var(&namespaces, "namespace", "only analyse claims in this namespace (repeatable)")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: can-i-lose-data --serviceaccount NAMESPACE/NAME [flags]\n\n")
		fmt.Fprintf(stderr, "Shows which PersistentVolumeClaims the ServiceAccount can destroy beyond recovery.\n")
		fmt.Fprintf(stderr, "It only reads objects; it never changes anything.\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if *showVersion {
		fmt.Fprintln(stdout, version)
		return exitOK
	}
	if fs.NArg() > 0 {
		return usageError(stderr, "unexpected argument %q", fs.Arg(0))
	}

	ns, name, ok := strings.Cut(*sa, "/")
	if !ok || ns == "" || name == "" || strings.Contains(name, "/") {
		return usageError(stderr, "--serviceaccount must be namespace/name, got %q", *sa)
	}
	if *output != "text" && *output != "json" {
		return usageError(stderr, "--output must be text or json, got %q", *output)
	}
	threshold := analyze.Unrecoverable + 1 // "never": nothing reaches it
	if *failOn != "never" {
		v, err := analyze.ParseVerdict(*failOn)
		if err != nil || v == analyze.Safe {
			return usageError(stderr, "--fail-on must be unrecoverable, recoverable or never, got %q", *failOn)
		}
		threshold = v
	}
	if len(from) > 0 && (*kubeconfig != "" || *kubeContext != "") {
		return usageError(stderr, "--from cannot be combined with --kubeconfig or --context")
	}

	var (
		inv   *inventory.Inventory
		notes []string
		err   error
	)
	if len(from) > 0 {
		inv, err = inventory.LoadFiles(from)
	} else {
		var cfg, cerr = inventory.RESTConfig(*kubeconfig, *kubeContext)
		if cerr != nil {
			fmt.Fprintf(stderr, "error: %v\n", cerr)
			return exitUsage
		}
		lctx, cancel := context.WithTimeout(ctx, *timeout)
		defer cancel()
		inv, notes, err = inventory.LoadLive(lctx, cfg)
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitUsage
	}

	res, err := analyze.Run(inv, rbac.ForServiceAccount(ns, name), analyze.Options{Namespaces: namespaces})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitUsage
	}
	res.Notes = append(notes, res.Notes...)

	if *output == "json" {
		err = report.JSON(stdout, res)
	} else {
		err = report.Text(stdout, res)
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: writing report: %v\n", err)
		return exitUsage
	}
	if res.Worst() >= threshold {
		return exitFindings
	}
	return exitOK
}

func usageError(w io.Writer, format string, a ...any) int {
	fmt.Fprintf(w, "error: "+format+"\nRun with -h for help.\n", a...)
	return exitUsage
}

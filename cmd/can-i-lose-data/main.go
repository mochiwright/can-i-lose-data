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
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mochiwright/can-i-lose-data/internal/analyze"
	"github.com/mochiwright/can-i-lose-data/internal/inventory"
	"github.com/mochiwright/can-i-lose-data/internal/rbac"
	"github.com/mochiwright/can-i-lose-data/internal/report"

	// Lets kubeconfigs that use the OIDC auth provider work. Exec-based
	// credentials (EKS, GKE, AKS) work without it.
	_ "k8s.io/client-go/plugin/pkg/client/auth"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

// Exit codes.
const (
	exitOK       = 0
	exitFindings = 1
	exitUsage    = 2
)

// exit is os.Exit, replaced in tests.
var exit = os.Exit

// progName is the command name shown in help: "kubectl can-i-lose-data"
// when run as a kubectl plugin, "can-i-lose-data" otherwise.
var progName = "can-i-lose-data"

// displayName returns the name to show for a program started as argv0.
// kubectl runs plugins as kubectl-<name>, with dashes in <name> written as
// underscores.
func displayName(argv0 string) string {
	// Both separators: the plugin may be started with a Windows path.
	base := argv0[strings.LastIndexAny(argv0, `/\`)+1:]
	if strings.HasPrefix(base, "kubectl-") {
		return "kubectl can-i-lose-data"
	}
	return "can-i-lose-data"
}

func main() {
	progName = displayName(os.Args[0])
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	exit(code)
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("can-i-lose-data", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		sa          = fs.String("serviceaccount", "", "ServiceAccount to analyse, as namespace/name")
		allSAs      = fs.Bool("all-serviceaccounts", false, "analyse every ServiceAccount and list the ones that can damage data, worst first")
		from        multiFlag
		namespaces  multiFlag
		kubeconfig  = fs.String("kubeconfig", "", "path to a kubeconfig (default: $KUBECONFIG or ~/.kube/config)")
		kubeContext = fs.String("context", "", "kubeconfig context to use")
		output      = fs.String("output", "text", "output format: text, json, or sarif (for GitHub code scanning; needs --from)")
		failOn      = fs.String("fail-on", "unrecoverable", "exit 1 when a claim is at least this bad: unrecoverable, recoverable, or never")
		timeout     = fs.Duration("timeout", 60*time.Second, "time limit for reading a live cluster")
		showVersion = fs.Bool("version", false, "print the version and exit")
		verbose     = fs.Bool("verbose", false, "text output: show every path for every claim, not just the root causes")
		defaultNS   = fs.String("default-namespace", "", "with --from, the namespace for namespaced objects that set none, as helm install -n or kubectl apply -n would (default \"default\")")
		noBuiltins  = fs.Bool("no-builtin-roles", false, "with --from, do not add Kubernetes' built-in roles (cluster-admin, admin, edit, view)")
		k8sVersion  = fs.String("kubernetes-version", "", "the cluster's Kubernetes version, e.g. 1.35 (read from the cluster when live); before 1.35 \"get\" on pods/exec also allows exec")
	)
	fs.Var(&from, "from", "read manifests from this file or directory (or - for standard input) instead of a cluster (repeatable)")
	fs.Var(&namespaces, "namespace", "only analyse claims in this namespace (repeatable)")
	fs.Var(&namespaces, "n", "shorthand for --namespace")
	fs.StringVar(output, "o", "text", "shorthand for --output")
	fs.BoolVar(verbose, "v", false, "shorthand for --verbose")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: %s --serviceaccount NAMESPACE/NAME [flags]\n", progName)
		fmt.Fprintf(stderr, "       %s --all-serviceaccounts [flags]\n\n", progName)
		fmt.Fprintf(stderr, "Shows which PersistentVolumeClaims a ServiceAccount can destroy beyond recovery,\n")
		fmt.Fprintf(stderr, "or which ServiceAccounts can damage data.\n")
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
	switch {
	case *allSAs && *sa != "":
		return usageError(stderr, "use --serviceaccount or --all-serviceaccounts, not both")
	case *allSAs:
	case *sa == "":
		return usageError(stderr, "--serviceaccount NAMESPACE/NAME or --all-serviceaccounts is required")
	case !ok || ns == "" || name == "" || strings.Contains(name, "/"):
		return usageError(stderr, "--serviceaccount must be namespace/name, got %q", *sa)
	}
	if *output != "text" && *output != "json" && *output != "sarif" {
		return usageError(stderr, "--output must be text, json or sarif, got %q", *output)
	}
	if *output == "sarif" && len(from) == 0 {
		return usageError(stderr, "--output sarif needs --from: code scanning places each result on a file")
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
	if *output == "sarif" && slices.Contains(from, inventory.Stdin) {
		return usageError(stderr, "--output sarif needs files: manifests from standard input have no file for code scanning to point at")
	}
	if *defaultNS != "" && len(from) == 0 {
		return usageError(stderr, "--default-namespace only applies with --from")
	}
	if *noBuiltins && len(from) == 0 {
		return usageError(stderr, "--no-builtin-roles only applies with --from")
	}

	var (
		inv   *inventory.Inventory
		notes []string
		err   error
	)
	if len(from) > 0 {
		inv, err = inventory.LoadFiles(from, *defaultNS)
		if err == nil && inv.Unnamespaced > 0 && *defaultNS == "" {
			notes = append(notes, fmt.Sprintf("%d namespaced object%s in the manifests set no namespace, so they were put in \"default\", as kubectl does without -n. If they are installed into another namespace (helm install -n, kubectl apply -n), pass --default-namespace with it, or paths through those objects are missed.",
				inv.Unnamespaced, map[bool]string{true: "", false: "s"}[inv.Unnamespaced == 1]))
		}
		if err == nil && !*noBuiltins {
			var used []string
			used, err = inv.AddBuiltinRoles()
			if len(used) > 0 {
				notes = append(notes, fmt.Sprintf("Bindings use Kubernetes' built-in role(s) %s, which were added from Kubernetes %s (use --no-builtin-roles to turn this off).",
					strings.Join(used, ", "), inventory.BuiltinRolesVersion))
			}
		}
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

	if missing := inv.MissingRoles(); len(missing) > 0 {
		var system, other []string
		for _, m := range missing {
			if strings.HasPrefix(m, "ClusterRole system:") {
				system = append(system, m)
			} else {
				other = append(other, m)
			}
		}
		if len(other) > 0 {
			notes = append(notes, fmt.Sprintf("Some bindings refer to roles that were not found, so they grant nothing here: %s.", listSome(other)))
		}
		if len(system) > 0 {
			notes = append(notes, fmt.Sprintf("Some bindings refer to system roles that were not found: %s. They may be built-in roles of another Kubernetes version or of a distribution; the results do not include their permissions, so they may miss paths.", listSome(system)))
		}
	}

	version := *k8sVersion
	if version == "" {
		version = inv.ServerVersion
	}
	execNeedsCreate, known, verr := atLeast(version, 1, 35)
	if verr != nil {
		return usageError(stderr, "--kubernetes-version: %v", verr)
	}
	if !known {
		notes = append(notes, "The Kubernetes version is unknown, so \"get\" on pods/exec and pods/attach is counted as allowing exec, as it does before 1.35. Set --kubernetes-version to be exact.")
	}

	opts := analyze.Options{Namespaces: namespaces, ExecNeedsCreate: execNeedsCreate}
	var rs []analyze.Result
	if *allSAs {
		rs, err = analyze.RunAll(inv, opts)
	} else {
		var res analyze.Result
		res, err = analyze.Run(inv, rbac.ForServiceAccount(ns, name), opts)
		rs = []analyze.Result{res}
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitUsage
	}
	worst := analyze.Safe
	for i := range rs {
		rs[i].Notes = append(slices.Clone(notes), rs[i].Notes...)
		worst = max(worst, rs[i].Worst())
	}
	switch {
	case *output == "sarif":
		err = writeSARIF(stdout, inv, rs)
	case *allSAs && *output == "json":
		err = report.JSONAll(stdout, rs)
	case *allSAs:
		err = report.TextAll(stdout, rs, *verbose)
	case *output == "json":
		err = report.JSON(stdout, rs[0])
	default:
		err = report.Text(stdout, rs[0], *verbose)
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: writing report: %v\n", err)
		return exitUsage
	}
	if worst >= threshold {
		return exitFindings
	}
	return exitOK
}

// getwd is os.Getwd, replaced in tests.
var getwd = os.Getwd

func writeSARIF(w io.Writer, inv *inventory.Inventory, rs []analyze.Result) error {
	base, err := getwd()
	if err != nil {
		return err
	}
	return report.SARIF(w, rs, report.SARIFOptions{
		Version: version,
		BaseDir: base,
		Locate: func(binding string) (string, int, bool) {
			src, ok := inv.BindingSource(binding)
			return src.File, src.Line, ok
		},
	})
}

// atLeast reports whether version ("1.35", "v1.35.2") is at least
// major.minor. known is false for an empty version.
func atLeast(version string, major, minor int) (ok, known bool, err error) {
	v := strings.TrimPrefix(strings.TrimSpace(version), "v")
	if v == "" {
		return false, false, nil
	}
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return false, false, fmt.Errorf("want MAJOR.MINOR, got %q", version)
	}
	ma, err1 := strconv.Atoi(parts[0])
	mi, err2 := strconv.Atoi(strings.TrimRight(parts[1], "+"))
	if err1 != nil || err2 != nil {
		return false, false, fmt.Errorf("want MAJOR.MINOR, got %q", version)
	}
	return ma > major || (ma == major && mi >= minor), true, nil
}

func listSome(items []string) string {
	if len(items) > 5 {
		items = append(slices.Clone(items[:5]), fmt.Sprintf("and %d more", len(items)-5))
	}
	return strings.Join(items, ", ")
}

func usageError(w io.Writer, format string, a ...any) int {
	fmt.Fprintf(w, "error: "+format+"\nRun with -h for help.\n", a...)
	return exitUsage
}

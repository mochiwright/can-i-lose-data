package report

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/mochiwright/can-i-lose-data/internal/analyze"
)

// scope describes what was analysed: "4 claims and 1 released volume".
func scope(findings []analyze.Finding) string {
	claims, volumes := 0, 0
	for _, f := range findings {
		if f.Kind == analyze.KindVolume {
			volumes++
		} else {
			claims++
		}
	}
	s := fmt.Sprintf("%d claims", claims)
	if volumes > 0 {
		s += fmt.Sprintf(" and %d released volume%s", volumes, plural(volumes, "", "s"))
	}
	return s
}

func writeNotes(b *strings.Builder, notes []string) {
	if len(notes) == 0 {
		return
	}
	b.WriteString("\nNotes:\n")
	for _, n := range notes {
		fmt.Fprintf(b, "  - %s\n", n)
	}
}

// allNotes returns every note of the results once, in the order first seen.
func allNotes(rs []analyze.Result) []string {
	var out []string
	for _, r := range rs {
		for _, n := range r.Notes {
			if !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	}
	return out
}

// accountName is "namespace/name" for a subject "serviceaccount ns/name".
func accountName(r analyze.Result) string {
	return strings.TrimPrefix(r.Subject, "serviceaccount ")
}

// TextAll writes the report for every ServiceAccount: one line for each
// account that can damage data, worst first. verbose adds each of those
// accounts' full reports.
func TextAll(w io.Writer, rs []analyze.Result, verbose bool) error {
	var b strings.Builder
	fmt.Fprintf(&b, "can-i-lose-data: every ServiceAccount (%d)\n\n", len(rs))
	if len(rs) == 0 {
		b.WriteString("No ServiceAccounts found.\n")
		_, err := io.WriteString(w, b.String())
		return err
	}

	var unsafe []analyze.Result
	unrecoverable, recoverable := 0, 0
	for _, r := range rs {
		switch r.Worst() {
		case analyze.Unrecoverable:
			unrecoverable++
		case analyze.Recoverable:
			recoverable++
		default:
			continue
		}
		unsafe = append(unsafe, r)
	}
	if len(unsafe) > 0 {
		width := len("ServiceAccount")
		for _, r := range unsafe {
			width = max(width, len(accountName(r)))
		}
		fmt.Fprintf(&b, "%-*s  %13s  %11s  %s\n", width, "ServiceAccount", "Unrecoverable", "Recoverable", "Main root cause")
		for _, r := range unsafe {
			root := "-"
			if len(r.RootCauses) > 0 {
				root = grantNames(r.RootCauses[0].Grants)
				if n := len(r.RootCauses) - 1; n > 0 {
					root += fmt.Sprintf(" (and %d more)", n)
				}
			}
			fmt.Fprintf(&b, "%-*s  %13d  %11d  %s\n", width, accountName(r),
				r.Count(analyze.Unrecoverable), r.Count(analyze.Recoverable), root)
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "Summary: of %d ServiceAccount%s, %d can make data unrecoverable, %d can damage only recoverable data, %d %s safe (of %s)\n",
		len(rs), plural(len(rs), "", "s"), unrecoverable, recoverable, len(rs)-len(unsafe),
		plural(len(rs)-len(unsafe), "is", "are"), scope(rs[0].Findings))
	writeNotes(&b, allNotes(rs))
	if len(unsafe) > 0 && !verbose {
		b.WriteString("\nRun with --serviceaccount NAMESPACE/NAME, or with --verbose, to see the paths.\n")
	}
	if _, err := io.WriteString(w, b.String()); err != nil {
		return err
	}
	if !verbose {
		return nil
	}
	for _, r := range unsafe {
		r.Notes = nil // printed once above
		if _, err := io.WriteString(w, "\n"+strings.Repeat("=", 72)+"\n\n"); err != nil {
			return err
		}
		if err := Text(w, r, true); err != nil {
			return err
		}
	}
	return nil
}

type jsonAll struct {
	SchemaVersion int `json:"schemaVersion"`
	// Summary counts accounts by their worst verdict.
	Summary         map[string]int `json:"summary"`
	ServiceAccounts []jsonReport   `json:"serviceAccounts"`
	Notes           []string       `json:"notes"`
}

// JSONAll writes the machine-readable report for every ServiceAccount, in
// the order given. Each account's report has the shape of JSON's, without
// schemaVersion. Notes that every account has are listed once at the top;
// an account's own notes stay in its report.
func JSONAll(w io.Writer, rs []analyze.Result) error {
	out := jsonAll{
		SchemaVersion:   SchemaVersion,
		Summary:         map[string]int{"serviceAccounts": len(rs), "unrecoverable": 0, "recoverable": 0, "safe": 0},
		ServiceAccounts: []jsonReport{},
		Notes:           []string{},
	}
	shared := func(n string) bool {
		for _, r := range rs {
			if !slices.Contains(r.Notes, n) {
				return false
			}
		}
		return true
	}
	for _, n := range allNotes(rs) {
		if shared(n) {
			out.Notes = append(out.Notes, n)
		}
	}
	for _, r := range rs {
		out.Summary[strings.ToLower(r.Worst().String())]++
		jr := toJSON(r)
		jr.Notes = []string{}
		for _, n := range r.Notes {
			if !shared(n) {
				jr.Notes = append(jr.Notes, n)
			}
		}
		out.ServiceAccounts = append(out.ServiceAccounts, jr)
	}
	return encode(w, out)
}

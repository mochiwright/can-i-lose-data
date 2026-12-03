// Package report renders an analysis result as text or JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/mochiwright/can-i-lose-data/internal/analyze"
	"github.com/mochiwright/can-i-lose-data/internal/rbac"
)

// SchemaVersion is bumped when the JSON shape changes incompatibly. Version 2
// added "kind" to findings, with released volumes as a second kind. Fields
// added since without a bump: "rootCauses", and "rootCause" on vectors.
const SchemaVersion = 2

// maxReachableShown caps the identity list in text output.
const maxReachableShown = 10

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// rootList is the root-cause numbers a finding's paths start from, as
// "[1]" or "[1, 3]", or "" when there are none.
func rootList(f analyze.Finding) string {
	var nums []int
	for _, v := range f.Vectors {
		if v.RootCause > 0 && !slices.Contains(nums, v.RootCause) {
			nums = append(nums, v.RootCause)
		}
	}
	if len(nums) == 0 {
		return ""
	}
	slices.Sort(nums)
	parts := make([]string, len(nums))
	for i, n := range nums {
		parts[i] = strconv.Itoa(n)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func grantNames(gs []rbac.Grant) string {
	names := make([]string, len(gs))
	for i, g := range gs {
		names[i] = g.String()
	}
	return strings.Join(names, " and ")
}

func leadsTo(rc analyze.RootCause) string {
	var parts []string
	if rc.Unrecoverable > 0 {
		parts = append(parts, fmt.Sprintf("%d unrecoverable", rc.Unrecoverable))
	}
	if rc.Recoverable > 0 {
		parts = append(parts, fmt.Sprintf("%d recoverable", rc.Recoverable))
	}
	return strings.Join(parts, " and ")
}

// Text writes the human-readable report. By default each unsafe claim is
// one line that points to its root causes; verbose adds every proof path.
func Text(w io.Writer, r analyze.Result, verbose bool) error {
	var b strings.Builder
	fmt.Fprintf(&b, "can-i-lose-data: %s\n\n", r.Subject)
	if n := len(r.Reachable); n > 0 && verbose {
		fmt.Fprintf(&b, "Can also act as %d other identit%s:\n", n, plural(n, "y", "ies"))
		for i, id := range r.Reachable {
			if i == maxReachableShown {
				fmt.Fprintf(&b, "  ... and %d more (use --output json for all)\n", n-i)
				break
			}
			fmt.Fprintf(&b, "  - %s, via: %s\n", id.Subject, id.Path[len(id.Path)-1])
		}
		b.WriteString("\n")
	} else if n > 0 {
		var names []string
		for i, id := range r.Reachable {
			if i == maxReachableShown {
				names = append(names, fmt.Sprintf("and %d more", n-i))
				break
			}
			names = append(names, id.Subject.String())
		}
		fmt.Fprintf(&b, "Can also act as %d other identit%s: %s\n\n", n, plural(n, "y", "ies"), strings.Join(names, ", "))
	}

	if len(r.RootCauses) > 0 {
		fmt.Fprintf(&b, "Root causes: every path starts with one of these bindings of %s.\n", r.Subject)
		b.WriteString("Removing or narrowing them is where a fix starts.\n\n")
		for i, rc := range r.RootCauses {
			fmt.Fprintf(&b, "  [%d] %s\n", i+1, grantNames(rc.Grants))
			fmt.Fprintf(&b, "      leads to %s\n", leadsTo(rc))
			fmt.Fprintf(&b, "      for example, %s:\n", rc.ExampleOf)
			for j, s := range rc.Example.Steps {
				prefix := "        "
				if j > 0 {
					prefix = "        -> "
				}
				fmt.Fprintf(&b, "%s%s\n", prefix, s)
			}
			b.WriteString("\n")
		}
	}

	width := 0
	for _, f := range r.Findings {
		if f.Verdict != analyze.Safe {
			width = max(width, len(f.ObjectName()))
		}
	}
	counts := map[analyze.Verdict]int{}
	unsafe := 0
	for _, f := range r.Findings {
		counts[f.Verdict]++
		if f.Verdict == analyze.Safe {
			continue
		}
		unsafe++
		roots := rootList(f)
		if !verbose {
			line := fmt.Sprintf("%-*s  %s", width, f.ObjectName(), roots)
			if f.Detail != "" {
				line += "  (" + f.Detail + ")"
			}
			fmt.Fprintf(&b, "%-13s  %s\n", f.Verdict, strings.TrimRight(line, " "))
			continue
		}
		fmt.Fprintf(&b, "%-13s  %s\n", f.Verdict, strings.TrimRight(f.ObjectName()+"  "+roots, " "))
		if f.Detail != "" {
			fmt.Fprintf(&b, "  (%s)\n", f.Detail)
		}
		for _, v := range f.Vectors {
			for i, s := range v.Steps {
				prefix := "    -> "
				if i == 0 {
					prefix = "  * "
				}
				fmt.Fprintf(&b, "%s%s\n", prefix, s)
			}
		}
		for _, p := range f.Recovery {
			label := "  protected: "
			if f.Verdict == analyze.Unrecoverable {
				label = "  no backup: "
			}
			fmt.Fprintf(&b, "%s%s\n", label, p)
		}
		b.WriteString("\n")
	}
	if unsafe > 0 && !verbose {
		b.WriteString("\n")
	}
	if len(r.Findings) == 0 {
		b.WriteString("No PersistentVolumeClaims found.\n\n")
	}
	claims, volumes := 0, 0
	for _, f := range r.Findings {
		if f.Kind == analyze.KindVolume {
			volumes++
		} else {
			claims++
		}
	}
	scope := fmt.Sprintf("%d claims", claims)
	if volumes > 0 {
		scope += fmt.Sprintf(" and %d released volume%s", volumes, plural(volumes, "", "s"))
	}
	fmt.Fprintf(&b, "Summary: %d unrecoverable, %d recoverable, %d safe (of %s)\n",
		counts[analyze.Unrecoverable], counts[analyze.Recoverable], counts[analyze.Safe], scope)
	if len(r.Notes) > 0 {
		b.WriteString("\nNotes:\n")
		for _, n := range r.Notes {
			fmt.Fprintf(&b, "  - %s\n", n)
		}
	}
	if unsafe > 0 && !verbose {
		b.WriteString("\nRun with --verbose to see every path for every claim.\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

type jsonVector struct {
	Kind     string   `json:"kind"`
	Destroys bool     `json:"destroys"`
	Steps    []string `json:"steps"`
	// RootCause is the id of the root cause the path starts from; it is
	// left out for paths of safe findings.
	RootCause int `json:"rootCause,omitempty"`
}

type jsonExample struct {
	Object   string   `json:"object"`
	Kind     string   `json:"kind"`
	Destroys bool     `json:"destroys"`
	Steps    []string `json:"steps"`
}

type jsonRootCause struct {
	ID            int         `json:"id"`
	Grants        []string    `json:"grants"`
	Unrecoverable int         `json:"unrecoverable"`
	Recoverable   int         `json:"recoverable"`
	Example       jsonExample `json:"example"`
}

type jsonFinding struct {
	Kind      string       `json:"kind"`
	Namespace string       `json:"namespace"`
	Name      string       `json:"name"`
	Detail    string       `json:"detail,omitempty"`
	Verdict   string       `json:"verdict"`
	Vectors   []jsonVector `json:"vectors"`
	Recovery  []string     `json:"recovery"`
}

type jsonIdentity struct {
	Subject string   `json:"subject"`
	Path    []string `json:"path"`
}

type jsonReport struct {
	SchemaVersion int             `json:"schemaVersion"`
	Subject       string          `json:"subject"`
	Reachable     []jsonIdentity  `json:"reachable"`
	Summary       map[string]int  `json:"summary"`
	RootCauses    []jsonRootCause `json:"rootCauses"`
	Findings      []jsonFinding   `json:"findings"`
	Notes         []string        `json:"notes"`
}

// JSON writes the machine-readable report.
func JSON(w io.Writer, r analyze.Result) error {
	out := jsonReport{
		SchemaVersion: SchemaVersion,
		Subject:       r.Subject,
		Summary:       map[string]int{"unrecoverable": 0, "recoverable": 0, "safe": 0},
		Reachable:     []jsonIdentity{},
		RootCauses:    []jsonRootCause{},
		Findings:      []jsonFinding{},
		Notes:         r.Notes,
	}
	for _, id := range r.Reachable {
		out.Reachable = append(out.Reachable, jsonIdentity{Subject: id.Subject.String(), Path: id.Path})
	}
	for i, rc := range r.RootCauses {
		grants := make([]string, len(rc.Grants))
		for j, g := range rc.Grants {
			grants[j] = g.String()
		}
		out.RootCauses = append(out.RootCauses, jsonRootCause{
			ID: i + 1, Grants: grants, Unrecoverable: rc.Unrecoverable, Recoverable: rc.Recoverable,
			Example: jsonExample{Object: rc.ExampleOf, Kind: rc.Example.Kind, Destroys: rc.Example.Destroys, Steps: rc.Example.Steps},
		})
	}
	if out.Notes == nil {
		out.Notes = []string{}
	}
	for _, f := range r.Findings {
		out.Summary[strings.ToLower(f.Verdict.String())]++
		jf := jsonFinding{
			Kind:      f.Kind,
			Detail:    f.Detail,
			Namespace: f.Namespace,
			Name:      f.Name,
			Verdict:   strings.ToLower(f.Verdict.String()),
			Vectors:   []jsonVector{},
			Recovery:  f.Recovery,
		}
		if jf.Recovery == nil {
			jf.Recovery = []string{}
		}
		for _, v := range f.Vectors {
			jf.Vectors = append(jf.Vectors, jsonVector{Kind: v.Kind, Destroys: v.Destroys, Steps: v.Steps, RootCause: v.RootCause})
		}
		out.Findings = append(out.Findings, jf)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(out)
}

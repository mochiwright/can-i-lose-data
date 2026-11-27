// Package report renders an analysis result as text or JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/mokshitha-y/can-i-lose-data/internal/analyze"
)

// SchemaVersion is bumped when the JSON shape changes incompatibly. Version 2
// added "kind" to findings, with released volumes as a second kind.
const SchemaVersion = 2

// maxReachableShown caps the identity list in text output.
const maxReachableShown = 10

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// objectName is how a finding's object is written: namespace/name for a
// claim, persistentvolume/name for a volume.
func objectName(f analyze.Finding) string {
	if f.Kind == analyze.KindVolume {
		return "persistentvolume/" + f.Name
	}
	return f.Namespace + "/" + f.Name
}

// Text writes the human-readable report.
func Text(w io.Writer, r analyze.Result) error {
	var b strings.Builder
	fmt.Fprintf(&b, "can-i-lose-data: %s\n\n", r.Subject)
	if n := len(r.Reachable); n > 0 {
		fmt.Fprintf(&b, "Can also act as %d other identit%s:\n", n, plural(n, "y", "ies"))
		for i, id := range r.Reachable {
			if i == maxReachableShown {
				fmt.Fprintf(&b, "  ... and %d more (use --output json for all)\n", n-i)
				break
			}
			fmt.Fprintf(&b, "  - %s, via: %s\n", id.Subject, id.Path[len(id.Path)-1])
		}
		b.WriteString("\n")
	}
	counts := map[analyze.Verdict]int{}
	for _, f := range r.Findings {
		counts[f.Verdict]++
		if f.Verdict == analyze.Safe {
			continue
		}
		fmt.Fprintf(&b, "%-13s  %s\n", f.Verdict, objectName(f))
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
	_, err := io.WriteString(w, b.String())
	return err
}

type jsonVector struct {
	Kind     string   `json:"kind"`
	Destroys bool     `json:"destroys"`
	Steps    []string `json:"steps"`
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
	SchemaVersion int            `json:"schemaVersion"`
	Subject       string         `json:"subject"`
	Reachable     []jsonIdentity `json:"reachable"`
	Summary       map[string]int `json:"summary"`
	Findings      []jsonFinding  `json:"findings"`
	Notes         []string       `json:"notes"`
}

// JSON writes the machine-readable report.
func JSON(w io.Writer, r analyze.Result) error {
	out := jsonReport{
		SchemaVersion: SchemaVersion,
		Subject:       r.Subject,
		Summary:       map[string]int{"unrecoverable": 0, "recoverable": 0, "safe": 0},
		Reachable:     []jsonIdentity{},
		Findings:      []jsonFinding{},
		Notes:         r.Notes,
	}
	for _, id := range r.Reachable {
		out.Reachable = append(out.Reachable, jsonIdentity{Subject: id.Subject.String(), Path: id.Path})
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
			jf.Vectors = append(jf.Vectors, jsonVector{Kind: v.Kind, Destroys: v.Destroys, Steps: v.Steps})
		}
		out.Findings = append(out.Findings, jf)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(out)
}

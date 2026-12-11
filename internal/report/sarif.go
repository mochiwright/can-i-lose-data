package report

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/mochiwright/can-i-lose-data/internal/analyze"
)

// SARIF rule ids. They are part of each alert's identity in code scanning,
// so they must not change.
const (
	RuleUnrecoverable = "unrecoverable-data-loss"
	RuleRecoverable   = "recoverable-data-loss"
)

// Locator returns the file and line a binding ("RoleBinding ns/name") was
// read from.
type Locator func(binding string) (file string, line int, ok bool)

// SARIFOptions are what SARIF output needs beyond the results.
type SARIFOptions struct {
	Version string // the tool's version
	// BaseDir is the directory paths are made relative to, normally the
	// repository root the tool runs in.
	BaseDir string
	Locate  Locator
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      sarifText      `json:"fullDescription"`
	Help                 sarifHelp      `json:"help"`
	DefaultConfiguration sarifLevel     `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties"`
}

type sarifHelp struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown"`
}

type sarifLevel struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	RelatedLocations    []sarifLocation   `json:"relatedLocations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
}

type sarifLocation struct {
	ID               int                   `json:"id,omitempty"`
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
	Message          *sarifText            `json:"message,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

const fixHelp = "Every path to the data starts with this binding. Remove it, or narrow the role it grants, " +
	"so the ServiceAccount can no longer delete or change the claims, their volumes, their owners, or pods that mount them. " +
	"Run `can-i-lose-data --serviceaccount NAMESPACE/NAME --verbose` to see every path."

var sarifRules = []sarifRule{
	{
		ID:                   RuleUnrecoverable,
		Name:                 "UnrecoverableDataLoss",
		ShortDescription:     sarifText{"A ServiceAccount can destroy volume data beyond recovery"},
		FullDescription:      sarifText{"A binding lets a ServiceAccount destroy the data of a PersistentVolumeClaim so that no backup or retained volume can bring it back."},
		Help:                 sarifHelp{Text: fixHelp, Markdown: fixHelp},
		DefaultConfiguration: sarifLevel{"error"},
		Properties: map[string]any{"tags": []string{"security", "kubernetes", "rbac", "data-loss"},
			"security-severity": "9.1", "precision": "high", "problem.severity": "error"},
	},
	{
		ID:                   RuleRecoverable,
		Name:                 "RecoverableDataLoss",
		ShortDescription:     sarifText{"A ServiceAccount can damage volume data that a backup can restore"},
		FullDescription:      sarifText{"A binding lets a ServiceAccount delete or damage the data of a PersistentVolumeClaim, but a snapshot, a backup or a retained volume keeps a copy."},
		Help:                 sarifHelp{Text: fixHelp, Markdown: fixHelp},
		DefaultConfiguration: sarifLevel{"warning"},
		Properties: map[string]any{"tags": []string{"security", "kubernetes", "rbac", "data-loss"},
			"security-severity": "5.0", "precision": "high", "problem.severity": "warning"},
	},
}

// uri writes path for SARIF: relative to base, with forward slashes, when
// it is inside base; an absolute file URI otherwise. A relative path is
// relative to base.
func uri(path, base string) string {
	if !filepath.IsAbs(path) {
		path = filepath.Join(base, path)
	}
	if rel, err := filepath.Rel(base, path); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return filepath.ToSlash(rel)
	}
	return fileURI(path)
}

// fileURI turns an absolute path into a file URI. A Windows path such as
// C:\repo\x.yaml becomes file:///C:/repo/x.yaml.
func fileURI(path string) string {
	if len(path) >= 2 && path[1] == ':' {
		return "file:///" + strings.ReplaceAll(path, `\`, "/")
	}
	return "file://" + filepath.ToSlash(path)
}

func fingerprint(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:16])
}

// headline is the first sentence of a message, which code scanning shows
// as the alert's title.
func headline(account string, v analyze.Verdict, through string) string {
	if v == analyze.Unrecoverable {
		return fmt.Sprintf("ServiceAccount %s can destroy data beyond recovery through %s.", account, through)
	}
	return fmt.Sprintf("ServiceAccount %s can damage data that a backup can restore through %s.", account, through)
}

// SARIF writes the results as SARIF 2.1.0 for code scanning. Each root
// cause of each account is one result, placed on its binding, since that
// binding is what a fix changes. A finding whose paths start from none of
// the account's bindings becomes a result of its own, without a location.
func SARIF(w io.Writer, rs []analyze.Result, opts SARIFOptions) error {
	run := sarifRun{
		Tool: sarifTool{Driver: sarifDriver{
			Name:           "can-i-lose-data",
			Version:        opts.Version,
			InformationURI: "https://github.com/mochiwright/can-i-lose-data",
			Rules:          sarifRules,
		}},
		Results: []sarifResult{},
	}
	locate := func(binding string, id int, msg string) (sarifLocation, bool) {
		file, line, ok := opts.Locate(binding)
		if !ok {
			return sarifLocation{}, false
		}
		loc := sarifLocation{ID: id, PhysicalLocation: sarifPhysicalLocation{
			ArtifactLocation: sarifArtifact{URI: uri(file, opts.BaseDir)},
			Region:           sarifRegion{StartLine: line},
		}}
		if msg != "" {
			loc.Message = &sarifText{msg}
		}
		return loc, true
	}
	for _, r := range rs {
		account := accountName(r)
		for _, rc := range r.RootCauses {
			rule, level, verdict := RuleRecoverable, "warning", analyze.Recoverable
			if rc.Unrecoverable > 0 {
				rule, level, verdict = RuleUnrecoverable, "error", analyze.Unrecoverable
			}
			res := sarifResult{
				RuleID: rule,
				Level:  level,
				Message: sarifText{fmt.Sprintf("%s Claims: %d unrecoverable, %d recoverable. For example, %s: %s.",
					headline(account, verdict, grantNames(rc.Grants)), rc.Unrecoverable, rc.Recoverable, rc.ExampleOf, strings.Join(rc.Example.Steps, ", then "))},
				Locations:           []sarifLocation{},
				PartialFingerprints: map[string]string{"canILoseData/v1": fingerprint(rule, account, grantNames(rc.Grants))},
			}
			for i, g := range rc.Grants {
				if len(res.Locations) == 0 {
					if loc, ok := locate(g.Binding, 0, ""); ok {
						res.Locations = append(res.Locations, loc)
						continue
					}
				}
				if loc, ok := locate(g.Binding, i+1, "also needed: "+g.String()); ok {
					res.RelatedLocations = append(res.RelatedLocations, loc)
				}
			}
			run.Results = append(run.Results, res)
		}
		for _, f := range r.Findings {
			if f.Verdict == analyze.Safe || rootList(f) != "" {
				continue
			}
			rule, level := RuleRecoverable, "warning"
			if f.Verdict == analyze.Unrecoverable {
				rule, level = RuleUnrecoverable, "error"
			}
			run.Results = append(run.Results, sarifResult{
				RuleID:              rule,
				Level:               level,
				Message:             sarifText{fmt.Sprintf("%s %s", headline(account, f.Verdict, f.ObjectName()), strings.Join(f.Vectors[0].Steps, ", then ")+".")},
				Locations:           []sarifLocation{},
				PartialFingerprints: map[string]string{"canILoseData/v1": fingerprint(rule, account, f.ObjectName())},
			})
		}
	}
	return encode(w, sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{run},
	})
}

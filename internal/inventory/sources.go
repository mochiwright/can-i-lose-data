package inventory

import (
	"bufio"
	"bytes"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"
)

// Source is where an object was read from: a file (an absolute path), and
// the line its YAML document starts on (1 for JSON files).
type Source struct {
	File string
	Line int
}

// BindingSource returns where a binding was read from, by the name the
// rbac package gives it: "RoleBinding ns/name" or "ClusterRoleBinding
// name". ok is false for live clusters and for bindings not read from a
// file.
func (inv *Inventory) BindingSource(binding string) (Source, bool) {
	s, ok := inv.sources[binding]
	return s, ok
}

// recordSources remembers the file and line of every RoleBinding and
// ClusterRoleBinding in data. It splits the documents itself, so a document
// it cannot read only loses its location; AddManifests reports the error.
func (inv *Inventory) recordSources(file string, data []byte) {
	trimmed := bytes.TrimSpace(data)
	if bytes.HasPrefix(trimmed, []byte("{")) || bytes.HasPrefix(trimmed, []byte("[")) {
		inv.recordDoc(Source{File: file, Line: 1}, data)
		return
	}
	for _, d := range yamlDocuments(data) {
		inv.recordDoc(Source{File: file, Line: d.line}, d.body)
	}
}

type header struct {
	Kind     string `json:"kind"`
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Items []header `json:"items"`
}

func (inv *Inventory) recordDoc(src Source, body []byte) {
	var h header
	if yaml.Unmarshal(body, &h) != nil {
		return
	}
	inv.recordHeader(src, h)
}

func (inv *Inventory) recordHeader(src Source, h header) {
	for _, item := range h.Items {
		inv.recordHeader(src, item) // items of a List are on its line
	}
	var key string
	switch h.Kind {
	case "RoleBinding":
		ns := h.Metadata.Namespace
		if ns == "" {
			ns = corev1.NamespaceDefault
		}
		key = "RoleBinding " + ns + "/" + h.Metadata.Name
	case "ClusterRoleBinding":
		key = "ClusterRoleBinding " + h.Metadata.Name
	default:
		return
	}
	if _, seen := inv.sources[key]; !seen {
		inv.sources[key] = src // the first definition, as in the inventory
	}
}

type yamlDoc struct {
	line int // first line with content, from 1
	body []byte
}

// yamlDocuments splits a YAML stream on "---" lines the way the Kubernetes
// YAML reader does, and returns each document with the line of its first
// line that is not blank or a comment.
func yamlDocuments(data []byte) []yamlDoc {
	var (
		docs []yamlDoc
		cur  yamlDoc
		body bytes.Buffer
	)
	flush := func() {
		if cur.line > 0 {
			cur.body = bytes.Clone(body.Bytes())
			docs = append(docs, cur)
		}
		cur = yamlDoc{}
		body.Reset()
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(nil, len(data)+1)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if strings.HasPrefix(line, "---") {
			flush()
			continue
		}
		body.WriteString(line + "\n")
		if t := strings.TrimSpace(line); cur.line == 0 && t != "" && !strings.HasPrefix(t, "#") {
			cur.line = n
		}
	}
	flush()
	return docs
}

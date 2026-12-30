package descriptor_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/concertalis/security/descriptor"
)

var update = flag.Bool("update", false, "update golden files")

func samplePermissions() []string {
	return []string{"users.write", "billing.read", "users.read", "users.write"}
}

func TestSchemaVersion(t *testing.T) {
	t.Parallel()

	if descriptor.SchemaVersion != 1 {
		t.Fatalf("SchemaVersion = %d, want 1", descriptor.SchemaVersion)
	}
}

func TestExportGolden(t *testing.T) {
	t.Parallel()

	graph, err := descriptor.Export(samplePermissions())
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	got, err := graph.JSON()
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	if *update {
		if mkdirErr := os.MkdirAll("testdata", 0o755); mkdirErr != nil {
			t.Fatalf("create testdata: %v", mkdirErr)
		}
		if writeErr := os.WriteFile(filepath.Join("testdata", "permissions.golden.json"), got, 0o644); writeErr != nil {
			t.Fatalf("write golden: %v", writeErr)
		}
	}
	want, err := os.ReadFile(filepath.Join("testdata", "permissions.golden.json"))
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("graph does not match golden\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestExportJSONIsByteStable(t *testing.T) {
	t.Parallel()

	firstGraph, err := descriptor.Export(samplePermissions())
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	againGraph, err := descriptor.Export(samplePermissions())
	if err != nil {
		t.Fatalf("Export again: %v", err)
	}
	reversed := slices.Clone(samplePermissions())
	slices.Reverse(reversed)
	reorderedGraph, err := descriptor.Export(reversed)
	if err != nil {
		t.Fatalf("Export reordered: %v", err)
	}
	first, err := firstGraph.JSON()
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	again, err := againGraph.JSON()
	if err != nil {
		t.Fatalf("JSON again: %v", err)
	}
	reordered, err := reorderedGraph.JSON()
	if err != nil {
		t.Fatalf("JSON reordered: %v", err)
	}
	if !bytes.Equal(first, again) {
		t.Fatal("graph JSON is not byte-stable across two runs")
	}
	if !bytes.Equal(first, reordered) {
		t.Fatal("graph JSON changed with input order")
	}
	if firstGraph.Revision != reorderedGraph.Revision {
		t.Fatalf("revision changed with input order: %q != %q", firstGraph.Revision, reorderedGraph.Revision)
	}
}

func TestGraphJSONPreservesSourceSpanLines(t *testing.T) {
	graph, err := descriptor.Export([]string{"users.read"})
	if err != nil {
		t.Fatal(err)
	}
	graph.Nodes[0].SourceSpan = descriptor.SourceSpan{File: "permissions.go", StartLine: 3, EndLine: 7}
	data, err := graph.JSON()
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Nodes []struct {
			SourceSpan struct {
				Start int `json:"start_line"`
				End   int `json:"end_line"`
			} `json:"source_span"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	if len(document.Nodes) != 1 || document.Nodes[0].SourceSpan.Start != 3 || document.Nodes[0].SourceSpan.End != 7 {
		t.Fatalf("JSON source span did not preserve distinct start and end lines: %s", data)
	}
}

func TestExportProjectsPermissions(t *testing.T) {
	t.Parallel()

	graph, err := descriptor.Export(samplePermissions())
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	if graph.SchemaVersion != descriptor.SchemaVersion {
		t.Fatalf("graph schema version = %d, want %d", graph.SchemaVersion, descriptor.SchemaVersion)
	}
	if graph.Revision == "" {
		t.Fatal("graph revision is empty")
	}
	wantIDs := []string{"permission:billing.read", "permission:users.read", "permission:users.write"}
	if len(graph.Nodes) != len(wantIDs) {
		t.Fatalf("nodes = %d, want %d", len(graph.Nodes), len(wantIDs))
	}
	for index, node := range graph.Nodes {
		if node.ID != wantIDs[index] {
			t.Errorf("node %d ID = %q, want %q", index, node.ID, wantIDs[index])
		}
		if node.Kind != "permission" {
			t.Errorf("node %q kind = %q, want permission", node.ID, node.Kind)
		}
		if node.Name != strings.TrimPrefix(wantIDs[index], "permission:") {
			t.Errorf("node %q name = %q, want %q", node.ID, node.Name, strings.TrimPrefix(wantIDs[index], "permission:"))
		}
		if node.SchemaVersion != descriptor.SchemaVersion {
			t.Errorf("node %q schema version = %d", node.ID, node.SchemaVersion)
		}
		if node.SourceSpan != (descriptor.SourceSpan{}) {
			t.Errorf("node %q source span = %+v, want empty", node.ID, node.SourceSpan)
		}
		if node.Confidence != "declared" {
			t.Errorf("node %q confidence = %q, want declared", node.ID, node.Confidence)
		}
		if node.Evidence != "declared" {
			t.Errorf("node %q evidence = %q, want declared", node.ID, node.Evidence)
		}
	}
	if len(graph.Edges) != 0 {
		t.Fatalf("edges = %+v, want none", graph.Edges)
	}
}

func TestExportEmpty(t *testing.T) {
	t.Parallel()

	graph, err := descriptor.Export(nil)
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	if graph.SchemaVersion != descriptor.SchemaVersion {
		t.Fatalf("graph schema version = %d, want %d", graph.SchemaVersion, descriptor.SchemaVersion)
	}
	if graph.Revision == "" {
		t.Fatal("graph revision is empty")
	}
	if graph.Nodes == nil || len(graph.Nodes) != 0 {
		t.Fatalf("nodes = %#v, want empty non-nil slice", graph.Nodes)
	}
	if graph.Edges == nil || len(graph.Edges) != 0 {
		t.Fatalf("edges = %#v, want empty non-nil slice", graph.Edges)
	}
	data, err := graph.JSON()
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	for _, want := range []string{`"nodes": []`, `"edges": []`} {
		if !bytes.Contains(data, []byte(want)) {
			t.Errorf("JSON does not contain %s:\n%s", want, data)
		}
	}
}

func TestExportRejectsInvalidPermissions(t *testing.T) {
	t.Parallel()

	for _, permission := range []string{"", " ", "\t", "\n", " users.read", "users.read ", "\tusers.read\n"} {
		graph, err := descriptor.Export([]string{"valid.read", permission})
		if err == nil {
			t.Errorf("Export(%q) got nil error", permission)
		}
		if graph.SchemaVersion != 0 || graph.Revision != "" || graph.Nodes != nil || graph.Edges != nil {
			t.Errorf("Export(%q) returned partial graph %+v", permission, graph)
		}
	}
}

func validEdge(graph *descriptor.Graph) descriptor.Edge {
	return descriptor.Edge{
		From:       graph.Nodes[0].ID,
		Kind:       "references",
		To:         graph.Nodes[0].ID,
		Confidence: "declared",
		Evidence:   "declared",
	}
}

func TestGraphJSONValidates(t *testing.T) {
	t.Parallel()

	base, err := descriptor.Export(samplePermissions())
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	type graphEditCase struct {
		edit func(*descriptor.Graph)
		name string
	}
	cases := []graphEditCase{
		{name: "wrong schema version", edit: func(g *descriptor.Graph) { g.SchemaVersion = 2 }},
		{name: "empty revision", edit: func(g *descriptor.Graph) { g.Revision = "" }},
		{name: "whitespace revision", edit: func(g *descriptor.Graph) { g.Revision = "   " }},
		{name: "wrong kind", edit: func(g *descriptor.Graph) { g.Nodes[0].Kind = "symbol" }},
		{name: "wrong id prefix", edit: func(g *descriptor.Graph) { g.Nodes[0].ID = "symbol:billing.read" }},
		{name: "id without separator", edit: func(g *descriptor.Graph) { g.Nodes[0].ID = "permission" }},
		{name: "id does not match name", edit: func(g *descriptor.Graph) {
			g.Nodes[0].ID = "permission:users.read"
		}},
		{name: "empty name", edit: func(g *descriptor.Graph) { g.Nodes[0].Name = "" }},
		{name: "whitespace name", edit: func(g *descriptor.Graph) { g.Nodes[0].Name = " billing.read" }},
		{name: "empty span file with start line", edit: func(g *descriptor.Graph) {
			g.Nodes[0].SourceSpan = descriptor.SourceSpan{StartLine: 1}
		}},
		{name: "named span without start line", edit: func(g *descriptor.Graph) {
			g.Nodes[0].SourceSpan = descriptor.SourceSpan{File: "permissions.go"}
		}},
		{name: "end column without end line", edit: func(g *descriptor.Graph) {
			g.Nodes[0].SourceSpan = descriptor.SourceSpan{File: "permissions.go", StartLine: 1, EndColumn: 2}
		}},
		{name: "end line before start line", edit: func(g *descriptor.Graph) {
			g.Nodes[0].SourceSpan = descriptor.SourceSpan{File: "permissions.go", StartLine: 2, EndLine: 1}
		}},
		{name: "end column before start column", edit: func(g *descriptor.Graph) {
			g.Nodes[0].SourceSpan = descriptor.SourceSpan{File: "permissions.go", StartLine: 1, StartColumn: 2, EndLine: 1, EndColumn: 1}
		}},
		{name: "wrong node schema version", edit: func(g *descriptor.Graph) { g.Nodes[0].SchemaVersion = 2 }},
		{name: "wrong confidence", edit: func(g *descriptor.Graph) { g.Nodes[0].Confidence = "inferred" }},
		{name: "empty evidence", edit: func(g *descriptor.Graph) { g.Nodes[0].Evidence = "" }},
		{name: "duplicate node", edit: func(g *descriptor.Graph) { g.Nodes = append(g.Nodes, g.Nodes[0]) }},
		{name: "edge with missing target", edit: func(g *descriptor.Graph) {
			edge := validEdge(g)
			edge.To = "permission:missing"
			g.Edges = append(g.Edges, edge)
		}},
		{name: "edge with missing source", edit: func(g *descriptor.Graph) {
			edge := validEdge(g)
			edge.From = "permission:missing"
			g.Edges = append(g.Edges, edge)
		}},
		{name: "edge without kind", edit: func(g *descriptor.Graph) {
			edge := validEdge(g)
			edge.Kind = ""
			g.Edges = append(g.Edges, edge)
		}},
		{name: "edge wrong confidence", edit: func(g *descriptor.Graph) {
			edge := validEdge(g)
			edge.Confidence = "inferred"
			g.Edges = append(g.Edges, edge)
		}},
		{name: "edge empty evidence", edit: func(g *descriptor.Graph) {
			edge := validEdge(g)
			edge.Evidence = ""
			g.Edges = append(g.Edges, edge)
		}},
	}
	for _, tc := range cases {
		graph := base
		graph.Nodes = slices.Clone(base.Nodes)
		graph.Edges = slices.Clone(base.Edges)
		tc.edit(&graph)
		if _, err := graph.JSON(); err == nil {
			t.Errorf("%s: got nil error", tc.name)
		}
	}
	if _, err := base.JSON(); err != nil {
		t.Fatalf("valid graph JSON: %v", err)
	}
}

func TestNodeKindMatchesIntelligenceADR(t *testing.T) {
	t.Parallel()

	graph, err := descriptor.Export(samplePermissions())
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	for _, node := range graph.Nodes {
		if node.Kind != "permission" {
			t.Fatalf("node %q kind = %q, want permission", node.ID, node.Kind)
		}
	}

	adrPath := filepath.Join("..", "..", "intelligence", "docs", "adr", "0001-public-contract.md")
	adr, err := os.ReadFile(adrPath)
	if errors.Is(err, os.ErrNotExist) {
		t.Skipf("%s is not checked out; the cross-repo kind check needs the sibling", adrPath)
	}
	if err != nil {
		t.Fatalf("read intelligence ADR: %v", err)
	}
	for _, want := range []string{"NodePermission", "twenty-six node kinds", "twenty edge kinds"} {
		if !bytes.Contains(adr, []byte(want)) {
			t.Errorf("intelligence ADR does not state %q", want)
		}
	}

	schemaPath := filepath.Join("..", "..", "intelligence", "schema.go")
	schema, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatalf("read intelligence schema: %v", err)
	}
	for _, want := range []string{"NodePermission", `NodeKind = "permission"`} {
		if !bytes.Contains(schema, []byte(want)) {
			t.Errorf("intelligence schema does not contain %q", want)
		}
	}
}

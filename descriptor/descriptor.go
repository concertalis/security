// Package descriptor exports declared permission names as an intelligence graph
// document. It projects plain permission strings onto permission nodes; it runs
// no constructor, serves no request and reads no file.
package descriptor

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// SchemaVersion is the graph schema version this package writes.
const SchemaVersion = 1

const (
	nodeKindPermission = "permission"
	confidenceDeclared = "declared"
	evidenceDeclared   = "declared"
)

// SourceSpan names the region that declared a node. A zero span means the
// declaration site is unknown.
type SourceSpan struct {
	File        string
	StartLine   uint32
	StartColumn uint32
	EndLine     uint32
	EndColumn   uint32
}

// Node is one graph node in the exported document.
//
//nolint:govet // fieldalignment: wire field order is the contract.
type Node struct {
	ID            string
	Kind          string
	Name          string
	SourceSpan    SourceSpan
	SchemaVersion int
	Confidence    string
	Evidence      string
}

// Edge is one declared relationship with its evidence.
type Edge struct {
	From       string
	Kind       string
	To         string
	Confidence string
	Evidence   string
}

// Graph is a read-only snapshot of one deterministic descriptor export.
// Editing its fields does not update its revision.
type Graph struct {
	Revision      string
	Nodes         []Node
	Edges         []Edge
	SchemaVersion int
}

// Export projects declared permission names onto the intelligence graph.
//
// Every distinct permission becomes one node of kind permission with the ID
// permission:<name>, the permission as its name, schema version 1, confidence
// declared, evidence declared and an empty source span. Nodes stay sorted by
// ID, and duplicates collapse. An empty permission or one with surrounding
// whitespace is an error. Permission names declare no relationship on their
// own, so Edges is empty; nothing is opened and no code runs.
func Export(permissions []string) (Graph, error) {
	seen := make(map[string]struct{}, len(permissions))
	nodes := make([]Node, 0, len(permissions))
	for _, permission := range permissions {
		if err := validatePermission(permission); err != nil {
			return Graph{}, fmt.Errorf("descriptor: %w", err)
		}
		id := nodeKindPermission + ":" + permission
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		nodes = append(nodes, Node{
			ID:            id,
			Kind:          nodeKindPermission,
			Name:          permission,
			SourceSpan:    SourceSpan{},
			SchemaVersion: SchemaVersion,
			Confidence:    confidenceDeclared,
			Evidence:      evidenceDeclared,
		})
	}
	slices.SortFunc(nodes, func(a, b Node) int {
		return strings.Compare(a.ID, b.ID)
	})
	graph := Graph{
		SchemaVersion: SchemaVersion,
		Nodes:         nodes,
		Edges:         []Edge{},
	}
	graph.Revision = graphRevision(graph.Nodes, graph.Edges)
	return graph, nil
}

func validatePermission(permission string) error {
	if strings.TrimSpace(permission) == "" {
		return errors.New("permission must not be empty")
	}
	if permission != strings.TrimSpace(permission) {
		return fmt.Errorf("permission %q must not have surrounding whitespace", permission)
	}
	return nil
}

func graphRevision(nodes []Node, edges []Edge) string {
	hash := sha256.New()
	_, _ = fmt.Fprintf(hash, "schema=%d\n", SchemaVersion)
	for _, node := range nodes {
		_, _ = fmt.Fprintf(hash, "node|%s|%s|%s|%d|%s|%d|%d|%d|%d|%s|%s\n",
			node.ID, node.Kind, node.Name, node.SchemaVersion, node.SourceSpan.File,
			node.SourceSpan.StartLine, node.SourceSpan.StartColumn, node.SourceSpan.EndLine, node.SourceSpan.EndColumn,
			node.Confidence, node.Evidence)
	}
	for _, edge := range edges {
		_, _ = fmt.Fprintf(hash, "edge|%s|%s|%s|%s|%s\n", edge.From, edge.Kind, edge.To, edge.Confidence, edge.Evidence)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func validateNodeID(id, name string) error {
	prefix, subject, ok := strings.Cut(id, ":")
	if !ok {
		return errors.New("want <kind>:<subject>")
	}
	if prefix != nodeKindPermission {
		return fmt.Errorf("prefix %q is not %q", prefix, nodeKindPermission)
	}
	if subject == "" {
		return errors.New("subject must not be empty")
	}
	if subject != name {
		return fmt.Errorf("subject %q does not match name %q", subject, name)
	}
	return nil
}

func (s SourceSpan) validate() error {
	if s.File == "" {
		if s.StartLine == 0 && s.StartColumn == 0 && s.EndLine == 0 && s.EndColumn == 0 {
			return nil
		}
		return errors.New("positions need a file")
	}
	if s.StartLine == 0 {
		return errors.New("start_line must be at least 1")
	}
	if s.EndLine == 0 {
		if s.EndColumn != 0 {
			return errors.New("end_column needs an end_line")
		}
		return nil
	}
	if s.EndLine < s.StartLine {
		return errors.New("end_line must be at or after start_line")
	}
	if s.EndLine == s.StartLine && s.StartColumn != 0 && s.EndColumn != 0 && s.EndColumn < s.StartColumn {
		return errors.New("end_column must be at or after start_column")
	}
	return nil
}

func (g Graph) validate() error {
	if g.SchemaVersion != SchemaVersion {
		return fmt.Errorf("descriptor: graph schema_version %d is not %d", g.SchemaVersion, SchemaVersion)
	}
	if strings.TrimSpace(g.Revision) == "" {
		return errors.New("descriptor: graph revision must not be empty")
	}
	nodes := make(map[string]struct{}, len(g.Nodes))
	for _, node := range g.Nodes {
		if node.SchemaVersion != SchemaVersion {
			return fmt.Errorf("descriptor: node %q schema_version %d is not %d", node.ID, node.SchemaVersion, SchemaVersion)
		}
		if node.Kind != nodeKindPermission {
			return fmt.Errorf("descriptor: node %q has unknown kind %q", node.ID, node.Kind)
		}
		if strings.TrimSpace(node.Name) == "" {
			return fmt.Errorf("descriptor: node %q has no name", node.ID)
		}
		if node.Name != strings.TrimSpace(node.Name) {
			return fmt.Errorf("descriptor: node %q name %q has surrounding whitespace", node.ID, node.Name)
		}
		if err := validateNodeID(node.ID, node.Name); err != nil {
			return fmt.Errorf("descriptor: node %q id: %w", node.ID, err)
		}
		if err := node.SourceSpan.validate(); err != nil {
			return fmt.Errorf("descriptor: node %q span: %w", node.ID, err)
		}
		if node.Confidence != confidenceDeclared {
			return fmt.Errorf("descriptor: node %q confidence %q is not declared", node.ID, node.Confidence)
		}
		if node.Evidence != evidenceDeclared {
			return fmt.Errorf("descriptor: node %q evidence %q is not declared", node.ID, node.Evidence)
		}
		if _, ok := nodes[node.ID]; ok {
			return fmt.Errorf("descriptor: duplicate node %q", node.ID)
		}
		nodes[node.ID] = struct{}{}
	}
	for _, edge := range g.Edges {
		if strings.TrimSpace(edge.From) == "" || strings.TrimSpace(edge.To) == "" {
			return errors.New("descriptor: edge must name both endpoints")
		}
		if _, ok := nodes[edge.From]; !ok {
			return fmt.Errorf("descriptor: edge %q -> %q names missing node %q", edge.From, edge.To, edge.From)
		}
		if _, ok := nodes[edge.To]; !ok {
			return fmt.Errorf("descriptor: edge %q -> %q names missing node %q", edge.From, edge.To, edge.To)
		}
		if strings.TrimSpace(edge.Kind) == "" {
			return fmt.Errorf("descriptor: edge %q has no kind", edge.From+" -> "+edge.To)
		}
		if edge.Confidence != confidenceDeclared {
			return fmt.Errorf("descriptor: edge %q confidence %q is not declared", edge.From+" -> "+edge.To, edge.Confidence)
		}
		if strings.TrimSpace(edge.Evidence) == "" {
			return fmt.Errorf("descriptor: edge %q has no evidence", edge.From+" -> "+edge.To)
		}
	}
	return nil
}

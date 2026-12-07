package report

import (
	"sort"
	"strings"

	"github.com/betulaydurmuss/sealfs/internal/monitor"
	"github.com/betulaydurmuss/sealfs/internal/policy"
)

// Node is one directory or file in the tree view.
type Node struct {
	Name     string  `json:"name"`
	Path     string  `json:"path"`
	Files    int     `json:"files"`
	Changes  int     `json:"changes"`
	Worst    string  `json:"worst,omitempty"`
	Children []*Node `json:"children,omitempty"`
}

// Tree builds the monitored tree down to depth levels, keeping at most
// width children per node; the rest fold into a "…" node. Paths that only
// exist in the journal (removed files) are included so their changes show.
func Tree(v monitor.View, depth, width int) *Node {
	root := &Node{Name: v.Baseline.Root, Path: ""}
	index := map[string]*Node{"": root}
	var ensure func(p string) *Node
	ensure = func(p string) *Node {
		if n, ok := index[p]; ok {
			return n
		}
		parent, name := "", p
		if i := strings.LastIndexByte(p, '/'); i >= 0 {
			parent, name = p[:i], p[i+1:]
		}
		n := &Node{Name: name, Path: p}
		pn := ensure(parent)
		pn.Children = append(pn.Children, n)
		index[p] = n
		return n
	}
	clip := func(p string) string {
		parts := strings.Split(p, "/")
		if len(parts) > depth {
			parts = parts[:depth]
		}
		return strings.Join(parts, "/")
	}
	for _, e := range v.Current {
		if !e.Mode.IsRegular() {
			continue
		}
		for n := ensure(clip(e.Path)); ; {
			n.Files++
			if n == root {
				break
			}
			n = index[parentOf(n.Path)]
		}
	}
	for _, ev := range v.Events {
		sev := ev.Verdict.Severity
		for n := ensure(clip(ev.Change.Path)); ; {
			n.Changes++
			if sev > policy.Info {
				n.Worst = worse(n.Worst, sev)
			}
			if n == root {
				break
			}
			n = index[parentOf(n.Path)]
		}
	}
	prune(root, width)
	return root
}

func parentOf(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[:i]
	}
	return ""
}

func prune(n *Node, width int) {
	sort.Slice(n.Children, func(i, j int) bool {
		a, b := n.Children[i], n.Children[j]
		if (a.Changes > 0) != (b.Changes > 0) {
			return a.Changes > 0
		}
		if a.Files != b.Files {
			return a.Files > b.Files
		}
		return a.Name < b.Name
	})
	if len(n.Children) > width {
		rest := &Node{Name: "…", Path: n.Path + "/…"}
		for _, c := range n.Children[width-1:] {
			rest.Files += c.Files
			rest.Changes += c.Changes
		}
		n.Children = append(n.Children[:width-1], rest)
	}
	for _, c := range n.Children {
		prune(c, width)
	}
}

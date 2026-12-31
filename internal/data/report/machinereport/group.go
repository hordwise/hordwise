package machinereport

// This file groups repeated readiness parts for people to read. A machine
// can hold many copies of one program (Windows keeps several of Edge), and
// listing each buries everything else. Only the summaries are grouped: the
// report's own lists, the JSON and the CBOM keep every file.

import (
	"fmt"
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/util/wording"
)

// PartGroup is a part, and the paths of other copies that say the same.
type PartGroup struct {
	PQPart
	Others []string
}

// Elsewhere is where else the part is: the paths of its copies, and further names of the
// same file.
func (g PartGroup) Elsewhere() []string { return slices.Concat(g.Others, g.OtherPaths) }

// ElsewhereLabel says how many those are: "3 more copies", or "3 other paths" if any is
// only another name of the same file.
func (g PartGroup) ElsewhereLabel() string {
	if len(g.OtherPaths) > 0 {
		return wording.Count(len(g.Others)+len(g.OtherPaths), "other path")
	}
	if len(g.Others) == 1 {
		return "1 more copy"
	}
	return fmt.Sprintf("%d more copies", len(g.Others))
}

// Copies is that after a path: " (and 3 more copies)", or "" for a part on its own.
func (g PartGroup) Copies() string {
	if len(g.Elsewhere()) == 0 {
		return ""
	}
	return " (and " + g.ElsewhereLabel() + ")"
}

// GroupParts merges parts that differ only in the folder they are in: the
// same file name, software and version, answer, reason and running state.
// The order is kept.
func GroupParts(parts []PQPart) []PartGroup {
	type key struct{ protocol, what, file, answer, why, use, usedBy, in string }
	groups := []PartGroup{}
	at := map[key]int{}
	for _, part := range parts {
		// The report may come from Windows and be read elsewhere, so both
		// kinds of slash end a folder. Disks are never merged.
		file := AtLine(part.Path[strings.LastIndexAny(part.Path, `/\`)+1:], part.Line)
		if part.Protocol == AnswerDisk {
			file = part.Path
		}
		k := key{part.Protocol, part.Title(), strings.ToLower(file), part.PostQuantum, part.Why, part.Use, strings.Join(part.Programs, ", ") + "; " + fmt.Sprint(part.Ports, part.UDPPorts), part.In}
		if i, seen := at[k]; seen && part.Path != "" {
			groups[i].Others = append(groups[i].Others, part.Path)
			groups[i].OtherPaths = slices.Concat(groups[i].OtherPaths, part.OtherPaths)
			continue
		}
		at[k] = len(groups)
		groups = append(groups, PartGroup{PQPart: part})
	}
	return groups
}

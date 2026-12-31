package nodejs

import (
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/nodereport"
)

// Each program is a part of the TLS answer, which says where the option was given.
func TestNodeStacks(t *testing.T) {
	report := &machinereport.Report{NodePrograms: []nodereport.Program{{Path: "/usr/bin/node", Option: "--tls-max-v1.2"},
		{Path: "/usr/bin/node", Container: "Docker container web", Option: "--tls-max-v1.2", OnCommandLine: true}}}
	parts := Subject{}.Stacks(report)
	if len(parts) != 2 || parts[1].What != "Node.js options in Docker container web" || parts[0].PostQuantum != machinereport.ReadyNo ||
		!strings.Contains(parts[0].Why, "`--tls-max-v1.2` in `NODE_OPTIONS`") || !strings.Contains(parts[1].Why, "`--tls-max-v1.2` on its command line, which") {
		t.Errorf("parts: %+v", parts)
	}
}

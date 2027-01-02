package machinecerts

// Whether the services that the certificates are configured for were running,
// told once the running programs are known.

import (
	"slices"
	"sort"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/processreport"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
)

// MarkUse (collecting.AfterRunning) says, for each service a certificate is configured for,
// whether it was running: a process of the service's program is (and on
// which ports it listens). processes is nil when running programs were not
// read. "Not seen" means something only if everything could be seen.
// signs are the signs of each certificate's services, in the report's
// order (DescribeIn).
func (Collector) MarkUse(report *machinereport.Report, work *collecting.Workspace, hostProcesses *processreport.Result) {
	kept, ok := stateSlot.Kept(work)
	if !ok {
		return
	}
	signs, containerRuns := kept.signs, kept.containerRuns
	hostComplete := hostProcesses != nil && report.Machine.Administrator.IsYes() && hostProcesses.Hidden == 0
	for i := range report.Certificates {
		// A certificate in a container is judged by what runs in that
		// container.
		processes, complete := hostProcesses, hostComplete
		if name := report.Certificates[i].Container; name != "" {
			processes = containerRuns[name]
			complete = processes != nil && processes.Hidden == 0
		}
		if processes == nil {
			continue
		}
		for j := range report.Certificates[i].UsedBy {
			service, sign := &report.Certificates[i].UsedBy[j], signs[i][j]
			if len(sign.programs) == 0 && sign.port == 0 {
				continue // nothing to know it by, such as whoever logs in with Kerberos
			}
			ports := map[int]bool{}
			seen := false
			for _, process := range processes.Processes {
				// A service with no program of its own is told by its port.
				listensOn := process.Ports
				if sign.udp {
					listensOn = process.UDPPorts
				}
				if len(sign.programs) == 0 && slices.Contains(listensOn, sign.port) {
					seen, ports[sign.port] = true, true
				}
				if !isProgram(process.Program, sign.programs) {
					continue
				}
				seen = true
				for _, port := range process.Ports {
					ports[port] = true
				}
			}
			if len(sign.programs) == 0 && !sign.udp && slices.Contains(processes.KernelPorts, sign.port) {
				seen, ports[sign.port] = true, true
			}
			switch {
			case len(ports) > 0:
				service.Use = machinereport.UseListening
				for port := range ports {
					service.Ports = append(service.Ports, port)
				}
				sort.Ints(service.Ports)
			case seen:
				service.Use = machinereport.UseRunning
			case complete:
				service.Use = machinereport.UseNotSeen
			}
		}
	}
}

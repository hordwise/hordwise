//go:build linux

package running

// Linux: every process has a folder /proc/<number> holding
//
//	exe     a link to its program
//	maps    the memory it has mapped, including each library file
//	fd/     its open files; a socket reads as "socket:[12345]"
//
// and /proc/net/tcp and tcp6 list the sockets that are listening, and
// /proc/net/udp and udp6 the UDP sockets bound to a port.

import (
	"bufio"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/processreport"
	"github.com/hordwise/hordwise/internal/data/report/spicereport"
)

// deleted is what Linux adds to the path of a file that has been replaced
// or removed since it was loaded.
const deleted = " (deleted)"

// Read lists the running programs.
func Read(settings []StartSetting) (Result, error) {
	return readAll("/proc", "/", os.Getpid(), settings)
}

// readAll is Read for the processes in proc, seen by the process self, whose
// own files are under own.
func readAll(proc, own string, self int, settings []StartSetting) (Result, error) {
	result := Result{}
	entries, err := os.ReadDir(proc)
	if err != nil {
		return result, err
	}
	listening := listeningSockets(proc+"/net/tcp", proc+"/net/tcp6")
	receiving := receivingSockets(proc+"/net/udp", proc+"/net/udp6")
	ownUsr, err := os.Stat(filepath.Join(own, "usr"))
	if err != nil {
		ownUsr = nil
	}

	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == self {
			continue
		}
		folder := proc + "/" + entry.Name()
		if inContainer(folder, ownUsr) {
			if _, err := os.Readlink(folder + "/exe"); err == nil {
				result.Containers++
			}
			continue
		}
		before := len(result.Processes)
		ordinary := startedByOrdinary(folder)
		readProcess(folder, listening, receiving, settings, &result)
		if len(result.Processes) > before {
			result.Processes[before].Ordinary = ordinary
		}
	}
	result.Unread = unclaimed(listening, receiving, result.Processes)
	return result, nil
}

// inContainer says whether the process in a /proc folder has a file system of
// its own. Such a process sees a different /usr from ours, ownUsr.
//
// An image made "from scratch" has no /usr, and often only its program. Nor has
// the empty folder that a service of this machine can shut itself in (Dovecot's
// anvil), but such a service's program is not in that folder, and a
// container's is.
func inContainer(folder string, ownUsr os.FileInfo) bool {
	if ownUsr == nil {
		return false
	}
	theirs, err := os.Stat(folder + "/root/usr")
	if err == nil {
		return !os.SameFile(ownUsr, theirs)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	program, err := os.Readlink(folder + "/exe")
	if err != nil {
		return false
	}
	_, err = os.Lstat(folder + "/root" + strings.TrimSuffix(program, deleted))
	return err == nil
}

// unclaimed gathers the listening TCP ports, and the UDP ports received on,
// that no process read has open. Only root can see the open files of other
// users' processes, and the kernel's own listeners (NFS) belong to no
// process.
//
// Two programs can have one port at different addresses, as two containers can. Nothing says
// whether that is so here, so each IPv4 address of a port is given as a program of its own. An IPv6
// address is given only for a port without one of those: it is nearly always the same program's.
func unclaimed(listening, receiving map[string]socket, processes []Process) []Process {
	claimed, claimedUDP := map[int]bool{}, map[int]bool{}
	for _, process := range processes {
		for _, port := range process.Ports {
			claimed[port] = true
		}
		for _, port := range process.UDPPorts {
			claimedUDP[port] = true
		}
	}
	unknown := Process{Program: processreport.UnknownProgram}
	perAddress := map[int]map[string]bool{} // the IPv4 addresses of each port
	for _, found := range listening {
		if claimed[found.port] {
			continue
		}
		if !slices.Contains(unknown.Ports, found.port) {
			unknown.Ports = append(unknown.Ports, found.port)
		}
		unknown.Addresses = noteAddress(unknown.Addresses, found.port, found.address)
		if found.address.To4() != nil {
			if perAddress[found.port] == nil {
				perAddress[found.port] = map[string]bool{}
			}
			perAddress[found.port][noteAddress(nil, found.port, found.address)[found.port]] = true
		}
	}
	for _, found := range receiving {
		if !claimedUDP[found.port] && !slices.Contains(unknown.UDPPorts, found.port) {
			unknown.UDPPorts = append(unknown.UDPPorts, found.port)
		}
	}
	if unknown.Ports == nil && unknown.UDPPorts == nil {
		return nil
	}
	slices.Sort(unknown.Ports)
	slices.Sort(unknown.UDPPorts)
	all := []Process{unknown}
	for _, port := range unknown.Ports {
		for _, address := range slices.Sorted(maps.Keys(perAddress[port])) {
			if address != unknown.Addresses[port] {
				all = append(all, Process{Program: processreport.UnknownProgram, Ports: []int{port}, Addresses: map[int]string{port: address}})
			}
		}
	}
	return all
}

// ReadContainer lists the programs running in one container: those that
// share the mount namespace (the file system) of the container's first
// process, init. Their program paths are the container's own, and the ports
// are those of the container's network, which can be this machine's.
// settings are those wanted of how they were started, nil for none.
func ReadContainer(init int, settings []StartSetting) (Result, error) {
	return readContainer("/proc", init, os.Getpid(), settings)
}

// readContainer is ReadContainer for the processes in proc, seen by the
// process self.
func readContainer(proc string, init, self int, settings []StartSetting) (Result, error) {
	result := Result{}
	entries, err := os.ReadDir(proc)
	if err != nil {
		return result, err
	}
	same := func(folder string) bool {
		return sameNamespace(folder+"/ns/mnt", proc+"/"+strconv.Itoa(init)+"/ns/mnt")
	}
	network := proc + "/" + strconv.Itoa(init) + "/net/"
	listening := listeningSockets(network+"tcp", network+"tcp6")
	receiving := receivingSockets(network+"udp", network+"udp6")
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == self {
			continue
		}
		if folder := proc + "/" + entry.Name(); same(folder) {
			readProcess(folder, listening, receiving, settings, &result)
		}
	}
	return result, nil
}

// sameNamespace says whether two /proc/<pid>/ns links name the same
// namespace.
func sameNamespace(a, b string) bool {
	first, err1 := os.Readlink(a)
	second, err2 := os.Readlink(b)
	return err1 == nil && err2 == nil && first == second
}

// readProcess adds the process in a /proc folder to the result, or counts it
// as hidden if it cannot be read.
func readProcess(folder string, listening, receiving map[string]socket, settings []StartSetting, result *Result) {
	program, err := os.Readlink(folder + "/exe")
	if err != nil {
		// Kernel threads have no program; others may have just ended.
		if errors.Is(err, fs.ErrPermission) {
			result.Hidden++
		}
		return
	}
	maps, err := os.Open(folder + "/maps")
	if err != nil {
		result.Hidden++
		return
	}
	process := Process{}
	process.Files, process.Replaced, process.ReplacedCopies = loadedFiles(bufio.NewScanner(maps), folder)
	maps.Close()
	process.Program = strings.TrimSuffix(program, deleted)
	if processreport.IsQEMU(process.Program) {
		listening = withProxmoxScreens(listening, filepath.Dir(folder)+"/net/")
	}
	process.Ports, process.Addresses, process.UDPPorts = portsOf(folder+"/fd", listening, receiving)
	var command []string // a Java program's, or once a setting needs it
	if strings.HasPrefix(filepath.Base(process.Program), "java") {
		// A Java program is told apart, and named, by its command line.
		command = readCommand(folder + "/cmdline")
		if process.Application, process.Home = javaApplication(command); process.Application == "" {
			// "java -jar app.jar": the jar's manifest says what it is.
			process.Application, process.Home = applicationOfClasses(jarClasses(folder, command))
		}
		if process.Home == "" {
			// The folder it was started in: Jetty's base folder unless told,
			// and where a Spring Boot jar named by a relative path is.
			cwd, _ := os.Readlink(folder + "/cwd")
			if !strings.HasPrefix(cwd, "/") {
				cwd = ""
			}
			switch process.Application {
			case "Jetty":
				process.Home = cwd
			case "Spring Boot", "Quarkus": // the jar, where its settings are looked for
				process.Home = jarHome(process.Application, command, cwd)
			}
		}
		name := nameJavaProgram(command, process.Application, process.Home, procFiles(folder))
		if name.path != "" && !strings.HasPrefix(name.path, "/") {
			// A path the program was started with, from the folder it ran
			// in: given in full, so that it can be found.
			if cwd, err := os.Readlink(folder + "/cwd"); err == nil && strings.HasPrefix(cwd, "/") {
				name.path = filepath.Join(cwd, name.path)
			}
		}
		process.JavaName, process.JavaNameFrom, process.JavaPath = name.name, name.source, name.path
	}
	// Settings it was started with that override files (start.go).
	started := startFolder(folder)
	if slices.Contains(titled, filepath.Base(process.Program)) && len(settings) > 0 {
		command, started = behindTitle(folder, process.Program, readCommand(folder+"/cmdline"), started)
	}
	arguments := func() []string {
		if command == nil {
			command = readCommand(folder + "/cmdline")
		}
		return command
	}
	describeStart(&process, folder+"/exe", arguments, linuxEnvironment(folder), false, started, settings)
	result.Processes = append(result.Processes, process)
}

// procFiles reads the files of a process as it sees them, through its /proc
// folder: a full path in its own file system, and a relative one from the
// folder it was started in.
func procFiles(folder string) javaFiles {
	return func(name string) string {
		if strings.HasPrefix(name, "/") {
			return folder + "/root" + filepath.Clean(name)
		}
		return folder + "/cwd" + filepath.Clean("/"+name)
	}
}

// readCommand gives a process's command line as its arguments, or nil if it
// cannot be read.
func readCommand(file string) []string {
	handle, err := os.Open(file)
	if err != nil {
		return nil
	}
	defer handle.Close()
	data, err := io.ReadAll(io.LimitReader(handle, maxCommandLine))
	if err != nil {
		return nil
	}
	return splitCommand(string(data))
}

// loadedFiles reads a maps file. A line looks like this, and only mappings
// that can be run ("x") are wanted, which is programs and libraries:
//
//	7f1c2a000000-7f1c2a100000 r-xp 00000000 08:01 1234   /usr/lib/libssl.so.3
//
// folder is the process's /proc folder. For a file that has been replaced
// ("... (deleted)"), copies says where its running copy can still be read:
// the kernel offers every mapping as a file named by its address range,
// /proc/<pid>/map_files/7f1c2a000000-7f1c2a100000, which opens the file
// that was mapped even though its name is gone. Reading it needs root.
func loadedFiles(lines *bufio.Scanner, folder string) (files, replaced []string, copies map[string]string) {
	for lines.Scan() {
		line := lines.Text()
		fields := strings.Fields(line)
		start := strings.IndexByte(line, '/') // the path may contain spaces
		if len(fields) < 6 || start < 0 || !strings.Contains(fields[1], "x") {
			continue
		}
		path := line[start:]
		list := &files
		if trimmed, gone := strings.CutSuffix(path, deleted); gone {
			path, list = trimmed, &replaced
			if copies == nil {
				copies = map[string]string{}
			}
			if _, have := copies[path]; !have {
				copies[path] = folder + "/map_files/" + fields[0]
			}
		}
		if !slices.Contains(*list, path) {
			*list = append(*list, path)
		}
	}
	return files, replaced, copies
}

// socket is a listening socket: its port, and the address it listens on.
type socket struct {
	port    int
	address net.IP
}

// listeningSockets maps socket numbers (inodes) to the socket, for TCP
// sockets listening on an address other machines can reach.
func listeningSockets(tables ...string) map[string]socket {
	return socketsIn(tables, func(fields []string, _ int) bool { return fields[3] == "0A" }) // 0A: listening
}

// withProxmoxScreens adds to QEMU's sockets those on which Proxmox has the screens of its virtual
// machines. They listen on 127.0.0.1 alone, and sockets that do are left out everywhere else, as nobody
// can record what stays inside the machine. What these send does leave it: Proxmox's proxy passes the
// connection on to the user as it is, with QEMU's own TLS.
func withProxmoxScreens(listening map[string]socket, network string) map[string]socket {
	all := maps.Clone(listening)
	maps.Copy(all, loopbackSockets([]string{network + "tcp", network + "tcp6"}, func(fields []string, port int) bool {
		return fields[3] == "0A" && spicereport.ProxmoxPort(port)
	}))
	return all
}

// receivingSockets is the same for UDP sockets that are bound to a port and
// not connected to anything, which is what a server waiting for packets
// looks like (UDP has no listening state). A port in the system's ephemeral
// range is left out: a program that sends to a server takes one only to
// send from, and such a socket does not wait for anyone.
func receivingSockets(tables ...string) map[string]socket {
	low, high := ephemeralPorts()
	return receivingBetween(low, high, tables)
}

// receivingBetween is receivingSockets for a given ephemeral range.
func receivingBetween(low, high int, tables []string) map[string]socket {
	return socketsIn(tables, func(fields []string, port int) bool {
		_, remotePort, _ := strings.Cut(fields[2], ":")
		return fields[3] == "07" && remotePort == "0000" && (port < low || port > high) // 07: not connected
	})
}

// ephemeralPorts gives the range the system takes a sending port from. It
// is Linux's usual one if the system's setting cannot be read.
func ephemeralPorts() (low, high int) {
	low, high = 32768, 60999
	contents, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		return low, high
	}
	var from, to int
	if parts := strings.Fields(string(contents)); len(parts) == 2 {
		from, err = strconv.Atoi(parts[0])
		if err == nil {
			to, err = strconv.Atoi(parts[1])
		}
		if err == nil && from <= to {
			return from, to
		}
	}
	return low, high
}

// socketsIn reads /proc/net tables of sockets and keeps those the test
// accepts, if they are on an address other machines can reach. A line holds:
// number, local address:port, remote address:port, state, ..., and as its
// tenth field the socket's inode. The test is given the fields and the
// local port.
func socketsIn(tables []string, wanted func(fields []string, port int) bool) map[string]socket {
	return socketsWhere(tables, func(address string) bool { return !isLoopback(address) }, wanted)
}

// loopbackSockets is the same for those that only this machine can reach.
func loopbackSockets(tables []string, wanted func(fields []string, port int) bool) map[string]socket {
	return socketsWhere(tables, isLoopback, wanted)
}

func socketsWhere(tables []string, from func(address string) bool, wanted func(fields []string, port int) bool) map[string]socket {
	sockets := map[string]socket{}
	for _, table := range tables {
		contents, err := os.ReadFile(table)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(contents), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 10 {
				continue
			}
			address, portText, _ := strings.Cut(fields[1], ":")
			port, err := strconv.ParseUint(portText, 16, 16)
			if err != nil || !from(address) || !wanted(fields, int(port)) {
				continue
			}
			sockets[fields[9]] = socket{int(port), procAddress(address)}
		}
	}
	return sockets
}

// isLoopback recognises 127.x.x.x and ::1 as /proc/net writes them: in
// hexadecimal, each group of four bytes backwards.
func isLoopback(address string) bool {
	switch len(address) {
	case 8:
		return strings.HasSuffix(address, "7F")
	case 32:
		return address == "00000000000000000000000001000000" ||
			(strings.HasPrefix(address, "0000000000000000FFFF0000") && strings.HasSuffix(address, "7F"))
	}
	return false
}

// procAddress reads an address as /proc/net writes it (see isLoopback); nil
// if it is not one.
func procAddress(text string) net.IP {
	bytes, err := hex.DecodeString(text)
	if err != nil || (len(bytes) != net.IPv4len && len(bytes) != net.IPv6len) {
		return nil
	}
	for i := 0; i < len(bytes); i += 4 {
		slices.Reverse(bytes[i : i+4])
	}
	return net.IP(bytes)
}

// portsOf lists the TCP ports listening among a process's open files, and how
// to connect to each, and the UDP ports it receives on.
func portsOf(folder string, listening, receiving map[string]socket) ([]int, map[int]string, []int) {
	ports := []int{}
	var addresses map[int]string
	var udp []int
	entries, err := os.ReadDir(folder)
	if err != nil {
		return ports, nil, nil
	}
	for _, entry := range entries {
		link, err := os.Readlink(folder + "/" + entry.Name())
		inode, isSocket := strings.CutPrefix(link, "socket:[")
		if err != nil || !isSocket {
			continue
		}
		inode = strings.TrimSuffix(inode, "]")
		if found, ok := listening[inode]; ok {
			if !slices.Contains(ports, found.port) {
				ports = append(ports, found.port)
			}
			addresses = noteAddress(addresses, found.port, found.address)
		}
		if found, ok := receiving[inode]; ok && !slices.Contains(udp, found.port) {
			udp = append(udp, found.port)
		}
	}
	slices.Sort(ports)
	slices.Sort(udp)
	return ports, addresses, udp
}

// jarClasses reads the classes the jar named after -jar in a command line
// starts from. The jar is looked for as the process sees it: a relative name
// from its working folder, inside its own root (so a container's jar is read).
// The name is made safe first, so a ".." in it cannot lead out of them.
func jarClasses(folder string, args []string) []string {
	jar := jarArgument(args)
	if jar == "" {
		return nil
	}
	var file string
	if strings.HasPrefix(jar, "/") {
		file = folder + "/root" + filepath.Clean(jar)
	} else {
		file = workingFolder(folder) + filepath.Clean("/"+jar)
	}
	return readJarClasses(file)
}

// workingFolder is where a process's working folder can be read. For a process of this
// machine it is the folder's own name. For one in a container it is the link in /proc, which
// package regularfile lets no link lead out of.
func workingFolder(folder string) string {
	link := folder + "/cwd"
	own, err := os.Stat("/")
	if err != nil {
		return link
	}
	if its, err := os.Stat(folder + "/root"); err != nil || !os.SameFile(own, its) {
		return link
	}
	if name, err := os.Readlink(link); err == nil {
		return name
	}
	return link
}

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	sensorbpf "kernel-ai/sensor/internal/bpf"
	"kernel-ai/sensor/internal/event"
	"kernel-ai/sensor/internal/peer"
)

type config struct {
	socketPath           string
	securitySocketPath   string
	lifeSocketPath       string
	followSocketPath     string
	followUIDs           string
	peerSnapshotPath     string
	peerSnapshotInterval time.Duration
	setsSnapshotPath     string
	setsSnapshotInterval time.Duration
	minDuration          time.Duration
	printEvents          bool
}

type client struct {
	conn  net.Conn
	queue chan []byte
}

type broker struct {
	mu      sync.Mutex
	clients map[*client]struct{}
	dropped atomic.Uint64
}

func newBroker() *broker {
	return &broker{clients: make(map[*client]struct{})}
}

func (b *broker) publish(payload []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for subscriber := range b.clients {
		select {
		case subscriber.queue <- payload:
		default:
			b.dropped.Add(1)
		}
	}
}

func (b *broker) remove(subscriber *client) {
	b.mu.Lock()
	if _, ok := b.clients[subscriber]; ok {
		delete(b.clients, subscriber)
		close(subscriber.queue)
	}
	b.mu.Unlock()
	_ = subscriber.conn.Close()
}

func (b *broker) writeLoop(subscriber *client) {
	defer b.remove(subscriber)
	for payload := range subscriber.queue {
		_ = subscriber.conn.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := subscriber.conn.Write(payload); err != nil {
			return
		}
	}
}

func (b *broker) serve(ctx context.Context, path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o775); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	listener, err := net.Listen("unixpacket", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		_ = listener.Close()
		return err
	}
	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()
	go func() {
		<-ctx.Done()
		_ = os.Remove(path)
	}()
	for {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			if ctx.Err() != nil {
				return nil
			}
			return acceptErr
		}
		subscriber := &client{conn: conn, queue: make(chan []byte, 64)}
		b.mu.Lock()
		b.clients[subscriber] = struct{}{}
		b.mu.Unlock()
		go b.writeLoop(subscriber)
	}
}

// latencyNames are traced for the visualisation stream: what a process is
// waiting on. They only matter when they are slow, so they keep the
// --min-duration floor.
func latencyNames() map[uint32]string {
	return map[uint32]string{
		unix.SYS_READ:            "read",
		unix.SYS_WRITE:           "write",
		unix.SYS_CLOSE:           "close",
		unix.SYS_FUTEX:           "futex",
		unix.SYS_EPOLL_PWAIT:     "epoll_pwait",
		unix.SYS_PPOLL:           "ppoll",
		unix.SYS_PSELECT6:        "pselect6",
		unix.SYS_CLOCK_NANOSLEEP: "clock_nanosleep",
		unix.SYS_ACCEPT:          "accept",
		unix.SYS_ACCEPT4:         "accept4",
		unix.SYS_CONNECT:         "connect",
		unix.SYS_OPENAT:          "openat",
		unix.SYS_EXECVE:          "execve",
		unix.SYS_CLONE:           "clone",
		unix.SYS_RECVFROM:        "recvfrom",
		unix.SYS_RECVMSG:         "recvmsg",
		unix.SYS_SENDTO:          "sendto",
		unix.SYS_SENDMSG:         "sendmsg",
		unix.SYS_IO_URING_ENTER:  "io_uring_enter",
	}
}

// securityNames are traced for the ML sequence stages. Duration is irrelevant
// here — the signal is that the call happened at all, and in what order — so
// these are stored with a zero floor and routed to the security socket.
//
// The map below is the arch-independent core. Syscalls that exist in only one
// ABI live in legacyForkNames(), which is build-tagged, because the unix.SYS_*
// constants for them do not compile on architectures that lack them.
//
// openat and mprotect are deliberately absent, matching the audit rule set
// that built the existing profile. Measured here, openat alone is 2400/s —
// 25x every other security syscall combined — and as a bare token it carries
// almost nothing: its signal is the path argument, which the n-gram contract
// does not yet transport. Add it back together with argument-aware tokens.
func securityNames() map[uint32]string {
	names := map[uint32]string{
		unix.SYS_EXECVE:            "execve",
		unix.SYS_EXECVEAT:          "execveat",
		unix.SYS_CLONE:             "clone",
		unix.SYS_CLONE3:            "clone3",
		unix.SYS_CONNECT:           "connect",
		unix.SYS_ACCEPT:            "accept",
		unix.SYS_ACCEPT4:           "accept4",
		unix.SYS_BIND:              "bind",
		unix.SYS_LISTEN:            "listen",
		unix.SYS_UNLINKAT:          "unlinkat",
		unix.SYS_RENAMEAT:          "renameat",
		unix.SYS_RENAMEAT2:         "renameat2",
		unix.SYS_SETUID:            "setuid",
		unix.SYS_SETREUID:          "setreuid",
		unix.SYS_SETRESUID:         "setresuid",
		unix.SYS_SETGID:            "setgid",
		unix.SYS_SETREGID:          "setregid",
		unix.SYS_SETRESGID:         "setresgid",
		unix.SYS_PTRACE:            "ptrace",
		unix.SYS_PROCESS_VM_WRITEV: "process_vm_writev",
		unix.SYS_MEMFD_CREATE:      "memfd_create",
		unix.SYS_USERFAULTFD:       "userfaultfd",
	}
	for nr, name := range legacyForkNames() {
		names[nr] = name
	}
	return names
}

// Argument kinds the kernel side copies, at syscall entry except for
// argSockaddrOut1. Must match ARG_* in sensor.bpf.c.
const (
	argPath0        = 1
	argPath1        = 2
	argSockaddr1    = 3
	argSockaddrOut1 = 4 // the peer accept writes back; arrives as argSockaddr1
)

// argCaptures says which argument is worth copying out of user memory: the
// raw args are pointers, and a token stream of bare names cannot tell a shell
// from a compiler, or a loopback health check from a connect to the outside.
func argCaptures() map[uint32]uint8 {
	return map[uint32]uint8{
		unix.SYS_EXECVE:   argPath0,
		unix.SYS_EXECVEAT: argPath1,
		unix.SYS_CONNECT:  argSockaddr1,
		unix.SYS_BIND:     argSockaddr1,
		unix.SYS_ACCEPT:   argSockaddrOut1,
		unix.SYS_ACCEPT4:  argSockaddrOut1,
	}
}

// syscallNames is the union used to label events.
func syscallNames() map[uint32]string {
	names := latencyNames()
	for nr, name := range securityNames() {
		names[nr] = name
	}
	return names
}

func subsystem(name string) string {
	switch name {
	case "read", "write", "close", "openat":
		return "fs"
	case "accept", "accept4", "connect", "recvfrom", "recvmsg", "sendto", "sendmsg":
		return "net"
	case "clone", "execve", "futex", "clock_nanosleep":
		return "sched"
	default:
		return "kernel"
	}
}

func comm(value [16]byte) string {
	return string(bytes.TrimRight(value[:], "\x00"))
}

func bootWallOffset() (int64, error) {
	var boot unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot); err != nil {
		return 0, err
	}
	return time.Now().UnixNano() - boot.Nano(), nil
}

func fdResource(pid, nr uint32, args [6]uint64, names map[uint32]string) (*uint32, string) {
	switch names[nr] {
	case "read", "write", "close", "accept", "accept4", "connect",
		"recvfrom", "recvmsg", "sendto", "sendmsg", "epoll_pwait", "io_uring_enter":
	default:
		return nil, ""
	}
	if args[0] > 65535 {
		return nil, ""
	}
	fd := uint32(args[0])
	target, _ := os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", pid, fd))
	return &fd, target
}

func normalize(raw sensorbpf.RawEvent, sequence uint64, offset int64, names map[uint32]string) event.KernelEventV1 {
	name := names[raw.NR]
	if name == "" {
		name = fmt.Sprintf("syscall_%d", raw.NR)
	}
	fd, target := fdResource(raw.PID, raw.NR, raw.Args, names)
	normalized := event.KernelEventV1{
		Schema:    event.SchemaV1,
		Sequence:  sequence,
		Kind:      "syscall_span",
		Source:    "ebpf-ringbuf",
		Timestamp: time.Unix(0, offset+int64(raw.EndNS)).UTC().Format(time.RFC3339Nano),
		StartNS:   raw.StartNS,
		EndNS:     raw.EndNS,
		PID:       raw.PID,
		TID:       raw.TID,
		UID:       raw.UID,
		CPU:       raw.CPU,
		CgroupID:  raw.CgroupID,
		Comm:      comm(raw.Comm),
		Subsystem: subsystem(name),
		Syscall: event.SyscallSpan{
			NR:         raw.NR,
			Name:       name,
			Args:       raw.Args,
			Return:     raw.Ret,
			DurationUS: raw.DurationNS / 1000,
			FD:         fd,
			FDTarget:   target,
		},
	}
	if raw.HasWakeup != 0 {
		normalized.Wakeup = &event.Wakeup{
			AtNS:      raw.WakeupNS,
			WakerPID:  raw.WakerPID,
			WakerTID:  raw.WakerTID,
			WakerComm: comm(raw.WakerComm),
			WakeeTID:  raw.TID,
			TargetCPU: raw.TargetCPU,
		}
	}
	return normalized
}

// securityView adds what only the security socket carries: the parent pid and
// the argument copied at entry. The latency socket feeds the public page, and
// executable paths and connect destinations describe the host itself.
func securityView(base event.KernelEventV1, raw sensorbpf.RawEvent) event.KernelEventV1 {
	base.PPID = raw.PPID
	base.Syscall.LocalPort = raw.LocalPort
	data := raw.Arg[:min(int(raw.ArgLen), len(raw.Arg))]
	switch raw.ArgKind {
	case argPath0, argPath1:
		base.Syscall.Path = cString(data)
	case argSockaddr1:
		base.Syscall.Sockaddr = decodeSockaddr(data)
		if name := base.Syscall.Name; name == "accept" || name == "accept4" {
			base.Syscall.Sockaddr = acceptedPeer(base.Syscall.Sockaddr)
		}
	}
	return base
}

// acceptedPeer keeps an accepted peer's address only on loopback. Anywhere
// else the peer is a visitor, and the security stream is recorded to disk, so
// only the family and the port remain. On loopback the port pairs an accept
// with the connect that made it; outside it names the visitor's connection,
// whose port nginx hands to the app.
func acceptedPeer(address *event.Sockaddr) *event.Sockaddr {
	if address == nil || address.Addr == "" {
		return address
	}
	if ip := net.ParseIP(address.Addr); ip != nil && ip.IsLoopback() {
		return address
	}
	return &event.Sockaddr{Family: address.Family, Port: address.Port}
}

func cString(data []byte) string {
	if end := bytes.IndexByte(data, 0); end >= 0 {
		data = data[:end]
	}
	return string(data)
}

// decodeSockaddr reads the address as the caller passed it, or as accept
// returned it. sa_family is in host order; the port and address are in
// network order.
func decodeSockaddr(data []byte) *event.Sockaddr {
	if len(data) < 2 {
		return nil
	}
	family := binary.NativeEndian.Uint16(data[:2])
	switch family {
	case unix.AF_INET:
		address := &event.Sockaddr{Family: "inet"}
		if len(data) >= 8 {
			address.Port = binary.BigEndian.Uint16(data[2:4])
			address.Addr = net.IP(data[4:8]).String()
		}
		return address
	case unix.AF_INET6:
		address := &event.Sockaddr{Family: "inet6"}
		if len(data) >= 24 {
			address.Port = binary.BigEndian.Uint16(data[2:4])
			address.Addr = net.IP(data[8:24]).String()
		}
		return address
	case unix.AF_UNIX:
		path := data[2:]
		// An abstract name starts with a NUL and runs to the address length.
		if len(path) > 0 && path[0] == 0 {
			return &event.Sockaddr{Family: "unix", Path: "@" + string(bytes.TrimRight(path[1:], "\x00"))}
		}
		return &event.Sockaddr{Family: "unix", Path: cString(path)}
	case unix.AF_UNSPEC:
		return &event.Sockaddr{Family: "unspec"}
	case unix.AF_NETLINK:
		return &event.Sockaddr{Family: "netlink"}
	case unix.AF_PACKET:
		return &event.Sockaddr{Family: "packet"}
	default:
		return &event.Sockaddr{Family: strconv.Itoa(int(family))}
	}
}

func marshalLine(normalized any) []byte {
	payload, err := json.Marshal(normalized)
	if err != nil {
		return nil
	}
	return append(payload, '\n')
}

// Kinds on the lives ring. Must match LIFE_* in sensor.bpf.c.
const (
	lifeFork   = 1
	lifeExit   = 2
	lifeSignal = 3
	lifeCreds  = 4
)

// si_code of a signal a process asked for: kill and pidfd_send_signal,
// sigqueue, tgkill. Any other code is the kernel's own, whoever was running.
const (
	siUser  = 0
	siQueue = -1
	siTkill = -6
)

// The calls a birth, a signal or a change of credentials is named by: the traced
// ones, those that send a signal or change credentials untraced, and the writes
// a SIGPIPE comes out of.
func lifeCallNames() map[uint32]string {
	names := syscallNames()
	for nr, name := range map[uint32]string{
		unix.SYS_KILL:              "kill",
		unix.SYS_TKILL:             "tkill",
		unix.SYS_TGKILL:            "tgkill",
		unix.SYS_RT_SIGQUEUEINFO:   "rt_sigqueueinfo",
		unix.SYS_RT_TGSIGQUEUEINFO: "rt_tgsigqueueinfo",
		unix.SYS_PIDFD_SEND_SIGNAL: "pidfd_send_signal",
		unix.SYS_CAPSET:            "capset",
		unix.SYS_PRCTL:             "prctl",
		unix.SYS_UNSHARE:           "unshare",
		unix.SYS_SETNS:             "setns",
		unix.SYS_SETGROUPS:         "setgroups",
		unix.SYS_SETFSUID:          "setfsuid",
		unix.SYS_SETFSGID:          "setfsgid",
		unix.SYS_WRITE:             "write",
		unix.SYS_WRITEV:            "writev",
	} {
		names[nr] = name
	}
	return names
}

var lifeCalls = lifeCallNames()

// lifeCall names the call_nr of a life event, which is the number plus one.
func lifeCall(nr uint32) string {
	if nr == 0 {
		return ""
	}
	return lifeCalls[nr-1]
}

// userHZ is the unit /proc/<pid>/stat counts starttime in: USER_HZ, which is
// 100 on both architectures built here whatever CONFIG_HZ the kernel ticks at.
const userHZ = 100

func startTicks(boottimeNS uint64) uint64 {
	return boottimeNS / (uint64(time.Second) / userHZ)
}

func exitStatus(code int32, oom bool) *event.ExitStatus {
	status := &event.ExitStatus{OOM: oom}
	if signal := int(code & 0x7f); signal != 0 {
		status.Signal = signal
		status.Core = code&0x80 != 0
	} else {
		exited := int(code>>8) & 0xff
		status.Code = &exited
	}
	return status
}

func normalizeLife(raw sensorbpf.LifeEvent, sequence uint64, offset int64) (event.LifeEventV1, bool) {
	life := event.LifeEventV1{
		Schema:     event.LifeSchemaV1,
		Sequence:   sequence,
		Timestamp:  time.Unix(0, offset+int64(raw.AtNS)).UTC().Format(time.RFC3339Nano),
		AtNS:       raw.AtNS,
		PID:        raw.PID,
		PPID:       raw.PPID,
		UID:        raw.UID,
		CgroupID:   raw.CgroupID,
		Comm:       comm(raw.Comm),
		StartTicks: startTicks(raw.StartBoottimeNS),
	}
	switch raw.Kind {
	case lifeFork:
		life.Kind = "fork"
		parent := startTicks(raw.ParentStartBoottimeNS)
		life.ParentStartTicks = &parent
		life.Call = lifeCall(raw.CallNR)
	case lifeExit:
		life.Kind = "exit"
		life.Exit = exitStatus(raw.ExitCode, raw.OOM != 0)
	case lifeSignal:
		life.Kind = "signal"
		life.Signal = &event.LifeSignalV1{Number: int(raw.Signal), Code: int(raw.SiCode)}
		switch raw.SiCode {
		case siUser, siQueue, siTkill:
			life.Signal.From = &event.LifeSender{
				PID:        raw.SenderPID,
				StartTicks: startTicks(raw.SenderStartBoottimeNS),
				Comm:       comm(raw.SenderComm),
			}
			life.Signal.Call = lifeCall(raw.CallNR)
		default:
			life.Signal.Kernel = true
		}
	case lifeCreds:
		life.Kind = "creds"
		life.Creds = &event.LifeCredsV1{
			Call:   lifeCall(raw.CallNR),
			Before: credentials(raw.IDsBefore, raw.CapsBefore),
			After:  credentials(raw.IDsAfter, raw.CapsAfter),
		}
	default:
		return life, false
	}
	return life, true
}

func credentials(ids [4]uint32, caps uint64) event.Credentials {
	return event.Credentials{UID: ids[0], EUID: ids[1], GID: ids[2], EGID: ids[3], Caps: caps}
}

// readLives publishes the lives ring until it is closed. A failure to read it
// is returned rather than logged, so that the sensor stops and systemd brings
// it back instead of carrying on with births and deaths silently gone.
func readLives(ctx context.Context, reader *ringbuf.Reader, stream *broker, offset int64, print bool) error {
	var sequence uint64
	for {
		record, err := reader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("read lives ring: %w", err)
		}
		var raw sensorbpf.LifeEvent
		if err := binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &raw); err != nil {
			log.Printf("decode life event: %v", err)
			continue
		}
		sequence++
		life, ok := normalizeLife(raw, sequence, offset)
		if !ok {
			continue
		}
		if payload := marshalLine(life); payload != nil {
			stream.publish(payload)
			if print {
				_, _ = os.Stdout.Write(payload)
			}
		}
	}
}

func parseFlags() config {
	var cfg config
	flag.StringVar(&cfg.socketPath, "socket", "/run/kernel-ai/sensor.sock", "unixpacket output socket")
	flag.StringVar(&cfg.securitySocketPath, "security-socket", "", "unixpacket socket for the security syscall class (empty = class not traced)")
	flag.StringVar(&cfg.lifeSocketPath, "life-socket", "", "unixpacket socket for process births and deaths (empty = not traced)")
	flag.StringVar(&cfg.followSocketPath, "follow-socket", "", "unixpacket socket to follow a process's every call on request (empty = never followed)")
	flag.StringVar(&cfg.followUIDs, "follow-uid", "", "uids besides root that may ask --follow-socket, comma-separated")
	flag.StringVar(&cfg.peerSnapshotPath, "peer-distance-snapshot", "", "file to publish per-peer TTL distance to (empty = not measured)")
	flag.DurationVar(&cfg.peerSnapshotInterval, "peer-distance-interval", 5*time.Second, "how often to republish the peer distance snapshot")
	flag.StringVar(&cfg.setsSnapshotPath, "syscall-sets-snapshot", "", "file to publish every cgroup's calls by syscall number to (empty = not counted)")
	flag.DurationVar(&cfg.setsSnapshotInterval, "syscall-sets-interval", 5*time.Second, "how often to republish the syscall sets snapshot")
	flag.DurationVar(&cfg.minDuration, "min-duration", 100*time.Millisecond, "minimum completed syscall duration (latency class only)")
	flag.BoolVar(&cfg.printEvents, "print", false, "also write event JSON to stdout")
	flag.Parse()
	return cfg
}

func run(ctx context.Context, cfg config) error {
	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("remove memlock: %w", err)
	}
	var objects sensorbpf.Objects
	if err := sensorbpf.LoadObjects(&objects, nil); err != nil {
		return fmt.Errorf("load eBPF objects: %w", err)
	}
	defer objects.Close()

	latency := latencyNames()
	security := map[uint32]string{}
	if cfg.securitySocketPath != "" {
		security = securityNames()
	}
	names := latencyNames()
	for nr, name := range security {
		names[nr] = name
	}

	// One floor per syscall. Where the two classes overlap the security floor
	// wins, because a zero floor is the only one that admits both consumers'
	// events; the latency socket re-applies its own floor in userspace below.
	floors := make(map[uint32]uint64, len(names))
	for nr := range latency {
		floors[nr] = uint64(cfg.minDuration)
	}
	for nr := range security {
		floors[nr] = 0
	}
	for nr, floor := range floors {
		if err := objects.WatchedSyscalls.Put(nr, floor); err != nil {
			return fmt.Errorf("watch syscall %d: %w", nr, err)
		}
	}
	if len(security) > 0 {
		for nr, kind := range argCaptures() {
			if err := objects.CaptureArgs.Put(nr, kind); err != nil {
				return fmt.Errorf("capture args of syscall %d: %w", nr, err)
			}
		}
	}
	self := uint32(os.Getpid())
	if err := objects.IgnoredTgids.Put(self, uint8(1)); err != nil {
		return fmt.Errorf("ignore sensor process: %w", err)
	}

	links := make([]link.Link, 0, 3)
	enterLink, err := link.Tracepoint("raw_syscalls", "sys_enter", objects.TraceSysEnter, nil)
	if err != nil {
		return fmt.Errorf("attach sys_enter: %w", err)
	}
	links = append(links, enterLink)
	exitLink, err := link.Tracepoint("raw_syscalls", "sys_exit", objects.TraceSysExit, nil)
	if err != nil {
		return fmt.Errorf("attach sys_exit: %w", err)
	}
	links = append(links, exitLink)
	wakeupLink, err := link.Tracepoint("sched", "sched_wakeup", objects.TraceSchedWakeup, nil)
	if err != nil {
		return fmt.Errorf("attach sched_wakeup: %w", err)
	}
	links = append(links, wakeupLink)
	if len(security) > 0 {
		connectLink, err := link.Kprobe("tcp_connect", objects.TraceTcpConnect, nil)
		if err != nil {
			return fmt.Errorf("attach tcp_connect: %w", err)
		}
		links = append(links, connectLink)
	}
	if cfg.peerSnapshotPath != "" {
		// The generic handler, not tcp_v4_conn_request: a Go listener reaches
		// this one without passing through the IPv4 wrapper, so the wrapper
		// can miss connections depending on who is listening.
		connLink, err := link.Kprobe("tcp_conn_request", objects.TraceConnRequest, nil)
		if err != nil {
			return fmt.Errorf("attach tcp_conn_request: %w", err)
		}
		links = append(links, connLink)
	}
	if cfg.setsSnapshotPath != "" {
		countLink, err := link.Tracepoint("raw_syscalls", "sys_enter", objects.CountSysEnter, nil)
		if err != nil {
			return fmt.Errorf("attach syscall counter: %w", err)
		}
		links = append(links, countLink)
	}
	if cfg.lifeSocketPath != "" {
		forkLink, err := link.AttachRawTracepoint(link.RawTracepointOptions{
			Name:    "sched_process_fork",
			Program: objects.TraceProcessFork,
		})
		if err != nil {
			return fmt.Errorf("attach sched_process_fork: %w", err)
		}
		links = append(links, forkLink)
		deathLink, err := link.Tracepoint("sched", "sched_process_exit", objects.TraceProcessExit, nil)
		if err != nil {
			return fmt.Errorf("attach sched_process_exit: %w", err)
		}
		links = append(links, deathLink)
		oomLink, err := link.Tracepoint("oom", "mark_victim", objects.TraceOomVictim, nil)
		if err != nil {
			return fmt.Errorf("attach oom mark_victim: %w", err)
		}
		links = append(links, oomLink)
		// what happens to a life between its ends; without them births and
		// deaths still stand, so a kernel without one is logged, not refused
		signalLink, err := link.AttachRawTracepoint(link.RawTracepointOptions{
			Name:    "signal_generate",
			Program: objects.TraceSignal,
		})
		if err != nil {
			log.Printf("attach signal_generate: %v; signals not traced", err)
		} else {
			links = append(links, signalLink)
		}
		credsLink, err := link.Kprobe("commit_creds", objects.TraceCommitCreds, nil)
		if err != nil {
			log.Printf("attach commit_creds: %v; credentials not traced", err)
		} else {
			links = append(links, credsLink)
		}
	}
	// a process followed on request; without it everything else still stands. The
	// programs are attached once here to know they load, then only while one is followed.
	following := false
	followUIDs, err := parseUIDs(cfg.followUIDs)
	if err != nil {
		return err
	}
	attachFollow := func() (io.Closer, error) {
		enter, err := link.Tracepoint("raw_syscalls", "sys_enter", objects.FollowSysEnter, nil)
		if err != nil {
			return nil, err
		}
		exit, err := link.Tracepoint("raw_syscalls", "sys_exit", objects.FollowSysExit, nil)
		if err != nil {
			_ = enter.Close()
			return nil, err
		}
		return closers{enter, exit}, nil
	}
	if cfg.followSocketPath != "" {
		if probe, err := attachFollow(); err != nil {
			log.Printf("attach follow programs: %v; no process can be followed", err)
		} else {
			_ = probe.Close()
			following = true
		}
	}
	defer func() {
		for _, attached := range links {
			_ = attached.Close()
		}
	}()

	reader, err := ringbuf.NewReader(objects.Events)
	if err != nil {
		return fmt.Errorf("open ring buffer: %w", err)
	}
	defer reader.Close()
	go func() {
		<-ctx.Done()
		_ = reader.Close()
	}()

	stream := newBroker()
	go func() {
		if serveErr := stream.serve(ctx, cfg.socketPath); serveErr != nil && ctx.Err() == nil {
			log.Printf("socket server stopped: %v", serveErr)
		}
	}()

	var securityStream *broker
	if cfg.securitySocketPath != "" {
		securityStream = newBroker()
		go func() {
			if serveErr := securityStream.serve(ctx, cfg.securitySocketPath); serveErr != nil && ctx.Err() == nil {
				log.Printf("security socket server stopped: %v", serveErr)
			}
		}()
	}

	offset, err := bootWallOffset()
	if err != nil {
		return fmt.Errorf("clock offset: %w", err)
	}
	if cfg.peerSnapshotPath != "" {
		go publishPeerDistance(ctx, objects.PeerDistance, cfg, offset)
	}
	if cfg.setsSnapshotPath != "" {
		go publishSyscallSets(ctx, objects.SyscallSets, cfg, time.Now())
	}
	lifeFailed := make(chan error, 1)
	if cfg.lifeSocketPath != "" {
		lifeReader, err := ringbuf.NewReader(objects.Lives)
		if err != nil {
			return fmt.Errorf("open lives ring: %w", err)
		}
		defer lifeReader.Close()
		go func() {
			<-ctx.Done()
			_ = lifeReader.Close()
		}()
		lifeStream := newBroker()
		go func() {
			if serveErr := lifeStream.serve(ctx, cfg.lifeSocketPath); serveErr != nil && ctx.Err() == nil {
				log.Printf("life socket server stopped: %v", serveErr)
			}
		}()
		go func() {
			if lifeErr := readLives(ctx, lifeReader, lifeStream, offset, cfg.printEvents); lifeErr != nil {
				lifeFailed <- lifeErr
				_ = reader.Close()
			}
		}()
	}

	var follow *follower
	if following {
		followReader, err := ringbuf.NewReader(objects.Follows)
		if err != nil {
			return fmt.Errorf("open follows ring: %w", err)
		}
		defer followReader.Close()
		go func() {
			<-ctx.Done()
			_ = followReader.Close()
		}()
		follow = newFollower(objects.Followed, objects.FollowStarts, attachFollow, offset, followUIDs)
		go func() {
			if serveErr := follow.serve(ctx, cfg.followSocketPath); serveErr != nil && ctx.Err() == nil {
				log.Printf("follow socket server stopped: %v", serveErr)
			}
		}()
		go func() {
			if followErr := readFollows(ctx, followReader, follow); followErr != nil {
				log.Printf("%v; no process can be followed", followErr)
			}
		}()
	}

	var sequence uint64
	log.Printf("sensor ready socket=%s syscalls=%d min_duration=%s security_socket=%q security_syscalls=%d life_socket=%q follow_socket=%q",
		cfg.socketPath, len(names), cfg.minDuration, cfg.securitySocketPath, len(security), cfg.lifeSocketPath,
		map[bool]string{true: cfg.followSocketPath}[following])
	for {
		record, readErr := reader.Read()
		if readErr != nil {
			select {
			case lifeErr := <-lifeFailed:
				return lifeErr
			default:
			}
			if errors.Is(readErr, ringbuf.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("read ring buffer: %w", readErr)
		}
		var raw sensorbpf.RawEvent
		if err := binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &raw); err != nil {
			log.Printf("decode event: %v", err)
			continue
		}
		sequence++
		normalized := normalize(raw, sequence, offset, names)
		var securityPayload []byte
		if _, ok := security[raw.NR]; ok && securityStream != nil {
			if securityPayload = marshalLine(securityView(normalized, raw)); securityPayload != nil {
				securityStream.publish(securityPayload)
			}
		}
		if follow != nil {
			switch normalized.Syscall.Name {
			case "connect", "accept", "accept4":
				follow.port(raw)
			}
		}
		// The latency floor is no longer enforced in-kernel for syscalls the
		// security class also watches, so re-apply it here. Without this the
		// visualisation stream would suddenly carry every microsecond-long
		// accept4, which is the load the Stage 6 rollback was avoiding.
		if _, ok := latency[raw.NR]; ok && raw.DurationNS >= uint64(cfg.minDuration) {
			if payload := marshalLine(normalized); payload != nil {
				stream.publish(payload)
			}
		}
		if cfg.printEvents {
			if securityPayload == nil {
				securityPayload = marshalLine(securityView(normalized, raw))
			}
			_, _ = os.Stdout.Write(securityPayload)
		}
	}
}

// publishPeerDistance republishes the whole peer map on an interval.
//
// The map is read rather than drained: an entry is the current answer about an
// address, not a backlog of events, and the kernel side keeps it bounded by
// evicting the least recently used peer.
func publishPeerDistance(ctx context.Context, peers *ebpf.Map, cfg config, offset int64) {
	ticker := time.NewTicker(cfg.peerSnapshotInterval)
	defer ticker.Stop()
	var lastFailure string
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		distances, err := readPeerDistance(peers, offset)
		if err == nil {
			err = peer.Write(cfg.peerSnapshotPath, distances, time.Now())
		}
		if err != nil {
			// Repeated identical failures would otherwise be one journal line
			// every interval for as long as the condition lasts.
			if message := err.Error(); message != lastFailure {
				lastFailure = message
				log.Printf("peer distance snapshot: %v", err)
			}
			continue
		}
		lastFailure = ""
	}
}

func readPeerDistance(peers *ebpf.Map, offset int64) ([]peer.Distance, error) {
	var (
		key       uint32
		value     sensorbpf.PeerDistance
		distances []peer.Distance
	)
	entries := peers.Iterate()
	for entries.Next(&key, &value) {
		// The key holds the address as it sat on the wire, so the bytes are
		// laid back out in the order the kernel read them rather than
		// reinterpreted as a number.
		address := make(net.IP, net.IPv4len)
		binary.NativeEndian.PutUint32(address, key)
		distances = append(distances, peer.Describe(
			address.String(),
			value.MinTtl,
			value.Connections,
			time.Unix(0, int64(value.LastNs)+offset),
		))
	}
	if err := entries.Err(); err != nil {
		return nil, fmt.Errorf("iterate peer map: %w", err)
	}
	return distances, nil
}

func main() {
	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds | log.LUTC)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, parseFlags()); err != nil {
		log.Fatal(err)
	}
}

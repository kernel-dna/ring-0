package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	sensorbpf "kernel-ai/sensor/internal/bpf"
	"kernel-ai/sensor/internal/sysnames"
)

// Following one process call by call while someone reads its trace, as strace -p
// follows one: the web asks over --follow-socket, one request a connection, and
// every ask keeps the process followed followTTL longer. No argument is read.
const (
	followTTL  = 30 * time.Second
	followKeep = 2000 // lines kept a process, the latest
	// lines a reply carries, the latest: a second of the budget and its burst, so that
	// a page asking every second misses none
	followReplyMax = 1500
	// a unixpacket message must fit the socket's send buffer, 208 KiB by default
	followReplyBytes = 192 << 10
	followMax        = 4    // FOLLOW_MAX in sensor.bpf.c
	followPerS       = 1000 // 1e9 / FOLLOW_REFILL_NS
)

// Never followed: a person's session, where the timing of calls is the timing of
// keys pressed, as an interactive ssh session gives away each one.
var privateCgroups = []string{
	"/user.slice",
	"/system.slice/ssh.service",
	"/system.slice/sshd.service",
	"/system.slice/system-sshd.slice",
}

// Kernel-internal returns a call is restarted on, which errno names do not have.
var restartErrnos = map[int64]string{
	512: "ERESTARTSYS", 513: "ERESTARTNOINTR", 514: "ERESTARTNOHAND", 516: "ERESTART_RESTARTBLOCK",
}

type followLine struct {
	Seq  uint64  `json:"seq"`
	At   float64 `json:"t"` // wall seconds it began
	TID  uint32  `json:"tid"`
	Call string  `json:"call"`
	Ret  int64   `json:"ret"`
	Err  string  `json:"err,omitempty"`
	US   uint64  `json:"us"`
	// entered before the process was followed: At is when it returned, US unknown
	Resumed bool   `json:"resumed,omitempty"`
	Lost    uint32 `json:"lost,omitempty"` // calls before it the budget did not tell
	// read off the security stream's copy of the call: the port of a loopback hop (a
	// connect's own, an accept's peer's) or of the outside peer an accept took. The web
	// tells a reader's own request by them and passes neither on.
	Hop    uint16 `json:"hop,omitempty"`
	Client uint16 `json:"client,omitempty"`
}

// A connect's or accept's ports from the security stream, which reads its own ring: kept
// a while for the follow line of the same call, if that has not come in yet. The two
// sys_enter programs stamp one call within followPortSlack of each other.
// A line still waiting for its ports is held from a reply followPortWait at most, and the
// lines after it with it: the next ask brings them.
const (
	followPortSlack = 200e-6
	followPortsKept = 64
	followPortWait  = 50 * time.Millisecond
)

func portCall(call string) bool {
	return call == "connect" || call == "accept" || call == "accept4"
}

type followPort struct {
	at          float64
	tid         uint32
	call        string
	hop, client uint16
}

func (p followPort) of(line *followLine) bool {
	return line.TID == p.tid && line.Call == p.call && !line.Resumed &&
		line.At > p.at-followPortSlack && line.At < p.at+followPortSlack
}

type followRequest struct {
	PID        uint32 `json:"pid"`
	StartTicks uint64 `json:"start_ticks"`
	After      uint64 `json:"after"`
	// the last reader has gone: let the process go now, not followTTL after its last ask
	Release bool `json:"release,omitempty"`
}

type followAnswer struct {
	Following bool         `json:"following"`
	Reason    string       `json:"reason,omitempty"` // gone, private, busy, refused, sensor, released
	Lines     []followLine `json:"lines"`
	Next      uint64       `json:"next"`              // the seq of the latest line
	Skipped   uint64       `json:"skipped,omitempty"` // lines after the asked one left out of this reply
	PerS      int          `json:"per_s,omitempty"`   // calls a second told at most
}

type followedLife struct {
	start uint64
	until time.Time
	lines []followLine
	next  uint64
	ports []followPort
	// the lines of connects and accepts with no ports yet: seq -> when they came
	waiting map[uint64]time.Time
}

// add keeps the latest followKeep lines and up to half as many again, so that the
// copy that drops the oldest runs once in followKeep/2 lines, not on every one
func (life *followedLife) add(line followLine) {
	for i, p := range life.ports {
		if p.of(&line) {
			line.Hop, line.Client = p.hop, p.client
			life.ports = append(life.ports[:i], life.ports[i+1:]...)
			break
		}
	}
	life.next++
	line.Seq = life.next
	// a call that failed has no peer to wait for: nginx accepts until EAGAIN
	if portCall(line.Call) && !line.Resumed && line.Hop == 0 && line.Client == 0 && (line.Ret >= 0 || line.Err == "EINPROGRESS") {
		if life.waiting == nil {
			life.waiting = map[uint64]time.Time{}
		}
		if len(life.waiting) >= followPortsKept*4 {
			for seq, at := range life.waiting {
				if time.Since(at) > followPortWait {
					delete(life.waiting, seq)
				}
			}
		}
		life.waiting[line.Seq] = time.Now()
	}
	life.lines = append(life.lines, line)
	if len(life.lines) > followKeep+followKeep/2 {
		life.lines = append(life.lines[:0], life.lines[len(life.lines)-followKeep:]...)
	}
}

// since returns the lines after seq, the latest followReplyMax, and how many after it
// the reply leaves out
func (life *followedLife) since(after uint64) ([]followLine, uint64) {
	i := sort.Search(len(life.lines), func(i int) bool { return life.lines[i].Seq > after })
	lines := life.lines[i:]
	if len(lines) > followReplyMax {
		lines = lines[len(lines)-followReplyMax:]
	}
	var skipped uint64
	if after < life.next {
		skipped = life.next - after - uint64(len(lines))
	}
	return append([]followLine{}, lines...), skipped
}

// the followed map, apart so that a test can stand in for the kernel
type followMap interface {
	Put(key, value interface{}) error
	Delete(key interface{}) error
}

type follower struct {
	mu     sync.Mutex
	kernel followMap
	// follow_starts: a thread's call entered while its process was followed before, and
	// left after, would come back with that start
	starts followMap
	// the follow programs run on every call of every process: attached only while one
	// is followed, so that no one watching costs nothing
	attach   func() (io.Closer, error)
	attached io.Closer
	lives    map[uint32]*followedLife
	offset   int64
	self     uint32
	allow    map[uint32]bool
	proc     string
}

func newFollower(kernel, starts followMap, attach func() (io.Closer, error), offset int64, allow []uint32) *follower {
	f := &follower{kernel: kernel, starts: starts, attach: attach, lives: map[uint32]*followedLife{}, offset: offset,
		self: uint32(os.Getpid()), allow: map[uint32]bool{0: true}, proc: "/proc"}
	for _, uid := range allow {
		f.allow[uid] = true
	}
	return f
}

func procStart(proc string, pid uint32) (uint64, bool) {
	data, err := os.ReadFile(filepath.Join(proc, strconv.FormatUint(uint64(pid), 10), "stat"))
	if err != nil {
		return 0, false
	}
	comm := bytes.LastIndexByte(data, ')')
	if comm < 0 || comm+2 > len(data) {
		return 0, false
	}
	fields := strings.Fields(string(data[comm+2:]))
	if len(fields) < 20 {
		return 0, false
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	return start, err == nil
}

func procCgroup(proc string, pid uint32) string {
	data, err := os.ReadFile(filepath.Join(proc, strconv.FormatUint(uint64(pid), 10), "cgroup"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if path, ok := strings.CutPrefix(line, "0::"); ok {
			return path
		}
	}
	return ""
}

func privateCgroup(path string) bool {
	if path == "" {
		return true // unnamed is not known to be anyone's but a person's
	}
	for _, prefix := range privateCgroups {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return false
}

func (f *follower) ask(request followRequest, now time.Time) followAnswer {
	refused := func(reason string) followAnswer { return followAnswer{Reason: reason, Lines: []followLine{}} }
	if request.PID == 0 || request.PID == f.self {
		return refused("refused")
	}
	if start, ok := procStart(f.proc, request.PID); !ok || start != request.StartTicks {
		return refused("gone")
	}
	if privateCgroup(procCgroup(f.proc, request.PID)) {
		return refused("private")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	life := f.lives[request.PID]
	if request.Release {
		if life != nil && life.start == request.StartTicks {
			f.drop(request.PID)
			f.settle()
		}
		return refused("released")
	}
	if life != nil && life.start != request.StartTicks {
		f.drop(request.PID)
		life = nil
	}
	if life == nil {
		if len(f.lives) >= followMax {
			return refused("busy")
		}
		if f.attached == nil {
			attached, err := f.attach()
			if err != nil {
				log.Printf("attach follow programs: %v", err)
				return refused("sensor")
			}
			f.attached = attached
		}
		f.forgetStarts(request.PID)
		if err := f.kernel.Put(request.PID, sensorbpf.FollowBudget{}); err != nil {
			f.settle()
			return refused("sensor")
		}
		life = &followedLife{start: request.StartTicks}
		f.lives[request.PID] = life
	}
	life.until = now.Add(followTTL)
	lines, skipped := life.since(request.After)
	next := life.next
	for i := range lines {
		at, ok := life.waiting[lines[i].Seq]
		if !ok {
			continue
		}
		if now.Sub(at) < followPortWait {
			next, lines = lines[i].Seq-1, lines[:i]
			break
		}
		delete(life.waiting, lines[i].Seq)
	}
	return followAnswer{Following: true, Lines: lines, Next: next, Skipped: skipped, PerS: followPerS}
}

func (f *follower) record(raw sensorbpf.FollowEvent) {
	line := followLine{
		At:   float64(f.offset+int64(raw.AtNS)) / 1e9,
		TID:  raw.TID,
		Call: sysnames.Name(raw.NR),
		Ret:  raw.Ret,
		Lost: raw.Lost,
	}
	if raw.DurationNS == sensorbpf.FollowResumed {
		line.Resumed = true
	} else {
		line.US = raw.DurationNS / 1000
	}
	if raw.Ret < 0 && raw.Ret >= -4095 {
		if line.Err = unix.ErrnoName(syscall.Errno(-raw.Ret)); line.Err == "" {
			if line.Err = restartErrnos[-raw.Ret]; line.Err == "" {
				line.Err = "E" + strconv.FormatInt(-raw.Ret, 10)
			}
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if life := f.lives[raw.TGID]; life != nil {
		life.add(line)
	}
}

// port gives a followed process's connect or accept the ports the security stream read
// for it: to its line if that is in, or to the line when it comes
func (f *follower) port(raw sensorbpf.RawEvent) {
	hop, client := peerPorts(raw)
	if hop == 0 && client == 0 {
		return
	}
	p := followPort{at: float64(f.offset+int64(raw.StartNS)) / 1e9, tid: raw.TID, call: sysnames.Name(raw.NR), hop: hop, client: client}
	f.mu.Lock()
	defer f.mu.Unlock()
	life := f.lives[raw.PID]
	if life == nil {
		return
	}
	for i := len(life.lines) - 1; i >= 0 && i >= len(life.lines)-followPortsKept*4; i-- {
		if line := &life.lines[i]; p.of(line) && line.Hop == 0 && line.Client == 0 {
			line.Hop, line.Client = hop, client
			delete(life.waiting, line.Seq)
			return
		}
	}
	life.ports = append(life.ports, p)
	if len(life.ports) > followPortsKept {
		life.ports = life.ports[len(life.ports)-followPortsKept:]
	}
}

// peerPorts: a connect to loopback's own port and an accept's loopback peer's, one hop of
// a request behind nginx (the broker's loopback_hop), or the port of an outside peer an
// accept took (client_port)
func peerPorts(raw sensorbpf.RawEvent) (hop, client uint16) {
	if raw.ArgKind != argSockaddr1 {
		return 0, 0
	}
	address := decodeSockaddr(raw.Arg[:min(int(raw.ArgLen), len(raw.Arg))])
	if address == nil || (address.Family != "inet" && address.Family != "inet6") {
		return 0, 0
	}
	ip := net.ParseIP(address.Addr)
	loopback := ip != nil && ip.IsLoopback()
	switch sysnames.Name(raw.NR) {
	case "connect":
		if loopback {
			return raw.LocalPort, 0
		}
	case "accept", "accept4":
		if loopback {
			return address.Port, 0
		}
		return 0, address.Port
	}
	return 0, 0
}

// expire stops following a process no one has asked about for followTTL, or one gone
func (f *follower) expire(now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for pid, life := range f.lives {
		if start, ok := procStart(f.proc, pid); now.After(life.until) || !ok || start != life.start {
			f.drop(pid)
		}
	}
	f.settle()
}

func (f *follower) drop(pid uint32) {
	_ = f.kernel.Delete(pid)
	delete(f.lives, pid)
}

func (f *follower) forgetStarts(pid uint32) {
	tasks, err := os.ReadDir(filepath.Join(f.proc, strconv.FormatUint(uint64(pid), 10), "task"))
	if err != nil {
		return
	}
	for _, task := range tasks {
		if tid, err := strconv.ParseUint(task.Name(), 10, 32); err == nil {
			_ = f.starts.Delete(uint32(tid))
		}
	}
}

type closers []io.Closer

func (c closers) Close() error {
	var errs []error
	for _, closer := range c {
		errs = append(errs, closer.Close())
	}
	return errors.Join(errs...)
}

// settle detaches the follow programs once no process is followed
func (f *follower) settle() {
	if len(f.lives) == 0 && f.attached != nil {
		_ = f.attached.Close()
		f.attached = nil
	}
}

// serve answers one request a connection. The socket is open to every local user;
// the peer's uid, root or one --follow-uid names, decides.
func (f *follower) serve(ctx context.Context, path string) error {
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
	if err := os.Chmod(path, 0o666); err != nil {
		_ = listener.Close()
		return err
	}
	go func() {
		<-ctx.Done()
		_ = listener.Close()
		_ = os.Remove(path)
	}()
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				f.expire(now)
			}
		}
	}()
	for {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			if ctx.Err() != nil {
				return nil
			}
			return acceptErr
		}
		go f.answer(conn)
	}
}

func peerUID(conn net.Conn) (uint32, error) {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, errors.New("not a unix socket")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	return cred.Uid, nil
}

func (f *follower) answer(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if uid, err := peerUID(conn); err != nil || !f.allow[uid] {
		return
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return
	}
	var request followRequest
	answer := followAnswer{Reason: "refused", Lines: []followLine{}}
	if json.Unmarshal(buf[:n], &request) == nil {
		answer = f.ask(request, time.Now())
	}
	if payload, err := encodeAnswer(answer); err == nil {
		_, _ = conn.Write(payload)
	}
}

// encodeAnswer leaves out the oldest lines, counted as skipped, until the reply fits
// followReplyBytes
func encodeAnswer(answer followAnswer) ([]byte, error) {
	for {
		payload, err := json.Marshal(answer)
		if err != nil || len(payload) <= followReplyBytes || len(answer.Lines) == 0 {
			return payload, err
		}
		drop := len(answer.Lines)/4 + 1
		answer.Lines = answer.Lines[drop:]
		answer.Skipped += uint64(drop)
	}
}

func readFollows(ctx context.Context, reader *ringbuf.Reader, f *follower) error {
	for {
		record, err := reader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("read follows ring: %w", err)
		}
		var raw sensorbpf.FollowEvent
		if err := binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &raw); err != nil {
			log.Printf("decode follow event: %v", err)
			continue
		}
		f.record(raw)
	}
}

func parseUIDs(value string) ([]uint32, error) {
	var uids []uint32
	for _, part := range strings.Split(value, ",") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		uid, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("follow uid %q: %w", part, err)
		}
		uids = append(uids, uint32(uid))
	}
	return uids, nil
}

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	sensorbpf "kernel-ai/sensor/internal/bpf"
)

type fakeFollowMap map[uint32]bool

func (m fakeFollowMap) Put(key, _ interface{}) error {
	m[key.(uint32)] = true
	return nil
}

func (m fakeFollowMap) Delete(key interface{}) error {
	delete(m, key.(uint32))
	return nil
}

// fakeAttach stands in for the follow programs: attached counts up, Close down
type fakeAttach struct{ attaches, attached int }

func (a *fakeAttach) attach() (io.Closer, error) {
	a.attaches++
	a.attached++
	return a, nil
}

func (a *fakeAttach) Close() error {
	a.attached--
	return nil
}

func fakeProc(t *testing.T, pid uint32, start uint64, cgroup string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), fmt.Sprint(pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	rest := append([]string{"S", "1"}, strings.Fields(strings.Repeat("0 ", 17))...)
	rest = append(rest, fmt.Sprint(start), "0")
	stat := fmt.Sprintf("%d (a (b) c) %s\n", pid, strings.Join(rest, " "))
	if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cgroup"), []byte("0::"+cgroup+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tid := range []uint32{pid, pid + 1} {
		if err := os.MkdirAll(filepath.Join(dir, "task", fmt.Sprint(tid)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Dir(dir)
}

func addProc(t *testing.T, proc string, pid uint32, start uint64, cgroup string) {
	t.Helper()
	src := fakeProc(t, pid, start, cgroup)
	if err := os.Rename(filepath.Join(src, fmt.Sprint(pid)), filepath.Join(proc, fmt.Sprint(pid))); err != nil {
		t.Fatal(err)
	}
}

// A process is followed by the life its start names, never a person's session, a
// handful at a time, and for as long as someone keeps asking.
func TestAProcessIsFollowedWhileAskedAndNeverASession(t *testing.T) {
	kernel := fakeFollowMap{}
	// starts left from a follow before: its threads' go, another process's stays
	starts := fakeFollowMap{700: true, 701: true, 999: true}
	programs := &fakeAttach{}
	f := newFollower(kernel, starts, programs.attach, 1_000_000_000, nil)
	f.proc = fakeProc(t, 700, 5000, "/system.slice/nginx.service")
	now := time.Unix(1_800_000_000, 0)

	if got := f.ask(followRequest{PID: 700, StartTicks: 4999}, now); got.Following || got.Reason != "gone" || programs.attaches != 0 {
		t.Fatalf("a recycled pid was followed: %+v", got)
	}
	got := f.ask(followRequest{PID: 700, StartTicks: 5000}, now)
	if !got.Following || !kernel[700] || got.Next != 0 || len(got.Lines) != 0 || got.PerS != followPerS {
		t.Fatalf("not followed: %+v %v", got, kernel)
	}
	if programs.attached != 1 {
		t.Fatalf("programs attached %d times for one process", programs.attached)
	}
	if fmt.Sprint(starts) != "map[999:true]" {
		t.Fatalf("starts left: %v", starts)
	}
	// the sensor's names: a call it never traces, an errno, a restart, the budget's gap
	f.record(sensorbpf.FollowEvent{AtNS: 400_000_000, DurationNS: sensorbpf.FollowResumed, TGID: 700, TID: 702, NR: uint32(unix.SYS_FUTEX)})
	f.record(sensorbpf.FollowEvent{AtNS: 500_000_000, DurationNS: 4_998_000_000, Ret: 1, TGID: 700, TID: 701, NR: uint32(unix.SYS_EPOLL_PWAIT)})
	f.record(sensorbpf.FollowEvent{AtNS: 600_000_000, Ret: -2, TGID: 700, TID: 700, NR: uint32(unix.SYS_OPENAT), Lost: 3})
	f.record(sensorbpf.FollowEvent{AtNS: 700_000_000, Ret: -512, TGID: 700, TID: 700, NR: uint32(unix.SYS_EPOLL_PWAIT)})
	f.record(sensorbpf.FollowEvent{TGID: 999, NR: 1})
	got = f.ask(followRequest{PID: 700, StartTicks: 5000}, now.Add(10*time.Second))
	want := []followLine{
		{Seq: 1, At: 1.4, TID: 702, Call: "futex", Resumed: true},
		{Seq: 2, At: 1.5, TID: 701, Call: "epoll_pwait", Ret: 1, US: 4_998_000},
		{Seq: 3, At: 1.6, TID: 700, Call: "openat", Ret: -2, Err: "ENOENT", Lost: 3},
		{Seq: 4, At: 1.7, TID: 700, Call: "epoll_pwait", Ret: -512, Err: "ERESTARTSYS"},
	}
	if fmt.Sprint(got.Lines) != fmt.Sprint(want) || got.Next != 4 {
		t.Fatalf("lines %+v", got)
	}
	if got = f.ask(followRequest{PID: 700, StartTicks: 5000, After: 3}, now.Add(10*time.Second)); len(got.Lines) != 1 || got.Lines[0].Seq != 4 {
		t.Fatalf("after 2: %+v", got)
	}

	// a session is refused whatever is asked; so is a pid with no cgroup to name
	addProc(t, f.proc, 800, 10, "/user.slice/user-1000.slice/session-3.scope")
	addProc(t, f.proc, 801, 10, "/system.slice/ssh.service")
	addProc(t, f.proc, 802, 10, "")
	for _, pid := range []uint32{800, 801, 802} {
		if got := f.ask(followRequest{PID: pid, StartTicks: 10}, now); got.Following || got.Reason != "private" || kernel[pid] {
			t.Fatalf("%d followed: %+v", pid, got)
		}
	}
	// four at once, no more
	for pid := uint32(900); pid < 904; pid++ {
		addProc(t, f.proc, pid, 10, "/system.slice/cron.service")
	}
	for pid := uint32(900); pid < 903; pid++ {
		if !f.ask(followRequest{PID: pid, StartTicks: 10}, now).Following {
			t.Fatalf("%d not followed", pid)
		}
	}
	if got := f.ask(followRequest{PID: 903, StartTicks: 10}, now); got.Following || got.Reason != "busy" {
		t.Fatalf("a fifth: %+v", got)
	}
	if programs.attaches != 1 || programs.attached != 1 {
		t.Fatalf("four processes: attached %d times, %d now", programs.attaches, programs.attached)
	}
	// unasked for followTTL, it is let go; asked within it, it stays
	f.expire(now.Add(followTTL + time.Second))
	if !kernel[700] || kernel[900] || len(f.lives) != 1 {
		t.Fatalf("after the ttl: %v", kernel)
	}
	// gone, it is let go at once
	if err := os.RemoveAll(filepath.Join(f.proc, "700")); err != nil {
		t.Fatal(err)
	}
	f.expire(now.Add(11 * time.Second))
	if len(kernel) != 0 || len(f.lives) != 0 {
		t.Fatalf("a gone process followed: %v", kernel)
	}
	// no one followed, the programs are off every call
	if programs.attached != 0 {
		t.Fatalf("programs left attached with nothing followed")
	}
	if !f.ask(followRequest{PID: 903, StartTicks: 10}, now).Following || programs.attaches != 2 || programs.attached != 1 {
		t.Fatalf("followed again: attached %d times, %d now", programs.attaches, programs.attached)
	}
	// released by another life of the pid, it stays; by its own, it goes at once, and the
	// programs with it
	if got := f.ask(followRequest{PID: 903, StartTicks: 11, Release: true}, now); got.Following || !kernel[903] {
		t.Fatalf("released by a stale start: %+v %v", got, kernel)
	}
	if got := f.ask(followRequest{PID: 903, StartTicks: 10, Release: true}, now); got.Following || got.Reason != "released" || kernel[903] || len(f.lives) != 0 || programs.attached != 0 {
		t.Fatalf("not released: %+v %v attached %d", got, kernel, programs.attached)
	}
	// a release of a process not followed follows nothing
	if got := f.ask(followRequest{PID: 902, StartTicks: 10, Release: true}, now); got.Following || kernel[902] || programs.attached != 0 {
		t.Fatalf("a release followed: %+v", got)
	}
}

func TestAFollowedProcessKeepsItsLatestLinesAndAReplyItsLatestFew(t *testing.T) {
	life := &followedLife{}
	for i := 0; i < followKeep*3; i++ {
		life.add(followLine{Call: "read"})
	}
	if life.next != followKeep*3 || len(life.lines) < followKeep || len(life.lines) > followKeep+followKeep/2 ||
		life.lines[len(life.lines)-1].Seq != followKeep*3 {
		t.Fatalf("kept %d, last %d", len(life.lines), life.lines[len(life.lines)-1].Seq)
	}
	lines, skipped := life.since(followKeep*3 - followReplyMax - 100)
	if len(lines) != followReplyMax || skipped != 100 || lines[0].Seq != followKeep*3-followReplyMax+1 {
		t.Fatalf("reply %d from %d, skipped %d", len(lines), lines[0].Seq, skipped)
	}
	// lines let go of before they were asked for count among the skipped too
	if lines, skipped = life.since(10); len(lines) != followReplyMax || skipped != followKeep*3-10-followReplyMax {
		t.Fatalf("from the start: %d, skipped %d", len(lines), skipped)
	}
	if lines, skipped = life.since(followKeep * 3); lines == nil || len(lines) != 0 || skipped != 0 {
		t.Fatalf("nothing new: %v, skipped %d", lines, skipped)
	}
	// a reply too long for one packet keeps its latest lines and counts the rest
	long := make([]followLine, followReplyMax)
	for i := range long {
		long[i] = followLine{Seq: 1e12 + uint64(i+1), At: 1_796_149_494.885399, TID: 4_000_000, Call: "rt_tgsigqueueinfo",
			Ret: -11, Err: "EAGAIN", US: 123_456_789, Resumed: true, Lost: 4_000_000_000}
	}
	payload, err := encodeAnswer(followAnswer{Following: true, Lines: long, Next: 1e12 + followReplyMax, Skipped: 7})
	var got followAnswer
	if err != nil || len(payload) > followReplyBytes || json.Unmarshal(payload, &got) != nil {
		t.Fatalf("%d bytes, %v", len(payload), err)
	}
	if len(got.Lines) == followReplyMax || got.Skipped != 7+uint64(followReplyMax-len(got.Lines)) || got.Lines[len(got.Lines)-1].Seq != 1e12+followReplyMax {
		t.Fatalf("kept %d, skipped %d", len(got.Lines), got.Skipped)
	}
}

func TestAFollowedCallTakesItsPortsFromTheSecurityStreamWhicheverComesFirst(t *testing.T) {
	f := newFollower(fakeFollowMap{}, fakeFollowMap{}, (&fakeAttach{}).attach, 1_000_000_000, nil)
	f.proc = fakeProc(t, 700, 5000, "/system.slice/nginx.service")
	now := time.Unix(1_800_000_000, 0)
	if !f.ask(followRequest{PID: 700, StartTicks: 5000}, now).Following {
		t.Fatal("not followed")
	}
	// nginx's connect upstream: the security stream's copy first, then the line
	connect := sensorbpf.RawEvent{NR: unix.SYS_CONNECT, PID: 700, TID: 701, StartNS: 500_000_000, LocalPort: 51234, ArgKind: argSockaddr1}
	connect.ArgLen = uint16(copy(connect.Arg[:], sockaddr(unix.AF_INET, 0x1f, 0x40, 127, 0, 0, 1)))
	f.port(connect)
	f.record(sensorbpf.FollowEvent{AtNS: 500_000_004, DurationNS: 30_000, TGID: 700, TID: 701, NR: uint32(unix.SYS_CONNECT)})
	// a visitor's connection accepted: the line first, then its copy
	f.record(sensorbpf.FollowEvent{AtNS: 600_000_000, DurationNS: 9_000, Ret: 12, TGID: 700, TID: 701, NR: uint32(unix.SYS_ACCEPT4)})
	accept := sensorbpf.RawEvent{NR: unix.SYS_ACCEPT4, PID: 700, TID: 701, StartNS: 599_999_997, ArgKind: argSockaddr1}
	accept.ArgLen = uint16(copy(accept.Arg[:], sockaddr(unix.AF_INET, 0x9c, 0x40, 203, 0, 113, 9)))
	f.port(accept)
	// the same call of the thread later takes neither; nor does a process not followed
	f.record(sensorbpf.FollowEvent{AtNS: 700_000_000, DurationNS: 30_000, TGID: 700, TID: 701, NR: uint32(unix.SYS_CONNECT)})
	connect.PID, connect.StartNS = 900, 700_000_000
	f.port(connect)
	got := f.ask(followRequest{PID: 700, StartTicks: 5000}, now)
	if len(got.Lines) != 3 || got.Lines[0].Hop != 51234 || got.Lines[1].Client != 40000 || got.Lines[1].Hop != 0 ||
		got.Lines[2].Hop != 0 || len(f.lives[700].ports) != 0 {
		t.Fatalf("ports %+v", got.Lines)
	}
	// a connect whose copy has not come yet is held a little, and what follows it with it;
	// a failed accept waits for nothing
	f.record(sensorbpf.FollowEvent{AtNS: 800_000_000, DurationNS: 30_000, Ret: -115, TGID: 700, TID: 701, NR: uint32(unix.SYS_CONNECT)})
	f.record(sensorbpf.FollowEvent{AtNS: 800_100_000, DurationNS: 5_000, Ret: 1, TGID: 700, TID: 701, NR: uint32(unix.SYS_WRITE)})
	if held := f.ask(followRequest{PID: 700, StartTicks: 5000, After: 3}, time.Now()); len(held.Lines) != 0 || held.Next != 3 {
		t.Fatalf("not held: %+v", held)
	}
	connect.PID, connect.StartNS, connect.LocalPort = 700, 800_000_000, 51300
	f.port(connect)
	f.record(sensorbpf.FollowEvent{AtNS: 900_000_000, DurationNS: 2_000, Ret: -11, TGID: 700, TID: 701, NR: uint32(unix.SYS_ACCEPT4)})
	got = f.ask(followRequest{PID: 700, StartTicks: 5000, After: 3}, time.Now())
	if len(got.Lines) != 3 || got.Lines[0].Hop != 51300 || got.Lines[2].Err != "EAGAIN" || got.Next != 6 || len(f.lives[700].waiting) != 0 {
		t.Fatalf("after its copy: %+v", got)
	}
}

func TestOnlyRootAndTheNamedUIDsMayAsk(t *testing.T) {
	uids, err := parseUIDs(" 1000, 33 ,")
	if err != nil || fmt.Sprint(uids) != "[1000 33]" {
		t.Fatalf("%v %v", uids, err)
	}
	if _, err := parseUIDs("www-data"); err == nil {
		t.Fatal("a name was taken for a uid")
	}
	f := newFollower(fakeFollowMap{}, fakeFollowMap{}, (&fakeAttach{}).attach, 0, uids)
	if !f.allow[0] || !f.allow[1000] || !f.allow[33] || f.allow[65534] {
		t.Fatalf("%v", f.allow)
	}
}

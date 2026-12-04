package event

const SchemaV1 = "kernel.event/v1"

type SyscallSpan struct {
	NR         uint32    `json:"nr"`
	Name       string    `json:"name"`
	Args       [6]uint64 `json:"args"`
	Return     int64     `json:"return"`
	DurationUS uint64    `json:"duration_us"`
	FD         *uint32   `json:"fd,omitempty"`
	FDTarget   string    `json:"fd_target,omitempty"`
	// Path, Sockaddr and LocalPort are only published on the security socket.
	// Path and Sockaddr are copied from user memory at syscall entry, except
	// the Sockaddr of accept and accept4: the peer, read as the call returns,
	// with the address kept only on loopback.
	// LocalPort is the port a TCP connect was given.
	Path      string    `json:"path,omitempty"`
	Sockaddr  *Sockaddr `json:"sockaddr,omitempty"`
	LocalPort uint16    `json:"local_port,omitempty"`
}

type Sockaddr struct {
	Family string `json:"family"`
	Addr   string `json:"addr,omitempty"`
	Port   uint16 `json:"port,omitempty"`
	Path   string `json:"path,omitempty"`
}

type Wakeup struct {
	AtNS      uint64 `json:"at_monotonic_ns"`
	WakerPID  uint32 `json:"waker_pid"`
	WakerTID  uint32 `json:"waker_tid"`
	WakerComm string `json:"waker_comm"`
	WakeeTID  uint32 `json:"wakee_tid"`
	TargetCPU uint32 `json:"target_cpu"`
}

type KernelEventV1 struct {
	Schema    string      `json:"schema"`
	Sequence  uint64      `json:"seq"`
	Kind      string      `json:"kind"`
	Source    string      `json:"source"`
	Timestamp string      `json:"timestamp"`
	StartNS   uint64      `json:"start_monotonic_ns"`
	EndNS     uint64      `json:"end_monotonic_ns"`
	PID       uint32      `json:"pid"`
	PPID      uint32      `json:"ppid,omitempty"`
	TID       uint32      `json:"tid"`
	UID       uint32      `json:"uid"`
	CPU       uint32      `json:"cpu"`
	CgroupID  uint64      `json:"cgroup_id"`
	Comm      string      `json:"comm"`
	Subsystem string      `json:"subsystem"`
	Syscall   SyscallSpan `json:"syscall"`
	Wakeup    *Wakeup     `json:"wakeup,omitempty"`
}

const LifeSchemaV1 = "kernel.life/v1"

// ExitStatus is the status wait() would return: an exit code, or the signal
// that ended the process and whether it dumped core.
type ExitStatus struct {
	Code   *int `json:"code,omitempty"`
	Signal int  `json:"signal,omitempty"`
	Core   bool `json:"core,omitempty"`
	OOM    bool `json:"oom,omitempty"`
}

// LifeSignalV1 is a signal generated for a process. From is the process that
// asked for it (kill, tgkill, pidfd_send_signal, sigqueue); a signal the kernel
// raised on its own (a fault, a timer, the OOM killer, a hangup) has none and
// Kernel set. Code is the si_code. Call is the call From was in: the one that
// sent it, or, for a signal a process raised on itself, what it was doing (a
// write, for a SIGPIPE).
type LifeSignalV1 struct {
	Number int         `json:"number"`
	Code   int         `json:"code"`
	Kernel bool        `json:"kernel,omitempty"`
	From   *LifeSender `json:"from,omitempty"`
	Call   string      `json:"call,omitempty"`
}

type LifeSender struct {
	PID        uint32 `json:"pid"`
	StartTicks uint64 `json:"start_ticks"`
	Comm       string `json:"comm"`
}

// LifeCredsV1 is a process's credentials changing. Call is the call it was in
// as they did (a set*id call, execve, capset, unshare), absent outside a call
// or for one the sensor has no name for.
type LifeCredsV1 struct {
	Call   string      `json:"call,omitempty"`
	Before Credentials `json:"before"`
	After  Credentials `json:"after"`
}

// Credentials are the ids and the permitted capabilities, a bit per CAP_*.
type Credentials struct {
	UID  uint32 `json:"uid"`
	EUID uint32 `json:"euid"`
	GID  uint32 `json:"gid"`
	EGID uint32 `json:"egid"`
	Caps uint64 `json:"caps"`
}

// LifeEventV1 is a process being born ("fork"), ending ("exit"), sent a signal
// ("signal") or changing its credentials ("creds"). A pid alone does not name a
// process, pids come back; the pid with StartTicks does, and StartTicks is the
// starttime field of /proc/<pid>/stat, so a process that was already running
// can be named the same way.
type LifeEventV1 struct {
	Schema           string        `json:"schema"`
	Sequence         uint64        `json:"seq"`
	Kind             string        `json:"kind"`
	Timestamp        string        `json:"timestamp"`
	AtNS             uint64        `json:"monotonic_ns"`
	PID              uint32        `json:"pid"`
	PPID             uint32        `json:"ppid"`
	UID              uint32        `json:"uid"`
	CgroupID         uint64        `json:"cgroup_id"`
	Comm             string        `json:"comm"`
	StartTicks       uint64        `json:"start_ticks"`
	ParentStartTicks *uint64       `json:"parent_start_ticks,omitempty"` // a birth's; pid 1 started at 0
	Call             string        `json:"call,omitempty"`               // a birth's: clone, clone3, fork or vfork
	Exit             *ExitStatus   `json:"exit,omitempty"`
	Signal           *LifeSignalV1 `json:"signal,omitempty"`
	Creds            *LifeCredsV1  `json:"creds,omitempty"`
}

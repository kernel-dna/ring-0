package bpf

import "github.com/cilium/ebpf"

// Objects exposes the generated programs and maps without exposing generator
// implementation names to the sensor daemon.
type Objects = sensorObjects

func LoadObjects(objects *Objects, options *ebpf.CollectionOptions) error {
	return loadSensorObjects(objects, options)
}

// PeerDistance is the value side of the peer_distance map. Unlike RawEvent it
// is generated, because a map binding carries its value type where a ring
// buffer cannot.
type PeerDistance = sensorPeerDistance

// SyscallSet is the value side of the syscall_sets map: calls by syscall
// number for one cgroup.
type SyscallSet = sensorSyscallSet

// RawEvent must remain byte-for-byte aligned with struct sensor_event in
// sensor.bpf.c. Generated map bindings cannot infer a ring-buffer element type.
type RawEvent struct {
	StartNS    uint64
	EndNS      uint64
	DurationNS uint64
	Args       [6]uint64
	WakeupNS   uint64
	CgroupID   uint64
	Ret        int64
	PID        uint32
	TID        uint32
	UID        uint32
	CPU        uint32
	NR         uint32
	WakerPID   uint32
	WakerTID   uint32
	TargetCPU  uint32
	HasWakeup  uint8
	Pad0       uint8
	LocalPort  uint16
	Pad1       [4]uint8
	Comm       [16]byte
	WakerComm  [16]byte
	PPID       uint32
	ArgKind    uint16
	ArgLen     uint16
	Arg        [128]byte
}

// FollowBudget is the value side of the followed map: a process put in with a
// zero value starts with a full burst.
type FollowBudget = sensorFollowBudget

// FollowResumed is FollowEvent.DurationNS of a call entered before its process was
// followed, FOLLOW_RESUMED in sensor.bpf.c.
const FollowResumed = ^uint64(0)

// FollowEvent must remain byte-for-byte aligned with struct follow_event in
// sensor.bpf.c, for the same reason as RawEvent.
type FollowEvent struct {
	AtNS       uint64
	DurationNS uint64
	Ret        int64
	TGID       uint32
	TID        uint32
	NR         uint32
	Lost       uint32
}

// LifeEvent must remain byte-for-byte aligned with struct life_event in
// sensor.bpf.c, for the same reason as RawEvent.
type LifeEvent struct {
	AtNS                  uint64
	StartBoottimeNS       uint64
	ParentStartBoottimeNS uint64
	CgroupID              uint64
	Kind                  uint32
	PID                   uint32
	PPID                  uint32
	UID                   uint32
	ExitCode              int32
	OOM                   uint32
	Comm                  [16]byte
	SenderStartBoottimeNS uint64
	CapsBefore            uint64
	CapsAfter             uint64
	SenderPID             uint32
	Signal                int32
	SiCode                int32
	CallNR                uint32
	IDsBefore             [4]uint32
	IDsAfter              [4]uint32
	SenderComm            [16]byte
}

package syn

import "golang.org/x/net/bpf"

// snapLen is the number of packet bytes the kernel hands us (IPv6 + TCP
// header with maximal options fits in 100 bytes).
const snapLen = 128

// BuildFilter returns a classic BPF program that accepts only bare TCP SYN
// packets (SYN set, ACK clear) to dstPort, for IPv4 (non-fragmented) and for
// IPv6 without extension headers. It operates on packets that start at the
// network header, which is what an AF_PACKET SOCK_DGRAM socket delivers.
func BuildFilter(dstPort uint16) []bpf.Instruction {
	var ins []bpf.Instruction
	type fix struct {
		idx    int
		onTrue bool
	}
	var toReject []fix
	var toV6 []int

	jump := func(cond bpf.JumpTest, val uint32, rejectOnTrue bool) {
		toReject = append(toReject, fix{len(ins), rejectOnTrue})
		ins = append(ins, bpf.JumpIf{Cond: cond, Val: val})
	}

	// Version nibble.
	ins = append(ins,
		bpf.LoadAbsolute{Off: 0, Size: 1},
		bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: 0xf0},
	)
	toV6 = append(toV6, len(ins))
	ins = append(ins, bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x40}) // false -> v6 section

	// IPv4: protocol == TCP, not a fragment (frag offset == 0; MF is checked
	// via the same mask because the offset bits are 0x1fff and MF is 0x2000).
	ins = append(ins, bpf.LoadAbsolute{Off: 9, Size: 1})
	jump(bpf.JumpNotEqual, 6, true)
	ins = append(ins, bpf.LoadAbsolute{Off: 6, Size: 2})
	jump(bpf.JumpBitsSet, 0x3fff, true)
	ins = append(ins, bpf.LoadMemShift{Off: 0}) // X = IP header length
	ins = append(ins, bpf.LoadIndirect{Off: 2, Size: 2})
	jump(bpf.JumpNotEqual, uint32(dstPort), true)
	ins = append(ins,
		bpf.LoadIndirect{Off: 13, Size: 1},
		bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: 0x12},
	)
	jump(bpf.JumpNotEqual, 0x02, true)
	ins = append(ins, bpf.RetConstant{Val: snapLen})

	// IPv6: version nibble 6, next header == TCP, fixed 40-byte header.
	v6Start := len(ins)
	ins = append(ins,
		bpf.LoadAbsolute{Off: 0, Size: 1},
		bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: 0xf0},
	)
	jump(bpf.JumpNotEqual, 0x60, true)
	ins = append(ins, bpf.LoadAbsolute{Off: 6, Size: 1})
	jump(bpf.JumpNotEqual, 6, true)
	ins = append(ins, bpf.LoadAbsolute{Off: 42, Size: 2})
	jump(bpf.JumpNotEqual, uint32(dstPort), true)
	ins = append(ins,
		bpf.LoadAbsolute{Off: 53, Size: 1},
		bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: 0x12},
	)
	jump(bpf.JumpNotEqual, 0x02, true)
	ins = append(ins, bpf.RetConstant{Val: snapLen})

	reject := len(ins)
	ins = append(ins, bpf.RetConstant{Val: 0})

	for _, f := range toReject {
		j := ins[f.idx].(bpf.JumpIf)
		skip := uint8(reject - f.idx - 1)
		// Only the "true" branch ever rejects here; the false branch falls
		// through to the next instruction.
		j.SkipTrue = skip
		ins[f.idx] = j
	}
	for _, idx := range toV6 {
		j := ins[idx].(bpf.JumpIf)
		j.SkipFalse = uint8(v6Start - idx - 1)
		ins[idx] = j
	}
	return ins
}

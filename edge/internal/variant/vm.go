package variant

import (
	"errors"
	"math/bits"
)

// VM limits (identical to sensor/src/poly/vm.ts).
const (
	numOps    = 23
	maxSteps  = 200000
	maxStack  = 64
	numRegs   = 16
	outputLen = 16
)

// ErrVMFault is returned for any VM fault: stack under/overflow, bad opcode, jump out of range, truncated immediate or step overrun.
var ErrVMFault = errors.New("variant: vm fault")

// immediates[op] is the number of immediates after canonical opcode op.
var immediates = [numOps]int{1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0}

// RunVM interprets a sensor VM program (architecture 16.3). prog is the shipped encoding; decode[code] maps a shipped opcode to the
// canonical one (nil = identity). mem is the input (SHA-256 of the canonical payload || ticket id); the result is the 16 output bytes.
// It is the Go twin of runVm in sensor/src/poly/vm.ts; the two are checked against shared vectors.
func RunVM(prog []int64, mem []byte, decode []int) ([outputLen]byte, error) {
	var out [outputLen]byte
	var st [maxStack]uint32
	var reg [numRegs]uint32
	ml := int64(len(mem))
	if ml == 0 {
		return out, ErrVMFault
	}
	n := int64(len(prog))
	sp, pc := 0, int64(0)
	for steps := 0; pc < n; steps++ {
		if steps >= maxSteps {
			return out, ErrVMFault
		}
		code := prog[pc]
		pc++
		var op int
		if decode != nil {
			if code < 0 || code >= int64(len(decode)) {
				return out, ErrVMFault
			}
			op = decode[code]
		} else {
			if code < 0 || code >= numOps {
				return out, ErrVMFault
			}
			op = int(code)
		}
		if op < 0 || op >= numOps {
			return out, ErrVMFault
		}
		switch op {
		case 0, 1, 2:
			if sp >= maxStack {
				return out, ErrVMFault
			}
		case 4:
			if sp >= maxStack || sp < 1 {
				return out, ErrVMFault
			}
		case 3, 6, 13, 14, 15, 16, 17, 18, 20, 22:
			if sp < 1 {
				return out, ErrVMFault
			}
		case 5, 7, 8, 9, 10, 11, 12, 21:
			if sp < 2 {
				return out, ErrVMFault
			}
		}
		if pc+int64(immediates[op]) > n {
			return out, ErrVMFault
		}
		var imm int64
		if immediates[op] == 1 {
			imm = prog[pc]
			pc++
		}
		switch op {
		case 0:
			st[sp] = uint32(imm)
			sp++
		case 1:
			if imm < 0 {
				return out, ErrVMFault
			}
			st[sp] = uint32(mem[imm%ml])
			sp++
		case 2:
			st[sp] = reg[imm&15]
			sp++
		case 3:
			sp--
			reg[imm&15] = st[sp]
		case 4:
			st[sp] = st[sp-1]
			sp++
		case 5:
			st[sp-1], st[sp-2] = st[sp-2], st[sp-1]
		case 6:
			sp--
		case 7:
			sp--
			st[sp-1] += st[sp]
		case 8:
			sp--
			st[sp-1] -= st[sp]
		case 9:
			sp--
			st[sp-1] *= st[sp]
		case 10:
			sp--
			st[sp-1] ^= st[sp]
		case 11:
			sp--
			st[sp-1] &= st[sp]
		case 12:
			sp--
			st[sp-1] |= st[sp]
		case 13:
			st[sp-1] = bits.RotateLeft32(st[sp-1], int(imm&31))
		case 14:
			st[sp-1] >>= uint(imm & 31)
		case 15:
			st[sp-1] <<= uint(imm & 31)
		case 16:
			st[sp-1] = bits.RotateLeft32(st[sp-1], -int(imm&31))
		case 17:
			sp--
			out[imm&15] = byte(st[sp])
		case 18:
			sp--
			if st[sp] != 0 {
				pc += imm
				if pc < 0 || pc > n {
					return out, ErrVMFault
				}
			}
		case 19:
			pc += imm
			if pc < 0 || pc > n {
				return out, ErrVMFault
			}
		case 20:
			st[sp-1] = uint32(mem[int64(st[sp-1])%ml])
		case 21:
			sp--
			if st[sp-1] < st[sp] {
				st[sp-1] = 1
			} else {
				st[sp-1] = 0
			}
		default:
			st[sp-1] = ^st[sp-1]
		}
	}
	return out, nil
}

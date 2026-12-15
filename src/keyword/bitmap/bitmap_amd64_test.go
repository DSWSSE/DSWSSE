package bitmap

import (
	"bytes"
	"os"
	"testing"
)

func TestBitmap(t *testing.T) {
	cpu, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		t.Skip("cannot verify CPU support")
	}
	for _, op := range []struct {
		name, flag string
		compute    func([]byte, []byte, []byte)
		want       func(byte, byte) byte
	}{
		{"AND", "avx2", AND, func(a, b byte) byte { return a & b }},
		{"OR", "avx2", OR, func(a, b byte) byte { return a | b }},
		{"XOR", "avx2", XOR, func(a, b byte) byte { return a ^ b }},
		{"NOT", "avx2", func(a, b, r []byte) { NOT(a, r) }, func(a, b byte) byte { return ^a }},
		{"AND512", "avx512f", AND512, func(a, b byte) byte { return a & b }},
		{"OR512", "avx512f", OR512, func(a, b byte) byte { return a | b }},
		{"XOR512", "avx512f", XOR512, func(a, b byte) byte { return a ^ b }},
	} {
		t.Run(op.name, func(t *testing.T) {
			if !bytes.Contains(cpu, []byte(" "+op.flag+" ")) {
				t.Skip("CPU lacks " + op.flag)
			}
			for n := 0; n <= 1025; n++ {
				a, b := make([]byte, n), make([]byte, n)
				buf := bytes.Repeat([]byte{0xa5}, n+2)
				for j := range a {
					a[j] = byte(j*7 + 19)
					b[j] = byte(j*13 + 43)
				}
				op.compute(a, b, buf[1:n+1])
				if buf[0] != 0xa5 || buf[n+1] != 0xa5 {
					t.Fatalf("overrun at length %d", n)
				}
				for j, x := range a {
					if buf[j+1] != op.want(x, b[j]) {
						t.Fatalf("length %d index %d", n, j)
					}
				}
			}
		})
	}
}

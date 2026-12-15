package bitmap

// All slices must have equal length. Call only on the matching CPU.
func AND(a, b, res []byte)
func OR(a, b, res []byte)
func XOR(a, b, res []byte)
func NOT(a, res []byte)
func AND512(a, b, res []byte)
func OR512(a, b, res []byte)
func XOR512(a, b, res []byte)

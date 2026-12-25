package scanner

import "math/bits"

// asciiComplexity is calculateRawComplexity for an ASCII token of up to 255
// bytes, which nearly every token is. The byte counts, the kinds of bytes and
// the letter pairs are collected in one pass, and the sum is made of the same
// parts in the same order, so the score is the same to the last bit. ok is
// false for any other token.
func (st *configState) asciiComplexity(token string) (score float64, ok bool) {
	n := len(token)
	if n == 0 || n > 255 {
		return 0, false
	}
	var counts [128]uint8
	var present [2]uint64
	class := tokenClass(0)
	pairs := 0.0
	prev := byte(0)
	for i := 0; i < n; i++ {
		b := token[i]
		if b >= 128 {
			return 0, false
		}
		counts[b]++
		present[b>>6] |= 1 << (b & 63)
		class |= byteClasses[b]
		cur := lowerASCIIByte(b)
		if i > 0 {
			pairs += st.bigrams[prev&127][cur&127]
		}
		prev = cur
	}

	entropy, logLen := 0.0, logTable[n]
	for half, set := range present {
		for ; set != 0; set &= set - 1 {
			count := counts[half<<6|bits.TrailingZeros64(set)]
			p := float64(count) / float64(n)
			entropy -= p * (logTable[count] - logLen)
		}
	}

	bonus := 0.0
	if kinds := bits.OnesCount32(uint32(class & (hasUpper | hasLower | hasDigit | hasSymbol))); kinds > 1 {
		bonus = float64(kinds-1) * 0.5
	}

	adjustment := 0.0
	if !st.config.DisableBigramCheck && n > 3 {
		if avg := pairs / float64(n-1); avg > -5.8 {
			adjustment = -1.5
		} else if avg < -7.0 {
			adjustment = 0.5
		}
	}
	return entropy + bonus + adjustment, true
}

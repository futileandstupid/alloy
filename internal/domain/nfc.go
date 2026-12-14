package domain

const (
	hangulSBase  rune = 0xAC00
	hangulLBase  rune = 0x1100
	hangulVBase  rune = 0x1161
	hangulTBase  rune = 0x11A7
	hangulLCount rune = 19
	hangulVCount rune = 21
	hangulTCount rune = 28
	hangulNCount rune = 588
	hangulSCount rune = 11172
)

func hexNibble(b byte) uint32 {
	if b >= '0' && b <= '9' {
		return uint32(b - '0')
	}
	if b >= 'A' && b <= 'F' {
		return uint32(b-'A') + 10
	}
	return 0
}

func readHexUint(table string, pos int, width int) uint32 {
	var acc uint32
	for i := 0; i < width; i++ {
		acc = (acc << 4) | hexNibble(table[pos+i])
	}
	return acc
}

func recordOffset(idx int, recWidth int, perLine int) int {
	if perLine <= 0 {
		return 0
	}
	line := idx / perLine
	col := idx % perLine
	return line*(recWidth*perLine+1) + col*recWidth
}

func lookupNFDExpansion(target rune) ([]rune, bool) {
	lo := 0
	hi := uax15NFDCount - 1
	key := uint32(target)
	for step := 0; step < 16 && lo <= hi; step++ {
		mid := (lo + hi) / 2
		off := recordOffset(mid, uax15NFDRecWidth, uax15NFDPerLine)
		cp := readHexUint(uax15NFDHex, off, 6)
		if cp == key {
			n := int(readHexUint(uax15NFDHex, off+6, 2))
			out := make([]rune, 0, n)
			for j := 0; j < n && j < 4; j++ {
				out = append(out, rune(readHexUint(uax15NFDHex, off+8+j*6, 6)))
			}
			return out, true
		}
		if cp < key {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return nil, false
}

func lookupRuneCCC(target rune) int {
	if target < 0x0300 {
		return 0
	}
	lo := 0
	hi := uax15CCCCount - 1
	key := uint32(target)
	for step := 0; step < 16 && lo <= hi; step++ {
		mid := (lo + hi) / 2
		off := recordOffset(mid, uax15CCCRecWidth, uax15CCCPerLine)
		cp := readHexUint(uax15CCCHex, off, 6)
		if cp == key {
			return int(readHexUint(uax15CCCHex, off+6, 2))
		}
		if cp < key {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return 0
}

func lookupPrimaryComposite(left rune, right rune) (rune, bool) {
	lo := 0
	hi := uax15CompCount - 1
	key := (uint64(left) << 32) | uint64(right)
	for step := 0; step < 16 && lo <= hi; step++ {
		mid := (lo + hi) / 2
		off := recordOffset(mid, uax15CompRecWidth, uax15CompPerLine)
		l := uint64(readHexUint(uax15CompHex, off, 6))
		r := uint64(readHexUint(uax15CompHex, off+6, 6))
		cur := (l << 32) | r
		if cur == key {
			return rune(readHexUint(uax15CompHex, off+12, 6)), true
		}
		if cur < key {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return 0, false
}

func isPureASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func decomposeNFD(raw string) []rune {
	out := make([]rune, 0, len(raw))
	for _, r := range raw {
		sIdx := r - hangulSBase
		if sIdx >= 0 && sIdx < hangulSCount {
			l := hangulLBase + sIdx/hangulNCount
			v := hangulVBase + (sIdx%hangulNCount)/hangulTCount
			t := sIdx % hangulTCount
			out = append(out, l, v)
			if t != 0 {
				out = append(out, hangulTBase+t)
			}
			continue
		}
		if exp, ok := lookupNFDExpansion(r); ok {
			out = append(out, exp...)
		} else {
			out = append(out, r)
		}
	}
	return out
}

func swapCombiningRunAt(buf []rune, start int) {
	for j := start; j > 0; j-- {
		cCur := lookupRuneCCC(buf[j])
		cPrev := lookupRuneCCC(buf[j-1])
		if cPrev == 0 || cPrev <= cCur {
			return
		}
		buf[j-1], buf[j] = buf[j], buf[j-1]
	}
}

func sortCanonicalCombiningMarks(buf []rune) {
	for i := 1; i < len(buf); i++ {
		if lookupRuneCCC(buf[i]) > 0 {
			swapCombiningRunAt(buf, i)
		}
	}
}

func tryComposePair(starter rune, ch rune) (rune, bool) {
	lIdx := starter - hangulLBase
	if lIdx >= 0 && lIdx < hangulLCount {
		vIdx := ch - hangulVBase
		if vIdx >= 0 && vIdx < hangulVCount {
			return hangulSBase + (lIdx*hangulVCount+vIdx)*hangulTCount, true
		}
	}
	sIdx := starter - hangulSBase
	if sIdx >= 0 && sIdx < hangulSCount && (sIdx%hangulTCount) == 0 {
		tIdx := ch - hangulTBase
		if tIdx > 0 && tIdx < hangulTCount {
			return starter + tIdx, true
		}
	}
	return lookupPrimaryComposite(starter, ch)
}

func composeCanonicalRunes(buf []rune) string {
	out := make([]rune, 0, len(buf))
	starterIdx := -1
	lastCCC := -1
	for _, ch := range buf {
		chCCC := lookupRuneCCC(ch)
		canTry := starterIdx >= 0 && ((lastCCC < chCCC && chCCC > 0) || (lastCCC == -1 && chCCC == 0))
		if canTry {
			if composed, ok := tryComposePair(out[starterIdx], ch); ok {
				out[starterIdx] = composed
				continue
			}
		}
		out = append(out, ch)
		if chCCC == 0 {
			starterIdx = len(out) - 1
			lastCCC = -1
		} else {
			lastCCC = chCCC
		}
	}
	return string(out)
}

func NormalizeNFCText(raw string) string {
	if len(raw) == 0 || len(raw) > 1_048_576 || isPureASCII(raw) {
		return raw
	}
	buf := decomposeNFD(raw)
	sortCanonicalCombiningMarks(buf)
	return composeCanonicalRunes(buf)
}

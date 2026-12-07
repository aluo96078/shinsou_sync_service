package e2ee

import (
	"fmt"
	"strings"
)

const (
	crockford        = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	recoveryRawSize  = KeySize + 2
	recoveryChars    = 55
	recoveryGroupLen = 5
)

func rkChecksum(rk []byte) []byte {
	return b2b(nil, "shx-rk/v1|"+B64u(rk))[:2]
}

// EncodeRecoveryKey 將 32 bytes 的復原金鑰轉成顯示字串（11 組、每組 5 字元，以 `-` 連接）。
func EncodeRecoveryKey(rk []byte) (string, error) {
	if len(rk) != KeySize {
		return "", fmt.Errorf("%w: recovery key must be %d bytes", ErrFormat, KeySize)
	}
	data := append(append([]byte{}, rk...), rkChecksum(rk)...)
	var sb strings.Builder
	var acc, bits uint
	n := 0
	emit := func(v uint) {
		if n > 0 && n%recoveryGroupLen == 0 {
			sb.WriteByte('-')
		}
		sb.WriteByte(crockford[v&31])
		n++
	}
	for _, b := range data {
		acc = acc<<8 | uint(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			emit(acc >> bits)
			acc &= 1<<bits - 1
		}
	}
	if bits > 0 {
		emit(acc << (5 - bits))
	}
	return sb.String(), nil
}

// ParseRecoveryKey 解析使用者輸入的復原金鑰（spec §6）。
func ParseRecoveryKey(s string) ([]byte, error) {
	chars := make([]byte, 0, recoveryChars)
	for _, r := range s {
		switch {
		case r == '-' || r == ' ' || r == '\t' || r == '\n' || r == '\r':
			continue
		case r > 127:
			return nil, fmt.Errorf("%w: invalid character", ErrFormat)
		}
		c := byte(r)
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		switch c {
		case 'O':
			c = '0'
		case 'I', 'L':
			c = '1'
		}
		chars = append(chars, c)
	}
	if len(chars) != recoveryChars {
		return nil, fmt.Errorf("%w: recovery key must be %d characters", ErrFormat, recoveryChars)
	}
	var acc, bits uint
	data := make([]byte, 0, recoveryRawSize)
	for _, c := range chars {
		v := strings.IndexByte(crockford, c)
		if v < 0 {
			return nil, fmt.Errorf("%w: invalid character", ErrFormat)
		}
		acc = acc<<5 | uint(v)
		bits += 5
		if bits >= 8 {
			bits -= 8
			data = append(data, byte(acc>>bits))
			acc &= 1<<bits - 1
		}
	}
	if acc != 0 { // 剩下 3 bits 的補位必須為 0
		return nil, fmt.Errorf("%w: nonzero padding", ErrFormat)
	}
	rk, sum := data[:KeySize], data[KeySize:]
	if string(sum) != string(rkChecksum(rk)) {
		return nil, fmt.Errorf("%w: checksum mismatch (typo?)", ErrFormat)
	}
	return rk, nil
}

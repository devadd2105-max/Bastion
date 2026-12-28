package pktgen

import "encoding/binary"

func u16(v int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(v)) }

func vec16(b []byte) []byte { return append(u16(len(b)), b...) }

func list16(v ...uint16) []byte {
	var out []byte
	for _, x := range v {
		out = binary.BigEndian.AppendUint16(out, x)
	}
	return out
}

func extension(typ int, data []byte) []byte { return append(u16(typ), vec16(data)...) }

// ClientHello builds a small, well-formed TLS 1.3 ClientHello record,
// including GREASE values that fingerprinting must ignore.
func ClientHello(sni string) []byte {
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0)                   // session id
	body = append(body, vec16(list16(0x0a0a, 0x1301, 0x1302, 0xc02f))...)
	body = append(body, 1, 0) // compression

	var ext []byte
	ext = append(ext, extension(0x1a1a, nil)...) // GREASE
	if sni != "" {
		entry := append([]byte{0}, vec16([]byte(sni))...)
		ext = append(ext, extension(0, vec16(entry))...)
	}
	ext = append(ext, extension(10, vec16(list16(0x0a0a, 29, 23)))...)
	ext = append(ext, extension(11, []byte{1, 0})...)
	ext = append(ext, extension(13, vec16(list16(0x0403, 0x0804)))...)
	ext = append(ext, extension(16, vec16(append([]byte{2}, "h2"...)))...)
	ext = append(ext, extension(43, append([]byte{6}, list16(0x0a0a, 0x0304, 0x0303)...))...)
	body = append(body, vec16(ext)...)

	hs := append([]byte{1, 0}, u16(len(body))...)
	hs = append(hs, body...)
	return append([]byte{22, 3, 1}, vec16(hs)...)
}

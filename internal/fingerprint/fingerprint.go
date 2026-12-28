// Package fingerprint computes JA3 and JA4 TLS client fingerprints.
//
// JA3: https://github.com/salesforce/ja3 (BSD 3-Clause; archived 2025).
//
// JA4: https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md
// JA4 (TLS client) is BSD 3-Clause. The other JA4+ methods (JA4S, JA4H, JA4X,
// JA4L, JA4SSH, JA4T and so on) are under the FoxIO License 1.1, which does
// not permit monetisation without an OEM licence. None of them is implemented
// here.
//
// A fingerprint identifies a TLS library configuration, not a person or a
// specific program, and a client can imitate another one.
package fingerprint

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"bastion/internal/tlsparse"
)

// isGREASE reports the reserved values clients insert at random (RFC 8701):
// 0x0a0a, 0x1a1a, ... 0xfafa.
func isGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

func clean(in []uint16) []uint16 {
	out := make([]uint16, 0, len(in))
	for _, v := range in {
		if !isGREASE(v) {
			out = append(out, v)
		}
	}
	return out
}

func decimals(in []uint16) string {
	parts := make([]string, len(in))
	for i, v := range in {
		parts[i] = strconv.Itoa(int(v))
	}
	return strings.Join(parts, "-")
}

// JA3String is the pre-hash JA3 text:
// version,ciphers,extensions,curves,point_formats
func JA3String(ch *tlsparse.ClientHello) string {
	formats := make([]uint16, len(ch.PointFormats))
	for i, f := range ch.PointFormats {
		formats[i] = uint16(f)
	}
	return fmt.Sprintf("%d,%s,%s,%s,%s", ch.Version, decimals(clean(ch.Ciphers)),
		decimals(clean(ch.Extensions)), decimals(clean(ch.Groups)), decimals(formats))
}

// MD5Hex is the hashing step of JA3.
func MD5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// JA3 is the MD5 of JA3String.
func JA3(ch *tlsparse.ClientHello) string { return MD5Hex(JA3String(ch)) }

func hexList(in []uint16) string {
	parts := make([]string, len(in))
	for i, v := range in {
		parts[i] = fmt.Sprintf("%04x", v)
	}
	return strings.Join(parts, ",")
}

func hash12(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

func versionCode(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	case 0x0002:
		return "s2"
	}
	return "00"
}

func alnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func alpnCode(alpn [][]byte) string {
	if len(alpn) == 0 || len(alpn[0]) == 0 {
		return "00"
	}
	v := alpn[0]
	first, last := v[0], v[len(v)-1]
	if alnum(first) && alnum(last) {
		return string([]byte{first, last})
	}
	h := hex.EncodeToString(v)
	return string([]byte{h[0], h[len(h)-1]})
}

// JA4 returns the fingerprint for a ClientHello carried over TCP.
func JA4(ch *tlsparse.ClientHello) string {
	version := ch.Version
	if versions := clean(ch.SupportedVersions); len(versions) > 0 {
		version = slices.Max(versions)
	}
	sni := "i"
	if ch.HasSNI {
		sni = "d"
	}
	ciphers := clean(ch.Ciphers)
	exts := clean(ch.Extensions)
	a := fmt.Sprintf("t%s%s%02d%02d%s", versionCode(version), sni,
		min(len(ciphers), 99), min(len(exts), 99), alpnCode(ch.ALPN))

	b := "000000000000"
	if len(ciphers) > 0 {
		slices.Sort(ciphers)
		b = hash12(hexList(ciphers))
	}

	// SNI and ALPN are already described by section a.
	exts = slices.DeleteFunc(exts, func(v uint16) bool { return v == 0x0000 || v == 0x0010 })
	c := "000000000000"
	if len(exts) > 0 {
		slices.Sort(exts)
		s := hexList(exts)
		if algs := clean(ch.SignatureAlgs); len(algs) > 0 {
			s += "_" + hexList(algs) // signature algorithms stay in order
		}
		c = hash12(s)
	}
	return a + "_" + b + "_" + c
}

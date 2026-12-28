//go:build linux

// Package capture reads frames from one interface with an AF_PACKET socket.
// Frames dropped by XDP never reach this socket.
package capture

import (
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// Socket is an open capture.
type Socket struct {
	fd      int
	buf     []byte
	packets uint64
	drops   uint64
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// Open starts capturing on iface.
func Open(iface string) (*Socket, error) {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", iface, err)
	}
	// Protocol 0 first: nothing is queued until the socket is bound to the
	// one interface we want.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("AF_PACKET socket (needs root or CAP_NET_RAW): %w", err)
	}
	// A large buffer absorbs bursts. FORCE needs CAP_NET_ADMIN.
	if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 32<<20) != nil {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 32<<20)
	}
	// Wake up regularly so the caller can notice a shutdown request.
	tv := unix.Timeval{Usec: 200_000}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		unix.Close(fd)
		return nil, err
	}
	err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: ifc.Index})
	if err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("bind to %s: %w", iface, err)
	}
	return &Socket{fd: fd, buf: make([]byte, 1<<17)}, nil
}

// Read returns the next frame, or nil if none arrived within the timeout. The
// slice is reused by the next call.
func (s *Socket) Read() ([]byte, error) {
	n, _, err := unix.Recvfrom(s.fd, s.buf, 0)
	if err != nil {
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			return nil, nil
		}
		return nil, err
	}
	return s.buf[:n], nil
}

// Stats returns frames seen and frames the kernel dropped because the engine
// was too slow.
func (s *Socket) Stats() (packets, drops uint64) {
	// The kernel resets these counters on every read, so accumulate.
	if st, err := unix.GetsockoptTpacketStats(s.fd, unix.SOL_PACKET, unix.PACKET_STATISTICS); err == nil {
		s.packets += uint64(st.Packets)
		s.drops += uint64(st.Drops)
	}
	return s.packets, s.drops
}

// Close releases the socket.
func (s *Socket) Close() error { return unix.Close(s.fd) }

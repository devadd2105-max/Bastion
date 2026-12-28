package reassembly

import "testing"

func BenchmarkInOrder(b *testing.B) {
	data := make([]byte, 1448)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	s := &Stream{}
	s.Start(0)
	for i := 0; i < b.N; i++ {
		s.Insert(s.NextSeq(), data)
	}
}

// Every pair of segments arrives swapped.
func BenchmarkReordered(b *testing.B) {
	data := make([]byte, 1448)
	b.SetBytes(2 * int64(len(data)))
	b.ReportAllocs()
	s := &Stream{}
	s.Start(0)
	for i := 0; i < b.N; i++ {
		next := s.NextSeq()
		s.Insert(next+uint32(len(data)), data)
		s.Insert(next, data)
	}
}

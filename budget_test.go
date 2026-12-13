package regf

import (
	"errors"
	"strings"
	"testing"
)

// A hostile hive repeats one record in a list: every repeat would be read
// and kept again, so memory would grow with the square of the hive size.
// The bytes kept per call are bounded by the size of the bins instead.
func TestRepeatedRecordsAreBounded(t *testing.T) {
	t.Run("values", func(t *testing.T) {
		b := buildHive(6, 6, &bn{name: "ROOT", kids: []*bn{{name: "K", vals: []bv{
			{"A", TypeSZ, sz(strings.Repeat("a", 30000)), 0},
			{"B", TypeSZ, sz("b"), 0},
			{"C", TypeSZ, sz("c"), 0},
		}}}})
		h := open(t, b)
		k, err := h.Key("K")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := k.Values(); err != nil {
			t.Fatalf("honest hive: %v", err)
		}
		_, fo, err := h.cell(k.valList)
		if err != nil {
			t.Fatal(err)
		}
		first := le32(b[fo:])
		put32(b[fo+4:], first)
		put32(b[fo+8:], first)
		if _, err := k.Values(); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("repeated value record: %v", err)
		}
	})
	t.Run("small values in big cells", func(t *testing.T) {
		// each record declares a few bytes but points at a cell of 30000
		b := buildHive(6, 6, &bn{name: "ROOT", kids: []*bn{{name: "K", vals: []bv{
			{"A", TypeSZ, sz("a"), 30000},
			{"B", TypeSZ, sz("b"), 0},
			{"C", TypeSZ, sz("c"), 0},
		}}}})
		h := open(t, b)
		k, err := h.Key("K")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := k.Values(); err != nil {
			t.Fatalf("honest hive: %v", err)
		}
		_, fo, err := h.cell(k.valList)
		if err != nil {
			t.Fatal(err)
		}
		first := le32(b[fo:])
		put32(b[fo+4:], first)
		put32(b[fo+8:], first)
		if _, err := k.Values(); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("repeated small value in a big cell: %v", err)
		}
	})
	t.Run("subkey lists", func(t *testing.T) {
		// an ri whose entries all name one big (empty) list cell
		b := buildHive(6, 1, &bn{name: "ROOT", kids: []*bn{
			{name: "K", vals: []bv{{"A", TypeSZ, sz("a"), 30000}}},
			{name: "P", kids: []*bn{{name: "X"}, {name: "Y"}, {name: "Z"}}},
		}})
		h := open(t, b)
		k, err := h.Key("K")
		if err != nil {
			t.Fatal(err)
		}
		vs, err := k.vks()
		if err != nil || len(vs) != 1 {
			t.Fatalf("vks: %v", err)
		}
		bigOff := le32(b[vs[0].dataOff+8:]) // data cell offset of the value
		copy(b[vs[0].cellOff:], "li\x00\x00")
		p, err := h.Key("P")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Subkeys(); err != nil {
			t.Fatalf("honest hive: %v", err)
		}
		_, fo, err := h.cell(p.subList)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 3; i++ {
			put32(b[int(fo)+4+4*i:], bigOff)
		}
		if _, err := p.Subkeys(); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("repeated big list cell: %v", err)
		}
	})
	t.Run("nested ri", func(t *testing.T) {
		// an ri entry naming another ri, itself valid, is refused: lists nest once
		b := buildHive(6, 1, &bn{name: "ROOT", kids: []*bn{
			{name: "K", vals: []bv{{"A", TypeSZ, sz("a"), 30000}}},
			{name: "P", kids: []*bn{{name: "X"}, {name: "Y"}, {name: "Z"}}},
		}})
		h := open(t, b)
		k, err := h.Key("K")
		if err != nil {
			t.Fatal(err)
		}
		vs, err := k.vks()
		if err != nil || len(vs) != 1 {
			t.Fatalf("vks: %v", err)
		}
		bigOff := le32(b[vs[0].dataOff+8:])
		p, err := h.Key("P")
		if err != nil {
			t.Fatal(err)
		}
		_, fo, err := h.cell(p.subList)
		if err != nil {
			t.Fatal(err)
		}
		first := le32(b[int(fo)+4:])
		copy(b[vs[0].cellOff:], "ri\x01\x00")
		put32(b[vs[0].cellOff+4:], first)
		put32(b[int(fo)+4:], bigOff)
		if _, err := p.Subkeys(); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("nested ri: %v", err)
		}
	})
	t.Run("subkeys", func(t *testing.T) {
		b := buildHive(6, 6, &bn{name: "ROOT", kids: []*bn{{name: "P", kids: []*bn{
			{name: "A" + strings.Repeat("x", 50000)},
			{name: "B"},
			{name: "C"},
		}}}})
		h := open(t, b)
		k, err := h.Key("P")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := k.Subkeys(); err != nil {
			t.Fatalf("honest hive: %v", err)
		}
		_, fo, err := h.cell(k.subList)
		if err != nil {
			t.Fatal(err)
		}
		first := le32(b[fo+4:])
		put32(b[fo+4+8:], first)
		put32(b[fo+4+16:], first)
		if _, err := k.Subkeys(); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("repeated nk record: %v", err)
		}
	})
}

// syncW records the order of writes and syncs, and can fail the nth sync.
type syncW struct {
	memFile
	log    []string
	failAt int
	syncs  int
}

var errSync = errors.New("sync failed")

func (s *syncW) WriteAt(p []byte, off int64) (int, error) {
	s.log = append(s.log, "w")
	return s.memFile.WriteAt(p, off)
}

func (s *syncW) Sync() error {
	s.syncs++
	s.log = append(s.log, "s")
	if s.syncs == s.failAt {
		return errSync
	}
	return nil
}

// Each phase must reach the disk before the next one starts.
func TestSetStringSyncsBetweenPhases(t *testing.T) {
	orig := sampleHive(6)
	b := append([]byte(nil), orig...)
	h := open(t, b)
	s := &syncW{memFile: memFile(b)}
	if err := h.SetString(s, pathCN, "ComputerName", "WIN-1"); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(s.log, "")
	// begin, sync, data..., sync, end, sync
	if !strings.HasPrefix(got, "ws") || !strings.HasSuffix(got, "sws") || strings.Count(got, "s") != 3 {
		t.Fatalf("write/sync order %q", got)
	}
	for n := 1; n <= 3; n++ {
		b := append([]byte(nil), orig...)
		h := open(t, b)
		s := &syncW{memFile: memFile(b), failAt: n}
		err := h.SetString(s, pathCN, "ComputerName", "WIN-1")
		if !errors.Is(err, errSync) {
			t.Fatalf("sync %d: %v", n, err)
		}
		if s.syncs != n {
			t.Fatalf("sync %d failed but %d syncs ran: the edit went on", n, s.syncs)
		}
	}
}

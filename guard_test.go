package regf

import (
	"errors"
	"strings"
	"testing"
)

// Direct tests of the lowest-level bounds, one assertion per guard, so that a
// guard cannot be held only by a later one.

func TestCellBounds(t *testing.T) {
	good := sampleHive(6)
	h := open(t, good)
	if len(h.bins) < 2 {
		t.Fatalf("sample has %d bins, need 2", len(h.bins))
	}
	second := h.bins[1].start
	rootFile := 4096 + int(h.rootOff)

	for name, off := range map[string]uint32{
		"zero":               0,
		"inside first hbin":  hbinHdrSize - 4,
		"inside second hbin": second + 8,
		"last bytes":         h.binsSize - 4,
		"past the hive":      h.binsSize + 4096,
	} {
		err := noPanic(func() error { _, _, err := h.cell(off); return err })
		if !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// the cell size field of the root, rewritten
	for name, sz := range map[string]uint32{
		"free":         0x40,
		"zero":         0,
		"minus 4":      0xFFFFFFFC,
		"minus 7":      0xFFFFFFF9,
		"past bin end": 0xFFFF0000,
	} {
		b := append([]byte(nil), good...)
		put32(b[rootFile:], sz)
		hh, err := openUnchecked(b)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := hh.cell(h.rootOff); !errors.Is(err, ErrCorrupt) {
			t.Errorf("size %s: %v", name, err)
		}
	}
	// exactly 8 bytes is the smallest cell and is accepted
	b := append([]byte(nil), good...)
	put32(b[rootFile:], 0xFFFFFFF8)
	hh, err := openUnchecked(b)
	if err != nil {
		t.Fatal(err)
	}
	if d, _, err := hh.cell(h.rootOff); err != nil || len(d) != 4 {
		t.Errorf("8-byte cell: %d bytes, %v", len(d), err)
	}
}

// openUnchecked builds a Hive over b without validating the root cell, so a
// test can point cell() at a corrupted one.
func openUnchecked(b []byte) (*Hive, error) {
	h := &Hive{
		r: memFile(b), size: int64(len(b)),
		minor: le32(b[24:]), rootOff: le32(b[36:]), binsSize: le32(b[40:]),
	}
	return h, h.walkBins()
}

func TestReadBigBounds(t *testing.T) {
	good := sampleHive(6)
	h := open(t, good)
	big, err := h.Key("Ünï中")
	if err != nil {
		t.Fatal(err)
	}
	vs, err := big.vks()
	if err != nil {
		t.Fatal(err)
	}
	var v *vk
	for _, c := range vs {
		if c.Name == "Big" {
			v = c
		}
	}
	if v == nil || !v.bigData {
		t.Fatal("no big value in the sample")
	}
	off := v.dataRef
	if d, err := h.readBig(off, 40000); err != nil || len(d) != 40000 {
		t.Fatalf("honest read: %d bytes, %v", len(d), err)
	}
	// a size larger than the hive is refused before anything is read or
	// allocated: the effect measured is zero reads.
	cr := &countR{r: h.r}
	h.r = cr
	if _, err := h.readBig(off, h.binsSize+1); !errors.Is(err, ErrCorrupt) {
		t.Errorf("larger than the hive: %v", err)
	}
	if cr.n != 0 {
		t.Errorf("oversized read made %d reads", cr.n)
	}
	h.r = memFile(good)

	// a db cell whose segment count cannot hold the size is corrupt.
	bad := append([]byte(nil), good...)
	bad[4096+int(off)+4+2] = 2
	bad[4096+int(off)+4+3] = 0
	hb := open(t, bad)
	if _, err := hb.readBig(off, 40000); !errors.Is(err, ErrCorrupt) {
		t.Errorf("short segment count: %v", err)
	}
}

type countR struct {
	r interface {
		ReadAt([]byte, int64) (int, error)
	}
	n int
}

func (c *countR) ReadAt(p []byte, off int64) (int, error) {
	c.n++
	return c.r.ReadAt(p, off)
}

// refix recomputes the base block checksum after a test edited the header.
func refix(b []byte) []byte {
	put32(b[checksumOff:], checksum(b[:baseBlockSize]))
	return b
}

func TestSetStringBadSignature(t *testing.T) {
	good := sampleHive(6)
	h := open(t, good)
	bad := refix(append([]byte(nil), good...))
	bad[0] = 'x'
	refix(bad) // a valid checksum: only the signature is wrong
	h.r = memFile(bad)
	w := memFile(append([]byte(nil), good...))
	err := h.SetString(w, pathCN, "ComputerName", "x")
	if !errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("got %v", err)
	}
}

func bigTree(chars int) *bn {
	return &bn{name: "ROOT", kids: []*bn{{name: "K", vals: []bv{
		{"S", TypeSZ, sz(strings.Repeat("a", chars)), 0},
	}}}}
}

func TestSetStringNeedsBigData(t *testing.T) {
	// a value stored as big data cannot be edited in place
	big := buildHive(6, 6, bigTree(10000))
	h := open(t, big)
	w := memFile(append([]byte(nil), big...))
	err := h.SetString(w, "K", "S", "short")
	if !errors.Is(err, ErrNoRoom) || !strings.Contains(err.Error(), "big data") {
		t.Fatalf("big value: %v", err)
	}
	if string(w) != string(big) {
		t.Fatal("a refused edit wrote")
	}
	// a small value whose cell has room for more than one segment: the new
	// data would need big data in this minor version, so it is refused
	plain := buildHive(6, 6, &bn{name: "ROOT", kids: []*bn{{name: "K", vals: []bv{
		{"S", TypeSZ, sz("small"), 20000},
	}}}})
	h = open(t, plain)
	w = memFile(append([]byte(nil), plain...))
	err = h.SetString(w, "K", "S", strings.Repeat("b", 9000))
	if !errors.Is(err, ErrNoRoom) || !strings.Contains(err.Error(), "big data") {
		t.Fatalf("oversized plain cell: %v", err)
	}
	if string(w) != string(plain) {
		t.Fatal("a refused edit wrote")
	}
}

func TestCurrentControlSetRefusals(t *testing.T) {
	mk := func(vals ...bv) []byte {
		return buildHive(6, 6, &bn{name: "ROOT", kids: []*bn{
			{name: "Select", vals: vals}, {name: "ControlSet001"},
		}})
	}
	cases := map[string][]byte{
		"not a dword":    mk(bv{"Current", TypeSZ, sz("1"), 0}),
		"dword too long": mk(bv{"Current", TypeDWord, []byte{1, 0, 0, 0, 0, 0, 0, 0}, 0}),
		"zero":           mk(bv{"Current", TypeDWord, dword(0), 0}),
		"1000":           mk(bv{"Current", TypeDWord, dword(1000), 0}),
	}
	ccs := func(b []byte) error {
		return noPanic(func() error { _, err := open(t, b).CurrentControlSet(); return err })
	}
	for name, b := range cases {
		if err := ccs(b); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := ccs(mk()); !errors.Is(err, ErrValueNotFound) {
		t.Errorf("no Current: %v", err)
	}
	nosel := buildHive(6, 6, &bn{name: "ROOT", kids: []*bn{{name: "ControlSet001"}}})
	if err := ccs(nosel); !errors.Is(err, ErrKeyNotFound) {
		t.Errorf("no Select: %v", err)
	}
	if err := ccs(mk(bv{"Current", TypeDWord, dword(999), 0})); !errors.Is(err, ErrKeyNotFound) {
		t.Errorf("999 has no key: %v", err)
	}
}

func TestOpenBinsSize(t *testing.T) {
	good := sampleHive(6)
	for name, v := range map[string]uint32{"zero": 0, "unaligned": le32(good[40:]) + 8} {
		b := append([]byte(nil), good...)
		put32(b[40:], v)
		refix(b)
		_, err := Open(memFile(b), int64(len(b)))
		if !errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), "bins size") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestBinSizes(t *testing.T) {
	good := sampleHive(6)
	for name, sz := range map[string]uint32{
		"zero": 0, "unaligned": 4100, "past the bins": le32(good[40:]) + 4096,
	} {
		b := append([]byte(nil), good...)
		put32(b[baseBlockSize+8:], sz)
		_, err := Open(memFile(b), int64(len(b)))
		if !errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), "has size") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

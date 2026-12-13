package regf

import (
	"errors"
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
		if _, _, err := h.cell(off); !errors.Is(err, ErrCorrupt) {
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

package regf

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// A hive a kernel transaction holds is in flux: nothing is written to it.
func TestSetStringRefusesKTMLocked(t *testing.T) {
	b := sampleHive(6)
	put32(b[flagsOff:], 0x3) // KTM locked, plus another flag
	put32(b[checksumOff:], checksum(b))
	h := open(t, b)
	orig := append([]byte(nil), b...)
	w := &countW{memFile: memFile(b)}
	if err := h.SetString(w, pathCN, "ComputerName", "x"); !errors.Is(err, ErrLocked) {
		t.Fatalf("err %v", err)
	}
	if w.writes != 0 || !bytes.Equal(b, orig) {
		t.Errorf("locked hive written: %d writes", w.writes)
	}
	// reading still works
	if got := mustString(t, h, pathCN, "ComputerName"); got != "WIN-GOLDEN" {
		t.Errorf("read of a locked hive: %q", got)
	}
	// other flag bits alone do not refuse the edit
	put32(b[flagsOff:], 0x2)
	put32(b[checksumOff:], checksum(b))
	h = open(t, b)
	if err := h.SetString(memFile(b), pathCN, "ComputerName", "x"); err != nil {
		t.Errorf("flags 0x2: %v", err)
	}
}

type countW struct {
	memFile
	writes int
}

func (c *countW) WriteAt(p []byte, off int64) (int, error) {
	c.writes++
	return c.memFile.WriteAt(p, off)
}

func TestSameName(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"abc", "ABC", true},
		{"Ünï中", "ÜNÏ中", true},
		{"abc", "abd", false},
		{"ab", "abc", false},
		{"abc", "ab", false},
		{"", "", true},
		{"K", "k", false}, // Kelvin sign: folds to k, but Windows does not upcase it to K
		{"\U0001F600", "\U0001F600", true},
		{"\U0001F600", "\U0001F601", false},
	} {
		if got := sameName(c.a, c.b); got != c.want {
			t.Errorf("sameName(%q, %q) = %v", c.a, c.b, got)
		}
	}
	h := open(t, sampleHive(6))
	if _, err := h.Key(strings.ToUpper(pathCN)); err != nil {
		t.Errorf("upper-case path: %v", err)
	}
}

// The lookups themselves use sameName: the Kelvin sign case-folds to k under
// strings.EqualFold, but is not upper-cased to K, so it must not match.
func TestLookupUsesWindowsNameMatching(t *testing.T) {
	root := &bn{name: "ROOT", kids: []*bn{{name: "K", vals: []bv{
		{"K", TypeSZ, sz("v"), 0},
	}}}}
	b := buildHive(6, 6, root)
	h := open(t, b)
	if _, err := h.Key("k"); err != nil {
		t.Fatalf("ascii case: %v", err)
	}
	if _, err := h.Key("K"); err == nil {
		t.Error("Key matched the Kelvin sign")
	}
	if err := h.SetString(memFile(append([]byte(nil), b...)), "K", "k", "x"); err != nil {
		t.Fatalf("value ascii case: %v", err)
	}
	if err := h.SetString(memFile(append([]byte(nil), b...)), "K", "K", "x"); !errors.Is(err, ErrValueNotFound) {
		t.Errorf("value matched the Kelvin sign: %v", err)
	}
}

// Cells start on 8-byte boundaries and are a multiple of 8 bytes long.
func TestCellAlignment(t *testing.T) {
	t.Run("size", func(t *testing.T) {
		b := sampleHive(6)
		h := open(t, b)
		_, fo, err := h.cell(h.rootOff)
		if err != nil {
			t.Fatal(err)
		}
		n := -int32(le32(b[fo-4:]))
		put32(b[fo-4:], uint32(-(n + 4)))
		if _, err := Open(memFile(b), int64(len(b))); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("cell of %d bytes: %v", n+4, err)
		}
	})
	t.Run("offset", func(t *testing.T) {
		// a well-formed list cell hidden 12 bytes into a data cell: reachable only
		// through an offset that is not a multiple of 8
		b := buildHive(6, 1, &bn{name: "ROOT", kids: []*bn{
			{name: "K", vals: []bv{{"A", TypeSZ, sz("a"), 200}}},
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
		// the first entry of the ri names an li of P's keys: copy its content
		_, lo, err := h.cell(le32(b[int(fo)+4:]))
		if err != nil {
			t.Fatal(err)
		}
		at := int(vs[0].cellOff) + 8 // size field of the hidden cell
		put32(b[at:], uint32(0xFFFFFFF0))
		copy(b[at+4:], b[lo:lo+12])
		put32(b[int(fo)+4:], bigOff+12)
		if _, err := p.Subkeys(); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("misaligned cell: %v", err)
		}
	})
}

// seedHives are hostile hives for the fuzzer: repeated lists, big data, and
// nested ri lists. They are built here so the corpus files can be regenerated
// (REGF_WRITE_CORPUS) and the seeds stay in step with the builder.
func seedHives(t testing.TB) map[string][]byte {
	seeds := map[string][]byte{}

	// one value record repeated three times
	b := buildHive(6, 6, &bn{name: "ROOT", kids: []*bn{{name: "K", vals: []bv{
		{"A", TypeSZ, sz(strings.Repeat("a", 3000)), 0},
		{"B", TypeSZ, sz("b"), 0},
		{"C", TypeSZ, sz("c"), 0},
	}}}})
	h := open(t, b)
	k, err := h.Key("K")
	if err != nil {
		t.Fatal(err)
	}
	_, fo, err := h.cell(k.valList)
	if err != nil {
		t.Fatal(err)
	}
	first := le32(b[fo:])
	put32(b[fo+4:], first)
	put32(b[fo+8:], first)
	seeds["repeated-values"] = b

	// one subkey record repeated three times
	b = buildHive(6, 6, &bn{name: "ROOT", kids: []*bn{{name: "P", kids: []*bn{
		{name: "A" + strings.Repeat("x", 3000)}, {name: "B"}, {name: "C"},
	}}}})
	h = open(t, b)
	p, err := h.Key("P")
	if err != nil {
		t.Fatal(err)
	}
	_, fo, err = h.cell(p.subList)
	if err != nil {
		t.Fatal(err)
	}
	first = le32(b[fo+4:])
	put32(b[fo+4+8:], first)
	put32(b[fo+4+16:], first)
	seeds["repeated-subkeys"] = b

	// an ri entry that names another ri, and one that names a data cell
	for _, name := range []string{"nested-ri", "ri-names-data-cell"} {
		b = buildHive(6, 1, &bn{name: "ROOT", kids: []*bn{
			{name: "K", vals: []bv{{"A", TypeSZ, sz("a"), 300}}},
			{name: "P", kids: []*bn{{name: "X"}, {name: "Y"}, {name: "Z"}}},
		}})
		h = open(t, b)
		k, err = h.Key("K")
		if err != nil {
			t.Fatal(err)
		}
		vs, err := k.vks()
		if err != nil || len(vs) != 1 {
			t.Fatalf("vks: %v", err)
		}
		bigOff := le32(b[vs[0].dataOff+8:])
		p, err = h.Key("P")
		if err != nil {
			t.Fatal(err)
		}
		_, fo, err = h.cell(p.subList)
		if err != nil {
			t.Fatal(err)
		}
		if name == "nested-ri" {
			copy(b[vs[0].cellOff:], "ri\x01\x00")
			put32(b[vs[0].cellOff+4:], le32(b[int(fo)+4:]))
		}
		put32(b[int(fo)+4:], bigOff)
		seeds[name] = b
	}

	// a value in big data
	seeds["big-data"] = buildHive(6, 6, bigTree(40000))
	return seeds
}

func TestSeedHivesOpen(t *testing.T) {
	for name, b := range seedHives(t) {
		if _, err := Open(memFile(b), int64(len(b))); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestWriteSeedCorpus(t *testing.T) {
	dir := os.Getenv("REGF_WRITE_CORPUS")
	if dir == "" {
		t.Skip("REGF_WRITE_CORPUS not set")
	}
	fz := filepath.Join(dir, "fuzz", "FuzzOpen")
	if err := os.MkdirAll(fz, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, b := range seedHives(t) {
		corpus := "go test fuzz v1\n[]byte(" + strconv.Quote(string(b)) + ")\n"
		if err := os.WriteFile(filepath.Join(fz, "seed-"+name), []byte(corpus), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

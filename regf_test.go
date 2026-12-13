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

func open(t testing.TB, b []byte) *Hive {
	t.Helper()
	h, err := Open(memFile(b), int64(len(b)))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return h
}

func mustString(t *testing.T, h *Hive, path, name string) string {
	t.Helper()
	k, err := h.Key(path)
	if err != nil {
		t.Fatalf("Key(%q): %v", path, err)
	}
	v, err := k.Value(name)
	if err != nil {
		t.Fatalf("Value(%q): %v", name, err)
	}
	s, err := v.String()
	if err != nil {
		t.Fatalf("String: %v", err)
	}
	return s
}

func TestRead(t *testing.T) {
	for _, minor := range []uint32{3, 4, 5, 6} {
		h := open(t, sampleHive(minor))
		if h.MinorVersion() != minor || h.Dirty() {
			t.Fatalf("minor %d dirty %v", h.MinorVersion(), h.Dirty())
		}
		if got := mustString(t, h, pathCN, "ComputerName"); got != "WIN-GOLDEN" {
			t.Errorf("minor %d: ComputerName = %q", minor, got)
		}
		// case-insensitive path and value, stray separators
		if got := mustString(t, h, `\controlset001\SERVICES\tcpip\parameters\`, "nv hostname"); got != "golden" {
			t.Errorf("NV Hostname = %q", got)
		}
		if got := mustString(t, h, pathTCP, ""); got != "default!" {
			t.Errorf("default value = %q", got)
		}
		if got := mustString(t, h, pathTCP, "Tiny"); got != "" {
			t.Errorf("Tiny = %q", got)
		}
		if got := mustString(t, h, pathTCP, "Expand"); got != "%SystemRoot%" {
			t.Errorf("Expand = %q", got)
		}
		many, err := h.Key("Many")
		if err != nil {
			t.Fatal(err)
		}
		subs, err := many.Subkeys()
		if err != nil || len(subs) != 20 {
			t.Fatalf("Many: %d subkeys, %v", len(subs), err)
		}
		if _, err := h.Key(`many\k19`); err != nil {
			t.Errorf("k19: %v", err)
		}
		u, err := h.Key("ünï中")
		if err != nil {
			t.Fatalf("unicode key: %v", err)
		}
		if u.Name() != "Ünï中" {
			t.Errorf("name %q", u.Name())
		}
		big, err := u.Value("big")
		if err != nil || len(big.Data) != 40000 || big.Data[9] != byte(63) {
			t.Fatalf("big value: %d bytes, %v", len(big.Data), err)
		}
		e, err := u.Value("Empty")
		if err != nil || len(e.Data) != 0 {
			t.Errorf("Empty: %v %v", e, err)
		}
		vals, err := u.Values()
		if err != nil || len(vals) != 2 {
			t.Errorf("Values: %v %v", vals, err)
		}
		root, err := h.Key("")
		if err != nil || root.Name() != "ROOT" {
			t.Errorf("root: %v %v", root, err)
		}
	}
}

func TestErrors(t *testing.T) {
	h := open(t, sampleHive(6))
	if err := noPanic(func() error { _, err := h.Key(`Nope`); return err }); !errors.Is(err, ErrKeyNotFound) {
		t.Errorf("Key: %v", err)
	}
	k, _ := h.Key(pathTCP)
	if _, err := k.Value("nope"); !errors.Is(err, ErrValueNotFound) {
		t.Errorf("Value: %v", err)
	}
	bin, _ := k.Value("Bin")
	if _, err := bin.String(); !errors.Is(err, ErrNotString) {
		t.Errorf("String of binary: %v", err)
	}
	if _, err := Open(memFile(nil), 0); !errors.Is(err, ErrCorrupt) {
		t.Errorf("empty: %v", err)
	}
}

func TestCurrentControlSet(t *testing.T) {
	h := open(t, sampleHive(6))
	if got, err := h.CurrentControlSet(); err != nil || got != "ControlSet001" {
		t.Fatalf("got %q, %v", got, err)
	}
	for name, mut := range map[string]func(*bn){
		"missing Select":     func(r *bn) { r.kids = r.kids[1:] },
		"missing Current":    func(r *bn) { r.kids[0].vals = r.kids[0].vals[1:] },
		"not a dword":        func(r *bn) { r.kids[0].vals[0] = bv{"Current", TypeSZ, sz("1"), 0} },
		"zero":               func(r *bn) { r.kids[0].vals[0].data = dword(0) },
		"set does not exist": func(r *bn) { r.kids[0].vals[0].data = dword(9) },
	} {
		tree := sampleTree()
		mut(tree)
		h := open(t, buildHive(6, 6, tree))
		if _, err := h.CurrentControlSet(); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	tree := sampleTree()
	tree.kids[0].vals[0].data = dword(2)
	h = open(t, buildHive(6, 6, tree))
	if got, err := h.CurrentControlSet(); err != nil || got != "ControlSet002" {
		t.Fatalf("got %q, %v", got, err)
	}
}

// edit applies SetString on a copy and returns the new bytes.
func edit(t *testing.T, orig []byte, path, name, s string) ([]byte, error) {
	t.Helper()
	b := append([]byte(nil), orig...)
	h := open(t, b)
	return b, h.SetString(memFile(b), path, name, s)
}

func TestSetString(t *testing.T) {
	orig := sampleHive(6)
	cases := []struct {
		name, path, val, set string
	}{
		{"shorter", pathCN, "ComputerName", "WIN-1"},
		{"same", pathCN, "ComputerName", "WIN-GOLDEN"},
		{"grow within cell padding", pathCN, "ComputerName", "WIN-GOLDEN12"},
		{"grow into slack", pathTCP, "NV Hostname", "a-much-longer-host"},
		{"inline to inline", pathTCP, "Tiny", ""},
		{"expand type kept", pathTCP, "Expand", "%windir%"},
		{"default value", pathTCP, "", "x"},
		{"unicode", pathCN, "ComputerName", "PC-é\U0001F600"},
	}
	for _, c := range cases {
		b, err := edit(t, orig, c.path, c.val, c.set)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		h := open(t, b)
		if h.Dirty() {
			t.Errorf("%s: dirty after edit", c.name)
		}
		if got := mustString(t, h, c.path, c.val); got != c.set {
			t.Errorf("%s: got %q want %q", c.name, got, c.set)
		}
		// everything else is untouched
		if got := mustString(t, h, pathTCP, "Hostname"); c.val != "Hostname" && got != "golden" {
			t.Errorf("%s: Hostname = %q", c.name, got)
		}
		if seq := le32(b[4:]); seq != 8 || le32(b[8:]) != 8 {
			t.Errorf("%s: sequences %d/%d, want 8/8", c.name, seq, le32(b[8:]))
		}
		if len(b) != len(orig) {
			t.Errorf("%s: file size changed", c.name)
		}
	}
}

func TestSetStringInlineEdit(t *testing.T) {
	tree := sampleTree()
	tree.kids[1].kids[1].kids[0].kids[0].vals = append(tree.kids[1].kids[1].kids[0].kids[0].vals,
		bv{"Flag", TypeSZ, sz("x"), 0}) // 4 bytes, inline
	orig := buildHive(6, 6, tree)
	b, err := edit(t, orig, pathTCP, "Flag", "y")
	if err != nil {
		t.Fatal(err)
	}
	if got := mustString(t, open(t, b), pathTCP, "Flag"); got != "y" {
		t.Errorf("got %q", got)
	}
	// 3 chars + NUL = 8 bytes: no room in an inline value
	b, err = edit(t, orig, pathTCP, "Flag", "abc")
	if !errors.Is(err, ErrNoRoom) || !bytes.Equal(b, orig) {
		t.Errorf("err %v, file changed %v", err, !bytes.Equal(b, orig))
	}
}

func TestSetStringNoRoom(t *testing.T) {
	orig := sampleHive(6)
	for _, c := range []struct{ path, val, set string }{
		{pathCN, "ComputerName", strings.Repeat("x", 100)},
		{pathTCP, "Tiny", "abcdefgh"}, // inline cannot grow into a cell
	} {
		b, err := edit(t, orig, c.path, c.val, c.set)
		if !errors.Is(err, ErrNoRoom) {
			t.Errorf("%s: err %v", c.val, err)
		}
		if !bytes.Equal(b, orig) {
			t.Errorf("%s: file modified on ErrNoRoom", c.val)
		}
	}
}

func TestSetStringRefusals(t *testing.T) {
	orig := sampleHive(6)
	if _, err := edit(t, orig, pathTCP, "Bin", "x"); !errors.Is(err, ErrNotString) {
		t.Errorf("binary: %v", err)
	}
	if _, err := edit(t, orig, pathCN, "ComputerName", "a\x00b"); err == nil {
		t.Errorf("NUL accepted")
	}
	if _, err := edit(t, orig, "Nope", "x", "y"); !errors.Is(err, ErrKeyNotFound) {
		t.Errorf("key: %v", err)
	}
	if _, err := edit(t, orig, pathCN, "x", "y"); !errors.Is(err, ErrValueNotFound) {
		t.Errorf("value: %v", err)
	}
	// big data is never rewritten
	tree := sampleTree()
	tree.kids[4].vals[0].typ = TypeSZ
	big := buildHive(6, 6, tree)
	if b, err := edit(t, big, "Ünï中", "Big", "x"); !errors.Is(err, ErrNoRoom) || !bytes.Equal(b, big) {
		t.Errorf("big data: %v", err)
	}
	// a hive with no room for 16345+ bytes in a minor 4+ plain cell
	tree = sampleTree()
	tree.kids[1].kids[0].kids[0].kids[0].vals[0].slack = 17000
	huge := buildHive(6, 6, tree)
	if b, err := edit(t, huge, pathCN, "ComputerName", strings.Repeat("x", 9000)); !errors.Is(err, ErrNoRoom) || !bytes.Equal(b, huge) {
		t.Errorf("huge: %v", err)
	}
}

func TestSetStringDirty(t *testing.T) {
	b := sampleHive(6)
	put32(b[8:], 6)
	put32(b[checksumOff:], checksum(b))
	h := open(t, b)
	if !h.Dirty() {
		t.Fatal("not reported dirty")
	}
	orig := append([]byte(nil), b...)
	if err := h.SetString(memFile(b), pathCN, "ComputerName", "x"); !errors.Is(err, ErrDirty) {
		t.Fatalf("err %v", err)
	}
	if !bytes.Equal(b, orig) {
		t.Error("dirty hive modified")
	}
	// reading still works
	if got := mustString(t, h, pathCN, "ComputerName"); got != "WIN-GOLDEN" {
		t.Errorf("read of dirty hive: %q", got)
	}
}

func TestSetStringStale(t *testing.T) {
	b := sampleHive(6)
	h := open(t, b)
	put32(b[4:], 9) // someone else started a write after Open
	if err := h.SetString(memFile(b), pathCN, "ComputerName", "x"); !errors.Is(err, ErrDirty) {
		t.Errorf("seq: %v", err)
	}
	put32(b[4:], 7)
	put32(b[checksumOff:], 5)
	if err := h.SetString(memFile(b), pathCN, "ComputerName", "x"); !errors.Is(err, ErrCorrupt) {
		t.Errorf("checksum: %v", err)
	}
	b[0] = 'x'
	if err := h.SetString(memFile(b), pathCN, "ComputerName", "x"); !errors.Is(err, ErrCorrupt) {
		t.Errorf("signature: %v", err)
	}
	b[0] = 'r'
	put32(b[checksumOff:], checksum(b))
	put32(b[24:], 5)
	put32(b[checksumOff:], checksum(b))
	if err := h.SetString(memFile(b), pathCN, "ComputerName", "x"); !errors.Is(err, ErrCorrupt) {
		t.Errorf("changed: %v", err)
	}
}

var errDiskOnFire = errors.New("disk on fire")

// failW fails the nth write.
type failW struct {
	m     memFile
	n, i  int
	short bool
}

func (f *failW) WriteAt(p []byte, off int64) (int, error) {
	f.i++
	if f.i == f.n {
		if f.short {
			return 0, nil
		}
		return 0, errDiskOnFire
	}
	return f.m.WriteAt(p, off)
}

func TestSetStringWriteFailures(t *testing.T) {
	orig := sampleHive(6)
	for n := 1; n <= 4; n++ {
		for _, short := range []bool{false, true} {
			b := append([]byte(nil), orig...)
			h := open(t, b)
			err := h.SetString(&failW{m: b, n: n, short: short}, pathCN, "ComputerName", "WIN-1")
			if short && (err == nil || !strings.Contains(err.Error(), "short write")) {
				t.Fatalf("write %d: %v is not a short write", n, err)
			}
			if !short && !errors.Is(err, errDiskOnFire) {
				t.Fatalf("write %d: %v is not the write error", n, err)
			}
			if n >= 2 {
				// the first write landed: the hive must read as dirty or intact, never torn clean
				h2, oerr := Open(memFile(b), int64(len(b)))
				if oerr != nil || !h2.Dirty() {
					t.Errorf("write %d failed: dirty=%v err=%v", n, h2 != nil && h2.Dirty(), oerr)
				}
			}
		}
	}
}

func TestChecksumRules(t *testing.T) {
	b := make([]byte, 512)
	if checksum(b) != 1 {
		t.Error("zero sum must map to 1")
	}
	for i := 0; i < 4; i++ {
		b[i] = 0xFF
	}
	if checksum(b) != 0xFFFFFFFE {
		t.Error("0xFFFFFFFF must map to 0xFFFFFFFE")
	}
}

func TestOpenRejects(t *testing.T) {
	good := sampleHive(6)
	fix := func(b []byte) { put32(b[checksumOff:], checksum(b)) }
	mut := map[string]func(b []byte) []byte{
		"signature":        func(b []byte) []byte { b[0] = 'x'; fix(b); return b },
		"checksum":         func(b []byte) []byte { b[5] ^= 1; return b },
		"major":            func(b []byte) []byte { put32(b[20:], 2); fix(b); return b },
		"minor low":        func(b []byte) []byte { put32(b[24:], 2); fix(b); return b },
		"minor high":       func(b []byte) []byte { put32(b[24:], 7); fix(b); return b },
		"log file":         func(b []byte) []byte { put32(b[28:], 1); fix(b); return b },
		"bins zero":        func(b []byte) []byte { put32(b[40:], 0); fix(b); return b },
		"bins unaligned":   func(b []byte) []byte { put32(b[40:], 4097); fix(b); return b },
		"bins beyond file": func(b []byte) []byte { put32(b[40:], le32(b[40:])+4096); fix(b); return b },
		"bins huge":        func(b []byte) []byte { put32(b[40:], 0x80000000); fix(b); return b },
		"root zero":        func(b []byte) []byte { put32(b[36:], 0); fix(b); return b },
		"root mid-bin":     func(b []byte) []byte { put32(b[36:], 0x3FFC); fix(b); return b },
		"root past bins":   func(b []byte) []byte { put32(b[36:], 0xFFFFF000); fix(b); return b },
		"hbin signature":   func(b []byte) []byte { b[4096] = 'x'; return b },
		"hbin offset":      func(b []byte) []byte { put32(b[4096+4:], 4096); return b },
		"hbin size zero":   func(b []byte) []byte { put32(b[4096+8:], 0); return b },
		"hbin size big":    func(b []byte) []byte { put32(b[4096+8:], 0x7FFFF000); return b },
		"truncated":        func(b []byte) []byte { return b[:len(b)-4096] },
		"short":            func(b []byte) []byte { return b[:100] },
		"root cell free":   func(b []byte) []byte { r := le32(b[36:]); put32(b[4096+r:], 0x40); return b },
		"root cell tiny":   func(b []byte) []byte { r := le32(b[36:]); put32(b[4096+r:], uint32(0xFFFFFFFC)); return b },
		"root cell huge":   func(b []byte) []byte { r := le32(b[36:]); put32(b[4096+r:], uint32(0xFFFF0000)); return b },
		"root not nk":      func(b []byte) []byte { r := le32(b[36:]); b[4096+r+4] = 'x'; return b },
		"root name long":   func(b []byte) []byte { r := le32(b[36:]); put16(b[4096+r+4+72:], 0x7000); return b },
	}
	for name, m := range mut {
		b := m(append([]byte(nil), good...))
		err := noPanic(func() error { _, err := Open(memFile(b), int64(len(b))); return err })
		if err == nil || strings.HasPrefix(err.Error(), "panic") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// corrupt the sample hive below the root and check that reads fail cleanly.
func TestCorruptStructures(t *testing.T) {
	good := sampleHive(6)
	h := open(t, good)
	// locate things through the reader itself
	cellOf := func(path string) *Key {
		k, err := h.Key(path)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	many := cellOf("Many")
	tcp := cellOf(pathTCP)
	big := cellOf("Ünï中")

	try := func(name string, mutate func(b []byte), use func(h *Hive) error) {
		b := append([]byte(nil), good...)
		mutate(b)
		h, err := Open(memFile(b), int64(len(b)))
		if err != nil {
			return // refused at Open: fine
		}
		if err := noPanic(func() error { return use(h) }); err == nil {
			t.Errorf("%s: no error", name)
		} else if !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: error %v is not ErrCorrupt", name, err)
		}
	}
	file := func(rel uint32) int { return 4096 + int(rel) }
	listOf := func(k *Key) int { return file(k.subList) + 4 }
	walkAll := func(h *Hive) error { return walk(h) }

	try("subkey count huge", func(b []byte) { put32(b[int(many.dataOff)+20:], 0x7FFFFFFF) }, walkAll)
	try("subkey count low", func(b []byte) { put32(b[int(many.dataOff)+20:], 3) }, walkAll)
	try("list signature", func(b []byte) { b[listOf(many)] = 'x' }, walkAll)
	try("ri nested", func(b []byte) {
		// first ri element points at the ri itself
		put32(b[listOf(many)+4:], many.subList)
	}, walkAll)
	try("ri overrun", func(b []byte) { put16(b[listOf(many)+2:], 0x7000) }, walkAll)
	try("leaf overrun", func(b []byte) {
		l := file(le32(b[listOf(many)+4:])) + 4
		put16(b[l+2:], 0x7000)
	}, walkAll)
	try("leaf points at free space", func(b []byte) {
		l := file(le32(b[listOf(many)+4:])) + 4
		put32(b[l+4:], 0x10)
	}, walkAll)
	try("child not nk", func(b []byte) {
		l := file(le32(b[listOf(many)+4:])) + 4
		v, _ := h.Key("Select") // point at a vk, not an nk
		put32(b[l+4:], le32(b[file(v.valList)+4:]))
	}, walkAll)
	k3 := cellOf(`Many\K03`)
	try("nk name overrun", func(b []byte) { put16(b[int(k3.dataOff)+72:], 0x7000) }, func(h *Hive) error {
		_, err := h.Key(`Many\K03`)
		return err
	})
	try("value list overrun", func(b []byte) { put32(b[int(tcp.dataOff)+36:], 0x7FFFFFF) }, walkAll)
	try("value not vk", func(b []byte) { b[file(le32(b[file(tcp.valList)+4:]))+4] = 'x' }, walkAll)
	vkOf := func(b []byte, k *Key, i int) int { return file(le32(b[file(k.valList)+4+4*i:])) + 4 }
	try("vk name overrun", func(b []byte) { put16(b[vkOf(b, tcp, 0)+2:], 0x7000) }, walkAll)
	try("vk inline size", func(b []byte) { put32(b[vkOf(b, tcp, 0)+4:], 9|1<<31) }, walkAll)
	try("vk size past cell", func(b []byte) { put32(b[vkOf(b, tcp, 0)+4:], 16000) }, walkAll)
	try("vk data offset", func(b []byte) { put32(b[vkOf(b, tcp, 0)+8:], 0x5) }, walkAll)
	try("db signature", func(b []byte) {
		d := file(le32(b[vkOf(b, big, 0)+8:])) + 4
		b[d] = 'x'
	}, walkAll)
	try("db too few segments", func(b []byte) {
		d := file(le32(b[vkOf(b, big, 0)+8:])) + 4
		put16(b[d+2:], 1)
	}, walkAll)
	try("db list overrun", func(b []byte) {
		d := file(le32(b[vkOf(b, big, 0)+8:])) + 4
		put16(b[d+2:], 0x7000)
	}, walkAll)
	try("db segment bad", func(b []byte) {
		d := file(le32(b[vkOf(b, big, 0)+8:])) + 4
		l := file(le32(b[d+4:])) + 4
		put32(b[l:], 0x20)
	}, walkAll)
	try("db size beyond hive", func(b []byte) { put32(b[vkOf(b, big, 0)+4:], 0x7FFFFFFF) }, walkAll)
	try("db segment short", func(b []byte) {
		d := file(le32(b[vkOf(b, big, 0)+8:])) + 4
		l := file(le32(b[d+4:])) + 4
		// point segment 0 at a small cell (the db cell itself)
		put32(b[l:], le32(b[vkOf(b, big, 0)+8:]))
	}, walkAll)
}

// walk visits the whole tree under budget, reading every value.
func walk(h *Hive) error {
	root, err := h.Root()
	if err != nil {
		return err
	}
	budget := 5000
	var rec func(k *Key, depth int) error
	rec = func(k *Key, depth int) error {
		if budget--; budget < 0 || depth > 64 {
			return nil
		}
		vs, err := k.Values()
		if err != nil {
			return err
		}
		for _, v := range vs {
			if _, err := v.String(); err != nil && !errors.Is(err, ErrNotString) {
				return err
			}
		}
		subs, err := k.Subkeys()
		if err != nil {
			return err
		}
		for _, s := range subs {
			if err := rec(s, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	return rec(root, 0)
}

func TestWalkSample(t *testing.T) {
	for _, minor := range []uint32{3, 4, 5, 6} {
		if err := walk(open(t, sampleHive(minor))); err != nil {
			t.Errorf("minor %d: %v", minor, err)
		}
	}
	// li leaves, with and without an ri
	for _, ri := range []int{0, 4} {
		h := open(t, buildHiveLeaf(5, "li", ri, sampleTree()))
		if err := walk(h); err != nil {
			t.Errorf("li ri=%d: %v", ri, err)
		}
		if _, err := h.Key(`Many\K19`); err != nil {
			t.Errorf("li ri=%d: %v", ri, err)
		}
	}
}

// A byte flipped anywhere in the first bin must never panic or hang.
func TestByteFlipsNeverPanic(t *testing.T) {
	good := sampleHive(6)
	for i := baseBlockSize; i < baseBlockSize+3000; i++ {
		b := append([]byte(nil), good...)
		b[i] ^= 0xFF
		var h *Hive
		err := noPanic(func() (err error) { h, err = Open(memFile(b), int64(len(b))); return })
		if err == nil {
			err = noPanic(func() error { return walk(h) })
		}
		if err != nil && strings.HasPrefix(err.Error(), "panic") {
			t.Fatalf("flip at %d: %v", i, err)
		}
	}
}

func TestWriteCorpus(t *testing.T) {
	dir := os.Getenv("REGF_WRITE_CORPUS")
	if dir == "" {
		t.Skip("REGF_WRITE_CORPUS not set")
	}
	for _, minor := range []uint32{3, 5} {
		b := sampleHive(minor)
		name := "sample-minor" + strconv.Itoa(int(minor))
		if err := os.WriteFile(filepath.Join(dir, name+".hiv"), b, 0o644); err != nil {
			t.Fatal(err)
		}
		corpus := "go test fuzz v1\n[]byte(" + strconv.Quote(string(b)) + ")\n"
		fz := filepath.Join(dir, "fuzz", "FuzzOpen")
		if err := os.MkdirAll(fz, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(fz, name), []byte(corpus), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func FuzzOpen(f *testing.F) {
	f.Add(sampleHive(6))
	f.Add(sampleHive(3))
	for _, b := range seedHives(f) {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		h, err := Open(memFile(b), int64(len(b)))
		if err != nil {
			return
		}
		_ = walk(h)
		_, _ = h.CurrentControlSet()
		// an edit must never panic, and must leave a hive that still opens
		w := append([]byte(nil), b...)
		for _, p := range [][2]string{{pathCN, "ComputerName"}, {pathTCP, "Hostname"}} {
			if err := h.SetString(memFile(w), p[0], p[1], "FUZZ"); err == nil {
				if _, err := Open(memFile(w), int64(len(w))); err != nil {
					t.Fatalf("edit left an unopenable hive: %v", err)
				}
			}
		}
	})
}

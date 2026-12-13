package regf

import (
	"encoding/binary"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf16"
)

// A tiny hive writer for tests: it lays out a tree as real hbin/cell
// structures, so the reader (and the hivex oracle) see a genuine hive.

type bv struct {
	name  string
	typ   uint32
	data  []byte
	slack int // extra bytes allocated after the data in its cell
}

type bn struct {
	name    string
	unicode bool // store the name as UTF-16 (no compressed-name flag)
	vals    []bv
	kids    []*bn
}

type hb struct {
	minor   uint32
	leaf    string // "lh", "lf" or "li"
	riSplit int    // > 0: more kids than this go through an ri of lists of that size
	data    []byte // hive bins area
	binAt   int
	binSize int
}

func align8(n int) int { return (n + 7) &^ 7 }

func (b *hb) startBin(min int) {
	size := 4096
	for size < min+hbinHdrSize {
		size += 4096
	}
	b.binAt = len(b.data)
	b.binSize = size
	hdr := make([]byte, hbinHdrSize)
	copy(hdr, "hbin")
	binary.LittleEndian.PutUint32(hdr[4:], uint32(b.binAt))
	binary.LittleEndian.PutUint32(hdr[8:], uint32(size))
	b.data = append(b.data, hdr...)
}

func (b *hb) closeBin() {
	if b.binSize == 0 {
		return
	}
	if rest := b.binAt + b.binSize - len(b.data); rest > 0 {
		c := make([]byte, rest)
		binary.LittleEndian.PutUint32(c, uint32(rest)) // positive: free
		b.data = append(b.data, c...)
	}
	b.binSize = 0
}

func (b *hb) alloc(payload []byte) uint32 {
	total := align8(len(payload) + 4)
	if b.binSize == 0 || b.binAt+b.binSize-len(b.data) < total {
		b.closeBin()
		b.startBin(total)
	}
	off := uint32(len(b.data))
	c := make([]byte, total)
	binary.LittleEndian.PutUint32(c, uint32(int32(-total)))
	copy(c[4:], payload)
	b.data = append(b.data, c...)
	return off
}

func put32(b []byte, v uint32) { binary.LittleEndian.PutUint32(b, v) }
func put16(b []byte, v uint16) { binary.LittleEndian.PutUint16(b, v) }

func u16bytes(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		put16(b[2*i:], c)
	}
	return b
}

// sz is REG_SZ data: UTF-16LE with its NUL.
func sz(s string) []byte { return u16bytes(s + "\x00") }

func dword(v uint32) []byte { b := make([]byte, 4); put32(b, v); return b }

func lhHash(name string) uint32 {
	var h uint32
	for _, c := range utf16.Encode([]rune(strings.ToUpper(name))) {
		h = 37*h + uint32(c)
	}
	return h
}

func (b *hb) addValue(v bv) uint32 {
	vkp := make([]byte, 20+len(v.name))
	copy(vkp, "vk")
	put16(vkp[2:], uint16(len(v.name)))
	put32(vkp[12:], v.typ)
	put16(vkp[16:], 1) // ascii name
	copy(vkp[20:], v.name)
	n := len(v.data)
	switch {
	case n == 0:
		put32(vkp[8:], 0xFFFFFFFF)
	case n <= 4 && v.slack == 0:
		put32(vkp[4:], uint32(n)|1<<31)
		copy(vkp[8:12], v.data)
	case n > bigDataSeg && b.minor >= 4:
		put32(vkp[4:], uint32(n))
		var segs []byte
		cnt := 0
		for o := 0; o < n; o += bigDataSeg {
			e := o + bigDataSeg
			if e > n {
				e = n
			}
			segs = binary.LittleEndian.AppendUint32(segs, b.alloc(v.data[o:e]))
			cnt++
		}
		list := b.alloc(segs)
		db := make([]byte, 8)
		copy(db, "db")
		put16(db[2:], uint16(cnt))
		put32(db[4:], list)
		put32(vkp[8:], b.alloc(db))
	default:
		put32(vkp[4:], uint32(n))
		put32(vkp[8:], b.alloc(append(append([]byte(nil), v.data...), make([]byte, v.slack)...)))
	}
	return b.alloc(vkp)
}

func (b *hb) build(n *bn, parent uint32, root bool) uint32 {
	var name []byte
	flags := uint16(0x20)
	if n.unicode {
		name, flags = u16bytes(n.name), 0
	} else {
		name = []byte(n.name)
	}
	if root {
		flags |= 4
	}
	nk := make([]byte, 76+len(name))
	copy(nk, "nk")
	put16(nk[2:], flags)
	put32(nk[16:], parent)
	for _, o := range []int{28, 32, 40, 44, 48} {
		put32(nk[o:], 0xFFFFFFFF)
	}
	put16(nk[72:], uint16(len(name)))
	copy(nk[76:], name)
	off := b.alloc(nk)

	var vlist []byte
	var maxData uint32
	for _, v := range n.vals {
		vlist = binary.LittleEndian.AppendUint32(vlist, b.addValue(v))
		if uint32(len(v.data)) > maxData {
			maxData = uint32(len(v.data))
		}
	}
	type kid struct {
		off  uint32
		name string
	}
	var kids []kid
	for _, k := range n.kids {
		kids = append(kids, kid{b.build(k, off, false), k.name})
	}
	sort.Slice(kids, func(i, j int) bool { return strings.ToUpper(kids[i].name) < strings.ToUpper(kids[j].name) })
	leaf := func(ks []kid) uint32 {
		var p []byte
		p = append(p, b.leaf...)
		p = binary.LittleEndian.AppendUint16(p, uint16(len(ks)))
		for _, k := range ks {
			p = binary.LittleEndian.AppendUint32(p, k.off)
			switch b.leaf {
			case "lh":
				p = binary.LittleEndian.AppendUint32(p, lhHash(k.name))
			case "lf":
				h := make([]byte, 4)
				copy(h, k.name)
				p = append(p, h...)
			}
		}
		return b.alloc(p)
	}
	subList := uint32(0xFFFFFFFF)
	if len(kids) > 0 {
		if b.riSplit > 0 && len(kids) > b.riSplit {
			ri := []byte("ri\x00\x00")
			cnt := 0
			for i := 0; i < len(kids); i += b.riSplit {
				e := i + b.riSplit
				if e > len(kids) {
					e = len(kids)
				}
				ri = binary.LittleEndian.AppendUint32(ri, leaf(kids[i:e]))
				cnt++
			}
			put16(ri[2:], uint16(cnt))
			subList = b.alloc(ri)
		} else {
			subList = leaf(kids)
		}
	}
	vl := uint32(0xFFFFFFFF)
	if len(vlist) > 0 {
		vl = b.alloc(vlist)
	}
	// patch the nk (data starts 4 bytes after the cell start)
	p := b.data[off+4:]
	put32(p[20:], uint32(len(kids)))
	put32(p[28:], subList)
	put32(p[36:], uint32(len(n.vals)))
	put32(p[40:], vl)
	put32(p[64:], maxData)
	return off
}

// buildHive lays out the tree and returns a complete hive file.
func buildHive(minor uint32, riSplit int, root *bn) []byte {
	leaf := "lh"
	if minor <= 4 {
		leaf = "lf"
	}
	return buildHiveLeaf(minor, leaf, riSplit, root)
}

func buildHiveLeaf(minor uint32, leaf string, riSplit int, root *bn) []byte {
	b := &hb{minor: minor, leaf: leaf, riSplit: riSplit}
	rootOff := b.build(root, 0xFFFFFFFF, true)
	b.closeBin()
	hdr := make([]byte, baseBlockSize)
	copy(hdr, "regf")
	put32(hdr[4:], 7)
	put32(hdr[8:], 7)
	put32(hdr[20:], 1)
	put32(hdr[24:], minor)
	put32(hdr[32:], 1)
	put32(hdr[36:], rootOff)
	put32(hdr[40:], uint32(len(b.data)))
	put32(hdr[44:], 1)
	copy(hdr[48:], u16bytes("test"))
	put32(hdr[checksumOff:], checksum(hdr))
	return append(hdr, b.data...)
}

const (
	pathCN  = `ControlSet001\Control\ComputerName\ComputerName`
	pathTCP = `ControlSet001\Services\Tcpip\Parameters`
)

// sampleTree is a miniature SYSTEM hive.
func sampleTree() *bn {
	many := &bn{name: "Many"}
	for i := 0; i < 20; i++ {
		many.kids = append(many.kids, &bn{name: fmt.Sprintf("K%02d", i)})
	}
	big := make([]byte, 40000)
	for i := range big {
		big[i] = byte(i * 7)
	}
	return &bn{name: "ROOT", kids: []*bn{
		{name: "Select", vals: []bv{{"Current", TypeDWord, dword(1), 0}, {"Default", TypeDWord, dword(1), 0}}},
		{name: "ControlSet001", kids: []*bn{
			{name: "Control", kids: []*bn{{name: "ComputerName", kids: []*bn{{name: "ComputerName", vals: []bv{
				{"ComputerName", TypeSZ, sz("WIN-GOLDEN"), 0},
			}}}}}},
			{name: "Services", kids: []*bn{{name: "Tcpip", kids: []*bn{{name: "Parameters", vals: []bv{
				{"Hostname", TypeSZ, sz("golden"), 0},
				{"NV Hostname", TypeSZ, sz("golden"), 24},
				{"Tiny", TypeSZ, sz(""), 0},
				{"Expand", TypeExpandSZ, sz("%SystemRoot%"), 0},
				{"", TypeSZ, sz("default!"), 0},
				{"Bin", TypeBinary, []byte{1, 2, 3}, 0},
			}}}}}},
		}},
		{name: "ControlSet002"},
		many,
		{name: "Ünï中", unicode: true, vals: []bv{{"Big", TypeBinary, big, 0}, {"Empty", TypeNone, nil, 0}}},
	}}
}

func sampleHive(minor uint32) []byte { return buildHive(minor, 6, sampleTree()) }

// memFile is an in-memory file.
type memFile []byte

func (m memFile) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off > int64(len(m)) {
		return 0, fmt.Errorf("read offset %d out of range", off)
	}
	n := copy(p, m[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (m memFile) WriteAt(p []byte, off int64) (int, error) {
	if off < 0 || off+int64(len(p)) > int64(len(m)) {
		return 0, fmt.Errorf("write [%d,+%d) out of range", off, len(p))
	}
	return copy(m[off:], p), nil
}

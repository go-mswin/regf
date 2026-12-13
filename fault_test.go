package regf

import (
	"errors"
	"fmt"
	"testing"
)

var errInjected = errors.New("injected read failure")

// failR fails its at-th ReadAt and every one after it.
type failR struct {
	m       memFile
	at      int
	n       int
	tripped bool
}

func (f *failR) ReadAt(p []byte, off int64) (int, error) {
	f.n++
	if f.n >= f.at {
		f.tripped = true
		return 0, errInjected
	}
	return f.m.ReadAt(p, off)
}

// noPanic turns a panic into an error, so that a guard whose removal crashes
// is caught by an assertion that names it, not by luck.
func noPanic(f func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return f()
}

// Every read of the hive can fail; every operation must then return an error,
// never a value built from bytes that were not read.
func TestReadFailures(t *testing.T) {
	good := sampleHive(6)
	ops := map[string]func(h *Hive) error{
		"walk": walk,
		"key": func(h *Hive) error {
			_, err := h.Key(pathCN)
			return err
		},
		"deep key": func(h *Hive) error {
			_, err := h.Key(`Many\K19`)
			return err
		},
		"value": func(h *Hive) error {
			k, err := h.Key(pathTCP)
			if err != nil {
				return err
			}
			v, err := k.Value("NV Hostname")
			if err != nil {
				return err
			}
			_, err = v.String()
			return err
		},
		"big value": func(h *Hive) error {
			k, err := h.Key("Ünï中")
			if err != nil {
				return err
			}
			_, err = k.Value("Big")
			return err
		},
		"current": func(h *Hive) error {
			_, err := h.CurrentControlSet()
			return err
		},
		"edit": func(h *Hive) error {
			return h.SetString(memFile(append([]byte(nil), good...)), pathTCP, "Hostname", "x")
		},
	}
	for name, op := range ops {
		for at := 1; ; at++ {
			r := &failR{m: memFile(good), at: at}
			err := noPanic(func() error {
				h, err := Open(r, int64(len(good)))
				if err != nil {
					return err
				}
				return op(h)
			})
			if !r.tripped {
				if err != nil {
					t.Errorf("%s: unfaulted run failed: %v", name, err)
				}
				break
			}
			if !errors.Is(err, errInjected) {
				t.Errorf("%s: read #%d failed and the operation returned %v, not the read error", name, at, err)
			}
		}
	}
}

// Edits go through a hive that was opened, then re-read the base block: a
// failure of that read must refuse the edit.
func TestSetStringReadFailure(t *testing.T) {
	good := sampleHive(6)
	h := open(t, good)
	h.r = &failR{m: memFile(good), at: 1}
	w := memFile(append([]byte(nil), good...))
	if err := h.SetString(w, pathCN, "ComputerName", "x"); !errors.Is(err, errInjected) {
		t.Fatalf("edit without reading the base block: %v", err)
	}
	if string(w) != string(good) {
		t.Fatal("a refused edit wrote")
	}
}

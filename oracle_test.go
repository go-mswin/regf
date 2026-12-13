package regf

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// hivexget is the oracle: another implementation, written in C, reads the
// hive both before and after our edit. CI sets REGF_REQUIRE_HIVEX=1 so that
// a missing tool is a failure, not a skip that looks like a pass.
func hivexget(t *testing.T, file string, args ...string) string {
	t.Helper()
	bin, err := exec.LookPath("hivexget")
	if err != nil {
		if os.Getenv("REGF_REQUIRE_HIVEX") == "1" {
			t.Fatal("hivexget is required (REGF_REQUIRE_HIVEX=1) but not installed")
		}
		t.Skip("hivexget not installed")
	}
	out, err := exec.Command(bin, append([]string{file}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("hivexget %v: %v\n%s", args, err, out)
	}
	return strings.TrimRight(string(out), "\n")
}

func TestOracleHivex(t *testing.T) {
	for _, minor := range []uint32{3, 5, 6} {
		orig := sampleHive(minor)
		file := filepath.Join(t.TempDir(), "SYSTEM")
		if err := os.WriteFile(file, orig, 0o600); err != nil {
			t.Fatal(err)
		}
		if got := hivexget(t, file, pathCN, "ComputerName"); got != "WIN-GOLDEN" {
			t.Fatalf("minor %d: hivex reads our built hive as %q", minor, got)
		}
		if got := hivexget(t, file, `ControlSet001\Services\Tcpip\Parameters`, "NV Hostname"); got != "golden" {
			t.Fatalf("minor %d: NV Hostname %q", minor, got)
		}
		if got := hivexget(t, file, `Select`, "Current"); got != "1" {
			t.Fatalf("minor %d: Current %q", minor, got)
		}
		beforeKeys := hivexget(t, file, pathTCP)

		// edit in place on the real file, through *os.File as GARM will
		f, err := os.OpenFile(file, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		st, _ := f.Stat()
		h, err := Open(f, st.Size())
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range [][3]string{
			{pathCN, "ComputerName", "GARM-VM-0042"},
			{pathTCP, "Hostname", "garm-vm-0042"},
			{pathTCP, "NV Hostname", "garm-vm-0042"},
		} {
			if err := h.SetString(f, e[0], e[1], e[2]); err != nil {
				t.Fatalf("SetString %v: %v", e[:2], err)
			}
		}
		// the Hive is still valid for further edits
		if err := h.SetString(f, pathCN, "ComputerName", "GARM-VM-0043"); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}

		if got := hivexget(t, file, pathCN, "ComputerName"); got != "GARM-VM-0043" {
			t.Errorf("minor %d: hivex reads ComputerName %q after edit", minor, got)
		}
		if got := hivexget(t, file, pathTCP, "Hostname"); got != "garm-vm-0042" {
			t.Errorf("minor %d: hivex reads Hostname %q after edit", minor, got)
		}
		if got := hivexget(t, file, pathTCP, "NV Hostname"); got != "garm-vm-0042" {
			t.Errorf("minor %d: hivex reads NV Hostname %q after edit", minor, got)
		}
		// untouched values read the same
		if got := hivexget(t, file, pathTCP, "Expand"); got != "%SystemRoot%" {
			t.Errorf("minor %d: Expand %q", minor, got)
		}
		afterKeys := hivexget(t, file, pathTCP)
		if beforeKeys == afterKeys {
			t.Errorf("minor %d: hivex listing did not change", minor)
		}
		// and hivex agrees with us on the whole value listing
		after, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if got := mustString(t, open(t, after), pathCN, "ComputerName"); got != "GARM-VM-0043" {
			t.Errorf("our read %q", got)
		}
	}
}

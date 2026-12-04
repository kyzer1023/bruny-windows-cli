package sync

import (
	"strings"
	"testing"
)

func TestSyncOutputEscapesTerminalControls(t *testing.T) {
	const controls = "\u202e\x1b[31m\u2028"
	const escaped = `\u202e\x1b[31m\u2028`
	t.Run("plan entry", func(t *testing.T) {
		var out strings.Builder
		writePlanEntry(&out, "copy", Entry{Rel: "file " + controls, Kind: KindFile})
		if want := "copy   file " + escaped + "\n"; out.String() != want {
			t.Errorf("plan = %q, want %q", out.String(), want)
		}
	})
	for _, mode := range []string{"dry run", "completed", "up to date"} {
		t.Run(mode, func(t *testing.T) {
			var out strings.Builder
			var p plan
			if mode != "up to date" {
				p.copy = []Entry{{Kind: KindFile, Size: 4}}
			}
			p.report(Options{Out: &out, DryRun: mode == "dry run"}, "box:~/my folder "+controls, true, false, 0, 0)
			if want := "box:~/my folder " + escaped; !strings.Contains(out.String(), want) || strings.ContainsAny(out.String(), "\u202e\x1b\u2028") {
				t.Errorf("summary = %q, want escaped target %q", out.String(), want)
			}
		})
	}
}

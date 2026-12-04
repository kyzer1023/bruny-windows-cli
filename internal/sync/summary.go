package sync

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/termtext"
)

func localSummaryPath(path string) string {
	clean := filepath.Clean(path)
	rel := filepath.ToSlash(clean)
	if clean != "." && rel != ".." && !strings.HasPrefix(rel, "../") && filepath.VolumeName(clean) == "" && !strings.HasPrefix(rel, "/") {
		return "./" + rel
	}
	return rel
}

func writePlanEntry(out io.Writer, action string, e Entry) {
	name := e.Rel
	if e.Kind == KindDir {
		name += "/"
	}
	writePlanPath(out, action, name)
}

func writePlanPath(out io.Writer, action, path string) {
	fmt.Fprintf(out, "%-6s %s\n", action, termtext.Escape(path))
}

func (p plan) report(opts Options, target string, pushing, create bool, elapsed time.Duration, skippedLinks int) {
	target = termtext.Escape(target)
	deleted := len(p.before) + len(p.after)
	if !opts.DryRun && !create && len(p.copy) == 0 && deleted == 0 {
		fmt.Fprintf(opts.Out, "%s is up to date; %s already matched.\n", target, counted(p.matched, "path"))
		return
	}

	count := 0
	for _, entry := range p.copy {
		if entry.Kind == KindFile || entry.Kind == KindLink {
			count++
		}
	}
	files, size := counted(count-skippedLinks, "file"), decimalSize(fileBytes(p.copy))
	if opts.DryRun {
		match := "match"
		if p.matched == 1 {
			match = "matches"
		}
		fmt.Fprintf(opts.Out, "Would copy %s (%s) to %s and delete %s; %s already %s.\n",
			files, size, target, counted(deleted, "path"), counted(p.matched, "path"), match)
		return
	}

	verb := "Pulled"
	if pushing {
		verb = "Pushed"
	}
	fmt.Fprintf(opts.Out, "%s %s (%s) to %s in %s", verb, files, size, target, elapsed.Round(100*time.Millisecond))
	if deleted > 0 {
		fmt.Fprintf(opts.Out, "; deleted %s", counted(deleted, "path"))
	}
	if p.matched > 0 {
		fmt.Fprintf(opts.Out, "; %s already matched", counted(p.matched, "path"))
	}
	fmt.Fprintln(opts.Out, ".")
}

func counted(n int, unit string) string {
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", n, unit)
}

func decimalSize(n int64) string {
	if n < 1000 {
		return fmt.Sprintf("%d B", n)
	}
	size := float64(n) / 1000
	for _, unit := range []string{"KB", "MB", "GB", "TB", "PB"} {
		if size < 1000 {
			return fmt.Sprintf("%.1f %s", size, unit)
		}
		size /= 1000
	}
	return fmt.Sprintf("%.1f EB", size)
}

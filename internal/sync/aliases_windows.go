package sync

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

type pullDiskName struct {
	long, short string
	directory   bool
}

type pullDiskDirectory struct {
	sensitive bool
	names     []pullDiskName
	release   func()
}

type pullAliases struct {
	existing    map[string]pullDiskName // matching on-disk entries by incoming path
	sensitive   map[string]bool         // case policy by incoming parent path
	mayGenerate func() bool
}

func readPullAliases(base, existingBase string, listing *Listing, m *matcher) (pullAliases, error) {
	readDir := readPullDiskNames
	if base != existingBase {
		// The destination will be created below the pinned existing folder.
		// Its future children have no on-disk names to enumerate.
		readDir = func(string) (pullDiskDirectory, error) {
			sensitive, _, err := volumePolicy(existingBase)
			return pullDiskDirectory{sensitive: sensitive}, err
		}
	}
	return scanPullAliases(base, listing, m, readDir, func() bool {
		return mayCreateShortNames(existingBase)
	})
}

func scanPullAliases(base string, listing *Listing, m *matcher, readDir func(string) (pullDiskDirectory, error), mayGenerate func() bool) (pullAliases, error) {
	aliases := pullAliases{
		existing:    make(map[string]pullDiskName),
		sensitive:   make(map[string]bool),
		mayGenerate: mayGenerate,
	}
	incoming := make(map[string][]string)
	add := func(rel string) {
		// Invalid names are reported by validatePullNames.
		if !m.excluded(rel) && validRel(rel, true) == nil {
			parent := path.Dir(rel)
			incoming[parent] = append(incoming[parent], rel)
		}
	}
	for _, e := range listing.Entries {
		add(e.Rel)
	}
	for rel := range listing.Parts {
		add(rel)
	}

	var walk func(remoteDir, localDir string, exists, sensitive bool) error
	walk = func(remoteDir, localDir string, exists, sensitive bool) error {
		children := incoming[remoteDir]
		if len(children) == 0 {
			return nil
		}
		disk := pullDiskDirectory{sensitive: sensitive}
		if exists {
			var err error
			disk, err = readDir(localPath(base, localDir))
			if err != nil {
				return err
			}
			if disk.release != nil {
				defer disk.release()
			}
		}
		key := foldKey
		if disk.sensitive {
			key = func(name string) string { return name }
		}
		aliases.sensitive[remoteDir] = disk.sensitive
		longNames := make(map[string]pullDiskName, len(disk.names))
		shortNames := make(map[string]pullDiskName)
		for _, name := range disk.names {
			long := key(name.long)
			longNames[long] = name
			if name.short != "" && key(name.short) != long {
				shortNames[key(name.short)] = name
			}
		}
		for _, child := range children {
			k := key(path.Base(child))
			if name, ok := shortNames[k]; ok {
				return fmt.Errorf("cannot pull %q: %q is the Windows short name of %q; use --exclude to omit the incoming path",
					child, name.short, path.Join(localDir, name.long))
			}
			if name, ok := longNames[k]; ok {
				aliases.existing[child] = name
			}
		}
		for _, child := range children {
			if len(incoming[child]) == 0 {
				continue
			}
			component := path.Base(child)
			name, found := aliases.existing[child]
			if found {
				component = name.long
			}
			subdir := path.Join(localDir, component)
			if !m.excluded(subdir) {
				if err := walk(child, subdir, name.directory, disk.sensitive); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return aliases, walk(".", "", true, false)
}

func (a pullAliases) checkPlan(p plan) error {
	byParent := make(map[string][]*Entry)
	for i := range p.copy {
		e := &p.copy[i]
		// Existing ordinary directories in copy or restore only get metadata repairs.
		if e.Kind == KindDir && a.existing[e.Rel].directory {
			continue
		}
		parent := path.Dir(e.Rel)
		byParent[parent] = append(byParent[parent], e)
	}
	for parent, entries := range byParent {
		if err := checkGeneratedPullAliases(entries, a.existing, a.sensitive[parent]); err != nil {
			if a.mayGenerate() {
				return err
			}
			return nil
		}
	}
	return nil
}

func readPullDiskNames(dir string) (disk pullDiskDirectory, err error) {
	p, err := localMetadataPath(dir)
	if err != nil {
		return disk, err
	}
	// FindFirstFile uses a full path. Keep each inspected directory open
	// while inspecting its descendants so it cannot be swapped underneath us.
	h, err := windows.CreateFile(p, windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if errors.Is(err, os.ErrNotExist) {
		return disk, nil
	}
	if err != nil {
		return disk, &os.PathError{Op: "open folder to check Windows short names", Path: dir, Err: err}
	}
	defer func() {
		if disk.release == nil {
			_ = windows.CloseHandle(h)
		}
	}()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return disk, &os.PathError{Op: "inspect folder to check Windows short names", Path: dir, Err: err}
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != windows.FILE_ATTRIBUTE_DIRECTORY {
		return disk, fmt.Errorf("cannot check Windows short names in %q: it is not an ordinary folder", dir)
	}
	disk.sensitive, _, err = volumePolicy(dir)
	if err != nil {
		return disk, err
	}
	pattern, err := localMetadataPath(filepath.Join(dir, "*"))
	if err != nil {
		return disk, err
	}
	var data windows.Win32finddata
	handle, err := windows.FindFirstFile(pattern, &data)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return disk, nil
	}
	if err != nil {
		return disk, &os.PathError{Op: "list Windows short names", Path: dir, Err: err}
	}
	defer windows.FindClose(handle)

	for {
		long := windows.UTF16ToString(data.FileName[:])
		if long != "." && long != ".." {
			disk.names = append(disk.names, pullDiskName{
				long:      long,
				short:     windows.UTF16ToString(data.AlternateFileName[:]),
				directory: data.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) == windows.FILE_ATTRIBUTE_DIRECTORY,
			})
		}
		err := windows.FindNextFile(handle, &data)
		if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			disk.release = func() { _ = windows.CloseHandle(h) }
			return disk, nil
		}
		if err != nil {
			return disk, &os.PathError{Op: "list Windows short names", Path: dir, Err: err}
		}
	}
}

func checkGeneratedPullAliases(children []*Entry, existing map[string]pullDiskName, sensitive bool) error {
	// Windows assigns numbered short names based on what is present at
	// creation time. Stage files end in .bruny-part and may coexist with
	// other incoming entries until the archive has been published.
	generators := make(map[string][]string)
	var unknownExt []string
	var staged string
	for _, child := range children {
		name := path.Base(child.Rel)
		if !dosNameShape(name) || len(name) != utf8.RuneCountInString(name) {
			if ext, ok := generatedShortExtension(name); ok {
				generators[ext] = append(generators[ext], child.Rel)
			} else {
				unknownExt = append(unknownExt, child.Rel)
			}
		}
		if child.Kind == KindFile || child.Kind == KindLink {
			staged = child.Rel
		}
	}
	for _, child := range children {
		name := path.Base(child.Rel)
		stem, ext, _ := strings.Cut(name, ".")
		i := strings.LastIndexByte(stem, '~')
		if !dosNameShape(name) || i < 0 || i == len(stem)-1 ||
			strings.Trim(stem[i+1:], "0123456789") != "" {
			continue
		}
		if sensitive && len(name) == utf8.RuneCountInString(name) && strings.ToUpper(name) != name {
			continue
		}
		// NTFS will not allocate a short alias over a literal name. Its
		// name is at risk only if the planner must remove it before copying.
		if disk, ok := existing[child.Rel]; ok && disk.directory == (child.Kind == KindDir) {
			continue
		}
		for _, candidates := range [][]string{generators[strings.ToUpper(ext)], unknownExt} {
			for _, generator := range candidates {
				if generator != child.Rel {
					return fmt.Errorf("cannot pull %q with %q: Windows may assign a conflicting short name; use --exclude to omit a path", child.Rel, generator)
				}
			}
		}
		if staged != "" && strings.EqualFold(ext, "bru") {
			return fmt.Errorf("cannot pull %q: a staging file for %q may receive a conflicting Windows short name; use --exclude to omit a path", child.Rel, staged)
		}
	}
	return nil
}

func generatedShortExtension(name string) (string, bool) {
	// Short names ignore leading periods. Extended characters can map
	// differently depending on the active OEM code page.
	name = strings.TrimLeft(name, ".")
	i := strings.LastIndexByte(name, '.')
	if i < 0 {
		return "", true
	}
	var ext strings.Builder
	for _, c := range name[i+1:] {
		switch {
		case c > 127:
			return "", false
		case c == ' ':
			continue
		case strings.ContainsRune("+,;=[]", c):
			c = '_'
		}
		ext.WriteRune(c)
		if ext.Len() == 3 {
			break
		}
	}
	return strings.ToUpper(ext.String()), true
}

func mayCreateShortNames(base string) bool {
	// On local NTFS, honor a confirmed volume setting when Windows is
	// configured to use it. A missing or unsupported query is inconclusive.
	root := filepath.VolumeName(base) + string(filepath.Separator)
	root = strings.TrimPrefix(root, `\\?\`)
	p, err := windows.UTF16PtrFromString(root)
	if err != nil || windows.GetDriveType(p) != windows.DRIVE_FIXED {
		return true
	}
	h, err := openLocalMetadata(base)
	if err != nil {
		return true
	}
	defer windows.CloseHandle(h)
	var fsName [windows.MAX_PATH + 1]uint16
	if err := windows.GetVolumeInformationByHandle(h, nil, 0, nil, nil, nil, &fsName[0], uint32(len(fsName))); err != nil ||
		!strings.EqualFold(windows.UTF16ToString(fsName[:]), "NTFS") {
		return true
	}
	config, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\FileSystem`, registry.QUERY_VALUE)
	if err != nil {
		return true
	}
	defer config.Close()
	policy, _, err := config.GetIntegerValue("NtfsDisable8dot3NameCreation")
	if err != nil {
		return true
	}
	switch policy {
	case 1: // Disabled on all volumes.
		return false
	case 2: // Per-volume setting.
		const queryPersistentVolumeState = 0x0009023C
		const shortNameCreationDisabled = 1
		input := [4]uint32{0, shortNameCreationDisabled, 1, 0} // VolumeFlags, FlagMask, Version, Reserved
		var output [4]uint32
		var returned uint32
		size := uint32(unsafe.Sizeof(output))
		err := windows.DeviceIoControl(h, queryPersistentVolumeState, (*byte)(unsafe.Pointer(&input[0])), size,
			(*byte)(unsafe.Pointer(&output[0])), size, &returned, nil)
		return err != nil || returned != size || output[0]&shortNameCreationDisabled == 0
	default:
		return true
	}
}

func dosNameShape(name string) bool {
	stem, ext, _ := strings.Cut(name, ".")
	return stem != "" && utf8.RuneCountInString(stem) <= 8 && utf8.RuneCountInString(ext) <= 3 &&
		!strings.ContainsAny(name, " +,;=[]") && !strings.ContainsRune(ext, '.')
}

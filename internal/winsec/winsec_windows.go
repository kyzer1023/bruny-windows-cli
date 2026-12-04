//go:build windows

package winsec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// fileAllAccess is FILE_ALL_ACCESS (STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x1FF).
const fileAllAccess = 0x001F01FF

// privateSIDs returns the current user's SID followed by SYSTEM and
// Administrators.
func privateSIDs() (user *windows.SID, others []*windows.SID, err error) {
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return nil, nil, fmt.Errorf("reading the current user: %w", err)
	}
	user, err = tu.User.Sid.Copy()
	if err != nil {
		return nil, nil, err
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, nil, err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, nil, err
	}
	return user, []*windows.SID{system, admins}, nil
}

func privateACL(dir bool) (*windows.SID, *windows.ACL, error) {
	user, others, err := privateSIDs()
	if err != nil {
		return nil, nil, err
	}
	inherit := uint32(windows.NO_INHERITANCE)
	if dir {
		inherit = windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT
	}
	entry := func(sid *windows.SID, typ windows.TRUSTEE_TYPE) windows.EXPLICIT_ACCESS {
		return windows.EXPLICIT_ACCESS{
			AccessPermissions: fileAllAccess,
			AccessMode:        windows.SET_ACCESS,
			Inheritance:       inherit,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  typ,
				TrusteeValue: windows.TrusteeValueFromSID(sid),
			},
		}
	}
	entries := []windows.EXPLICIT_ACCESS{entry(user, windows.TRUSTEE_IS_USER)}
	for _, s := range others {
		entries = append(entries, entry(s, windows.TRUSTEE_IS_WELL_KNOWN_GROUP))
	}
	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("building the access list: %w", err)
	}
	return user, acl, nil
}

func privateSA(dir bool) (*windows.SecurityAttributes, error) {
	owner, acl, err := privateACL(dir)
	if err != nil {
		return nil, err
	}
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return nil, err
	}
	if err := sd.SetOwner(owner, false); err != nil {
		return nil, err
	}
	if err := sd.SetDACL(acl, true, false); err != nil {
		return nil, err
	}
	if err := sd.SetControl(windows.SE_DACL_PROTECTED, windows.SE_DACL_PROTECTED); err != nil {
		return nil, err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	return sa, nil
}

// Restrict applies the private owner and protected DACL to an existing file
// or directory (SetNamedSecurityInfoW with PROTECTED_DACL_SECURITY_INFORMATION).
func Restrict(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	owner, acl, err := privateACL(fi.IsDir())
	if err != nil {
		return err
	}
	err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, acl, nil)
	if err != nil {
		return &os.PathError{Op: "SetNamedSecurityInfo", Path: path, Err: err}
	}
	return nil
}

func createNew(path string, private bool) (*os.File, error) {
	if !private {
		return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	}
	sa, err := privateSA(false)
	if err != nil {
		return nil, err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE|windows.DELETE, 0, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "CreateFile", Path: path, Err: err}
	}
	// FAT and exFAT accept the security descriptor and then ignore it.
	// Check before any secret byte is written, and fail closed.
	var fsFlags uint32
	verr := windows.GetVolumeInformationByHandle(h, nil, 0, nil, nil, &fsFlags, nil, 0)
	if verr != nil || fsFlags&windows.FILE_PERSISTENT_ACLS == 0 {
		windows.CloseHandle(h)
		_ = os.Remove(path)
		if verr != nil {
			return nil, fmt.Errorf("checking whether %s keeps file permissions: %w", path, verr)
		}
		return nil, fmt.Errorf("%w: %s", ErrNoACLs, path)
	}
	return os.NewFile(uintptr(h), path), nil
}

func mkdirPrivate(dir string) error {
	sa, err := privateSA(true)
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	if err := windows.CreateDirectory(p, sa); err != nil {
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return os.ErrExist
		}
		return &os.PathError{Op: "CreateDirectory", Path: dir, Err: err}
	}
	return nil
}

// replaceRetryDelays is the backoff used when another process (an antivirus
// scanner, an editor, the search indexer) briefly holds the target open.
var replaceRetryDelays = []time.Duration{50 * time.Millisecond, 150 * time.Millisecond, 300 * time.Millisecond, 600 * time.Millisecond, 900 * time.Millisecond}

// ReplaceFile renames src over dst with MoveFileExW(MOVEFILE_REPLACE_EXISTING
// | MOVEFILE_WRITE_THROUGH), retrying on sharing and access violations.
func ReplaceFile(src, dst string) error {
	from, err := windows.UTF16PtrFromString(src)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		return err
	}
	for i := 0; ; i++ {
		err = windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
		if err == nil {
			return nil
		}
		retryable := errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_LOCK_VIOLATION)
		if !retryable || i >= len(replaceRetryDelays) {
			return &os.LinkError{Op: "MoveFileEx", Old: src, New: dst, Err: err}
		}
		time.Sleep(replaceRetryDelays[i])
	}
}

// Inspect reads the owner and DACL of path. Tests and diagnostics use it.
func Inspect(path string) (*Security, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, &os.PathError{Op: "GetNamedSecurityInfo", Path: path, Err: err}
	}
	return describe(sd)
}

// basicLayout reports whether an ACE type has the ACCESS_ALLOWED_ACE layout
// (header, mask, SID), so its SID can be read safely.
func basicLayout(t uint8) bool {
	return t == windows.ACCESS_ALLOWED_ACE_TYPE || t == windows.ACCESS_DENIED_ACE_TYPE
}

func describe(sd *windows.SECURITY_DESCRIPTOR) (*Security, error) {
	out := &Security{}
	if owner, _, err := sd.Owner(); err == nil && owner != nil {
		out.Owner = owner.String()
	}
	if ctl, _, err := sd.Control(); err == nil {
		out.Protected = ctl&windows.SE_DACL_PROTECTED != 0
	}
	acl, _, err := sd.DACL()
	if err != nil {
		if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) {
			// No DACL present: full access for everyone.
			out.NullDACL = true
			return out, nil
		}
		return nil, err
	}
	if acl == nil {
		out.NullDACL = true
		return out, nil
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return nil, err
		}
		a := ACE{Mask: uint32(ace.Mask), Flags: ace.Header.AceFlags, Type: ace.Header.AceType}
		if basicLayout(a.Type) {
			a.SID = (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		}
		out.ACEs = append(out.ACEs, a)
	}
	return out, nil
}

// writeMask is every right that lets a principal change a file or a
// directory's entries: FILE_WRITE_DATA/ADD_FILE, FILE_APPEND_DATA/
// ADD_SUBDIRECTORY, FILE_WRITE_EA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES,
// DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE and
// MAXIMUM_ALLOWED.
const writeMask = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x02000000 | 0x10000000 | 0x40000000

// Deny-only ACE types never grant access, so they cannot make an object
// unsafe: ACCESS_DENIED, ACCESS_DENIED_OBJECT, ACCESS_DENIED_CALLBACK and
// ACCESS_DENIED_CALLBACK_OBJECT.
var denyOnly = map[uint8]bool{0x1: true, 0x6: true, 0xA: true, 0xC: true}

// checkSecurity applies the privacy rule to a security descriptor: the owner
// is the current user, SYSTEM or Administrators, and no ACE that applies to
// the object lets anyone else change it. Any ACE that may grant access but
// is not a plain ACCESS_ALLOWED entry (callback/conditional, object,
// compound, or an unknown type) fails closed, because its effect cannot be
// judged here.
func checkSecurity(sec *Security, path string) error {
	user, err := CurrentUserSID()
	if err != nil {
		return err
	}
	trusted := map[string]bool{user: true, "S-1-5-18": true, "S-1-5-32-544": true}
	if sec.NullDACL {
		return &UnsafeError{Path: path, Who: "Everyone", Why: "can change it (it has no access list)"}
	}
	if !trusted[sec.Owner] {
		return &UnsafeError{Path: path, Who: accountName(sec.Owner), Why: "owns it"}
	}
	for _, a := range sec.ACEs {
		if a.Flags&windows.INHERIT_ONLY_ACE != 0 || denyOnly[a.Type] {
			continue
		}
		if a.Type != windows.ACCESS_ALLOWED_ACE_TYPE {
			return &UnsafeError{Path: path, Who: fmt.Sprintf("an access entry of type %#x", a.Type), Why: "may grant access that bruny cannot check"}
		}
		if !trusted[a.SID] && a.Mask&writeMask != 0 {
			return &UnsafeError{Path: path, Who: accountName(a.SID), Why: "can change it"}
		}
	}
	return nil
}

// CheckNotWritableByOthers applies the privacy rule to path, read through
// an open handle that does not follow reparse points.
func CheckNotWritableByOthers(path string) error {
	h, err := openNoFollow(path, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return checkHandle(h, path)
}

// checkDescriptor is checkSecurity on a security descriptor (tests build
// descriptors from SDDL).
func checkDescriptor(sd *windows.SECURITY_DESCRIPTOR, path string) error {
	sec, err := describe(sd)
	if err != nil {
		return err
	}
	return checkSecurity(sec, path)
}

func checkHandle(h windows.Handle, path string) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return &os.PathError{Op: "GetSecurityInfo", Path: path, Err: err}
	}
	return checkDescriptor(sd, path)
}

// openNoFollow opens path itself, never the target of a symlink or
// junction (FILE_FLAG_OPEN_REPARSE_POINT), and refuses reparse points.
func openNoFollow(path string, access, share uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(p, access|windows.FILE_READ_ATTRIBUTES, share, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return 0, &os.PathError{Op: "open", Path: path, Err: os.ErrNotExist}
		}
		return 0, &os.PathError{Op: "CreateFile", Path: path, Err: err}
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		windows.CloseHandle(h)
		return 0, &os.PathError{Op: "GetFileInformationByHandle", Path: path, Err: err}
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		windows.CloseHandle(h)
		return 0, &UnsafeError{Path: path, Who: "it", Why: "is a link or junction, which bruny does not follow for its config"}
	}
	return h, nil
}

// GetFinalPathNameByHandle flags (not exported by x/sys).
const (
	fileNameNormalized = 0x0
	volumeNameDOS      = 0x0
)

func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, 512)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), fileNameNormalized|volumeNameDOS)
		if err != nil {
			return "", err
		}
		if int(n) < len(buf) {
			return windows.UTF16ToString(buf[:n]), nil
		}
		buf = make([]uint16, n+1)
	}
}

// SafeDir is an open, verified directory. Its handle is held without
// FILE_SHARE_DELETE, so nobody can rename, delete or swap the directory
// while it is open, and files are opened under the directory's resolved
// final path and checked to really be inside it.
type SafeDir struct {
	h    windows.Handle
	path string // final path, e.g. \\?\C:\Users\jane\.bruny
	name string // the path the caller gave, for messages
}

// OpenSafeDir opens dir (not following a reparse point) and checks that it
// is a directory that only the user, SYSTEM and Administrators control. A
// missing directory gives an error wrapping os.ErrNotExist.
func OpenSafeDir(dir string) (*SafeDir, error) {
	h, err := openNoFollow(dir, windows.READ_CONTROL|windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE)
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		windows.CloseHandle(h)
		return nil, fmt.Errorf("%s is not a folder", dir)
	}
	if err := checkHandle(h, dir); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	fp, err := finalPath(h)
	if err != nil {
		windows.CloseHandle(h)
		return nil, &os.PathError{Op: "GetFinalPathNameByHandle", Path: dir, Err: err}
	}
	return &SafeDir{h: h, path: fp, name: dir}, nil
}

// Close releases the directory.
func (d *SafeDir) Close() error { return windows.CloseHandle(d.h) }

// testOpenChild, when set by a test, sees every openChild request and can
// refuse it (to simulate a file the user may not open that way).
var testOpenChild func(name string, access uint32) error

// openChild opens name inside d without following links and confirms,
// from the handle, that the object really lives in d.
func (d *SafeDir) openChild(name string, access, share uint32) (windows.Handle, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `\/:`) {
		return 0, fmt.Errorf("invalid file name %q", name)
	}
	if testOpenChild != nil {
		if err := testOpenChild(name, access); err != nil {
			return 0, &os.PathError{Op: "CreateFile", Path: filepath.Join(d.name, name), Err: err}
		}
	}
	full := d.path + `\` + name
	h, err := openNoFollow(full, access, share)
	if err != nil {
		return 0, err
	}
	fp, err := finalPath(h)
	if err != nil || !strings.EqualFold(fp[:max(0, strings.LastIndex(fp, `\`))], d.path) {
		windows.CloseHandle(h)
		return 0, fmt.Errorf("%s moved while bruny was opening it; try again", filepath.Join(d.name, name))
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		windows.CloseHandle(h)
		return 0, fmt.Errorf("%s is not a file", filepath.Join(d.name, name))
	}
	return h, nil
}

// ReadPrivateFile reads name from d through one handle: the same handle is
// checked (owner and DACL) and then read, with writers locked out, so the
// check and the read describe the same object.
func (d *SafeDir) ReadPrivateFile(name string) ([]byte, error) {
	h, err := d.openChild(name, windows.GENERIC_READ, windows.FILE_SHARE_READ)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), filepath.Join(d.name, name))
	defer f.Close()
	if err := checkHandle(h, filepath.Join(d.name, name)); err != nil {
		return nil, err
	}
	return readLimited(f, filepath.Join(d.name, name))
}

// CheckExisting returns nil when name does not exist in d, or when it is a
// plain private file; it refuses links, folders and files others control.
func (d *SafeDir) CheckExisting(name string) error {
	h, err := d.openChild(name, windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return checkHandle(h, filepath.Join(d.name, name))
}

// WriteFileAtomic writes name in d privately and atomically (see the
// package-level WriteFileAtomic), using d's resolved path.
func (d *SafeDir) WriteFileAtomic(name string, data []byte) error {
	if name == "" || strings.ContainsAny(name, `\/:`) {
		return fmt.Errorf("invalid file name %q", name)
	}
	return WriteFileAtomic(d.path+`\`+name, data, true)
}

func accountName(sid string) string {
	s, err := windows.StringToSid(sid)
	if err != nil {
		return sid
	}
	acct, dom, _, err := s.LookupAccount("")
	if err != nil || acct == "" {
		return sid
	}
	if dom != "" {
		return dom + "\\" + acct
	}
	return acct
}

// CurrentUserSID returns the string SID of the user running the process.
func CurrentUserSID() (string, error) {
	user, _, err := privateSIDs()
	if err != nil {
		return "", err
	}
	return user.String(), nil
}

// Exists reports whether name exists in d (a link counts; it is not
// followed).
func (d *SafeDir) Exists(name string) (bool, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `\/:`) {
		return false, fmt.Errorf("invalid file name %q", name)
	}
	h, err := openNoFollow(d.path+`\`+name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	var ue *UnsafeError
	if errors.As(err, &ue) {
		return true, nil // a link or junction: it exists
	}
	if err != nil {
		return false, err
	}
	windows.CloseHandle(h)
	return true, nil
}

// WriteFileAtomicKeepACL writes name in d atomically, like WriteFileAtomic,
// but when name already exists the new file gets the old file's DACL (and
// its protected or inherited state), so editing a file does not change who
// can read it. The old file must pass the privacy rule; the new file is
// checked again before it replaces the old one. A new file is private.
func (d *SafeDir) WriteFileAtomicKeepACL(name string, data []byte) (err error) {
	if name == "" || strings.ContainsAny(name, `\/:`) {
		return fmt.Errorf("invalid file name %q", name)
	}
	h, err := d.openChild(name, windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
	if errors.Is(err, os.ErrNotExist) {
		return d.WriteFileAtomic(name, data)
	}
	if err != nil {
		return err
	}
	shown := filepath.Join(d.name, name)
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	windows.CloseHandle(h)
	if err != nil {
		return &os.PathError{Op: "GetSecurityInfo", Path: shown, Err: err}
	}
	if err := checkDescriptor(sd, shown); err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return &os.PathError{Op: "GetSecurityDescriptorDacl", Path: shown, Err: err}
	}
	ctl, _, err := sd.Control()
	if err != nil {
		return err
	}
	tmp := d.path + `\.` + name + ".tmp-" + randHex(6)
	f, err := createNew(tmp, true)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
	if ctl&windows.SE_DACL_PROTECTED != 0 {
		info |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	} else {
		info |= windows.UNPROTECTED_DACL_SECURITY_INFORMATION
	}
	if err = windows.SetNamedSecurityInfo(tmp, windows.SE_FILE_OBJECT, info, nil, nil, dacl, nil); err != nil {
		err = &os.PathError{Op: "SetNamedSecurityInfo", Path: tmp, Err: err}
		return err
	}
	if err = CheckNotWritableByOthers(tmp); err != nil {
		return err
	}
	return ReplaceFile(tmp, d.path+`\`+name)
}

// CheckPrivate reports whether path is private in the strict sense
// OpenSSH applies to private keys: owned by the current user, SYSTEM or
// Administrators, a protected DACL (no inherited entries), and no
// access-allowed entry for anyone else (reading included). It does not
// follow links.
func CheckPrivate(path string) error {
	h, err := openNoFollow(path, windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return &os.PathError{Op: "GetSecurityInfo", Path: path, Err: err}
	}
	sec, err := describe(sd)
	if err != nil {
		return err
	}
	if err := checkSecurity(sec, path); err != nil {
		return err
	}
	if err := checkStrict(sec, path); err != nil {
		return err
	}
	if !sec.Protected {
		return &UnsafeError{Path: path, Who: "inherited permissions", Why: "apply to it (its access list is not protected)"}
	}
	return nil
}

// LockName is the lock file SafeDir.Lock uses.
const LockName = ".bruny.lock"

// Lock takes an exclusive lock on d (LockFileEx on LockName inside it),
// waiting for other processes that hold it, and returns the function that
// releases it. Read-merge-replace updates of files in d run under it so
// concurrent bruny processes cannot lose each other's changes.
func (d *SafeDir) Lock() (func(), error) {
	sa, err := privateSA(false)
	if err != nil {
		return nil, err
	}
	full := d.path + `\` + LockName
	p, err := windows.UTF16PtrFromString(full)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, sa, windows.OPEN_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "CreateFile", Path: full, Err: err}
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil || info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		windows.CloseHandle(h)
		return nil, &UnsafeError{Path: full, Who: "it", Why: "is not a plain file"}
	}
	ol := new(windows.Overlapped)
	if err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, ol); err != nil {
		windows.CloseHandle(h)
		return nil, &os.PathError{Op: "LockFileEx", Path: full, Err: err}
	}
	return func() {
		_ = windows.UnlockFileEx(h, 0, 1, 0, ol)
		windows.CloseHandle(h)
	}, nil
}

// CreateFileExclusive publishes name in d with data only if name does not
// exist yet: the data is written privately to a temporary file, flushed,
// and moved into place without replacing (MoveFileEx without
// MOVEFILE_REPLACE_EXISTING). If name exists, the result wraps os.ErrExist
// and the existing file is untouched. Readers never see a partial file.
func (d *SafeDir) CreateFileExclusive(name string, data []byte) (err error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `\/:`) {
		return fmt.Errorf("invalid file name %q", name)
	}
	tmp := d.path + `\.` + name + ".tmp-" + randHex(6)
	f, err := createNew(tmp, true)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	from, _ := windows.UTF16PtrFromString(tmp)
	to, err := windows.UTF16PtrFromString(d.path + `\` + name)
	if err != nil {
		return err
	}
	if err = windows.MoveFileEx(from, to, windows.MOVEFILE_WRITE_THROUGH); err != nil {
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_FILE_EXISTS) {
			err = &os.PathError{Op: "create", Path: filepath.Join(d.name, name), Err: os.ErrExist}
			return err
		}
		err = &os.LinkError{Op: "MoveFileEx", Old: tmp, New: d.path + `\` + name, Err: err}
		return err
	}
	return nil
}

// ReadKeyFile reads a private key from d, opened without following links.
// The owner must be the user, SYSTEM or Administrators, and nobody else
// may be able to change it (its content could not be trusted).
//
// The file is first opened for reading only (GENERIC_READ, which includes
// READ_CONTROL), so a key that is already private reads even when the user
// may not change its access list (an Administrators-owned, read-only key).
// Only if the DACL is not protected (inherited entries apply) or grants
// anyone else access is a second handle opened with WRITE_DAC; it is
// checked to be the same file (volume and file id, which cannot change:
// the first handle, still open, does not share delete, so the file cannot
// be renamed or replaced), its owner and DACL are checked again, the
// private DACL is applied through it, and the key is read through it.
// repaired reports that.
func (d *SafeDir) ReadKeyFile(name string) (data []byte, repaired bool, err error) {
	shown := filepath.Join(d.name, name)
	h, err := d.openChild(name, windows.GENERIC_READ, windows.FILE_SHARE_READ)
	if err != nil {
		return nil, false, err
	}
	f := os.NewFile(uintptr(h), shown)
	defer f.Close()
	sec, err := handleSecurity(h, shown)
	if err != nil {
		return nil, false, err
	}
	if err := checkSecurity(sec, shown); err != nil {
		return nil, false, err
	}
	if checkStrict(sec, shown) == nil && sec.Protected {
		data, err = readLimited(f, shown)
		return data, false, err
	}

	rh, err := d.openChild(name, windows.GENERIC_READ|windows.WRITE_DAC, windows.FILE_SHARE_READ)
	if err != nil {
		return nil, false, fmt.Errorf("%s is not private, and bruny cannot fix its permissions: %w", shown, err)
	}
	rf := os.NewFile(uintptr(rh), shown)
	defer rf.Close()
	if same, err := sameFile(h, rh); err != nil || !same {
		return nil, false, fmt.Errorf("%s moved while bruny was opening it; try again", shown)
	}
	rsec, err := handleSecurity(rh, shown)
	if err != nil {
		return nil, false, err
	}
	if err := checkSecurity(rsec, shown); err != nil {
		return nil, false, err
	}
	_, acl, err := privateACL(false)
	if err != nil {
		return nil, false, err
	}
	if err := windows.SetSecurityInfo(rh, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		return nil, false, &os.PathError{Op: "SetSecurityInfo", Path: shown, Err: err}
	}
	if err := checkHandle(rh, shown); err != nil {
		return nil, true, err
	}
	data, err = readLimited(rf, shown)
	return data, true, err
}

func handleSecurity(h windows.Handle, path string) (*Security, error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, &os.PathError{Op: "GetSecurityInfo", Path: path, Err: err}
	}
	return describe(sd)
}

// sameFile reports whether two handles are the same file.
func sameFile(a, b windows.Handle) (bool, error) {
	var ia, ib windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(a, &ia); err != nil {
		return false, err
	}
	if err := windows.GetFileInformationByHandle(b, &ib); err != nil {
		return false, err
	}
	return ia.VolumeSerialNumber == ib.VolumeSerialNumber && ia.FileIndexHigh == ib.FileIndexHigh && ia.FileIndexLow == ib.FileIndexLow, nil
}

// checkStrict refuses any access-allowed entry for anyone but the user,
// SYSTEM and Administrators (reading included).
func checkStrict(sec *Security, path string) error {
	user, err := CurrentUserSID()
	if err != nil {
		return err
	}
	trusted := map[string]bool{user: true, "S-1-5-18": true, "S-1-5-32-544": true}
	for _, a := range sec.ACEs {
		if a.Flags&windows.INHERIT_ONLY_ACE != 0 || denyOnly[a.Type] {
			continue
		}
		if !trusted[a.SID] && a.Mask != 0 {
			return &UnsafeError{Path: path, Who: accountName(a.SID), Why: "can read it"}
		}
	}
	return nil
}

// RemoveFile deletes name from d (DeleteFile removes a link itself, never
// its target). A missing file is not an error.
func (d *SafeDir) RemoveFile(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `\/:`) {
		return fmt.Errorf("invalid file name %q", name)
	}
	p, err := windows.UTF16PtrFromString(d.path + `\` + name)
	if err != nil {
		return err
	}
	if err := windows.DeleteFile(p); err != nil && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return &os.PathError{Op: "DeleteFile", Path: filepath.Join(d.name, name), Err: err}
	}
	return nil
}

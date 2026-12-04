package update

import (
	"crypto/sha256"
	"debug/pe"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Public builds set requireUpdateSignature using linker flags. A configured
// publisher pin is the hex SHA-256 of the leaf certificate's DER subject.
var (
	requireUpdateSignature  string
	expectedPublisherSHA256 string
)

var (
	errUnsignedExecutable  = errors.New("no embedded Authenticode signature")
	wintrust               = windows.NewLazySystemDLL("wintrust.dll")
	trustProviderFromState = wintrust.NewProc("WTHelperProvDataFromStateData")
	trustSignerFromChain   = wintrust.NewProc("WTHelperGetProvSignerFromChain")
	trustCertFromChain     = wintrust.NewProc("WTHelperGetProvCertFromChain")
)

func verifyReplacement(current, staged *os.File) error {
	installed, err := authenticodePublisher(current)
	if err != nil && !errors.Is(err, errUnsignedExecutable) {
		return fmt.Errorf("verifying the installed executable's Authenticode signature: %w", err)
	}
	want, required, err := publisherForReplacement(installed, err == nil, expectedPublisherSHA256, requireUpdateSignature != "")
	if err != nil {
		return err
	}

	publisher, err := authenticodePublisher(staged)
	if !required && errors.Is(err, errUnsignedExecutable) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("verifying the downloaded executable's Authenticode signature: %w", err)
	}
	if required && publisher != want {
		return errors.New("the downloaded executable's Authenticode publisher does not match the expected publisher")
	}
	return nil
}

func publisherForReplacement(installed [sha256.Size]byte, signed bool, pin string, requireSignature bool) ([sha256.Size]byte, bool, error) {
	if pin != "" {
		decoded, err := hex.DecodeString(pin)
		if err != nil || len(decoded) != sha256.Size {
			return [sha256.Size]byte{}, false, errors.New("the configured Authenticode publisher pin must be a 64-character SHA-256 hex digest")
		}
		return [sha256.Size]byte(decoded), true, nil
	}
	if requireSignature && !signed {
		return [sha256.Size]byte{}, false, fmt.Errorf("verifying the installed executable's Authenticode signature: %w", errUnsignedExecutable)
	}
	return installed, signed, nil
}

func authenticodePublisher(file *os.File) ([sha256.Size]byte, error) {
	var publisher [sha256.Size]byte
	path, err := windows.UTF16PtrFromString(file.Name())
	if err != nil {
		return publisher, err
	}
	info := windows.WinTrustFileInfo{
		Size:     uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})),
		FilePath: path,
		File:     windows.Handle(file.Fd()),
	}
	data := windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		UnionChoice:                     windows.WTD_CHOICE_FILE,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&info),
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		ProvFlags:                       windows.WTD_DISABLE_MD2_MD4,
	}
	defer func() {
		data.StateAction = windows.WTD_STATEACTION_CLOSE
		_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
		runtime.KeepAlive(file)
	}()

	if err := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data); err != nil {
		// A malformed embedded signature can also produce TRUST_E_NOSIGNATURE.
		if errors.Is(err, windows.Errno(windows.TRUST_E_NOSIGNATURE)) && hasNoCertificateTable(file) {
			return publisher, errUnsignedExecutable
		}
		return publisher, err
	}
	return verifiedPublisher(data.StateData)
}

func hasNoCertificateTable(file *os.File) bool {
	image, err := pe.NewFile(file)
	if err != nil {
		return false
	}
	defer image.Close()
	const index = pe.IMAGE_DIRECTORY_ENTRY_SECURITY
	var directory pe.DataDirectory
	switch header := image.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		directory = header.DataDirectory[index]
	case *pe.OptionalHeader64:
		directory = header.DataDirectory[index]
	default:
		return false
	}
	return directory == (pe.DataDirectory{})
}

func verifiedPublisher(state windows.Handle) ([sha256.Size]byte, error) {
	var publisher [sha256.Size]byte
	provider, _, _ := trustProviderFromState.Call(uintptr(state))
	if provider == 0 {
		return publisher, errors.New("could not read the Authenticode verification state")
	}
	signer, _, _ := trustSignerFromChain.Call(provider, 0, 0, 0)
	if signer == 0 {
		return publisher, errors.New("the verified Authenticode signature has no signer")
	}
	address, _, _ := trustCertFromChain.Call(signer, 0)
	if address == 0 {
		return publisher, errors.New("the verified Authenticode signer has no certificate")
	}
	// The first two fields of CRYPT_PROVIDER_CERT. WinTrust owns the memory
	// and keeps it alive until WTD_STATEACTION_CLOSE.
	type providerCertificate struct {
		_       uint32
		context *windows.CertContext
	}
	certificate := *(**providerCertificate)(unsafe.Pointer(&address))
	if certificate.context == nil || certificate.context.CertInfo == nil {
		return publisher, errors.New("the verified Authenticode signer has no certificate information")
	}
	subject := certificate.context.CertInfo.Subject
	if subject.Data == nil || subject.Size == 0 {
		return publisher, errors.New("the verified Authenticode certificate has no publisher subject")
	}
	return sha256.Sum256(unsafe.Slice(subject.Data, subject.Size)), nil
}

package main

import (
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

var version = "dev"

func main() {
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case "version":
			fmt.Println(version)
			return
		case "hold":
			if err := os.WriteFile("ready", nil, 0600); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			time.Sleep(30 * time.Second)
			return
		}
	}
	if len(os.Args) == 3 {
		var err error
		switch os.Args[1] {
		case "identity":
			err = printFileIdentity(os.Args[2])
		case "probe-stage":
			err = probeStage(os.Args[2])
		default:
			os.Exit(2)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	os.Exit(2)
}

func probeStage(path string) error {
	h, err := openFile(path, windows.GENERIC_WRITE)
	if err == nil {
		windows.CloseHandle(h)
		return errors.New("the verified stage accepted a competing write handle")
	}
	if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		return fmt.Errorf("opening the verified stage for write: %w", err)
	}
	if err := os.Rename(path, path+".probe"); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		return fmt.Errorf("renaming the verified stage: expected a sharing violation, got %v", err)
	}
	return printFileIdentity(path)
}

func printFileIdentity(path string) error {
	h, err := openFile(path, windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	fmt.Printf("%08x%08x%08x\n", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow)
	return nil
}

func openFile(path string, access uint32) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return windows.CreateFile(name, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
}

package sync

import (
	"errors"
	"os"
	"runtime"
)

func (d *pullDestination) checkParents(rel string) error {
	if err := validRel(rel, runtime.GOOS == "windows"); err != nil {
		return err
	}
	parent, err := d.openParent(rel, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	parent.close()
	return nil
}

func (d *pullDestination) removeEntry(e Entry) error {
	if err := validRel(e.Rel, true); err != nil {
		return err
	}
	parent, err := d.openParent(e.Rel, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer parent.close()
	if err := parent.remove(e); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

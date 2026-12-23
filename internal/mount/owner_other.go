//go:build !unix

package mount

import "os"

func verifyMountDirOwner(_ string, _ os.FileInfo) error {
	return nil
}

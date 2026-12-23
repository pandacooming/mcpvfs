//go:build !unix

package guard

import "os"

func verifySpillDirOwner(_ string, _ os.FileInfo) error {
	return nil
}

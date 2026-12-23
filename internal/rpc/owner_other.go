//go:build !unix

package rpc

import "os"

func verifyDirOwner(_ string, _ os.FileInfo) error { return nil }

//go:build !unix

package policy

import (
	"context"
	"os/exec"
)

func runHookCommand(_ context.Context, cmd *exec.Cmd) error {
	return cmd.Run()
}

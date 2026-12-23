//go:build !unix

package policy

import (
	"context"
	"errors"
)

func promptTTY(_ context.Context, _, _, _ string) (bool, error) {
	return false, errors.New("interactive TTY approval is not supported on this platform")
}

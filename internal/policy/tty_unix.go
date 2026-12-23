//go:build unix

package policy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// promptTTY uses unix.Poll with a short timeout so ctx cancellation immediately aborts without
// leaking a blocked read(2) goroutine that could steal input from subsequent prompts.
func promptTTY(ctx context.Context, server, tool, argsPreview string) (bool, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false, errors.New("no interactive terminal (/dev/tty) available for approval")
	}
	defer tty.Close()

	_, _ = fmt.Fprintf(tty, "\n[mcpvfs] Approval required for %s:%s\nArguments:\n%s\nAllow this call? [y/N]: ", server, tool, argsPreview)

	fd := int(tty.Fd())
	var line []byte
	buf := make([]byte, 1)
	for {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, perr := unix.Poll(fds, 100)
		if perr != nil {
			if errors.Is(perr, syscall.EINTR) {
				continue
			}
			return false, perr
		}
		if n == 0 {
			continue
		}
		if fds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 && fds[0].Revents&unix.POLLIN == 0 {
			return false, errors.New("terminal closed during approval prompt")
		}
		rn, rerr := tty.Read(buf)
		if rn > 0 {
			if buf[0] == '\n' {
				break
			}
			if len(line) < 64 {
				line = append(line, buf[0])
			}
		}
		if rerr != nil {
			return false, rerr
		}
	}
	ans := strings.ToLower(strings.TrimSpace(string(line)))
	return ans == "y" || ans == "yes", nil
}

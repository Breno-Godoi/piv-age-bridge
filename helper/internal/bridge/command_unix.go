//go:build !windows

// SPDX-License-Identifier: MIT
package bridge

import "os/exec"

func hideCommand(command *exec.Cmd) {}

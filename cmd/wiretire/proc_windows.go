//go:build windows

package main

import (
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows/svc"
)

const createNoWindow = 0x08000000

func configureDetachedProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP | createNoWindow,
	}
}

func maybeRunImplicitOSService() bool {
	isSvc, err := svc.IsWindowsService()
	if err == nil && isSvc {
		runDaemon([]string{"--mode", "system"})
		return true
	}
	return false
}

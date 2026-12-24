//go:build windows

package main

import (
	"errors"
	"os"
	"os/exec"
)

// Windows 上没有 /dev/ptmx，本机 PTY 终端不提供；SSH / Telnet 仍可用。
func startShell(argv []string, username string, rows, cols uint16) (*exec.Cmd, *os.File, error) {
	return nil, nil, errors.New("当前系统不支持本机 PTY 终端")
}

func resizePTY(f *os.File, rows, cols uint16) {}

func detectShells() []string { return nil }

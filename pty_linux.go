//go:build linux

package main

// Linux 伪终端：直接对 /dev/ptmx 做 ioctl，不依赖 x/sys。
// 只用 syscall + unsafe，保持「零第三方依赖」。

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

const (
	ioctlSPTLCK = 0x40045431 // TIOCSPTLCK
	ioctlGPTN   = 0x80045430 // TIOCGPTN
	ioctlSWINSZ = 0x5414     // TIOCSWINSZ
)

type winSize struct {
	Row, Col, Xpixel, Ypixel uint16
}

func ioctl(fd uintptr, req uintptr, arg unsafe.Pointer) error {
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, req, uintptr(arg)); errno != 0 {
		return errno
	}
	return nil
}

// openPTY 返回主端和从端。主端读写就是终端的输入输出。
func openPTY() (*os.File, *os.File, error) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, err
	}
	var unlock int32
	if err := ioctl(m.Fd(), ioctlSPTLCK, unsafe.Pointer(&unlock)); err != nil {
		m.Close()
		return nil, nil, err
	}
	var n uint32
	if err := ioctl(m.Fd(), ioctlGPTN, unsafe.Pointer(&n)); err != nil {
		m.Close()
		return nil, nil, err
	}
	s, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		m.Close()
		return nil, nil, err
	}
	return m, s, nil
}

// startShell 起一个 shell 挂到新 PTY 上，返回主端用于收发。
// argv 允许带参数（如 /bin/bash -l）；username 非空时以该用户身份运行（需要 root 权限）。
func startShell(argv []string, username string, rows, cols uint16) (*exec.Cmd, *os.File, error) {
	if len(argv) == 0 {
		argv = []string{"/bin/sh"}
	}
	m, s, err := openPTY()
	if err != nil {
		return nil, nil, err
	}
	resizePTY(m, rows, cols)

	cmd, err := spawnShell(argv, username, s)
	if err != nil {
		s.Close()
		m.Close()
		return nil, nil, err
	}
	// 从端已经在子进程里 dup 走了，父进程这边只留主端。
	s.Close()
	return cmd, m, nil
}

// resolveLocalUser 解析本机用户，返回切换身份所需的 uid/gid 和补充环境变量。
func resolveLocalUser(username string) (cred *syscall.Credential, extraEnv []string, err error) {
	u, err := user.Lookup(username)
	if err != nil {
		return nil, nil, fmt.Errorf("本机用户 %q 不存在", username)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return nil, nil, err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return nil, nil, err
	}
	// 当前进程已经是这个用户时不用切换（也避免非 root 进程调用 setuid 失败）
	if uid != os.Getuid() {
		cred = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
	}
	home := u.HomeDir
	if home == "" {
		home = "/"
	}
	extraEnv = []string{"HOME=" + home, "USER=" + username, "LOGNAME=" + username}
	return cred, extraEnv, nil
}

// buildShellEnv 组装 shell 的环境变量：继承当前环境，强制覆盖 TERM 等关键项。
func buildShellEnv(extra []string) []string {
	env := os.Environ()
	over := map[string]bool{"TERM": true, "COLORTERM": true}
	for _, kv := range extra {
		if i := strings.IndexByte(kv, '='); i > 0 {
			over[kv[:i]] = true
		}
	}
	base := make([]string, 0, len(env)+len(extra)+2)
	for _, kv := range env {
		if i := strings.IndexByte(kv, '='); i > 0 && over[kv[:i]] {
			continue
		}
		base = append(base, kv)
	}
	base = append(base, "TERM=xterm-256color", "COLORTERM=truecolor")
	return append(base, extra...)
}

// spawnShell 在新会话里 exec shell，并把 PTY 从端设成它的控制终端。
//
// SysProcAttr.Ctty 的语义必须注意：它是**子进程里的 fd 编号**（ProcAttr.Files 的下标，
// 也就是 0/1/2），而不是父进程里的 fd 号。以前写成 int(s.Fd()) 时，只要从端在父进程里
// 的 fd 号 >= 3，就会被 os/exec 在 fork 前拦下来：
//
//	"Setctty set but Ctty not valid in child"
//
// 表现为本机终端一律打不开（路由器上进程常开几张表，fd 号基本都大于 2）。
func spawnShell(argv []string, username string, tty *os.File) (*exec.Cmd, error) {
	cred, extraEnv, err := resolveLocalUser(username)
	if err != nil {
		if username != "" {
			return nil, err
		}
		cred, extraEnv = nil, nil
	}
	env := buildShellEnv(extraEnv)
	var last error

	// 优先带控制终端（Ctrl+C、fg/bg 这类作业控制要它）；失败再退一步不设。
	for _, setctty := range []bool{true, false} {
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
		cmd.Env = env
		attr := &syscall.SysProcAttr{Setsid: true, Setctty: setctty, Ctty: 0}
		if cred != nil {
			attr.Credential = cred
		}
		cmd.SysProcAttr = attr
		if err := cmd.Start(); err == nil {
			return cmd, nil
		} else {
			// 命令可能先 fork 成功了、在子进程里才出错（比如 TIOCSCTTY 被拒），
			// 这时要把残留的子进程收干净再重试。
			last = err
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
				_, _ = cmd.Process.Wait()
			}
		}
	}
	if last == nil {
		last = errors.New("启动本机 shell 失败")
	}
	return nil, last
}

func resizePTY(f *os.File, rows, cols uint16) {
	if rows == 0 || cols == 0 {
		return
	}
	ws := winSize{Row: rows, Col: cols}
	_ = ioctl(f.Fd(), ioctlSWINSZ, unsafe.Pointer(&ws))
}

// 常用 shell 探测：路由器上一般只有 ash / sh。
func detectShells() []string {
	cand := []string{"/bin/sh", "/bin/ash", "/bin/bash", "/usr/bin/bash", "/bin/zsh"}
	var out []string
	for _, c := range cand {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		out = []string{"/bin/sh"}
	}
	return out
}

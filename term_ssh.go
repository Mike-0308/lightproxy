package main

// SSH 终端与 SFTP：用 golang.org/x/crypto/ssh 建一条真正的 SSH 会话。
//
// 会话保持和本机终端一致：连接由 ssh.Client 持有，浏览器断开只是解绑 WebSocket，
// 远端 shell 继续活着，重连接回去还能看到原来的输出。
// 密码、私钥文本、私钥口令来自 termConnStore（解密后传入），私钥也支持文件路径。

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

type sshStream struct {
	client *ssh.Client
	sess   *ssh.Session
	stdin  io.WriteCloser
	stdout io.Reader
	once   sync.Once
}

func (s *sshStream) resize(rows, cols uint16) {
	if s.sess != nil && rows > 0 && cols > 0 {
		_ = s.sess.WindowChange(int(rows), int(cols))
	}
}

func (s *sshStream) close() {
	s.once.Do(func() {
		if s.sess != nil {
			_ = s.sess.Close()
		}
		if s.client != nil {
			_ = s.client.Close()
		}
	})
}

// sshAuthMethods 组装认证方式。keyText 非空时优先于 KeyPath。
func sshAuthMethods(c *TermConnection, password, keyText, keyPass string) ([]ssh.AuthMethod, error) {
	switch c.Auth {
	case "key":
		raw := []byte(keyText)
		if len(raw) == 0 && c.KeyPath != "" {
			data, err := os.ReadFile(c.KeyPath)
			if err != nil {
				return nil, fmt.Errorf("读私钥失败: %w", err)
			}
			raw = data
		}
		if len(raw) == 0 {
			return nil, errors.New("这条 SSH 连接选了私钥认证，但没有填私钥")
		}
		var (
			signer ssh.Signer
			err    error
		)
		if keyPass != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(raw, []byte(keyPass))
		} else {
			signer, err = ssh.ParsePrivateKey(raw)
		}
		if err != nil {
			if _, ok := err.(*ssh.PassphraseMissingError); ok {
				return nil, errors.New("私钥有口令保护，请填写私钥口令")
			}
			return nil, fmt.Errorf("私钥无法解析（口令错了？）: %w", err)
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	default:
		return []ssh.AuthMethod{ssh.Password(password)}, nil
	}
}

// sshClientConfig 生成客户端配置（跳过主机密钥校验，与旧版 lightproxy 行为一致）。
func sshClientConfig(c *TermConnection, password, keyText, keyPass string) (*ssh.ClientConfig, error) {
	auths, err := sshAuthMethods(c, password, keyText, keyPass)
	if err != nil {
		return nil, err
	}
	user := c.User
	if user == "" {
		user = "root"
	}
	return &ssh.ClientConfig{
		User:            user,
		Auth:            auths,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         15 * time.Second,
	}, nil
}

// dialSSH 建立一条 SSH 客户端连接（终端与文件管理共用）。
func dialSSH(c *TermConnection, password, keyText, keyPass string) (*ssh.Client, error) {
	if c == nil || c.Host == "" {
		return nil, errors.New("SSH 连接缺少主机地址")
	}
	cfg, err := sshClientConfig(c, password, keyText, keyPass)
	if err != nil {
		return nil, err
	}
	port := c.Port
	if port <= 0 || port > 65535 {
		port = 22
	}
	addr := net.JoinHostPort(c.Host, strconv.Itoa(port))
	client, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		return nil, fmt.Errorf("连接 %s 失败: %w", addr, err)
	}
	return client, nil
}

// startSSHConn 连接并开一个交互式 shell 会话。
func startSSHConn(c *TermConnection, password, keyText, keyPass string, rows, cols uint16) (*sshStream, error) {
	client, err := dialSSH(c, password, keyText, keyPass)
	if err != nil {
		return nil, err
	}
	sess, err := client.NewSession()
	if err != nil {
		client.Close()
		return nil, fmt.Errorf("打开会话失败: %w", err)
	}
	if rows == 0 {
		rows = 30
	}
	if cols == 0 {
		cols = 100
	}
	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sess.RequestPty("xterm-256color", int(rows), int(cols), modes); err != nil {
		sess.Close()
		client.Close()
		return nil, fmt.Errorf("申请伪终端失败: %w", err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		sess.Close()
		client.Close()
		return nil, err
	}
	// stdout 与 stderr 合并成一路：终端里本来就不区分，分开反而会串行错乱
	pr, pw := io.Pipe()
	sess.Stdout = pw
	sess.Stderr = pw
	// 初始目录：先 cd 再 exec 登录 shell；目录不存在就保持默认目录。
	if c.Cwd != "" {
		cmd := "cd " + shellQuote(c.Cwd) + " 2>/dev/null || true; exec ${SHELL:-/bin/sh} -l"
		err = sess.Start(cmd)
	} else {
		err = sess.Shell()
	}
	if err != nil {
		sess.Close()
		client.Close()
		return nil, fmt.Errorf("启动 shell 失败: %w", err)
	}

	go func() {
		err := sess.Wait()
		_ = pw.CloseWithError(err)
	}()

	// keepalive：家用 NAT 上空闲连接容易被踢，30 秒打一次心跳
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		fails := 0
		for range t.C {
			if _, _, err := client.SendRequest("keepalive@openssh.com", true, nil); err != nil {
				fails++
				if fails >= 3 {
					_ = client.Close()
					return
				}
				continue
			}
			fails = 0
		}
	}()

	return &sshStream{client: client, sess: sess, stdin: stdin, stdout: pr}, nil
}

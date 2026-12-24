package main

// 终端文件管理：本机直接走 os 包，SSH 远程优先用 SFTP 子系统，
// 老设备没有 SFTP 子系统时自动退回在 SSH 里跑 POSIX sh 命令，
// 上传/下载在回退路径下用 `cat >` / `cat` 流式传输，不把大文件读进内存。

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

const (
	termFileMaxText = 2 << 20 // 在线编辑的文本上限
	// 本机默认目录优先顺序，与 fn-webterm 一致。
)

type termFileError struct {
	msg  string
	code int
}

func (e *termFileError) Error() string { return e.msg }

func newFileErr(msg string, code int) error { return &termFileError{msg: msg, code: code} }

type termFileEntry struct {
	Name   string `json:"name"`
	Type   string `json:"type"` // d | f | l
	Size   int64  `json:"size"`
	Mtime  int64  `json:"mtime"`
	Mode   uint32 `json:"mode"`
	Perm   string `json:"perm"`
	LinkTo string `json:"link_to"`
}

type termFiles struct {
	conns *termConnStore
	logs  *LogBuffer
}

func newTermFiles(conns *termConnStore, logs *LogBuffer) *termFiles {
	return &termFiles{conns: conns, logs: logs}
}

// shellQuote 用单引号包裹参数，POSIX sh 通用。
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func permString(mode os.FileMode) string {
	chars := "rwxrwxrwx"
	b := []byte("---------")
	p := uint32(mode.Perm())
	for i := 0; i < 9; i++ {
		if p&(1<<uint(8-i)) != 0 {
			b[i] = chars[i]
		}
	}
	return string(b)
}

// connFor 解析文件接口的 conn 参数：空或 local 表示本机；telnet 不支持文件。
func (f *termFiles) connFor(connID string) (*TermConnection, error) {
	if connID == "" || connID == "local" {
		return nil, nil
	}
	c := f.conns.get(connID)
	if c == nil {
		return nil, newFileErr("连接不存在", http.StatusNotFound)
	}
	if c.Type != "ssh" {
		return nil, newFileErr("Telnet 连接不支持文件浏览", http.StatusBadRequest)
	}
	return c, nil
}

func (f *termFiles) defaultLocalPath() string {
	for _, p := range []string{"/vol1", "/volume1", "/home", "/"} {
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			return p
		}
	}
	return "/"
}

func (f *termFiles) cleanLocal(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		p = f.defaultLocalPath()
	}
	if !filepath.IsAbs(p) {
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
	}
	return filepath.Clean(p)
}

/* ---------- 本机 ---------- */

func (f *termFiles) listLocal(p string) (realPath string, entries []termFileEntry, err error) {
	real := f.cleanLocal(p)
	st, serr := os.Stat(real)
	if serr != nil {
		if os.IsNotExist(serr) {
			return "", nil, newFileErr("路径不存在: "+p, http.StatusNotFound)
		}
		return "", nil, newFileErr("读取目录失败: "+serr.Error(), http.StatusForbidden)
	}
	if !st.IsDir() {
		return "", nil, newFileErr("不是目录: "+p, http.StatusBadRequest)
	}
	dirEntries, derr := os.ReadDir(real)
	if derr != nil {
		return "", nil, newFileErr("读取目录失败: "+derr.Error(), http.StatusForbidden)
	}
	entries = make([]termFileEntry, 0, len(dirEntries))
	for _, de := range dirEntries {
		full := filepath.Join(real, de.Name())
		info, ierr := os.Lstat(full)
		if ierr != nil {
			continue
		}
		e := termFileEntry{
			Name:  de.Name(),
			Size:  info.Size(),
			Mtime: info.ModTime().Unix(),
			Mode:  uint32(info.Mode().Perm()),
			Perm:  permString(info.Mode()),
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			e.Type = "l"
			if target, rerr := os.Readlink(full); rerr == nil {
				e.LinkTo = target
			}
		case info.IsDir():
			e.Type = "d"
		default:
			e.Type = "f"
		}
		entries = append(entries, e)
	}
	sortEntries(entries)
	return real, entries, nil
}

func sortEntries(entries []termFileEntry) {
	sort.SliceStable(entries, func(i, j int) bool {
		di := entries[i].Type == "d"
		dj := entries[j].Type == "d"
		if di != dj {
			return di
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
}

func (f *termFiles) readText(connID, p string) (map[string]any, error) {
	conn, err := f.connFor(connID)
	if err != nil {
		return nil, err
	}
	if conn == nil {
		real := f.cleanLocal(p)
		st, serr := os.Stat(real)
		if serr != nil {
			if os.IsNotExist(serr) {
				return nil, newFileErr("路径不存在: "+p, http.StatusNotFound)
			}
			return nil, newFileErr("读取失败: "+serr.Error(), http.StatusForbidden)
		}
		if !st.Mode().IsRegular() {
			return nil, newFileErr("不是文件", http.StatusBadRequest)
		}
		if st.Size() > termFileMaxText {
			return nil, newFileErr("文件超过 2MB，请下载后编辑", http.StatusRequestEntityTooLarge)
		}
		raw, rerr := os.ReadFile(real)
		if rerr != nil {
			return nil, newFileErr("读取失败: "+rerr.Error(), http.StatusForbidden)
		}
		if !utf8.Valid(raw) {
			return nil, newFileErr("文件不是 UTF-8 文本，无法在线编辑", http.StatusBadRequest)
		}
		return map[string]any{"path": real, "content": string(raw)}, nil
	}

	raw, err := f.remoteRead(conn, p)
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(raw) {
		return nil, newFileErr("文件内容不是 UTF-8 文本", http.StatusBadRequest)
	}
	return map[string]any{"path": p, "content": string(raw)}, nil
}

func (f *termFiles) writeText(connID, p, content string) (map[string]any, error) {
	conn, err := f.connFor(connID)
	if err != nil {
		return nil, err
	}
	raw := []byte(content)
	if len(raw) > termFileMaxText {
		return nil, newFileErr("文件超过 2MB", http.StatusRequestEntityTooLarge)
	}
	if conn == nil {
		real := f.cleanLocal(p)
		if err := os.MkdirAll(filepath.Dir(real), 0o755); err != nil {
			return nil, newFileErr("创建目录失败: "+err.Error(), http.StatusForbidden)
		}
		if err := os.WriteFile(real, raw, 0o644); err != nil {
			return nil, newFileErr("写入失败: "+err.Error(), http.StatusForbidden)
		}
		return map[string]any{"path": real, "size": len(raw)}, nil
	}
	if err := f.remoteWrite(conn, p, raw); err != nil {
		return nil, err
	}
	return map[string]any{"path": p, "size": len(raw)}, nil
}

func (f *termFiles) mkdir(connID, p string) (map[string]any, error) {
	conn, err := f.connFor(connID)
	if err != nil {
		return nil, err
	}
	if conn == nil {
		real := f.cleanLocal(p)
		if err := os.MkdirAll(real, 0o755); err != nil {
			return nil, newFileErr("创建目录失败: "+err.Error(), http.StatusForbidden)
		}
		return map[string]any{"path": real}, nil
	}
	if err := f.sftpOrShell(conn, func(sc *sftp.Client) error { return sc.MkdirAll(p) },
		func() error { _, e := f.remoteExec(conn, "mkdir -p -- "+shellQuote(p)); return e }); err != nil {
		return nil, err
	}
	return map[string]any{"path": p}, nil
}

func (f *termFiles) rename(connID, oldPath, newPath string) (map[string]any, error) {
	conn, err := f.connFor(connID)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(oldPath) == "" || strings.TrimSpace(newPath) == "" {
		return nil, newFileErr("路径不能为空", http.StatusBadRequest)
	}
	if conn == nil {
		a, b := f.cleanLocal(oldPath), f.cleanLocal(newPath)
		if _, serr := os.Lstat(a); serr != nil {
			return nil, newFileErr("路径不存在: "+oldPath, http.StatusNotFound)
		}
		if rerr := os.Rename(a, b); rerr != nil {
			return nil, newFileErr("重命名失败: "+rerr.Error(), http.StatusInternalServerError)
		}
		return map[string]any{"path": b}, nil
	}
	if err := f.sftpOrShell(conn, func(sc *sftp.Client) error {
		if e := sc.PosixRename(oldPath, newPath); e == nil {
			return nil
		}
		return sc.Rename(oldPath, newPath)
	}, func() error {
		_, e := f.remoteExec(conn, "mv -- "+shellQuote(oldPath)+" "+shellQuote(newPath))
		return e
	}); err != nil {
		return nil, err
	}
	return map[string]any{"path": newPath}, nil
}

func (f *termFiles) remove(connID, p string) (map[string]any, error) {
	conn, err := f.connFor(connID)
	if err != nil {
		return nil, err
	}
	if conn == nil {
		real := f.cleanLocal(p)
		if real == "/" || real == "/vol1" {
			return nil, newFileErr("禁止删除根目录", http.StatusForbidden)
		}
		st, serr := os.Lstat(real)
		if serr != nil {
			return nil, newFileErr("路径不存在: "+p, http.StatusNotFound)
		}
		if st.IsDir() {
			if rerr := os.RemoveAll(real); rerr != nil {
				return nil, newFileErr("删除失败: "+rerr.Error(), http.StatusForbidden)
			}
		} else if rerr := os.Remove(real); rerr != nil {
			return nil, newFileErr("删除失败: "+rerr.Error(), http.StatusForbidden)
		}
		return map[string]any{"path": real}, nil
	}
	trimmed := strings.TrimRight(p, "/")
	if trimmed == "" || trimmed == "/" || trimmed == "/vol1" {
		return nil, newFileErr("禁止删除根目录", http.StatusForbidden)
	}
	if err := f.sftpOrShell(conn, func(sc *sftp.Client) error {
		return sftpRemoveAll(sc, trimmed)
	}, func() error {
		_, e := f.remoteExec(conn, "rm -rf -- "+shellQuote(trimmed))
		return e
	}); err != nil {
		return nil, err
	}
	return map[string]any{"path": p}, nil
}

func sftpRemoveAll(sc *sftp.Client, p string) error {
	info, err := sc.Lstat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return newFileErr("路径不存在", http.StatusNotFound)
		}
		return err
	}
	if info.IsDir() {
		items, rerr := sc.ReadDir(p)
		if rerr != nil {
			return rerr
		}
		for _, it := range items {
			if e := sftpRemoveAll(sc, path.Join(p, it.Name())); e != nil {
				return e
			}
		}
		return sc.RemoveDirectory(p)
	}
	return sc.Remove(p)
}

func sanitizeUploadName(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	name = path.Base(name)
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." || name == "/" {
		return ""
	}
	return name
}

// upload 把 r 流式写到目录 dir 下的 fileName。
func (f *termFiles) upload(connID, dir, fileName string, r io.Reader) (map[string]any, error) {
	conn, err := f.connFor(connID)
	if err != nil {
		return nil, err
	}
	name := sanitizeUploadName(fileName)
	if name == "" {
		return nil, newFileErr("文件名无效", http.StatusBadRequest)
	}
	if conn == nil {
		realDir := f.cleanLocal(dir)
		if err := os.MkdirAll(realDir, 0o755); err != nil {
			return nil, newFileErr("目标目录不可写: "+err.Error(), http.StatusForbidden)
		}
		target := filepath.Join(realDir, name)
		tmp, terr := os.CreateTemp(realDir, ".lp-up-*")
		if terr != nil {
			return nil, newFileErr("无法写入目标目录: "+terr.Error(), http.StatusForbidden)
		}
		tmpName := tmp.Name()
		n, cerr := io.Copy(tmp, r)
		if closeErr := tmp.Close(); cerr == nil {
			cerr = closeErr
		}
		if cerr != nil {
			_ = os.Remove(tmpName)
			return nil, newFileErr("上传失败: "+cerr.Error(), http.StatusInternalServerError)
		}
		_ = os.Chmod(tmpName, 0o644)
		if rerr := os.Rename(tmpName, target); rerr != nil {
			_ = os.Remove(tmpName)
			return nil, newFileErr("保存上传文件失败: "+rerr.Error(), http.StatusInternalServerError)
		}
		return map[string]any{"path": target, "size": n}, nil
	}
	remoteDir := strings.TrimSpace(dir)
	if remoteDir == "" {
		remoteDir = "/"
	}
	remote := path.Join(remoteDir, name)
	n, err := f.remoteUpload(conn, remote, r)
	if err != nil {
		return nil, err
	}
	return map[string]any{"path": remote, "size": n}, nil
}

// openDownload 打开可下载的文件流；size=-1 表示未知（分块传输）。
func (f *termFiles) openDownload(connID, p string) (rc io.ReadCloser, size int64, name string, err error) {
	conn, err := f.connFor(connID)
	if err != nil {
		return nil, 0, "", err
	}
	if conn == nil {
		real := f.cleanLocal(p)
		st, serr := os.Stat(real)
		if serr != nil {
			if os.IsNotExist(serr) {
				return nil, 0, "", newFileErr("路径不存在: "+p, http.StatusNotFound)
			}
			return nil, 0, "", newFileErr("读取失败: "+serr.Error(), http.StatusForbidden)
		}
		if !st.Mode().IsRegular() {
			return nil, 0, "", newFileErr("不是文件", http.StatusBadRequest)
		}
		fh, oerr := os.Open(real)
		if oerr != nil {
			return nil, 0, "", newFileErr("读取失败: "+oerr.Error(), http.StatusForbidden)
		}
		return fh, st.Size(), filepath.Base(real), nil
	}
	// SFTP 优先
	client, sc, cerr := f.trySFTP(conn)
	if cerr == nil {
		st, serr := sc.Stat(p)
		if serr != nil {
			_ = sc.Close()
			_ = client.Close()
			if os.IsNotExist(serr) {
				return nil, 0, "", newFileErr("路径不存在: "+p, http.StatusNotFound)
			}
			return nil, 0, "", newFileErr("读取失败: "+serr.Error(), http.StatusInternalServerError)
		}
		if st.IsDir() {
			_ = sc.Close()
			_ = client.Close()
			return nil, 0, "", newFileErr("不是文件", http.StatusBadRequest)
		}
		fh, oerr := sc.Open(p)
		if oerr != nil {
			_ = sc.Close()
			_ = client.Close()
			return nil, 0, "", newFileErr("读取失败: "+oerr.Error(), http.StatusInternalServerError)
		}
		return &sftpDownload{Reader: fh, sc: sc, client: client}, st.Size(), path.Base(p), nil
	}
	if !errors.Is(cerr, errSFTPUnavailable) {
		return nil, 0, "", newFileErr(cerr.Error(), http.StatusBadGateway)
	}
	// 回退：SSH 里 cat 流式输出
	client, sess, perr := f.remotePipe(conn, "cat -- "+shellQuote(p))
	if perr != nil {
		_ = client.Close()
		return nil, 0, "", newFileErr(perr.Error(), http.StatusBadGateway)
	}
	stdout, gerr := sess.StdoutPipe()
	if gerr != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, 0, "", newFileErr(gerr.Error(), http.StatusBadGateway)
	}
	if serr := sess.Start("cat -- " + shellQuote(p)); serr != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, 0, "", newFileErr("读取远程文件失败: "+serr.Error(), http.StatusBadGateway)
	}
	return &sshDownload{Reader: stdout, sess: sess, client: client}, -1, path.Base(p), nil
}

type sftpDownload struct {
	io.Reader
	sc     *sftp.Client
	client *ssh.Client
}

func (d *sftpDownload) Close() error {
	_ = d.sc.Close()
	_ = d.client.Close()
	return nil
}

type sshDownload struct {
	io.Reader
	sess   *ssh.Session
	client *ssh.Client
	once   bool
}

func (d *sshDownload) Close() error {
	if !d.once {
		d.once = true
		_ = d.sess.Close()
		_ = d.client.Close()
	}
	return nil
}

/* ---------- SSH / SFTP 基础设施 ---------- */

var errSFTPUnavailable = errors.New("远端没有 SFTP 子系统")

// trySFTP 拨号并打开 SFTP。连接/认证失败直接返回该错误；子系统缺失返回 errSFTPUnavailable。
func (f *termFiles) trySFTP(conn *TermConnection) (*ssh.Client, *sftp.Client, error) {
	password, keyText, keyPass := f.conns.secrets(conn)
	client, err := dialSSH(conn, password, keyText, keyPass)
	if err != nil {
		return nil, nil, err
	}
	sc, err := sftp.NewClient(client)
	if err != nil {
		_ = client.Close()
		return nil, nil, errSFTPUnavailable
	}
	return client, sc, nil
}

// sftpOrShell 优先 SFTP，不可用时调用 shellFallback。
func (f *termFiles) sftpOrShell(conn *TermConnection, sftpFn func(*sftp.Client) error, shellFn func() error) error {
	client, sc, err := f.trySFTP(conn)
	if err == nil {
		ferr := sftpFn(sc)
		_ = sc.Close()
		_ = client.Close()
		if ferr != nil {
			return translateFileErr(ferr)
		}
		return nil
	}
	if !errors.Is(err, errSFTPUnavailable) {
		return newFileErr(err.Error(), http.StatusBadGateway)
	}
	if werr := shellFn(); werr != nil {
		return translateFileErr(werr)
	}
	return nil
}

func translateFileErr(err error) error {
	if err == nil {
		return nil
	}
	var fe *termFileError
	if errors.As(err, &fe) {
		return err
	}
	if os.IsNotExist(err) {
		return newFileErr("路径不存在", http.StatusNotFound)
	}
	if os.IsPermission(err) {
		return newFileErr("没有权限", http.StatusForbidden)
	}
	return newFileErr(strings.TrimSpace(err.Error()), http.StatusInternalServerError)
}

// remoteExec 用 SSH 在远端执行一段 sh 脚本，返回 stdout；失败时带 stderr 信息。
func (f *termFiles) remoteExec(conn *TermConnection, script string) (string, error) {
	password, keyText, keyPass := f.conns.secrets(conn)
	client, err := dialSSH(conn, password, keyText, keyPass)
	if err != nil {
		return "", newFileErr(err.Error(), http.StatusBadGateway)
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		return "", newFileErr("打开 SSH 会话失败: "+err.Error(), http.StatusBadGateway)
	}
	defer sess.Close()
	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	if err := sess.Run(script); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if ee, ok := err.(*ssh.ExitError); ok {
			// 保留 "exit status N" 前缀，方便上层区分「不存在 / 超过大小」
			if msg != "" {
				msg = fmt.Sprintf("exit status %d: %s", ee.ExitStatus(), msg)
			} else {
				msg = fmt.Sprintf("exit status %d", ee.ExitStatus())
			}
		} else if msg == "" {
			msg = err.Error()
		}
		return "", newFileErr(msg, http.StatusInternalServerError)
	}
	return stdout.String(), nil
}

// remotePipe 建一条 SSH 会话供流式管道使用；调用方负责 Close。
func (f *termFiles) remotePipe(conn *TermConnection, _ string) (*ssh.Client, *ssh.Session, error) {
	password, keyText, keyPass := f.conns.secrets(conn)
	client, err := dialSSH(conn, password, keyText, keyPass)
	if err != nil {
		return nil, nil, err
	}
	sess, err := client.NewSession()
	if err != nil {
		_ = client.Close()
		return nil, nil, err
	}
	return client, sess, nil
}

func (f *termFiles) remoteRead(conn *TermConnection, p string) ([]byte, error) {
	client, sc, cerr := f.trySFTP(conn)
	if cerr == nil {
		defer client.Close()
		defer sc.Close()
		st, serr := sc.Stat(p)
		if serr != nil {
			return nil, translateFileErr(serr)
		}
		if st.IsDir() {
			return nil, newFileErr("不是文件", http.StatusBadRequest)
		}
		if st.Size() > termFileMaxText {
			return nil, newFileErr("文件超过 2MB，请下载后编辑", http.StatusRequestEntityTooLarge)
		}
		fh, oerr := sc.Open(p)
		if oerr != nil {
			return nil, translateFileErr(oerr)
		}
		defer fh.Close()
		raw, rerr := io.ReadAll(io.LimitReader(fh, termFileMaxText+1))
		if rerr != nil {
			return nil, newFileErr("读取失败: "+rerr.Error(), http.StatusInternalServerError)
		}
		if len(raw) > termFileMaxText {
			return nil, newFileErr("文件超过 2MB，请下载后编辑", http.StatusRequestEntityTooLarge)
		}
		return raw, nil
	}
	if !errors.Is(cerr, errSFTPUnavailable) {
		return nil, newFileErr(cerr.Error(), http.StatusBadGateway)
	}
	// 回退：远端正则大小 + base64
	script := "F=" + shellQuote(p) + "; " +
		"[ -f \"$F\" ] || exit 1; " +
		"S=$(wc -c < \"$F\" | tr -d ' '); " +
		"[ \"$S\" -le " + fmt.Sprint(termFileMaxText) + " ] || exit 2; " +
		"base64 < \"$F\" | tr -d '\\n'"
	out, err := f.remoteExec(conn, script)
	if err != nil {
		if fe, ok := err.(*termFileError); ok {
			if strings.Contains(fe.msg, "exit status 1") {
				return nil, newFileErr("路径不存在: "+p, http.StatusNotFound)
			}
			if strings.Contains(fe.msg, "exit status 2") {
				return nil, newFileErr("文件超过 2MB，请下载后编辑", http.StatusRequestEntityTooLarge)
			}
		}
		return nil, err
	}
	raw, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(out))
	if derr != nil {
		return nil, newFileErr("远程文件内容解码失败", http.StatusInternalServerError)
	}
	return raw, nil
}

func (f *termFiles) remoteWrite(conn *TermConnection, p string, raw []byte) error {
	client, sc, cerr := f.trySFTP(conn)
	if cerr == nil {
		defer client.Close()
		defer sc.Close()
		if dir := path.Dir(p); dir != "" && dir != "." && dir != "/" {
			_ = sc.MkdirAll(dir)
		}
		fh, oerr := sc.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
		if oerr != nil {
			return translateFileErr(oerr)
		}
		_, werr := fh.Write(raw)
		cerr := fh.Close()
		if werr != nil {
			return newFileErr("写入远程文件失败: "+werr.Error(), http.StatusInternalServerError)
		}
		if cerr != nil {
			return newFileErr("写入远程文件失败: "+cerr.Error(), http.StatusInternalServerError)
		}
		return nil
	}
	if !errors.Is(cerr, errSFTPUnavailable) {
		return newFileErr(cerr.Error(), http.StatusBadGateway)
	}
	// 回退：远端 base64 -d（BusyBox 兼容），内容走 stdin
	password, keyText, keyPass := f.conns.secrets(conn)
	sshClient, derr := dialSSH(conn, password, keyText, keyPass)
	if derr != nil {
		return newFileErr(derr.Error(), http.StatusBadGateway)
	}
	defer sshClient.Close()
	sess, serr := sshClient.NewSession()
	if serr != nil {
		return newFileErr("打开 SSH 会话失败: "+serr.Error(), http.StatusBadGateway)
	}
	defer sess.Close()
	var stderr bytes.Buffer
	sess.Stderr = &stderr
	sess.Stdin = bytes.NewReader([]byte(base64.StdEncoding.EncodeToString(raw)))
	cmd := remoteMkdirPrefix(p) + "base64 -d > " + shellQuote(p)
	if derr := sess.Run(cmd); derr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = derr.Error()
		}
		return newFileErr(msg, http.StatusInternalServerError)
	}
	return nil
}

// remoteMkdirPrefix 生成「确保父目录存在」的前置命令。
func remoteMkdirPrefix(remote string) string {
	dir := path.Dir(remote)
	if dir == "" || dir == "." || dir == "/" {
		return ""
	}
	return "mkdir -p -- " + shellQuote(dir) + " && "
}

func (f *termFiles) remoteUpload(conn *TermConnection, remote string, r io.Reader) (int64, error) {
	client, sc, cerr := f.trySFTP(conn)
	if cerr == nil {
		defer client.Close()
		defer sc.Close()
		if dir := path.Dir(remote); dir != "" && dir != "." && dir != "/" {
			_ = sc.MkdirAll(dir)
		}
		fh, oerr := sc.OpenFile(remote, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
		if oerr != nil {
			return 0, translateFileErr(oerr)
		}
		n, werr := io.Copy(fh, r)
		closeErr := fh.Close()
		if werr != nil {
			_ = sc.Remove(remote)
			return 0, newFileErr("上传失败: "+werr.Error(), http.StatusInternalServerError)
		}
		if closeErr != nil {
			return 0, newFileErr("上传失败: "+closeErr.Error(), http.StatusInternalServerError)
		}
		return n, nil
	}
	if !errors.Is(cerr, errSFTPUnavailable) {
		return 0, newFileErr(cerr.Error(), http.StatusBadGateway)
	}
	// 回退：cat > 远端文件（目录不存在就先建）
	sshClient, sess, perr := f.remotePipe(conn, remote)
	if perr != nil {
		return 0, newFileErr(perr.Error(), http.StatusBadGateway)
	}
	defer sshClient.Close()
	defer sess.Close()
	stdin, ierr := sess.StdinPipe()
	if ierr != nil {
		return 0, newFileErr("打开上传管道失败: "+ierr.Error(), http.StatusInternalServerError)
	}
	var stderr bytes.Buffer
	sess.Stderr = &stderr
	cmd := remoteMkdirPrefix(remote) + "cat > " + shellQuote(remote)
	if derr := sess.Start(cmd); derr != nil {
		return 0, newFileErr("上传失败: "+derr.Error(), http.StatusBadGateway)
	}
	n, werr := io.Copy(stdin, r)
	_ = stdin.Close()
	waitErr := sess.Wait()
	if werr != nil {
		return 0, newFileErr("上传失败: "+werr.Error(), http.StatusInternalServerError)
	}
	if waitErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = waitErr.Error()
		}
		return 0, newFileErr(msg, http.StatusInternalServerError)
	}
	return n, nil
}

// remoteListSh 是无 SFTP 时的列目录回退：纯 POSIX sh + 逐行前缀协议，
// 兼容 BusyBox / 老路由器；优先 GNU/BusyBox 的 find -printf，否则退回循环 + wc/stat。
func (f *termFiles) remoteListSh(conn *TermConnection, p string) (string, []termFileEntry, error) {
	script := `cd ` + shellQuote(p) + ` 2>/dev/null || exit 1
printf 'P\t%s\n' "$(pwd -P 2>/dev/null || pwd)"
if find . -maxdepth 1 -mindepth 1 -printf '' >/dev/null 2>&1; then
  find . -maxdepth 1 -mindepth 1 -printf 'E\t%y\t%s\t%T@\t%m\t%f\n' 2>/dev/null
else
  S=0
  stat -c '%Y %a' . >/dev/null 2>&1 && S=1
  for f in * .[!.]* ..?*; do
    [ -e "$f" ] || [ -L "$f" ] || continue
    if [ -L "$f" ]; then t=l; elif [ -d "$f" ]; then t=d; else t=f; fi
    if [ "$t" = f ]; then sz=$(wc -c < "./$f" 2>/dev/null | tr -d ' \t\r\n'); else sz=0; fi
    mt=0; md=0
    if [ "$S" = 1 ]; then set -- $(stat -c '%Y %a' "./$f" 2>/dev/null); mt=${1:-0}; md=${2:-0}; fi
    printf 'E\t%s\t%s\t%s\t%s\t%s\n' "$t" "$sz" "$mt" "$md" "$f"
  done
fi`
	out, err := f.remoteExec(conn, script)
	if err != nil {
		return "", nil, newFileErr("无法读取远程目录: "+p, http.StatusBadGateway)
	}
	realPath := ""
	var entries []termFileEntry
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.HasPrefix(line, "P\t") {
			realPath = line[2:]
			continue
		}
		if !strings.HasPrefix(line, "E\t") {
			continue
		}
		parts := strings.SplitN(line[2:], "\t", 5)
		if len(parts) < 5 {
			continue
		}
		e := termFileEntry{Name: parts[4], Type: "f"}
		switch parts[0] {
		case "d":
			e.Type = "d"
		case "l":
			e.Type = "l"
		}
		if n, e1 := parseInt64(parts[1]); e1 == nil {
			e.Size = n
		}
		if v, e2 := parseFloat(parts[2]); e2 == nil {
			e.Mtime = int64(v)
		}
		if m, e3 := parseOctal(parts[3]); e3 == nil {
			e.Mode = uint32(m)
			e.Perm = permString(os.FileMode(m))
		}
		entries = append(entries, e)
	}
	if realPath == "" {
		return "", nil, newFileErr("无法读取远程目录: "+p, http.StatusBadGateway)
	}
	sortEntries(entries)
	return realPath, entries, nil
}

func parseInt64(s string) (int64, error) {
	var n int64
	if s == "" {
		return 0, errors.New("empty")
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, errors.New("bad int")
		}
		n = n*10 + int64(r-'0')
	}
	return n, nil
}

func parseFloat(s string) (float64, error) {
	// mtime 可能是 1712345678 或 1712345678.123，只取整数秒部分
	if i := strings.IndexByte(s, '.'); i >= 0 {
		s = s[:i]
	}
	n, err := parseInt64(s)
	return float64(n), err
}

func parseOctal(s string) (int64, error) {
	if s == "" {
		return 0, errors.New("empty")
	}
	var n int64
	for _, r := range s {
		if r < '0' || r > '7' {
			return 0, errors.New("bad octal")
		}
		n = n*8 + int64(r-'0')
	}
	return n, nil
}

// listDir 统一入口。
func (f *termFiles) listDir(connID, p string) (map[string]any, error) {
	conn, err := f.connFor(connID)
	if err != nil {
		return nil, err
	}
	if conn == nil {
		real, entries, lerr := f.listLocal(p)
		if lerr != nil {
			return nil, lerr
		}
		parent := filepath.Dir(real)
		if real == "/" || real == string(filepath.Separator) {
			parent = real
		}
		return map[string]any{"path": real, "parent": parent, "entries": entries}, nil
	}
	if strings.TrimSpace(p) == "" {
		p = strings.TrimSpace(conn.Cwd)
		if p == "" {
			p = "/"
		}
	}
	client, sc, cerr := f.trySFTP(conn)
	if cerr == nil {
		defer client.Close()
		defer sc.Close()
		real, rerr := sc.RealPath(p)
		if rerr != nil {
			real = p
		}
		infos, rerr := sc.ReadDir(p)
		if rerr != nil {
			if os.IsNotExist(rerr) {
				return nil, newFileErr("路径不存在: "+p, http.StatusNotFound)
			}
			return nil, newFileErr("无法读取远程目录: "+rerr.Error(), http.StatusBadGateway)
		}
		entries := make([]termFileEntry, 0, len(infos))
		for _, info := range infos {
			e := termFileEntry{
				Name:  info.Name(),
				Size:  info.Size(),
				Mtime: info.ModTime().Unix(),
				Mode:  uint32(info.Mode().Perm()),
				Perm:  permString(info.Mode()),
			}
			switch {
			case info.Mode()&os.ModeSymlink != 0:
				e.Type = "l"
				if target, lerr := sc.ReadLink(path.Join(p, info.Name())); lerr == nil {
					e.LinkTo = target
				}
			case info.IsDir():
				e.Type = "d"
			default:
				e.Type = "f"
			}
			entries = append(entries, e)
		}
		sortEntries(entries)
		return map[string]any{"path": real, "parent": path.Dir(real), "entries": entries}, nil
	}
	if !errors.Is(cerr, errSFTPUnavailable) {
		return nil, newFileErr(cerr.Error(), http.StatusBadGateway)
	}
	real, entries, lerr := f.remoteListSh(conn, p)
	if lerr != nil {
		return nil, lerr
	}
	parent := path.Dir(real)
	return map[string]any{"path": real, "parent": parent, "entries": entries}, nil
}

package main

// Web 终端：浏览器 ↔ WebSocket ↔ 会话 ↔ PTY / SSH / Telnet。
//
// 关键点是「会话保持」：WebSocket 断掉（关页面、手机锁屏、切网络、Wi-Fi 掉线）
// 不销毁 shell，只把连接解绑；重新打开页面时按 sid 接回去，先补发最近的输出，
// 再接着实时推。断开超过 keepMin 分钟才真正回收。
//
// 会话可以同时被多个页面/标签观看（多个 WebSocket 订阅同一会话），
// 所有输出按原顺序广播；每个会话保留最近 512KB 的原始字节用于重连回放。
// 传输格式与原来的 fn-webterm 一致：服务端发 JSON 文本帧
// （attach / output(base64) / status / error），客户端发 JSON
// （input(base64) / resize / ping / detach）。

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const termScrollback = 512 << 10 // 每个会话保留的最近输出

type termSession struct {
	id      string
	connID  string
	kind    string // local | ssh | telnet
	title   string
	created time.Time

	mu       sync.Mutex
	lastUsed time.Time
	rows     uint16
	cols     uint16
	buf      []byte
	// 备用屏幕（vim / top / less / tmux 等全屏 TUI）追踪：
	// 进入备用屏后只回放进入之后的内容，并在前面补上重新进入备用屏的序列。
	alt      bool
	altStart int
	in       io.Writer
	viewers  map[*wsConn]struct{}
	exited       bool
	exitCode     int
	exitMsg      string
	exitNotified bool // 是否已经把 status(alive=false) 写给观看者

	resizeFn func(rows, cols uint16)
	onExit   func() // 关 pty、杀进程、断开 ssh；只会执行一次
	exitOnce sync.Once
}

type termHub struct {
	mu    sync.Mutex
	list  map[string]*termSession
	logs  *LogBuffer
	conns *termConnStore // 解密 SSH 凭据用，在 NewApp 里注入
}

func newTermHub(logs *LogBuffer) *termHub {
	return &termHub{list: map[string]*termSession{}, logs: logs}
}

func newTermID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b[:])
}

/* ---------- 会话本体 ---------- */

func jsonText(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func outputFrame(p []byte) []byte {
	return jsonText(map[string]any{
		"type": "output",
		"b64":  base64.StdEncoding.EncodeToString(p),
	})
}

// appendOut 把终端输出追加进回放缓冲，顺带推给所有观看者。
// 写连接放在锁内，保证「回放快照 + 后续实时数据」不会乱序。
func (s *termSession) appendOut(p []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buf = append(s.buf, p...)
	// 追踪备用屏幕切换（以本块中最后一次切换为准）
	if len(p) > 0 {
		base := len(s.buf) - len(p)
		last, entering := -1, false
		if i := bytes.LastIndex(p, []byte("\x1b[?1049h")); i > last {
			last, entering = i, true
		}
		if i := bytes.LastIndex(p, []byte("\x1b[?47h")); i > last {
			last, entering = i, true
		}
		if i := bytes.LastIndex(p, []byte("\x1b[?1049l")); i > last {
			last, entering = i, false
		}
		if i := bytes.LastIndex(p, []byte("\x1b[?47l")); i > last {
			last, entering = i, false
		}
		if last >= 0 {
			if entering {
				s.alt = true
				s.altStart = base + last
			} else {
				s.alt = false
				s.altStart = 0
			}
		}
	}
	if len(s.buf) > termScrollback {
		drop := len(s.buf) - termScrollback
		s.buf = append(s.buf[:0], s.buf[drop:]...)
		if s.altStart > 0 {
			s.altStart -= drop
			if s.altStart < 0 {
				s.altStart = 0
			}
		}
	}
	if len(s.viewers) == 0 {
		return
	}
	frame := outputFrame(p)
	for ws := range s.viewers {
		ws.setWriteDeadline(10 * time.Second)
		if err := ws.WriteMessage(wsText, frame); err != nil {
			delete(s.viewers, ws)
			_ = ws.Close()
		}
	}
	if len(s.viewers) == 0 {
		s.lastUsed = time.Now()
	}
}

// attach 把连接接到会话上并补发历史输出。会话已结束或写失败返回 false。
// 所有写操作都在持锁状态下完成，避免和 appendOut 交叉导致回放乱序。
func (s *termSession) attach(ws *wsConn, rows, cols uint16) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.exited {
		return false
	}
	if s.viewers == nil {
		s.viewers = map[*wsConn]struct{}{}
	}
	if rows > 0 && cols > 0 && (rows != s.rows || cols != s.cols) {
		s.rows, s.cols = rows, cols
		if s.resizeFn != nil {
			s.resizeFn(rows, cols)
		}
	}
	s.viewers[ws] = struct{}{}
	s.lastUsed = time.Now()

	info := s.infoLocked()
	replay := s.buf
	prefix := []byte(nil)
	if s.alt {
		start := s.altStart
		if start < 0 || start > len(replay) {
			start = 0
		}
		replay = replay[start:]
		prefix = []byte("\x1b[?1049h\x1b[2J")
	}
	ws.setWriteDeadline(10 * time.Second)
	if err := ws.WriteMessage(wsText, jsonText(map[string]any{"type": "attach", "session": info})); err != nil {
		delete(s.viewers, ws)
		return false
	}
	if len(replay) > 0 || len(prefix) > 0 {
		out := make([]byte, 0, len(prefix)+len(replay))
		out = append(out, prefix...)
		out = append(out, replay...)
		if err := ws.WriteMessage(wsText, outputFrame(out)); err != nil {
			delete(s.viewers, ws)
			return false
		}
	}
	if err := ws.WriteMessage(wsText, []byte(`{"type":"status","alive":true}`)); err != nil {
		delete(s.viewers, ws)
		return false
	}
	return true
}

func (s *termSession) detach(ws *wsConn) {
	s.mu.Lock()
	if _, ok := s.viewers[ws]; ok {
		delete(s.viewers, ws)
		s.lastUsed = time.Now()
	}
	s.mu.Unlock()
}

func (s *termSession) write(p []byte) {
	s.mu.Lock()
	in := s.in
	s.mu.Unlock()
	if in == nil {
		return
	}
	if _, err := in.Write(p); err != nil && !errors.Is(err, io.ErrClosedPipe) {
		// shell 已经退出，等 pump 收尾，这里不重复报错
	}
}

func (s *termSession) resize(rows, cols uint16) {
	if rows == 0 || cols == 0 || rows > 500 || cols > 1000 {
		return
	}
	s.mu.Lock()
	s.rows, s.cols = rows, cols
	fn := s.resizeFn
	s.mu.Unlock()
	if fn != nil {
		fn(rows, cols)
	}
}

// finish 标记会话结束，把 status(alive=false) 推给所有观看者。
// 这里不主动关闭 WebSocket：前端收到 status 后停在「会话已结束」，
// 若贸然断开它会触发自动重连、在后台不断新建会话。
// 写帧在持锁状态下完成，保证和 close() 不会出现「连接已关、状态没发出去」的竞态。
func (s *termSession) finish(code int, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.exited {
		return
	}
	s.exited = true
	s.exitCode = code
	s.exitMsg = msg
	s.exitNotified = true
	frame := jsonText(map[string]any{"type": "status", "alive": false, "exit_code": code})
	for ws := range s.viewers {
		ws.setWriteDeadline(5 * time.Second)
		_ = ws.WriteMessage(wsText, frame)
	}
}

func (s *termSession) close() {
	s.exitOnce.Do(func() {
		if s.onExit != nil {
			s.onExit()
		}
	})
	s.mu.Lock()
	s.exited = true
	viewers := s.viewers
	s.viewers = nil
	notify := !s.exitNotified
	s.exitNotified = true
	code := s.exitCode
	s.mu.Unlock()
	if notify {
		// 被手动结束或被回收时也告诉前端一声，避免它以为是掉线而自动重连
		frame := jsonText(map[string]any{"type": "status", "alive": false, "exit_code": code})
		for ws := range viewers {
			ws.setWriteDeadline(5 * time.Second)
			_ = ws.WriteMessage(wsText, frame)
		}
	}
	for ws := range viewers {
		_ = ws.Close()
	}
}

func (s *termSession) infoLocked() map[string]any {
	label := s.title
	return map[string]any{
		"sid":         s.id,
		"conn_id":     s.connID,
		"label":       label,
		"kind":        s.kind,
		"alive":       !s.exited,
		"created":     s.created.Unix(),
		"last_active": s.lastUsed.Unix(),
		"cols":        s.cols,
		"rows":        s.rows,
		"alt_screen":  s.alt,
		"exit_code":   s.exitCode,
		"viewers":     len(s.viewers),
		// 兼容旧字段名
		"id":       s.id,
		"title":    s.title,
		"attached": len(s.viewers) > 0,
		"exited":   s.exited,
	}
}

func (s *termSession) info() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.infoLocked()
}

/* ---------- 会话管理 ---------- */

func (h *termHub) get(id string) *termSession {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.list[id]
}

func (h *termHub) add(s *termSession) {
	h.mu.Lock()
	h.list[s.id] = s
	h.mu.Unlock()
}

func (h *termHub) remove(id string) {
	h.mu.Lock()
	s := h.list[id]
	delete(h.list, id)
	h.mu.Unlock()
	if s != nil {
		s.close()
	}
}

func (h *termHub) snapshot() []map[string]any {
	h.mu.Lock()
	items := make([]*termSession, 0, len(h.list))
	for _, s := range h.list {
		items = append(items, s)
	}
	h.mu.Unlock()
	sort.Slice(items, func(i, j int) bool { return items[i].created.Before(items[j].created) })
	out := make([]map[string]any, 0, len(items))
	for _, s := range items {
		out = append(out, s.info())
	}
	return out
}

func (h *termHub) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.list)
}

// closeAll 在进程退出时关掉所有终端，避免 shell 子进程变成孤儿。
func (h *termHub) closeAll() {
	h.mu.Lock()
	ids := make([]string, 0, len(h.list))
	for id := range h.list {
		ids = append(ids, id)
	}
	h.mu.Unlock()
	for _, id := range ids {
		h.remove(id)
	}
}

// reapIdle 回收长时间没人接的会话，以及已经退出的会话。
func (h *termHub) reapIdle(keep time.Duration) {
	now := time.Now()
	type victim struct {
		id  string
		why string
	}
	var dead []victim
	h.mu.Lock()
	for id, s := range h.list {
		s.mu.Lock()
		idle := len(s.viewers) == 0 && now.Sub(s.lastUsed) > keep
		exited := s.exited && len(s.viewers) == 0
		s.mu.Unlock()
		if exited {
			dead = append(dead, victim{id, "已退出"})
		} else if idle {
			dead = append(dead, victim{id, "空闲超时"})
		}
	}
	h.mu.Unlock()
	for _, v := range dead {
		h.remove(v.id)
		h.logs.Infof("终端会话已回收（%s）：%s", v.why, v.id)
	}
}

// evictOldest 在会话数到达上限时腾一个位置：只回收最老的、没人接的会话，
// 已经在用的连接不动。没有可回收的就返回 false。
func (h *termHub) evictOldest() bool {
	h.mu.Lock()
	var oldest *termSession
	for _, s := range h.list {
		s.mu.Lock()
		free := len(s.viewers) == 0
		s.mu.Unlock()
		if !free {
			continue
		}
		if oldest == nil || s.created.Before(oldest.created) {
			oldest = s
		}
	}
	h.mu.Unlock()
	if oldest == nil {
		return false
	}
	h.remove(oldest.id)
	h.logs.Infof("终端会话数已满，回收最早的空闲会话：%s（%s）", oldest.title, oldest.id)
	return true
}

// pump 把会话输出搬进缓冲，读到 EOF 就收尾。
func (h *termHub) pump(s *termSession, src io.Reader, label string, waitExit func() int) {
	buf := make([]byte, 32768)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			s.appendOut(buf[:n])
		}
		if err != nil {
			break
		}
	}
	code := 0
	if waitExit != nil {
		code = waitExit()
	}
	s.finish(code, "会话已结束")
	h.logs.Infof("终端会话结束：%s（%s）", label, s.id)
}

// connLabel 是会话列表里显示的名字。
func connLabel(c *TermConnection) string {
	if n := strings.TrimSpace(c.Name); n != "" {
		return n
	}
	switch c.Type {
	case "ssh", "telnet":
		u := c.User
		if u == "" {
			u = "root"
		}
		return fmt.Sprintf("%s@%s", u, c.Host)
	case "local":
		if s := strings.TrimSpace(c.Shell); s != "" {
			return s
		}
		return "本机 Shell"
	}
	return "终端"
}

/* ---------- 会话创建 ---------- */

// splitArgs 把 "/bin/bash -l" 这类 shell 字符串拆成 argv，支持单双引号与反斜杠。
func splitArgs(line string) []string {
	var (
		out   []string
		cur   strings.Builder
		quote byte
		has   bool
	)
	flush := func() {
		if has {
			out = append(out, cur.String())
			cur.Reset()
			has = false
		}
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else if c == '\\' && quote == '"' && i+1 < len(line) {
				i++
				cur.WriteByte(line[i])
			} else {
				cur.WriteByte(c)
			}
			has = true
		case c == '\'' || c == '"':
			quote = c
			has = true
		case c == '\\' && i+1 < len(line):
			i++
			cur.WriteByte(line[i])
			has = true
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			flush()
		default:
			cur.WriteByte(c)
			has = true
		}
	}
	flush()
	return out
}

func (h *termHub) createLocal(c *TermConnection, rows, cols uint16) (*termSession, error) {
	shellStr := strings.TrimSpace(c.Shell)
	if shellStr == "" {
		sh := detectShells()
		if len(sh) == 0 {
			return nil, errors.New("本机找不到可用的 shell")
		}
		shellStr = sh[0]
	}
	argv := splitArgs(shellStr)
	if len(argv) == 0 {
		return nil, errors.New("shell 命令为空")
	}

	cmd, ptmx, err := startShell(argv, strings.TrimSpace(c.User), rows, cols)
	if err != nil {
		return nil, err
	}
	var (
		waitOnce sync.Once
		code     int
	)
	waitFn := func() int {
		waitOnce.Do(func() {
			err := cmd.Wait()
			if err == nil {
				code = 0
				return
			}
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = ee.ExitCode()
			} else if cmd.ProcessState != nil {
				code = cmd.ProcessState.ExitCode()
			}
		})
		return code
	}
	title := connLabel(c)
	s := &termSession{
		id: newTermID(), connID: c.ID, kind: "local", title: title, created: time.Now(),
		lastUsed: time.Now(), rows: rows, cols: cols, in: ptmx,
		resizeFn: func(r, cc uint16) { resizePTY(ptmx, r, cc) },
		onExit: func() {
			_ = ptmx.Close()
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			waitFn()
		},
	}
	h.add(s)
	go h.pump(s, ptmx, title, waitFn)
	return s, nil
}

func (h *termHub) createSSH(c *TermConnection, rows, cols uint16) (*termSession, error) {
	if h.conns == nil {
		return nil, errors.New("连接存储未初始化")
	}
	password, keyText, keyPass := h.conns.secrets(c)
	st, err := startSSHConn(c, password, keyText, keyPass, rows, cols)
	if err != nil {
		return nil, err
	}
	title := connLabel(c)
	s := &termSession{
		id: newTermID(), connID: c.ID, kind: "ssh", title: title, created: time.Now(),
		lastUsed: time.Now(), rows: rows, cols: cols, in: st.stdin,
		resizeFn: st.resize,
		onExit:   st.close,
	}
	h.add(s)
	go h.pump(s, st.stdout, "ssh "+title, nil)
	return s, nil
}

func (h *termHub) createTelnet(c *TermConnection, rows, cols uint16) (*termSession, error) {
	st, err := startTelnet(c.Host, c.Port, rows, cols)
	if err != nil {
		return nil, err
	}
	title := connLabel(c)
	s := &termSession{
		id: newTermID(), connID: c.ID, kind: "telnet", title: title, created: time.Now(),
		lastUsed: time.Now(), rows: rows, cols: cols, in: st,
		resizeFn: st.resize,
		onExit:   st.close,
	}
	h.add(s)
	go h.pump(s, st.outR, "telnet "+title, nil)
	return s, nil
}

func (h *termHub) createFromConn(c *TermConnection, rows, cols uint16) (*termSession, error) {
	if c == nil {
		return nil, errors.New("连接不存在")
	}
	switch c.Type {
	case "local":
		return h.createLocal(c, rows, cols)
	case "ssh":
		return h.createSSH(c, rows, cols)
	case "telnet":
		return h.createTelnet(c, rows, cols)
	default:
		return nil, fmt.Errorf("不支持的连接类型: %s", c.Type)
	}
}

/* ---------- 访问控制辅助 ---------- */

// termAllowed 检查总开关与来源限制。终端等于面板后的 root shell，
// 默认只允许内网来源打开，公网来源一律 403。
//
// 来源必须用 realClientIP：面板挂在反代后面时，连上来的永远是 127.0.0.1，
// 直接看 RemoteAddr 会把「公网访问」错判成「内网」，这一项形同虚设。
func (a *App) termAllowed(w http.ResponseWriter, r *http.Request) bool {
	cfg := a.Config()
	if !cfg.Term.Enable {
		termFail(w, http.StatusForbidden, "终端功能已关闭，请在设置里打开")
		return false
	}
	if cfg.Term.LANOnly && !isLANAddr(realClientIP(r)) {
		termFail(w, http.StatusForbidden, "终端只允许内网访问；要在公网用请关掉「仅内网」")
		return false
	}
	return true
}

// hostOnly 取 host[:port] 里的主机名，小写、去端口、去结尾点、去 IPv6 方括号。
func hostOnly(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if hp, _, err := net.SplitHostPort(h); err == nil {
		h = hp
	}
	return strings.TrimSuffix(strings.Trim(h, "[]"), ".")
}

// originOK 校验 WebSocket 升级请求的 Origin。
//
// 不带 Origin 的（命令行工具、同源的老客户端）放行；带了的必须和当前访问
// 的域名一致——否则就是别的站点的页面在替用户发起连接（跨站 WebSocket 劫持）。
// 面板在反代后面时 Host 被改写成 127.0.0.1:18080，真域名在 X-Forwarded-Host，
// 所以回环连接优先看后者。
func originOK(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	want := r.Host
	if isLocalAddr(r.RemoteAddr) {
		if fh := r.Header.Get("X-Forwarded-Host"); fh != "" {
			want = fh
		}
	}
	return strings.EqualFold(hostOnly(u.Host), hostOnly(want))
}

// normalizeTerm 校验终端与唤醒配置。放在 config.go 的 Normalize 里调用。
func (c *Config) normalizeTerm() error {
	if c.Term.KeepMin < 0 {
		c.Term.KeepMin = 0
	}
	if c.Term.KeepMin > 24*60 {
		c.Term.KeepMin = 24 * 60
	}
	if c.Term.MaxSessions <= 0 {
		c.Term.MaxSessions = 4
	}
	if c.Term.MaxSessions > 16 {
		c.Term.MaxSessions = 16
	}
	c.Term.Shell = strings.TrimSpace(c.Term.Shell)
	seen := map[string]bool{}
	for i := range c.Term.SSH {
		s := &c.Term.SSH[i]
		s.Name = strings.TrimSpace(s.Name)
		s.Host = strings.TrimSpace(s.Host)
		s.User = strings.TrimSpace(s.User)
		s.KeyPath = strings.TrimSpace(s.KeyPath)
		s.Auth = strings.TrimSpace(s.Auth)
		if s.Name == "" {
			s.Name = s.Host
		}
		if s.Host == "" {
			return fmt.Errorf("第 %d 条 SSH 连接没有填主机", i+1)
		}
		if seen[s.Name] {
			return fmt.Errorf("SSH 连接名称重复: %s", s.Name)
		}
		seen[s.Name] = true
		if s.Port <= 0 || s.Port > 65535 {
			s.Port = 22
		}
		if s.User == "" {
			s.User = "root"
		}
		if s.Auth != "key" {
			s.Auth = "password"
		}
		if s.Auth == "key" && s.KeyPath == "" {
			return fmt.Errorf("SSH 连接「%s」选了私钥认证但没填私钥路径", s.Name)
		}
	}
	for i := range c.WOL.Devices {
		d := &c.WOL.Devices[i]
		d.Name = strings.TrimSpace(d.Name)
		d.Broadcast = strings.TrimSpace(d.Broadcast)
		d.ProbeIP = strings.TrimSpace(d.ProbeIP)
		if d.Name == "" {
			d.Name = fmt.Sprintf("设备 %d", i+1)
		}
		var macs []string
		for _, m := range d.MACs {
			if m = strings.TrimSpace(m); m != "" {
				if _, err := net.ParseMAC(m); err != nil {
					return fmt.Errorf("设备「%s」的 MAC 无效: %s", d.Name, m)
				}
				macs = append(macs, m)
			}
		}
		if len(macs) == 0 {
			return fmt.Errorf("设备「%s」没有填 MAC", d.Name)
		}
		d.MACs = macs
	}
	return nil
}

package main

// 终端面板（原 fn-webterm 的全部能力）的 HTTP / WebSocket 接口：
//   - 连接管理：/api/term/connections
//   - 会话管理：/api/term/sessions、/api/term/sessions/close
//   - 终端数据：/api/term/ws（JSON 帧，支持多观看者、断线重连回放）
//   - 文件管理：/api/term/files[...]（本机 + SSH/SFTP，含回退）
//   - 应用锁　：/api/term/auth/status|login|setup|logout
//
// 所有接口在面板登录（authed）之后再套一层应用锁（termGated），
// 未解锁时返回 401，前端据此弹出锁屏。

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

/* ---------- 通用应答 ---------- */

func termOK(w http.ResponseWriter, code int, m map[string]any) {
	out := map[string]any{"ok": true}
	for k, v := range m {
		out[k] = v
	}
	writeJSON(w, code, out)
}

func termFail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"ok": false, "error": msg})
}

func writeTermErr(w http.ResponseWriter, err error) {
	if err == nil {
		termFail(w, http.StatusInternalServerError, "未知错误")
		return
	}
	code := http.StatusInternalServerError
	var fe *termFileError
	if errors.As(err, &fe) && fe.code > 0 {
		code = fe.code
	}
	termFail(w, code, err.Error())
}

// termGated 在面板登录之后校验应用锁 token；不算 API 的静态资源不经过这里。
func (a *App) termGated(fn http.HandlerFunc) http.HandlerFunc {
	return a.authed(func(w http.ResponseWriter, r *http.Request) {
		if a.termAccess.Enabled() {
			tok := requestTermToken(r.Header.Get, r.URL.Query().Get)
			if !a.termAuth.Valid(tok) {
				termFail(w, http.StatusUnauthorized, "应用已锁定，请输入访问密码")
				return
			}
		}
		fn(w, r)
	})
}

/* ---------- 应用锁 ---------- */

type termPwReq struct {
	Password        string `json:"password"`
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
	Remove          bool   `json:"remove"`
}

func decodeSmallJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	if err := dec.Decode(dst); err != nil {
		termFail(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return false
	}
	return true
}

func (a *App) handleTermAuthStatus(w http.ResponseWriter, r *http.Request) {
	enabled := a.termAccess.Enabled()
	unlocked := !enabled
	if enabled {
		unlocked = a.termAuth.Valid(requestTermToken(r.Header.Get, r.URL.Query().Get))
	}
	termOK(w, http.StatusOK, map[string]any{"enabled": enabled, "unlocked": unlocked})
}

func (a *App) handleTermAuthLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		termFail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req termPwReq
	if !decodeSmallJSON(w, r, &req) {
		return
	}
	if !a.termAccess.Enabled() {
		termOK(w, http.StatusOK, map[string]any{"enabled": false, "token": ""})
		return
	}
	if sec := a.termAuth.WaitSeconds(); sec > 0 {
		termFail(w, http.StatusTooManyRequests, fmt.Sprintf("尝试次数过多，请 %d 秒后再试", sec))
		return
	}
	if !a.termAccess.Verify(req.Password) {
		a.termAuth.RecordFail()
		termFail(w, http.StatusUnauthorized, "密码错误")
		return
	}
	a.termAuth.ResetFail()
	termOK(w, http.StatusOK, map[string]any{"enabled": true, "token": a.termAuth.Issue()})
}

func (a *App) handleTermAuthSetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		termFail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req termPwReq
	if !decodeSmallJSON(w, r, &req) {
		return
	}
	// 已开启保护时，修改或关闭都必须验证当前密码
	if a.termAccess.Enabled() && !a.termAccess.Verify(req.CurrentPassword) {
		termFail(w, http.StatusForbidden, "当前密码不正确")
		return
	}
	if req.Remove {
		a.termAccess.Clear()
		a.termAuth.RevokeAll()
		a.termAuth.ResetFail()
		a.logs.Infof("终端应用锁已关闭")
		termOK(w, http.StatusOK, map[string]any{"enabled": false, "token": ""})
		return
	}
	if err := a.termAccess.SetPassword(req.NewPassword); err != nil {
		termFail(w, http.StatusBadRequest, err.Error())
		return
	}
	// 改密后让所有旧 token 失效，只发新 token 给当前页面
	a.termAuth.RevokeAll()
	a.termAuth.ResetFail()
	a.logs.Infof("终端应用锁密码已更新")
	termOK(w, http.StatusOK, map[string]any{"enabled": true, "token": a.termAuth.Issue()})
}

func (a *App) handleTermAuthLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		termFail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if tok := requestTermToken(r.Header.Get, r.URL.Query().Get); tok != "" {
		a.termAuth.Revoke(tok)
	}
	termOK(w, http.StatusOK, nil)
}

func (a *App) handleTermHealthz(w http.ResponseWriter, r *http.Request) {
	termOK(w, http.StatusOK, nil)
}

/* ---------- 连接管理 ---------- */

func (a *App) handleTermConnections(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		termOK(w, http.StatusOK, map[string]any{"connections": a.termConns.list()})

	case http.MethodPost:
		var in termConnInput
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		if err := dec.Decode(&in); err != nil {
			termFail(w, http.StatusBadRequest, "请求体不是合法 JSON")
			return
		}
		pub, err := a.termConns.save(&in)
		if err != nil {
			termFail(w, http.StatusBadRequest, err.Error())
			return
		}
		a.logs.Infof("终端连接已保存：%s（%s，%s）", pub.Name, pub.ID, pub.Type)
		termOK(w, http.StatusOK, map[string]any{"connection": pub})

	case http.MethodDelete:
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if err := a.termConns.remove(id); err != nil {
			termFail(w, http.StatusBadRequest, err.Error())
			return
		}
		a.logs.Infof("终端连接已删除：%s", id)
		termOK(w, http.StatusOK, nil)

	default:
		termFail(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

/* ---------- 会话管理 ---------- */

// newTermSession 按连接 ID 建一个终端会话，复用与旧接口一致的会话数上限与回收策略。
func (a *App) newTermSession(connID string, rows, cols uint16) (*termSession, error) {
	if connID == "" {
		connID = "local"
	}
	c := a.termConns.get(connID)
	if c == nil {
		return nil, fmt.Errorf("连接不存在: %s", connID)
	}
	cfg := a.Config()
	// 本机连接没单独指定 shell 时用设置页的默认 shell
	if c.Type == "local" && strings.TrimSpace(c.Shell) == "" && strings.TrimSpace(cfg.Term.Shell) != "" {
		cp := *c
		cp.Shell = cfg.Term.Shell
		c = &cp
	}
	if max := cfg.Term.MaxSessions; max > 0 && a.term.count() >= max {
		// 先腾一个空闲会话出来，还满就拒绝
		a.term.evictOldest()
		if a.term.count() >= max {
			return nil, fmt.Errorf("会话数已达上限 %d，先关掉不用的会话", max)
		}
	}
	s, err := a.term.createFromConn(c, rows, cols)
	if err != nil {
		return nil, err
	}
	a.logs.Infof("终端会话已创建：%s（%s，%s）", s.title, s.id, s.kind)
	return s, nil
}

func (a *App) handleTermSessions(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		termOK(w, http.StatusOK, map[string]any{"sessions": a.term.snapshot()})

	case http.MethodPost:
		var req struct {
			ConnID string `json:"conn_id"`
			Conn   string `json:"conn"`
			Rows   uint16 `json:"rows"`
			Cols   uint16 `json:"cols"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14))
		if err := dec.Decode(&req); err != nil {
			termFail(w, http.StatusBadRequest, "请求体不是合法 JSON")
			return
		}
		id := req.ConnID
		if id == "" {
			id = req.Conn
		}
		rows, cols := req.Rows, req.Cols
		if rows == 0 {
			rows = 24
		}
		if cols == 0 {
			cols = 80
		}
		s, err := a.newTermSession(id, rows, cols)
		if err != nil {
			termFail(w, http.StatusBadGateway, err.Error())
			return
		}
		termOK(w, http.StatusOK, map[string]any{"session": s.info()})

	case http.MethodDelete:
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			id = strings.TrimSpace(r.URL.Query().Get("sid"))
		}
		if a.term.get(id) == nil {
			termFail(w, http.StatusNotFound, "会话不存在")
			return
		}
		a.term.remove(id)
		a.logs.Infof("终端会话已手动关闭：%s", id)
		termOK(w, http.StatusOK, nil)

	default:
		termFail(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (a *App) handleTermSessionClose(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		termFail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		SID string `json:"sid"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<12)).Decode(&req)
	id := strings.TrimSpace(req.SID)
	if id == "" {
		id = strings.TrimSpace(r.URL.Query().Get("sid"))
	}
	if id == "" {
		termFail(w, http.StatusBadRequest, "缺少会话 ID")
		return
	}
	if a.term.get(id) == nil {
		termFail(w, http.StatusNotFound, "会话不存在")
		return
	}
	a.term.remove(id)
	a.logs.Infof("终端会话已手动关闭：%s", id)
	termOK(w, http.StatusOK, nil)
}

/* ---------- 终端 WebSocket（JSON 帧） ---------- */

// handleTermStream 接管 /api/term/ws：
//   - 带 sid 且会话存在：接回原会话并回放最近输出；
//   - 否则用 conn 指定的连接新建一个会话（缺省为 local）。
//
// 客户端 JSON：input（base64 或纯文本）、resize、ping、detach；
// 服务端 JSON：attach、output（b64）、status、error。
func (a *App) handleTermStream(w http.ResponseWriter, r *http.Request) {
	if !a.termAllowed(w, r) {
		return
	}
	if !originOK(r) {
		a.logs.Warnf("终端 WebSocket 被跨站请求拦截，来源 %s，Origin %q", realClientIP(r), r.Header.Get("Origin"))
		termFail(w, http.StatusForbidden, "Origin 不匹配，拒绝建立终端连接")
		return
	}
	q := r.URL.Query()
	parseDim := func(name string, def, max int) uint16 {
		if v, err := strconv.Atoi(q.Get(name)); err == nil && v > 0 && v <= max {
			return uint16(v)
		}
		return uint16(def)
	}
	cols := parseDim("cols", 80, 1000)
	rows := parseDim("rows", 24, 500)
	sid := strings.TrimSpace(q.Get("sid"))
	connID := strings.TrimSpace(q.Get("conn"))

	ws, err := upgradeWS(w, r)
	if err != nil {
		termFail(w, http.StatusBadRequest, err.Error())
		return
	}
	defer ws.Close()

	sendErrAndClose := func(msg string) {
		ws.setWriteDeadline(5 * time.Second)
		_ = ws.WriteMessage(wsText, jsonText(map[string]any{"type": "error", "message": msg}))
	}

	var s *termSession
	if sid != "" {
		s = a.term.get(sid)
	}
	if s == nil {
		var cerr error
		s, cerr = a.newTermSession(connID, rows, cols)
		if cerr != nil {
			a.logs.Errorf("终端会话创建失败: %v", cerr)
			sendErrAndClose("启动终端失败: " + cerr.Error())
			return
		}
		// 新会话已经按 rows/cols 建好；attach 时传 0 避免重复 resize
		rows, cols = 0, 0
	} else if sid != "" {
		a.logs.Infof("终端会话已接回：%s（%s）", s.title, s.id)
	}
	if !s.attach(ws, rows, cols) {
		sendErrAndClose("会话已结束")
		return
	}
	defer s.detach(ws)

	// 断开后要不要销毁，看 keepMin：0 表示断开即回收
	defer func() {
		if a.Config().Term.KeepMin <= 0 {
			a.term.remove(s.id)
			a.logs.Infof("终端会话已关闭（不保活）：%s", s.id)
		}
	}()

	for {
		op, data, rerr := ws.ReadMessage()
		if rerr != nil {
			return
		}
		if op != wsText {
			continue
		}
		var m struct {
			Type string `json:"type"`
			Data string `json:"data"`
			B64  bool   `json:"b64"`
			Cols uint16 `json:"cols"`
			Rows uint16 `json:"rows"`
		}
		if json.Unmarshal(data, &m) != nil {
			continue
		}
		switch m.Type {
		case "input":
			var raw []byte
			if m.B64 {
				decoded, derr := base64.StdEncoding.DecodeString(m.Data)
				if derr != nil {
					continue
				}
				raw = decoded
			} else {
				raw = []byte(m.Data)
			}
			if len(raw) > 0 {
				s.write(raw)
			}
		case "resize":
			s.resize(m.Rows, m.Cols)
		case "ping":
			ws.setWriteDeadline(5 * time.Second)
			_ = ws.WriteMessage(wsText, []byte(`{"type":"pong"}`))
		case "detach":
			return
		}
	}
}

/* ---------- 文件管理 ---------- */

func (a *App) handleTermFiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		termFail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	res, err := a.termFiles.listDir(r.URL.Query().Get("conn"), r.URL.Query().Get("path"))
	if err != nil {
		writeTermErr(w, err)
		return
	}
	termOK(w, http.StatusOK, res)
}

func (a *App) handleTermFilesRead(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		termFail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	res, err := a.termFiles.readText(r.URL.Query().Get("conn"), r.URL.Query().Get("path"))
	if err != nil {
		writeTermErr(w, err)
		return
	}
	termOK(w, http.StatusOK, res)
}

func (a *App) handleTermFilesWrite(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		termFail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
		termFail(w, http.StatusBadRequest, "请求体不是合法 JSON 或内容过大")
		return
	}
	res, err := a.termFiles.writeText(r.URL.Query().Get("conn"), req.Path, req.Content)
	if err != nil {
		writeTermErr(w, err)
		return
	}
	termOK(w, http.StatusOK, res)
}

func (a *App) handleTermFilesRename(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		termFail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Old string `json:"old"`
		New string `json:"new"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&req); err != nil {
		termFail(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}
	res, err := a.termFiles.rename(r.URL.Query().Get("conn"), req.Old, req.New)
	if err != nil {
		writeTermErr(w, err)
		return
	}
	termOK(w, http.StatusOK, res)
}

func (a *App) handleTermFilesDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		termFail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&req); err != nil {
		termFail(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}
	res, err := a.termFiles.remove(r.URL.Query().Get("conn"), req.Path)
	if err != nil {
		writeTermErr(w, err)
		return
	}
	termOK(w, http.StatusOK, res)
}

func (a *App) handleTermFilesMkdir(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		termFail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&req); err != nil {
		termFail(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}
	res, err := a.termFiles.mkdir(r.URL.Query().Get("conn"), req.Path)
	if err != nil {
		writeTermErr(w, err)
		return
	}
	termOK(w, http.StatusOK, res)
}

// handleTermFilesUpload 流式接收 multipart 里的 file 字段，不把整个文件读进内存。
func (a *App) handleTermFilesUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		termFail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	mr, err := r.MultipartReader()
	if err != nil {
		termFail(w, http.StatusBadRequest, "上传请求不是 multipart/form-data")
		return
	}
	conn := r.URL.Query().Get("conn")
	dir := r.URL.Query().Get("path")
	for {
		part, perr := mr.NextPart()
		if perr == io.EOF {
			break
		}
		if perr != nil {
			termFail(w, http.StatusBadRequest, "上传数据格式错误: "+perr.Error())
			return
		}
		if part.FormName() != "file" {
			_ = part.Close()
			continue
		}
		name := part.FileName()
		res, uerr := a.termFiles.upload(conn, dir, name, part)
		_ = part.Close()
		if uerr != nil {
			writeTermErr(w, uerr)
			return
		}
		a.logs.Infof("终端上传文件：%v（%s）", res["path"], connLabelShort(conn))
		termOK(w, http.StatusOK, res)
		return
	}
	termFail(w, http.StatusBadRequest, "缺少上传文件")
}

func connLabelShort(conn string) string {
	if conn == "" || conn == "local" {
		return "本机"
	}
	return conn
}

func asciiFilename(name string) string {
	var b strings.Builder
	for _, r := range name {
		if r >= 0x20 && r < 0x7f && r != '"' && r != '\\' && r != '/' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "download"
	}
	return b.String()
}

func (a *App) handleTermFilesDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		termFail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	rc, size, name, err := a.termFiles.openDownload(r.URL.Query().Get("conn"), r.URL.Query().Get("path"))
	if err != nil {
		writeTermErr(w, err)
		return
	}
	defer rc.Close()
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", "attachment; filename=\""+asciiFilename(name)+"\"; filename*=UTF-8''"+url.PathEscape(name))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	if size >= 0 {
		h.Set("Content-Length", strconv.FormatInt(size, 10))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, rc)
}

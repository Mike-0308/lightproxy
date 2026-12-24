package main

// 原生 Telnet 客户端：直连 TCP，自行处理 IAC 协商与 NAWS 窗口尺寸，
// 不依赖系统里是否装了 telnet 命令。输出经管道交给会话泵，输入经 Write 发往远端。

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	telIAC  = 255
	telDONT = 254
	telDO   = 253
	telWONT = 252
	telWILL = 251
	telSB   = 250
	telSE   = 240

	telOptBinary = 0
	telOptEcho   = 1
	telOptSGA    = 3
	telOptTTYPE  = 24
	telOptNAWS   = 31
)

type telnetStream struct {
	conn net.Conn
	outR *io.PipeReader
	outW *io.PipeWriter

	wmu  sync.Mutex
	rows uint16
	cols uint16
	naws bool // 服务器已同意 NAWS，可以发窗口尺寸

	lastCR bool // 输入换行转换：上一段以 \r 结尾

	closeOnce sync.Once
	done      chan struct{}
}

func startTelnet(host string, port int, rows, cols uint16) (*telnetStream, error) {
	if host == "" {
		return nil, errors.New("Telnet 主机为空")
	}
	if port <= 0 || port > 65535 {
		port = 23
	}
	if rows == 0 || rows > 500 {
		rows = 24
	}
	if cols == 0 || cols > 1000 {
		cols = 80
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, 15*time.Second)
	if err != nil {
		return nil, fmt.Errorf("连接 %s 失败: %w", addr, err)
	}
	pr, pw := io.Pipe()
	t := &telnetStream{conn: conn, outR: pr, outW: pw, rows: rows, cols: cols, done: make(chan struct{})}

	// 告诉服务端我们支持窗口尺寸协商；后续收到 DO NAWS 再真正发尺寸。
	t.wmu.Lock()
	t.sendRawLocked([]byte{telIAC, telWILL, telOptNAWS, telIAC, telWILL, telOptSGA, telIAC, telDO, telOptSGA})
	t.wmu.Unlock()

	go t.readLoop()
	return t, nil
}

func (t *telnetStream) sendRawLocked(b []byte) {
	_, _ = t.conn.Write(b)
}

func (t *telnetStream) send(b []byte) {
	t.wmu.Lock()
	t.sendRawLocked(b)
	t.wmu.Unlock()
}

func (t *telnetStream) sendNAWS() {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	b := []byte{telIAC, telSB, telOptNAWS,
		byte(t.cols >> 8), byte(t.cols), byte(t.rows >> 8), byte(t.rows),
		telIAC, telSE}
	t.sendRawLocked(b)
}

// negotiate 处理服务端的 WILL/WONT/DO/DONT 并给出应答。
func (t *telnetStream) negotiate(cmd, opt byte) {
	reply := []byte{telIAC, 0, opt}
	switch cmd {
	case telWILL:
		// 允许服务端回显与抑制 GA，其余一律拒绝
		if opt == telOptEcho || opt == telOptSGA || opt == telOptBinary {
			reply[1] = telDO
			if opt == telOptSGA {
				t.muSetSGA()
			}
		} else {
			reply[1] = telDONT
		}
	case telWONT:
		reply[1] = telDONT
	case telDO:
		switch opt {
		case telOptNAWS:
			reply = append([]byte{telIAC, telWILL, opt}, t.nawsPayload()...)
			t.wmu.Lock()
			t.naws = true
			t.sendRawLocked(reply)
			t.wmu.Unlock()
			return
		case telOptSGA, telOptBinary:
			reply[1] = telWILL
		default:
			reply[1] = telWONT
		}
	case telDONT:
		reply[1] = telWONT
		if opt == telOptNAWS {
			t.wmu.Lock()
			t.naws = false
			t.wmu.Unlock()
		}
	default:
		return
	}
	t.send(reply)
}

func (t *telnetStream) nawsPayload() []byte {
	return []byte{telIAC, telSB, telOptNAWS,
		byte(t.cols >> 8), byte(t.cols), byte(t.rows >> 8), byte(t.rows),
		telIAC, telSE}
}

// muSetSGA 记录服务端同意抑制 GA（当前实现无需额外动作，保留钩子）。
func (t *telnetStream) muSetSGA() {}

func (t *telnetStream) readLoop() {
	defer close(t.done)
	defer t.outW.Close()

	const (
		stNormal = iota
		stIAC
		stOpt
		stSB
		stSBIAC
	)
	state := stNormal
	var cmd byte
	var sb []byte
	out := make([]byte, 0, 4096)
	buf := make([]byte, 4096)
	flush := func() bool {
		if len(out) == 0 {
			return true
		}
		_, err := t.outW.Write(out)
		out = out[:0]
		return err == nil
	}
	for {
		n, err := t.conn.Read(buf)
		if n > 0 {
			for _, b := range buf[:n] {
				switch state {
				case stNormal:
					if b == telIAC {
						state = stIAC
					} else {
						out = append(out, b)
					}
				case stIAC:
					switch b {
					case telIAC:
						out = append(out, telIAC)
						state = stNormal
					case telWILL, telWONT, telDO, telDONT:
						cmd = b
						state = stOpt
					case telSB:
						sb = sb[:0]
						state = stSB
					default:
						state = stNormal
					}
				case stOpt:
					t.negotiate(cmd, b)
					state = stNormal
				case stSB:
					if b == telIAC {
						state = stSBIAC
					} else if len(sb) < 256 {
						sb = append(sb, b)
					}
				case stSBIAC:
					if b == telSE {
						// 子协商（窗口尺寸/终端类型等）：服务端发来的内容直接忽略
						state = stNormal
					} else if b == telIAC {
						if len(sb) < 256 {
							sb = append(sb, telIAC)
						}
						state = stSB
					} else {
						state = stSB
					}
				}
			}
			// 协商应答与输出分开发，避免长时间缓冲；每收到一块就刷出去
			if !flush() {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// Write 把终端输入转成 NVT 换行并转义 0xFF 后发给远端。
func (t *telnetStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	out := make([]byte, 0, len(p)+8)
	for _, b := range p {
		switch b {
		case '\n':
			if t.lastCR {
				t.lastCR = false
				continue
			}
			out = append(out, '\r', '\n')
		case '\r':
			out = append(out, '\r', '\n')
			t.lastCR = true
		default:
			t.lastCR = false
			if b == telIAC {
				out = append(out, telIAC, telIAC)
			} else {
				out = append(out, b)
			}
		}
	}
	if len(out) == 0 {
		return len(p), nil
	}
	t.wmu.Lock()
	_, err := t.conn.Write(out)
	t.wmu.Unlock()
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (t *telnetStream) resize(rows, cols uint16) {
	if rows == 0 || cols == 0 || rows > 500 || cols > 1000 {
		return
	}
	t.wmu.Lock()
	t.rows, t.cols = rows, cols
	naws := t.naws
	t.wmu.Unlock()
	if naws {
		t.sendNAWS()
	}
}

func (t *telnetStream) close() {
	t.closeOnce.Do(func() {
		_ = t.conn.Close()
		_ = t.outW.Close()
		<-t.done
	})
}

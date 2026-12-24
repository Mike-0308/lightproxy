# 轻代理 LightProxy

**当前版本：1.5.6** · **许可证：MIT** —— 可自由使用、修改、商用、再分发，保留版权声明即可（详见文末 License）。

给内存吃紧的路由器做的 **反向代理 + 端口转发 + DDNS（8 家服务商）+ 自动证书 + 网络唤醒 + Web 终端**。软件为本人自用，让 AI 针对小米 CR8808 设计，其它机型未经测试，发现的友友可以自测。

一个进程包办上面这几件事，全部在 Web 面板里改，保存即生效；配置就是一份 `config.json`，随时可以备份带走。

## 目录

[功能](#功能) · [安装](#安装) · [卸载](#卸载) · [开机自启](#开机自启) · [让外网访问到](#让外网访问到推荐配置流程) · [配置 DDNS](#配置-ddns) · [配置 HTTPS](#配置-https) · [配置端口转发](#配置端口转发) · [配置字段速查](#配置字段速查) · [排查](#排查) · [自己编译](#自己编译) · [项目结构](#项目结构) · [测试覆盖](#测试覆盖) · [License](#license)

## 功能

**反向代理**
- 按「域名 + 路径前缀」匹配，路径前缀自动从上游剥离
- 支持泛域名 `*.example.com`、通配 `*`
- WebSocket（101 透传）、SSE、大文件流式转发
- 保留原始 Host、自定义/删除请求头、跳过上游证书校验
- HTTPS：证书目录自动放在安装目录的 `certs/`，按 SNI 自动选证书，支持多域名；开启 HTTPS 不用填任何证书路径
- HTTP → HTTPS 自动跳转（仅域名访问跳转，IP 直连不跳；外网映射端口非 443 时带上端口）。
  同一端口上的明文 `http://` 已经自动处理，**默认不需要再开一个 HTTP 端口**；
  想额外用 80 收 HTTP 才需要填「额外 HTTP 监听地址」，而 80 通常被路由器管理后台占用，抢了会让路由器 Web 打不开
- 手滑写成 `http://域名:端口` 也不会卡住：**同一个端口**上会识别出明文请求并 307 到 `https://`，
  不再出现 `Client sent an HTTP request to an HTTPS server.`，地址栏回车就能进去（IP 直连不跳转，内网调试照常）

**端口转发（内核 DNAT + IPv6 用户态裸转发）**
- 面板管规则，写入 iptables（fw3/fw4 都可用）或 nftables，转发由内核完成，不占进程内存
- TCP / UDP / 两者，支持内网回环（hairpin，内网设备用公网 IP 也能访问）
- **IPv6 用户态裸转发（`forward.v6Forward`，默认开）**：无公网 IPv4 的家宽域名只有 AAAA，
  而内核做不了「IPv6 → IPv4」的跨协议族 NAT，程序会在本机 `[::]:端口` 监听（双栈），
  把外网 IPv6 连接原样转给内网目标——RDP、SSH 等任意 TCP/UDP 服务都能用 `域名:端口` 访问。
  映射端口会一并写进 IPv6 INPUT 放行（`LP_IN6`）；规则端口与反代/面板端口冲突时整条跳过并在日志提醒
- **转发端口敲门放行（`security.knockForward`，默认开，与安全入口无关）**：裸转发是原样搬运字节，
  扫描器连上就能和后端服务对话、识别出这是 RDP 还是 SSH。开启后转发的端口不再见人就应答——
  只有**成功登录过一次管理面板**的来源网络才放行（IPv6 按 /64 记录，IPv4 按单个 IP，7 天有效），
  名单外的连接**接受后立即断开、一个字节不回**，扫描器拿不到任何协议指纹。
  只是访问入口路径或拿到入口票据不算，必须有面板登录密码。出门时在要连 RDP 的那台设备上打开管理面板登录一次，
  mstsc 就能连；换网络后重新登录一次即可
- 规则只写进自家链（`LP_FWD` / `LP_ACL` / `LP_IN` / `LP_MASQ`），不动系统已有规则，失败自动清空回滚，不会把路由器搞断网
- 自动放行：FORWARD 转发与回程连接（精确到目标地址+端口），并把**反代监听端口**写进 INPUT 放行（IPv4 与 IPv6 都开，且不依赖端口转发功能是否开启）——路由器自带防火墙全开时，也只有这些端口能从外网进来；管理面板端口永远不会被放行
- 自动生成开机脚本并挂到 `/etc/config/firewall` 的 include（uci），重启路由规则不丢
- 需要以 root 运行（iptables 需要 CAP_NET_ADMIN）

**只允许域名访问（安全）**
- 打开后，**外网**用 IP（v4/v6）直连反代端口或面板端口一律 403，只认域名
- **内网（192.168.x / 10.x / 172.16-31.x / fe80:: / fd00::）和本机不受影响**，用 IP 直连照常用——内网没有安全风险
- 面板藏在反代后面也能正常进（自动识别 `X-Forwarded-Host`）
- 与路由器自带的 IPv6 防火墙配合：防火墙挡端口，这一层挡「外网 IP:端口 直接打开」

**安全入口（只保护管理面板）**
- 设置页填一个只有你知道的路径，例如 `/x7k2m`，**仅保护管理面板（lightproxy 自身）**：外网进面板只能走 `https://面板域名:端口/x7k2m`
- 面板请求按「反代规则的上游指向 `admin.listen`（如 `127.0.0.1:18080`）」识别；**NAS、fnOS 等业务反代规则不受安全入口影响**，App 客户端按域名直接访问即可，不用带路径
- 直接打开面板域名根路径返回**最普通的 404**，不暴露这里是反向代理——端口扫描器扫到了也进不来
- 入口前缀会自动剥离，面板看到的仍然是 `/`、`/api/...` 这些自己的路径
- 进过一次面板就种一张 7 天有效的通行票据（`lp_entry`），面板页面里的 `/static`、`/api` 等绝对路径资源照常加载
- 改入口或改面板密码，旧票据立即失效；**内网与本机始终可以直接访问**，不会把自己锁在外面
- **枚举限速**：同一来源猜错面板入口路径 10 次起锁 15 秒，之后每错一次翻倍、封顶 15 分钟；
  锁定期内连猜对路径也回一模一样的 404（不回 429、不回提示，扫描器看不出区别），成功进门即清零；
  计数按 IPv6 /64、IPv4 单 IP 记，根路径与 `favicon.ico` 不算（忘带路径不会把自己锁住）；业务域名的正常 404 不计数
- 域名本身是公开的（证书透明日志里就有），这一层是「只允许域名访问」之外的又一道保险（仅面板）

**抗爆破与来源识别（安全）**
- **登录失败限速**：同一来源连错 5 次后锁 15 秒，之后每错一次翻倍，最长 15 分钟，登录成功立即清零。
  锁定期间直接回 429 并带 `Retry-After`，正确密码也进不来——面板挂到反代域名后面时，这道闸是必需的
- **真实来源识别**：面板与终端挂在反代后面，连上来的永远是本机回环地址。反代会在内部头 `X-Lp-Client`
  里写进真实来源，**只有连接本身来自回环时才采信**；内网/外网机器直连面板端口伪造不了它
- **「终端仅内网」按真实来源判断**：走反代进来的公网访客算公网，不会再被误判成内网而放行 root shell
- **转发头重建**：入站的 `X-Forwarded-For` / `X-Real-IP` 一律丢弃，按 TCP 层真实来源重写，
  避免上游拿可伪造的头做 IP 白名单
- **规则级 Basic 认证**：某条规则填了用户名密码，转发前先要求 HTTP Basic，给路由器后台、老 NAS
  这类「自己没有登录或登录很弱」的上游加一道门（账号密码存在 `config.json`，0600）
- **HSTS + 安全响应头**：HTTPS 响应带 `Strict-Transport-Security`（180 天，不含 includeSubDomains）；
  面板带 `X-Frame-Options: DENY` 与 `frame-ancestors 'none'`，防点击劫持；会话 cookie 的 `Secure`
  按「浏览器那一侧」的协议判断，走反代也能正确置上
- **终端 WebSocket 校验 Origin**：只接受同源页面发起的连接，挡住跨站 WebSocket 劫持
- 未匹配到规则的请求统一回 `404 page not found`，不回显 Host 与路径，不告诉扫描器这里有反向代理

**配置备份**
- 设置页一键导出为一个 zip 包：`config.json` + `certs/` + `acme_account.key` + 终端的 `term_conns.json` / `term_key` / `term_access.json`
- 配置那一份含**全部**明文密钥：所选 DDNS 服务商的密钥、证书私钥、面板账号密码，注意保管；终端连接的密码/私钥是 AES-256-GCM 密文，配套密钥也一起打包，同样不能外泄
- 导入即恢复配置、证书与终端数据并热加载，换机器/重装后直接可用，不用重新签发；导入前先校验，不合法的包不生效

**网络唤醒（WOL）**
- 面板「唤醒」页管理设备：名称、多块网卡 MAC、广播地址（跨网段填目标网段广播，如 `192.168.31.255`）、端口与重复次数
- 一键发魔术包：6 字节 `0xFF` + 16 遍 MAC，每块网卡各发一组，界面显示实际发出的包数
- 纯 UDP 实现，无后台任务、无常驻内存开销；设备表存在 `config.json` 的 `wol.devices`

**Web 终端（本机 shell + SSH / Telnet + 文件管理）**
- 1.5.6 起整合了完整终端面板：本机 shell（PTY 走 `/dev/ptmx`）、SSH 到局域网里的 NAS/软路由（`golang.org/x/crypto/ssh`，含 SFTP 文件管理，老设备无 SFTP 时自动回退 POSIX sh 流式传输）、原生 Telnet 客户端，以及本机文件浏览/编辑/上传下载
- **会话保持**：关页面、手机锁屏、切 Wi-Fi 都不会断 shell——连接断开只是解绑，shell 继续跑；
  重新打开终端页会自动接回会话并补发最近 512KB 输出，断开超过 `keepMin` 分钟（默认 60）才真正回收；同一会话支持多个页面同时观看
- 终端前端用 `xterm.js`（含 fit / web-links 插件，见 `web/term/vendor/`），不再自研终端仿真
- **应用锁**：面板登录之外再加一层终端访问密码（PBKDF2-HMAC-SHA256 20 万次加盐存 `term_access.json`；解锁后发 24 小时内存 token，连续错 5 次锁 60 秒）；忘记密码删除配置目录里的 `term_access.json` 即可重置
- **连接加密存储**：本机 / SSH / Telnet 连接的密码、私钥、私钥口令用 AES-256-GCM 加密存 `term_conns.json`，密钥在旁边的 `term_key`（0600）；首次启动自动把旧版 `config.json` 里 `term.ssh` 的明文迁移过来并清除，新连接请在终端页「连接管理」里添加
- 安全：默认只允许**内网来源**打开终端（`term.lanOnly`，公网来源一律 403）；终端总开关 `term.enable`；终端 WebSocket 校验同源 Origin
- Windows 下没有 PTY，本机 shell 不可用，SSH / Telnet 不受影响

**自动证书（ACME DNS-01）**
- 支持 Let's Encrypt（含测试环境）与 ZeroSSL，CA 地址可自定义
- DNS-01 验证走阿里云解析：自动添加/清理 TXT 记录，不占 80 端口、不与反代抢路径、支持泛域名
  （**与 DDNS 里选的服务商无关**，签证书这条路目前只走阿里云）
- AccessKey 留空自动复用 DDNS 的（运行时复用，改 DDNS 密钥这里跟着变）
- 证书自动保存在安装目录的 `certs/`（如 `/data/lightproxy/certs`），不用填目录；签发后自动热加载，后台每小时巡检，剩余有效期低于阈值（默认 30 天）自动续
- 「检查配置」可提前验证 AccessKey 与每个域名能否找到解析，避免签发一半才失败

**DDNS（8 家服务商）**
- 支持阿里云、腾讯云 DNSPod、华为云、百度智能云、火山引擎、Cloudflare、DuckDNS、dynv6，面板里下拉切换
- A / AAAA 记录，多条域名；支持泛解析（`*`）与多级前缀
- 「域名」栏可以直接写 `*.example.com` 这样的完整域名，保存时自动拆成主域名 + 主机记录
- DuckDNS / dynv6 这类免费服务只需要一个 token，域名栏填主机名即可
- 公网 IP 两种获取方式：在线接口查询（默认）/ 读网卡地址（PPPoE 拨号）
- 值没变不写 API，只在变化时新增/更新（不对接口做无谓写入）
- 「测试密钥」「检测公网 IP」「立即同步」一键排查

**管理面板**（默认 `http://路由器IP:18080/`）
- 概览：运行时长、内存、请求计数，反代/DDNS/端口转发/证书四块状态一屏看完
- 反代规则 / 端口转发 / DDNS / 证书全部可视化编辑，保存即生效
- 证书状态按域名清单展示（多域名证书会列出全部 SAN），若有已配置但未签进证书的域名会单独标出来
- 配置备份：设置页一键导出 zip（配置 + 证书 + ACME 账户密钥），导入前先校验、不合法不生效，可直接迁移到别的设备
- 内存环形日志（最近 600 条，不占闪存）
- 一键重启、证书热重载

## 安装

路由器 SSH 里执行，跟着向导走就行：

**国内推荐用 Gitee（直连，不用镜像绕路）：**

```bash
curl -fsSL --connect-timeout 10 --max-time 60 https://gitee.com/jxmike/lightproxy/raw/main/scripts/install.sh -o /tmp/lp.sh && sh /tmp/lp.sh
```

**GitHub 版（海外或已有代理）：**

```bash
curl -fsSL --connect-timeout 10 --max-time 60 https://raw.githubusercontent.com/Mike-0308/lightproxy/main/scripts/install.sh -o /tmp/lp.sh && sh /tmp/lp.sh
```

> 两条命令拿到的是同一份脚本，只下载 21KB，加了超时，网络不通会立刻报错而不是一直卡着。
> 脚本内部再下载 7MB 二进制时，**优先走 Gitee**，连不上才依次退回 GitHub 和 `ghfast.top` / `gh-proxy.com` / `ghproxy.net` 镜像，全程不用你干预。
>
> 想强制指定某个源：`LP_MIRROR=https://your.mirror sh /tmp/lp.sh`；
> Gitee 仓库换成自己的：`LP_GITEE=你的用户名/lightproxy sh /tmp/lp.sh`。

向导长这样（先选做什么，再选装到哪）：

```
──────────────────────────────────────────
 轻代理 lightproxy 安装向导
──────────────────────────────────────────
  1) 安装 / 升级
  2) 卸载
  3) 退出
请选择 [1]:

 选择安装目录
  1) /data/lightproxy   （推荐，重启不丢）
  2) /opt/lightproxy
  3) /etc/lightproxy    （根分区空间紧张时用）
  4) 手动输入完整路径
  0) 退出
```

手动输入支持任意绝对路径（比如 `/mnt/usb/lightproxy`），会先校验目录可写再继续。

之后脚本自动完成：识别架构 → 下载对应二进制 → 试运行自检 → 写默认配置 → 挂开机自启 → 启动。

**下载量不大（二进制约 7MB），网慢也就几分钟**：脚本有进度条，卡住时每 10 秒打一个 `[秒数]` 表示还在等，不用反复重试。

> 之前装过的话，向导会提示「检测到已安装在 xxx」，选它即为升级，配置和证书都保留。

管道方式也能弹菜单（脚本从 `/dev/tty` 读输入，不抢 stdin）：

```bash
curl -fsSL https://gitee.com/jxmike/lightproxy/raw/main/scripts/install.sh | sh
```

不想交互（写进别的脚本里批量跑）：

```bash
sh /tmp/lp.sh --yes --dir=/data/lightproxy
```

全部参数（`sh /tmp/lp.sh -h` 也能看）：

| 参数 | 作用 |
|---|---|
| 无参数 | 进入交互向导 |
| `--install` / `-i` | 直接安装，跳过菜单 |
| `--uninstall` / `-u` | 卸载（等价菜单选 2） |
| `--dir=/path` | 指定安装目录 |
| `--yes` / `-y` | 全部确认，不再提问 |
| `/tmp/lightproxy-armv7` | 安装本地已下载好的二进制 |

本地安装（电脑下载好再传上去，适合路由器连不上外网）：

```bash
scp dist/lightproxy-linux-armv7 scripts/install.sh root@192.168.10.1:/tmp/
ssh root@192.168.10.1 "sh /tmp/install.sh /tmp/lightproxy-linux-armv7"
```

浏览器打开 `http://192.168.10.1:18080/`，密码在安装输出的「管理面板账号」一行。

**只更新控制脚本（不用重传二进制）**：路由器上已有的 `/data/lightproxy/bin/lightproxy` 可以直接当安装源复用——

```bash
scp scripts/install.sh root@192.168.10.1:/tmp/
ssh root@192.168.10.1 "sh /tmp/install.sh /data/lightproxy/bin/lightproxy"
```

日常管理（SSH 里）：

```bash
/data/lightproxy/ctl status     # 运行状态
/data/lightproxy/ctl restart    # 改完配置后重启
/data/lightproxy/ctl log        # 看日志
/data/lightproxy/ctl verify     # 重启后服务没起来？看自启挂钩与启动日志
```

## 卸载

向导里选 **2** 就行。也可以直接命令行：

```bash
sh /tmp/lp.sh --uninstall

# 没传过脚本时，一行远程卸载
curl -fsSL https://gitee.com/jxmike/lightproxy/raw/main/scripts/install.sh | sh -s -- --uninstall
```

会先列出找到的所有安装目录（`/data/lightproxy`、`/opt/lightproxy`、`/etc/lightproxy`、`/tmp/lightproxy`），确认后先摘掉开机挂钩再停进程（避免 procd 的 respawn 又拉起来），最后删除目录。

如需保留配置，卸载前先在面板「设置 → 配置备份 → 导出备份」下载一份 zip。

## 开机自启

只挂 **一个** 能活过重启的入口。早期版本为了"总能起来"把 init.d、防火墙 include、rc.local、cron 全挂了一遍，结果重启后两套机制各起一个进程，第二个抢不到端口就变成白占十几 MB 内存的空壳。现在按固件实际情况选一条：

| 固件情况 | 挂在哪里 |
|---|---|
| `/etc` 能持久化 + 有 procd（真 OpenWrt） | `/etc/init.d/lightproxy`，procd 托管，进程挂了自动重启 |
| `/etc` 挂在 ramfs 上（小米／红米等固件，重启清空 `/etc`） | `/etc/config/firewall` 的 `config include 'lightproxy'` → `$PREFIX/startup.sh`。这类固件只有 `/etc/config` 是 ubifs 持久化的，`init.d`、`rc.d`、`rc.local`、`crontab` 重启后全没了 |
| 没有 uci 的老固件 | `/etc/rc.local` → `$PREFIX/startup.sh` |

启动脚本自带 5 分钟重试并落盘 `$PREFIX/boot.log`：开机早期网络或端口还没就绪也不会一跑了之；起来 3 秒后再复核一次，避免"刚起就崩"被误判成成功。

非 procd 的设备还会顺手在 `/etc/crontabs/root` 里装一条每 2 分钟的 `ctl start` 守护（crontab 也在 ramfs 上，所以每次开机由 `startup.sh` 重新写入），崩溃后最多 2 分钟自动拉回。`ctl start` 是幂等的——先读 pid 文件，再按命令行兜底，还有 `run.lock` 做并发保护，cron、防火墙重载、手工调用同时触发也只会有一个进程。

重启路由器后如果服务没起来：

```bash
/data/lightproxy/ctl verify    # 看哪些挂钩还在、启动卡在哪一步
/data/lightproxy/ctl start     # 手动拉起
```

## 让外网访问到（推荐配置流程）

DDNS 只解决「域名指向你的 IP」，还要把端口放进来。推荐这样配：

1. **路由器后台做端口映射**：比如把外网 `8443` 映射到路由器自身 `16666`（反代监听端口）。
   不想用后台的话，也可以用 **面板 → 端口转发**：加一条 `8443 → 路由器LAN IP:16666` 的规则，
   「保存并下发」后规则持久化、重启自动恢复。
2. **反代监听端口会自动放行（IPv4 + IPv6）**：无论用不用面板的端口转发，lightproxy 都会把自己监听的端口
   （反代 `16666`，开了 HTTP 跳转再加跳转端口）写进 INPUT 放行，并做成开机脚本挂到防火墙配置上。
   小米等固件的端口映射只放行原始外网端口、不放行转换后的本机端口，这一步正是补它。
   IPv6 没有 NAT，外网直接打到路由器自身，而 fw3 的 `zone_wan_input` 末尾是 REJECT，所以 v6 也要单独放行
   （`LP_IN6` 链）——否则只有 AAAA 记录时会表现成「域名能解析、端口也映射了，就是打不开」。
   管理面板端口永远不会被放行。
3. **路由器自带防火墙**（如 IPv6 防火墙）可以放心全开——只放行了上述端口。
4. **面板 → 设置 → 访问控制**：打开「只允许域名访问」，外网拿 IP 扫不到你的服务（内网不受影响）。
   同时建议加一条反代规则把面板藏在域名后面：`panel.example.com → http://127.0.0.1:18080`。
5. **再加一道安全入口**（可选但强烈建议）：设置页「安全入口」填 `/x7k2m` 之类，
   之后外网只能走 `https://panel.example.com:8443/x7k2m`，直接开根路径是 404。域名本身在证书透明日志里是公开的，
   这一步让扫到域名+端口的人也进不来。内网访问不受影响。
6. 外网用 `https://nas.example.com:8443` 访问；公网端口非 443 时记得在「设置 → HTTPS → 公网端口」
   填实际外网端口，HTTP 跳转才能跳对地方。用 `http://` 写错了也不要紧，同一端口会 307 到 `https://`。

也可以 SSH 手工命令（与上面自动放行等效）：

```bash
iptables -t nat -A PREROUTING -i pppoe-wan -p tcp --dport 443 -j DNAT --to-destination 192.168.31.1:8443
iptables -t nat -A PREROUTING -i pppoe-wan -p tcp --dport 80  -j DNAT --to-destination 192.168.31.1:16666
iptables -A INPUT -p tcp -m multiport --dports 16666,8443 -j ACCEPT
```

管理面板 18080 **不要**映射到外网（程序层也不会自动放行它）。

## 配置 DDNS

面板 → DDNS → 选服务商 → 填密钥 → 添加记录 → 保存。各家要填的东西：

| 服务商 | 密钥 | 备注 |
|---|---|---|
| 阿里云解析 | AccessKey ID + Secret | RAM 子账号，只给 `AliyunDNSFullAccess` |
| 腾讯云 DNSPod | SecretId + SecretKey | 云 API 密钥；子账号给 `QcloudDNSPodFullAccess` |
| 华为云 DNS | Access Key ID + Secret | 我的凭证 → 访问密钥；DNS FullAccess |
| 百度智能云 DNS | AccessKey ID + Secret | 安全认证 → AccessKey |
| 火山引擎 TrafficRoute | Access Key ID + Secret | 访问控制 → 密钥管理；DNS 读写 |
| Cloudflare | API Token | 用 API 令牌（Zone → DNS → Edit），不要用 Global Key |
| DuckDNS | Token | 域名栏填 `myhome`（不用写 `.duckdns.org`） |
| dynv6 | HTTP Token | 域名栏填 `myhome.dynv6.net`，IPv6 首选 |

1. 到上表对应的控制台建一个只含 DNS 权限的密钥
2. 面板填密钥 → 添加记录（主域名 `example.com`，主机记录 `home` 或 `*`，类型 `A`）
3. 「测试密钥」确认可用 → 「检测公网 IP」确认能拿到地址 → 保存
4. 等一个检测周期，或点「立即同步」

PPPoE 拨号且运营商不给公网 IPv4 时，可加一条 AAAA 记录走 IPv6，IP 获取方式选「读取网卡地址」并填 `pppoe-wan`。

自动证书（DNS-01）目前仍只走阿里云解析，和 DDNS 的服务商选择无关。

## 配置 HTTPS

**自动证书（推荐）**：面板 → 证书 → 开启，填邮箱和域名，点「检查配置」确认域名能匹配到阿里云解析，再点「立即签发」。
证书自动写进安装目录的 `certs/`，然后到设置页把 HTTPS 开关打开即可——**不用填任何证书路径**，签发/续期后自动热加载。

手动放证书也可以：把 nginx 格式的 `nas.example.com.crt` + `.key` 直接丢进 `certs/` 目录，
再打开 HTTPS 开关（或在面板点「重载证书」），按域名 SNI 自动匹配。

开启 HTTPS 时如果还没有证书，服务会先以 HTTP 运行（不会起不来），证书就绪后重启一次即切到 HTTPS。

目录里可以放多张证书，按访问的域名（SNI）自动匹配；没匹配到且没配默认证书时会握手失败（这是特性，防止回源错证书）。

## 配置端口转发

面板 → 端口转发 → 开启 → 添加规则（如 `远程桌面 / TCP / 23323 → 192.168.31.190:3389`）→ 「保存并下发」。

- 外网访问：有公网 IPv4 走内核 DNAT；只有 IPv6 时走用户态裸转发，同样 `域名:外网端口` 直达
- **外网端口不要填反代监听端口**（如 8686）：那个端口归反向代理，撞上的规则会被跳过，日志有提醒
- 「生效状态」卡片会显示后端（iptables/nftables）、生效条数、IPv6 裸转发端口、放行端口、开机持久化结果
- 下发失败会自动回滚并在面板显示原因（最常见是没用 root 运行）
- 「清空内核规则」只清本工具自己的链，不影响路由器原有转发

## 配置字段速查

| 字段 | 说明 |
|---|---|
| `listen` | 反代监听，默认 `:16666`（避开 8080/8081，防止占用路由器管理后台端口） |
| `admin.listen` / `admin.pass` | 面板地址（默认 `0.0.0.0:18080`）与密码；`pass` 留空则免登录（仅限内网） |
| `tls.redirect` | HTTP 自动 301 到 HTTPS（仅域名访问跳转，IP 直连不跳转）；`httpListen` 为空时此项会被自动关掉 |
| `tls.httpListen` | **一般留空**：反代端口上的 `http://` 会自动 307 到 `https://`，不需要额外端口。填了才会另开一个端口收 HTTP（如 `:8080`）；填成反代端口本身也不会重复监听、不会报端口占用 |
| `tls.publicPort` | 外网访问的 HTTPS 端口（非 443 时跳转会带上），默认 443 |
| `security.requireDomain` | 外网只允许域名访问（IP 直连 403）；内网与本机始终放行 |
| `security.allowLoopback` | 回环豁免，允许 127.0.0.1 / ::1 访问面板（默认开） |
| `security.extraHosts` | 额外放行的域名（逗号分隔） |
| `security.entryPath` | 管理面板专属安全入口路径，如 `/x7k2m`；只保护上游指向 `admin.listen` 的面板规则，业务反代规则不受影响。留空不启用 |
| `security.knockForward` | 转发端口敲门放行：成功登录管理面板的来源网络才能连用户态转发的端口，其余连接秒断（**默认开**，填 `false` 关掉；与 entryPath 无关） |
| `proxy[].hosts` | 域名列表，支持 `*.example.com`、`*` |
| `proxy[].path` | 路径前缀，`/` 或 `/api`；转发给上游时会剥离 |
| `proxy[].target` | 上游地址，如 `http://192.168.31.10:5000` |
| `proxy[].preserveHost` | 透传浏览器原始 Host（反代路由器后台/NAS 需要勾） |
| `proxy[].basicUser` / `basicPass` | 规则级 HTTP Basic 认证；用户名留空则不启用，两个要成对填 |
| `proxy[].headers` | 追加请求头，支持 `{client}` `{host}` `{scheme}` 变量 |
| `tls.certDir` | 证书目录，留空自动用 `<配置目录>/certs`；`<域名>.crt` + `<域名>.key`，按 SNI 匹配 |
| `acme.enable/domains/email` | 自动证书：开启、域名列表（支持 `*.example.com`）、联系邮箱 |
| `acme.ca` | `letsencrypt`（默认）/ `letsencrypt-staging` / `zerossl` / 自定义 directory URL |
| `acme.certDir` | 签发结果写入目录，留空继承 `tls.certDir`（即自动目录） |
| `acme.renewDays` | 剩余多少天进入续期，默认 30（7~60） |
| `acme.accessKeyId/Secret` | 留空自动复用 `ddns` 的密钥（仅运行时，不写回配置） |
| `forward.enable` | 端口转发总开关；关闭时启动会清理自家链 |
| `forward.backend` | `auto`（默认）/ `iptables` / `nftables` / `off` |
| `forward.hairpin` | 内网回环（MASQUERADE），内网设备用公网 IP 访问时需要 |
| `forward.v6Forward` | IPv6 用户态裸转发开关，默认开；关掉后只有 IPv4 DNAT 生效 |
| `forward.rules[].proto` | `tcp` / `udp` / `both` |
| `forward.rules[].port` | 外网端口；同协议同端口不可重复 |
| `forward.rules[].toHost` | 目标 IPv4（内核 DNAT 不做域名解析） |
| `ddns.provider` | `aliyun` / `tencent` / `huawei` / `baidu` / `volcengine` / `cloudflare` / `duckdns` / `dynv6` |
| `ddns.interval` | 检测间隔秒数，最小 60 |
| `ddns.ipMode` | `api` 在线查询 / `interface` 读网卡 |
| `runtime.memLimitMB` | Go 堆软上限，默认 32；内存紧张可降到 24 |
| `runtime.gcPercent` | GC 触发百分比，默认 40（Go 原生是 100）；降它省不了多少内存，别低于 20 |
| `runtime.accessLog` | 访问日志，默认关（闪存写入友好，调试时再开） |
| `wol.devices[]` | 唤醒设备表：`name`、`macs`（多个）、`broadcast`（空=255.255.255.255）、`port`（默认 9）、`repeat`（默认 3） |
| `term.enable` | Web 终端总开关，默认开 |
| `term.lanOnly` | 只允许内网来源打开终端，默认开；公网要用需自己关掉并承担风险 |
| `term.keepMin` | 断开后保留会话的分钟数，默认 60；0 表示断开即销毁 |
| `term.maxSessions` | 同时存在的会话上限，默认 4（1~16） |
| `term.shell` | 本机终端默认 shell，留空自动探测（sh/ash/bash/zsh） |
| `term.ssh[]` | 旧版明文 SSH 连接：`name/host/port/user`、`auth`（password/key）、`password`、`keyPath/keyPass`、`insecure`；1.5.6 首次启动会自动迁移到加密的 `term_conns.json` 并清除这里的明文，新连接改在终端页管理 |

环境变量：`LP_CONFIG` 指定配置路径；`LP_LOG` 指定日志文件；`LP_SUPERVISED=1` 告诉程序由 init 守护（重启接口直接退出而不是 exec）。

## 排查

| 现象 | 处理 |
|---|---|
| 面板打不开 | `netstat -lntp \| grep 18080` 看端口；`/data/lightproxy/ctl status` 看进程；`console.log` 看报错 |
| 重启路由后服务没起来 | `/data/lightproxy/ctl verify` 看自启入口挂在哪、启动卡在哪；`ctl start` 手动拉起 |
| DDNS 报 SignatureDoesNotMatch / IamSignatureInvalid | 路由器时钟不准，确认 NTP 已同步（各家签名都对时间敏感） |
| DDNS 报 AccessKey 无效 | 密钥填错、被禁用，或子账号没有 DNS 权限 |
| DDNS 报「账号里没有域名」 | 「域名」栏要填**主域名**（如 `example.com`），泛解析把 `*` 填在「主机记录」栏；也可以直接在域名栏写 `*.example.com`，保存时自动拆分。域名还必须已托管在该服务商 |
| DDNS 报 InvalidAction | 腾讯云密钥不是云 API 密钥，或服务未开通 DNSPod |
| DuckDNS / dynv6 报拒绝更新 | 域名栏只填主机名（DuckDNS 填 `myhome`，dynv6 填 `myhome.dynv6.net`），token 在对应站点复制 |
| 域名解析不生效 | `nslookup home.example.com` 看 TTL；到对应服务商的解析页确认记录值 |
| 端口转发报「iptables 不可用」 | 用 root 运行；或 `forward.backend` 改 `nftables` 试试 |
| 端口转发下发失败已回滚 | 看「生效状态」里的错误详情；确认目标 IP 可 ping、外网端口没被系统占用 |
| 转发规则重启后丢了 | 看「生效状态」的持久化说明；一般由 `/etc/config/firewall` 的 `lightproxy_fw` include 恢复，进程被 cron 拉回时也会重新下发 |
| 证书报「找不到对应的域名」 | 「检查配置」看每个域名的 zone 匹配；域名必须托管在同一个阿里云账号 |
| 证书验证超时 | DNS 传播慢，稍等几分钟重新点「立即签发」；刚改过解析的域名等 TTL 过期 |
| 打开页面显示 403「只允许域名访问」 | 访问方式不对：用反代规则里配置的域名访问；救急可 SSH 改 `config.json` 里 `security.requireDomain=false` 后 `ctl restart` |
| 面板外网访问全是 404（内网正常） | 开了安全入口，进面板地址后面要带 `security.entryPath`；忘记路径就看 `config.json`，或内网访问面板改掉。业务域名 404 请检查反代规则的 Host 是否配对（业务规则不需要入口路径） |
| 浏览器提示 Client sent an HTTP request to an HTTPS server | 1.1.0 起已自动 307 到 https，不用手改地址；若仍出现说明跑的是旧版本 |
| 外网访问不通 | 先确认 DDNS 生效，再确认端口转发/防火墙，最后确认证书 |
| 内存占用高 | `cat /proc/$(pidof lightproxy)/status \| grep VmRSS`；并发大时属正常，空闲应 <25MB |
| 启动即退 | `console.log` 会有原因；多数是端口被占或配置 JSON 写坏 |
| 终端提示「应用已锁定」且忘记密码 | 删除配置目录（如 `/data/lightproxy`）里的 `term_access.json` 后重新打开终端页，按提示设置新密码 |

## 自己编译

装 Go 1.22+，然后：

```bash
./build.sh        # 产出 dist/ 下全部架构（armv7 / arm64 / amd64 / mipsle / windows）
go test ./...     # 单测（含与官方 SDK 对拍的签名测试）
```

想确认各家 DNS 接口能连通（用假密钥，只看签名有没有被服务端认下来），可以单独跑：

```bash
go test -tags live -run TestLiveProviderReach -v -timeout 120s
```

发布：仓库已配好 GitHub Actions，推一个 `v*` 标签就会跑测试、构建五个平台并发布 Release。

## 项目结构

```
lightproxy/
├── main.go            入口：参数、信号、热重载
├── config.go          配置读写与校验
├── proxy.go           反代引擎 + SNI 证书管理
├── security.go        「只允许域名访问」与「安全入口」拦截
├── entryguard.go      安全入口的枚举限速（猜路径计数、锁定、按 /64 隔离）
├── sniff.go           同端口区分 TLS / 明文（http:// 误连时 307 到 https）
├── fw.go              端口转发：iptables/nftables 下发、回滚、开机持久化
├── tcpfwd.go          IPv6 用户态裸 TCP/UDP 转发（跨协议族映射到内网 IPv4）
├── knock.go           转发端口的敲门放行名单（来源 /64，7 天有效）
├── acme.go            ACME v2 客户端（DNS-01，ES256 手写 JWS）+ 自动续期
├── ddns.go            DDNS 调度与公网 IP 探测（与服务商无关的同步逻辑）
├── dns.go             服务商抽象接口 + 公共签名工具 + 面板用的服务商清单
├── aliyun.go          阿里云 DNS（RPC 签名 v1）
├── tencent.go         腾讯云 DNSPod（TC3-HMAC-SHA256）
├── huawei.go          华为云 DNS（SDK-HMAC-SHA256）
├── baidu.go           百度智能云 DNS（bce-auth-v1）
├── volc.go            火山引擎 TrafficRoute（HMAC-SHA256）
├── cloudflare.go      Cloudflare（API Token）
├── dnsfree.go         DuckDNS / dynv6（单 token 覆盖式更新）
├── admin.go           管理面板 API 与会话
├── wol.go             网络唤醒：魔术包构造与发送
├── term.go            终端会话管理：回放缓冲、接回、保活回收、本机/SSH/Telnet 路由
├── term_api.go        终端 HTTP / WebSocket 接口与应用锁中间件
├── term_access.go     终端应用锁（密码哈希、24h token、失败锁定）
├── term_conns.go      终端连接加密存储（AES-256-GCM + term_key，旧 term.ssh 迁移）
├── term_files.go      文件管理：本机 + SSH/SFTP（无 SFTP 时回退 POSIX sh）
├── term_ssh.go        SSH 客户端会话（x/crypto/ssh，keepalive）
├── term_telnet.go     原生 Telnet 客户端（IAC 协商 / NAWS）
├── ws.go              手写 WebSocket 服务端（握手 + 帧编解码）
├── pty_linux.go       /dev/ptmx 伪终端（ioctl，Windows 为空实现）
├── logs.go            环形日志（512KB 自动轮转）
├── web/               内嵌前端（单页，无框架；web/term/ 为终端页，含 xterm.js）
├── scripts/           install.sh 安装向导、elfcheck.go 产物架构核对
├── test/              mock 阿里云 API、echo 后端、WS 终端测试脚本
└── .github/workflows/ release.yml：推 v* 标签自动构建五个平台并发布
```

## 测试覆盖

- 阿里云 RPC 签名与官方 SDK 输出逐字节对拍
- ACME：ES256 签名格式（r||s 64 字节）、RFC 7638 thumbprint、JWS 结构（POST-as-GET 空载荷）、
  以及 **mock CA + mock 阿里云的完整签发端到端**（注册账户 → 下单 → 加 TXT → 触发验证 → finalize → 下载证书，全程由 mock 侧用标准库验签）
- 端口转发：iptables 持久化脚本、nftables 脚本生成、hairpin、停用规则过滤、本机端口放行、冲突端口跳过
- IPv6 裸转发：TCP/UDP 往返、签名不变不重建、停止后端口释放
- 敲门放行：/64 前缀归并（隐私扩展轮换接口 ID 不影响）、过期清除、未启用全放行、转发 TCP 未敲门秒断、登录成功才记录、失败/仅过入口不记录
- 访问控制：IPv4/IPv6 直连拦截、回环豁免、反代访问面板（X-Forwarded-Host）、泛域名匹配
- 终端：仅内网在反代后面按真实来源判定；WOL 魔术包格式与按名唤醒；会话上限与配置校验（MAC 格式、SSH 连接去重）
- 安全入口：只拦截指向管理面板的规则、业务规则不受影响、路径规范化（拒绝 `?`、`#`、`%`、空格、`//`）、
  入口前缀剥离、前缀相似不误判（`/entryx`）、内网/本机豁免、票据放行与伪造票据拒绝、改入口后旧票据失效；
  枚举限速（10 次起锁、翻倍封顶、锁定期正确路径也回同样的 404、IPv6 /64 聚合、白名单路径不计数、
  非回环伪造内部头无效、带票据跳过）
- 抗爆破与来源识别：失败计数触发锁定与翻倍封顶、成功登录清零、锁定不牵连其他来源；
  回环连接才采信 `X-Lp-Client`（内网直连伪造无效）、`X-Forwarded-Proto` 判 cookie `Secure`；
  规则级 Basic 认证（错用户名/错密码/非 base64/缺冒号全拒）；终端仅内网在反代后面按真实来源判定；
  WebSocket `Origin` 跨站拒绝、反代场景按 `X-Forwarded-Host` 判同源
- 同端口协议嗅探：TLS 握手记录走 TLS 侧、明文 `GET` 走跳转侧、只发一个字节也能还原完整请求、关闭监听后不阻塞
- HTTP 跳转：Location 保留原始路径与查询串，公网端口非 443 时带上端口；`http://` 误连 HTTPS 端口回 307 且端口不变；
  「额外 HTTP 监听」与反代端口写成同一个时不再重复监听（`sameListenPort`），防火墙放行也不会重复
- DDNS：8 家服务商清单自检、同步三个分支（新增 / 更新 / 值未变不写 API）、创建失败回查转更新、
  各家签名工具（canonical 查询串、华为 CanonicalURI、DuckDNS 子域名还原）、泛域名/FQDN 自动拆分
- 配置校验：端口冲突（TCP/UDP 分开）、目标必须 IPv4、ACME 域名合法性、密钥复用不写回

## License

MIT License © 2026 jxmike

可以自由使用、修改、商用、再分发，唯一要求是保留版权声明和许可证正文（见仓库根目录 `LICENSE`）。

- 第三方依赖：`golang.org/x/crypto`（BSD-3-Clause，SSH 客户端）、`github.com/pkg/sftp`（BSD-2-Clause，SFTP 客户端）、
  `github.com/kr/fs`（BSD-3-Clause，sftp 的间接依赖）、`golang.org/x/sys`（BSD-3-Clause），以及前端 `xterm.js` 与
  `xterm-addon-fit` / `xterm-addon-web-links`（MIT，许可证见 `web/term/vendor/LICENSE`）；
  除此之外全部基于 Go 标准库实现，不含任何 GPL / AGPL 代码
- 若你把 sing-box / mihomo / xray 等第三方核心的二进制打包进 Release 一起分发，
  需另行遵守它们各自的许可证（分别为 GPL-3.0 / GPL-3.0 / MPL-2.0）；
  本项目的安装脚本是让用户从上游自行下载，不属于再分发。


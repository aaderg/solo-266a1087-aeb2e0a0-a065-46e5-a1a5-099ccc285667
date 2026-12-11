# 流式归档与热修控制台

采集端把二进制块流式 `PUT` 到归档服务；服务端在单进程内合批写入持久卷，并为每个
被确认的块分配递增序号。任一块都可按序号原样读回。长度或 SHA-256 不符的块被拒收，
不占用任何序号。

在单块裸流之外，控制台还内置**经典微秒 `.pcap` 重组归档**：流式导入大小端
（魔数 `a1b2c3d4` / `d4c3b2a1`）以太网 IPv4/UDP 抓包，去帧尾填充后按 IP 分片键
重组、以四元组标记 UDP 流，等字节重叠合并并校验 IPv4 头与非零 UDP 校验和；整包
合法才按「凑齐序」原子入卷、发放连续号。也可以按起止序号与 MTU（68～65535）把
已存块流式重新分片导出为 `.pcap`，导出的包可再次导入且逐块一致。网页提供文件
流式导入、区间导出、交错分片慢流样例与 19 种畸形样包体检。PCAP 导入与普通块上传
共用写槽、热修开关和暂存内存上限。

服务内置两种写入模式：

* **批提交（默认）**：连接先占一个写槽，再并入当前批。整批所有块都完成后才一起
  落盘。慢流停发时，同批已传完的快请求会一直挂起、没有回执；写槽占满后新上传排队。
* **热修**：运行中开启，不重启、不换 PID、不断开任何在途慢流。受阻的快请求立即单独
  落盘拿号；已收齐的慢流验过后追加到后续序号；断连或坏块被清退且不占号。开启后可
  设置未收齐流的内存暂存上限：超限的流溢出到卷内 `tmp/`，因此多路慢流与快写并发时
  快写不被阻塞，合法请求零失败，内存暂存不会超过上限。

诊断是只读的：查询状态不会改变任何在途流。页面展示 PID、占槽数、卡批慢流（实收 /
总字节、停顿时长）、陪等快请求与排队请求号及等待时长，以及三项字节数（净载荷、内存
暂存、卷总占用）。

## 启动

1. 构建镜像并启动：

```bash
docker compose up --build
# 打开 http://localhost:8080
```

离线或不允许构建时，可先 `docker build -t streaming-archive:local .` 再
`docker compose up -d`；Compose 文件已固定使用该镜像名。

默认卷 `streaming-archive-data` 挂载到容器的 `/data/archive`。`docker compose down`
保留卷；删除卷才会清空归档。

调整参数：

```bash
ARCHIVE_SLOTS=8 ARCHIVE_STAGING_LIMIT=33554432 docker compose up --build
ARCHIVE_PORT=9000 docker compose up --build
```

不用 Docker 也可以直接运行（仅需 Python 3.11，无第三方依赖）：

```bash
python3 -m app.main --port 8080 --volume ./data/archive --slots 4 --staging-limit 8388608
```

## 上传协议

```http
PUT /api/chunks
X-Chunk-Length: <块总字节数>
X-Chunk-SHA256: <整块的小写十六进制摘要>
X-Request-Label: <可选展示标签>
Content-Length: <与 X-Chunk-Length 相同>

<原始字节流>
```

`Content-Length` 或 `Transfer-Encoding: chunked` 二选一。浏览器对流式 `fetch` 请求体
无法设置 `Content-Length`，会自动使用 chunked；服务端按 HTTP/1.1 分块解码，多余字节
被读完丢弃并按声明长度判为不符，不会污染摘要。内置网页负载正是走 chunked 路径。

成功返回 `201`，响应体 `{"seq": N, "length": ..., "sha256": ..., "pid": ...}`，并带
`Location: /api/chunks/N`。拒收：

| 状态 | 含义 | 占号 |
|------|------|------|
| 400  | 头部非法、长度声明互相矛盾 | 否 |
| 422  | 实收长度或 SHA-256 不符 | 否 |
| 499  | 客户端中途断开 | 否 |

`GET /api/chunks/<seq>` 按序号流式返回原始字节。

## PCAP 导入与导出

### 导入

```http
PUT /api/pcap/import
Content-Type: application/vnd.tcpdump.pcap
X-Request-Label: <可选展示标签>
Content-Length: <pcap 总字节>   # 或 Transfer-Encoding: chunked（浏览器流式 fetch 走此路径）

<经典微秒 pcap 字节流>
```

兼容别名：`POST /api/pcap/import`、`PUT /api/pcap`、`PUT /api/pcaps`。请求体按
HTTP  framing 流式读取并驱动增量解析器，服务端从不整包缓存；慢流可逐块发送，诊断
中能看到记录数、重组组数与「未齐分片」数。

成功 `201`：

```json
{"ok": true, "count": 4, "start_seq": 1, "end_seq": 4, "seqs": [1,2,3,4],
 "records": 15, "groups": 4, "duplicate_fragments": 3,
 "blocks": [{"index": 0, "length": 250, "sha256": "...",
             "tuple": ["10.20.30.40", 49152, "10.20.30.41", 51001],
             "completed_record": 10, "first_record_offset": 24}]}
```

每个重组出的 UDP 载荷成为一个普通归档块（与裸块共用 `blocks/<seq>.blk` 与
`state.json`），序号按**凑齐序**（该数据报所有分片合并完成的先后）连续分配；一次
导入的全部块由 `Volume.commit` 单次清单替换原子发布，要么全入要么全不入。

解析与拒收规则（任一不满足即 `422` 整包拒收、不占号、进程存活）：

* 空流；坏魔数（仅收两种微秒魔数，纳秒魔数按坏魔数拒收）；linktype 非 Ethernet(1)；
  以太类型非 `0x0800`；IP 版本/IHL/总长非法；IPv4 头校验和错；协议非 UDP(17)；
  UDP 头长度不一致、UDP 校验和为 0 或验证失败。
* 记录头/数据截断、`incl_len` 越界、IPv4 总长度超出本帧捕获范围（先按 IP 总长
  去掉以太网尾填充再重组）。
* 带 DF 的分片、空分片、非末片载荷长度非 8 的倍数、重组长度超过 65535。
* 重叠区间字节冲突；流结束时仍有缺口（未齐分片）。

错误体稳定包含原因码与偏移，便于客户端定位：

```json
{"reason": "bad_ip_checksum", "error": "记录 #0 IPv4 头校验和错误 [offset=24 record=0 byte_offset=64]",
 "offset": 24, "record": 0, "byte_offset": 64}
```

`offset` 是出错记录的记录头在 pcap 文件中的绝对偏移（全局头级错误为 0），
`byte_offset` 是具体坏字段的绝对偏移；`reason` 为下表代码之一：
`empty_pcap`、`bad_magic`、`non_ethernet_linktype`、`non_ipv4_ethertype`、
`packet_too_short`、`truncated`、`record_too_large`、`ip_length_out_of_bounds`、
`bad_ip_header`、`bad_ip_checksum`、`non_udp_protocol`、`bad_udp_header`、
`zero_udp_checksum`、`bad_udp_checksum`、`df_fragment`、`empty_fragment`、
`fragment_not_8_aligned`、`datagram_too_large`、`overlap_conflict`、
`incomplete_fragments`。

分片重组键为 `(源IP, 目的IP, 协议, IP ID)`，UDP 四元组从偏移 0 的首片提取并记录；
相同字节的重传/重叠片自动合并（不重复计数、不产生重复块），字节不一致即
`overlap_conflict` 并报冲突记录偏移。

### 导出

```http
GET /api/pcap/export?start=1&end=4&mtu=1500
# 参数别名：start_seq/from、end_seq/to、mtu_size；也支持
# POST /api/pcap/export  JSON {"start":1,"end":4,"mtu":1500}
```

`start`/`end` 为归档序号闭区间（`end` 缺省为最后一块），`mtu` 必须是 68～65535
的整数。响应为 `application/vnd.tcpdump.pcap`（经典微秒、大端魔数、Ethernet），
带 `Content-Length`、`Content-Disposition: archive-<start>-<end>-mtu<mtu>.pcap`
与 `X-Pcap-Blocks`/`X-Pcap-Records`。每个块作为一个 UDP 载荷封装；超过 MTU 的
UDP 数据报按 IPv4 分片（非末片 8 字节对齐，DF=0，每片重算 IPv4 校验和与非零
UDP 校验和，小帧补以太网填充）。

拒导（不产生响应体）：区间内缺号 `400 missing_sequence`；坏 MTU `400 bad_mtu`；
任一块长度超过 UDP 载荷上限 65507（65535−20 IPv4−8 UDP）`422 block_too_large`；
区间非法 `400`。导出的 pcap 再经 `/api/pcap/import` 导入，逐块字节一致。

### 样例与自检

| 路径 | 作用 |
|------|------|
| `GET /api/pcap/samples` | 样例目录（交错合法样例 + 19 个畸形样例及预期原因） |
| `GET /api/pcap/samples/<name>.pcap` | 下载指定样例（兼容单数 `/api/pcap/sample/<name>`） |
| `GET /api/pcap/selftest` | 解析全部畸形样例并比对原因/偏移，另重组交错样例；只读、不占号 |

内置样例 `interleaved` 含 4 个 250 字节块、MTU 128 分片、跨数据报交错、首/中/尾
片重传与以太网填充；网页「交错分片慢流导入样例」以 128 B/45 ms 的节奏流式发送，
可在 PCAP 任务表观察未齐分片与暂存变化。每个畸形样例也可在页面上一键导入查看
拒收原因与偏移，或用「畸形样包体检」一次跑完。

### 内存与并发

PCAP 导入是一个与普通上传对等的写槽参与者：默认批提交模式下占一个槽并在槽满时
FIFO 排队；热修开启后免槽立即准入。重组中的未齐分片字节与已凑齐待提交块载荷统一
计入 `ARCHIVE_STAGING_LIMIT`（与裸流共享 `staging.memory_bytes`）：预算内驻留
内存，超出部分按片溢出到卷内 `tmp/pcap-frag-*.spill` 与 `tmp/pcap-block-*.bin`；
`POST /api/staging` 调低上限会立即把在途 PCAP 任务的内存持有全部溢出。因此
PCAP 解析器的常驻内存只与单条记录/单个数据报（协议上限约 64 KiB）和配置上限有关，
不随 pcap 流长增长；多路慢流并发时内存计数始终不超过上限。任务结束（成功提交或
拒收/断连）后溢出文件与计数全部清理。强停（SIGKILL）后重启沿用既有恢复：清单是
唯一提交点，未回执的 PCAP 块文件与 `tmp/` 在启动时清除，仅保留已回执块与连续序号。

## 接口

| 方法 | 路径 | 作用 |
|------|------|------|
| PUT  | `/api/chunks` | 流式上传一个块 |
| GET  | `/api/chunks/<seq>` | 按序号读回原字节 |
| GET  | `/api/chunks` | 分页列出已存块 |
| PUT/POST | `/api/pcap/import` | 流式导入 .pcap，重组后原子入卷多块 |
| GET/POST | `/api/pcap/export` | 按起止序号与 MTU 流式导出 .pcap |
| GET  | `/api/pcap/samples` | PCAP 样例目录 |
| GET  | `/api/pcap/samples/<name>.pcap` | 下载交错样例或畸形样包 |
| GET  | `/api/pcap/selftest` | 畸形样包解析自检（只读不占号） |
| GET  | `/api/status` | 只读诊断快照（含 `pcap_jobs`） |
| POST | `/api/hotfix` | `{"enabled": true/false}` 开关热修 |
| POST | `/api/staging` | `{"limit": bytes}` 设置内存暂存上限 |
| POST | `/api/diagnose/selfcheck` | 用坏摘要走一次校验，证明不占号 |

关闭热修前必须排空在途流，否则返回 `409`。关闭后再跑慢流即可复现阻塞。

## 持久化与恢复

卷目录：

```
state.json          原子替换的清单：next_seq + 每个已回执块的元数据
blocks/<seq>.blk     每个已回执块的不可变原字节
tmp/                 提交暂存与超限溢出的临时文件
write.lock           进程间建议锁
```

提交是「先落盘、后发布」：块先 fsync 到 `tmp/`，改名进 `blocks/`，最后原子替换
`state.json`——清单替换才是提交点。重启时删除所有未出现在清单里的块（从未回执、序号
可复用），清理 `tmp/`，只保留已回执块，序号从 `next_seq` 继续递增。

无在途流时临时字节归零；卷总占用不超过净载荷的 1.1 倍加 1 MiB（清单与每块少量元数据
开销）。

## 测试

```bash
python3 -m unittest tests.test_archive -v
```

测试覆盖：按号读回、长度/摘要拒收不占号、慢流卡批与陪等快请求、槽位排队、热修即时
释放且 PID 不变、未排空拒关、坏块清退、内存上限与溢出、断连、崩溃恢复与序号续增。

PCAP 专项（`tests/test_pcap.py`，共 22 例）覆盖：交错乱序/重传样例的凑齐序重组与
重叠合并、大小端、MTU 68～65535 与 65507 边界的导出/重导逐块一致、19 种畸形样包的
原因码与偏移、chunked 浏览器式导入、导出缺号/坏 MTU/超大块拒导、PCAP 与裸块共享
槽位排队、热修免槽、双慢流并发下内存不超过 `ARCHIVE_STAGING_LIMIT` 并溢出、调低
上限即时溢出、SIGKILL 重启仅留已回执 PCAP 块、网页资源与控制台标记。

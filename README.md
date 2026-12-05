# 供热通信边界审查台

运营组在调整换热站与调度区之间的访问规则前，可以核对必要通信、强制隔离、实际采集和放行依据。工具读取维护人员提供的文档，只在本地保留已批准基准。它不主动访问网络设备，也不应用防火墙配置。使用本机文件权限限制对数据库、原始观察和签发密钥的访问。

## 运行

环境为 Node.js 22.23.4 和 npm 10.9.9，使用内置 SQLite 与 Ed25519。SQLite 文件的目录须事先存在。

```sh
npm test
npm run build
npm run acceptance
npm start -- --help
```

验收会在临时目录生成密钥、文档和数据库，通过命令入口核对未知流量范围、部分采集补齐、旧审查拒绝使用、确认扩大范围、重启读取和独立核验。使用的地址都是合成文档专用地址。

## 网络、规则和采集文件

`init --database <库> --network <说明> --baseline <策略>` 登记资产范围与已批准的基准。网络文件含 `version`（1）、`site`、`zones`、`collectors`、`contracts`。分区含 `id` 及互不重叠的规范 IPv4 网段数组 `networks`。采集器含 `id`、代表的源 `zone`、Ed25519 SPKI DER 的标准 base64 `publicKey`。基线每个有采集的源分区只有一台已登记采集器。

业务约束含 `id`、`kind`（`required` 或 `forbidden`）、`path`、`minimum`。路径含打开连接的 `source`、`target` 分区、`protocol`（`tcp` 或 `udp`）和目的端口闭区间 `ports`。强制禁止的 `minimum` 为 0。必要通信可以指定最低实际通过次数。正数最低值要求在对应的一个源采集器上有可信观察。路径方向由文档指定，反向不会自动取得正向的权限。

策略含 `version`（1）、`site`、`id` 和有序的 `rules`。每条的 `id` 在策略内唯一，`action` 为 `allow` 或 `deny`，`path` 与上面同形。对每个方向和协议使用第一条匹配规则。未匹配、相同分区或无法归属的查询都不获得跨区允许。规则分析按真实端口区间边缘分割，同一细分区间沿用同一获胜规则。禁止区间只要有一个端口被显式打开就会阻止通过，无需先观测相关通信。

观察文件格式为 1，含 `site`、`collector`、`slot`（每分钟整点的 UTC 毫秒）、`status`（`complete` 或 `partial`）及 `flows`。每条观察有源与目的 IPv4 地址 `source`、`target`、`protocol`、目的 `port`、`result`（`passed` 或 `dropped`）和正整数 `count`。只有署名采集器所负责源分区内的地址可以登记。目的地无法归属或位于本区的行只进汇总计数。

```sh
node cmd/main.js sign --input minute.json --private-key local-ed25519.pem > observation.json
node cmd/main.js submit --database review.sqlite --input observation.json
```

采集范围是 `slot` 到下一分钟整点。只接收已结束分钟。同签入内容可重复提交，之前的部分记录可由包含其原有统计的完整记录补齐。完整分钟不接受替换。空的完整采集证明该采集器声明这分钟覆盖完整，仍须独立验证必要通信出现次数。未知或部分采集都不会据此解释为零流量。

## 审查、批准和交接

- `stage --input <策略>` 预置候选，不改批准基准。同一策略编号不能换文档。
- `precheck [--rule <规则>]` 静态列出区间收缩和扩大、强制合约问题，以及各规则哪些端口被先出现的规则盖住。即使还没有采集也可查看。
- `inventory --from <UTC毫秒> --through <UTC毫秒> [--collector <编号>]` 列出范围内缺失和已有采集。 `observation --collector <编号> --slot <UTC毫秒>` 查单个分钟补齐过程。
- `review --from <UTC毫秒> --through <UTC毫秒>` 以最多 120 个已关闭分钟对照候选和批准基准。窗口结束不能超过当前时间 15 分钟。所有设定采集器都须逐分钟覆盖。规则违反必要或禁止区间、已看到的可用流失、实测与基准不符、覆盖不足或必要通信次数不足都会阻止批准。规则扩大范围会单列提醒，之前被丢弃而新规则将放行的已观察路径也会列出。
- `approval --digest <审查摘要> --expects <原基准编号> --operator <本地记录标识>` 在同一数据库事务重新验证此前审查，再改批准基准。扩大范围还要明确传入 `--allow-expansion`。已审核窗口里的完整度、策略或输入发生变化时要取得新审查。过期窗口不能用于首次批准。已办成的同一批准可原样重取，既有批准事实从审查日志可查。
- `handover --expects <当前基准>` 复核当前批准后，生成带策略、边界、摘要与批准依据的移交单。初次安装的基准须额外使用 `--bootstrap`，其事实和审查后批准有不同标注。移交单不含采集原件，不能凭这份单据判断生产设备已生效。

以上命令都需要 `--database <库>`。时间参数均为十进制 UTC 毫秒，区间是左闭右开。较密集窗口超过容量时可缩短窗口重新审查。运维应通过所管理的系统时间保证事件排序。

## 查证

`trace --source <IP> --target <IP> --protocol <协议> --port <端口>` 查当前基准和候选的实际获胜规则、匹配次序和业务约束。`slice --digest <审查摘要> --source <分区> --target <分区> --protocol <协议> [--port <端口>]` 查历史审查的影响区间。

`history` 按事件顺序查询。`ledger` 检查初始登记、候选、审批与当前指针的一致性。 `audit --digest <审查摘要>` 重取当时采集的签名原件、两套策略和批准依据，历史缺口补齐后仍可以解释最初结论。

`pack --digest <审查摘要>` 生成含原始签名观察、分区和策略的离线复核包。该包包含原始地址，仅交给有资格的复核人。独立复核人持有原网络摘要与审查摘要后，用 `verify --input <复核包> --network-digest <可信网络摘要> --review-digest <可信审查摘要>` 验证内容与重新计算的审查符合指定摘要。复核包不包含批准行为，审批与当前状态可通过控制台对账。

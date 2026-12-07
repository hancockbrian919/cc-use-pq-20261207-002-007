# Lab Time Chronicle 实训网时间证明

实训工位需要在独立审核的时窗内申请访问指定的只读练习服务。工位的壁钟可能不准确，单份授时应答也不足以支持准入。Chronicle 由可信中心发出随机挑战，取得多个相互独立的时钟站签名读数，计算覆盖所有合格重叠区间的保守上下界，再结合工位的随机请求签发短期时间证明。只有当前的整个区间完全落在实训授权内，才给出准入决定。系统生成可复算的历史证据，不配置操作系统时钟、修改防火墙或读取设备数据。

## 运行方式

项目使用 Node.js 22.23.4、npm 10.9.9 及内置 SQLite 和 Ed25519。`npm test` 执行业务用例，`npm run build` 检查 JavaScript，`npm run acceptance` 以本地合成站点和工位实办签名授时、边界判定、停用、重启及离线复算。验收无需外部服务。

使用 `npm start` 启动中心。设置 `CHRONICLE_KEY_FILE` 为中心 Ed25519 PEM 私钥路径，`CHRONICLE_AUDIT_KEY` 为独立的随机 32 字节 base64url 审计密钥，`CHRONICLE_ADMIN_TOKEN` 为至少 32 字符的随机 base64url 凭据。数据库路径由 `CHRONICLE_DB` 设置，默认 chronicle.sqlite，端口由 `CHRONICLE_PORT` 设置，默认 8080。每次通过可信配置提供同一数据库的原密钥及管理员凭据。服务只监听 127.0.0.1，跨主机接入应使用受信 HTTPS 代理，勿在代理记录请求凭据或正文。数据库、备份、申请与答复归档须分别按角色保护。

## 签名与时间边界

UTC 字段以 Unix 毫秒表达。到达、期限和持续时间由单调计数获得，中心进程重新启动即分配新世代，旧证明不能生成新业务决定。历史签名、轮次材料及已接受的精准重试仍可供核对。相同活动请求的重试结果标记 repeated，仅说明原先当时的决定。

管理员应为具有独立参考、网络与管理边界的时钟站登记不同 domain。每轮同一信任域只使用一个站。每站声明误差必须不少于部署时核实的下界。协议把从中心发出挑战到收到签名回应期间的全部时间作为可能网络和等待延迟，并加计固定误差和保守的短期漂移量。适用前提是配置中有至少 quorum 个独立可信物理时钟的声明包络实际 UTC，其余来源可不一致。域名称是管理员确认的边界，软件不能单凭不同域名证明时钟独立性。部署方需要独立监测时钟质量及平台的单调计数特性。

## 两级服务与独立证据

同一轮值班同时承载普通巡检（standard）与精细采样（precision）。两级采用各自独立的来源资格、阈值和允许宽度，互不借用证据。建轮时运维给出普通参数 `quorum`、`maxWidth`，并可选成对给出 `precisionQuorum`、`precisionWidth`；只填一个精细参数会被拒绝。普通证据池只纳入 `standardEligible` 未关闭的站点；管理员可通过 `POST /v1/endpoints/{id}/qualify` 授予、`/disqualify` 收回经审核的精细来源资格，专用精细站点可在登记时设 `standardEligible:false`，从而只进入精细证据池，永不撑宽普通区间。

封存轮次在一个估计信封内分别给出两级区间：普通区间由普通证据池按普通阈值复算；精细区间只由当前具备精细资格的站点按更窄的 `precisionWidth` 复算。精细证据不足时轮次仍可封存普通服务，信封的 `precision.available` 为 false 并记录原因；普通证据无法代替精细证明。精细来源下线只围栏引用它的精细级，只要普通级仍有独立的可用证据，已批准的普通巡检继续办理。

工位的证明来件用 `level`（缺省 standard）表达所办服务，并可在 `level:'precision'` 时附 `acceptDowngrade`。精细不可用而该标志为真时，中心明确签发 `level:'standard'`、`requestedLevel:'precision'`、`downgraded:true` 的降级证明，它只能办理已获批的普通服务，不能提升为精细准入。证明与准入回执都携带实际兑现的 `level` 与 `downgraded`，可凭签名回执核对最终承诺。精度在真正使用的一步生效：受理回复后计入传递与等待增加的时间不确定性，区间一旦超过该级批准宽度，准入以 `LEVEL_PRECISION_LOST` 拒绝。演练本身也带 `level`，精细演练只接受未降级的精细证明。

达到阈值的重叠范围可能不相连。签发区间覆盖全部有足够支持的点，而不挑一个最窄片段。宽度超过轮次要求或无重叠，该级以不可用终结（普通级不可用则整轮拒绝）。可信站被停用后，引用它的估计不同于历史证据，不可用于新的签发或准入，直到使用独立新来源封存新轮。

签名封装是 body 和 signature。签名字节为 UTF-8 的 `chronicle/v1/<域>`、换行和规范 JSON（对象键递归排序，数组顺序保留）。签名域分别为 sample、estimate、proof-request、time-proof、exercise-access、decision。公钥采用 Ed25519 SPKI DER 的 base64url 编码；签名使用无填充的 base64url；随机挑战、来件及承诺摘要使用小写十六进制。凭据经 `Authorization: Bearer` 提交，JSON 请求使用 application/json。

## 正常办理入口

| 角色 | 方法及路径 | 行为 |
| --- | --- | --- |
| 管理员 | POST /v1/staff | id、role（operator、reviewer 或 auditor） |
| 管理员 | POST /v1/endpoints | id、kind（station 或 terminal）、publicKey。站点另填 domain 和 maxError，专用精细站点可填 standardEligible:false |
| 管理员 | POST /v1/endpoints/{id}/disable | 退出来源或工位的现行业务 |
| 管理员 | POST /v1/endpoints/{id}/qualify、/disqualify | 授予或收回站点的精细来源资格 |
| 运维 | POST /v1/rounds | quorum、windowMs、maxRtt、maxWidth，可选成对的 precisionQuorum、precisionWidth |
| 运维 | POST /v1/rounds/{id}/challenge | station，为轮次内一个独立域建立挑战 |
| 运维 | POST /v1/rounds/{id}/seal | 验证区间提交后封存轮次，分别复算普通与精细信封 |
| 站点 | GET /v1/station/challenges | 本站仍可回应的挑战 |
| 站点 | POST /v1/station/readings | 签名正文含 round、station、challenge、utc、error、epoch |
| 工位 | POST /v1/terminal/proofs | 签名正文含 terminal、round、nonce、maxWidth，可选 level 与 acceptDowngrade，申请绑定该工位的短时证明 |
| 运维 | POST /v1/exercises | id、terminal、service、starts、ends，可选 level（缺省 standard）。窗口左闭右开，最长 1 小时 |
| 审核员 | POST /v1/exercises/{id}/approve、/revoke | 独立批准或取消演练 |
| 工位 | POST /v1/terminal/access | 签名正文含 exercise、service、request、proof，证明只能用于一项新决定 |

运维、审核及审计可通过 GET /v1/rounds、/v1/rounds/{id}、/v1/rounds/{id}/preview、/v1/rounds/{id}/readiness/{terminal}、/v1/stations/{id}/history 查询当前证据及预计是否可签发；readiness 在 `levels.standard` 与 `levels.precision` 下分别报告各级可用性、阻断原因、退休来源与投影区间。GET /v1/exercises/{id}/decisions 支持 limit 和按请求标识继续的 after 查询。审批状态可用 GET /v1/exercises/{id} 核实。准入结果可能为 admitted、before_window、after_window 或 uncertain_overlap。最后一个状态表示可能在窗也可能不在，调用方应等待新的、足够准确的证明。凭据错误、旧轮次和权限撤销用 HTTP 错误表示；级别不足用 PROOF_LEVEL_INSUFFICIENT，使用时精度失效用 LEVEL_PRECISION_LOST 表示。

工位代码在收到答复后核对中心固定公钥、原申请摘要、新鲜随机值及保守往返耗时。已经过期的本地证明不重新使用；响应丢失时，同一客户端可安全重试原签名申请。启动新进程时重新申请新证明。受保护服务应组成自己的访问控制链，用当前准入结果办理特定请求并保持请求幂等，历史结果只用于查询原请求。

## 本地客户端和审计

通过 `node chronicle/cli.js` 使用客户端。联网动作读取 CHRONICLE_URL 和 CHRONICLE_TOKEN。open 需要参数文件，字段为 options（轮次请求，可含 precisionQuorum 与 precisionWidth）和 stations（站点 ID 列表）。status 和 seal 后接轮次 ID。station 后接站点 ID 与认证的毫秒误差，使用 CHRONICLE_CLIENT_KEY 中的 Ed25519 私钥并从本地可信 UTC 采样。admit 读取工位参数文件，包含 id、authority（固定中心公钥）、round、maxWidth、exercise、service、request，可选 level 与 acceptDowngrade，也需要 CHRONICLE_CLIENT_KEY。命令只返回经验证的数据，秘密由进程管理器传入。

管理员或审计员可查询 GET /v1/audit（after、limit 分页）、/v1/integrity、/v1/rounds/{id}/evidence 和 /v1/proofs/{id}/archive。evidence 的 `samples` 为普通证据池，`precisionSamples` 为精细证据池（含仅用于精细的专用站点）。verify 动作离线读取三份 JSON，依次为轮次证据、含 publicKey 的中心信任文件、以站点标识为键且值含 publicKey、domain、maxError、precisionQualified、standardEligible 的历史信任表。可以在最后增加证明归档文件，复算它的上游区间及已签名的准入决定，并核对证明与决定上的 level、requestedLevel、downgraded 与 serviceLevel。离线核验只证明历史记录的签名与推导一致，不把它当作现行许可。审计链末端承诺应另行留存，用来核对整个尾部丢失；综合完整性检查验证实际签名、证据来源、时间及判定。

# 走访事项离线交接账本

给间歇联网的现场站和受理站交接事项。发送端为结构化事项编排不可变的路由序列并密封，接收端按已登记路线验签、等待缺失的前序和登记合格事项。接收端已作出的结论通过签名回执返回，回执遗失时可从接收端补取。样例使用虚构站点和事项。

## 运行

使用 Node.js 22.23.4 和 npm 10.9.9。应用依赖 Node.js 内置的 `node:sqlite` 和加密模块。运行 `npm test`、`npm run build`、`npm run acceptance` 和 `npm run closure`。验收用两个独立路线演示密封件、错误目的地隔离、乱序、关库后重开、到期、回执乱序和补取，以及含确认缺口的历史区间收口。输出是每次实办的摘要。

离线管理者在受控目录使用 `node bin/visit-exchange.js provision --input topology.json --output stations`。输出目录必须不存在。拓扑是 `version` 为 `1`、`network` 为小写标识、`stations` 为站名数组、`routes` 为路由数组的 JSON 对象。每条路由的 `name`、`sender`、`receiver` 使用小写标识。`kinds` 在 `visit-note`、`service-request`、`follow-up` 中选择，`classes` 在 `field`、`restricted` 中选择。`lifetimeMs`、`futureSkewMs`、`maxGap`、`maxOpen` 分别规定寿命上限、可容忍时钟超前、接收缺口和发送窗口。默认业务没有动态密钥轮替。通过受信渠道把同一份 `directory.json` 分发给站点，每站只领取自己的 `*.credentials.json`。保留目录摘要以确认分发正确。仓库和传输材料中无需放入凭据文件。

`node bin/visit-exchange.js --help` 列出命令。一台站点先用 `init --db ... --directory ... --credentials ...` 创建本地库，之后用相同的三个参数操作。`issue --input ...` 接受含 `route`、`operation`、`entry` 及可选 `lifetime`（毫秒）的 JSON。事项字段为 `reference`、`revision`、`kind`、`classification`、`round`、`observedAt` 和 `summary`。轮次依序为 `initial`、`follow-up`、`review`。`observedAt` 是 UTC 毫秒时间戳。同一操作标识在同一路线重试时保留最初生成的密封件，可以用新操作发起后续修订。

1. `outgoing --route ...` 返回无终局回执的位置，可选 `--after`、`--limit` 翻页。文件可由现场选择的方式携带到受理站。
2. `receive --input ...` 读取密封件包。响应的 `buffered` 表示还需要前序位置，`discarded` 表示不符合已证前序。`confirmations` 可作为独立 JSON 包传回发件站。缺少回执时，接收端可以用 `confirmations --route ...` 翻页补取已签的回执。
3. `confirm --input ...` 在发件站登记回执。`position --route ... --sequence ...` 查某一位置，`queue --route ...` 展示发送窗口、未确认和过期仍待重送的件。`notice --route ... --reference ...` 只在受理站读取已入账事项，可选 `--revision`。`audit` 分页返回无正文审计事件，`verify --head ...` 按可选的独立摘要核对链、队列、回执与事项落地。

### 历史区间收口（双端核对的回收）

密封件和回执逐年累积时，可对一段**双端都已终局的连续前缀**收口，回收全文密封件、只留继续交接所需的证据。收口是一次双端签名的两阶段流程，任一端证据不足都会整体拒绝且无局部写入：

1. 发起端 `retire --route ... --through N` 生成签名的收口建议书。仅当 `through` 落在自上一收口锚点起、本端每个位置都已有终局证据（发件侧每件有回执、受理侧每件已判定）的连续区间内才受理；任何缺口都以 `retirement-gap` 拒绝，已确认的后序件不能替缺口件退休。
2. 对端 `answerRetirement --input ...` 独立重放同一区间并核对链摘要，通过后签名见证书（绑定建议书摘要），立即在本端把全文密封件迁入紧凑归档，返回携带建议书与见证书的应答包。
3. 发起端 `acceptRetirement --input ...` 复核见证书后完成本端回收。

回收后 `outgoing`/`inbound` 只保留仍开放的尾部；`retired_outgoing`、`retired_confirmations`、`retired_inbound` 保存位置摘要、终局结论、原签名回执和链锚，`retirements` 保存双签文书，`notices` 事项正本继续保留。后续件从上一收口锚点接续序列与链。`verify` 同时重建活链与归档段。已回收的老密封件再次送达受理站时，命中归档即原样发回原回执并记 `retired-replay`，不重新入账；发件站对已收口操作重发则返回带终局结论的 `retired` 重复说明，无需从已删数据再造。丢失的回执仍可用 `confirmations` 从归档补取。`npm run closure` 用两个独立路线端到端实办一次含确认缺口、中断后补材料再完成的收口，并回读归档、后续修订与老件重送。

单件的公开封皮含路线、端点、序列、时间和目录摘要，正文使用路线专用 AES-256-GCM 密钥。发件站私钥签署封皮和密文，收件站私钥独立签署处置回执。传输可见元数据含时间、路线、密文大小等。已入账正文位于收件站本地 SQLite，使用文件权限和本机存储控制保护。两个站点应维护可信时钟并限制凭据与 DB 的本地访问。已签收位置维持既有回执，即使重送发生在原有效期之后。未完成位置在补齐前序后按处置时点计算有效期，过期件只闭合链并签发过期回执。离线链路未给出收件证明时，发送站仍保留未确认状态。

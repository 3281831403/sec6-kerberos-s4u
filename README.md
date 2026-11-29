sec6-kerberos-s4u
=================

夜班记录两件事：一是某服务拿 S4U2Self 票据换 S4U2Proxy 时，票据服务主体写成带路径扩展的名字也被放过，代表用户域用了小写也照收；二是代理票据的目标不在策略允许列表里，程序只比了前缀，还把 forwarded 当成 forwardable。待办是照下面的口径重写校验：主体名须恰为一个 @ 分隔的名字与域，两段非空，域规范大写，小写或混合大小写都不接受；S4U2Self 票据的服务主体与策略值逐字符相等（前缀或路径扩展不算），代表用户域与策略域逐字符相等，当前时间不早于生效时间且严格早于失效时间；票据标志为字符串序列，须含 forwardable、不得含 forwarded，S4U2Self 票据的域传递列表为空；票据须带 PAC，PAC 登录名与代表用户主体名逐字符相等，否则算身份错配；S4U2Proxy 先按同规则验证证据，再要求代理票据的代表用户与证据一致、服务主体精确落在策略允许的目标列表、自身在有效期内且带 forwardable。拒绝原因依次为 malformed、service、realm、not-yet-valid、expired、forwardable、forwarded、transited、pac、evidence、proxy、target，通过返回被代表用户的主体名。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |
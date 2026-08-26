# RPKI 路由授权链验证服务（task259-rpkivalid）

一个基于 Go 的纯后端服务，用于验证一条 BGP 路由宣告是否拥有连续、未过期的
RPKI 路由授权（ROA）链。它不是路由器配置工具，也不做告警看板，而是对「前缀
覆盖 + 最大前缀长度 + 签发证书链」给出可追溯的授权判定。

## 业务闭环

1. 创建路由快照（snapshot）。
2. 登记根证书（信任锚）与中间证书，构成签发链。
3. 登记 ROA（前缀、max-length、origin ASN、签发证书）。
4. 登记路由宣告（前缀、origin ASN）。
5. 运行验证：对每条宣告匹配 ROA、校验 max-length 与证书链，得出
   `valid` / `invalid` 及具体原因（no_covering_roa / asn_mismatch /
   max_length_exceeded / cert_expired / cert_revoked / chain_incomplete /
   chain_cycle）。
6. 锁定验证时刻、创建并发布不可变结论（conclusion）。
7. 封存快照（sealed）后不可再修改。

## 标准命令

```bash
CGO_ENABLED=0 GOTOOLCHAIN=local go build ./cmd/privbudget
./privbudget --addr :8080 --db rpkivalid.db            # 启动 HTTP 服务
./privbudget --smoke-test                              # 自包含持久化冒烟测试
```

## 模块责任

| 能力 | API 入口 | 生产实现 |
| --- | --- | --- |
| 快照管理 | `/api/snapshots*` | httpapi → service → store/snapshot_store |
| 路由前缀解析 | （内部） | route |
| ROA 授权 | `/api/roas*` | httpapi → service → store/roa_store + roa |
| 证书链验证 | `/api/certificates*` | httpapi → service → store/certificate_store + certificate |
| 覆盖与长度判定 | `/api/verify*` `/api/coverage/*` | httpapi → service → coverage(+roa+certificate) |
| 结论发布 | `/api/conclusions*` | httpapi → service → conclusion |
| 自检 | `/api/selfcheck` | httpapi → service.SelfCheck |

## 持久化

SQLite（`modernc.org/sqlite`，CGO 无关，离线可构建）。所有实体落盘，重启后
可恢复验证状态与已发布结论，满足 `--smoke-test` 的「关闭→重开→断言恢复」契约。

## 关键不变量

- 同一 (snapshot, prefix, asn) 的重复宣告标记为 `duplicate`（幂等）。
- 同一快照的验证串行执行；多条宣告可并行写入。
- 封存快照 / 已发布结论不可修改。
- 拒绝畸形前缀、非法 max-length、证书链环、撤销不存在的实体。

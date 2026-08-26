基于 Go 实现的 BGP 路由 RPKI 授权链验证 Web 项目，一款后端服务，匹配路由宣告与 ROA 的前缀覆盖、校验最大前缀长度与签发证书链、并发布不可变授权结论。

# BENZHI 评测说明

本项目为纯后端 Go 服务，对外暴露 `/api` 前缀的 HTTP 接口，使用 SQLite 持久化，
支持进程关闭后重新打开同一数据库恢复全部业务数据。

## 标准命令

```bash
CGO_ENABLED=0 GOTOOLCHAIN=local go build ./...
CGO_ENABLED=0 GOTOOLCHAIN=local go vet   ./...
CGO_ENABLED=0 GOTOOLCHAIN=local go test  ./...
go run ./cmd/privbudget --smoke-test
go run ./cmd/privbudget --addr :8080 --db rpkivalid.db
```

- `--addr`：HTTP 监听地址，默认 `:8080`
- `--db`：SQLite 数据库文件路径，默认 `rpkivalid.db`
- `--smoke-test`：不常驻；跑完端到端场景后关闭并重新打开数据库，退出码 0 表示通过

## 冒烟自测契约（--smoke-test）

创建临时数据库 → 写入快照/证书/ROA/宣告 → 运行验证（含 max-length 收紧前后两次判定）→ 创建并发布结论 → 关闭数据库 → 以同一文件路径重新打开 → 断言快照(sealed)、宣告(matched)、结论(published) 均被持久化恢复 → 以 0 退出码结束。

## Docker 构建与双架构验证

`Dockerfile` 与 `benzhi.Dockerfile` 内容完全一致。使用 Go 1.26.3 Bookworm builder 和 Alpine 3.20 runtime 的多阶段构建，产物为 `/app/privbudget`。脚本第二个参数为目标平台。镜像不声明固定端口，服务监听地址由 `--addr` 指定。

```bash
./build_benzhi_docker.sh task259-privbudget:amd64 linux/amd64
docker run --rm task259-privbudget:amd64 --smoke-test

./build_benzhi_docker.sh task259-privbudget:arm64 linux/arm64
docker run --rm task259-privbudget:arm64 --smoke-test

docker run --rm -P task259-privbudget:amd64 --addr :8080 --db ./app.db
```

## 核心 API（`/api` 前缀）

- 自检：`GET /api/health`、`GET /api/selfcheck`
- 快照：`POST /api/snapshots`、`GET /api/snapshots`、`GET /api/snapshots/:id`、`POST /api/snapshots/:id/seal`、`POST /api/snapshots/:id/lock-moment`
- 宣告：`POST /api/announcements`、`GET /api/announcements`、`GET /api/announcements/:id`
- ROA：`POST /api/roas`、`GET /api/roas`、`GET /api/roas/:id`、`POST /api/roas/:id/revoke`、`PATCH /api/roas/:id`
- 证书：`POST /api/certificates`、`GET /api/certificates`、`GET /api/certificates/:id`、`POST /api/certificates/:id/revoke`
- 验证：`POST /api/verify`、`GET /api/verify/:id`、`GET /api/coverage/:announcementId`
- 结论：`POST /api/conclusions`、`GET /api/conclusions`、`GET /api/conclusions/:id`、`POST /api/conclusions/:id/publish`

## 核心判定

一条路由宣告获得授权的充要条件：存在一条 ROA，其前缀覆盖该宣告前缀、origin ASN 一致、且 `宣告前缀长度 ≤ ROA.max_length`；同时该 ROA 的签发证书链在验证时刻连续、未过期、未被撤销并抵达信任锚。

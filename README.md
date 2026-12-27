# NginxPulse

[![Docker 构建与发布](https://github.com/WLGH01/nginxpulse/actions/workflows/docker.yml/badge.svg?branch=main)](https://github.com/WLGH01/nginxpulse/actions/workflows/docker.yml)

从一条异常请求追到对应站点，从一次带宽峰值找到消耗流量的路径。NginxPulse 读取 Nginx 的 JSON 访问日志，把流量分析、实时日志、反向代理和证书管理放在同一个面板里。

**Go · SQLite · Vue 3 · ECharts · Tailwind CSS**

前端资源编译进 Go 可执行文件。运行时无需 Node.js 或独立数据库服务。

[Docker 部署](#docker-部署) · [快速体验](#快速体验) · [界面预览](#界面预览) · [接入访问日志](#接入访问日志) · [自动发布](#自动发布)

![深色总览仪表盘，显示请求趋势、独立 IP、带宽和状态码分布](docs/images/dashboard.png)

## 可以用它做什么

| 想弄清的问题 | 在面板中的操作 |
| --- | --- |
| 哪个站点出现了服务端错误？ | 选择时间和站点，点击总览的 **5xx**，直接查看匹配的请求。 |
| 流量被哪些资源占用了？ | 在 **流量与带宽** 对比上下行曲线，查看站点、路径和访客排行。 |
| 请求慢在哪里？ | 查看平均耗时、P95 和回源耗时，分开检查短请求与长连接。 |
| 如何追踪一次访问？ | 按 IP、路径、方法或状态码筛选。展开日志后列表保持固定，收起时显示最新数据。 |
| 怎样管理多个站点？ | 管理反向代理、重定向、访问控制及 SSL 证书，支持从 Nginx Proxy Manager 导入。 |
| 怎样处理异常访问？ | 查看封禁记录，配置白名单、临时或永久封禁，按需连接本机 Fail2ban。 |

## Docker 部署

预编译镜像 `ghcr.io/wlgh01/nginxpulse:latest` 支持 Linux AMD64 和 ARM64。Docker 会自动选择架构，无需安装 Go 和 Node.js。

如果镜像包为私有，先用有读取权限的 GitHub 账号执行 `docker login ghcr.io -u <用户名>`，在密码提示处输入具有 `read:packages` 权限的个人访问令牌（classic）。公开镜像可直接拉取。

1. 按 [接入访问日志](#接入访问日志) 配置 Nginx，确认宿主机的 `/var/log/nginx/pulse_access.log` 已生成。
2. 在空目录中下载 [Compose 配置](docker-compose.yml)，或在已克隆的仓库根目录直接运行最后两条命令。

```sh
curl -fsSLO https://raw.githubusercontent.com/WLGH01/nginxpulse/main/docker-compose.yml
docker compose pull
docker compose up -d --wait
```

打开 [本地面板](http://127.0.0.1:8090) 创建管理员。端口默认仅绑定本机，远程访问可用 SSH 端口转发或 HTTPS 反向代理。使用 `docker compose ps` 查看健康状态，使用 `docker compose logs -f` 查看运行日志。

面板只读挂载日志目录，日志轮转后仍能读取新文件。数据库保存在 `pulse-data` 卷中。旧版 Compose 创建的 `demo-data` 演示卷会保留，正式部署使用独立数据卷。

可在 Compose 文件同目录创建 `.env`，按需覆盖以下默认值。

```dotenv
NGINX_LOG_DIR=/var/log/nginx
NGINXPULSE_PORT=8090
NGINXPULSE_IMAGE=ghcr.io/wlgh01/nginxpulse:latest
COOKIE_SECURE=false
```

`NGINX_LOG_DIR` 指向宿主机已有的日志目录。文件名不同时，请同时修改 Compose 中的 `NGINX_LOG_PATHS`，使用容器内路径。通过 HTTPS 访问时，将 `COOKIE_SECURE` 改为 `true`。

**更新和回退**。先备份数据卷。更新时再次执行 `docker compose pull` 和 `docker compose up -d --wait`。如需固定版本，将 `NGINXPULSE_IMAGE` 改为已发布的版本标签或镜像摘要后重新部署。停止服务可用 `docker compose down`，不要加 `-v`，否则会删除数据卷。

**本地构建**。需要从当前源码构建时，可在仓库根目录执行以下命令。

```sh
docker build -t nginxpulse:local .
NGINXPULSE_IMAGE=nginxpulse:local docker compose up -d --pull never --wait
```

## 快速体验

以下两种方式都会生成模拟记录，无需接入 Nginx。首次打开 [本地面板](http://127.0.0.1:8090) 时按向导创建管理员。

### 使用 Docker 体验

```sh
docker run --rm --name nginxpulse-demo \
  -p 127.0.0.1:8090:8090 -e MOCK_MODE=true \
  -v nginxpulse-demo:/app/data ghcr.io/wlgh01/nginxpulse:latest
```

按 `Ctrl + C` 停止演示。数据保存在独立的 `nginxpulse-demo` 卷中。若正式服务已占用 8090 端口，可将端口映射改为 `127.0.0.1:8091:8090`，改用 8091 访问。

### 从源码启动

推荐使用 Go 1.23.6 和 Node.js 22。先构建网页，再启动 Go 程序，因为 `web/embed.go` 在编译时需要 `web/dist`。

```sh
npm ci --prefix web
npm --prefix web run build
go run ./cmd/nginx-pulse --mock --listen 127.0.0.1:8090 --data-dir ./demo-data --nginx-dir ./demo-data/nginx
```

按 `Ctrl + K` 或 `⌘ + K` 快速跳转，按 `R` 刷新。分析页默认每 5 秒更新一次，可在顶部暂停。

## 界面预览

以下截图使用独立生成的模拟数据，站点和访客均以代号展示。

### 流量与带宽

![浅色主题下的上下行带宽趋势、站点流量、资源路径和访客排行](docs/images/traffic.png)

### 实时日志

![按状态、方法和流量类型筛查访问记录](docs/images/logs.png)

### 手机访问

<p align="center">
  <img src="docs/images/mobile-dashboard.png" width="42%" alt="手机上的浅色仪表盘" />
  &nbsp;&nbsp;
  <img src="docs/images/mobile-logs.png" width="42%" alt="手机上的深色日志列表" />
</p>

## 接入访问日志

> 面板默认启用自动封禁。接入正式流量前，先在「封禁中心」核对规则和白名单。只想观察日志时，可以先关闭自动封禁。

1. 将 [日志格式定义](deploy/npm_http_top.conf) 放入 Nginx 的 `http` 上下文，确保 `pulse_json` 只定义一次。
2. 在需要统计的 `server` 或 `location` 中增加一条访问日志指令。保留原有日志时，把两条指令放在同一层级。
3. 执行 `nginx -t`，检查通过后重载 Nginx。确认服务进程能读取日志文件。
4. 使用 [Docker 部署](#docker-部署) 或下方的二进制方式启动服务，然后访问一次被监控的站点，在 **实时日志** 查看新请求。

```nginx
access_log /var/log/nginx/pulse_access.log pulse_json;
```

直接运行二进制时，先按 [开发与测试](#开发与测试) 构建前端，再使用独立的数据目录启动程序。

```sh
go build -trimpath -o nginx-pulse ./cmd/nginx-pulse
./nginx-pulse --listen 127.0.0.1:8090 --data-dir ./data --log-paths /var/log/nginx/pulse_access.log
```

使用 Nginx Proxy Manager 时，可参照 [日志格式](deploy/npm_http_top.conf) 和 [站点日志指令](deploy/npm_server_proxy.conf) 配置自定义片段。容器运行时，要让面板读取挂载后的实际路径。只接日志时，将 `NPM_DB_PATH` 留空。

## 部署与配置

| 环境变量 | 命令行参数 | 用途 |
| --- | --- | --- |
| `LISTEN_ADDR` | `--listen` | HTTP 监听地址。程序默认使用 `:8090`，上面的示例限制为本机访问。 |
| `DATA_DIR` | `--data-dir` | SQLite、证书和其他运行数据的目录。 |
| `NGINX_LOG_PATHS` | `--log-paths` | JSON 访问日志路径，多个路径用逗号分隔。 |
| `NGINX_DIR` | `--nginx-dir` | 面板生成的 Nginx 配置目录，默认 `/etc/nginx/pulse`。 |
| `GEOIP_DB_PATH` | `--geoip` | 可选的 IPv4 归属地数据库，默认读取 `./data/ip2region.xdb`。 |
| `NPM_DB_PATH` | `--npm-db` | 可选的 Nginx Proxy Manager SQLite 文件路径。 |
| `COOKIE_SECURE` | `--cookie-secure` | 通过 HTTPS 访问面板时启用。 |
| `MOCK_MODE` | `--mock` | 启用演示数据。正式环境使用单独的空数据目录。 |

- **仅分析日志**。可以在没有 IP 归属地数据库的情况下运行。此时部分地区和运营商信息显示为未知。
- **管理 Nginx**。主机需要安装 Nginx，并允许服务写入配置和执行重载。启用代理管理或导入前先备份配置。配置了 NPM 数据库且代理列表为空时，启动会尝试自动迁移。
- **证书与封禁**。申请证书需要 Certbot，DNS 验证还需要相应插件。Fail2ban 管理依赖本机服务和客户端。仓库附带的 Docker 镜像用于面板和日志分析，未内置这些系统工具。
- **长期运行**。可按 [systemd 示例](deploy/nginx-pulse.service) 调整路径。该示例启用了安全 Cookie，需要通过 HTTPS 访问。先在受控环境完成初始化，再开放面板访问。

## 自动发布

[Docker 工作流](.github/workflows/docker.yml) 使用 GitHub Actions 内置的 `GITHUB_TOKEN` 向 GHCR 发布镜像。仓库需允许 Actions 运行，工作流只申请读取代码和写入包的权限。

| 触发方式 | 镜像标签 |
| --- | --- |
| 推送到 `main` 或在 Actions 中手动运行 `main` | `latest` 和 `sha-<完整提交号>` |
| 推送 `v` 开头的版本标签 | 同名版本标签和 `sha-<完整提交号>`，保留现有 `latest` |

工作流先构建前端并执行 Go 测试，在 AMD64 容器中验证 Compose 启动、登录状态接口和首页，再发布双架构镜像并核对镜像清单。可在 [Actions](https://github.com/WLGH01/nginxpulse/actions/workflows/docker.yml) 查看构建结果和摘要。发布镜像不会自动修改运行中的容器。

首次发布后，可在 [GitHub Packages](https://github.com/users/WLGH01/packages/container/nginxpulse) 查看镜像的访问权限。GitHub 默认创建私有包，设为公开后无法改回私有，详见 [GitHub 可见性说明](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility)。

## 开发与测试

```sh
npm ci --prefix web
npm --prefix web run build
go test ./...
```

前端开发时保持 Go 服务运行，在另一个终端执行 `npm --prefix web run dev`。Vite 将 `/api` 转发到本机的 8090 端口。

| 目录 | 内容 |
| --- | --- |
| `cmd/nginx-pulse` | 程序入口和后台任务 |
| `internal/ingest`、`internal/db` | 日志跟踪、解析、写入和聚合 |
| `internal/api`、`internal/auth` | HTTP 接口、会话和鉴权 |
| `internal/proxy`、`internal/npm`、`internal/fail2ban` | 代理配置、迁移与封禁管理 |
| `web/src` | Vue 页面、组件和图表 |
| `deploy` | 日志和服务配置示例 |

## 许可证

[MIT](LICENSE)

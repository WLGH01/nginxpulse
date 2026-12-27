# NginxPulse

从一条异常请求追到对应站点，从一次带宽峰值找到消耗流量的路径。NginxPulse 读取 Nginx 的 JSON 访问日志，把流量分析、实时日志、反向代理和证书管理放在同一个面板里。

**Go · SQLite · Vue 3 · ECharts · Tailwind CSS**

前端资源编译进 Go 可执行文件。运行时无需 Node.js 或独立数据库服务。

[快速体验](#快速体验) · [界面预览](#界面预览) · [接入访问日志](#接入访问日志) · [部署与配置](#部署与配置)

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

## 快速体验

在仓库根目录选择一种方式启动。两种方式都会生成模拟访问记录。首次打开 [本地面板](http://127.0.0.1:8090) 时按向导创建管理员。

### Docker Compose

```sh
docker compose up -d --build
```

默认只在本机开放 8090 端口。演示数据放在独立的 `demo-data` 卷中。运行 `docker compose down` 停止演示，保留已有数据。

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
4. 使用独立的数据目录启动程序，去掉 `--mock`，然后访问一次被监控的站点，在 **实时日志** 查看新请求。

```nginx
access_log /var/log/nginx/pulse_access.log pulse_json;
```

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

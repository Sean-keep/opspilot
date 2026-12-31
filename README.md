# OpsPilot

自托管的 Web 运维控制台：通过浏览器管理多台 Ubuntu / Debian 服务器，做软件环境
安装、Python 应用发布、任务编排、健康检查与审计；内置「运维管理」页，一页查看
每台服务器的 systemd / Supervisor / Cron / Python 任务，支持启停、看日志、改名。

> **定位**：它是能对所有纳管机执行高权限动作的控制面，安全标准按堡垒机 /
> 发布系统定。默认只绑回环地址，请放在内网或 TLS 反代后面，不要直接暴露公网；
> operator 账号只发给完全可信的人员。

## 目录

- [功能全貌](#功能全貌)
- [快速部署（Ubuntu 24 一键脚本）](#快速部署ubuntu-24-一键脚本)
- [首次登录与纳管服务器](#首次登录与纳管服务器)
- [运维管理页](#运维管理页)
- [应用发布与回滚](#应用发布与回滚)
- [模板](#模板)
- [权限模型](#权限模型)
- [安全设计](#安全设计)
- [配置参考](#配置参考)
- [本地开发与测试](#本地开发与测试)
- [项目结构](#项目结构)
- [常见问题](#常见问题)
- [文档索引](#文档索引)

## 功能全貌

| 模块 | 做什么 |
|---|---|
| 服务器资产 | 登记服务器、SSH 主机密钥指纹确认、连通性与环境检查、事实快照 |
| 凭据 | SSH 密钥 / 密码 / 配置包加密存储（Fernet），前端永不回吐明文；配置包带归属与授权名单 |
| 任务引擎 | 独立 Worker 执行，租约心跳 + fencing、多机并行、取消、失败恢复、UNKNOWN 人工裁定、SSE 实时进度 |
| 模板 | 版本化模板（草稿→校验→测试→发布→弃用，已发布不可改），白名单动作编排环境安装 |
| 应用发布 | Python + systemd 应用钉版本发布、原子切换、健康检查、失败自动恢复、显式回滚 |
| 运维管理 | 按服务器汇总 systemd / Supervisor / Cron / Python 任务：发现、筛选、改名、重启 / 停止 / 关闭 / 启用、日志尾随 |
| 审计 | 登录、任务、发布、运维操作与拒绝全记录，日志递归脱敏 |

技术栈：Python 3.12 · FastAPI · SQLAlchemy 2.0 · Alembic · MySQL 8 ·
Vue 3 + TypeScript + Element Plus · Paramiko（SSH）· systemd 托管。
生产与远程运维动作一律裸机 + systemd，不用容器；仓库里的
`Dockerfile` / `docker-compose.yml` 只是本地快速体验入口。

## 快速部署（Ubuntu 24 一键脚本）

适用 Ubuntu 24.04（22.04 / Debian 12 也可），需 root。一条命令完成：
装 MySQL 8（本地模式）、建 venv、构建前端、生成密钥、迁移、建管理员、
装 systemd 单元、配 nginx、健康检查。

```bash
git clone https://github.com/Sean-keep/opspilot.git
cd opspilot
sudo ./scripts/deploy-ubuntu.sh
```

部署完浏览器打开 `http://127.0.0.1:8088`，用脚本打印的随机 admin
密码登录（只打印一次，请立即保存并改密）。

默认落点：

| 项 | 位置 |
|---|---|
| 安装目录 | `/opt/opspilot` |
| 配置文件 | `/etc/opspilot/opspilot.env`（600） |
| 主加密密钥 | `/etc/opspilot/master.key`（600，单独备份，丢了存量凭据解不开） |
| API | `127.0.0.1:8080`（只绑回环） |
| 前端（nginx） | `127.0.0.1:8088`（只绑回环，前面挂自己的 TLS 反代） |
| 数据库备份 | 升级前自动 mysqldump，保留最近 7 份（`BACKUP_KEEP` 可调） |

### 外部 MySQL

数据库在别处时，传连接参数即可，脚本不装不启本地 MySQL，
已配好的连接不会被改写：

```bash
OPSPILOT_DB_HOST=<非回环地址> OPSPILOT_DB_USER=<用户> \
OPSPILOT_DB_PASSWORD=<密码> OPSPILOT_DB_NAME=<库名> \
sudo -E ./scripts/deploy-ubuntu.sh
```

外部库需预先建好库并给账号该库的全部权限；连不上时脚本直接报错并说明查什么
（库是否已建、账号权限、来源 IP 白名单）。

### 无 systemd 环境

容器式、无 systemd 的主机上脚本自动降级：API / Worker 直接拉起进程，
pidfile 与日志在 `/opt/opspilot/data/`，本地 MySQL 用 `mysqld_safe` 拉起。
其余行为（备份、迁移、健康检查）一致。

### 升级

重跑同一条命令即升级，**不清数据**：

1. 库里已有表时先 mysqldump 备份并校验，备份失败默认中止；
2. 新代码在暂存目录构建（前端构建、依赖安装），旧版本继续服务；
3. 构建成功才停服务切换；切换后失败自动恢复旧代码并重启
   （数据库迁移不自动回退，脚本会打印升级前备份路径）；
4. 已有 env 值不覆盖，只补缺失键、只填空密钥；admin 密码不重置；
5. 主密钥文件丢失时拒绝静默生成新钥（那会让存量凭据全部解不开），
   确认旧钥可弃时才用 `ALLOW_GENERATE_MASTER_KEY=1`。

部署形态（绑定地址 / 端口 / 外部库模式）会记在
`/etc/opspilot/deploy-state.env`，重跑忘带参数也不会悄悄改变暴露面；
显式传参仍然优先。自定义参数重跑时建议带同样参数。

常用可调参数（环境变量）：`INSTALL_DIR`、`HTTP_PORT`、`API_PORT`、
`BIND_ADDR`（默认 `127.0.0.1`，改 `0.0.0.0` 前先想清楚暴露面）、
`ENV_FILE`、`WEB_ROOT`、`BRANCH`、`PIP_INDEX_URL`、`NPM_CONFIG_REGISTRY`。

> 生产 fail-fast：`OPSPILOT_ENV=production` 时 secret key（≥32 字符）、
> 数据库密码、主密钥任一缺失，脚本与应用启动都会直接报错，不带病运行。

### 手工部署

要逐步控制时见 [docs/local-install.md](docs/local-install.md) 与
[docs/deployment.md](docs/deployment.md)；systemd 单元在 `systemd/`。

## 首次登录与纳管服务器

1. 用 admin 登录，先改密码，再按需建 operator / viewer 账号。
2. 「凭据」页存入 SSH 密钥（加密落库，页面只显示元数据）。
3. 「服务器」页登记目标机，首次连接需人工确认 SSH 主机密钥指纹
   （不自动信任，改地址会清掉已确认指纹重新确认）。
4. 点「检查」跑连通性与环境采集，确认事实快照正常。
5. 目标机 SSH 用户默认非 root；需要提权的动作走 sudo 白名单
   （见 [docs/security-model.md](docs/security-model.md) 与运维管理一节的
   sudoers 示例）。

发布制品前记得配 `OPSPILOT_ARTIFACT_ALLOWED_HOSTS`（见配置参考）：
生产环境未配时拉取制品会被拒绝，这是供应链防护，不是故障。

## 运维管理页

「运维管理」页（路由 `/ops`）汇总一台服务器上已有的四类任务：

- **systemd 服务、Supervisor 程序、Cron 计划任务、Python 进程**，
  一页筛选（类型 / 状态 / 关键字），显示状态、PID、运行时长、下次运行；
  Cron 没有运行记录时显示「未记录」，不编数据。
- **改名**：默认以脚本名 / program 名命名，可改显示名，原名保留小字，
  可恢复默认；改名只影响本平台展示。
- **刷新采集**：只读采集落快照；采集失败时仍显示上次成功列表并标明已过期，
  不假装新鲜。快照超过时效（默认 1 天）后启停与日志拒绝执行，先重新采集。

启停语义：

| 操作 | systemd | Supervisor |
|---|---|---|
| 重启 | `systemctl restart` | `supervisorctl restart` |
| 停止 | `systemctl stop`（开机自启不变） | `supervisorctl stop`（autostart 不变） |
| 关闭 | `systemctl disable` + 立即 `stop` | 拒绝：需改配置 `autostart=false` 后 update，本页不在线改配置 |
| 启用 | `systemctl enable` + 立即 `start` | 拒绝：同上 |

- **Cron 只读**：不立即执行、不编辑、不删除；全页没有删除配置入口。
- **Python 进程**只有属于某个 systemd 服务时才能通过该服务启停 / 看日志；
  裸进程只读（按 PID 杀进程可能误杀复用该 PID 的进程）。
- **日志**：systemd 走 `journalctl`，Supervisor 走 `supervisorctl tail`；
  每页最多 1000 行、输出最多 256 KiB，截断会明确标注，失败明确报错，
  不显示假的空日志。
- 操作二次确认、即时反馈；命令退出码为 0 但状态不对也报失败，不假报成功；
  部分完成（如已禁用自启但停止失败）会说明哪一步已落地。
- 每次操作与每次拒绝都记审计（谁 / 服务器 / 任务 / 动作 / 结果）。

### 关键服务永不操作

ssh/sshd、docker/containerd、mysql/mariadb/postgresql/redis/mongodb/
elasticsearch/clickhouse-server、cron、supervisor、dbus、网络服务、
`opspilot-*`、`systemd-*` 默认禁止启停（日志仍可看，便于排障；
实例名、转义名、`group:all` 等绕过形态同样拒绝）。

确需操作某个时，在 API 与所有 Worker 的环境里同时按**全名**放行
（不支持通配符，写 `*` 会在启动时被拒绝）：

```ini
OPSPILOT_OPS_OPERATE_CRITICAL_ALLOWLIST=redis-server
```

目标机 sudoers 白名单示例与完整说明见
[docs/ops-management.md](docs/ops-management.md)。

## 应用发布与回滚

- 应用 + 环境定义后，按**钉死的版本号**发布（`latest` / `current` 等
  可变别名一律拒绝）；制品走拉取 URL + SHA-256 校验，校验不符拒绝解压。
- 发布计划在提交时就完整组装校验，组不出来的提交不会记成一条发布。
- 切换用软链原子翻转（`ln -s` + `mv -Tf`），没有 `current` 不存在的窗口；
  切换前失败线上不动，切换后失败自动恢复旧版本，首次发布失败且无处可放回
  会如实记录，不假装没事。
- 同一应用环境同时只允许一条未终结发布（数据库唯一约束兜底，
  并发输家收到 409 而不是 500）。
- 回滚是独立的发布记录，由操作员显式发起并二次确认；取消只停后续步骤，
  不自动回滚。
- 配置密钥不进任务行：任务参数里只有 `config_ref` 引用，Worker 执行时
  才解析；配置包带归属与授权名单，他人配置包借用须先授权，
  被授权者不能转授权。

## 模板

模板是版本化的环境安装编排（运行时 / Web / 应用 / 数据库 / 中间件），
内置示例在 `templates/`。生命周期：草稿 → 校验 → 测试 → 发布 → 弃用；
离开草稿正文即冻结，已发布版本不可改，只能弃用。

- 动作只走白名单注册表：argv 分离、无 shell 拼接、提权命令白名单、
  写路径白名单、载荷走 stdin 不进 argv。
- 参数渲染严格模式：未声明变量、函数调用、`${}` / `$()` / 反引号等
  一律拒绝；inputs JSON Schema 真正执行（类型 / 正则 / 枚举 / 范围）。
- 任务入口只接受模板引用（名称 + 版本 + 输入），自带模板正文直接拒绝；
  Worker 执行前回查已发布版本并校验 checksum，与目录不一致拒绝执行。
- 升级后模板目录为空时，重跑 `scripts/bootstrap.py` 导入内置模板，
  再逐个 validate → mark-tested → publish。

## 权限模型

三个默认角色，权限码在后端逐请求校验（前端隐藏按钮不算访问控制）：

| 角色 | 能力 |
|---|---|
| admin | 全部权限，含账号管理与审计查询 |
| operator | 纳管服务器、凭据、模板应用、发布 / 回滚、运维管理全部操作；不能管账号 |
| viewer | 只读：服务器、凭据元数据、模板、任务、发布记录、运维任务列表（不含完整命令行） |

运维管理权限单独拆分：

| 权限 | 能力 | 默认角色 |
|---|---|---|
| `ops.read` | 看任务列表（不含完整命令行） | viewer / operator / admin |
| `ops.refresh` | 触发只读采集 | operator / admin |
| `ops.rename` | 改显示名 | operator / admin |
| `ops.operate` | 重启 / 停止 / 关闭 / 启用 | operator / admin |
| `ops.logs` | 看任务日志 | operator / admin |

viewer 没有启停与日志权限，也无法经任务中心绕过：运维日志只存
`ops_action_results` 并按 `ops.logs` 门控。

> 存量部署升级后需重跑 `scripts/bootstrap.py`，新权限才会 attach 到
> 现有角色；未重跑时新接口对所有人 403（关门失败，不是开门失败）。
> bootstrap 只建不存在的管理员，绝不重置已有账号密码。

任务重试 / 裁定按任务类型复查专属权限：权限被回收后不能重放旧任务，
持有专属权限的人可以交接处理。

## 安全设计

- **远程执行**：SSH 主机密钥必须人工确认指纹；命令 argv 化 + 白名单动作，
  无通用 shell 动作；sudo 只放行白名单命令；默认非 root SSH。
- **凭据**：Fernet 加密落库，主密钥与密文分离存放（文件 600，
  group/world 可读时拒绝读取）；响应不含密钥材料；私钥以 600 临时文件使用。
- **注入防护**：拼进 systemd unit / env / 配置文件的字段拒绝换行与空白，
  `module_name` 等双层正则校验；模板渲染与 inputs Schema 双重校验。
- **SSRF / 供应链**：制品拉取走主机 allowlist，重定向逐跳复检，
  DNS 解析到内网拒绝（防 rebinding，curl 钉 IP）；tar 解包前预检成员，
  拒绝绝对路径 / `..` / 链接逃逸；健康检查目标 CIDR 白名单，
  云元数据与链路本地永远拒绝。
- **任务引擎**：租约心跳续租 + fencing，僵尸执行的写入被拒绝；
  非幂等步骤租约过期停在 `UNKNOWN` 等人工裁定，不猜、不自动重跑。
- **会话**：Argon2id 密码哈希、登录限流、SSE 进度用 60 秒单次 ticket
  （令牌不进 URL）；日志 JSON 输出并递归脱敏，带 `request_id`。
- **数据保护**：不覆盖已有数据目录；MySQL / Redis datadir 已存在时
  拒绝初始化；不清空、不重置 root 密码、不自动跑不可逆升级。

已知边界：登录限流计数在进程内存（单 API 进程够用，水平扩展需挪到
MySQL）；`keep_releases` 目前只是保留条数提示，无自动清理；
多机批次联动回滚未做。详见 [docs/security-model.md](docs/security-model.md)。

## 配置参考

配置文件默认 `/etc/opspilot/opspilot.env`，模板见 `.env.example`。
常用项：

| 键 | 说明 |
|---|---|
| `OPSPILOT_ENV` | `dev` / `staging` / `production`；生产开启 fail-fast 校验 |
| `OPSPILOT_API_HOST` / `OPSPILOT_API_PORT` | API 绑定，默认 `127.0.0.1:8080` |
| `OPSPILOT_DB_HOST/PORT/NAME/USER/PASSWORD` | 控制面 MySQL 连接 |
| `OPSPILOT_SECRET_KEY` | JWT 签名密钥，生产 ≥32 字符 |
| `OPSPILOT_MASTER_KEY_FILE` | 主加密密钥文件（600），与密文分离；或 `OPSPILOT_MASTER_KEY` 二选一 |
| `OPSPILOT_ARTIFACT_ALLOWED_HOSTS` | 制品拉取主机 allowlist（逗号分隔，`*.suffix` 支持子域）；**生产必填**，API 与每个 Worker 设同一值 |
| `OPSPILOT_HEALTHCHECK_ALLOWED_CIDRS` | 健康检查非公网目标 CIDR 白名单，默认仅回环 |
| `OPSPILOT_OPS_OPERATE_CRITICAL_ALLOWLIST` | 关键服务按全名放行，API 与 Worker 同值 |
| `OPSPILOT_OPS_SNAPSHOT_MAX_AGE_SECONDS` | 运维快照时效，默认 86400（1 天） |
| `OPSPILOT_WORKER_CONCURRENCY` | 单 Worker 并发执行数，默认 2 |
| `OPSPILOT_LEASE_SECONDS` / `OPSPILOT_HEARTBEAT_SECONDS` | 任务租约与心跳，默认 30 / 5 |
| `OPSPILOT_ACCESS_TOKEN_TTL` | 访问令牌有效期秒数，默认 3600 |
| `OPSPILOT_LOGIN_MAX_FAILURES` / `OPSPILOT_LOGIN_WINDOW_SECONDS` | 登录限流，默认 10 次 / 300 秒 |
| `OPSPILOT_LOG_RETENTION_DAYS` | 任务日志保留天数，默认 30 |
| `OPSPILOT_TELEGRAM_BOT_TOKEN` / `OPSPILOT_TELEGRAM_CHAT_ID` | 可选通知 |

MySQL 版本：按 **8.0** 兼容编写并在 8.0.46 验证（Ubuntu 24.04 官方源即
8.0），8.4 可直接运行。SQL 只用两者交集特性。

## 本地开发与测试

前置：Ubuntu 22.04 / 24.04 或 Debian 12、Python 3.12、Node.js 22、MySQL 8.0+。

```bash
sudo bash scripts/install-mysql.sh   # 增量建库建用户，不动已有 datadir
python3.12 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
cp .env.example .env && chmod 600 .env   # 填 DB 密码、SECRET_KEY、MASTER_KEY
alembic upgrade head
python scripts/bootstrap.py --admin-password '<足够长的密码>'
bash scripts/dev-up.sh               # 后台起 api + worker + 前端 dev
```

- API `http://127.0.0.1:8080`，前端 dev `http://127.0.0.1:5173`，
  健康检查 `curl -s http://127.0.0.1:8080/healthz`。

测试（集成测试连真 MySQL 的 `opspilot_test` 库并清空它，
连不上时相关用例 skip，不用 SQLite 冒充）：

```bash
. .venv/bin/activate && export PYTHONPATH=$(pwd)
pytest backend/tests worker/tests shared/tests templates
ruff check .
mypy backend worker shared templates
cd frontend && npm run lint && npm run typecheck && npm run test && npm run build
```

快速体验（可选，非生产）：`docker compose up --build -d` 后打开
`http://127.0.0.1:8088`，配置见 `.env.example` 的 quickstart 段；
端口默认只绑回环。

## 项目结构

```
backend/app/     FastAPI 应用：auth / inventory / credentials / catalog /
                 applications / deployments / orchestrator / opsmgmt / audit
worker/          独立 Worker 进程（与 API 同库，解密与 SSH 只在这里）
shared/          跨进程共享包：actions / templates / task_protocol / config
frontend/        Vue 3 控制台
templates/       内置模板（runtime / web / application / database / middleware）
migrations/      Alembic 版本化迁移
scripts/         一键部署、MySQL 安装、bootstrap、开发启动
systemd/         生产单元文件（opspilot-api / opspilot-worker）
docs/            架构、数据库、状态机、模板协议、安全模型、运维管理
```

`shared/` 可被 backend 与 worker import，反向绝不 import backend，
API 与 Worker 因此可独立进程部署。

## 常见问题

**部署完打不开页面？**
先查后端直连：`curl -s http://127.0.0.1:8080/healthz`。
后端正常而 8088 不通是 nginx 层问题；后端不通看
`journalctl -u opspilot-api -n 50`（无 systemd 看
`/opt/opspilot/data/` 下日志）。默认只绑回环，从别的机器访问需自备
TLS 反代，或显式 `BIND_ADDR=0.0.0.0` 重跑（先想清楚暴露面）。

**重跑部署脚本会动数据吗？**
不清数据：先备份、暂存构建、失败恢复旧代码；env 已有值不覆盖，
admin 密码不重置。会变的是代码升级、前端重建、服务重启（短暂中断）。
自定义过端口 / 目录 / 外部库时，形态已持久化，显式传参仍优先。

**外部 MySQL 连不上？**
确认库已建、账号对该库有全部权限、来源 IP 在白名单；
脚本报错会写明卡在哪一步。已配好的连接不会被脚本改写，
改连接请直接改 `/etc/opspilot/opspilot.env` 后重跑。

**发布时报制品主机不允许？**
生产环境 `OPSPILOT_ARTIFACT_ALLOWED_HOSTS` 未配或不含制品域名。
在 API 与每个 Worker 的 env 里设同一值后重启。

**运维管理页启停被拒？**
依次看：快照是否过期（先刷新采集）、目标是否关键服务（需全名放行）、
目标机 sudoers 是否配好、账号是否有 `ops.operate`（存量部署先重跑
bootstrap）。拒绝原因会写在页面与审计里。

**升级后旧配置包不能用了？**
旧版本误标 kind 的配置包会被拦下，用页面上的 reclassify 入口修正；
旧 `env_file` 包升级后默认仅 admin 可用，需要时在凭据页授权。

**主密钥丢了怎么办？**
存量凭据将无法解密。主密钥文件请单独备份；脚本拒绝静默生成新钥，
确认旧钥可弃才用 `ALLOW_GENERATE_MASTER_KEY=1`，之后需重新录入凭据。

**任务卡在 UNKNOWN？**
非幂等步骤租约过期后停下等人工裁定，是设计如此：确认目标机实际状态后
在任务详情里 resolve，不要直接重试整批。

## 文档索引

| 文档 | 内容 |
|---|---|
| [docs/architecture.md](docs/architecture.md) | 进程边界、模块划分、依赖方向 |
| [docs/database.md](docs/database.md) | 表设计、迁移策略、约定 |
| [docs/state-machines.md](docs/state-machines.md) | 任务 / Run / Step 状态机、取消与恢复 |
| [docs/template-protocol.md](docs/template-protocol.md) | 模板格式、Action Registry、参数渲染 |
| [docs/deployment.md](docs/deployment.md) | 发布计划、原子切换、恢复策略、密钥走向 |
| [docs/security-model.md](docs/security-model.md) | 威胁模型、认证、RBAC、脱敏、已知限制 |
| [docs/ops-management.md](docs/ops-management.md) | 运维管理：发现、启停语义、关键服务、sudoers |
| [docs/local-install.md](docs/local-install.md) | 本机从零到可用的完整步骤 |

# 运维管理: 任务发现、启停与日志

「运维管理」页汇总一台服务器上已有的 systemd 服务、Supervisor 程序、Cron
计划任务与 Python 进程。采集是只读的; 启停与日志是独立权限的写操作。

## 权限

| 权限 | 能力 | 默认角色 |
| --- | --- | --- |
| `ops.read` | 看任务列表 (不含完整命令行) | viewer / operator / admin |
| `ops.refresh` | 触发只读采集 | operator / admin |
| `ops.rename` | 改显示名 (只改本平台) | operator / admin |
| `ops.operate` | 重启 / 停止 / 关闭 / 启用 | operator / admin |
| `ops.logs` | 看任务日志尾随 | operator / admin |

viewer 没有启停与日志权限, 也无法通过任务中心的 `task.read` 绕过: 日志
输出只存 `ops_action_results` 并按 `ops.logs` 门控, 不进任务步骤/日志。

存量部署升级后需重跑 `scripts/bootstrap.py`, 新权限才会 attach 到现有
角色 (operator 获得 `ops.operate`/`ops.logs`, viewer 不获得); 未重跑时
新接口对所有人 403, 是关门失败而不是开门失败。数据库需先跑迁移
`0008_ops_actions`。

## 启停语义

| 操作 | systemd | Supervisor |
| --- | --- | --- |
| 重启 | `systemctl restart` | `supervisorctl restart` |
| 停止 | `systemctl stop` (开机自启不变) | `supervisorctl stop` (autostart 不变) |
| 关闭 | `systemctl disable` + 立即 `stop` | 拒绝: 需改配置 `autostart=false` 后 `supervisorctl update`, 本页不在线改配置 |
| 启用 | `systemctl enable` + 立即 `start` | 拒绝: 同上 |

- Cron 只读: 不立即执行、不编辑、不删除。没有删除配置入口。
- Python 进程只有在发现它属于某个 systemd 服务时才能通过该服务启停/看
  日志; 裸进程只读 (按 PID 杀进程可能误杀复用该 PID 的进程)。
- 前端只传不透明的 `ops_task_id`, 服务端从该服务器最近一次采集快照解析
  真实 unit/program; 不在快照里的目标直接拒绝。Worker 执行前复检目标
  形状、来源一致性与关键服务名单, 执行后回读状态确认, 命令退出码为 0
  但状态不对也报失败, 不假报成功。部分完成 (如已禁用自启但停止失败)
  会明确说明哪一步已落地。
- 每次操作与每次拒绝都记审计 (谁 / 服务器 / 任务 / 动作 / 结果)。

## 关键服务保护

ssh/sshd、docker/containerd、mysql/mariadb/postgresql/redis/mongodb/
elasticsearch/clickhouse-server、cron、supervisor、dbus、网络服务、
`opspilot-*`、`systemd-*` 默认禁止启停 (日志仍可看, 便于排障)。
确需操作某个时, 在 API 与所有 Worker 的环境里同时设置按全名放行:

```ini
# 逗号分隔, 只认全名, 不支持通配符 (写 * 会在启动时被拒绝)
OPSPILOT_OPS_OPERATE_CRITICAL_ALLOWLIST=redis-server
```

## 日志

- systemd: `journalctl --no-pager --output=short-iso -u <unit> -n <行数>`;
  SSH 用户无 journal 权限时自动以同一固定 argv 走 `sudo -n` 重试一次,
  仍失败则明确报错, 不显示假的空日志。
- Supervisor: `supervisorctl tail -<字节数> <program> stdout|stderr`
  (tail 的数字是字节不是行数), 本地按行分页。
- 上限: 每页最多 1000 行, 往前翻最多 offset 4000 行, 输出最多
  256 KiB (SSH 层只保留滚动尾部, 不全量进内存), 截断会明确标注。

## 目标机 sudoers

systemd 启停走 `sudo -n /usr/bin/systemctl ...`, journal 兜底走
`sudo -n /usr/bin/journalctl ...`。目标机 SSH 用户需要对应的 NOPASSWD
白名单, 例如 (按实际用户改名, 并用 `visudo -c` 校验):

```sudoers
Cmnd_Alias OPSPILOT_OPS = \
    /usr/bin/systemctl restart -- *.service, \
    /usr/bin/systemctl stop -- *.service, \
    /usr/bin/systemctl start -- *.service, \
    /usr/bin/systemctl disable -- *.service, \
    /usr/bin/systemctl enable -- *.service, \
    /usr/bin/journalctl --no-pager --output=short-iso -u *.service -n *
opspilot ALL=(root) NOPASSWD: OPSPILOT_OPS
```

注意 sudoers 的 `*` 能匹配空格与多参数, 它只是主机侧的第二道防线;
第一道是服务端固定 argv 白名单 + 关键服务名单 + 快照解析, 不要只靠
sudoers 收口。Supervisor 走其 unix socket, 与采集时同一权限; socket
拒绝时操作会明确失败。

## 未验证边界

真实 SSH 目标机、真实 MySQL 迁移与浏览器点击需在部署环境验证; 自动化
测试覆盖的是命令契约 (真实输出样例)、权限矩阵、白名单/关键名单拒绝
与假成功回归。

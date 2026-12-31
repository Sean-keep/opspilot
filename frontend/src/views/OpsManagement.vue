<script setup lang="ts">
/**
 * 运维管理 (read-only): systemd / Supervisor / cron / Python tasks discovered
 * on one server, from the latest collection snapshot.
 *
 * This page never changes host state. Refresh only enqueues a collection
 * task for the Worker; rename only edits our display-name registry. Every
 * action reports its real outcome — a queued refresh is not shown as a
 * completed one, and a failed rename keeps the editor open with the error.
 */
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'

import { ApiError, NetworkError } from '@/api/client'
import { listServers } from '@/api/inventory'
import { listOpsTasks, refreshOpsServer, renameOpsTask } from '@/api/opsmgmt'
import PermissionGate from '@/components/PermissionGate.vue'
import RequestError from '@/components/RequestError.vue'
import { useAuthStore } from '@/stores/auth'
import type { OpsSource, OpsTaskListOut, OpsTaskOut, ServerOut } from '@/types/api'

const auth = useAuthStore()

const servers = ref<ServerOut[]>([])
const serverId = ref<number | null>(null)
const data = ref<OpsTaskListOut | null>(null)
const loading = ref(false)
const loadError = ref<unknown>(null)

const activeSource = ref<'all' | OpsSource>('all')
const statusFilter = ref('')
const search = ref('')
let searchTimer: ReturnType<typeof setTimeout> | null = null

const message = ref<{ kind: 'ok' | 'bad'; text: string } | null>(null)
const refreshing = ref(false)
let pollTimer: ReturnType<typeof setTimeout> | null = null
let pollGeneration = 0

const expandedKey = ref<string | null>(null)
const editingKey = ref<string | null>(null)
const editName = ref('')
const savingKey = ref<string | null>(null)
const rowError = ref<Record<string, string>>({})

const SOURCE_TABS: { key: 'all' | OpsSource; label: string }[] = [
  { key: 'all', label: '全部' },
  { key: 'systemd', label: 'systemd' },
  { key: 'supervisor', label: 'Supervisor' },
  { key: 'cron', label: 'Cron' },
  { key: 'python', label: 'Python' },
]

const STATUS_LABELS: Record<string, string> = {
  running: '运行中',
  stopped: '已停止',
  failed: '失败',
  exited: '已退出',
  starting: '启动中',
  stopping: '停止中',
  scheduled: '已计划',
  backoff: '退避重试',
  unknown: '未知',
}

const selectableServers = computed(() => servers.value.filter((s) => s.status !== 'deleted'))
const canRefresh = computed(() => auth.hasPermission('ops.refresh'))
const counts = computed(() => data.value?.counts ?? { total: 0, by_source: {}, by_status: {} })
const statusOptions = computed(() => Object.keys(counts.value.by_status).sort())
const neverCollected = computed(
  () => data.value !== null && data.value.collected_at === null,
)
const lastAttemptFailed = computed(
  () =>
    data.value !== null &&
    data.value.last_attempt_status === 'failed' &&
    data.value.last_attempt_at !== data.value.collected_at,
)
const sourceErrorEntries = computed(() => Object.entries(data.value?.source_errors ?? {}))

function messageOf(cause: unknown): string {
  if (cause instanceof ApiError || cause instanceof NetworkError) {
    return cause.message
  }
  return '操作失败'
}

function itemKey(item: OpsTaskOut): string {
  return `${item.source}:${item.raw_name}`
}

function sourceLabel(source: string): string {
  return SOURCE_TABS.find((t) => t.key === source)?.label ?? source
}

function statusLabel(status: string): string {
  return STATUS_LABELS[status] ?? status
}

function tabCount(key: 'all' | OpsSource): number {
  return key === 'all' ? counts.value.total : (counts.value.by_source[key] ?? 0)
}

function formatTime(value: string | null): string {
  if (!value) {
    return '—'
  }
  return new Date(value).toLocaleString('zh-CN', { hour12: false })
}

function formatUptime(seconds: number | null): string {
  if (seconds === null || seconds === undefined) {
    return '—'
  }
  if (seconds < 60) {
    return `${seconds} 秒`
  }
  if (seconds < 3600) {
    return `${Math.floor(seconds / 60)} 分钟`
  }
  if (seconds < 86400) {
    return `${Math.floor(seconds / 3600)} 小时 ${Math.floor((seconds % 3600) / 60)} 分钟`
  }
  return `${Math.floor(seconds / 86400)} 天 ${Math.floor((seconds % 86400) / 3600)} 小时`
}

/** Small print under the name: the host-side identity, minus any command. */
function rawDisplay(item: OpsTaskOut): string {
  if (item.source === 'cron') {
    const schedule = String(item.detail.schedule ?? '')
    const origin = item.detail.origin === 'system' ? '系统 crontab' : '用户 crontab'
    return `${schedule} · ${origin}`
  }
  return item.raw_name
}

function detailText(item: OpsTaskOut, key: string): string {
  const value = item.detail[key]
  return typeof value === 'string' ? value : ''
}

async function loadServers(): Promise<void> {
  loading.value = true
  loadError.value = null
  try {
    servers.value = await listServers()
    const first =
      selectableServers.value.find((s) => s.status === 'active') ?? selectableServers.value[0]
    serverId.value = first?.id ?? null
    if (serverId.value !== null) {
      await loadTasks()
    }
  } catch (cause) {
    loadError.value = cause
  } finally {
    loading.value = false
  }
}

async function loadTasks(): Promise<void> {
  if (serverId.value === null) {
    data.value = null
    return
  }
  loading.value = true
  try {
    data.value = await listOpsTasks({
      serverId: serverId.value,
      source: activeSource.value === 'all' ? undefined : activeSource.value,
      status: statusFilter.value || undefined,
      q: search.value.trim() || undefined,
    })
    loadError.value = null
  } catch (cause) {
    loadError.value = cause
  } finally {
    loading.value = false
  }
}

function onServerChange(): void {
  stopPolling()
  message.value = null
  expandedKey.value = null
  editingKey.value = null
  void loadTasks()
}

function onSourceTab(key: 'all' | OpsSource): void {
  activeSource.value = key
  void loadTasks()
}

function onSearchInput(): void {
  if (searchTimer !== null) {
    clearTimeout(searchTimer)
  }
  searchTimer = setTimeout(() => void loadTasks(), 300)
}

function stopPolling(): void {
  pollGeneration += 1
  if (pollTimer !== null) {
    clearTimeout(pollTimer)
    pollTimer = null
  }
  refreshing.value = false
}

/**
 * Queue a collection, then poll until the snapshot actually moves.
 * The button stays busy and the banner says 排队/采集中 until the Worker
 * lands a new attempt; a failed attempt or a timeout is reported as such,
 * never as success.
 */
async function refresh(): Promise<void> {
  if (serverId.value === null || refreshing.value) {
    return
  }
  const targetServer = serverId.value
  const beforeAttempt = data.value?.last_attempt_at ?? null
  refreshing.value = true
  message.value = null
  let taskId: number
  try {
    const task = await refreshOpsServer(targetServer)
    taskId = task.id
  } catch (cause) {
    refreshing.value = false
    message.value = { kind: 'bad', text: `采集任务提交失败：${messageOf(cause)}` }
    return
  }
  message.value = {
    kind: 'ok',
    text: `采集已排队（任务 #${taskId}），等待 Worker 采集…`,
  }

  const generation = ++pollGeneration
  let attempts = 0
  const poll = async (): Promise<void> => {
    if (generation !== pollGeneration || serverId.value !== targetServer) {
      return
    }
    attempts += 1
    await loadTasks()
    if (generation !== pollGeneration) {
      return
    }
    const attemptAt = data.value?.last_attempt_at ?? null
    if (attemptAt !== null && attemptAt !== beforeAttempt) {
      refreshing.value = false
      if (data.value?.last_attempt_status === 'failed') {
        message.value = {
          kind: 'bad',
          text: `采集失败：${data.value.last_attempt_error || '未知错误'}（当前仍显示上次成功的数据）`,
        }
      } else {
        message.value = {
          kind: 'ok',
          text: `采集完成，采集时间 ${formatTime(data.value?.collected_at ?? null)}，共 ${counts.value.total} 个任务`,
        }
      }
      return
    }
    if (attempts >= 20) {
      refreshing.value = false
      message.value = {
        kind: 'bad',
        text: '采集仍在进行或 Worker 未响应，可稍后点「重新加载」查看，不要重复提交',
      }
      return
    }
    pollTimer = setTimeout(() => void poll(), 3000)
  }
  pollTimer = setTimeout(() => void poll(), 1500)
}

// -- rename ---------------------------------------------------------------
function startEdit(item: OpsTaskOut): void {
  editingKey.value = itemKey(item)
  editName.value = item.custom_name || item.name
  const next = { ...rowError.value }
  delete next[itemKey(item)]
  rowError.value = next
}

function cancelEdit(): void {
  editingKey.value = null
}

async function applyRename(item: OpsTaskOut, customName: string): Promise<void> {
  if (serverId.value === null) {
    return
  }
  const key = itemKey(item)
  savingKey.value = key
  try {
    const result = await renameOpsTask({
      server_id: serverId.value,
      source: item.source,
      raw_name: item.raw_name,
      custom_name: customName,
    })
    item.custom_name = result.custom_name
    item.name = result.name
    editingKey.value = null
    message.value = {
      kind: 'ok',
      text: result.custom_name
        ? `已改名为「${result.name}」`
        : `已恢复默认名称「${result.name}」`,
    }
  } catch (cause) {
    // Keep the editor open and say why; do not pretend it saved.
    rowError.value = { ...rowError.value, [key]: `保存失败：${messageOf(cause)}` }
  } finally {
    savingKey.value = null
  }
}

function toggleExpand(item: OpsTaskOut): void {
  const key = itemKey(item)
  expandedKey.value = expandedKey.value === key ? null : key
}

onMounted(() => void loadServers())
onBeforeUnmount(() => {
  stopPolling()
  if (searchTimer !== null) {
    clearTimeout(searchTimer)
  }
})
</script>

<template>
  <section class="ops">
    <header class="ops-header">
      <div>
        <h1 class="ops-title">运维管理</h1>
        <p class="ops-hint">
          只读查看服务器上的 systemd、Supervisor、Cron 与 Python
          任务。刷新采集只读取目标机，不会启停或修改任何任务；改名只改本平台的显示名称。
        </p>
      </div>
      <div class="ops-header-actions">
        <button class="btn" type="button" :disabled="loading" @click="loadTasks">
          {{ loading ? '加载中…' : '重新加载' }}
        </button>
        <PermissionGate permission="ops.refresh">
          <button
            class="btn btn-primary"
            type="button"
            :disabled="refreshing || serverId === null"
            @click="refresh"
          >
            {{ refreshing ? '采集中…' : '刷新采集' }}
          </button>
        </PermissionGate>
      </div>
    </header>

    <RequestError v-if="loadError !== null" :error="loadError" />
    <p v-if="message" class="ops-message" :class="message.kind" role="status">
      {{ message.text }}
    </p>
    <p v-if="lastAttemptFailed" class="ops-message bad" role="alert">
      上次采集失败（{{ formatTime(data?.last_attempt_at ?? null) }}）：{{
        data?.last_attempt_error || '未知错误'
      }}。当前显示的是 {{ formatTime(data?.collected_at ?? null) }} 采集的数据。
    </p>
    <p v-for="[source, error] in sourceErrorEntries" :key="source" class="ops-message warn">
      {{ sourceLabel(source) }}：{{ error }}
    </p>

    <div class="ops-toolbar">
      <label class="field">
        <span class="field-label">服务器</span>
        <select v-model="serverId" class="field-input" @change="onServerChange">
          <option v-if="selectableServers.length === 0" :value="null">暂无服务器</option>
          <option v-for="server in selectableServers" :key="server.id" :value="server.id">
            {{ server.name }}（{{ server.hostname }}）{{ server.status !== 'active' ? ' · 已停用' : '' }}
          </option>
        </select>
      </label>
      <label class="field">
        <span class="field-label">状态</span>
        <select v-model="statusFilter" class="field-input" @change="loadTasks">
          <option value="">全部状态</option>
          <option v-for="status in statusOptions" :key="status" :value="status">
            {{ statusLabel(status) }}
          </option>
        </select>
      </label>
      <label class="field field-search">
        <span class="field-label">搜索</span>
        <input
          v-model="search"
          class="field-input"
          type="search"
          placeholder="按名称搜索"
          @input="onSearchInput"
        />
      </label>
      <div class="ops-collected">
        <template v-if="data?.collected_at">
          采集时间：{{ formatTime(data.collected_at) }}
          <span v-if="data.snapshot_status === 'partial'">（部分来源不可用）</span>
        </template>
        <template v-else-if="serverId !== null">尚未采集</template>
      </div>
    </div>

    <div v-if="serverId !== null && data !== null" class="ops-overview">
      <div class="overview-card">
        <span class="overview-num">{{ counts.total }}</span>
        <span class="overview-label">任务总数</span>
      </div>
      <div class="overview-card">
        <span class="overview-num">{{ counts.by_status.running ?? 0 }}</span>
        <span class="overview-label">运行中</span>
      </div>
      <div class="overview-card">
        <span class="overview-num">{{ counts.by_status.scheduled ?? 0 }}</span>
        <span class="overview-label">已计划（Cron）</span>
      </div>
      <div class="overview-card">
        <span class="overview-num">{{ counts.by_status.stopped ?? 0 }}</span>
        <span class="overview-label">已停止</span>
      </div>
      <div class="overview-card">
        <span class="overview-num" :class="{ danger: (counts.by_status.failed ?? 0) > 0 }">
          {{ counts.by_status.failed ?? 0 }}
        </span>
        <span class="overview-label">失败</span>
      </div>
    </div>

    <div class="ops-tabs" role="tablist" aria-label="任务类型">
      <button
        v-for="tab in SOURCE_TABS"
        :key="tab.key"
        class="ops-tab"
        :class="{ active: activeSource === tab.key }"
        type="button"
        role="tab"
        :aria-selected="activeSource === tab.key"
        @click="onSourceTab(tab.key)"
      >
        {{ tab.label }}（{{ tabCount(tab.key) }}）
      </button>
    </div>

    <div v-if="selectableServers.length === 0 && !loading" class="ops-empty">
      还没有服务器。先在「服务器」页面添加并确认主机密钥，再回来采集。
    </div>
    <div v-else-if="loading && data === null" class="ops-empty">加载中…</div>
    <div v-else-if="neverCollected" class="ops-empty">
      <template v-if="canRefresh">
        这台服务器尚未采集过。点右上角「刷新采集」，Worker 会只读采集
        systemd、Supervisor、Cron 与 Python 任务。
      </template>
      <template v-else>
        这台服务器尚未采集过。当前账号只有查看权限，请联系有采集权限的管理员先刷新采集。
      </template>
    </div>
    <div v-else-if="data !== null && data.items.length === 0" class="ops-empty">
      当前筛选下没有任务。可以切换类型页签，或清空状态与搜索条件。
    </div>

    <table v-else-if="data !== null" class="ops-table">
      <thead>
        <tr>
          <th>名称</th>
          <th>类型</th>
          <th>状态</th>
          <th>PID</th>
          <th>运行时长</th>
          <th>下次运行</th>
          <th class="col-actions">操作</th>
        </tr>
      </thead>
      <tbody>
        <template v-for="item in data.items" :key="itemKey(item)">
          <tr>
            <td>
              <div v-if="editingKey === itemKey(item)" class="rename-edit">
                <input
                  v-model="editName"
                  class="field-input rename-input"
                  maxlength="128"
                  :disabled="savingKey === itemKey(item)"
                  @keyup.enter="applyRename(item, editName.trim())"
                  @keyup.esc="cancelEdit"
                />
                <button
                  class="btn btn-small btn-primary"
                  type="button"
                  :disabled="savingKey === itemKey(item)"
                  @click="applyRename(item, editName.trim())"
                >
                  {{ savingKey === itemKey(item) ? '保存中…' : '保存' }}
                </button>
                <button class="btn btn-small" type="button" @click="cancelEdit">取消</button>
              </div>
              <div v-else class="task-name">
                {{ item.name }}
                <span v-if="item.custom_name" class="custom-badge">自定义</span>
              </div>
              <div class="task-sub">
                {{ rawDisplay(item) }}
                <template v-if="item.custom_name"> · 默认名 {{ item.default_name }}</template>
              </div>
              <p v-if="rowError[itemKey(item)]" class="row-error" role="alert">
                {{ rowError[itemKey(item)] }}
              </p>
            </td>
            <td>{{ sourceLabel(item.source) }}</td>
            <td>
              <span class="pill" :class="`pill-${item.status}`">{{ statusLabel(item.status) }}</span>
            </td>
            <td>{{ item.pid ?? '—' }}</td>
            <td>{{ formatUptime(item.uptime_seconds) }}</td>
            <td>{{ item.source === 'cron' ? formatTime(item.next_run_at) : '—' }}</td>
            <td class="col-actions">
              <div class="row-actions">
                <button class="btn btn-small" type="button" @click="toggleExpand(item)">
                  {{ expandedKey === itemKey(item) ? '收起' : '详情' }}
                </button>
                <PermissionGate permission="ops.rename">
                  <button
                    class="btn btn-small"
                    type="button"
                    :disabled="savingKey === itemKey(item)"
                    @click="startEdit(item)"
                  >
                    改名
                  </button>
                  <button
                    v-if="item.custom_name"
                    class="btn btn-small"
                    type="button"
                    :disabled="savingKey === itemKey(item)"
                    @click="applyRename(item, '')"
                  >
                    恢复默认
                  </button>
                </PermissionGate>
              </div>
            </td>
          </tr>
          <tr v-if="expandedKey === itemKey(item)" class="detail-row">
            <td colspan="7">
              <dl class="detail-list">
                <template v-if="detailText(item, 'description')">
                  <dt>描述</dt>
                  <dd>{{ detailText(item, 'description') }}</dd>
                </template>
                <template v-if="item.source === 'cron'">
                  <dt>计划</dt>
                  <dd class="mono">{{ detailText(item, 'schedule') }}</dd>
                  <dt>上次运行</dt>
                  <dd>未记录（cron 本身不保存运行历史）</dd>
                  <dt>下次运行</dt>
                  <dd>{{ formatTime(item.next_run_at) }}</dd>
                </template>
                <template v-if="item.source === 'systemd'">
                  <dt>开机启用</dt>
                  <dd>{{ detailText(item, 'unit_file_state') || '—' }}</dd>
                  <dt>启动时间</dt>
                  <dd>{{ detailText(item, 'started_at') || '—' }}</dd>
                </template>
                <template v-if="item.source === 'python'">
                  <dt>脚本</dt>
                  <dd class="mono">{{ detailText(item, 'script') }}</dd>
                  <template v-if="detailText(item, 'systemd_unit')">
                    <dt>所属服务</dt>
                    <dd>{{ detailText(item, 'systemd_unit') }}</dd>
                  </template>
                </template>
                <dt>命令</dt>
                <dd v-if="item.detail.command_masked" class="muted">
                  已隐藏（当前权限不可见完整命令）
                </dd>
                <dd v-else class="mono">{{ detailText(item, 'command') || '—' }}</dd>
              </dl>
            </td>
          </tr>
        </template>
      </tbody>
    </table>
  </section>
</template>

<style scoped>
.ops-title {
  margin: 0 0 4px;
  font-size: 20px;
  font-weight: 600;
}

.ops-hint {
  margin: 0;
  color: #909399;
}

.ops-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 16px;
  margin-bottom: 16px;
}

.ops-header-actions {
  display: flex;
  gap: 8px;
  flex-shrink: 0;
}

.ops-message {
  margin: 0 0 12px;
  padding: 10px 14px;
  border-radius: 6px;
  font-size: 13px;
}

.ops-message.ok {
  color: #3f7a1e;
  background: #f0f9eb;
  border: 1px solid #c2e7b0;
}

.ops-message.bad {
  color: #b03030;
  background: #fef0f0;
  border: 1px solid #fbc4c4;
}

.ops-message.warn {
  color: #8a5a12;
  background: #fdf6ec;
  border: 1px solid #f5dab1;
}

.ops-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  gap: 14px;
  margin-bottom: 14px;
}

.field {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.field-search {
  min-width: 200px;
}

.field-label {
  color: #606266;
  font-size: 13px;
}

.field-input {
  padding: 8px 10px;
  border: 1px solid var(--opspilot-border);
  border-radius: 4px;
  background: #fff;
  font-size: 13px;
}

.ops-collected {
  margin-left: auto;
  color: #909399;
  font-size: 13px;
}

.ops-overview {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  margin-bottom: 14px;
}

.overview-card {
  display: flex;
  flex-direction: column;
  min-width: 120px;
  padding: 12px 16px;
  background: #fff;
  border: 1px solid var(--opspilot-border);
  border-radius: 8px;
}

.overview-num {
  font-size: 22px;
  font-weight: 600;
}

.overview-num.danger {
  color: #d64545;
}

.overview-label {
  color: #909399;
  font-size: 12px;
}

.ops-tabs {
  display: flex;
  gap: 4px;
  margin-bottom: 0;
}

.ops-tab {
  padding: 8px 16px;
  border: 1px solid var(--opspilot-border);
  border-bottom: none;
  border-radius: 6px 6px 0 0;
  background: #f5f7fa;
  color: #606266;
  font-size: 13px;
  cursor: pointer;
}

.ops-tab.active {
  background: #fff;
  color: #303133;
  font-weight: 600;
}

.ops-empty {
  padding: 32px;
  color: #909399;
  text-align: center;
  background: #fff;
  border: 1px solid var(--opspilot-border);
  border-radius: 8px;
}

.ops-table {
  width: 100%;
  background: #fff;
  border: 1px solid var(--opspilot-border);
  border-collapse: collapse;
  border-radius: 0 8px 8px 8px;
}

.ops-table th,
.ops-table td {
  padding: 12px 14px;
  border-bottom: 1px solid var(--opspilot-border);
  font-size: 13px;
  text-align: left;
  vertical-align: top;
}

.ops-table th {
  color: #606266;
  font-weight: 500;
  background: #fafafa;
}

.ops-table tr:last-child td {
  border-bottom: none;
}

.task-name {
  font-weight: 600;
}

.custom-badge {
  margin-left: 6px;
  padding: 1px 6px;
  border-radius: 3px;
  background: #ecf5ff;
  color: #2f6fb2;
  font-size: 11px;
  font-weight: 400;
}

.task-sub {
  margin-top: 2px;
  color: #909399;
  font-size: 12px;
  word-break: break-all;
}

.row-error {
  margin: 6px 0 0;
  color: #d64545;
  font-size: 12px;
}

.col-actions {
  width: 230px;
}

.row-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.rename-edit {
  display: flex;
  gap: 6px;
  align-items: center;
}

.rename-input {
  min-width: 160px;
}

.detail-row td {
  background: #fafbfc;
}

.detail-list {
  display: grid;
  grid-template-columns: 90px 1fr;
  gap: 6px 14px;
  margin: 0;
}

.detail-list dt {
  color: #909399;
}

.detail-list dd {
  margin: 0;
  word-break: break-all;
}

.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}

.muted {
  color: #909399;
}

.pill {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 10px;
  font-size: 12px;
}

.pill-running {
  color: #3f7a1e;
  background: #f0f9eb;
}

.pill-scheduled {
  color: #2f6fb2;
  background: #ecf5ff;
}

.pill-failed {
  color: #b03030;
  background: #fef0f0;
}

.pill-starting,
.pill-stopping,
.pill-backoff {
  color: #8a5a12;
  background: #fdf6ec;
}

.pill-stopped,
.pill-exited,
.pill-unknown {
  color: #606266;
  background: #f4f4f5;
}

.btn {
  padding: 8px 14px;
  border: 1px solid var(--opspilot-border);
  border-radius: 4px;
  background: #fff;
  color: #606266;
  font-size: 13px;
  cursor: pointer;
}

.btn:disabled {
  cursor: not-allowed;
  opacity: 0.55;
}

.btn-primary {
  border-color: #409eff;
  background: #409eff;
  color: #fff;
}

.btn-small {
  padding: 5px 10px;
  font-size: 12px;
}
</style>

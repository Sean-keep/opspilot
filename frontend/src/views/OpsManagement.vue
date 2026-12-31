<script setup lang="ts">
/**
 * 运维管理: systemd / Supervisor / cron / Python tasks discovered on one
 * server, from the latest collection snapshot.
 *
 * Refresh only enqueues a collection; rename only edits our display-name
 * registry. Restart/stop/disable/enable and log tails (operator-only:
 * ops.operate / ops.logs) enqueue a job for the Worker and this page
 * polls its result — queued is shown as queued, success only after the
 * worker verified the new state, and failure carries the remote error.
 * Buttons the backend would refuse (critical services, cron, unmanaged
 * Python, Supervisor 关闭/启用) are disabled with the server's reason.
 */
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'

import { ApiError, NetworkError } from '@/api/client'
import { listServers } from '@/api/inventory'
import {
  getOpsResult,
  listOpsTasks,
  operateOpsTask,
  refreshOpsServer,
  renameOpsTask,
  requestOpsLogs,
} from '@/api/opsmgmt'
import PermissionGate from '@/components/PermissionGate.vue'
import RequestError from '@/components/RequestError.vue'
import { useAuthStore } from '@/stores/auth'
import type { OpsAction, OpsResultOut, OpsSource, OpsTaskListOut, OpsTaskOut, ServerOut } from '@/types/api'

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

// -- operate / logs ---------------------------------------------------------
const ACTION_LABELS: Record<OpsAction, string> = {
  restart: '重启',
  stop: '停止',
  disable: '关闭',
  enable: '启用',
}
const ACTION_ORDER: OpsAction[] = ['restart', 'stop', 'disable', 'enable']
const pendingAction = ref<{ item: OpsTaskOut; action: OpsAction } | null>(null)
const busyKeys = ref<Record<string, boolean>>({})
const logsItem = ref<OpsTaskOut | null>(null)
const logsResult = ref<OpsResultOut | null>(null)
const logsLoading = ref(false)
const logsError = ref('')
const logsLines = ref(200)
const logsOffset = ref(0)
const logsStream = ref<'stdout' | 'stderr'>('stdout')
const actionGenerations = new Map<string, number>()
let loadGeneration = 0
let logsGeneration = 0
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
const canOperate = computed(() => auth.hasPermission('ops.operate'))
const canLogs = computed(() => auth.hasPermission('ops.logs'))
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
  // Generation guard: a slow earlier response must not overwrite a newer
  // server/filter/search result (or clear its loading state).
  const generation = ++loadGeneration
  const requestedServer = serverId.value
  loading.value = true
  try {
    const result = await listOpsTasks({
      serverId: requestedServer,
      source: activeSource.value === 'all' ? undefined : activeSource.value,
      status: statusFilter.value || undefined,
      q: search.value.trim() || undefined,
    })
    if (generation !== loadGeneration) {
      return
    }
    data.value = result
    loadError.value = null
  } catch (cause) {
    if (generation === loadGeneration) {
      loadError.value = cause
    }
  } finally {
    if (generation === loadGeneration) {
      loading.value = false
    }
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
async function refresh(prefix = ''): Promise<void> {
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
    text: `${prefix}采集已排队（任务 #${taskId}），等待 Worker 采集…`,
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

// -- operate ----------------------------------------------------------------
function actionSemantics(item: OpsTaskOut, action: OpsAction): string {
  const target = item.effective_name || item.raw_name
  if (item.effective_source === 'supervisor') {
    return action === 'restart'
      ? `supervisorctl restart ${target}（自启设置不变）`
      : `supervisorctl stop ${target}（自启设置不变，supervisord 重启后仍会按 autostart 拉起）`
  }
  const verbs: Record<OpsAction, string> = {
    restart: `systemctl restart ${target}`,
    stop: `systemctl stop ${target}（开机自启不变）`,
    disable: `systemctl disable ${target} 并立即停止（关闭后开机不再自启）`,
    enable: `systemctl enable ${target} 并立即启动（恢复开机自启）`,
  }
  return verbs[action]
}

function askAction(item: OpsTaskOut, action: OpsAction): void {
  pendingAction.value = { item, action }
}

function cancelAction(): void {
  pendingAction.value = null
}

/** Poll a queued job until terminal; never report queued as done. */
async function pollResult(
  taskId: number,
  generation: number,
  current: () => number,
): Promise<OpsResultOut | null> {
  for (let attempt = 0; attempt < 40; attempt += 1) {
    const result = await getOpsResult(taskId)
    if (generation !== current()) {
      return null
    }
    if (result.status !== 'queued' && result.status !== 'running') {
      return result
    }
    await new Promise((resolve) => setTimeout(resolve, 1500))
    if (generation !== current()) {
      return null
    }
  }
  return null
}

async function confirmAction(): Promise<void> {
  if (pendingAction.value === null || serverId.value === null) {
    return
  }
  const { item, action } = pendingAction.value
  const key = itemKey(item)
  const label = ACTION_LABELS[action]
  pendingAction.value = null
  busyKeys.value = { ...busyKeys.value, [key]: true }
  message.value = null
  // Per-row generation: operating row B must not invalidate row A's poll.
  const generation = (actionGenerations.get(key) ?? 0) + 1
  actionGenerations.set(key, generation)
  const current = () => actionGenerations.get(key) ?? 0
  let accepted: Awaited<ReturnType<typeof operateOpsTask>>
  try {
    accepted = await operateOpsTask({
      server_id: serverId.value,
      ops_task_id: item.ops_task_id,
      action,
      confirm: true,
    })
  } catch (cause) {
    if (generation === current()) {
      message.value = { kind: 'bad', text: `${label}「${item.name}」提交失败：${messageOf(cause)}` }
      rowError.value = { ...rowError.value, [key]: `${label}失败：${messageOf(cause)}` }
      busyKeys.value = { ...busyKeys.value, [key]: false }
    }
    return
  }
  // Submitted. A polling failure from here is NOT a submission failure —
  // saying so invites a duplicate operation on a job already queued.
  try {
    message.value = {
      kind: 'ok',
      text: `${label}「${item.name}」已排队（任务 #${accepted.task_id}），等待 Worker 执行…`,
    }
    const result = await pollResult(accepted.task_id, generation, current)
    if (generation !== current()) {
      return
    }
    if (result === null) {
      message.value = {
        kind: 'bad',
        text: `${label}「${item.name}」仍在执行或 Worker 未响应，可到任务中心看任务 #${accepted.task_id}，不要重复提交`,
      }
      return
    }
    if (result.status === 'success') {
      const detail = result.detail || `已${label}「${item.name}」`
      message.value = { kind: 'ok', text: detail }
      if (canRefresh.value) {
        void refresh(`${detail}。`)
      } else {
        void loadTasks()
      }
    } else {
      message.value = {
        kind: 'bad',
        text: `${label}「${item.name}」失败：${result.detail || result.status}`,
      }
      rowError.value = { ...rowError.value, [key]: `${label}失败：${result.detail}` }
    }
  } catch (cause) {
    if (generation === current()) {
      message.value = {
        kind: 'bad',
        text: `${label}「${item.name}」已排队（任务 #${accepted.task_id}），但查询结果失败：${messageOf(cause)}。不要重复提交，可到任务中心查看`,
      }
    }
  } finally {
    if (generation === current()) {
      busyKeys.value = { ...busyKeys.value, [key]: false }
    }
  }
}

// -- logs -------------------------------------------------------------------
async function openLogs(item: OpsTaskOut): Promise<void> {
  logsItem.value = item
  logsOffset.value = 0
  logsStream.value = 'stdout'
  await loadLogs()
}

function closeLogs(): void {
  logsItem.value = null
  logsResult.value = null
  logsError.value = ''
  logsGeneration += 1
}

async function loadLogs(): Promise<void> {
  if (logsItem.value === null || serverId.value === null) {
    return
  }
  const item = logsItem.value
  logsLoading.value = true
  logsError.value = ''
  const generation = ++logsGeneration
  let accepted: Awaited<ReturnType<typeof requestOpsLogs>>
  try {
    accepted = await requestOpsLogs({
      server_id: serverId.value,
      ops_task_id: item.ops_task_id,
      lines: logsLines.value,
      offset: logsOffset.value,
      stream: logsStream.value,
    })
  } catch (cause) {
    if (generation === logsGeneration) {
      logsError.value = `读取日志提交失败：${messageOf(cause)}`
      logsLoading.value = false
    }
    return
  }
  try {
    const result = await pollResult(accepted.task_id, generation, () => logsGeneration)
    if (generation !== logsGeneration) {
      return
    }
    if (result === null) {
      logsError.value = '日志仍在读取或 Worker 未响应，可稍后重试'
      return
    }
    if (result.status === 'success') {
      logsResult.value = result
    } else {
      logsResult.value = null
      logsError.value = result.detail || `读取日志失败（${result.status}）`
    }
  } catch (cause) {
    if (generation === logsGeneration) {
      logsError.value =
        `日志任务已排队（任务 #${accepted.task_id}），但查询结果失败：${messageOf(cause)}`
    }
  } finally {
    if (generation === logsGeneration) {
      logsLoading.value = false
    }
  }
}

function logsPage(delta: number): void {
  logsOffset.value = Math.max(0, logsOffset.value + delta * logsLines.value)
  void loadLogs()
}

onMounted(() => void loadServers())
onBeforeUnmount(() => {
  actionGenerations.clear()
  loadGeneration += 1
  logsGeneration += 1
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
          查看服务器上的 systemd、Supervisor、Cron 与 Python 任务。刷新采集只读取目标机；改名只改显示名称。
          重启/停止/关闭/启用与日志仅限有操作权限的账号，关键服务（ssh、docker、数据库、OpsPilot
          自身等）默认禁止启停；Cron 只读，不立即执行、不编辑、不删除。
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
            @click="refresh()"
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
    <p v-if="data?.snapshot_stale" class="ops-message bad" role="alert">
      采集结果已过期，启停/日志已暂停，请先刷新采集。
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
                <PermissionGate permission="ops.logs">
                  <button
                    class="btn btn-small"
                    type="button"
                    :disabled="!item.logs_available || busyKeys[itemKey(item)]"
                    :title="item.logs_available ? '查看最近日志' : item.logs_blocked_reason"
                    @click="openLogs(item)"
                  >
                    日志
                  </button>
                </PermissionGate>
                <PermissionGate permission="ops.operate">
                  <button
                    v-for="action in ACTION_ORDER"
                    :key="action"
                    class="btn btn-small"
                    :class="{ 'btn-danger': action === 'stop' || action === 'disable' }"
                    type="button"
                    :disabled="!item.operate_actions.includes(action) || busyKeys[itemKey(item)]"
                    :title="
                      item.operate_actions.includes(action)
                        ? actionSemantics(item, action)
                        : item.operate_blocked_reason
                    "
                    @click="askAction(item, action)"
                  >
                    {{ busyKeys[itemKey(item)] ? '执行中…' : ACTION_LABELS[action] }}
                  </button>
                </PermissionGate>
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
                <template v-if="item.effective_name && item.effective_name !== item.raw_name">
                  <dt>操作对象</dt>
                  <dd class="mono">{{ item.effective_name }}（{{ item.effective_source }}）</dd>
                </template>
                <template v-if="canOperate && item.operate_blocked_reason">
                  <dt>启停限制</dt>
                  <dd>{{ item.operate_blocked_reason }}</dd>
                </template>
                <template v-if="canLogs && !item.logs_available && item.logs_blocked_reason">
                  <dt>日志限制</dt>
                  <dd>{{ item.logs_blocked_reason }}</dd>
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

    <!-- Second confirmation: names the server, task, and exact semantics. -->
    <div v-if="pendingAction" class="modal-backdrop" role="presentation">
      <div class="modal" role="dialog" aria-modal="true" aria-labelledby="ops-action-title">
        <h2 id="ops-action-title" class="modal-title">
          确认{{ ACTION_LABELS[pendingAction.action] }}「{{ pendingAction.item.name }}」？
        </h2>
        <dl class="modal-facts">
          <dt>服务器</dt>
          <dd>{{ selectableServers.find((sv) => sv.id === serverId)?.name ?? serverId }}</dd>
          <dt>任务</dt>
          <dd class="mono">{{ pendingAction.item.effective_name || pendingAction.item.raw_name }}</dd>
          <dt>将执行</dt>
          <dd class="mono">{{ actionSemantics(pendingAction.item, pendingAction.action) }}</dd>
          <dt>当前状态</dt>
          <dd>{{ statusLabel(pendingAction.item.status) }}</dd>
        </dl>
        <p class="modal-note">
          操作由 Worker 在目标机上执行并回读状态确认；失败会明确报错，不会假报成功。每次操作都会记审计。
        </p>
        <div class="modal-actions">
          <button class="btn" type="button" @click="cancelAction">取消</button>
          <button
            class="btn"
            :class="
              pendingAction.action === 'stop' || pendingAction.action === 'disable'
                ? 'btn-danger-solid'
                : 'btn-primary'
            "
            type="button"
            @click="confirmAction"
          >
            确认{{ ACTION_LABELS[pendingAction.action] }}
          </button>
        </div>
      </div>
    </div>

    <!-- Log tail drawer: bounded lines/bytes, paged backwards from tail. -->
    <div v-if="logsItem" class="modal-backdrop" role="presentation">
      <div class="modal modal-logs" role="dialog" aria-modal="true" aria-labelledby="ops-logs-title">
        <h2 id="ops-logs-title" class="modal-title">
          日志：{{ logsItem.name }}
          <span class="mono modal-subtitle">{{ logsItem.effective_name || logsItem.raw_name }}</span>
        </h2>
        <div class="logs-toolbar">
          <label class="field-inline">
            行数
            <select v-model.number="logsLines" class="field-input" @change="logsOffset = 0; loadLogs()">
              <option :value="100">100</option>
              <option :value="200">200</option>
              <option :value="500">500</option>
              <option :value="1000">1000</option>
            </select>
          </label>
          <label v-if="logsItem.effective_source === 'supervisor'" class="field-inline">
            流
            <select v-model="logsStream" class="field-input" @change="logsOffset = 0; loadLogs()">
              <option value="stdout">stdout</option>
              <option value="stderr">stderr</option>
            </select>
          </label>
          <button class="btn btn-small" type="button" :disabled="logsLoading" @click="logsPage(1)">
            更旧一页
          </button>
          <button
            class="btn btn-small"
            type="button"
            :disabled="logsLoading || logsOffset === 0"
            @click="logsPage(-1)"
          >
            更新一页
          </button>
          <button class="btn btn-small" type="button" :disabled="logsLoading" @click="loadLogs">
            {{ logsLoading ? '读取中…' : '刷新' }}
          </button>
          <span class="logs-meta">
            <template v-if="logsOffset > 0">已往前翻 {{ logsOffset }} 行</template>
            <template v-if="logsResult"> · 本页 {{ logsResult.lines_returned }} 行</template>
          </span>
        </div>
        <p v-if="logsResult?.truncated" class="ops-message warn">
          日志过长，已按字节上限截断，只保留最新部分。
        </p>
        <p v-if="logsError" class="ops-message bad" role="alert">{{ logsError }}</p>
        <pre v-if="logsResult" class="logs-output">{{ logsResult.output || '（无日志输出）' }}</pre>
        <p v-else-if="logsLoading" class="logs-empty">读取中…</p>
        <div class="modal-actions">
          <button class="btn" type="button" @click="closeLogs">关闭</button>
        </div>
      </div>
    </div>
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
  width: 340px;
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

.btn-danger {
  color: #b03030;
  border-color: #f0c4c4;
}

.btn-danger-solid {
  border-color: #d64545;
  background: #d64545;
  color: #fff;
}

.modal-backdrop {
  position: fixed;
  inset: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  background: rgba(0, 0, 0, 0.45);
  z-index: 50;
}

.modal {
  width: min(560px, calc(100vw - 32px));
  max-height: calc(100vh - 48px);
  overflow: auto;
  padding: 20px 22px;
  background: #fff;
  border-radius: 8px;
}

.modal-logs {
  width: min(880px, calc(100vw - 32px));
}

.modal-title {
  margin: 0 0 14px;
  font-size: 16px;
  font-weight: 600;
}

.modal-subtitle {
  margin-left: 8px;
  color: #909399;
  font-size: 12px;
  font-weight: 400;
}

.modal-facts {
  display: grid;
  grid-template-columns: 80px 1fr;
  gap: 8px 14px;
  margin: 0 0 12px;
  font-size: 13px;
}

.modal-facts dt {
  color: #606266;
}

.modal-facts dd {
  margin: 0;
  word-break: break-all;
}

.modal-note {
  margin: 0 0 16px;
  color: #606266;
  font-size: 13px;
}

.modal-actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
  margin-top: 16px;
}

.logs-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  margin-bottom: 12px;
  font-size: 13px;
}

.field-inline {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  color: #606266;
}

.logs-meta {
  color: #909399;
  font-size: 12px;
}

.logs-output {
  max-height: 55vh;
  margin: 0;
  padding: 12px 14px;
  overflow: auto;
  background: #1f2430;
  color: #e6e9f0;
  border-radius: 6px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
  line-height: 1.55;
  white-space: pre-wrap;
  word-break: break-all;
}

.logs-empty {
  color: #909399;
  font-size: 13px;
}
</style>

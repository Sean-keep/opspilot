/**
 * Ops-management (运维管理) endpoints: read the discovery snapshot, queue a
 * refresh, rename a task.
 *
 * Read-only by design — there is no start/stop/delete call to make here.
 * Refresh only enqueues a task; the Worker does the SSH collection and the
 * snapshot lands asynchronously, so callers poll `listOpsTasks` for a new
 * `collected_at` instead of assuming the POST collected anything.
 */
import { api } from '@/api/client'
import type { OpsRenameBody, OpsRenameOut, OpsTaskListOut, TaskOut } from '@/types/api'

export interface OpsTaskQuery {
  serverId: number
  source?: string | undefined
  status?: string | undefined
  q?: string | undefined
}

export function listOpsTasks(query: OpsTaskQuery): Promise<OpsTaskListOut> {
  const params = new URLSearchParams({ server_id: String(query.serverId) })
  if (query.source) {
    params.set('source', query.source)
  }
  if (query.status) {
    params.set('status', query.status)
  }
  if (query.q) {
    params.set('q', query.q)
  }
  return api.get<OpsTaskListOut>(`/api/v1/ops/tasks?${params.toString()}`)
}

/** Queue a read-only discovery collection; returns the task that will run it. */
export function refreshOpsServer(serverId: number): Promise<TaskOut> {
  return api.post<TaskOut>(`/api/v1/ops/servers/${serverId}/refresh`)
}

/** Set a display name, or restore the default with an empty custom_name. */
export function renameOpsTask(body: OpsRenameBody): Promise<OpsRenameOut> {
  return api.put<OpsRenameOut>('/api/v1/ops/tasks/name', body)
}

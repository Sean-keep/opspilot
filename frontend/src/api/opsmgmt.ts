/**
 * Ops-management (运维管理) endpoints: read the discovery snapshot, queue a
 * refresh, rename a task, operate (restart/stop/disable/enable), tail logs.
 *
 * Operate/logs only enqueue a job for the Worker; the POST returning 202
 * means queued, never done. Callers poll `getOpsResult` until a terminal
 * status and show the verified outcome — including failure with the
 * remote stderr — instead of assuming the click worked.
 *
 * Targets are named only by the opaque `ops_task_id` from the list; no
 * unit/program name ever goes on the wire from here.
 */
import { api } from '@/api/client'
import type {
  OpsActionBody,
  OpsJobAccepted,
  OpsLogsBody,
  OpsRenameBody,
  OpsRenameOut,
  OpsResultOut,
  OpsTaskListOut,
  TaskOut,
} from '@/types/api'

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

/** Queue one restart/stop/disable/enable; poll getOpsResult for the outcome. */
export function operateOpsTask(body: OpsActionBody): Promise<OpsJobAccepted> {
  return api.post<OpsJobAccepted>('/api/v1/ops/actions', body)
}

/** Queue one bounded log-tail page; poll getOpsResult for the output. */
export function requestOpsLogs(body: OpsLogsBody): Promise<OpsJobAccepted> {
  return api.post<OpsJobAccepted>('/api/v1/ops/logs', body)
}

/** Outcome of one operate/logs job (queued/running until terminal). */
export function getOpsResult(taskId: number): Promise<OpsResultOut> {
  return api.get<OpsResultOut>(`/api/v1/ops/results/${taskId}`)
}

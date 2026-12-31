/**
 * Contract tests for the ops-management operate/logs API surface.
 *
 * The invariants: targets are named only by opaque `ops_task_id` (no unit
 * name on the wire), operate carries `confirm: true`, and outcomes are
 * read from the result endpoint rather than assumed from the 202.
 */
import { afterEach, describe, expect, it, vi } from 'vitest'

import { getOpsResult, operateOpsTask, requestOpsLogs } from '@/api/opsmgmt'

function jsonResponse(status: number, body: unknown) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

describe('opsmgmt api', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('queues an operation by opaque id with confirm, never a unit name', async () => {
    const fetchMock = vi.fn(async (_url: string, _init?: RequestInit): Promise<Response> =>
      jsonResponse(202, {
        task_id: 42,
        kind: 'ops.action',
        status: 'queued',
        server_id: 7,
        source: 'systemd',
        raw_name: 'nginx.service',
        action: 'restart',
      }),
    )
    vi.stubGlobal('fetch', fetchMock)

    const accepted = await operateOpsTask({
      server_id: 7,
      ops_task_id: 'a'.repeat(32),
      action: 'restart',
      confirm: true,
    })

    expect(accepted.status).toBe('queued')
    expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/v1/ops/actions')
    const body = JSON.parse(String(fetchMock.mock.calls[0]?.[1]?.body)) as Record<string, unknown>
    expect(body).toEqual({
      server_id: 7,
      ops_task_id: 'a'.repeat(32),
      action: 'restart',
      confirm: true,
    })
    expect(body).not.toHaveProperty('unit')
    expect(body).not.toHaveProperty('raw_name')
  })

  it('queues a bounded log page and reads the result separately', async () => {
    const fetchMock = vi.fn(async (url: string, _init?: RequestInit): Promise<Response> => {
      if (url === '/api/v1/ops/logs') {
        return jsonResponse(202, {
          task_id: 43,
          kind: 'ops.logs',
          status: 'queued',
          server_id: 7,
          source: 'supervisor',
          raw_name: 'webapp',
          action: 'logs',
        })
      }
      return jsonResponse(200, {
        task_id: 43,
        kind: 'ops.logs',
        status: 'success',
        server_id: 7,
        source: 'supervisor',
        raw_name: 'webapp',
        action: 'logs',
        detail: '已读取 webapp 日志',
        output: 'line one\nline two',
        truncated: false,
        lines_returned: 2,
      })
    })
    vi.stubGlobal('fetch', fetchMock)

    await requestOpsLogs({
      server_id: 7,
      ops_task_id: 'b'.repeat(32),
      lines: 200,
      offset: 200,
      stream: 'stderr',
    })
    const logsBody = JSON.parse(String(fetchMock.mock.calls[0]?.[1]?.body)) as Record<
      string,
      unknown
    >
    expect(logsBody).toEqual({
      server_id: 7,
      ops_task_id: 'b'.repeat(32),
      lines: 200,
      offset: 200,
      stream: 'stderr',
    })

    const result = await getOpsResult(43)
    expect(fetchMock.mock.calls[1]?.[0]).toBe('/api/v1/ops/results/43')
    expect(result.status).toBe('success')
    expect(result.output).toContain('line two')
  })
})

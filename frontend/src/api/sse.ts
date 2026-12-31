/**
 * Server-Sent Events client for task progress.
 *
 * One `EventSource` per task, opened at `GET /api/v1/tasks/{id}/events`.
 *
 * `EventSource` cannot set headers, so authentication is a short-lived
 * ticket: `POST /api/v1/tasks/{id}/events/ticket` (header-authenticated
 * like every other API call) mints a 60-second, single-task, single-use
 * ticket, and only that travels in the query string. The access token
 * itself never appears in a URL that a proxy might log. Because a ticket
 * is single-use, reconnects fetch a fresh one instead of letting
 * `EventSource` retry the same URL.
 *
 * The stream emits named events — `hello`, `log`, `state`, `done` — so each is
 * bound explicitly. A bare `onmessage` would see none of them.
 */
import { api } from '@/api/client'

/** One row of `ops_task_logs`, as streamed. */
export interface TaskLogFrame {
  type: 'log'
  task_id: number
  run_id: number
  seq: number
  level: string
  stream: string
  message: string
  ts: string
}

/** Folded statuses whenever any of them changes. */
export interface TaskStateFrame {
  type: 'state'
  task_id: number
  task: string
  runs: Record<string, string>
}

export interface TaskDoneFrame {
  type: 'done'
  task_id: number
  status: string
}

export interface TaskHelloFrame {
  type: 'hello'
  task_id: number
}

export type TaskFrame = TaskLogFrame | TaskStateFrame | TaskDoneFrame | TaskHelloFrame

export interface TaskStreamHandlers {
  onLog?: (frame: TaskLogFrame) => void
  onState?: (frame: TaskStateFrame) => void
  onDone?: (frame: TaskDoneFrame) => void
  onOpen?: () => void
  onError?: (event: Event) => void
}

function parse<T extends TaskFrame>(event: MessageEvent<string>): T | null {
  try {
    return JSON.parse(event.data) as T
  } catch {
    // A malformed frame must not tear down the stream; drop it and carry on.
    return null
  }
}

interface TicketResponse {
  ticket: string
  expires_in: number
}

/** A live task event stream. One instance per task id. */
export class TaskEventSource {
  private source: EventSource | null = null
  private readonly taskId: number
  private readonly handlers: TaskStreamHandlers
  private closed = true
  private done = false
  private retryTimer: ReturnType<typeof setTimeout> | null = null
  private retryDelayMs = 1000

  constructor(taskId: number, handlers: TaskStreamHandlers) {
    this.taskId = taskId
    this.handlers = handlers
  }

  /** Open the stream. Safe to call more than once; call `close` to tear down. */
  open(): void {
    if (!this.closed) {
      return
    }
    this.closed = false
    this.done = false
    void this.connect()
  }

  private async connect(): Promise<void> {
    let ticket: string
    try {
      const minted = await api.post<TicketResponse>(
        `/api/v1/tasks/${this.taskId}/events/ticket`,
      )
      ticket = minted.ticket
    } catch {
      // No ticket, no stream (e.g. session expired). Surface and retry with
      // backoff; the page-level handler decides when to give up for good.
      this.handlers.onError?.(new Event('error'))
      this.scheduleReconnect()
      return
    }
    if (this.closed) {
      return
    }

    const url = `/api/v1/tasks/${this.taskId}/events?ticket=${encodeURIComponent(ticket)}`
    const source = new EventSource(url, { withCredentials: true })
    this.source = source
    source.onopen = () => {
      this.retryDelayMs = 1000
      this.handlers.onOpen?.()
    }
    source.onerror = (event) => {
      // EventSource would retry this same URL, but the ticket in it is
      // single-use (and expires in a minute) — close it and reconnect with
      // a fresh ticket instead.
      source.close()
      if (this.source === source) {
        this.source = null
      }
      this.handlers.onError?.(event)
      if (!this.done) {
        this.scheduleReconnect()
      }
    }
    source.addEventListener('log', (event) => {
      const frame = parse<TaskLogFrame>(event as MessageEvent<string>)
      if (frame !== null) this.handlers.onLog?.(frame)
    })
    source.addEventListener('state', (event) => {
      const frame = parse<TaskStateFrame>(event as MessageEvent<string>)
      if (frame !== null) this.handlers.onState?.(frame)
    })
    source.addEventListener('done', (event) => {
      const frame = parse<TaskDoneFrame>(event as MessageEvent<string>)
      if (frame !== null) {
        this.done = true
        this.handlers.onDone?.(frame)
      }
    })
  }

  private scheduleReconnect(): void {
    if (this.closed || this.done || this.retryTimer !== null) {
      return
    }
    const delay = this.retryDelayMs
    this.retryDelayMs = Math.min(this.retryDelayMs * 2, 30000)
    this.retryTimer = setTimeout(() => {
      this.retryTimer = null
      if (!this.closed && !this.done) {
        void this.connect()
      }
    }, delay)
  }

  close(): void {
    this.closed = true
    if (this.retryTimer !== null) {
      clearTimeout(this.retryTimer)
      this.retryTimer = null
    }
    this.source?.close()
    this.source = null
  }

  get isOpen(): boolean {
    return this.source !== null && this.source.readyState === EventSource.OPEN
  }
}

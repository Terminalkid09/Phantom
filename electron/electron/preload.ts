import { contextBridge, ipcRenderer } from 'electron'

export interface ApiResponse {
  status: number
  data: unknown
}

const api = {
  /** Fetch the base URL of the local Python API server */
  getApiUrl: (): Promise<string> => ipcRenderer.invoke('get-api-url'),

  /** Subscribe to backend lifecycle events (error / exit) from main */
  onApiStatus: (cb: (s: { state: string; detail?: string; code?: number | null }) => void): (() => void) => {
    const handler = (_e: Electron.IpcRendererEvent, status: Parameters<typeof cb>[0]) => cb(status)
    ipcRenderer.on('api-status', handler)
    return () => ipcRenderer.removeListener('api-status', handler)
  },

  /** Last backend lifecycle status, including a failure that happened before
   *  this renderer finished loading. */
  getApiStatus: (): Promise<{ state: string; detail?: string; code?: number | null } | null> =>
    ipcRenderer.invoke('get-api-status'),

  /** Stop and respawn the local backend (the error page's Retry action). */
  restartApi: (): Promise<boolean> => ipcRenderer.invoke('restart-api'),

  /** Generic request to the Python API */
  request: (method: string, endpoint: string, body?: unknown): Promise<ApiResponse> =>
    ipcRenderer.invoke('api-request', method, endpoint, body),

  // Convenience methods. Only GET/POST exist: the backend exposes no PUT or
  // DELETE routes, so exposing `put`/`delete` here would be dead surface
  // (every call would 403 against the IPC allowlist) — removed to keep the
  // preload bridge minimal and honest about what the backend actually offers.
  get: (endpoint: string) => ipcRenderer.invoke('api-request', 'GET', endpoint),
  post: (endpoint: string, body?: unknown) =>
    ipcRenderer.invoke('api-request', 'POST', endpoint, body),

  getVersion: (): Promise<string> => ipcRenderer.invoke('get-version'),

  /** Save a beacon artifact (screenshot / recording) to disk via a native
   *  save dialog. `dir` is the API artifact subdir (recordings, ...). */
  saveArtifact: (payload: { name: string; data: string }, dir?: string): Promise<{ saved: boolean; path?: string; error?: string }> =>
    ipcRenderer.invoke('save-artifact', payload, dir),

  /** Auto-save an artifact to ~/Desktop/Phantom Recordings (no dialog).
   *  Only called when the "Save recordings to disk" setting is ON. */
  saveArtifactAuto: (payload: { name: string; data: string }, dir?: string): Promise<{ saved: boolean; path?: string; error?: string }> =>
    ipcRenderer.invoke('save-artifact-auto', payload, dir),
}

contextBridge.exposeInMainWorld('phantom', api)
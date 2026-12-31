let csrfToken = '';

export function setCsrfToken(token: string) {
  csrfToken = token || '';
}

export class ApiError extends Error {
  status: number;
  retryAfter?: number;
  /** the password was right, the code of the second step is missing or wrong */
  codeRequired = false;

  constructor(message: string, status: number, retryAfter?: number) {
    super(message);
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

/** Countdowns run by the clock of the server: the one of this computer may be wrong. */
let clockOffset = 0;
export function setServerTime(ts: number) {
  const d = ts - Date.now() / 1000;
  clockOffset = Math.abs(d) > 5 ? d : 0;
}
export const serverNow = () => Date.now() / 1000 + clockOffset;

/** Called after every successful change, so that the shell is up to date wherever it was made. */
const changed = new Set<(path: string) => void>();
export function onChanged(fn: (path: string) => void): () => void {
  changed.add(fn);
  return () => {
    changed.delete(fn);
  };
}

async function request<T>(
  path: string,
  opts: {
    method?: string;
    body?: unknown;
    rawBody?: BodyInit;
    contentType?: string;
  } = {},
): Promise<T> {
  const method = opts.method || 'GET';
  const headers: Record<string, string> = {};

  if (method !== 'GET' && method !== 'HEAD' && csrfToken) {
    headers['X-Ashwire-CSRF'] = csrfToken;
  }

  let payload: BodyInit | undefined;
  if (opts.rawBody !== undefined) {
    payload = opts.rawBody;
    if (opts.contentType) headers['Content-Type'] = opts.contentType;
  } else if (opts.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    payload = JSON.stringify(opts.body);
  }

  const res = await fetch(path, {
    method,
    credentials: 'include',
    headers,
    body: payload,
  }).catch(() => {
    throw new ApiError('Ashwire does not answer', 0);
  });

  const text = await res.text();
  let json: any = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }

  if (!res.ok) {
    const msg = json?.error || json?.message || `Request failed (${res.status})`;
    const err = new ApiError(msg, res.status, json?.retry_after);
    err.codeRequired = json?.code_required === true;
    throw err;
  }

  if (method !== 'GET') changed.forEach((fn) => fn(path));
  return (json ?? {}) as T;
}

export const api = {
  get: <T>(path: string) => request<T>(path),
  post: <T>(path: string, body?: unknown) => request<T>(path, { method: 'POST', body }),
  put: <T>(path: string, body?: unknown) => request<T>(path, { method: 'PUT', body }),
  patch: <T>(path: string, body?: unknown) => request<T>(path, { method: 'PATCH', body }),
  del: <T>(path: string) => request<T>(path, { method: 'DELETE' }),
  postRaw: <T>(path: string, rawBody: BodyInit, contentType = 'application/octet-stream') =>
    request<T>(path, { method: 'POST', rawBody, contentType }),

  /** Saves the answer as a file and gives its name. */
  async downloadPost(path: string, body: unknown, fallbackFilename: string): Promise<string> {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (csrfToken) headers['X-Ashwire-CSRF'] = csrfToken;
    const res = await fetch(path, {
      method: 'POST',
      credentials: 'include',
      headers,
      body: JSON.stringify(body),
    });
    if (!res.ok) {
      const t = await res.text();
      let msg = `Download failed (${res.status})`;
      try {
        const j = JSON.parse(t);
        if (j?.error) msg = j.error;
      } catch {
        // ignore
      }
      throw new ApiError(msg, res.status);
    }
    const blob = await res.blob();
    const disp = res.headers.get('Content-Disposition') || '';
    const match = disp.match(/filename="?([^"]+)"?/i);
    const filename = match ? match[1] : fallbackFilename;
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    return filename;
  },
};

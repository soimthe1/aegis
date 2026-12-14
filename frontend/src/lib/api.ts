// Same-origin JSON API client. The session is an HttpOnly cookie; every mutating request echoes the
// CSRF token the server issued at sign-in (kept in memory and sessionStorage only).
let csrf: string | null = sessionStorage.getItem("pgvm.csrf");

export function setCsrf(token: string | null) {
  csrf = token;
  if (token) sessionStorage.setItem("pgvm.csrf", token);
  else sessionStorage.removeItem("pgvm.csrf");
}

export class ApiError extends Error {
  status: number;
  requestId?: string;
  constructor(status: number, message: string, requestId?: string) {
    super(message);
    this.status = status;
    this.requestId = requestId;
  }
}

type Params = Record<string, string | number | boolean | null | undefined | (string | number)[]>;

export function qs(params?: Params): string {
  if (!params) return "";
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "") continue;
    if (Array.isArray(v)) v.forEach((x) => u.append(k, String(x)));
    else u.append(k, String(v));
  }
  const s = u.toString();
  return s ? `?${s}` : "";
}

async function request<T>(method: string, path: string, body?: unknown, params?: Params): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  let payload: BodyInit | undefined;
  if (body instanceof FormData) payload = body;
  else if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }
  if (method !== "GET" && csrf) headers["X-CSRF-Token"] = csrf;
  const res = await fetch(`/api${path}${qs(params)}`, { method, headers, body: payload, credentials: "same-origin" });
  if (res.status === 401 && !path.startsWith("/auth/")) {
    window.dispatchEvent(new CustomEvent("pgvm:unauthorized"));
  }
  if (!res.ok) {
    let message = `${res.status} ${res.statusText}`;
    let rid: string | undefined;
    try {
      const j = await res.json();
      rid = j.request_id;
      message = typeof j.detail === "string" ? j.detail : Array.isArray(j.detail)
        ? j.detail.map((d: { loc?: string[]; msg: string }) => `${(d.loc || []).slice(1).join(".")}: ${d.msg}`).join("; ")
        : message;
    } catch { /* not JSON */ }
    throw new ApiError(res.status, message, rid);
  }
  if (res.status === 204) return undefined as T;
  const type = res.headers.get("content-type") || "";
  return (type.includes("application/json") ? res.json() : res.text()) as Promise<T>;
}

export const api = {
  get: <T>(path: string, params?: Params) => request<T>("GET", path, undefined, params),
  post: <T>(path: string, body?: unknown) => request<T>("POST", path, body ?? {}),
  put: <T>(path: string, body?: unknown) => request<T>("PUT", path, body ?? {}),
  patch: <T>(path: string, body?: unknown) => request<T>("PATCH", path, body ?? {}),
  del: <T>(path: string) => request<T>("DELETE", path),
  upload: <T>(path: string, form: FormData) => request<T>("POST", path, form),
};

/** URL for file downloads / CSV exports (GET, cookie-authenticated). */
export const href = (path: string, params?: Params) => `/api${path}${qs(params)}`;

export interface Paged<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

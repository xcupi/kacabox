import {
  API_BASE,
  ApiError,
  errorMessageFromResponse,
  getStoredToken,
  handleUnauthorized,
  NETWORK_ERROR_MESSAGE,
} from "@/lib/api";

/** Saves a Blob through a temporary link (works on plain HTTP deployments too). */
export function downloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function downloadJson(data: unknown, filename: string): void {
  downloadBlob(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }), filename);
}

export function downloadText(text: string, filename: string, type = "text/plain"): void {
  downloadBlob(new Blob([text], { type: `${type};charset=utf-8` }), filename);
}

/** GET a binary file with the session token (e.g. the quarantine ZIP). */
export async function fetchFile(path: string): Promise<Blob> {
  const token = getStoredToken();
  let resp: Response;
  try {
    resp = await fetch(`${API_BASE}${path}`, { headers: token ? { Authorization: `Bearer ${token}` } : {} });
  } catch {
    throw new ApiError(NETWORK_ERROR_MESSAGE, 0);
  }
  if (!resp.ok) {
    if (resp.status === 401) handleUnauthorized(path);
    const body = await resp.text().catch(() => "");
    throw new ApiError(errorMessageFromResponse(resp.status, resp.statusText, body), resp.status);
  }
  return resp.blob();
}

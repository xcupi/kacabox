import {
  API_BASE,
  ApiError,
  errorMessageFromResponse,
  getStoredToken,
  handleUnauthorized,
  NETWORK_ERROR_MESSAGE,
  type SubmissionResponse,
} from "@/lib/api";

const SUBMIT_PATH = "/api/v1/submissions/file";

export interface UploadCallbacks {
  /** Bytes sent so far. Only fires when the browser can measure the upload. */
  onProgress?: (loaded: number, total: number) => void;
  /** The request body has been fully sent; the server is now running QuickScan. */
  onUploaded?: () => void;
}

export interface UploadHandle {
  promise: Promise<SubmissionResponse>;
  abort: () => void;
}

/** Rejection reason when {@link UploadHandle.abort} is called. */
export class UploadCancelledError extends Error {
  constructor() {
    super("Upload cancelled");
    this.name = "UploadCancelledError";
  }
}

/**
 * POST /api/v1/submissions/file with upload progress.
 *
 * Uses XMLHttpRequest because fetch() cannot report upload progress. The
 * request is identical to the one the old dashboard sent: multipart `file`,
 * plus the optional `reanalyze` form field the endpoint already accepts.
 */
export function uploadSample(file: File, reanalyze: boolean, callbacks: UploadCallbacks = {}): UploadHandle {
  const xhr = new XMLHttpRequest();

  const promise = new Promise<SubmissionResponse>((resolve, reject) => {
    xhr.open("POST", `${API_BASE}${SUBMIT_PATH}`);
    const token = getStoredToken();
    if (token) xhr.setRequestHeader("Authorization", `Bearer ${token}`);

    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable) callbacks.onProgress?.(event.loaded, event.total);
    };
    xhr.upload.onload = () => callbacks.onUploaded?.();

    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) {
        try {
          resolve(JSON.parse(xhr.responseText) as SubmissionResponse);
        } catch {
          reject(new ApiError("The server returned an unreadable response.", xhr.status));
        }
        return;
      }
      if (xhr.status === 401) handleUnauthorized(SUBMIT_PATH);
      reject(new ApiError(errorMessageFromResponse(xhr.status, xhr.statusText, xhr.responseText), xhr.status));
    };
    xhr.onerror = () => reject(new ApiError(NETWORK_ERROR_MESSAGE, 0));
    xhr.onabort = () => reject(new UploadCancelledError());

    const body = new FormData();
    body.append("file", file, file.name);
    body.append("reanalyze", reanalyze ? "true" : "false");
    xhr.send(body);
  });

  return { promise, abort: () => xhr.abort() };
}

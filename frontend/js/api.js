/* AntiQ API Client — Access token strictly kept in memory, NEVER localStorage (Section 17.10) */
window.AntiQApi = (() => {
  let accessToken = null;
  let currentUser = null;

  function setSession(token, user) {
    accessToken = token;
    currentUser = user;
  }

  function clearSession() {
    accessToken = null;
    currentUser = null;
  }

  function getUser() {
    return currentUser;
  }

  function getToken() {
    return accessToken;
  }

  async function tryRefresh() {
    const res = await fetch("/api/v1/auth/refresh", {
      method: "POST",
      credentials: "same-origin",
    });
    if (!res.ok) return false;
    const data = await res.json();
    accessToken = data.access_token;
    currentUser = data.user;
    return true;
  }

  async function request(path, options = {}, retry = true) {
    const headers = Object.assign({}, options.headers || {});
    if (accessToken) {
      headers["Authorization"] = `Bearer ${accessToken}`;
    }
    if (options.body && !(options.body instanceof FormData) && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    const res = await fetch(`/api/v1${path}`, {
      ...options,
      headers,
      credentials: "same-origin",
    });

    if (res.status === 401 && retry && !path.startsWith("/auth/")) {
      const ok = await tryRefresh();
      if (ok) return request(path, options, false);
    }

    if (res.status === 204) return null;

    const ct = res.headers.get("content-type") || "";
    if (!res.ok) {
      let errMsg = `HTTP ${res.status}`;
      if (ct.includes("application/json")) {
        const j = await res.json();
        errMsg = j.detail || j.title || errMsg;
      }
      const err = new Error(errMsg);
      err.status = res.status;
      throw err;
    }

    if (ct.includes("application/json")) {
      return res.json();
    }
    return res;
  }

  async function downloadFile(path, fallbackFilename) {
    const res = await fetch(`/api/v1${path}`, {
      headers: accessToken ? { Authorization: `Bearer ${accessToken}` } : {},
      credentials: "same-origin",
    });
    if (!res.ok) {
      throw new Error(`Download failed (HTTP ${res.status})`);
    }
    const blob = await res.blob();
    const disp = res.headers.get("content-disposition") || "";
    const match = disp.match(/filename="?([^"]+)"?/i);
    const filename = match ? match[1] : fallbackFilename;
    const sha = res.headers.get("x-content-sha256") || "";
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    return { filename, sha256: sha };
  }

  return {
    setSession,
    clearSession,
    getUser,
    getToken,
    tryRefresh,
    get: (p) => request(p, { method: "GET" }),
    post: (p, body) => request(p, { method: "POST", body: body !== undefined ? JSON.stringify(body) : undefined }),
    postForm: (p, formData) => request(p, { method: "POST", body: formData }),
    patch: (p, body) => request(p, { method: "PATCH", body: JSON.stringify(body) }),
    del: (p) => request(p, { method: "DELETE" }),
    downloadFile,
  };
})();

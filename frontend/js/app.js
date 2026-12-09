/* AntiQ SPA Controller — Hash Routing (#/view), Mobile Drawer & Explicit Demo Mode (Gaps 1, 6, 7) */
(() => {
  const api = window.AntiQApi;
  const views = window.AntiQViews;

  let activeView = "overview";
  let pendingMfaToken = null;
  let isAuthenticated = false;

  const authScreen = document.getElementById("auth-screen");
  const appShell = document.getElementById("app-shell");
  const viewContainer = document.getElementById("view-container");
  const viewTitle = document.getElementById("view-title");
  const viewSubtitle = document.getElementById("view-subtitle");
  const modalBackdrop = document.getElementById("modal-backdrop");
  const modalTitle = document.getElementById("modal-title");
  const modalBody = document.getElementById("modal-body");
  const toastContainer = document.getElementById("toast-container");
  const sidebarDrawer = document.getElementById("sidebar-drawer");
  const sidebarBackdrop = document.getElementById("sidebar-backdrop");
  const mobileMenuBtn = document.getElementById("mobile-menu-btn");
  const mobileDrawerClose = document.getElementById("mobile-drawer-close");

  function toast(msg, isError = false) {
    const el = document.createElement("div");
    el.className = `toast ${isError ? "error" : ""}`;
    el.textContent = msg;
    toastContainer.appendChild(el);
    setTimeout(() => el.remove(), 4500);
  }

  function openModal(title, html, onMount = null) {
    modalTitle.textContent = title;
    modalBody.innerHTML = html;
    modalBackdrop.classList.remove("hidden");
    if (onMount) onMount(modalBody);
  }

  function closeModal() {
    modalBackdrop.classList.add("hidden");
    modalBody.innerHTML = "";
  }

  document.getElementById("modal-close").addEventListener("click", closeModal);
  modalBackdrop.addEventListener("click", (e) => {
    if (e.target === modalBackdrop) closeModal();
  });

  // Collapsible Mobile Navigation Drawer (Gap 6)
  function setDrawerOpen(open) {
    if (!sidebarDrawer || !sidebarBackdrop) return;
    sidebarDrawer.classList.toggle("open", open);
    sidebarBackdrop.classList.toggle("hidden", !open);
    if (mobileMenuBtn) mobileMenuBtn.setAttribute("aria-expanded", String(open));
  }

  if (mobileMenuBtn) {
    mobileMenuBtn.addEventListener("click", () => {
      const isOpen = sidebarDrawer.classList.contains("open");
      setDrawerOpen(!isOpen);
    });
  }
  if (sidebarBackdrop) {
    sidebarBackdrop.addEventListener("click", () => setDrawerOpen(false));
  }
  if (mobileDrawerClose) {
    mobileDrawerClose.addEventListener("click", () => setDrawerOpen(false));
  }

  function updateClock() {
    const el = document.getElementById("live-clock");
    if (el) el.textContent = new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC";
  }
  setInterval(updateClock, 1000);
  updateClock();

  // Hash-based URL routing helpers (Gap 7)
  function parseHashView() {
    const raw = (window.location.hash || "").replace(/^#\/?/, "").trim();
    return raw && views[raw] ? raw : "overview";
  }

  async function pollUntil(fetchFn, isDoneFn, intervalMs = 450, timeoutMs = 45000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const data = await fetchFn();
      if (isDoneFn(data)) return data;
      await new Promise((r) => setTimeout(r, intervalMs));
    }
    throw new Error("Background job timed out while polling status.");
  }

  const ctx = {
    navigate,
    toast,
    openModal,
    closeModal,
    pollUntil,
  };

  async function navigate(viewKey, updateHash = true) {
    const resolved = views[viewKey] ? viewKey : "overview";
    activeView = resolved;
    if (updateHash && window.location.hash !== `#/${resolved}`) {
      window.location.hash = `#/${resolved}`;
    }

    const def = views[resolved];
    viewTitle.textContent = def.title;
    viewSubtitle.textContent = def.subtitle;
    setDrawerOpen(false);

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === activeView);
    });

    viewContainer.innerHTML = `<div class="card"><p class="muted">Loading ${def.title}...</p></div>`;
    try {
      await def.render(viewContainer, ctx);
    } catch (err) {
      viewContainer.innerHTML = `<div class="alert alert-danger"><b>Error loading view:</b> ${err.message}</div>`;
    }
  }

  window.addEventListener("hashchange", () => {
    if (!isAuthenticated) return;
    const target = parseHashView();
    if (target !== activeView) {
      navigate(target, false);
    }
  });

  function enterApp() {
    isAuthenticated = true;
    const u = api.getUser();
    const displayName = u.display_name || u.email || "User";
    document.getElementById("current-user-name").textContent = displayName;
    document.getElementById("current-user-role").textContent = (u.roles || []).join(", ");
    const avatarEl = document.getElementById("current-user-initials");
    if (avatarEl) {
      const parts = displayName.replace(/\(.*?\)/g, "").trim().split(/\s+/).filter(Boolean);
      avatarEl.textContent = (parts.slice(0, 2).map((p) => p[0]).join("") || "AQ").toUpperCase();
    }
    authScreen.classList.add("hidden");
    appShell.classList.remove("hidden");
    api.get("/organization").then((org) => {
      document.getElementById("org-name-sidebar").textContent = org.name;
    }).catch(() => {});
    const initialView = parseHashView();
    navigate(initialView, true);
  }

  // Only reveal demo accounts when server explicitly enables ANTIQ_DEMO_MODE=true (Gap 1)
  api.get("/auth/mode").then((m) => {
    if (m && m.demo_mode) {
      const box = document.getElementById("demo-roles-box");
      if (box) box.classList.remove("hidden");
    }
  }).catch(() => {});

  // Quick showcase account buttons (only visible in explicit Demo Mode)
  document.querySelectorAll(".role-chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.getElementById("login-email").value = btn.dataset.email;
      document.getElementById("login-password").value = btn.dataset.pass;
    });
  });

  // Login + MFA form
  document.getElementById("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errBox = document.getElementById("auth-error");
    errBox.classList.add("hidden");
    const submitBtn = document.getElementById("login-submit");
    submitBtn.disabled = true;

    try {
      if (pendingMfaToken) {
        const code = document.getElementById("login-mfa").value.trim();
        const res = await api.post("/auth/mfa/verify", { mfa_token: pendingMfaToken, code });
        api.setSession(res.access_token, res.user);
        pendingMfaToken = null;
        document.getElementById("mfa-box").classList.add("hidden");
        enterApp();
      } else {
        const email = document.getElementById("login-email").value.trim();
        const password = document.getElementById("login-password").value;
        const res = await api.post("/auth/login", { email, password });
        if (res.mfa_required) {
          pendingMfaToken = res.mfa_token;
          document.getElementById("mfa-box").classList.remove("hidden");
          document.getElementById("login-mfa").focus();
          toast("Enter your 6-digit TOTP MFA code.");
        } else {
          api.setSession(res.access_token, res.user);
          enterApp();
        }
      }
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove("hidden");
    } finally {
      submitBtn.disabled = false;
    }
  });

  // Sidebar navigation
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => navigate(btn.dataset.view, true));
  });

  document.getElementById("refresh-btn").addEventListener("click", () => navigate(activeView, false));

  document.getElementById("logout-btn").addEventListener("click", async () => {
    try { await api.post("/auth/logout"); } catch (_) {}
    isAuthenticated = false;
    api.clearSession();
    appShell.classList.add("hidden");
    authScreen.classList.remove("hidden");
    toast("Signed out securely.");
  });

  // Attempt silent refresh from HttpOnly cookie on reload
  api.tryRefresh().then((ok) => {
    if (ok) enterApp();
  });
})();

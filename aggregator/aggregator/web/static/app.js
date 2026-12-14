// Theme + language switches, confirm dialogs and a gentle auto-refresh on status pages.
// Preferences live in a cookie (so the server renders the right theme/language/direction at once)
// and in localStorage (survives cookie clearing).
(() => {
  const root = document.documentElement;
  const setPref = (name, value) => {
    document.cookie = `${name}=${value}; path=/; max-age=31536000; SameSite=Strict`;
    try { localStorage.setItem(name, value); } catch (e) { /* storage disabled */ }
  };
  const cookie = (name) => (document.cookie.match(new RegExp(`(?:^|; )${name}=([^;]*)`)) || [])[1];

  // Restore from localStorage when the cookie is gone.
  for (const name of ["theme", "lang"]) {
    let stored = null;
    try { stored = localStorage.getItem(name); } catch (e) { /* ignore */ }
    if (stored && !cookie(name)) {
      setPref(name, stored);
      if (name === "lang" && stored !== root.lang) { window.location.reload(); return; }
      if (name === "theme") root.dataset.theme = stored;
    }
  }

  document.addEventListener("click", (ev) => {
    const btn = ev.target.closest("[data-set-theme], [data-set-lang]");
    if (!btn) return;
    if (btn.dataset.setTheme) {
      setPref("theme", btn.dataset.setTheme);
      root.dataset.theme = btn.dataset.setTheme;
      document.querySelectorAll("[data-set-theme]").forEach((b) => b.setAttribute("aria-pressed", String(b === btn)));
    } else {
      setPref("lang", btn.dataset.setLang);
      window.location.reload();
    }
  });

  document.addEventListener("submit", (ev) => {
    const msg = ev.target.getAttribute("data-confirm");
    if (msg && !window.confirm(msg)) ev.preventDefault();
  });

  const seconds = Number(document.body.dataset.refresh || 0);
  if (!seconds) return;
  let dirty = false;
  document.addEventListener("input", () => { dirty = true; });
  setInterval(() => {
    // Never reload while the operator is typing.
    if (!dirty && !document.querySelector("input:focus, textarea:focus, select:focus")) window.location.reload();
  }, seconds * 1000);
})();

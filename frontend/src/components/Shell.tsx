// Application shell. Top bar: logo, global search, theme switch, language switch, user - nothing else.
// Left panel: every navigation option plus the environment and data-freshness status.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link, NavLink, useNavigate } from "react-router-dom";
import logo from "../assets/brand/aegis_mark.svg";
import { api, setCsrf } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ago, hours, initials } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { useTheme } from "../lib/theme";
import type { Key } from "../i18n";
import { Icon } from "./Icon";
import { useDebounced } from "./ui";

interface Freshness {
  intelligence: { age_hours: number | null; stale: boolean; completeness: string; bundle_created_at: string | null;
    latest_sequence: number | null };
  inventory: { age_hours: number | null; stale: boolean; last_success_at: string | null; status: string };
}

interface SearchResult {
  vulnerabilities: { cve_id: string; severity: string; kev: boolean; label: string }[];
  software: { id: number; raw_name: string; raw_version: string; asset_count: number }[];
  assets: { id: number; hostname: string; asset_type: string; business_unit: string | null }[];
}

const NAV: { group: Key; items: { to: string; icon: string; label: Key; perm?: string; count?: "mapping" | "alerts" }[] }[] = [
  { group: "nav.group.overview", items: [
    { to: "/", icon: "dashboard", label: "nav.dashboard" },
    { to: "/exposures", icon: "exposures", label: "nav.exposures" },
    { to: "/vulnerabilities", icon: "vulnerabilities", label: "nav.vulnerabilities" },
  ] },
  { group: "nav.group.analysis", items: [
    { to: "/software", icon: "software_catalog", label: "nav.software" },
    { to: "/mapping", icon: "mapping_review", label: "nav.mapping", count: "mapping" },
    { to: "/assets", icon: "assets", label: "nav.assets" },
  ] },
  { group: "nav.group.operations", items: [
    { to: "/bundles", icon: "bundle_imports", label: "nav.bundles", perm: "bundles.view" },
    { to: "/remediation", icon: "remediation", label: "nav.remediation", perm: "remediation.view" },
    { to: "/reports", icon: "reports", label: "nav.reports", perm: "reports.view" },
    { to: "/alerts", icon: "bell", label: "nav.alerts", count: "alerts" },
  ] },
  { group: "nav.group.platform", items: [
    { to: "/admin/health", icon: "health", label: "nav.health", perm: "admin.view" },
    { to: "/admin", icon: "administration", label: "nav.admin", perm: "admin.view" },
  ] },
];

function freshDot(stale: boolean, degraded = false) {
  return stale ? "var(--critical)" : degraded ? "var(--high)" : "var(--low)";
}

function LeftNav() {
  const { t } = useI18n();
  const { can } = useAuth();
  const fresh = useQuery({ queryKey: ["freshness"], queryFn: () => api.get<Freshness>("/freshness"), refetchInterval: 60_000 });
  const cfg = useQuery({ queryKey: ["auth-config"], queryFn: () => api.get<{ environment_label: string; mode: string }>("/auth/config"),
    staleTime: 3_600_000 });
  const mapping = useQuery({ queryKey: ["mapping-summary"], queryFn: () => api.get<{ queue: number }>("/mapping/summary"),
    refetchInterval: 120_000 });
  const alerts = useQuery({ queryKey: ["alerts-count"], refetchInterval: 60_000,
    queryFn: () => api.get<{ unacknowledged: number }>("/admin/alerts", { unacknowledged: true, page_size: 1 }) });
  const counts = { mapping: mapping.data?.queue, alerts: alerts.data?.unacknowledged };
  const f = fresh.data;
  return (
    <nav className="nav" aria-label="main">
      {NAV.map((g) => {
        const items = g.items.filter((i) => !i.perm || can(i.perm));
        if (!items.length) return null;
        return (
          <div key={g.group}>
            <div className="group">{t(g.group)}</div>
            {items.map((i) => (
              <NavLink key={i.to} to={i.to} end={i.to === "/" || i.to === "/admin"} className={({ isActive }) => `item ${isActive ? "active" : ""}`}>
                <Icon name={i.icon} /><span>{t(i.label)}</span>
                {i.count && !!counts[i.count] && <span className={`count ${i.count === "mapping" ? "info" : ""}`}>{counts[i.count]}</span>}
              </NavLink>
            ))}
          </div>
        );
      })}
      <div className="nav-foot">
        <div className="env-card">
          <span className="ring"><Icon name="lock" size={16} /></span>
          <div><b>{cfg.data?.environment_label ?? "…"}</b><span>{t("app.environment")}</span></div>
        </div>
        {f && (
          <Link to="/admin/health" className="fresh" style={{ color: "inherit", textDecoration: "none" }} title={t("app.all_times_local")}>
            <i className="dot" style={{ background: freshDot(f.intelligence.stale, f.intelligence.completeness !== "complete") }} />
            <span>{t("app.intel")}: <span className="v">{f.intelligence.age_hours === null ? t("app.never") : hours(f.intelligence.age_hours)}</span>
              {f.intelligence.completeness !== "complete" && f.intelligence.age_hours !== null && <> · {t("app.degraded")}</>}
              {f.intelligence.stale && f.intelligence.age_hours !== null && <> · {t("app.stale")}</>}</span>
            <i className="dot" style={{ background: freshDot(f.inventory.stale) }} />
            <span>{t("app.inventory")}: <span className="v">{f.inventory.last_success_at ? ago(f.inventory.last_success_at) : t("app.never")}</span>
              {f.inventory.stale && f.inventory.last_success_at && <> · {t("app.stale")}</>}</span>
          </Link>
        )}
        <div className="ver">
          <span>{t("app.version")} 1.0.0</span>
        </div>
      </div>
    </nav>
  );
}

function GlobalSearch() {
  const { t } = useI18n();
  const nav = useNavigate();
  const [q, setQ] = useState("");
  const [open, setOpen] = useState(false);
  const term = useDebounced(q.trim(), 250);
  const ref = useRef<HTMLInputElement>(null);
  const res = useQuery({ queryKey: ["search", term], enabled: term.length >= 2,
    queryFn: () => api.get<SearchResult>("/search", { q: term }) });
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "/" && !(e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement)) {
        e.preventDefault();
        ref.current?.focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  const go = (path: string) => { setOpen(false); setQ(""); nav(path); };
  const d = res.data;
  const empty = d && !d.vulnerabilities.length && !d.software.length && !d.assets.length;
  return (
    <div className="search" onBlur={() => setTimeout(() => setOpen(false), 150)}>
      <Icon name="search" />
      <input ref={ref} value={q} placeholder={t("app.search")} onFocus={() => setOpen(true)}
        onChange={(e) => { setQ(e.target.value); setOpen(true); }}
        onKeyDown={(e) => { if (e.key === "Enter" && /^cve-\d{4}-\d+$/i.test(q.trim())) go(`/vulnerabilities/${q.trim().toUpperCase()}`); }} />
      <kbd>/</kbd>
      {open && term.length >= 2 && (
        <div className="search-results">
          {res.isLoading && <div className="empty">{t("app.searching")}</div>}
          {empty && <div className="empty">{t("app.no_results")}</div>}
          {!!d?.vulnerabilities.length && <h6>{t("nav.vulnerabilities")}</h6>}
          {d?.vulnerabilities.map((v) => (
            <a key={v.cve_id} href="#" onMouseDown={(e) => { e.preventDefault(); go(`/vulnerabilities/${v.cve_id}`); }}>
              <b className="mono">{v.cve_id}</b><span className="ellipsis muted">{v.label}</span></a>))}
          {!!d?.software.length && <h6>{t("nav.software")}</h6>}
          {d?.software.map((s) => (
            <a key={s.id} href="#" onMouseDown={(e) => { e.preventDefault(); go(`/software/${s.id}`); }}>
              <b>{s.raw_name}</b><span className="muted">{s.raw_version} · {s.asset_count} {t("common.assets")}</span></a>))}
          {!!d?.assets.length && <h6>{t("nav.assets")}</h6>}
          {d?.assets.map((a) => (
            <a key={a.id} href="#" onMouseDown={(e) => { e.preventDefault(); go(`/assets/${a.id}`); }}>
              <Icon name={a.asset_type === "server" ? "server" : "workstation"} /><b>{a.hostname}</b>
              <span className="muted">{a.business_unit}</span></a>))}
        </div>
      )}
    </div>
  );
}

function TopBar() {
  const { t, toggle: toggleLang, lang } = useI18n();
  const { theme, toggle } = useTheme();
  const { me } = useAuth();
  const qc = useQueryClient();
  const [menu, setMenu] = useState(false);
  const cfg = useQuery({ queryKey: ["auth-config"], queryFn: () => api.get<{ environment_label: string; mode: string }>("/auth/config") });
  const signOut = async () => {
    try { await api.post("/auth/logout"); } catch { /* already gone */ }
    setCsrf(null);
    qc.clear();
    window.location.href = "/";
  };
  return (
    <header className="topbar">
      <Link to="/" className="brand">
        <img src={logo} alt="" />
        <div><div className="brand-name">{t("app.name")}</div><div className="brand-sub">{t("app.product")}</div></div>
      </Link>
      <GlobalSearch />
      <div className="top-actions">
        <button className="top-btn" onClick={toggle} title={t("app.theme.toggle")} aria-label={t("app.theme.toggle")}>
          <Icon name={theme === "dark" ? "sun" : "moon"} />
          <span className="small">{theme === "dark" ? t("app.theme.light") : t("app.theme.dark")}</span>
        </button>
        <button className="top-btn" onClick={toggleLang} title={t("app.lang.label")} lang={lang === "ar" ? "en" : "ar"}>
          <Icon name="globe" /><span className="small">{t("app.lang.toggle")}</span>
        </button>
        <button className="user-chip" onClick={() => setMenu((m) => !m)} aria-haspopup="menu" aria-expanded={menu}>
          <span className="avatar">{initials(me.display_name)}</span>
          <span className="who"><b>{me.display_name}</b><span>{me.title || me.role_label}</span></span>
          <Icon name="chevron_down" size={16} />
        </button>
        {menu && (
          <div className="menu" role="menu" onMouseLeave={() => setMenu(false)}>
            <div style={{ padding: "6px 10px 8px" }} className="small muted">{t("app.signed_in_as")} <b>{me.username}</b> · {me.role_label}</div>
            {cfg.data?.mode === "ldap" && <button role="menuitem" onClick={signOut}><Icon name="logout" />{t("app.signout")}</button>}
          </div>
        )}
      </div>
    </header>
  );
}

export function Shell({ children }: { children: ReactNode }) {
  return (
    <div className="app">
      <TopBar />
      <LeftNav />
      <main className="main" id="main">{children}</main>
    </div>
  );
}

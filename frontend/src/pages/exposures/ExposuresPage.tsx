import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { Icon } from "../../components/Icon";
import { Band, DataTable, Field, type Column, Kpi, Modal, PageHead, Pager, Pill, ScoreBubble, errorText, useToast } from "../../components/ui";
import type { Key } from "../../i18n";
import { api, href, type Paged } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { dateTime, epss, num, pct } from "../../lib/format";
import { useT } from "../../lib/i18n";
import { ExposurePanel, FixText, LazyInput, MatchMarker, useLabel, useQueryState, type ExposureRow } from "./parts";

interface Summary { total: number; critical: number; kev_vulnerabilities: number; kev_exposures: number; high_epss: number;
  fix_known: number; conditional: number; excepted: number }
interface View { id: number; name: string; filters: Record<string, string | string[]>; shared: boolean; owner: string; mine: boolean }

const BANDS = ["critical", "high", "medium", "low"];
const NON_FILTER = ["page", "page_size", "sort", "sel"];
// Hidden drill-down filters that arrive from links (dashboard, software, assets).
const CONTEXT = ["product_id", "asset_id", "vulnerability_id", "software_version_id", "version", "severity", "confidence_min"];

function Group({ label, icon, children }: { label: ReactNode; icon: string; children: ReactNode }) {
  return <div className="xp-fgroup"><div className="lbl"><Icon name={icon} />{label}</div>{children}</div>;
}

function ChipSet({ values, selected, onChange, label }: { values: string[]; selected: string[]; onChange: (v: string[]) => void;
  label: (v: string) => string }) {
  return (
    <div className="xp-chipset">{values.map((v) => {
      const on = selected.includes(v);
      return <button key={v} type="button" className={`chip ${on ? "on" : ""}`} aria-pressed={on}
        onClick={() => onChange(on ? selected.filter((x) => x !== v) : [...selected, v])}>{label(v)}</button>;
    })}</div>
  );
}

function Filters({ facets }: { facets?: Record<string, number> }) {
  const t = useT();
  const L = useLabel();
  const { get, all, set, sp } = useQueryState();
  const active = [...sp.keys()].filter((k) => !NON_FILTER.includes(k)).length;
  const sel = (k: string, opts: [string, string][]) => (
    <select className="select" value={get(k)} onChange={(e) => set({ [k]: e.target.value })}>
      <option value="">{t("common.all")}</option>
      {opts.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
    </select>
  );
  const yesNo: [string, string][] = [["true", t("common.yes")], ["false", t("common.no")]];
  return (
    <aside className="card xp-filters">
      <div className="fhead"><Icon name="filter" /><b>{t("common.filters")}</b>{active > 0 && <span className="num-badge" style={{ background: "var(--blue)", width: 20, height: 20, fontSize: 11 }}>{active}</span>}
        <button className="btn ghost sm" disabled={!active} onClick={() => set(Object.fromEntries([...sp.keys()].map((k) => [k, null])))}>{t("common.clear_all")}</button></div>
      <Group label={t("exp.f_status")} icon="list">
        <select className="select" value={get("status") || "open"} onChange={(e) => set({ status: e.target.value === "open" ? null : e.target.value })}>
          <option value="open">{t("common.state_open")}</option><option value="resolved">{t("common.state_resolved")}</option>
          <option value="all">{t("common.all")}</option></select>
      </Group>
      <Group label={t("exp.f_band")} icon="shield">
        <div className="xp-checks">{BANDS.map((b) => (
          <label key={b} className="check">
            <input type="checkbox" checked={all("band").includes(b)}
              onChange={(e) => set({ band: e.target.checked ? [...all("band"), b] : all("band").filter((x) => x !== b) })} />
            <span><Band value={b} sm /></span><span className="n">{facets ? num(facets[b] ?? 0) : ""}</span>
          </label>))}
        </div>
      </Group>
      <Group label={t("common.kev")} icon="kev">{sel("kev", yesNo)}</Group>
      <Group label={t("exp.f_epss")} icon="epss">
        <div className="xp-range">
          <LazyInput type="number" step="0.01" min="0" max="1" value={get("epss_min")} placeholder={t("exp.min")} onChange={(v) => set({ epss_min: v })} />–
          <LazyInput type="number" step="0.01" min="0" max="1" value={get("epss_max")} placeholder={t("exp.max")} onChange={(v) => set({ epss_max: v })} />
        </div>
      </Group>
      <Group label={t("exp.f_cvss")} icon="critical">
        <div className="xp-range">
          <LazyInput type="number" step="0.1" min="0" max="10" value={get("cvss_min")} placeholder={t("exp.min")} onChange={(v) => set({ cvss_min: v })} />–
          <LazyInput type="number" step="0.1" min="0" max="10" value={get("cvss_max")} placeholder={t("exp.max")} onChange={(v) => set({ cvss_max: v })} />
        </div>
      </Group>
      <Group label={t("exp.f_asset_type")} icon="server">{sel("asset_type", [["server", t("exp.has_servers")], ["workstation", t("exp.has_workstations")]])}</Group>
      <Group label={t("exp.f_criticality")} icon="building">
        <ChipSet values={BANDS} selected={all("criticality")} onChange={(v) => set({ criticality: v })} label={(v) => t(`sev.${v}` as Key)} />
      </Group>
      <Group label={t("exp.f_fix")} icon="check_circle">{sel("fix_known", [["true", t("exp.fix_known")], ["false", t("exp.fix_unknown")]])}</Group>
      <Group label={t("exp.f_match")} icon="target">
        <ChipSet values={["confirmed", "conditional", "analyst_confirmed"]} selected={all("match_status")}
          onChange={(v) => set({ match_status: v })} label={(v) => t(`common.match_${v}` as Key)} />
      </Group>
      <Group label={t("exp.f_remediation")} icon="remediation">
        <ChipSet values={["none", "planned", "in_progress", "completed"]} selected={all("remediation_state")}
          onChange={(v) => set({ remediation_state: v })} label={(v) => L("exp.rem", v)} />
      </Group>
      <Group label={t("exp.f_exception")} icon="flag">
        <ChipSet values={["none", "requested", "active", "expired"]} selected={all("exception_state")}
          onChange={(v) => set({ exception_state: v })} label={(v) => L("exp.exc", v)} />
      </Group>
      <Group label={t("exp.f_software")} icon="software_catalog">
        <LazyInput value={get("vendor")} placeholder={t("common.vendor")} onChange={(v) => set({ vendor: v })} />
        <LazyInput value={get("product")} placeholder={t("common.product")} onChange={(v) => set({ product: v })} />
      </Group>
      <Group label={t("exp.f_detected")} icon="calendar">
        <input className="input" type="date" value={get("detected_since").slice(0, 10)} onChange={(e) => set({ detected_since: e.target.value })} />
      </Group>
    </aside>
  );
}

function SaveViewModal({ filters, onClose }: { filters: Record<string, string | string[]>; onClose: () => void }) {
  const t = useT();
  const { can } = useAuth();
  const qc = useQueryClient();
  const toast = useToast();
  const [name, setName] = useState("");
  const [shared, setShared] = useState(false);
  const m = useMutation({
    mutationFn: () => api.post("/views", { page: "exposures", name, filters, shared }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["views", "exposures"] }); toast(t("exp.view_saved")); onClose(); },
  });
  return (
    <Modal title={t("exp.save_view")} icon="star" onClose={onClose} footer={<>
      <button className="btn" onClick={onClose}>{t("common.cancel")}</button>
      <button className="btn primary" disabled={!name.trim() || m.isPending} onClick={() => m.mutate()}>{t("common.save")}</button></>}>
      <div className="col">
        <Field label={t("common.name")}><input className="input" autoFocus value={name} onChange={(e) => setName(e.target.value)} /></Field>
        {can("reports.manage") && <label className="check"><input type="checkbox" checked={shared} onChange={(e) => setShared(e.target.checked)} />{t("exp.view_shared")}</label>}
        <div className="small muted">{t("exp.view_filters", { n: Object.keys(filters).length })}</div>
        {m.isError && <div className="callout danger small">{errorText(m.error)}</div>}
      </div>
    </Modal>
  );
}

export default function ExposuresPage() {
  const t = useT();
  const L = useLabel();
  const qc = useQueryClient();
  const toast = useToast();
  const { get, set, params, sp } = useQueryState();
  const [saving, setSaving] = useState(false);
  const [viewId, setViewId] = useState("");
  const sel = Number(get("sel")) || null;
  const page = Number(get("page")) || 1;
  const pageSize = Number(get("page_size")) || 25;
  const sort = get("sort") || "-risk";
  const filters = params(NON_FILTER);
  const apiParams = { ...filters, sort, page, page_size: pageSize };

  const summary = useQuery({ queryKey: ["exposure-summary"], queryFn: () => api.get<Summary>("/exposures/summary") });
  const list = useQuery({ queryKey: ["exposures", apiParams], placeholderData: (p) => p,
    queryFn: () => api.get<Paged<ExposureRow> & { facets: { band: Record<string, number> } }>("/exposures", apiParams) });
  const views = useQuery({ queryKey: ["views", "exposures"], queryFn: () => api.get<View[]>("/views", { page: "exposures" }) });
  const delView = useMutation({ mutationFn: (id: number) => api.del(`/views/${id}`),
    onSuccess: () => { setViewId(""); qc.invalidateQueries({ queryKey: ["views", "exposures"] }); toast(t("exp.view_deleted")); },
    onError: (e) => toast(errorText(e), "error") });
  const s = summary.data;
  const currentView = views.data?.find((v) => String(v.id) === viewId);
  const ctx = CONTEXT.filter((k) => sp.has(k));

  return (
    <>
      <PageHead title={t("exp.title")} subtitle={t("exp.subtitle")} meta={<div>
        <div>{dateTime(new Date().toISOString())}</div><div>{t("app.data_from_bundle")}</div></div>} />
      <div className="kpis">
        <Kpi icon="critical" tone="critical" label={t("exp.kpi_total")} value={num(s?.total)} to="/exposures"
          note={s ? t("exp.kpi_total_note", { c: num(s.conditional), e: num(s.excepted) }) : null} />
        <Kpi icon="shield" tone="critical" label={t("exp.kpi_critical")} value={num(s?.critical)} to="/exposures?band=critical"
          note={s ? pct(s.total ? s.critical / s.total : 0) + " " + t("exp.of_open") : null} />
        <Kpi icon="kev" tone="high" label={t("exp.kpi_kev")} value={num(s?.kev_vulnerabilities)} to="/exposures?kev=true"
          note={s ? t("exp.kpi_kev_note", { n: num(s.kev_exposures) }) : null} />
        <Kpi icon="epss" tone="blue" label={t("exp.kpi_epss")} value={num(s?.high_epss)} to="/exposures?epss_min=0.7"
          note={t("exp.kpi_epss_note")} />
        <Kpi icon="check_circle" tone="low" label={t("exp.kpi_fix")} value={num(s?.fix_known)} to="/exposures?fix_known=true"
          note={s ? t("exp.kpi_fix_note", { p: pct(s.total ? s.fix_known / s.total : 0, 0) }) : null} />
      </div>

      <div className={`xp-layout ${sel ? "with-panel" : ""}`}>
        <Filters facets={list.data?.facets.band} />
        <section className="card xp-table" style={{ minWidth: 0 }}>
          <div className="xp-toolbar">
            <h2>{t("exp.list_title")} <span className="muted">({num(list.data?.total)})</span></h2>
            <LazyInput icon value={get("q")} placeholder={t("exp.search")} onChange={(v) => set({ q: v })} />
            <div className="end">
              <select className="select" value={viewId} aria-label={t("exp.view")} onChange={(e) => {
                setViewId(e.target.value);
                const v = views.data?.find((x) => String(x.id) === e.target.value);
                set({ ...Object.fromEntries([...sp.keys()].map((k) => [k, null])), ...(v?.filters ?? {}) });
              }}>
                <option value="">{t("exp.default_view")}</option>
                {views.data?.map((v) => <option key={v.id} value={v.id}>{v.name}{v.shared ? ` · ${t("exp.shared")}` : ""}</option>)}
              </select>
              {currentView?.mine && <button className="btn sm icon-only danger" title={t("common.delete")}
                onClick={() => delView.mutate(currentView.id)}><Icon name="trash" /></button>}
              <button className="btn outline" onClick={() => setSaving(true)}><Icon name="star" />{t("exp.save_view")}</button>
              <a className="btn" href={href("/exposures/export", { ...filters, sort })} download><Icon name="download" />{t("common.export_csv")}</a>
            </div>
          </div>
          {ctx.length > 0 && <div className="xp-context">{ctx.map((k) => (
            <span key={k} className="tag">{t(`exp.ctx.${k}` as Key)}: <b>{get(k)}</b>
              <button onClick={() => set({ [k]: null })} aria-label={t("common.clear_all")}><Icon name="close" size={14} /></button></span>))}
          </div>}
          <DataTable rows={list.data?.items} loading={list.isLoading} rowKey={(r) => r.id} sort={sort}
            onSort={(v) => set({ sort: v })} selected={sel} onRowClick={(r) => set({ sel: sel === r.id ? null : r.id }, true)}
            empty={list.isError ? errorText(list.error) : t("exp.empty")}
            columns={([
              { key: "risk", header: t("common.risk"), sort: "risk", render: (r) => <ScoreBubble score={r.risk_score} band={r.risk_band} />, width: 52 },
              { key: "cve", header: t("common.cve"), sort: "cve", render: (r) => <div className="xp-cell2">
                <Link to={`/vulnerabilities/${r.cve_id}`} className="mono nowrap" onClick={(e) => e.stopPropagation()}>{r.cve_id}</Link>
                {r.status === "resolved" && <div><Pill tone="ok" sm>{t("common.state_resolved")}</Pill></div>}</div> },
              { key: "product", header: t("common.product"), sort: "product", render: (r) => <div className="xp-cell2">
                <span className="xp-clip strong" title={`${r.vendor} ${r.product}`}>{r.product}</span>
                <div className="sub"><span className="mono">{r.version}</span>{!sel && ` · ${r.vendor}`} {r.match_status !== "confirmed" && <MatchMarker status={r.match_status} />}</div></div> },
              { key: "sev", header: t("common.severity"), sort: "severity", render: (r) => <Band value={r.severity} sm /> },
              { key: "epss", header: t("common.epss"), sort: "epss", num: true, render: (r) => <span className={(r.epss ?? 0) >= 0.7 ? "strong sev-critical" : ""}>{epss(r.epss)}</span> },
              { key: "kev", header: t("common.kev"), sort: "kev", render: (r) => r.kev ? <Pill tone="soft-critical" sm>KEV</Pill> : <span className="muted small">{t("common.no")}</span> },
              { key: "assets", header: t("common.assets"), sort: "assets", num: true, render: (r) => <b>{num(r.assets)}</b> },
              { key: "srv", header: t("common.servers"), sort: "servers", num: true, render: (r) => num(r.servers) },
              { key: "ws", header: t("common.workstations"), sort: "workstations", num: true, render: (r) => num(r.workstations) },
              { key: "sw", header: `${t("common.servers")} / ${t("common.workstations")}`, num: true,
                render: (r) => <span className="nowrap">{num(r.servers)} / {num(r.workstations)}</span> },
            ] as Column<ExposureRow>[]).filter((c) => (sel ? !["srv", "ws"].includes(c.key) : c.key !== "sw")).concat(sel ? [] : [
              { key: "fix", header: t("common.fixed_version"), render: (r) => <FixText v={r.fixed_version} /> },
              { key: "state", header: t("common.status"), render: (r) => <div className="col" style={{ gap: 2 }}>
                {r.exception_state !== "none" && <Pill tone={r.exception_state === "active" ? "purple" : "grey"} sm>{L("exp.exc", r.exception_state)}</Pill>}
                {r.remediation_state !== "none" && <Pill tone="info" sm>{L("exp.rem", r.remediation_state)}</Pill>}
                {r.exception_state === "none" && r.remediation_state === "none" && <span className="muted small">—</span>}</div> },
            ])} />
          {list.data && list.data.total > 0 && <Pager page={page} pages={list.data.pages} total={list.data.total} pageSize={pageSize}
            onPage={(p) => set({ page: p })} onPageSize={(n) => set({ page_size: n })} />}
        </section>
        {sel && <ExposurePanel key={sel} id={sel} onClose={() => set({ sel: null }, true)} />}
      </div>
      {saving && <SaveViewModal filters={filters} onClose={() => setSaving(false)} />}
    </>
  );
}

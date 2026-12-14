import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Icon } from "../../components/Icon";
import { Band, DataTable, Kpi, PageHead, Pager, Q, errorText } from "../../components/ui";
import { useAuth } from "../../lib/auth";
import type { Key } from "../../i18n";
import { api, href, type Paged } from "../../lib/api";
import { ago, dateTime, num } from "../../lib/format";
import { useT } from "../../lib/i18n";
import { Crit, LazyInput, TypeIcon, useQueryState } from "../exposures/parts";
import { AssetHead, AssetTabs, useAsset, type AssetTab } from "./AssetView";
import { InventoryUploadButton } from "./InventoryUpload";

interface AssetRow { id: number; hostname: string; asset_type: string; os: string | null; os_version: string | null;
  business_unit: string | null; criticality: string | null; environment: string | null; internet_facing: boolean | null;
  last_seen: string | null; owner: string | null; ip_addresses: string[] | null; exposures: number; max_risk: number | null;
  highest_band: string | null; fix_known_exposures: number }
interface Summary { affected_servers: number; affected_workstations: number; business_critical_affected: number;
  internet_facing_affected: number; internet_facing_known: number; with_fix_known: number; affected_total: number;
  inventory: { assets: number; servers: number; workstations: number } }
interface Facets { environment: string[]; os_family: string[]; business_unit: string[] }

const NON_FILTER = ["page", "page_size", "sort", "sel"];

function Panel({ id, onClose }: { id: number; onClose: () => void }) {
  const t = useT();
  const q = useAsset(id);
  const [tab, setTab] = useState<AssetTab>("overview");
  return (
    <aside className="card panel xp-panel">
      <Q q={q} rows={10}>{(a) => (
        <>
          <div className="xp-panel-head">
            <div className="row"><div className="grow"><AssetHead a={a} /></div>
              <button className="btn ghost icon-only panel-close" onClick={onClose} aria-label={t("common.close")}><Icon name="close" /></button></div>
          </div>
          <AssetTabs a={a} tab={tab} onTab={setTab} />
          <div className="xp-panel-foot xp-actions block">
            <Link to={`/exposures?asset_id=${a.id}`} className="btn primary"><Icon name="exposures" />{t("ast.view_exposures")}</Link>
            <Link to={`/assets/${a.id}`} className="btn"><Icon name="external" />{t("ast.open_page")}</Link>
          </div>
        </>
      )}</Q>
    </aside>
  );
}

export default function AssetsPage() {
  const t = useT();
  const { get, all, set, params, sp } = useQueryState();
  const sel = Number(get("sel")) || null;
  const page = Number(get("page")) || 1;
  const pageSize = Number(get("page_size")) || 25;
  const sort = get("sort") || "-risk";
  const filters = params(NON_FILTER);
  const p = { ...filters, sort, page, page_size: pageSize };
  const summary = useQuery({ queryKey: ["asset-summary"], queryFn: () => api.get<Summary>("/assets/summary") });
  const facets = useQuery({ queryKey: ["asset-facets"], queryFn: () => api.get<Facets>("/assets/facets"), staleTime: 300_000 });
  const list = useQuery({ queryKey: ["assets", p], placeholderData: (x) => x, queryFn: () => api.get<Paged<AssetRow>>("/assets", p) });
  const s = summary.data;
  const active = Object.keys(filters).length;
  const { can } = useAuth();
  const fresh = useQuery({ queryKey: ["freshness"], queryFn: () => api.get<{ inventory: { source: string } }>("/freshness") });
  const sel1 = (k: string, label: string, opts: [string, string][], allLabel = t("common.all")) => (
    <label className="field"><span className="field-label">{label}</span>
      <select className="select" value={get(k)} onChange={(e) => set({ [k]: e.target.value })}>
        <option value="">{allLabel}</option>{opts.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
      </select></label>
  );
  const f = (xs?: string[]) => (xs ?? []).map((x) => [x, x] as [string, string]);
  const bands: [string, string][] = ["critical", "high", "medium", "low"].map((b) => [b, t(`sev.${b}` as Key)]);
  return (
    <>
      <PageHead title={t("ast.title")} subtitle={t("ast.subtitle")} meta={<div>
        <div>{dateTime(new Date().toISOString())}</div><div>{t("ast.meta_inventory", { n: num(s?.inventory.assets) })}</div></div>} />
      <div className="kpis">
        <Kpi icon="server" tone="blue" label={t("ast.kpi_servers")} value={num(s?.affected_servers)} to="/assets?asset_type=server&exposed=true"
          note={s && t("ast.of_inventory", { n: num(s.inventory.servers) })} />
        <Kpi icon="workstation" tone="low" label={t("ast.kpi_workstations")} value={num(s?.affected_workstations)} to="/assets?asset_type=workstation&exposed=true"
          note={s && t("ast.of_inventory", { n: num(s.inventory.workstations) })} />
        <Kpi icon="building" tone="critical" label={t("ast.kpi_critical")} value={num(s?.business_critical_affected)} to="/assets?criticality=critical&exposed=true"
          note={t("ast.kpi_critical_note")} />
        <Kpi icon="globe_net" tone="purple" label={t("ast.kpi_internet")} value={s && s.internet_facing_known === 0 ? "—" : num(s?.internet_facing_affected)}
          to={s && s.internet_facing_known > 0 ? "/assets?internet_facing=true&exposed=true" : undefined}
          note={s && (s.internet_facing_known === 0 ? t("ast.kpi_internet_unknown") : t("ast.kpi_internet_known", { n: num(s.internet_facing_known) }))} />
        <Kpi icon="check_circle" tone="high" label={t("ast.kpi_fix")} value={num(s?.with_fix_known)}
          note={s && t("ast.kpi_fix_note", { n: num(s.affected_total) })} />
      </div>

      <section className="card pad" style={{ marginBottom: 14 }}>
        <div className="row" style={{ marginBottom: 10 }}><Icon name="filter" /><b>{t("common.filters")} ({active})</b>
          <button className="btn ghost sm" disabled={!active} onClick={() => set(Object.fromEntries([...sp.keys()].map((k) => [k, null])))}>{t("common.clear_all")}</button></div>
        <div className="as-filterbar">
          {sel1("asset_type", t("common.type"), [["server", t("common.servers")], ["workstation", t("common.workstations")]], t("ast.all_types"))}
          <label className="field"><span className="field-label">{t("common.criticality")}</span>
            <select className="select" value={all("criticality")[0] ?? ""} onChange={(e) => set({ criticality: e.target.value ? [e.target.value] : null })}>
              <option value="">{t("common.all")}</option>{bands.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
              <option value="unknown">{t("ast.crit_unknown")}</option></select></label>
          {sel1("environment", t("common.environment"), f(facets.data?.environment))}
          {sel1("os_family", t("ast.os_family"), f(facets.data?.os_family))}
          {sel1("business_unit", t("common.business_unit"), f(facets.data?.business_unit))}
          {sel1("band", t("ast.highest_band"), bands)}
          {sel1("exposed", t("ast.exposed"), [["true", t("ast.exposed_yes")], ["false", t("ast.exposed_no")]])}
          {get("internet_facing") && sel1("internet_facing", t("ast.internet_facing"), [["true", t("common.yes")], ["false", t("common.no")]])}
        </div>
      </section>

      <div className={`split ${sel ? "with-panel" : ""}`}>
        <section className="card xp-table" style={{ minWidth: 0 }}>
          <div className="xp-toolbar">
            <h2>{t("common.assets")} <span className="muted">({num(list.data?.total)})</span></h2>
            <LazyInput icon value={get("q")} placeholder={t("ast.search")} onChange={(v) => set({ q: v })} />
            <div className="end">
              {fresh.data?.inventory.source === "file" && can("bundles.import") && <InventoryUploadButton />}
              <a className="btn" href={href("/assets/export", { asset_type: get("asset_type") || undefined, q: get("q") || undefined })} download
                title={t("ast.export_note")}><Icon name="download" />{t("common.export_csv")}</a>
            </div>
          </div>
          <DataTable rows={list.data?.items} loading={list.isLoading} rowKey={(r) => r.id} sort={sort} onSort={(v) => set({ sort: v })}
            selected={sel} onRowClick={(r) => set({ sel: sel === r.id ? null : r.id }, true)}
            empty={list.isError ? errorText(list.error) : undefined}
            columns={[
              { key: "host", header: t("ast.asset_name"), sort: "hostname", render: (r) => <span className="row nowrap" style={{ gap: 6 }}><TypeIcon type={r.asset_type} />
                <Link to={`/assets/${r.id}`} className="strong" onClick={(e) => e.stopPropagation()}>{r.hostname}</Link></span> },
              { key: "type", header: t("common.type"), sort: "type", render: (r) => t(`common.${r.asset_type}` as Key) },
              { key: "os", header: t("common.os"), sort: "os", render: (r) => <span className="xp-clip" style={{ maxWidth: sel ? 130 : 200 }} title={[r.os, r.os_version].filter(Boolean).join(" ")}>{[r.os, r.os_version].filter(Boolean).join(" ") || "—"}</span> },
              { key: "bu", header: t("common.business_unit"), sort: "business_unit", render: (r) => r.business_unit ?? <span className="muted">—</span> },
              ...(sel ? [] : [{ key: "env", header: t("common.environment"), render: (r: AssetRow) => r.environment ?? <span className="muted">—</span> }]),
              { key: "crit", header: t("common.criticality"), sort: "criticality", render: (r) => <Crit v={r.criticality} /> },
              { key: "x", header: t("ast.exposure_count"), sort: "exposures", num: true, render: (r) => <b>{num(r.exposures)}</b> },
              { key: "band", header: t("ast.highest_risk"), sort: "risk", render: (r) => r.highest_band ? <Band value={r.highest_band} sm />
                : <span className="muted small nowrap">{t("common.no_known_exposure")}</span> },
              { key: "fix", header: t("ast.fix_state"), render: (r) => r.exposures ? <span className="small">{t("ast.fix_n_of_m", { n: num(r.fix_known_exposures), m: num(r.exposures) })}</span> : <span className="muted">—</span> },
              { key: "seen", header: t("common.last_seen"), sort: "last_seen", render: (r) => <span className="small nowrap" title={dateTime(r.last_seen)}>{ago(r.last_seen)}</span> },
            ]} />
          {list.data && list.data.total > 0 && <Pager page={page} pages={list.data.pages} total={list.data.total} pageSize={pageSize}
            onPage={(n) => set({ page: n })} onPageSize={(n) => set({ page_size: n })} />}
        </section>
        {sel && <Panel key={sel} id={sel} onClose={() => set({ sel: null }, true)} />}
      </div>
    </>
  );
}

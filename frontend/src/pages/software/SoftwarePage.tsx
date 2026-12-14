import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { Icon } from "../../components/Icon";
import {
  Card, CopyText, DataTable, Kpi, Kv, PageHead, Pager, Pill, Q, Tabs, errorText, useDebounced, useToast,
} from "../../components/ui";
import { api, href, type Paged } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { ago, date, dateTime, num } from "../../lib/format";
import { useI18n } from "../../lib/i18n";
import { ConfPill, UNRESOLVED } from "./shared";
import "./software.css";

export interface SwRow {
  id: number; name: string; version: string | null; publisher: string | null; platform: string | null;
  source_type: string | null; assets: number; servers: number; workstations: number; status: string;
  confidence: number | null; method: string | null; first_seen: string | null; last_seen: string | null;
  changed_at: string | null; present: boolean; product_id: number | null; vendor: string; product: string;
  canonical_version: string | null; cpe: string | null; exposures: number; max_risk: number | null;
  highest_band: string | null;
}
export interface SwExposure {
  id: number; cve_id: string; title: string | null; severity: string; cvss_score: number | null; epss: number | null;
  kev: boolean; risk_score: number | null; risk_band: string | null; match_status: string;
  first_unaffected_version: string | null; asset_count: number;
}
export interface SwDetail extends Omit<SwRow, "exposures"> {
  exposures: SwExposure[];
  attributes: Record<string, unknown> | null; evidence: Record<string, unknown> | null; name_norm: string;
  publisher_norm: string; swip_software_id: string | null; ignored_until: string | null; resolved_at: string | null;
  product_detail: null | { id: number; vendor: string; product: string; type: string | null; description: string | null;
    version_scheme: string | null; cpe: string | null };
  exposures_by_band: Record<string, number>;
  decisions: { action: string; actor: string; notes: string | null; at: string; version: string | null; product_id: number | null }[];
  other_versions: { version: string; id: number }[];
  tags: { id: number; name: string; color: string }[];
}
interface Summary {
  installed_versions: number; mapped: number; unmapped: number; needs_review: number; unique_products: number;
  new_7d: number; changed_since_last_sync: number; high_risk_products: number; last_sync: null | { at: string; kind: string };
}
export interface TagDef { id: number; name: string; category: string; color: string }

const TABS = ["all", "mapped", "unmapped", "high_risk", "changed", "new", "no_known_exposure", "rejected_ignored"] as const;
type Tab = (typeof TABS)[number];
const STATUSES = ["auto", "approved", "needs_review", "unmapped", "pending", "rejected", "ignored"];
const PLATFORMS = ["windows", "linux"];

export default function SoftwarePage() {
  const { t } = useI18n();
  const [sp, setSp] = useSearchParams();
  const tab = (TABS as readonly string[]).includes(sp.get("tab") || "") ? (sp.get("tab") as Tab) : "all";
  const [qText, setQText] = useState(sp.get("q") || "");
  const q = useDebounced(qText);
  const [platform, setPlatform] = useState("");
  const [status, setStatus] = useState("");
  const [tag, setTag] = useState("");
  const [sort, setSort] = useState("-assets");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const selected = sp.get("sel") ? Number(sp.get("sel")) : null;
  const setSel = (id: number | null) => setSp((p) => { const n = new URLSearchParams(p); if (id) n.set("sel", String(id)); else n.delete("sel"); return n; }, { replace: true });
  const setTab = (k: Tab) => { setPage(1); setSp((p) => { const n = new URLSearchParams(p); n.set("tab", k); return n; }, { replace: true }); };

  const summary = useQuery({ queryKey: ["software-summary"], queryFn: () => api.get<Summary>("/software/summary") });
  const tags = useQuery({ queryKey: ["tags"], queryFn: () => api.get<TagDef[]>("/admin/tags"), staleTime: 300_000 });
  const params = { tab, q, platform, status: status || undefined, tag: tag || undefined, sort, page, page_size: pageSize };
  const list = useQuery({ queryKey: ["software", params], queryFn: () => api.get<Paged<SwRow>>("/software", params),
    placeholderData: keepPreviousData });
  const s = summary.data;
  const counts: Partial<Record<Tab, number>> = s ? { all: s.installed_versions, mapped: s.mapped, unmapped: s.unmapped,
    changed: s.changed_since_last_sync, new: s.new_7d } : {};
  const reset = () => { setQText(""); setPlatform(""); setStatus(""); setTag(""); setPage(1); };

  return (
    <div className="x-ltr">
      <PageHead title={t("sw.title")} subtitle={t("sw.subtitle")} meta={<>
        <div>
          <div>{t("sw.last_sync")}: {s?.last_sync ? dateTime(s.last_sync.at) : "—"}</div>
          <div>{s?.last_sync ? t("sw.sync_kind", { kind: s.last_sync.kind }) : t("common.not_provided")}</div>
        </div>
        <a className="btn" href={href("/software/export", { tab, q })}><Icon name="download" />{t("common.export_csv")}</a>
      </>} />
      <Q q={summary} rows={2}>{(d) => (
        <div className="kpis">
          <Kpi icon="package" tone="blue" label={t("sw.kpi.unique")} value={num(d.unique_products)} note={t("sw.kpi.unique_note")} />
          <Kpi icon="list" tone="low" label={t("sw.kpi.versions")} value={num(d.installed_versions)} note={t("sw.kpi.versions_note")} />
          <Kpi icon="link" tone="low" label={t("sw.kpi.mapped")} value={num(d.mapped)}
            note={t("sw.kpi.of_versions", { pct: d.installed_versions ? ((100 * d.mapped) / d.installed_versions).toFixed(1) : "0" })} />
          <Kpi icon="alert" tone="high" label={t("sw.kpi.unmapped")} value={num(d.unmapped)} to="/mapping"
            note={t("sw.kpi.needs_review", { n: num(d.needs_review) })} />
          <Kpi icon="clock" tone="purple" label={t("sw.kpi.changed")} value={num(d.changed_since_last_sync)}
            note={t("sw.kpi.new_7d", { n: num(d.new_7d) })} />
          <Kpi icon="shield" tone="critical" label={t("sw.kpi.high_risk")} value={num(d.high_risk_products)}
            note={t("sw.kpi.high_risk_note")} />
        </div>
      )}</Q>

      <div className={`split ${selected ? "with-panel" : ""}`}>
        <Card bodyClass="" className="sw-list">
          <Tabs value={tab} onChange={setTab} tabs={TABS.map((k) => ({ key: k, label: t(`sw.tab.${k}`), count: counts[k] }))} />
          <div className="sw-filters">
            <div className="sw-search">
              <Icon name="search" />
              <input className="input" placeholder={t("sw.search")} value={qText}
                onChange={(e) => { setQText(e.target.value); setPage(1); }} />
            </div>
            <select className="select" value={platform} onChange={(e) => { setPlatform(e.target.value); setPage(1); }} aria-label={t("common.platform")}>
              <option value="">{t("common.platform")}: {t("common.all")}</option>
              {PLATFORMS.map((p) => <option key={p} value={p}>{p}</option>)}
            </select>
            <select className="select" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }} aria-label={t("sw.col.mapping")}>
              <option value="">{t("sw.col.mapping")}: {t("common.all")}</option>
              {STATUSES.map((x) => <option key={x} value={x}>{t(`sw.status.${x}` as never)}</option>)}
            </select>
            <select className="select" value={tag} onChange={(e) => { setTag(e.target.value); setPage(1); }} aria-label={t("sw.tags")}>
              <option value="">{t("sw.tags")}: {t("common.all")}</option>
              {tags.data?.map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}
            </select>
            {(qText || platform || status || tag) && <button className="btn ghost sm" onClick={reset}>{t("common.clear_all")}</button>}
            <span className="muted small sw-count">{list.data ? t("sw.n_items", { n: num(list.data.total) }) : ""}</span>
          </div>
          {tab === "no_known_exposure" && <div className="callout info small sw-note"><Icon name="info" />{t("common.not_safe_note")}</div>}
          {list.isError && <div className="error-box">{errorText(list.error)}</div>}
          <DataTable rows={list.data?.items} loading={list.isLoading} rowKey={(r) => r.id} sort={sort}
            onSort={(x) => { setSort(x); setPage(1); }} selected={selected} onRowClick={(r) => setSel(r.id === selected ? null : r.id)}
            columns={[
              { key: "vendor", header: t("common.vendor"), sort: "vendor", render: (r) => (
                <div className="sw-name"><b className="ellipsis" title={r.product}>{r.product}</b>
                  <span className="sub ellipsis" title={r.vendor}>{r.vendor || "—"}</span></div>) },
              { key: "version", header: t("common.version"), sort: "version", render: (r) => <span className="mono small">{r.version || "—"}</span> },
              { key: "assets", header: t("sw.col.footprint"), sort: "assets", num: true, render: (r) => <b>{num(r.assets)}</b> },
              { key: "servers", header: t("common.servers"), sort: "servers", num: true, render: (r) => num(r.servers) },
              { key: "ws", header: t("common.workstations"), sort: "workstations", num: true, render: (r) => num(r.workstations) },
              { key: "cpe", header: t("sw.col.cpe"), render: (r) => r.cpe
                ? <span className="hash ellipsis sw-cpe" title={r.cpe}>{r.cpe}</span> : <span className="muted">—</span> },
              { key: "conf", header: t("sw.col.mapping"), sort: "confidence", render: (r) => <ConfPill status={r.status} confidence={r.confidence} /> },
              { key: "seen", header: t("common.last_seen"), sort: "last_seen", render: (r) => <span className="nowrap small">{date(r.last_seen)}</span> },
              { key: "exp", header: t("common.exposures"), sort: "exposures", num: true, render: (r) => (
                <span className="row" style={{ justifyContent: "flex-end", gap: 6 }}>
                  {r.highest_band && <span className={`dot ${r.highest_band}`} title={t(`sev.${r.highest_band}` as never)} />}
                  <b className={r.exposures ? `sw-exp ${r.highest_band || ""}` : "muted"}>{num(r.exposures)}</b>
                </span>) },
            ]} />
          {list.data && <Pager page={page} pages={Math.max(1, list.data.pages)} total={list.data.total} pageSize={pageSize}
            onPage={setPage} onPageSize={(n) => { setPageSize(n); setPage(1); }} />}
        </Card>
        {selected && <SoftwarePanel id={selected} onClose={() => setSel(null)} tags={tags.data || []} />}
      </div>
    </div>
  );
}

export function TagEditor({ productId, tags, all }: { productId: number | null; tags: SwDetail["tags"]; all: TagDef[] }) {
  const { t } = useI18n();
  const { can } = useAuth();
  const qc = useQueryClient();
  const toast = useToast();
  const edit = can("mapping.review") && productId !== null;
  const done = () => qc.invalidateQueries({ queryKey: ["software-item"] });
  const add = useMutation({ mutationFn: (tag_id: number) => api.post(`/products/${productId}/tags`, { tag_id }),
    onSuccess: done, onError: (e) => toast(errorText(e), "error") });
  const del = useMutation({ mutationFn: (tag_id: number) => api.del(`/products/${productId}/tags/${tag_id}`),
    onSuccess: done, onError: (e) => toast(errorText(e), "error") });
  const free = all.filter((x) => !tags.some((y) => y.id === x.id));
  return (
    <div className="chips">
      {tags.length === 0 && <span className="muted small">{t("sw.no_tags")}</span>}
      {tags.map((x) => (
        <span key={x.id} className="tag"><i className="dot" style={{ background: x.color }} />{x.name}
          {edit && <button className="sw-tag-x" aria-label={t("common.delete")} onClick={() => del.mutate(x.id)}><Icon name="close" size={12} /></button>}
        </span>
      ))}
      {edit && free.length > 0 && (
        <select className="select sw-tag-add" value="" onChange={(e) => e.target.value && add.mutate(Number(e.target.value))}
          aria-label={t("sw.add_tag")}>
          <option value="">+ {t("sw.add_tag")}</option>
          {free.map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}
        </select>
      )}
      {productId === null && <span className="muted tiny">{t("sw.tags_need_mapping")}</span>}
    </div>
  );
}

export function BandSnapshot({ d }: { d: SwDetail }) {
  const { t } = useI18n();
  const mapped = d.status === "auto" || d.status === "approved";
  if (!mapped) return <div className="callout warn small"><Icon name="alert" />{t("sw.exposure_unmapped")}</div>;
  if (!d.exposures.length) return (
    <div className="callout ok small"><Icon name="check_circle" />
      <div><b>{t("common.no_known_exposure")}</b><div className="muted">{t("common.not_safe_note")}</div></div></div>);
  return (
    <div className="col" style={{ gap: 0 }}>
      <div className="list-row"><span className="grow strong">{t("sw.total_open")}</span>
        <Link to={`/exposures?product_id=${d.product_id}`} className="strong">{num(d.exposures.length)}</Link></div>
      {(["critical", "high", "medium", "low"] as const).map((b) => (
        <div key={b} className="list-row"><span className={`dot ${b}`} /><span className="grow">{t(`sev.${b}`)}</span>
          <b>{num(d.exposures_by_band[b] || 0)}</b></div>
      ))}
    </div>
  );
}

function SoftwarePanel({ id, onClose, tags }: { id: number; onClose: () => void; tags: TagDef[] }) {
  const { t } = useI18n();
  const nav = useNavigate();
  const q = useQuery({ queryKey: ["software-item", id], queryFn: () => api.get<SwDetail>(`/software/${id}`) });
  return (
    <aside className="card panel sw-panel">
      <Q q={q} rows={10}>{(d) => (
        <>
          <div className="card-head">
            <Icon name="software_catalog" />
            <div className="grow">
              <div className="card-title">{d.product}</div>
              <div className="card-sub"><span className="mono">{d.version}</span><span>·</span><span>{d.vendor || "—"}</span>
                <ConfPill status={d.status} confidence={d.confidence} /></div>
            </div>
            <button className="btn ghost icon-only sm" onClick={onClose} aria-label={t("common.close")}><Icon name="close" /></button>
          </div>
          <div className="card-body col gap-4">
            <TagEditor productId={d.product_id} tags={d.tags} all={tags} />
            {UNRESOLVED.includes(d.status) && (
              <div className="callout warn small"><Icon name="mapping_review" />
                <div className="grow col" style={{ alignItems: "flex-start" }}>{t("sw.unresolved_note")}
                  <Link className="btn sm" to={`/mapping?item=${d.id}`}>{t("sw.open_review")}</Link></div></div>
            )}
            <section>
              <div className="section-title"><Icon name="info" size={16} />{t("sw.product_summary")}</div>
              <Kv items={[
                [t("common.vendor"), d.product_detail?.vendor ?? d.vendor],
                [t("common.product"), d.product_detail?.product ?? d.product],
                [t("common.version"), <span className="mono">{d.version || "—"}</span>],
                [t("sw.canonical_version"), d.canonical_version ? <span className="mono">{d.canonical_version}</span> : "—"],
                [t("sw.product_type"), d.product_detail?.type ?? "—"],
                [t("common.platform"), d.platform ?? "—"],
                [t("sw.observed_name"), d.name],
                [t("common.publisher"), d.publisher ?? t("common.not_provided")],
                [t("common.description"), d.product_detail?.description ?? "—"],
              ]} />
            </section>
            <div className="sw-foot3">
              <div><Icon name="assets" /><span>{t("sw.col.footprint")}</span><b>{num(d.assets)}</b></div>
              <div><Icon name="server" /><span>{t("common.servers")}</span><b>{num(d.servers)}</b></div>
              <div><Icon name="workstation" /><span>{t("common.workstations")}</span><b>{num(d.workstations)}</b></div>
            </div>
            <section>
              <div className="section-title"><Icon name="link" size={16} />{t("sw.identity")}</div>
              <Kv items={[
                ["CPE 2.3", d.cpe ? <CopyText value={d.cpe} /> : <span className="muted">{t("sw.no_cpe")}</span>],
                [t("sw.col.mapping"), <ConfPill status={d.status} confidence={d.confidence} />],
                [t("sw.method"), d.method ? t(`sw.method.${d.method}` as never) : "—"],
                [t("sw.source"), t("sw.source_swip")],
              ]} />
            </section>
            <section>
              <div className="section-title"><Icon name="shield" size={16} />{t("sw.exposure_snapshot")}</div>
              <BandSnapshot d={d} />
            </section>
            <section>
              <div className="section-title"><Icon name="clock" size={16} />{t("sw.sync_info")}</div>
              <Kv items={[
                [t("common.first_seen"), <>{dateTime(d.first_seen)} <span className="muted small">({ago(d.first_seen)})</span></>],
                [t("common.last_seen"), <>{dateTime(d.last_seen)} <span className="muted small">({ago(d.last_seen)})</span></>],
                [t("sw.changed_at"), dateTime(d.changed_at)],
                [t("sw.swip_id"), d.swip_software_id ? <span className="hash">{d.swip_software_id}</span> : "—"],
                [t("sw.present"), d.present ? t("common.yes") : <Pill tone="grey" sm>{t("sw.not_present")}</Pill>],
              ]} />
            </section>
            <button className="btn primary" onClick={() => nav(`/software/${d.id}`)}>{t("sw.open_detail")}<Icon name="chevron_right" className="flip-rtl" /></button>
          </div>
        </>
      )}</Q>
    </aside>
  );
}

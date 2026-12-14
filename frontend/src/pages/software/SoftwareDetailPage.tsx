import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { Icon } from "../../components/Icon";
import { Band, Card, CopyText, DataTable, Kev, Kpi, Kv, PageHead, Pager, Pill, Q, ScoreBubble } from "../../components/ui";
import { api, type Paged } from "../../lib/api";
import { date, dateTime, epss, num } from "../../lib/format";
import { useI18n } from "../../lib/i18n";
import { BandSnapshot, TagEditor, type SwDetail, type TagDef } from "./SoftwarePage";
import { ConfPill, UNRESOLVED } from "./shared";
import "./software.css";

interface AssetRow {
  id: number; hostname: string; asset_type: string; os_name: string | null; business_unit: string | null;
  criticality: string | null; install_path: string | null; install_date: string | null; first_seen: string | null;
  swip_last_seen: string | null;
}

const MATCH_TONE: Record<string, string> = { confirmed: "ok", conditional: "warn", analyst_confirmed: "info" };

export default function SoftwareDetailPage() {
  const { t } = useI18n();
  const { id } = useParams();
  const nav = useNavigate();
  const [page, setPage] = useState(1);
  const q = useQuery({ queryKey: ["software-item", Number(id)], queryFn: () => api.get<SwDetail>(`/software/${id}`) });
  const tags = useQuery({ queryKey: ["tags"], queryFn: () => api.get<TagDef[]>("/admin/tags"), staleTime: 300_000 });
  const assets = useQuery({ queryKey: ["software-assets", id, page], placeholderData: keepPreviousData,
    queryFn: () => api.get<Paged<AssetRow>>(`/software/${id}/assets`, { page, page_size: 15 }) });
  const crumb = <Link to="/software" className="crumb"><Icon name="chevron_left" className="flip-rtl" size={14} />{t("sw.title")}</Link>;
  return (
    <Q q={q} rows={10}>{(d) => (
      <div className="x-ltr">
        <PageHead crumb={crumb} title={<span className="row" style={{ gap: 12 }}>{d.product}
          <span className="muted" style={{ fontWeight: 500 }}>{d.version}</span><ConfPill status={d.status} confidence={d.confidence} sm={false} /></span>}
          subtitle={`${d.vendor || "—"} · ${d.platform || t("common.unknown")}`}
          meta={UNRESOLVED.includes(d.status) ? <Link className="btn primary" to={`/mapping?item=${d.id}`}>
            <Icon name="mapping_review" />{t("sw.open_review")}</Link> : undefined} />
        <div className="kpis">
          <Kpi icon="assets" tone="blue" label={t("sw.col.footprint")} value={num(d.assets)} note={t("sw.installations")} />
          <Kpi icon="server" tone="blue" label={t("common.servers")} value={num(d.servers)} />
          <Kpi icon="workstation" tone="low" label={t("common.workstations")} value={num(d.workstations)} />
          <Kpi icon="shield" tone={d.highest_band === "critical" ? "critical" : d.highest_band === "high" ? "high" : "grey"}
            label={t("sw.open_exposures")} value={num(d.exposures.length)}
            note={d.highest_band ? <>{t("sw.highest")}: <Band value={d.highest_band} sm /></> : "—"} />
          <Kpi icon="clock" tone="purple" label={t("common.last_seen")} value={<span style={{ fontSize: 20 }}>{date(d.last_seen)}</span>}
            note={`${t("common.first_seen")}: ${date(d.first_seen)}`} />
        </div>
        <div className="grid cols-main-side">
          <div className="col gap-4">
            <Card title={t("sw.vulns")} subtitle={t("sw.vulns_sub")} icon="vulnerabilities" bodyClass=""
              actions={d.product_id && d.exposures.length > 0 && <Link to={`/exposures?product_id=${d.product_id}`}>{t("common.view_all")}</Link>}>
              {d.exposures.length === 0 ? <div className="card-body"><BandSnapshot d={d} /></div> : (
                <DataTable rows={d.exposures} rowKey={(r) => r.id} maxHeight={460} onRowClick={(r) => nav(`/exposures/${r.id}`)} columns={[
                  { key: "cve", header: t("common.cve"), render: (r) => <Link className="mono nowrap" to={`/vulnerabilities/${r.cve_id}`}
                    onClick={(e) => e.stopPropagation()}>{r.cve_id}</Link> },
                  { key: "title", header: t("common.title"), render: (r) => <span className="ellipsis" style={{ display: "block", maxWidth: 220 }} title={r.title || ""}>{r.title || "—"}</span> },
                  { key: "risk", header: t("common.risk"), render: (r) => <ScoreBubble score={r.risk_score} band={r.risk_band} /> },
                  { key: "sev", header: t("common.severity"), render: (r) => <Band value={r.severity} sm /> },
                  { key: "cvss", header: t("common.cvss"), num: true, render: (r) => num(r.cvss_score, 1) },
                  { key: "epss", header: t("common.epss"), num: true, render: (r) => epss(r.epss) },
                  { key: "kev", header: t("common.kev"), render: (r) => <Kev value={r.kev} /> },
                  { key: "match", header: t("sw.match"), render: (r) => <Pill tone={MATCH_TONE[r.match_status] || "grey"} sm>
                    {t(`common.match_${r.match_status}` as never)}</Pill> },
                  { key: "fix", header: t("common.first_unaffected"), render: (r) => r.first_unaffected_version
                    ? <span className="mono">{r.first_unaffected_version}</span> : <span className="muted small">{t("common.no_fix")}</span> },
                  { key: "assets", header: t("common.assets"), num: true, render: (r) => num(r.asset_count) },
                ]} />
              )}
            </Card>
            <Card title={t("sw.affected_assets")} subtitle={t("sw.affected_assets_sub")} icon="assets" bodyClass="">
              {assets.data && <DataTable rows={assets.data.items} rowKey={(r) => r.id} onRowClick={(r) => nav(`/assets/${r.id}`)} columns={[
                { key: "host", header: t("common.hostname"), render: (r) => <Link to={`/assets/${r.id}`} className="strong" onClick={(e) => e.stopPropagation()}>{r.hostname}</Link> },
                { key: "type", header: t("common.type"), render: (r) => <span className="row" style={{ gap: 6 }}>
                  <Icon name={r.asset_type === "server" ? "server" : "workstation"} size={16} />{t(`common.${r.asset_type === "server" ? "server" : "workstation"}`)}</span> },
                { key: "os", header: t("common.os"), render: (r) => r.os_name || "—" },
                { key: "bu", header: t("common.business_unit"), render: (r) => r.business_unit || <span className="muted">{t("common.not_provided")}</span> },
                { key: "crit", header: t("common.criticality"), render: (r) => r.criticality || "—" },
                { key: "path", header: t("sw.install_path"), render: (r) => r.install_path
                  ? <span className="hash ellipsis" style={{ display: "block", maxWidth: 260 }} title={r.install_path}>{r.install_path}</span> : "—" },
                { key: "inst", header: t("sw.install_date"), render: (r) => date(r.install_date) },
                { key: "seen", header: t("common.last_seen"), render: (r) => date(r.swip_last_seen) },
              ]} />}
              {assets.data && <Pager page={page} pages={Math.max(1, assets.data.pages)} total={assets.data.total}
                pageSize={assets.data.page_size} onPage={setPage} />}
            </Card>
          </div>
          <div className="col gap-4">
            <Card title={t("sw.identity")} icon="link">
              <div className="col gap-4">
                <Kv items={[
                  ["CPE 2.3", d.cpe ? <CopyText value={d.cpe} /> : <span className="muted">{t("sw.no_cpe")}</span>],
                  [t("sw.canonical_version"), d.canonical_version ? <span className="mono">{d.canonical_version}</span> : "—"],
                  [t("sw.col.mapping"), <ConfPill status={d.status} confidence={d.confidence} />],
                  [t("sw.method"), d.method ? t(`sw.method.${d.method}` as never) : "—"],
                  [t("sw.resolved_at"), dateTime(d.resolved_at)],
                  [t("sw.ignored_until"), d.ignored_until ? dateTime(d.ignored_until) : "—"],
                  [t("sw.observed_name"), d.name],
                  [t("sw.name_norm"), <span className="mono">{d.name_norm || "—"}</span>],
                  [t("common.publisher"), d.publisher ?? t("common.not_provided")],
                  [t("sw.publisher_norm"), <span className="mono">{d.publisher_norm || "—"}</span>],
                  [t("sw.source_type"), d.source_type ?? "—"],
                  [t("sw.swip_id"), d.swip_software_id ? <span className="hash">{d.swip_software_id}</span> : "—"],
                  [t("sw.source"), t("sw.source_swip")],
                ]} />
                <div><div className="section-title">{t("sw.tags")}</div><TagEditor productId={d.product_id} tags={d.tags} all={tags.data || []} /></div>
              </div>
            </Card>
            <Card title={t("sw.history")} icon="clock">
              {d.decisions.length === 0 ? <div className="muted small">{t("sw.no_history")}</div> : (
                <div className="timeline">{d.decisions.map((h, i) => (
                  <div key={i} className={`ev ${h.action === "reject" ? "critical" : h.action === "ignore" ? "grey" : h.action === "note" ? "purple" : "low"}`}>
                    <div className="row between"><b>{t(`sw.action.${h.action}` as never)}</b><span className="muted small">{dateTime(h.at)}</span></div>
                    <div className="small muted">{h.actor}{h.version ? ` · ${t("common.version")} ${h.version}` : ""}</div>
                    {h.notes && <div className="small">{h.notes}</div>}
                  </div>))}
                </div>)}
            </Card>
            <Card title={t("sw.other_versions")} subtitle={t("sw.other_versions_sub")} icon="list">
              {d.other_versions.length === 0 ? <div className="muted small">—</div> : (
                <div className="chips">{d.other_versions.map((v) => (
                  <span key={v.id} className={`tag mono ${v.version === d.canonical_version ? "sw-cur" : ""}`}>{v.version}</span>))}</div>)}
            </Card>
            {d.attributes && Object.keys(d.attributes).length > 0 && (
              <Card title={t("sw.attributes")} subtitle={t("sw.attributes_sub")} icon="database">
                <Kv items={Object.entries(d.attributes).map(([k, v]) => [k, <span className="hash">{typeof v === "string" ? v : JSON.stringify(v)}</span>])} />
              </Card>
            )}
          </div>
        </div>
      </div>
    )}</Q>
  );
}

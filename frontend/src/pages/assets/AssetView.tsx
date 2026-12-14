// Asset content shared by the Affected Assets side panel and the full asset page.
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Icon } from "../../components/Icon";
import { Band, DataTable, Kv, Pager, Pill, ScoreBubble, Tabs } from "../../components/ui";
import type { Key } from "../../i18n";
import { api, type Paged } from "../../lib/api";
import { ago, dateTime, epss, num, pct } from "../../lib/format";
import { useT } from "../../lib/i18n";
import { FixText, MatchMarker, TypeIcon, useLabel, type ExposureRow } from "../exposures/parts";

export interface AssetDetail {
  id: number; swip_asset_id: string; hostname: string; fqdn: string | null; asset_type: string; os: string | null;
  os_version: string | null; os_family: string | null; ip_addresses: string[] | null; environment: string | null;
  business_unit: string | null; criticality: string | null; owner: string | null; internet_facing: boolean | null;
  location: string | null; last_seen: string | null; synced_at: string | null; present: boolean;
  services: { name: string; display_name: string | null; state: string | null; start_mode: string | null }[];
  services_known: boolean; running_services: number;
  software: { id: number; raw_name: string; raw_version: string | null; publisher: string | null; resolution_status: string;
    resolution_confidence: number | null; vendor: string | null; product: string | null; version: string | null;
    install_path: string | null; first_seen: string | null; exposures: number; max_risk: number | null; highest_band: string | null }[];
  exposures_by_band: Record<string, number>;
}

export type AssetTab = "overview" | "vulnerabilities" | "software" | "services";
const BANDS = ["critical", "high", "medium", "low"];

export const useAsset = (id: number) => useQuery({ queryKey: ["asset", id], queryFn: () => api.get<AssetDetail>(`/assets/${id}`) });

export function AssetHead({ a }: { a: AssetDetail }) {
  const t = useT();
  return (
    <div className="row" style={{ alignItems: "flex-start", gap: 12 }}>
      <div className="kpi" style={{ padding: 0 }}><div className="tile tone-blue"><TypeIcon type={a.asset_type} /></div></div>
      <div className="grow">
        <div className="row wrap"><b style={{ fontSize: 18 }}>{a.hostname}</b>
          {a.present ? <Pill tone="ok" sm>{t("ast.in_inventory")}</Pill> : <Pill tone="grey" sm>{t("ast.not_present")}</Pill>}</div>
        <div className="small muted">{[a.os, a.os_version].filter(Boolean).join(" ") || "—"} · {t(`common.${a.asset_type}` as Key)}</div>
      </div>
    </div>
  );
}

function Overview({ a }: { a: AssetDetail }) {
  const t = useT();
  const total = BANDS.reduce((s, b) => s + (a.exposures_by_band[b] ?? 0), 0);
  const yn = (v: boolean | null) => v === null ? <span className="muted">{t("common.not_provided")}</span> : v ? t("common.yes") : t("common.no");
  return (
    <div className="col gap-4">
      <div>
        <div className="section-title"><Icon name="info" size={16} />{t("ast.info")}</div>
        <Kv items={[
          [t("common.type"), <span className="row" style={{ gap: 6 }}><TypeIcon type={a.asset_type} />{t(`common.${a.asset_type}` as Key)}</span>],
          [t("ast.fqdn"), a.fqdn],
          [t("ast.ip"), a.ip_addresses?.length ? <span className="mono">{a.ip_addresses.join(", ")}</span> : null],
          [t("common.os"), [a.os, a.os_version].filter(Boolean).join(" ") || null],
          [t("ast.os_family"), a.os_family],
          [t("common.environment"), a.environment ?? <span className="muted">{t("common.not_provided")}</span>],
          [t("common.business_unit"), a.business_unit ?? <span className="muted">{t("common.not_provided")}</span>],
          [t("common.criticality"), a.criticality ? <Band value={a.criticality} sm /> : <span className="muted">{t("common.not_provided")}</span>],
          [t("common.owner"), a.owner ?? <span className="muted">{t("common.not_provided")}</span>],
          [t("ast.internet_facing"), yn(a.internet_facing)],
          [t("ast.location"), a.location ?? <span className="muted">{t("common.not_provided")}</span>],
          [t("common.last_seen"), a.last_seen ? `${dateTime(a.last_seen)} (${ago(a.last_seen)})` : null],
          [t("ast.synced"), dateTime(a.synced_at)],
          [t("ast.swip_id"), <span className="hash">{a.swip_asset_id}</span>],
        ]} />
      </div>
      <div>
        <div className="section-title"><Icon name="exposures" size={16} />{t("ast.open_exposures", { n: num(total) })}</div>
        <div className="xp-bands">{BANDS.map((b) => (
          <div key={b}><span className="row" style={{ gap: 6 }}><span className={`dot ${b}`} /><span className="small">{t(`sev.${b}` as Key)}</span></span>
            <b>{num(a.exposures_by_band[b] ?? 0)}</b></div>))}</div>
      </div>
      <div className="xp-stat-tiles">
        <div><span className="small muted">{t("ast.software")}</span><b>{num(a.software.length)}</b>
          <span className="tiny muted">{t("ast.sw_vulnerable", { n: a.software.filter((s) => s.exposures > 0).length })}</span></div>
        <div><span className="small muted">{t("ast.running_services")}</span>
          <b dir="ltr" style={{ textAlign: "start" }}>{a.services_known ? `${num(a.running_services)} / ${num(a.services.length)}` : "—"}</b>
          <span className="tiny muted">{a.services_known ? t("ast.services_running") : t("ast.services_unknown_short")}</span></div>
      </div>
    </div>
  );
}

function Vulns({ id, size }: { id: number; size: number }) {
  const t = useT();
  const [page, setPage] = useState(1);
  const q = useQuery({ queryKey: ["exposures", { asset_id: id, page, page_size: size }], placeholderData: (p) => p,
    queryFn: () => api.get<Paged<ExposureRow>>("/exposures", { asset_id: id, page, page_size: size, sort: "-risk" }) });
  return (
    <div className="xp-table">
      <DataTable rows={q.data?.items} loading={q.isLoading} rowKey={(r) => r.id} empty={t("common.no_known_exposure")} columns={[
        { key: "r", header: t("common.risk"), render: (r) => <ScoreBubble score={r.risk_score} band={r.risk_band} /> },
        { key: "cve", header: t("common.cve"), render: (r) => <div className="xp-cell2"><Link to={`/exposures/${r.id}`} className="mono nowrap">{r.cve_id}</Link>
          <div className="sub">{r.product} <span className="mono">{r.version}</span> <MatchMarker status={r.match_status} /></div></div> },
        { key: "e", header: t("common.epss"), num: true, render: (r) => epss(r.epss) },
        { key: "k", header: t("common.kev"), render: (r) => r.kev ? <Pill tone="soft-critical" sm>KEV</Pill> : "" },
        { key: "f", header: t("common.fixed_version"), render: (r) => <FixText v={r.fixed_version} /> },
      ]} />
      {q.data && q.data.total > 0 && <Pager page={page} pages={q.data.pages} total={q.data.total} pageSize={size} onPage={setPage} />}
      <div className="card-body mt-2"><Link to={`/exposures?asset_id=${id}`} className="small">{t("ast.view_in_explorer")}</Link></div>
    </div>
  );
}

function Software({ a, full }: { a: AssetDetail; full?: boolean }) {
  const t = useT();
  const L = useLabel();
  return (
    <DataTable rows={a.software} rowKey={(s) => s.id} empty={t("ast.no_software")} columns={[
      { key: "n", header: t("ast.observed"), render: (s) => <div className="xp-cell2"><span className="strong xp-clip" title={s.raw_name}>{s.raw_name}</span>
        <div className="sub mono">{s.raw_version ?? "—"}{s.publisher ? ` · ${s.publisher}` : ""}</div></div> },
      { key: "m", header: t("ast.mapping"), render: (s) => <div className="xp-cell2">
        <Pill tone={s.resolution_status === "auto" || s.resolution_status === "approved" ? "ok" : s.resolution_status === "needs_review" || s.resolution_status === "pending" ? "warn" : "grey"} sm>
          {L("exp.res", s.resolution_status)}</Pill>
        {s.product && <div className="sub">{s.vendor} {s.product} <span className="mono">{s.version}</span></div>}</div> },
      { key: "x", header: t("common.exposures"), num: true, render: (s) => s.exposures ? <span className="row" style={{ gap: 6, justifyContent: "flex-end" }}>
        {s.highest_band && <Band value={s.highest_band} sm />}<b>{num(s.exposures)}</b></span> : <span className="muted small">0</span> },
      ...(full ? [{ key: "c", header: t("common.confidence"), num: true,
        render: (s: AssetDetail["software"][number]) => s.resolution_confidence != null ? pct(s.resolution_confidence, 0) : "—" },
      { key: "p", header: t("exp.install_path"), render: (s: AssetDetail["software"][number]) => <span className="hash xp-clip" title={s.install_path ?? ""}>{s.install_path ?? "—"}</span> }] : []),
    ]} />
  );
}

function Services({ a }: { a: AssetDetail }) {
  const t = useT();
  if (!a.services_known) return <div className="callout info small" style={{ margin: 12 }}><Icon name="info" />{t("ast.services_unknown")}</div>;
  const running = a.services.filter((s) => (s.state || "").toLowerCase() === "running");
  return (
    <>
      <div className="small muted" style={{ padding: "8px 12px" }}>{t("ast.services_count", { r: num(running.length), n: num(a.services.length) })}</div>
      <DataTable rows={running} rowKey={(s) => s.name} empty={t("ast.no_running")} columns={[
        { key: "n", header: t("common.name"), render: (s) => <div className="xp-cell2"><span className="strong">{s.display_name || s.name}</span>
          <div className="sub mono">{s.name}</div></div> },
        { key: "s", header: t("common.status"), render: (s) => <span className="row" style={{ gap: 6 }}><span className="dot ok" />{s.state}</span> },
        { key: "m", header: t("ast.start_mode"), render: (s) => s.start_mode ?? "—" },
      ]} />
    </>
  );
}

export function AssetTabs({ a, tab, onTab, full }: { a: AssetDetail; tab: AssetTab; onTab: (t: AssetTab) => void; full?: boolean }) {
  const t = useT();
  const total = BANDS.reduce((s, b) => s + (a.exposures_by_band[b] ?? 0), 0);
  return (
    <>
      <Tabs<AssetTab> value={tab} onChange={onTab} tabs={[
        ...(full ? [] : [{ key: "overview" as const, label: t("exp.tab_overview") }]),
        { key: "vulnerabilities", label: t("common.vulnerabilities"), count: total },
        { key: "software", label: t("ast.software"), count: a.software.length },
        { key: "services", label: t("ast.services"), count: a.services_known ? a.running_services : null }]} />
      {tab === "overview" && <div style={{ padding: 16 }}><Overview a={a} /></div>}
      {tab === "vulnerabilities" && <Vulns id={a.id} size={full ? 25 : 8} />}
      {tab === "software" && <Software a={a} full={full} />}
      {tab === "services" && <Services a={a} />}
    </>
  );
}

export { Overview as AssetOverview };

import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { BarList, Donut, Legend, TrendArea } from "../components/charts";
import { Icon } from "../components/Icon";
import { Band, Card, DataTable, Kpi, PageHead, Pill, Q, ScoreBubble } from "../components/ui";
import { api } from "../lib/api";
import { date, dateTime, delta, epss, hours, num } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { GettingStarted } from "./GettingStarted";

interface DashboardData {
  counts: { open: number; critical: number; high: number; medium: number; low: number; kev_vulnerabilities: number;
    kev_exposures: number; high_epss: number; fix_known: number;
    assets: { affected: number; servers: number; workstations: number };
    inventory: { assets: number; servers: number; workstations: number } };
  previous: { day: string | null; critical?: number; kev_vulnerabilities?: number; high_epss?: number; open?: number };
  changes: { import_id: number | null; new_exposures?: number; resolved_exposures?: number; new_critical?: number };
  trend: Record<string, number | string>[];
  top_products: { id: number; vendor: string; product: string; affected_assets: number; exposures: number }[];
  top_vulnerabilities: { cve_id: string; title: string | null; description: string; severity: string; cvss_score: number | null;
    epss: number | null; kev: boolean; risk_score: number | null; risk_band: string | null; affected_assets: number }[];
  distribution: { servers: number; workstations: number; affected_total: number };
  latest_bundle: null | { import_id: number; file_name: string; finished_at: string; bundle_type: string; sequence: number;
    created_at: string; status: string; sha256: string;
    stats: { nvd?: { total: number; new: number; modified: number }; kev?: { total: number; added: number }; epss?: { total: number } } };
  freshness: { intelligence: { age_hours: number | null; stale: boolean; completeness: string };
    inventory: { age_hours: number | null; stale: boolean } };
  actions: { key: string; severity: string; title: string; detail: string; link: string; count: number | null }[];
}

/** "7-Zip 7-Zip" -> "7-Zip"; "Microsoft Office" stays. */
export const productLabel = (vendor: string, product: string) =>
  product.toLowerCase().startsWith(vendor.toLowerCase()) ? product : `${vendor} ${product}`;

const ACTION_TONE: Record<string, string> = { critical: "var(--critical)", high: "var(--high)", medium: "var(--medium)", low: "#8A9BB0" };

export default function Dashboard() {
  const { t } = useI18n();
  const nav = useNavigate();
  const [days, setDays] = useState(30);
  const q = useQuery({ queryKey: ["dashboard", days], queryFn: () => api.get<DashboardData>("/dashboard", { days }),
    refetchInterval: 60_000 });
  return (
    <>
      <PageHead title={t("dash.title")} subtitle={t("dash.subtitle")} meta={q.data && (
        <>
          <div>
            <div>{dateTime(new Date().toISOString())}</div>
            <div>{t("app.data_from_bundle")}{q.data.latest_bundle ? ` #${q.data.latest_bundle.sequence}` : ""}</div>
          </div>
          <select className="select" style={{ width: 150 }} value={days} onChange={(e) => setDays(Number(e.target.value))}>
            {[7, 30, 90].map((d) => <option key={d} value={d}>{t("common.last_n_days", { n: d })}</option>)}
          </select>
        </>)} />
      <GettingStarted />
      <Q q={q} rows={10}>{(d) => {
        const c = d.counts;
        const fresh = d.freshness;
        return (
          <>
            {fresh.intelligence.age_hours !== null && fresh.inventory.age_hours !== null &&      // setup done (else: Getting started)
              (fresh.intelligence.stale || fresh.inventory.stale || fresh.intelligence.completeness !== "complete") && (
              <div className="callout warn" style={{ marginBottom: 14 }}>
                <Icon name="alert" />
                <div>
                  {fresh.intelligence.completeness !== "complete" && <div><b>{t("dash.gap")}</b> {t("dash.gap_detail")}</div>}
                  {fresh.intelligence.stale && <div><b>{t("dash.intel_stale")}</b> {t("dash.age", { age: hours(fresh.intelligence.age_hours) })}</div>}
                  {fresh.inventory.stale && <div><b>{t("dash.inv_stale")}</b> {t("dash.age", { age: hours(fresh.inventory.age_hours) })}</div>}
                </div>
                <Link to="/admin/health" className="btn sm" style={{ marginInlineStart: "auto" }}>{t("nav.health")}</Link>
              </div>
            )}
            <div className="kpis">
              <Kpi icon="critical" tone="critical" label={t("dash.kpi.critical")} value={num(c.critical)} to="/exposures?band=critical"
                delta={delta(c.critical, d.previous.critical)} />
              <Kpi icon="kev" tone="high" label={t("dash.kpi.kev")} value={num(c.kev_vulnerabilities)} to="/exposures?kev=true"
                delta={delta(c.kev_vulnerabilities, d.previous.kev_vulnerabilities)} />
              <Kpi icon="epss" tone="blue" label={t("dash.kpi.epss")} value={num(c.high_epss)} to="/exposures?epss_min=0.7"
                delta={delta(c.high_epss, d.previous.high_epss)} />
              <Kpi icon="server" tone="blue" label={t("dash.kpi.servers")} value={num(c.assets.servers)} to="/assets?asset_type=server&exposed=true"
                note={t("dash.of_inventory", { n: num(c.inventory.servers) })} />
              <Kpi icon="workstation" tone="low" label={t("dash.kpi.workstations")} value={num(c.assets.workstations)}
                to="/assets?asset_type=workstation&exposed=true" note={t("dash.of_inventory", { n: num(c.inventory.workstations) })} />
              <Kpi icon="package" tone="purple" label={t("dash.kpi.new")} value={num(d.changes.new_exposures ?? 0)}
                note={d.latest_bundle ? t("dash.new_note", { seq: d.latest_bundle.sequence, resolved: num(d.changes.resolved_exposures ?? 0) }) : "—"} />
            </div>

            <div className="grid cols-3" style={{ marginBottom: 14 }}>
              <Card title={t("dash.trend")} subtitle={t("dash.trend_sub")} icon="target" actions={
                <Legend items={[{ label: t("sev.critical"), color: "--critical" }, { label: t("sev.high"), color: "--high" },
                  { label: t("sev.medium"), color: "--medium" }, { label: t("sev.low"), color: "--low" }]} />}>
                {d.trend.length > 1 ? (
                  <TrendArea data={d.trend} series={[
                    { key: "exposures_open_critical", label: t("sev.critical"), color: "--critical" },
                    { key: "exposures_open_high", label: t("sev.high"), color: "--high" },
                    { key: "exposures_open_medium", label: t("sev.medium"), color: "--medium" },
                    { key: "exposures_open_low", label: t("sev.low"), color: "--low" }]} />
                ) : <div className="empty">{t("dash.trend_empty")}</div>}
              </Card>
              <Card title={t("dash.top_products")} subtitle={t("dash.top_products_sub")} icon="search">
                {d.top_products.length ? <BarList items={d.top_products.map((p) => ({ label: productLabel(p.vendor, p.product),
                  value: p.affected_assets, to: `/exposures?product_id=${p.id}` }))} /> : <div className="empty">{t("common.empty")}</div>}
              </Card>
              <Card title={t("dash.distribution")} subtitle={t("dash.distribution_sub")} icon="reports">
                <div className="row" style={{ alignItems: "center" }}>
                  <div style={{ flex: "1 1 60%" }}>
                    <Donut center={num(d.distribution.affected_total)} centerLabel={t("dash.affected_assets")} data={[
                      { label: t("common.workstations"), value: d.distribution.workstations, color: "--blue" },
                      { label: t("common.servers"), value: d.distribution.servers, color: "#22B8D6" }]} />
                  </div>
                  <div className="col" style={{ flex: "1 1 40%" }}>
                    {[["--blue", t("common.workstations"), d.distribution.workstations], ["#22B8D6", t("common.servers"), d.distribution.servers]].map(
                      ([color, label, value]) => {
                        const total = d.distribution.workstations + d.distribution.servers || 1;
                        return (
                          <div key={String(label)} className="row" style={{ alignItems: "flex-start" }}>
                            <i className="dot" style={{ background: String(color).startsWith("--") ? `var(${color})` : String(color), marginTop: 5 }} />
                            <div><div className="small">{label}</div>
                              <div className="small muted">{num(Number(value))} ({((100 * Number(value)) / total).toFixed(1)}%)</div></div>
                          </div>
                        );
                      })}
                  </div>
                </div>
              </Card>
            </div>

            <div className="grid cols-main-side">
              <Card title={t("dash.top_vulns")} subtitle={t("dash.top_vulns_sub")} icon="shield" bodyClass=""
                actions={<Link to="/exposures">{t("common.view_all")}</Link>}>
                <DataTable rows={d.top_vulnerabilities} rowKey={(r) => r.cve_id} onRowClick={(r) => nav(`/vulnerabilities/${r.cve_id}`)}
                  empty={t("dash.no_exposures")}
                  columns={[
                    { key: "n", header: "#", render: (r) => d.top_vulnerabilities.indexOf(r) + 1, width: 36 },
                    { key: "cve", header: t("common.cve"), render: (r) => <Link to={`/vulnerabilities/${r.cve_id}`} className="mono nowrap">{r.cve_id}</Link> },
                    { key: "title", header: t("common.title"), render: (r) => <span className="ellipsis" style={{ display: "block", maxWidth: 300 }}
                      title={r.title || r.description}>{r.title || r.description}</span> },
                    { key: "risk", header: t("common.risk"), render: (r) => <ScoreBubble score={r.risk_score} band={r.risk_band} /> },
                    { key: "sev", header: t("common.severity"), render: (r) => <Band value={r.severity} /> },
                    { key: "epss", header: t("common.epss"), num: true, render: (r) => <span className="strong">{epss(r.epss)}</span> },
                    { key: "kev", header: t("common.kev"), render: (r) => r.kev ? <Pill tone="soft-critical" sm>KEV</Pill> : "" },
                    { key: "assets", header: t("dash.affected_assets"), num: true, render: (r) => <b>{num(r.affected_assets)}</b> },
                  ]} />
              </Card>
              <div className="col gap-4">
                <Card title={t("dash.latest_bundle")} icon="download" actions={d.latest_bundle && <Pill tone="ok">{t("common.success")}</Pill>}>
                  {d.latest_bundle ? (
                    <div className="col">
                      <Link to={`/bundles/imports/${d.latest_bundle.import_id}`} className="strong mono" style={{ fontSize: 13 }}>{d.latest_bundle.file_name}</Link>
                      <div className="small muted">{t("dash.imported_at", { at: dateTime(d.latest_bundle.finished_at) })} · {d.latest_bundle.bundle_type} #{d.latest_bundle.sequence}</div>
                      <div className="grid" style={{ gridTemplateColumns: "repeat(3, 1fr)", gap: 8, marginTop: 6 }}>
                        <div><div className="small muted">NVD</div><b>{num(d.latest_bundle.stats.nvd?.total)}</b>
                          <div className="tiny" style={{ color: "var(--low-text)" }}>+{num(d.latest_bundle.stats.nvd?.new)} / ~{num(d.latest_bundle.stats.nvd?.modified)}</div></div>
                        <div><div className="small muted">CISA KEV</div><b>{num(d.latest_bundle.stats.kev?.total)}</b>
                          <div className="tiny" style={{ color: "var(--low-text)" }}>+{num(d.latest_bundle.stats.kev?.added)}</div></div>
                        <div><div className="small muted">FIRST EPSS</div><b>{num(d.latest_bundle.stats.epss?.total)}</b></div>
                      </div>
                      <div className={`callout ${d.freshness.intelligence.completeness === "complete" ? "ok" : "warn"} small`}>
                        <Icon name={d.freshness.intelligence.completeness === "complete" ? "check_circle" : "alert"} />
                        <div>{d.freshness.intelligence.completeness === "complete" ? t("dash.bundle_ok") : t("dash.gap_detail")}
                          <div className="muted">{t("dash.created", { at: date(d.latest_bundle.created_at) })}</div></div>
                      </div>
                    </div>
                  ) : <div className="empty"><b>{t("dash.no_bundle")}</b>{t("dash.no_bundle_hint")}</div>}
                </Card>
                <Card title={t("dash.actions")} icon="lightbulb">
                  {d.actions.length === 0 && <div className="empty">{t("dash.no_actions")}</div>}
                  {d.actions.slice(0, 6).map((a, i) => (
                    <Link key={a.key} to={a.link} className="list-row" style={{ color: "inherit", textDecoration: "none" }}>
                      <span className="num-badge" style={{ background: ACTION_TONE[a.severity] || "var(--blue)" }}>{i + 1}</span>
                      <div className="grow"><div className="strong">{a.title}</div><div className="small muted">{a.detail}</div></div>
                      <Icon name="chevron_right" className="flip-rtl" />
                    </Link>
                  ))}
                </Card>
              </div>
            </div>
          </>
        );
      }}</Q>
    </>
  );
}

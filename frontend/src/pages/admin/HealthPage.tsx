import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Icon } from "../../components/Icon";
import { Card, Empty, PageHead, Pill, Q } from "../../components/ui";
import type { Key } from "../../i18n";
import { api } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { ago, dateTime, hours, num } from "../../lib/format";
import { useT } from "../../lib/i18n";
import "./admin.css";

interface Dep {
  key: string; name: string; group: string; status: "ok" | "degraded" | "down" | "disabled"; detail: string; latency_ms?: number; checked_at?: string;
  cached?: boolean; workers?: { worker_id: string; hostname: string; age_seconds: number; state?: "alive" | "stopped"; current_job_id: number | null; scheduler: boolean }[];
  directories?: { name: string; path: string; writable: boolean; free_gb?: number; status: string; detail?: string }[];
  provider?: string; base_url?: string; model?: string | null; version?: string; path?: string; keys?: number;
  queued?: number; running?: number; failed_24h?: number; head_sequence?: number;
}
interface Fresh {
  intelligence: { age_hours: number | null; threshold_hours: number; stale: boolean; completeness: string; latest_sequence: number | null;
    latest_bundle_type: string | null; bundle_created_at: string | null; imported_at: string | null; bundles_imported: number; latest_bundle_id: number | null };
  inventory: { last_success_at: string | null; inventory_as_of: string | null; status: string; age_hours: number | null; threshold_hours: number;
    stale: boolean; last_error: string | null; consecutive_failures: number };
}
const GROUPS: [string, Key][] = [["Core", "hlth.g.core"], ["Integration", "hlth.g.integration"], ["Bundles", "hlth.g.bundles"],
  ["AI (optional)", "hlth.g.ai"], ["Delivery", "hlth.g.delivery"]];

export default function HealthPage() {
  const t = useT();
  const { can } = useAuth();
  const deps = useQuery({ queryKey: ["hlth-deps"], queryFn: () => api.get<{ overall: string; items: Dep[] }>("/health/dependencies"),
    refetchInterval: 30_000, enabled: can("admin.view") });
  const fresh = useQuery({ queryKey: ["freshness"], queryFn: () => api.get<Fresh>("/freshness"), refetchInterval: 30_000 });
  const refresh = () => { deps.refetch(); fresh.refetch(); };
  return (
    <>
      <PageHead title={t("hlth.title")} subtitle={t("hlth.subtitle")} meta={<>
        <div><div>{t("hlth.updated", { at: deps.dataUpdatedAt ? dateTime(new Date(deps.dataUpdatedAt).toISOString()) : "—" })}</div><div>{t("hlth.auto")}</div></div>
        <button className="btn" onClick={refresh} disabled={deps.isFetching || fresh.isFetching}><Icon name="refresh" />{t("hlth.refresh")}</button></>} />
      {deps.data && <Banner overall={deps.data.overall} items={deps.data.items} />}
      <Q q={fresh} rows={3}>{(f) => <Clocks f={f} />}</Q>
      {!can("admin.view") ? <Empty title={t("app.forbidden")} /> : (
        <Q q={deps} rows={10}>{(d) => (
          <div className="hl-groups">
            {GROUPS.map(([g, label]) => {
              const items = d.items.filter((i) => i.group === g);
              if (!items.length) return null;
              const worst = items.some((i) => i.status === "down") ? "down" : items.some((i) => i.status === "degraded") ? "degraded"
                : items.every((i) => i.status === "disabled") ? "disabled" : "ok";
              return (
                <Card key={g} title={t(label)} icon={GROUP_ICON[g]} actions={<span className={`hl-light ${worst}`} style={{ width: 14, height: 14 }} title={t(`hlth.s.${worst}` as Key)} />}>
                  {items.map((i) => <DepRow key={i.key} d={i} />)}
                </Card>
              );
            })}
          </div>
        )}</Q>
      )}
      <div className="tiny muted mt-3">{t("hlth.legend")}</div>
    </>
  );
}

const GROUP_ICON: Record<string, string> = { Core: "database", Integration: "api", Bundles: "bundle_imports", "AI (optional)": "lightbulb", Delivery: "bell" };

function Banner({ overall, items }: { overall: string; items: Dep[] }) {
  const t = useT();
  const bad = items.filter((i) => i.status === "down" || i.status === "degraded");
  return (
    <div className={`hl-banner ${overall}`}>
      <span className={`hl-light lg ${overall}`} />
      <div className="grow">
        <h2>{t(`hlth.overall.${overall}` as Key)}</h2>
        <div className="small">{bad.length ? bad.map((i) => `${depName(t, i)}: ${t(`hlth.s.${i.status}` as Key)}`).join(" · ") : t("hlth.all_ok")}</div>
      </div>
      <div className="row" style={{ gap: 14 }}>
        {(["ok", "degraded", "down", "disabled"] as const).map((s) => (
          <div key={s} className="center"><div style={{ fontSize: 22, fontWeight: 750 }}>{items.filter((i) => i.status === s).length}</div>
            <div className="tiny row" style={{ gap: 4, justifyContent: "center" }}><i className={`dot ${s}`} />{t(`hlth.s.${s}` as Key)}</div></div>
        ))}
      </div>
    </div>
  );
}

function depName(t: ReturnType<typeof useT>, d: Dep) {
  const k = `hlth.dep.${d.key}` as Key;
  const v = t(k);
  if (v !== k) return v;
  return d.key.startsWith("ai.") ? t("hlth.dep.ai", { name: d.key.slice(3) }) : d.name;
}

function Clocks({ f }: { f: Fresh }) {
  const t = useT();
  const i = f.intelligence;
  const v = f.inventory;
  const intelState = i.stale ? "down" : i.completeness !== "complete" ? "degraded" : "ok";
  const invState = v.stale ? "down" : v.consecutive_failures ? "degraded" : "ok";
  return (
    <div className="hl-clocks">
      <div className="card hl-clock">
        <span className={`hl-light lg ${intelState}`} />
        <div className="grow">
          <div className="small strong">{t("hlth.intel")}</div>
          <div className="big">{i.age_hours === null ? t("app.never") : hours(i.age_hours)}</div>
          <div className="small muted">{t("hlth.threshold", { n: i.threshold_hours })} · {t("hlth.created_at", { at: dateTime(i.bundle_created_at) })}</div>
        </div>
        <div className="col" style={{ alignItems: "flex-end" }}>
          <Pill tone={i.completeness === "complete" ? "ok" : "warn"}>{t(`hlth.comp.${i.completeness}` as Key) === `hlth.comp.${i.completeness}` ? i.completeness : t(`hlth.comp.${i.completeness}` as Key)}</Pill>
          {i.stale && <Pill tone="bad" sm>{t("app.stale")}</Pill>}
          <span className="tiny muted">{i.latest_bundle_id ? <Link to={`/bundles/imports/${i.latest_bundle_id}`}>{t("hlth.bundle_seq", { n: i.latest_sequence ?? "—", type: i.latest_bundle_type || "" })}</Link>
            : t("hlth.no_bundle")} · {t("hlth.imported_n", { n: num(i.bundles_imported) })}</span>
        </div>
      </div>
      <div className="card hl-clock">
        <span className={`hl-light lg ${invState}`} />
        <div className="grow">
          <div className="small strong">{t("hlth.inv")}</div>
          <div className="big">{v.age_hours === null ? t("app.never") : hours(v.age_hours)}</div>
          <div className="small muted">{t("hlth.threshold", { n: v.threshold_hours })} · {t("hlth.as_of", { at: dateTime(v.inventory_as_of) })}</div>
          {v.last_error && <div className="tiny" style={{ color: "var(--critical-text)" }}>{v.last_error}</div>}
        </div>
        <div className="col" style={{ alignItems: "flex-end" }}>
          <Pill tone={v.status === "ok" || v.status === "succeeded" ? "ok" : v.status === "never" ? "grey" : "warn"}>{v.status}</Pill>
          {v.stale && <Pill tone="bad" sm>{t("app.stale")}</Pill>}
          {v.consecutive_failures > 0 && <span className="tiny" style={{ color: "var(--critical-text)" }}>{t("hlth.failures", { n: v.consecutive_failures })}</span>}
        </div>
      </div>
    </div>
  );
}

function DepRow({ d }: { d: Dep }) {
  const t = useT();
  return (
    <div className="hl-dep">
      <span className={`hl-light ${d.status}`} title={t(`hlth.s.${d.status}` as Key)} />
      <div style={{ minWidth: 0 }}>
        <div className="row" style={{ gap: 8 }}><b>{depName(t, d)}</b><span className={`pill sm ${d.status === "ok" ? "ok" : d.status === "degraded" ? "warn" : d.status === "down" ? "bad" : "grey"}`}>{t(`hlth.s.${d.status}` as Key)}</span></div>
        <div className="small" style={{ overflowWrap: "anywhere" }}>{d.detail}</div>
        <Extra d={d} />
      </div>
      <div className="hl-meta">
        {d.latency_ms !== undefined && <div><b>{num(d.latency_ms, d.latency_ms < 10 ? 1 : 0)} ms</b></div>}
        {d.checked_at && <div title={dateTime(d.checked_at)}>{ago(d.checked_at)}</div>}
        {d.cached && <div>{t("hlth.cached")}</div>}
      </div>
    </div>
  );
}

function Extra({ d }: { d: Dep }) {
  const t = useT();
  const rows: [string, string | number][] = [];
  if (d.provider) rows.push([t("hlth.x.provider"), d.provider]);
  if (d.model) rows.push([t("hlth.x.model"), d.model]);
  if (d.base_url) rows.push([t("hlth.x.base_url"), d.base_url]);
  if (d.path) rows.push([t("hlth.x.path"), d.path]);
  if (d.keys !== undefined) rows.push([t("hlth.x.keys"), d.keys]);
  if (d.head_sequence !== undefined && d.head_sequence !== null) rows.push([t("hlth.x.head"), d.head_sequence]);
  if (d.queued !== undefined) rows.push([t("hlth.x.queue"), t("hlth.x.queue_v", { q: d.queued, r: d.running ?? 0, f: d.failed_24h ?? 0 })]);
  return (
    <>
      {rows.length > 0 && <div className="hl-extra">{rows.map(([k, v]) => <div key={k}><span className="muted">{k}:</span> <span className="mono">{v}</span></div>)}</div>}
      {d.workers && d.workers.length > 0 && <div className="hl-extra"><table><thead><tr><th>{t("hlth.x.worker")}</th><th>{t("hlth.x.host")}</th>
        <th>{t("hlth.x.heartbeat")}</th><th>{t("hlth.x.job")}</th><th>{t("hlth.x.scheduler")}</th></tr></thead>
        <tbody>{d.workers.map((w) => <tr key={w.worker_id}><td className="mono">{w.worker_id}</td><td>{w.hostname}</td>
          <td>{t("hlth.x.sec_ago", { n: w.age_seconds })}{w.state === "stopped" && <> <Pill tone="grey" sm>{t("hlth.x.stopped")}</Pill></>}</td><td>{w.current_job_id ?? "—"}</td><td>{w.scheduler ? t("common.yes") : t("common.no")}</td></tr>)}</tbody></table></div>}
      {d.directories && <div className="hl-extra"><table><thead><tr><th>{t("hlth.x.dir")}</th><th>{t("hlth.x.path")}</th><th>{t("hlth.x.writable")}</th>
        <th>{t("hlth.x.free")}</th></tr></thead>
        <tbody>{d.directories.map((x) => <tr key={x.name}><td><span className={`dot ${x.status}`} /> {x.name}</td><td className="mono" style={{ overflowWrap: "anywhere" }}>{x.path}</td>
          <td>{x.writable ? t("common.yes") : t("common.no")}</td><td>{x.free_gb !== undefined ? `${num(x.free_gb, 1)} GB` : x.detail || "—"}</td></tr>)}</tbody></table></div>}
    </>
  );
}

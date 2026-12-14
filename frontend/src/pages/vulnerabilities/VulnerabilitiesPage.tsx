import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router-dom";
import { Band, DataTable, PageHead, Pager, Pill, errorText } from "../../components/ui";
import type { Key } from "../../i18n";
import { api, type Paged } from "../../lib/api";
import { date, epss, num } from "../../lib/format";
import { useT } from "../../lib/i18n";
import { LazyInput, useLabel, useQueryState } from "../exposures/parts";

interface VulnRow { cve_id: string; title: string | null; description: string; severity: string | null; cvss: number | null;
  cvss_version: string | null; epss: number | null; kev: boolean; published: string | null; last_modified: string | null;
  vuln_status: string | null; applicability: string; exposed: boolean }

export default function VulnerabilitiesPage() {
  const t = useT();
  const L = useLabel();
  const nav = useNavigate();
  const { get, set, params } = useQueryState();
  const page = Number(get("page")) || 1;
  const pageSize = Number(get("page_size")) || 25;
  const sort = get("sort") || "-modified";
  const p = { ...params(), sort, page, page_size: pageSize };
  const q = useQuery({ queryKey: ["vulnerabilities", p], placeholderData: (x) => x, queryFn: () => api.get<Paged<VulnRow>>("/vulnerabilities", p) });
  const sel = (k: string, opts: [string, string][], all = t("common.all")) => (
    <select className="select" value={get(k)} onChange={(e) => set({ [k]: e.target.value })} aria-label={k}>
      <option value="">{all}</option>{opts.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
    </select>
  );
  const yn: [string, string][] = [["true", t("common.yes")], ["false", t("common.no")]];
  return (
    <>
      <PageHead title={t("vuln.title")} subtitle={t("vuln.subtitle")} />
      <section className="card xp-table">
        <div className="xp-toolbar">
          <h2>{t("vuln.kb")} <span className="muted">({num(q.data?.total)})</span></h2>
          <LazyInput icon value={get("q")} placeholder={t("vuln.search")} onChange={(v) => set({ q: v })} />
          <div className="end">
            <label className="row small"><span className="muted">{t("common.severity")}</span>
              {sel("severity", ["critical", "high", "medium", "low"].map((s) => [s, t(`sev.${s}` as Key)]))}</label>
            <label className="row small"><span className="muted">{t("common.kev")}</span>{sel("kev", yn)}</label>
            <label className="row small"><span className="muted">{t("vuln.epss_min")}</span>
              <LazyInput type="number" step="0.05" min="0" max="1" value={get("epss_min")} onChange={(v) => set({ epss_min: v })} className="input xp-num" /></label>
            <label className="row small"><span className="muted">{t("vuln.exposed")}</span>{sel("exposed", yn)}</label>
            <label className="row small"><span className="muted">{t("vuln.applicability")}</span>
              {sel("applicability", ["analyzed", "partial", "not_analyzed"].map((a) => [a, L("vuln.app", a)]))}</label>
            <label className="check small"><input type="checkbox" checked={get("include_rejected") === "true"}
              onChange={(e) => set({ include_rejected: e.target.checked || null })} />{t("vuln.include_rejected")}</label>
          </div>
        </div>
        <DataTable rows={q.data?.items} loading={q.isLoading} rowKey={(r) => r.cve_id} sort={sort} onSort={(v) => set({ sort: v })}
          onRowClick={(r) => nav(`/vulnerabilities/${r.cve_id}`)} empty={q.isError ? errorText(q.error) : undefined}
          columns={[
            { key: "cve", header: t("common.cve"), sort: "cve", render: (r) => <Link to={`/vulnerabilities/${r.cve_id}`} className="mono nowrap">{r.cve_id}</Link> },
            { key: "title", header: t("common.title"), render: (r) => <span className="xp-clip" style={{ maxWidth: 520 }} title={r.description}>
              {r.title || <span className="muted">{r.description}</span>}</span> },
            { key: "sev", header: t("common.severity"), render: (r) => <Band value={r.severity} sm /> },
            { key: "cvss", header: t("common.cvss"), sort: "cvss", num: true, render: (r) => r.cvss != null ? <span><b>{r.cvss}</b>
              <span className="muted tiny"> v{r.cvss_version}</span></span> : "—" },
            { key: "epss", header: t("common.epss"), sort: "epss", num: true, render: (r) => epss(r.epss) },
            { key: "kev", header: t("common.kev"), sort: "kev", render: (r) => r.kev ? <Pill tone="soft-critical" sm>KEV</Pill> : <span className="muted small">{t("common.no")}</span> },
            { key: "exposed", header: t("vuln.exposed"), render: (r) => r.exposed ? <Pill tone="warn" sm>{t("vuln.exposed_yes")}</Pill>
              : <span className="muted small nowrap" title={t("common.not_safe_note")}>{t("common.no_known_exposure")}</span> },
            { key: "app", header: t("vuln.applicability"), render: (r) => <span className="small">{L("vuln.app", r.applicability)}</span> },
            { key: "status", header: t("common.status"), render: (r) => r.vuln_status === "Rejected" ? <Pill tone="grey" sm>{t("common.rejected")}</Pill>
              : <span className="small muted">{r.vuln_status ?? "—"}</span> },
            { key: "pub", header: t("common.published"), sort: "published", render: (r) => <span className="small nowrap">{date(r.published)}</span> },
            { key: "mod", header: t("common.modified"), sort: "modified", render: (r) => <span className="small nowrap">{date(r.last_modified)}</span> },
          ]} />
        {q.data && q.data.total > 0 && <Pager page={page} pages={q.data.pages} total={q.data.total} pageSize={pageSize}
          onPage={(n) => set({ page: n })} onPageSize={(n) => set({ page_size: n })} />}
      </section>
    </>
  );
}

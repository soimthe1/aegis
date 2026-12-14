import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Icon } from "../../components/Icon";
import {
  Band, Card, Confirm, DataTable, Field, Kev, Kpi, Kv, Modal, PageHead, Pager, Pill, Q, Switch, Tabs,
  errorText, useDebounced, useToast,
} from "../../components/ui";
import { api, type Paged } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { date, dateTime, num } from "../../lib/format";
import { useI18n } from "../../lib/i18n";
import { ConfPill, cpe23, escapeRegex } from "../software/shared";
import "../software/software.css";
import "./mapping.css";

// ------------------------------------------------------------------ types
interface Summary {
  queue: number; low_confidence: number; unmapped: number; auto_today: number; auto_total: number; approved: number;
  rules: { active: number; analyst: number; this_month: number }; applicability_open: number;
}
interface QItem { id: number; name: string; version: string | null; publisher: string | null; platform: string | null;
  status: string; confidence: number | null; assets: number; first_seen: string | null }
interface Candidate { cpe: string; part: string; vendor: string; product: string; confidence: number; rationale: string;
  known_cves: number; product_id: number | null }
interface Ident { product_id: number | null; vendor: string; product: string; version: string | null; update: string | null; cpe: string | null }
interface Preview { criteria_vulnerabilities: number; applicable: { confirmed: number; conditional: number; review: number }; sample: string[] }
interface Decision { action: string; actor: string; notes: string | null; at: string; version: string | null;
  product_id: number | null; previous: Record<string, unknown> | null }
interface Item {
  id: number; swip_software_id: string | null; name: string; version: string | null; publisher: string | null;
  platform: string | null; source_type: string | null; attributes: Record<string, unknown> | null; assets: number;
  servers: number; workstations: number; first_seen: string | null; last_seen: string | null; name_norm: string;
  publisher_norm: string; status: string; confidence: number | null; method: string | null;
  evidence: Record<string, unknown> | null; ignored_until: string | null; current: Ident | null; proposal: Ident | null;
  suggested_product_id: number | null; candidates: Candidate[]; preview: Preview | null;
  similar_approved: { observation_id: number; name: string; version: string | null; publisher: string | null;
    mapped_to: string; cpe: string; status: string; confidence: number | null; assets: number }[];
  similar_in_environment: { id: number; name: string; version: string | null; status: string; confidence: number | null; assets: number }[];
  history: Decision[];
}
interface Form { product_id: number | null; cpe: string; vendor: string; product: string; version: string; update: string }
type Matching = Record<string, number>;
interface ActionResult { action: string; name: string; matching?: Matching; observations_changed?: number }

const QTABS = ["all", "low_confidence", "unmapped", "ignored"] as const;
type QTab = (typeof QTABS)[number];
const VIEWS = ["review", "applicability", "rules"] as const;
type View = (typeof VIEWS)[number];

const shortCpe = (c: string | null | undefined) => (c || "").replace(/^cpe:2\.3:/, "").split(":").slice(0, 3).join(":");

function useInvalidate() {
  const qc = useQueryClient();
  return () => ["mapping-queue", "mapping-summary", "mapping-item", "mapping-rules", "mapping-app", "software", "software-summary", "software-item"]
    .forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
}

// ------------------------------------------------------------------ page
export default function MappingPage() {
  const { t } = useI18n();
  const [sp, setSp] = useSearchParams();
  const view = (VIEWS as readonly string[]).includes(sp.get("view") || "") ? (sp.get("view") as View) : "review";
  const summary = useQuery({ queryKey: ["mapping-summary"], queryFn: () => api.get<Summary>("/mapping/summary") });
  const s = summary.data;
  const setView = (v: View) => setSp((p) => { const n = new URLSearchParams(p); n.set("view", v); return n; }, { replace: true });
  return (
    <div className="x-ltr">
      <PageHead title={t("map.title")} subtitle={t("map.subtitle")} />
      <Q q={summary} rows={2}>{(d) => (
        <div className="kpis">
          <Kpi icon="list" tone="critical" label={t("map.kpi.queue")} value={num(d.queue)} note={t("map.kpi.queue_note")} />
          <Kpi icon="alert" tone="high" label={t("map.kpi.low")} value={num(d.low_confidence)} note={t("map.kpi.low_note")} />
          <Kpi icon="info" tone="purple" label={t("map.kpi.unmapped")} value={num(d.unmapped)} note={t("map.kpi.unmapped_note")} />
          <Kpi icon="check_circle" tone="low" label={t("map.kpi.auto_today")} value={num(d.auto_today)}
            note={t("map.kpi.auto_note", { n: num(d.auto_total), a: num(d.approved) })} />
          <Kpi icon="settings" tone="blue" label={t("map.kpi.rules")} value={num(d.rules.active)}
            note={t("map.kpi.rules_note", { n: num(d.rules.analyst), m: num(d.rules.this_month) })} />
          <Kpi icon="vulnerabilities" tone="grey" label={t("map.kpi.applicability")} value={num(d.applicability_open)}
            note={t("map.kpi.applicability_note")} />
        </div>
      )}</Q>
      <div className="map-views">
        <Tabs value={view} onChange={setView} tabs={[
          { key: "review", label: t("map.view.review"), count: s?.queue, icon: "mapping_review" },
          { key: "applicability", label: t("map.view.applicability"), count: s?.applicability_open, icon: "vulnerabilities" },
          { key: "rules", label: t("map.view.rules"), count: s?.rules.active, icon: "settings" },
        ]} />
      </div>
      {view === "review" && <ReviewView />}
      {view === "applicability" && <ApplicabilityView />}
      {view === "rules" && <RulesView />}
    </div>
  );
}

// ------------------------------------------------------------------ review (three columns)
function ReviewView() {
  const { t } = useI18n();
  const [sp, setSp] = useSearchParams();
  const [tab, setTab] = useState<QTab>("all");
  const [qText, setQText] = useState("");
  const q = useDebounced(qText);
  const [sort, setSort] = useState("confidence");
  const [page, setPage] = useState(1);
  const [result, setResult] = useState<ActionResult | null>(null);
  const params = { tab, q, sort, page, page_size: 12 };
  const queue = useQuery({ queryKey: ["mapping-queue", params], placeholderData: keepPreviousData,
    queryFn: () => api.get<Paged<QItem>>("/mapping/queue", params) });
  const items = queue.data?.items || [];
  const selected = sp.get("item") ? Number(sp.get("item")) : items[0]?.id ?? null;
  const select = (id: number | null) => setSp((p) => { const n = new URLSearchParams(p); if (id) n.set("item", String(id)); else n.delete("item"); return n; }, { replace: true });
  const idx = items.findIndex((x) => x.id === selected);
  const next = () => (items[idx + 1] ?? items[idx - 1] ?? null)?.id ?? null;

  return (
    <div className="map-cols">
      <Card className="map-queue" bodyClass="" icon="list" title={<>{t("map.queue")} <span className="muted">({num(queue.data?.total)})</span></>}>
        <div className="map-queue-tools">
          <div className="sw-search" style={{ maxWidth: "none" }}><Icon name="search" />
            <input className="input" placeholder={t("map.search")} value={qText} onChange={(e) => { setQText(e.target.value); setPage(1); }} /></div>
        </div>
        <Tabs value={tab} onChange={(k) => { setTab(k); setPage(1); }} tabs={QTABS.map((k) => ({ key: k, label: t(`map.qtab.${k}`) }))} />
        <div className="row map-sort"><span className="small muted">{t("map.sort_by")}</span>
          <select className="select" value={sort} onChange={(e) => { setSort(e.target.value); setPage(1); }}>
            <option value="confidence">{t("map.sort.confidence")}</option>
            <option value="-confidence">{t("map.sort.-confidence")}</option>
            <option value="assets">{t("map.sort.assets")}</option>
            <option value="name">{t("map.sort.name")}</option>
          </select>
        </div>
        {queue.isLoading && <div className="skeleton" style={{ height: 200, margin: 12 }} />}
        {queue.isError && <div className="error-box">{errorText(queue.error)}</div>}
        <div className="map-qlist" role="listbox">
          {items.map((x) => (
            <button key={x.id} role="option" aria-selected={x.id === selected} className={`map-qrow ${x.id === selected ? "on" : ""}`} onClick={() => select(x.id)}>
              <div className="grow" style={{ minWidth: 0 }}>
                <b className="ellipsis" title={x.name}>{x.name}</b>
                <div className="mono small">{x.version || "—"}</div>
                <div className="small muted ellipsis">{x.publisher || t("common.not_provided")}</div>
              </div>
              <div className="map-qmeta">
                <ConfPill status={x.status} confidence={x.confidence} />
                <span className="tiny muted">{t("map.n_assets", { n: num(x.assets) })}</span>
              </div>
            </button>
          ))}
          {queue.data && items.length === 0 && <div className="empty"><b>{t("map.queue_empty")}</b>{t("map.queue_empty_hint")}</div>}
        </div>
        {queue.data && queue.data.pages > 1 && (
          <div className="map-pager">
            <button className="btn sm" disabled={page <= 1} onClick={() => setPage(page - 1)} aria-label="previous"><Icon name="chevron_left" className="flip-rtl" /></button>
            <span className="small muted">{t("map.page_of", { p: page, n: queue.data.pages })}</span>
            <button className="btn sm" disabled={page >= queue.data.pages} onClick={() => setPage(page + 1)} aria-label="next"><Icon name="chevron_right" className="flip-rtl" /></button>
          </div>
        )}
      </Card>
      {selected ? <ItemReview key={selected} id={selected} pos={idx >= 0 ? (page - 1) * 12 + idx + 1 : null} total={queue.data?.total}
        prev={idx > 0 ? () => select(items[idx - 1].id) : undefined} nextFn={idx >= 0 && idx < items.length - 1 ? () => select(items[idx + 1].id) : undefined}
        onDone={() => select(next())} result={result} setResult={setResult} /> : (
        <Card className="map-span2"><div className="empty"><b>{t("map.nothing_selected")}</b>{t("map.nothing_selected_hint")}</div></Card>
      )}
    </div>
  );
}

function ItemReview({ id, pos, total, prev, nextFn, onDone, result, setResult }: { id: number; pos: number | null; total?: number;
  prev?: () => void; nextFn?: () => void; onDone: () => void; result: ActionResult | null; setResult: (r: ActionResult | null) => void }) {
  const q = useQuery({ queryKey: ["mapping-item", id], queryFn: () => api.get<Item>(`/mapping/items/${id}`) });
  if (!q.data) return <><Card><Q q={q} rows={10}>{() => null}</Q></Card><Card><Q q={q} rows={10}>{() => null}</Q></Card></>;
  return <ItemBody d={q.data} pos={pos} total={total} prev={prev} nextFn={nextFn} onDone={onDone} result={result} setResult={setResult} />;
}

function formFrom(p: Ident | null): Form {
  // A proposal without an existing product carries raw CPE tokens as names; leave them empty so the server derives them.
  const known = !!p?.product_id;
  return { product_id: p?.product_id ?? null, cpe: p?.cpe ?? "", vendor: known ? p!.vendor : "", product: known ? p!.product : "",
    version: p?.version ?? "", update: p?.update ?? "" };
}

function ItemBody({ d, pos, total, prev, nextFn, onDone, result, setResult }: { d: Item; pos: number | null; total?: number;
  prev?: () => void; nextFn?: () => void; onDone: () => void; result: ActionResult | null; setResult: (r: ActionResult | null) => void }) {
  const { t } = useI18n();
  const { can } = useAuth();
  const toast = useToast();
  const invalidate = useInvalidate();
  const canEdit = can("mapping.review");
  const base = useMemo(() => formFrom(d.proposal), [d.proposal]);
  const [form, setForm] = useState<Form>(base);
  const [editing, setEditing] = useState(!d.proposal);
  const [panel, setPanel] = useState<"decision" | "history" | "notes">("decision");
  const [modal, setModal] = useState<null | "reject" | "ignore" | "rule" | "reopen">(null);
  const [noteText, setNoteText] = useState("");
  const [showAll, setShowAll] = useState(false);
  const modified = (["product_id", "cpe", "version", "update"] as const).some((k) => form[k] !== base[k])
    || (!form.product_id && (form.vendor !== base.vendor || form.product !== base.product));
  const chosen = d.candidates.find((c) => shortCpe(c.cpe) === shortCpe(form.cpe));

  const samePreview = d.preview && !modified;
  const pv = useQuery({ queryKey: ["mapping-preview", form.cpe, form.version, form.update, d.platform],
    enabled: !samePreview && !!form.cpe && !!form.version && shortCpe(form.cpe).split(":").length === 3,
    queryFn: () => api.post<Preview>("/mapping/preview", { cpe: shortCpe(form.cpe), version: form.version, update: form.update, platform: d.platform }) });
  const preview = samePreview ? d.preview : pv.data;

  const act = useMutation({
    mutationFn: async ({ kind, body }: { kind: string; body: unknown }) =>
      api.post<{ matching?: Matching }>(`/mapping/items/${d.id}/${kind}`, body),
    onSuccess: (r, v) => {
      setModal(null);
      invalidate();
      if (v.kind === "notes") { setNoteText(""); toast(t("map.note_saved")); return; }
      const res = { action: v.kind, name: `${d.name} ${d.version || ""}`.trim(), matching: r.matching };
      toast(<ResultLine r={res} />);
      setResult(res);
      onDone();
    },
    onError: (e) => toast(errorText(e), "error"),
  });
  const approveBody = (notes?: string) => ({
    product_id: form.product_id ?? undefined, cpe: form.product_id ? undefined : shortCpe(form.cpe) || undefined,
    vendor: form.product_id ? undefined : form.vendor || undefined, product: form.product_id ? undefined : form.product || undefined,
    version: form.version || undefined, update: form.update, notes,
  });
  // Existing products: show their display names (candidates and proposals only carry CPE tokens).
  useEffect(() => {
    const pid = form.product_id;
    const token = shortCpe(form.cpe).split(":")[2];
    if (!pid || !token) return;
    api.get<ProductHit[]>("/products", { q: token, limit: 50 }).then((rows) => {
      const p = rows.find((x) => x.id === pid);
      if (p) setForm((f) => (f.product_id === pid ? { ...f, vendor: p.vendor, product: p.product } : f));
    }).catch(() => undefined);
  }, [form.product_id, form.cpe]);
  const pick = (c: Candidate) => {
    setEditing(true);
    setForm((f) => ({ ...f, product_id: c.product_id, cpe: `${c.part}:${c.vendor}:${c.product}`, vendor: "", product: "" }));
  };
  const rationale = chosen?.rationale ?? (d.evidence?.rule ? t("map.rationale_rule", { name: String((d.evidence.rule as { name?: string }).name) })
    : d.evidence?.alias ? t("map.rationale_alias") : d.method === "analyst" ? t("map.rationale_analyst") : null);
  const notes = d.history.filter((h) => h.action === "note");
  const resolved = ["approved", "rejected", "ignored", "auto"].includes(d.status);

  return (
    <>
      {/* ---------------- identity review */}
      <Card className="map-ident" icon="software_catalog" title={t("map.identity")} actions={
        <div className="row small">
          <button className="btn ghost sm icon-only" disabled={!prev} onClick={prev} aria-label="previous"><Icon name="chevron_left" className="flip-rtl" /></button>
          <span className="muted nowrap">{pos ? t("map.pos", { p: pos, n: num(total) }) : "—"}</span>
          <button className="btn ghost sm icon-only" disabled={!nextFn} onClick={nextFn} aria-label="next"><Icon name="chevron_right" className="flip-rtl" /></button>
        </div>}>
        <div className="map-ident-head">
          <div className="grow"><h2>{d.name}</h2><span className="mono muted">{d.version || t("map.no_version")}</span></div>
          <ConfPill status={d.status} confidence={d.confidence} sm={false} />
        </div>
        {result && <div className="callout ok small mt-2"><Icon name="check_circle" /><div className="grow"><ResultLine r={result} /></div>
          <button className="btn ghost sm icon-only" onClick={() => setResult(null)} aria-label={t("common.close")}><Icon name="close" size={14} /></button></div>}
        <div className="section-title mt-3"><Icon name="database" size={16} />{t("map.observed")}</div>
        <Kv items={[
          [t("map.display_name"), d.name],
          [t("common.version"), <span className="mono">{d.version || t("map.no_version")}</span>],
          [t("common.publisher"), d.publisher || t("common.not_provided")],
          [t("common.platform"), d.platform || "—"],
          [t("sw.source_type"), d.source_type || "—"],
          [t("sw.name_norm"), <span className="mono">{d.name_norm || "—"}</span>],
          [t("sw.publisher_norm"), <span className="mono">{d.publisher_norm || "—"}</span>],
          ...Object.entries(d.attributes || {}).map(([k, v]) => [k, <span className="hash">{typeof v === "string" ? v : JSON.stringify(v)}</span>] as [ReactNode, ReactNode]),
          [t("sw.swip_id"), d.swip_software_id ? <span className="hash">{d.swip_software_id}</span> : "—"],
          [t("map.observed_on"), <span>{t("map.n_assets", { n: num(d.assets) })} <span className="muted">({num(d.servers)} {t("common.servers")} · {num(d.workstations)} {t("common.workstations")})</span>{" "}
            <Link to={`/software/${d.id}`}>{t("map.view_assets")}</Link></span>],
          [t("common.first_seen"), `${date(d.first_seen)} · ${t("common.last_seen")} ${date(d.last_seen)}`],
        ]} />

        <div className="section-title mt-4"><Icon name="target" size={16} />{t("map.suggested", { n: d.candidates.length })}</div>
        {d.candidates.length === 0 && <div className="callout info small"><Icon name="info" />{t("map.no_candidates")}</div>}
        <div className="col" style={{ gap: 6 }}>
          {(showAll ? d.candidates : d.candidates.slice(0, 3)).map((c, i) => {
            const on = shortCpe(c.cpe) === shortCpe(form.cpe);
            return (
              <label key={c.cpe} className={`map-cand ${on ? "on" : ""}`}>
                <input type="radio" name="cand" checked={on} disabled={!canEdit} onChange={() => pick(c)} />
                <div className="grow" style={{ minWidth: 0 }}>
                  <div className="row wrap" style={{ gap: 6 }}><b>{c.product}</b><span className="muted small">{c.vendor}</span>
                    {i === 0 && <Pill tone="ok" sm>{t("map.best")}</Pill>}
                    {c.product_id ? <Pill tone="info" sm>{t("map.existing_product")}</Pill> : <Pill tone="grey" sm>{t("map.new_product")}</Pill>}</div>
                  <div className="hash small muted ellipsis" title={c.cpe}>{c.cpe}</div>
                  <div className="small">{c.rationale}</div>
                  <div className="tiny muted">{t("map.known_cves", { n: num(c.known_cves) })}</div>
                </div>
                <Pill tone={c.confidence >= 0.8 ? "ok" : c.confidence >= 0.6 ? "warn" : "bad"} sm>{c.confidence.toFixed(2)}</Pill>
              </label>
            );
          })}
          {d.candidates.length > 3 && <button className="btn ghost sm" onClick={() => setShowAll(!showAll)}>
            {showAll ? t("map.show_less") : t("map.show_more", { n: d.candidates.length - 3 })}</button>}
        </div>

        <div className="section-title mt-4"><Icon name="vulnerabilities" size={16} />{t("map.preview")}</div>
        {!form.cpe || !form.version ? <div className="muted small">{t("map.preview_need")}</div> : pv.isFetching && !samePreview ? <div className="skeleton" style={{ height: 60 }} /> :
          pv.isError && !samePreview ? <div className="error-box" style={{ margin: 0 }}>{errorText(pv.error)}</div> : preview ? (
          <div className="col">
            <div className="small muted">{t("map.preview_for", { cpe: cpe23(shortCpe(form.cpe), form.version, form.update || "*") || "" })}</div>
            <div className="map-pv">
              <div><span>{t("common.match_confirmed")}</span><b className="ok">{num(preview.applicable.confirmed)}</b></div>
              <div><span>{t("common.match_conditional")}</span><b className="warn">{num(preview.applicable.conditional)}</b></div>
              <div><span>{t("map.needs_review")}</span><b>{num(preview.applicable.review)}</b></div>
              <div><span>{t("map.criteria")}</span><b className="muted">{num(preview.criteria_vulnerabilities)}</b></div>
            </div>
            {preview.applicable.conditional > 0 && <div className="callout warn small"><Icon name="alert" />{t("map.conditional_note")}</div>}
            {preview.sample.length > 0 && <div className="chips">{preview.sample.map((c) => <Link key={c} className="tag mono" to={`/vulnerabilities/${c}`}>{c}</Link>)}</div>}
          </div>) : null}

        <div className="section-title mt-4"><Icon name="users" size={16} />{t("map.similar_env", { n: d.similar_in_environment.length })}</div>
        {d.similar_in_environment.length === 0 ? <div className="muted small">—</div> : (
          <DataTable rows={d.similar_in_environment} rowKey={(r) => r.id} columns={[
            { key: "n", header: t("common.name"), render: (r) => <Link to={`/mapping?item=${r.id}`}>{r.name}</Link> },
            { key: "v", header: t("common.version"), render: (r) => <span className="mono">{r.version || "—"}</span> },
            { key: "s", header: t("sw.col.mapping"), render: (r) => <ConfPill status={r.status} confidence={r.confidence} /> },
            { key: "a", header: t("common.assets"), num: true, render: (r) => num(r.assets) },
          ]} />)}
      </Card>

      {/* ---------------- decision panel */}
      <Card className="map-decision" bodyClass="">
        <Tabs value={panel} onChange={setPanel} tabs={[
          { key: "decision", label: t("map.tab.decision") },
          { key: "history", label: t("map.tab.history"), count: d.history.length || null },
          { key: "notes", label: t("map.tab.notes"), count: notes.length || null },
        ]} />
        <div className="card-body" style={{ paddingTop: 14 }}>
          {panel === "decision" && (
            <div className="col gap-4">
              <div className="section-title" style={{ margin: 0 }}><Icon name="edit" size={16} />{d.current ? t("map.current_mapping") : t("map.proposed")}
                {!editing && d.proposal && canEdit && <span className="muted tiny" style={{ marginInlineStart: "auto" }}>{t("map.readonly_hint")}</span>}</div>
              <IdentityFields form={form} setForm={setForm} disabled={!editing || !canEdit} />
              <div className="row between"><span className="small muted">{t("common.confidence")}</span>
                {chosen ? <Pill tone={chosen.confidence >= 0.8 ? "ok" : chosen.confidence >= 0.6 ? "warn" : "bad"}>{chosen.confidence.toFixed(2)}</Pill>
                  : <ConfPill status={d.status} confidence={d.confidence} sm={false} />}</div>
              <div><div className="field-label">{t("map.rationale")}</div>
                <div className="map-rationale">{rationale || <span className="muted">{t("map.no_rationale")}</span>}</div>
                {d.evidence?.problem ? <div className="callout warn small mt-2"><Icon name="alert" />{String(d.evidence.problem)}</div> : null}</div>

              {d.similar_approved.length > 0 && (
                <div><div className="section-title"><Icon name="check_circle" size={16} />{t("map.similar_approved")}</div>
                  <DataTable rows={d.similar_approved.slice(0, 5)} rowKey={(r) => r.observation_id} columns={[
                    { key: "v", header: t("map.observed_version"), render: (r) => <span className="mono small">{r.version || "—"}</span> },
                    { key: "m", header: t("map.mapped_to"), render: (r) => <span className="small" title={r.cpe}>{r.mapped_to}</span> },
                    { key: "c", header: t("common.confidence"), render: (r) => <ConfPill status={r.status} confidence={r.confidence} /> },
                  ]} /></div>)}

              {canEdit ? (
                <div>
                  <div className="section-title"><Icon name="lightning" size={16} />{t("common.actions")}</div>
                  <div className="map-tiles">
                    <button className="action-tile approve" disabled={act.isPending || !form.cpe}
                      onClick={() => act.mutate({ kind: "approve", body: approveBody() })}>
                      <Icon name="check" /><span><b>{modified ? t("map.act.approve_mod") : t("map.act.approve")}</b><span>{t("map.act.approve_sub")}</span></span></button>
                    <button className="action-tile modify" disabled={act.isPending || !d.proposal} onClick={() => setEditing(!editing)}>
                      <Icon name="edit" /><span><b>{editing && d.proposal ? t("map.act.modify_done") : t("map.act.modify")}</b><span>{t("map.act.modify_sub")}</span></span></button>
                    <button className="action-tile reject" disabled={act.isPending || d.status === "rejected"} onClick={() => setModal("reject")}>
                      <Icon name="x_circle" /><span><b>{t("map.act.reject")}</b><span>{t("map.act.reject_sub")}</span></span></button>
                    <button className="action-tile" disabled={act.isPending} onClick={() => setModal("rule")}>
                      <Icon name="settings" /><span><b>{t("map.act.rule")}</b><span>{t("map.act.rule_sub")}</span></span></button>
                    <button className="action-tile" disabled={act.isPending || d.status === "ignored"} onClick={() => setModal("ignore")}>
                      <Icon name="eye" /><span><b>{t("map.act.ignore")}</b><span>{t("map.act.ignore_sub")}</span></span></button>
                    {resolved ? (
                      <button className="action-tile" disabled={act.isPending} onClick={() => setModal("reopen")}>
                        <Icon name="refresh" /><span><b>{t("map.act.reopen")}</b><span>{t("map.act.reopen_sub")}</span></span></button>
                    ) : (
                      <button className="action-tile ghost-tile" onClick={() => setPanel("notes")}>
                        <Icon name="edit" /><span><b>{t("map.act.note")}</b><span>{t("map.act.note_sub")}</span></span></button>
                    )}
                  </div>
                </div>
              ) : <div className="callout info small"><Icon name="lock" />{t("map.read_only")}</div>}
            </div>
          )}
          {panel === "history" && <HistoryTab d={d} />}
          {panel === "notes" && (
            <div className="col">
              {notes.length === 0 && <div className="muted small">{t("map.no_notes")}</div>}
              {notes.map((n, i) => <div key={i} className="map-note"><div className="row between small"><b>{n.actor}</b><span className="muted">{dateTime(n.at)}</span></div>{n.notes}</div>)}
              {canEdit && <>
                <Field label={t("map.add_note")}><textarea className="textarea" value={noteText} onChange={(e) => setNoteText(e.target.value)} /></Field>
                <button className="btn primary" disabled={!noteText.trim() || act.isPending}
                  onClick={() => act.mutate({ kind: "notes", body: { notes: noteText.trim() } })}>{t("map.add_note")}</button>
              </>}
            </div>
          )}
        </div>
      </Card>

      {modal === "reject" && <Confirm danger title={t("map.reject_title", { name: d.name })} message={t("map.reject_msg")} requireReason
        confirmLabel={t("map.act.reject")} busy={act.isPending} onClose={() => setModal(null)}
        onConfirm={(notes) => act.mutate({ kind: "reject", body: { notes } })} />}
      {modal === "reopen" && <Confirm title={t("map.reopen_title")} message={t("map.reopen_msg")} requireReason
        confirmLabel={t("map.act.reopen")} busy={act.isPending} onClose={() => setModal(null)}
        onConfirm={(notes) => act.mutate({ kind: "reopen", body: { notes } })} />}
      {modal === "ignore" && <IgnoreModal busy={act.isPending} onClose={() => setModal(null)}
        onSubmit={(days, notes) => act.mutate({ kind: "ignore", body: { days, notes } })} />}
      {modal === "rule" && <RuleEditor onClose={() => setModal(null)} onSaved={(r) => { setResult({ action: "rule", name: d.name, ...r }); onDone(); }}
        initial={{ name: `${form.vendor || d.publisher || ""} ${form.product || d.name}`.trim(), name_pattern: `^${escapeRegex(d.name_norm)}$`,
          publisher_pattern: d.publisher_norm ? `^${escapeRegex(d.publisher_norm)}$` : "", platform: d.platform || "",
          product_id: form.product_id, cpe: form.cpe, vendor: form.vendor, product: form.product }} />}
    </>
  );
}

function ResultLine({ r }: { r: ActionResult }) {
  const { t } = useI18n();
  const m = r.matching || {};
  return <span><b>{t(`map.done.${r.action}` as never, { name: r.name })}</b>
    {r.observations_changed !== undefined && <> · {t("map.obs_changed", { n: r.observations_changed })}</>}
    {Object.keys(m).length > 0 && <> · {t("map.matching_result", { created: num(m.created ?? 0), resolved: num(m.resolved ?? 0),
      changed: num(m.changed ?? 0), reviews: num(m.reviews_opened ?? 0) })}</>}</span>;
}

function HistoryTab({ d }: { d: Item }) {
  const { t } = useI18n();
  const rule = d.evidence?.rule as { id: number; name: string; source: string; pattern: string } | undefined;
  const rh = useQuery({ queryKey: ["mapping-rule-history", rule?.id], enabled: !!rule,
    queryFn: () => api.get<{ at: string; actor: string; action: string }[]>(`/mapping/rules/${rule!.id}/history`) });
  return (
    <div className="col gap-4">
      {rule && (
        <div className="callout info small"><Icon name="settings" />
          <div className="grow"><b>{t("map.matched_rule")}: {rule.name}</b> <Pill tone={rule.source === "analyst" ? "info" : "grey"} sm>{t(`map.source.${rule.source === "analyst" ? "analyst" : "builtin"}`)}</Pill>
            <div className="hash">{rule.pattern}</div>
            {rh.data?.map((e, i) => <div key={i} className="tiny muted">{dateTime(e.at)} · {e.action} · {e.actor}</div>)}</div></div>
      )}
      {d.history.length === 0 ? <div className="muted small">{t("sw.no_history")}</div> : (
        <div className="timeline">{d.history.map((h, i) => (
          <div key={i} className={`ev ${h.action === "reject" ? "critical" : h.action === "ignore" ? "grey" : h.action === "note" ? "purple" : "low"}`}>
            <div className="row between"><b>{t(`sw.action.${h.action}` as never)}</b><span className="muted small">{dateTime(h.at)}</span></div>
            <div className="small muted">{h.actor}{h.version ? ` · ${t("common.version")} ${h.version}` : ""}
              {h.previous?.status ? ` · ${t("map.previous")}: ${t(`sw.status.${String(h.previous.status)}` as never)}` : ""}</div>
            {h.notes && <div className="small">{h.notes}</div>}
          </div>))}
        </div>)}
    </div>
  );
}

// ------------------------------------------------------------------ identity editor (vendor / product / CPE / version)
interface ProductHit { id: number; vendor: string; product: string; cpe: string | null; type: string | null }
interface CpeHit { cpe: string; part: string; vendor: string; product: string; known_cves: number }

function IdentityFields({ form, setForm, disabled, noVersion }: { form: Form; setForm: (f: (x: Form) => Form) => void; disabled?: boolean; noVersion?: boolean }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const term = useDebounced(shortCpe(form.cpe).split(":").filter(Boolean).pop() || "", 300);
  const prods = useQuery({ queryKey: ["products", term], enabled: open && term.length > 1,
    queryFn: () => api.get<ProductHit[]>("/products", { q: term, limit: 6 }) });
  const cpes = useQuery({ queryKey: ["cpe-products", term], enabled: open && term.length > 1,
    queryFn: () => api.get<CpeHit[]>("/cpe-products", { q: term, limit: 8 }) });
  const existing = form.product_id !== null;
  // same default the server applies when no display name is given
  const derived = (i: number) => (shortCpe(form.cpe).split(":")[i] || "").replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
  return (
    <div className="form-grid">
      <Field label={<>{t("common.vendor")} {!existing && <span className="muted">({t("map.optional")})</span>}</>}>
        <input className="input" value={form.vendor} placeholder={derived(1)} disabled={disabled || existing} onChange={(e) => setForm((f) => ({ ...f, vendor: e.target.value }))} /></Field>
      <Field label={<>{t("common.product")} {!existing && <span className="muted">({t("map.optional")})</span>}</>}>
        <input className="input" value={form.product} placeholder={derived(2)} disabled={disabled || existing} onChange={(e) => setForm((f) => ({ ...f, product: e.target.value }))} /></Field>
      <Field full label={<>CPE <span className="req">*</span></>} hint={existing ? t("map.existing_hint") : t("map.cpe_hint")}>
        <div className="map-picker">
          <div className="row" style={{ gap: 6 }}>
            <input className="input mono" value={form.cpe} disabled={disabled} placeholder="a:vendor:product"
              onFocus={() => setOpen(true)} onBlur={() => setTimeout(() => setOpen(false), 200)}
              onChange={(e) => setForm((f) => ({ ...f, cpe: e.target.value, product_id: null }))} />
          </div>
          {open && !disabled && term.length > 1 && (
            <div className="map-drop">
              {(prods.data?.length ?? 0) > 0 && <h6>{t("map.existing_products")}</h6>}
              {prods.data?.map((p) => (
                <button key={`p${p.id}`} type="button" onMouseDown={(e) => e.preventDefault()} onClick={() => {
                  setForm((f) => ({ ...f, product_id: p.id, cpe: p.cpe || "", vendor: p.vendor, product: p.product })); setOpen(false); }}>
                  <b>{p.vendor} {p.product}</b><span className="hash muted">{p.cpe || "—"}</span></button>))}
              {(cpes.data?.length ?? 0) > 0 && <h6>{t("map.cpe_dictionary")}</h6>}
              {cpes.data?.map((c) => (
                <button key={c.cpe} type="button" onMouseDown={(e) => e.preventDefault()} onClick={() => {
                  setForm((f) => ({ ...f, product_id: null, cpe: c.cpe, vendor: "", product: "" })); setOpen(false); }}>
                  <span className="hash">{c.cpe}</span><span className="muted small">{t("map.known_cves", { n: num(c.known_cves) })}</span></button>))}
              {prods.data && cpes.data && prods.data.length + cpes.data.length === 0 && <div className="muted small" style={{ padding: 8 }}>{t("app.no_results")}</div>}
            </div>
          )}
        </div>
      </Field>
      {!noVersion && <>
        <Field label={<>{t("common.version")} <span className="req">*</span></>}>
          <input className="input mono" value={form.version} disabled={disabled} onChange={(e) => setForm((f) => ({ ...f, version: e.target.value }))} /></Field>
        <Field label={t("map.update")} hint={t("map.update_hint")}>
          <input className="input mono" value={form.update} disabled={disabled} onChange={(e) => setForm((f) => ({ ...f, update: e.target.value }))} /></Field>
      </>}
    </div>
  );
}

function IgnoreModal({ onClose, onSubmit, busy }: { onClose: () => void; onSubmit: (days: number | null, notes: string) => void; busy: boolean }) {
  const { t } = useI18n();
  const [days, setDays] = useState(30);
  const [notes, setNotes] = useState("");
  return (
    <Modal title={t("map.ignore_title")} icon="eye" onClose={onClose} footer={<>
      <button className="btn" onClick={onClose}>{t("common.cancel")}</button>
      <button className="btn primary" disabled={busy} onClick={() => onSubmit(days || null, notes.trim())}>{t("map.act.ignore")}</button></>}>
      <div className="col">
        <div className="small muted">{t("map.ignore_msg")}</div>
        <Field label={t("map.ignore_for")}>
          <select className="select" value={days} onChange={(e) => setDays(Number(e.target.value))}>
            {[7, 30, 90, 180].map((n) => <option key={n} value={n}>{n} {t("common.days")}</option>)}
            <option value={0}>{t("map.ignore_forever")}</option>
          </select></Field>
        <Field label={t("common.note")}><textarea className="textarea" value={notes} onChange={(e) => setNotes(e.target.value)} /></Field>
      </div>
    </Modal>
  );
}

// ------------------------------------------------------------------ rule editor
interface Rule {
  id: number; name: string; description: string | null; name_pattern: string; publisher_pattern: string | null;
  platform: string | null; version_pattern: string | null; version_source: string; version_template: string | null;
  update_template: string | null; priority: number; confidence: number; status: string; source: string; hit_count: number;
  created_by: string | null; approved_by: string | null; created_at: string; updated_at: string | null; notes: string | null;
  product_id: number | null; product: string | null; cpe: string | null;
}
interface RuleForm { name: string; description: string; name_pattern: string; publisher_pattern: string; platform: string;
  version_pattern: string; version_source: string; version_template: string; update_template: string; priority: number;
  confidence: number; notes: string }

function RuleEditor({ initial, rule, onClose, onSaved }: { initial?: Partial<RuleForm> & Partial<Form>; rule?: Rule; onClose: () => void;
  onSaved: (r: { observations_changed: number; matching?: Matching }) => void }) {
  const { t } = useI18n();
  const toast = useToast();
  const invalidate = useInvalidate();
  const [f, setF] = useState<RuleForm>({
    name: rule?.name ?? initial?.name ?? "", description: rule?.description ?? "", name_pattern: rule?.name_pattern ?? initial?.name_pattern ?? "",
    publisher_pattern: rule?.publisher_pattern ?? initial?.publisher_pattern ?? "", platform: rule?.platform ?? initial?.platform ?? "",
    version_pattern: rule?.version_pattern ?? "", version_source: rule?.version_source ?? "version",
    version_template: rule?.version_template ?? "", update_template: rule?.update_template ?? "",
    priority: rule?.priority ?? 50, confidence: rule?.confidence ?? 0.98, notes: rule?.notes ?? "" });
  const [target, setTarget] = useState<Form>({ product_id: rule?.product_id ?? initial?.product_id ?? null, cpe: rule?.cpe ?? initial?.cpe ?? "",
    vendor: initial?.vendor ?? "", product: initial?.product ?? "", version: "", update: "" });
  const save = useMutation({
    mutationFn: () => {
      const body = { ...f, publisher_pattern: f.publisher_pattern || null, platform: f.platform || null, version_pattern: f.version_pattern || null,
        version_template: f.version_template || null, update_template: f.update_template || null, description: f.description || null,
        notes: f.notes || null, product_id: target.product_id ?? undefined, cpe: target.product_id ? undefined : shortCpe(target.cpe) || undefined,
        vendor: target.product_id ? undefined : target.vendor || undefined, product: target.product_id ? undefined : target.product || undefined,
        status: rule?.status };
      return rule ? api.put<{ observations_changed: number; matching?: Matching }>(`/mapping/rules/${rule.id}`, body)
        : api.post<{ observations_changed: number; matching?: Matching }>("/mapping/rules", body);
    },
    onSuccess: (r) => { invalidate(); toast(t("map.rule_saved", { n: r.observations_changed })); onSaved(r); onClose(); },
  });
  const set = (k: keyof RuleForm) => (e: { target: { value: string } }) =>
    setF((x) => ({ ...x, [k]: k === "priority" || k === "confidence" ? Number(e.target.value) : e.target.value }));
  return (
    <Modal wide icon="settings" title={rule ? t("map.rule_edit", { name: rule.name }) : t("map.rule_new")} onClose={onClose} footer={<>
      <button className="btn" onClick={onClose}>{t("common.cancel")}</button>
      <button className="btn primary" disabled={save.isPending || !f.name_pattern || !target.cpe} onClick={() => save.mutate()}>{t("common.save")}</button></>}>
      <div className="col gap-4">
        {save.isError && <div className="callout danger small"><Icon name="alert" /><div><b>{t("map.rule_invalid")}</b> {errorText(save.error)}</div></div>}
        <div className="callout info small"><Icon name="info" />{t("map.rule_help")}</div>
        <div className="form-grid">
          <Field label={t("common.name")}><input className="input" value={f.name} onChange={set("name")} /></Field>
          <Field label={t("common.description")}><input className="input" value={f.description} onChange={set("description")} /></Field>
          <Field label={<>{t("map.rule.name_pattern")} <span className="req">*</span></>} hint={t("map.rule.name_pattern_hint")}>
            <input className="input mono" value={f.name_pattern} onChange={set("name_pattern")} /></Field>
          <Field label={t("map.rule.publisher_pattern")} hint={t("map.rule.publisher_pattern_hint")}>
            <input className="input mono" value={f.publisher_pattern} onChange={set("publisher_pattern")} /></Field>
          <Field label={t("map.rule.version_pattern")} hint={t("map.rule.version_pattern_hint")}>
            <input className="input mono" value={f.version_pattern} onChange={set("version_pattern")} /></Field>
          <Field label={t("map.rule.version_source")}>
            <select className="select" value={f.version_source} onChange={set("version_source")}>
              <option value="version">{t("map.rule.src_version")}</option><option value="name">{t("map.rule.src_name")}</option></select></Field>
          <Field label={t("map.rule.version_template")} hint={t("map.rule.template_hint")}>
            <input className="input mono" value={f.version_template} placeholder="{version}" onChange={set("version_template")} /></Field>
          <Field label={t("map.rule.update_template")} hint={t("map.rule.template_hint")}>
            <input className="input mono" value={f.update_template} onChange={set("update_template")} /></Field>
          <Field label={t("common.platform")} hint={t("map.rule.platform_hint")}>
            <input className="input" value={f.platform} onChange={set("platform")} /></Field>
          <div className="form-grid" style={{ gap: 12 }}>
            <Field label={t("common.priority")} hint={t("map.rule.priority_hint")}>
              <input className="input" type="number" min={1} max={1000} value={f.priority} onChange={set("priority")} /></Field>
            <Field label={t("common.confidence")} hint="0.50 – 1.00">
              <input className="input" type="number" min={0.5} max={1} step={0.01} value={f.confidence} onChange={set("confidence")} /></Field>
          </div>
        </div>
        <div><div className="section-title"><Icon name="target" size={16} />{t("map.rule.target")}</div>
          <IdentityFields form={target} setForm={setTarget} noVersion /></div>
        <Field label={t("common.notes")}><textarea className="textarea" value={f.notes} onChange={set("notes")} /></Field>
      </div>
    </Modal>
  );
}

// ------------------------------------------------------------------ rules list
function RulesView() {
  const { t } = useI18n();
  const { can } = useAuth();
  const toast = useToast();
  const invalidate = useInvalidate();
  const [source, setSource] = useState("");
  const [qText, setQText] = useState("");
  const [edit, setEdit] = useState<Rule | "new" | null>(null);
  const [hist, setHist] = useState<Rule | null>(null);
  const rules = useQuery({ queryKey: ["mapping-rules", source], queryFn: () => api.get<Rule[]>("/mapping/rules", { source: source || undefined }) });
  const toggle = useMutation({
    mutationFn: (r: Rule) => api.put(`/mapping/rules/${r.id}`, { ...r, status: r.status === "active" ? "disabled" : "active" }),
    onSuccess: () => { invalidate(); toast(t("common.saved")); }, onError: (e) => toast(errorText(e), "error"),
  });
  const rows = rules.data?.filter((r) => !qText || `${r.name} ${r.name_pattern} ${r.product} ${r.cpe}`.toLowerCase().includes(qText.toLowerCase()));
  return (
    <Card bodyClass="" icon="settings" title={t("map.rules")} subtitle={t("map.rules_sub")} actions={<>
      <div className="sw-search" style={{ width: 260 }}><Icon name="search" /><input className="input" placeholder={t("common.search")} value={qText} onChange={(e) => setQText(e.target.value)} /></div>
      <select className="select" style={{ width: 170 }} value={source} onChange={(e) => setSource(e.target.value)}>
        <option value="">{t("map.source.all")}</option><option value="builtin">{t("map.source.builtin")}</option><option value="analyst">{t("map.source.analyst")}</option></select>
      {can("mapping.review") && <button className="btn primary" onClick={() => setEdit("new")}><Icon name="plus" />{t("map.rule_new")}</button>}</>}>
      {rules.isError && <div className="error-box">{errorText(rules.error)}</div>}
      <DataTable rows={rows} loading={rules.isLoading} rowKey={(r) => r.id} maxHeight="calc(100vh - 330px)" columns={[
        { key: "name", header: t("common.name"), render: (r) => <div><b>{r.name}</b>{r.description && <div className="sub">{r.description}</div>}</div> },
        { key: "pat", header: t("map.rule.patterns"), render: (r) => <div className="hash small">{r.name_pattern}{r.publisher_pattern && <div className="muted">{r.publisher_pattern}</div>}</div> },
        { key: "target", header: t("map.rule.target"), render: (r) => <div><div>{r.product || "—"}</div><div className="hash muted">{r.cpe || ""}</div></div> },
        { key: "ver", header: t("common.version"), render: (r) => <span className="hash">{r.version_template || "{version}"}{r.update_template ? ` / ${r.update_template}` : ""}</span> },
        { key: "prio", header: t("common.priority"), num: true, render: (r) => r.priority },
        { key: "conf", header: t("common.confidence"), num: true, render: (r) => r.confidence.toFixed(2) },
        { key: "src", header: t("map.source"), render: (r) => <Pill tone={r.source === "analyst" ? "info" : "grey"} sm>{t(`map.source.${r.source === "analyst" ? "analyst" : "builtin"}`)}</Pill> },
        { key: "hits", header: t("map.hits"), num: true, render: (r) => <b>{num(r.hit_count)}</b> },
        { key: "by", header: t("map.rule.by"), render: (r) => <span className="small">{r.created_by || "—"}<div className="sub nowrap">{date(r.updated_at || r.created_at)}</div></span> },
        { key: "st", header: t("common.status"), render: (r) => <span className="row" style={{ gap: 6 }}>
          <Switch on={r.status === "active"} disabled={!can("mapping.review") || toggle.isPending} onChange={() => toggle.mutate(r)} label={r.name} />
          <span className="small">{r.status === "active" ? t("common.enabled") : t("common.disabled")}</span></span> },
        { key: "act", header: "", render: (r) => <span className="row" style={{ gap: 4 }}>
          {can("mapping.review") && <button className="btn ghost sm icon-only" title={t("common.edit")} onClick={() => setEdit(r)}><Icon name="edit" /></button>}
          <button className="btn ghost sm icon-only" title={t("map.tab.history")} onClick={() => setHist(r)}><Icon name="clock" /></button></span> },
      ]} />
      {edit && <RuleEditor rule={edit === "new" ? undefined : edit} onClose={() => setEdit(null)} onSaved={() => undefined} />}
      {hist && <RuleHistory rule={hist} onClose={() => setHist(null)} />}
    </Card>
  );
}

function RuleHistory({ rule, onClose }: { rule: Rule; onClose: () => void }) {
  const { t } = useI18n();
  const q = useQuery({ queryKey: ["mapping-rule-history", rule.id],
    queryFn: () => api.get<{ at: string; actor: string; action: string; before: unknown; after: unknown }[]>(`/mapping/rules/${rule.id}/history`) });
  return (
    <Modal wide title={t("map.rule_history", { name: rule.name })} icon="clock" onClose={onClose}>
      <Q q={q}>{(rows) => rows.length === 0 ? <div className="empty">{t("map.rule_no_history")}</div> : (
        <div className="timeline">{rows.map((e, i) => (
          <div key={i} className="ev"><div className="row between"><b>{e.action}</b><span className="muted small">{dateTime(e.at)} · {e.actor}</span></div>
            <div className="grid cols-2" style={{ gap: 8 }}>
              {e.before ? <pre className="code">{JSON.stringify(e.before, null, 1)}</pre> : <span />}
              {e.after ? <pre className="code">{JSON.stringify(e.after, null, 1)}</pre> : null}
            </div></div>))}</div>)}</Q>
    </Modal>
  );
}

// ------------------------------------------------------------------ applicability reviews
interface AppRow { id: number; kind: string; status: string; detail: Record<string, unknown> | null; cve_id: string; severity: string;
  cvss: number | null; kev: boolean; vuln_status: string | null; product: string; version: string; software_version_id: number;
  created_at: string; decided_by: string | null; decision_note: string | null }

function ApplicabilityView() {
  const { t } = useI18n();
  const { can } = useAuth();
  const toast = useToast();
  const invalidate = useInvalidate();
  const [status, setStatus] = useState("open");
  const [kind, setKind] = useState("");
  const [page, setPage] = useState(1);
  const [decide, setDecide] = useState<{ row: AppRow; action: "confirm" | "dismiss" } | null>(null);
  const params = { status, kind: kind || undefined, page, page_size: 20 };
  const q = useQuery({ queryKey: ["mapping-app", params], placeholderData: keepPreviousData,
    queryFn: () => api.get<Paged<AppRow>>("/mapping/applicability", params) });
  const m = useMutation({
    mutationFn: ({ id, action, note }: { id: number; action: string; note: string }) => api.post(`/mapping/applicability/${id}/${action}`, { note }),
    onSuccess: (_, v) => { setDecide(null); invalidate(); toast(t(v.action === "confirm" ? "map.app.confirmed" : "map.app.dismissed")); },
    onError: (e) => toast(errorText(e), "error"),
  });
  return (
    <Card bodyClass="" icon="vulnerabilities" title={t("map.app.title")} subtitle={t("map.app.sub")} actions={<>
      <select className="select" style={{ width: 230 }} value={kind} onChange={(e) => { setKind(e.target.value); setPage(1); }}>
        <option value="">{t("map.app.kind_all")}</option>
        <option value="unsupported_configuration">{t("map.app.kind.unsupported_configuration")}</option>
        <option value="not_analyzed">{t("map.app.kind.not_analyzed")}</option></select>
      <select className="select" style={{ width: 150 }} value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}>
        {["open", "confirmed", "dismissed", "obsolete"].map((s) => <option key={s} value={s}>{t(`map.app.status.${s}` as never)}</option>)}</select></>}>
      {q.isError && <div className="error-box">{errorText(q.error)}</div>}
      <DataTable rows={q.data?.items} loading={q.isLoading} rowKey={(r) => r.id} empty={t("map.app.empty")} columns={[
        { key: "cve", header: t("common.cve"), render: (r) => <Link className="mono" to={`/vulnerabilities/${r.cve_id}`}>{r.cve_id}</Link> },
        { key: "sev", header: t("common.severity"), render: (r) => <Band value={r.severity} sm /> },
        { key: "cvss", header: t("common.cvss"), num: true, render: (r) => num(r.cvss, 1) },
        { key: "kev", header: t("common.kev"), render: (r) => <Kev value={r.kev} /> },
        { key: "prod", header: t("common.product"), render: (r) => <span><b>{r.product}</b> <span className="mono muted">{r.version}</span></span> },
        { key: "kind", header: t("common.type"), render: (r) => <Pill tone={r.kind === "not_analyzed" ? "purple" : "warn"} sm>{t(`map.app.kind.${r.kind}` as never)}</Pill> },
        { key: "detail", header: t("common.details"), render: (r) => <AppDetail d={r.detail} /> },
        { key: "nvd", header: t("map.app.nvd_status"), render: (r) => r.vuln_status || "—" },
        { key: "at", header: t("common.created"), render: (r) => date(r.created_at) },
        { key: "act", header: status === "open" ? t("common.actions") : t("map.app.decision"), render: (r) => status === "open" ? (can("mapping.review") ? (
          <span className="row" style={{ gap: 6 }}>
            <button className="btn sm outline" onClick={() => setDecide({ row: r, action: "confirm" })}>{t("map.app.confirm")}</button>
            <button className="btn sm" onClick={() => setDecide({ row: r, action: "dismiss" })}>{t("map.app.dismiss")}</button></span>) : "—")
          : <span className="small">{r.decided_by || "—"}{r.decision_note && <div className="sub">{r.decision_note}</div>}</span> },
      ]} />
      {q.data && <Pager page={page} pages={Math.max(1, q.data.pages)} total={q.data.total} pageSize={20} onPage={setPage} />}
      {decide && <Confirm requireReason danger={decide.action === "dismiss"} busy={m.isPending} onClose={() => setDecide(null)}
        title={t(decide.action === "confirm" ? "map.app.confirm_title" : "map.app.dismiss_title", { cve: decide.row.cve_id })}
        message={<div className="col"><div>{t(decide.action === "confirm" ? "map.app.confirm_msg" : "map.app.dismiss_msg",
          { cve: decide.row.cve_id, product: `${decide.row.product} ${decide.row.version}` })}</div><AppDetail d={decide.row.detail} full /></div>}
        confirmLabel={t(decide.action === "confirm" ? "map.app.confirm" : "map.app.dismiss")}
        onConfirm={(note) => m.mutate({ id: decide.row.id, action: decide.action, note })} />}
    </Card>
  );
}

function AppDetail({ d, full }: { d: Record<string, unknown> | null; full?: boolean }) {
  if (!d) return <>—</>;
  const reasons = (d.reasons as string[] | undefined) || [];
  const text = d.note ? String(d.note) : reasons.join("; ");
  if (!full) return <span className="small ellipsis" style={{ display: "block", maxWidth: 380 }} title={text}>{text || "—"}</span>;
  const rest = { ...d };
  delete rest.revision_id;
  return <pre className="code" style={{ maxHeight: 220 }}>{JSON.stringify(rest, null, 1)}</pre>;
}

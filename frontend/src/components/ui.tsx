// Shared UI kit. Screens compose these; styling lives in styles/base.css.
import type { UseQueryResult } from "@tanstack/react-query";
import { createContext, Fragment, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { Link } from "react-router-dom";
import { ApiError } from "../lib/api";
import { useT } from "../lib/i18n";
import type { Key } from "../i18n";
import { Icon } from "./Icon";

export type Tone = "critical" | "high" | "medium" | "low" | "blue" | "purple" | "grey";

// ------------------------------------------------------------------ card / kpi
export function Card({ title, subtitle, icon, actions, children, className = "", bodyClass = "card-body", id }: {
  title?: ReactNode; subtitle?: ReactNode; icon?: string; actions?: ReactNode; children?: ReactNode; className?: string;
  bodyClass?: string; id?: string;
}) {
  return (
    <section className={`card ${className}`} id={id}>
      {(title || actions) && (
        <div className="card-head">
          {icon && <Icon name={icon} />}
          <div className="grow">
            {title && <div className="card-title">{title}</div>}
            {subtitle && <div className="card-sub">{subtitle}</div>}
          </div>
          {actions && <div className="actions">{actions}</div>}
        </div>
      )}
      <div className={bodyClass}>{children}</div>
    </section>
  );
}

export function Kpi({ icon, tone, label, value, delta, note, to, goodWhen = "down" }: {
  icon: string; tone: Tone; label: ReactNode; value: ReactNode; to?: string;
  delta?: { text: string; dir: "up" | "down" | "flat" } | null; note?: ReactNode; goodWhen?: "down" | "up";
}) {
  const t = useT();
  const cls = !delta ? "" : delta.dir === "flat" ? "flat" : (delta.dir === goodWhen ? "down-good" : "up-bad");
  const body = (
    <div className="card kpi">
      <div className={`tile tone-${tone}`}><Icon name={icon} /></div>
      <div className="grow">
        <div className="label">{label}</div>
        <div className="value">{value}</div>
        {delta && <div className={`delta ${cls}`}>{delta.dir === "up" ? "▲" : delta.dir === "down" ? "▼" : "•"} {delta.text}</div>}
        <div className="note">{note ?? (delta ? t("common.vs_previous") : null)}</div>
      </div>
    </div>
  );
  return to ? <Link to={to} style={{ textDecoration: "none" }}>{body}</Link> : body;
}

// ------------------------------------------------------------------ pills
const BANDS = ["critical", "high", "medium", "low", "none", "unknown"] as const;

export function Band({ value, sm }: { value?: string | null; sm?: boolean }) {
  const t = useT();
  const v = (value && (BANDS as readonly string[]).includes(value) ? value : "unknown") as (typeof BANDS)[number];
  return <span className={`pill ${v} ${sm ? "sm" : ""}`}>{t(`sev.${v}` as Key)}</span>;
}

export function Pill({ tone = "grey", children, sm }: { tone?: string; children: ReactNode; sm?: boolean }) {
  return <span className={`pill ${tone} ${sm ? "sm" : ""}`}>{children}</span>;
}

export function ScoreBubble({ score, band }: { score?: number | null; band?: string | null }) {
  return <span className={`score ${band || "none"}`}>{score === null || score === undefined ? "–" : Math.round(score)}</span>;
}

export function StatusDot({ status }: { status: string }) {
  return <span className={`dot ${status}`} />;
}

export function Kev({ value }: { value: boolean }) {
  const t = useT();
  return value ? <Pill tone="soft-critical" sm>{t("common.yes")}</Pill> : <span className="muted">{t("common.no")}</span>;
}

export function Progress({ value, tone }: { value: number; tone?: "green" | "red" }) {
  return <div className={`progress ${tone || ""}`}><i style={{ width: `${Math.max(0, Math.min(100, value))}%` }} /></div>;
}

// ------------------------------------------------------------------ tabs
export function Tabs<K extends string>({ tabs, value, onChange }: {
  tabs: { key: K; label: ReactNode; count?: number | null; icon?: string }[]; value: K; onChange: (k: K) => void;
}) {
  return (
    <div className="tabs" role="tablist">
      {tabs.map((tb) => (
        <button key={tb.key} role="tab" aria-selected={tb.key === value} className={tb.key === value ? "active" : ""}
          onClick={() => onChange(tb.key)}>
          {tb.icon && <Icon name={tb.icon} size={16} />}{tb.label}
          {tb.count !== undefined && tb.count !== null && <span className="n">{tb.count}</span>}
        </button>
      ))}
    </div>
  );
}

// ------------------------------------------------------------------ table
export interface Column<T> {
  key: string;
  header: ReactNode;
  render: (row: T) => ReactNode;
  sort?: string;
  num?: boolean;
  width?: number | string;
  className?: string;
}

export function DataTable<T>({ columns, rows, rowKey, sort, onSort, onRowClick, selected, loading, empty, maxHeight }: {
  columns: Column<T>[]; rows: T[] | undefined; rowKey: (r: T) => string | number; sort?: string;
  onSort?: (s: string) => void; onRowClick?: (r: T) => void; selected?: string | number | null; loading?: boolean;
  empty?: ReactNode; maxHeight?: number | string;
}) {
  const t = useT();
  const sortKey = sort?.replace(/^-/, "");
  const desc = sort?.startsWith("-");
  return (
    <div className="table-wrap" style={maxHeight ? { maxHeight } : undefined}>
      <table className="table">
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c.key} className={`${c.num ? "num" : ""} ${c.sort && onSort ? "sortable" : ""}`} style={{ width: c.width }}
                onClick={() => c.sort && onSort && onSort(sortKey === c.sort && desc ? c.sort : `-${c.sort}`)}
                aria-sort={sortKey === c.sort ? (desc ? "descending" : "ascending") : undefined}>
                {c.header}{c.sort && onSort && <span className="muted"> {sortKey === c.sort ? (desc ? "↓" : "↑") : "↕"}</span>}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {loading && !rows && Array.from({ length: 6 }).map((_, i) => (
            <tr key={`sk${i}`}>{columns.map((c) => <td key={c.key}><div className="skeleton" style={{ height: 14 }} /></td>)}</tr>
          ))}
          {rows?.map((r) => {
            const k = rowKey(r);
            return (
              <tr key={k} className={`${onRowClick ? "clickable" : ""} ${selected === k ? "selected" : ""}`}
                onClick={onRowClick ? () => onRowClick(r) : undefined}>
                {columns.map((c) => <td key={c.key} className={`${c.num ? "num" : ""} ${c.className || ""}`}>{c.render(r)}</td>)}
              </tr>
            );
          })}
        </tbody>
      </table>
      {rows && rows.length === 0 && <div className="empty">{empty ?? t("common.empty_filtered")}</div>}
    </div>
  );
}

export function Pager({ page, pages, total, pageSize, onPage, onPageSize }: {
  page: number; pages: number; total: number; pageSize: number; onPage: (p: number) => void; onPageSize?: (n: number) => void;
}) {
  const t = useT();
  const from = total ? (page - 1) * pageSize + 1 : 0;
  const to = Math.min(total, page * pageSize);
  const nums: (number | "…")[] = [];
  for (let p = 1; p <= pages; p++) {
    if (p === 1 || p === pages || Math.abs(p - page) <= 2) nums.push(p);
    else if (nums[nums.length - 1] !== "…") nums.push("…");
  }
  return (
    <div className="pager">
      <span>{t("common.showing", { from, to, total })}</span>
      <div className="pages">
        <button disabled={page <= 1} onClick={() => onPage(page - 1)} aria-label="previous"><Icon name="chevron_left" className="flip-rtl" /></button>
        {nums.map((n, i) => n === "…" ? <span key={`e${i}`} style={{ padding: "6px 4px" }}>…</span> :
          <button key={n} className={n === page ? "active" : ""} onClick={() => onPage(n)}>{n}</button>)}
        <button disabled={page >= pages} onClick={() => onPage(page + 1)} aria-label="next"><Icon name="chevron_right" className="flip-rtl" /></button>
      </div>
      {onPageSize && (
        <select className="select" style={{ width: "auto" }} value={pageSize} onChange={(e) => onPageSize(Number(e.target.value))}>
          {[10, 15, 25, 50, 100].map((n) => <option key={n} value={n}>{t("common.per_page", { n })}</option>)}
        </select>
      )}
    </div>
  );
}

// ------------------------------------------------------------------ modal
export function Modal({ title, onClose, children, footer, wide, icon }: {
  title: ReactNode; onClose: () => void; children: ReactNode; footer?: ReactNode; wide?: boolean; icon?: string;
}) {
  const t = useT();
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return createPortal(
    <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className={`modal ${wide ? "wide" : ""}`} role="dialog" aria-modal="true">
        <div className="modal-head">
          {icon && <Icon name={icon} />}
          <h3 className="grow">{title}</h3>
          <button className="btn ghost icon-only" onClick={onClose} aria-label={t("common.close")}><Icon name="close" /></button>
        </div>
        <div className="modal-body">{children}</div>
        {footer && <div className="modal-foot">{footer}</div>}
      </div>
    </div>, document.body);
}

export function Confirm({ title, message, confirmLabel, danger, onConfirm, onClose, requireReason, busy }: {
  title: ReactNode; message: ReactNode; confirmLabel?: ReactNode; danger?: boolean; requireReason?: boolean; busy?: boolean;
  onConfirm: (reason: string) => void; onClose: () => void;
}) {
  const t = useT();
  const [reason, setReason] = useState("");
  return (
    <Modal title={title} onClose={onClose} icon={danger ? "alert" : "info"} footer={<>
      <button className="btn" onClick={onClose}>{t("common.cancel")}</button>
      <button className={`btn ${danger ? "danger solid" : "primary"}`} disabled={busy || (requireReason && reason.trim().length < 5)}
        onClick={() => onConfirm(reason.trim())}>{confirmLabel ?? t("common.confirm")}</button>
    </>}>
      <div className="col">{message}
        {requireReason && <Field label={t("common.reason")}><textarea className="textarea" value={reason}
          onChange={(e) => setReason(e.target.value)} /></Field>}
      </div>
    </Modal>
  );
}

// ------------------------------------------------------------------ forms
export function Field({ label, hint, children, full }: { label: ReactNode; hint?: ReactNode; children: ReactNode; full?: boolean }) {
  return <div className={`field ${full ? "full" : ""}`}><label>{label}</label>{children}{hint && <div className="hint">{hint}</div>}</div>;
}

export function Switch({ on, onChange, label, disabled }: { on: boolean; onChange: (v: boolean) => void; label?: string; disabled?: boolean }) {
  return <button type="button" className={`switch ${on ? "on" : ""}`} role="switch" aria-checked={on} aria-label={label}
    disabled={disabled} onClick={() => onChange(!on)} />;
}

export function Kv({ items }: { items: [ReactNode, ReactNode][] }) {
  return <dl className="kv">{items.map(([k, v], i) => <Fragment key={i}><dt>{k}</dt><dd>{v ?? "—"}</dd></Fragment>)}</dl>;
}

export function CopyText({ value, short }: { value: string; short?: boolean }) {
  const t = useT();
  const [done, setDone] = useState(false);
  return (
    <span className="row" style={{ gap: 6, minWidth: 0 }}>
      <span className={`hash ${short ? "ellipsis" : ""}`} title={value}>{value}</span>
      <button className="btn ghost sm icon-only" title={t("common.copy")} onClick={() => {
        navigator.clipboard?.writeText(value).then(() => { setDone(true); setTimeout(() => setDone(false), 1200); });
      }}><Icon name={done ? "check" : "copy"} size={15} /></button>
    </span>
  );
}

// ------------------------------------------------------------------ states
export function Loading({ rows = 4 }: { rows?: number }) {
  return <div className="col" style={{ padding: 18 }}>{Array.from({ length: rows }).map((_, i) =>
    <div key={i} className="skeleton" style={{ height: 16, width: `${90 - i * 12}%` }} />)}</div>;
}

export function ErrorBox({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const t = useT();
  const msg = error instanceof ApiError ? (error.status === 403 ? t("app.forbidden") : error.message) : String(error);
  return <div className="error-box row between"><span>{t("app.error")}: {msg}</span>
    {onRetry && <button className="btn sm" onClick={onRetry}>{t("app.retry")}</button>}</div>;
}

export function Empty({ title, children }: { title?: ReactNode; children?: ReactNode }) {
  return <div className="empty">{title && <b>{title}</b>}{children}</div>;
}

/** Render a react-query result: loading skeleton, error with retry, then children(data). */
export function Q<T>({ q, children, rows }: { q: UseQueryResult<T>; children: (d: T) => ReactNode; rows?: number }) {
  if (q.isLoading) return <Loading rows={rows} />;
  if (q.isError) return <ErrorBox error={q.error} onRetry={() => q.refetch()} />;
  if (q.data === undefined) return null;
  return <>{children(q.data)}</>;
}

// ------------------------------------------------------------------ toasts
type ToastItem = { id: number; text: ReactNode; kind: "ok" | "error" | "info" };
const ToastCtx = createContext<(text: ReactNode, kind?: ToastItem["kind"]) => void>(() => {});

export function ToastHost({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const seq = useRef(0);
  const push = useCallback((text: ReactNode, kind: ToastItem["kind"] = "ok") => {
    const id = ++seq.current;
    setItems((x) => [...x, { id, text, kind }]);
    setTimeout(() => setItems((x) => x.filter((i) => i.id !== id)), kind === "error" ? 8000 : 4000);
  }, []);
  return <ToastCtx.Provider value={push}>{children}
    <div className="toast-host" role="status">{items.map((i) => <div key={i.id} className={`toast ${i.kind}`}>{i.text}</div>)}</div>
  </ToastCtx.Provider>;
}

export const useToast = () => useContext(ToastCtx);

export function errorText(e: unknown): string {
  return e instanceof ApiError ? e.message : e instanceof Error ? e.message : String(e);
}

// ------------------------------------------------------------------ hooks
export function useDebounced<T>(value: T, ms = 300): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const id = setTimeout(() => setV(value), ms);
    return () => clearTimeout(id);
  }, [value, ms]);
  return v;
}

export function PageHead({ title, subtitle, meta, crumb }: { title: ReactNode; subtitle?: ReactNode; meta?: ReactNode; crumb?: ReactNode }) {
  return (
    <div>
      {crumb}
      <div className="page-head">
        <div>
          <h1>{title}</h1>
          {subtitle && <div className="sub">{subtitle}</div>}
        </div>
        {meta && <div className="meta">{meta}</div>}
      </div>
    </div>
  );
}

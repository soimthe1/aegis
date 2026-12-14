// Chart building blocks (Recharts). Colours come from the theme tokens, so light/dark both work.
// Charts keep left-to-right geometry inside RTL pages (time runs left to right in both languages).
import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, LabelList, Line, LineChart, Pie, PieChart, ReferenceLine,
  ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import { num } from "../lib/format";
import { cssVar, useTheme } from "../lib/theme";

export const BAND_COLOR = { critical: "--critical", high: "--high", medium: "--medium", low: "--low" } as const;

function useColors() {
  useTheme();                       // re-render on theme change
  return {
    grid: cssVar("--border"), text: cssVar("--muted"), surface: cssVar("--surface"), textMain: cssVar("--text"),
    get: (v: string) => (v.startsWith("--") ? cssVar(v) : v),
  };
}

const compact = (v: number) => (Math.abs(v) >= 1000 ? `${(v / 1000).toFixed(v % 1000 === 0 ? 0 : 1)}k` : String(v));

function shortDay(d: string) {
  const x = new Date(d);
  return Number.isNaN(x.getTime()) ? d : x.toLocaleDateString("en-GB", { day: "2-digit", month: "short" });
}

export interface Series { key: string; label: string; color: string }

export function TrendArea({ data, series, height = 230, stacked = true, xKey = "day" }: {
  data: Record<string, unknown>[]; series: Series[]; height?: number; stacked?: boolean; xKey?: string;
}) {
  const c = useColors();
  return (
    <div dir="ltr" style={{ width: "100%", height }}>
      <ResponsiveContainer>
        <AreaChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: -8 }}>
          <defs>{series.map((s) => (
            <linearGradient key={s.key} id={`g-${s.key}`} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor={c.get(s.color)} stopOpacity={0.32} />
              <stop offset="100%" stopColor={c.get(s.color)} stopOpacity={0.04} />
            </linearGradient>))}
          </defs>
          <CartesianGrid stroke={c.grid} vertical={false} />
          <XAxis dataKey={xKey} tickFormatter={shortDay} tick={{ fill: c.text, fontSize: 11 }} axisLine={false} tickLine={false}
            minTickGap={24} />
          <YAxis tick={{ fill: c.text, fontSize: 11 }} axisLine={false} tickLine={false} width={44}
            tickFormatter={compact} />
          <Tooltip contentStyle={{ background: c.surface, border: `1px solid ${c.grid}`, borderRadius: 8, color: c.textMain }}
            labelFormatter={(l) => shortDay(String(l))} formatter={(v: number) => num(v)} />
          {series.map((s) => (
            <Area key={s.key} type="monotone" dataKey={s.key} name={s.label} stroke={c.get(s.color)} strokeWidth={2}
              fill={`url(#g-${s.key})`} stackId={stacked ? "1" : undefined} dot={false} isAnimationActive={false} />
          ))}
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

export function TrendLines({ data, series, height = 220, xKey = "day" }: {
  data: Record<string, unknown>[]; series: Series[]; height?: number; xKey?: string;
}) {
  const c = useColors();
  return (
    <div dir="ltr" style={{ width: "100%", height }}>
      <ResponsiveContainer>
        <LineChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: -8 }}>
          <CartesianGrid stroke={c.grid} vertical={false} />
          <XAxis dataKey={xKey} tickFormatter={shortDay} tick={{ fill: c.text, fontSize: 11 }} axisLine={false} tickLine={false} minTickGap={24} />
          <YAxis tick={{ fill: c.text, fontSize: 11 }} axisLine={false} tickLine={false} width={44} />
          <Tooltip contentStyle={{ background: c.surface, border: `1px solid ${c.grid}`, borderRadius: 8, color: c.textMain }}
            labelFormatter={(l) => shortDay(String(l))} />
          {series.map((s) => <Line key={s.key} type="monotone" dataKey={s.key} name={s.label} stroke={c.get(s.color)}
            strokeWidth={2.2} dot={false} isAnimationActive={false} />)}
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}

export function Legend({ items }: { items: { label: ReactNode; color: string }[] }) {
  const c = useColors();
  return <div className="legend">{items.map((i, n) => <span key={n}><i className="dot" style={{ background: c.get(i.color) }} />{i.label}</span>)}</div>;
}

export function BarList({ items, color = "--blue" }: { items: { label: string; value: number; to?: string }[]; color?: string }) {
  const c = useColors();
  const max = Math.max(1, ...items.map((i) => i.value));
  return (
    <div className="bar-list">
      {items.map((i) => (
        <div className="bl-row" key={i.label}>
          <span className="ellipsis" style={{ textAlign: "end" }} title={i.label}>{i.to ? <Link to={i.to}>{i.label}</Link> : i.label}</span>
          <div className="track"><div className="fill" style={{ width: `${(100 * i.value) / max}%`, background: c.get(color) }} /></div>
          <span className="num strong">{num(i.value)}</span>
        </div>
      ))}
    </div>
  );
}

export function Donut({ data, center, centerLabel, height = 210 }: {
  data: { label: string; value: number; color: string }[]; center: ReactNode; centerLabel?: ReactNode; height?: number;
}) {
  const c = useColors();
  const total = data.reduce((a, b) => a + b.value, 0);
  return (
    <div style={{ position: "relative", width: "100%", height }} dir="ltr">
      <ResponsiveContainer>
        <PieChart>
          <Pie data={total ? data : [{ label: "", value: 1, color: c.grid }]} dataKey="value" nameKey="label" innerRadius="62%"
            outerRadius="92%" startAngle={90} endAngle={-270} stroke={c.surface} strokeWidth={2} isAnimationActive={false}>
            {(total ? data : [{ color: c.grid }]).map((d, i) => <Cell key={i} fill={c.get(d.color)} />)}
          </Pie>
          {total > 0 && <Tooltip contentStyle={{ background: c.surface, border: `1px solid ${c.grid}`, borderRadius: 8 }}
            formatter={(v: number) => num(v)} />}
        </PieChart>
      </ResponsiveContainer>
      <div style={{ position: "absolute", inset: 0, display: "grid", placeItems: "center", pointerEvents: "none", textAlign: "center" }}>
        <div><div style={{ fontSize: 24, fontWeight: 750 }}>{center}</div><div className="small strong">{centerLabel}</div></div>
      </div>
    </div>
  );
}

export function VBars({ data, height = 200, valueLabel = true }: {
  data: { label: string; value: number; color: string; sub?: string }[]; height?: number; valueLabel?: boolean;
}) {
  const c = useColors();
  return (
    <div dir="ltr" style={{ width: "100%", height }}>
      <ResponsiveContainer>
        <BarChart data={data} margin={{ top: 22, right: 8, bottom: 0, left: -18 }}>
          <CartesianGrid stroke={c.grid} vertical={false} />
          <XAxis dataKey="label" tick={{ fill: c.text, fontSize: 11.5 }} axisLine={false} tickLine={false} />
          <YAxis tick={{ fill: c.text, fontSize: 11 }} axisLine={false} tickLine={false} />
          <Tooltip cursor={{ fill: c.grid, opacity: 0.3 }} contentStyle={{ background: c.surface, border: `1px solid ${c.grid}`, borderRadius: 8 }}
            formatter={(v: number) => num(v)} />
          <Bar dataKey="value" radius={[4, 4, 0, 0]} isAnimationActive={false}>
            {data.map((d, i) => <Cell key={i} fill={c.get(d.color)} />)}
            {valueLabel && <LabelList dataKey="value" position="top" style={{ fill: c.textMain, fontSize: 12, fontWeight: 700 }} />}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export function TargetBars({ rows, target, height = 190 }: {
  rows: { label: string; value: number | null; color: string }[]; target: number; height?: number;
}) {
  const c = useColors();
  const data = rows.map((r) => ({ ...r, v: r.value ?? 0 }));
  return (
    <div dir="ltr" style={{ width: "100%", height }}>
      <ResponsiveContainer>
        <BarChart data={data} layout="vertical" margin={{ top: 18, right: 44, bottom: 0, left: 8 }}>
          <XAxis type="number" domain={[0, 100]} hide />
          <YAxis type="category" dataKey="label" tick={{ fill: c.textMain, fontSize: 12 }} axisLine={false} tickLine={false} width={70} />
          <ReferenceLine x={target} stroke={c.get("--navy")} strokeDasharray="4 3"
            label={{ value: `${target}%`, position: "top", fill: c.get("--blue"), fontSize: 11 }} />
          <Bar dataKey="v" barSize={14} radius={[3, 3, 3, 3]} background={{ fill: c.get("--surface-3") }} isAnimationActive={false}>
            {data.map((d, i) => <Cell key={i} fill={c.get(d.color)} />)}
            <LabelList dataKey="value" position="right" formatter={(v: number | null) => (v === null ? "n/a" : `${v}%`)}
              style={{ fill: c.textMain, fontSize: 12, fontWeight: 700 }} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export function Sparkline({ data, dataKey, color, height = 40 }: { data: Record<string, unknown>[]; dataKey: string; color: string; height?: number }) {
  const c = useColors();
  return (
    <div dir="ltr" style={{ width: "100%", height }}>
      <ResponsiveContainer>
        <AreaChart data={data} margin={{ top: 4, right: 0, bottom: 0, left: 0 }}>
          <defs><linearGradient id={`sp-${dataKey}`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={c.get(color)} stopOpacity={0.35} /><stop offset="100%" stopColor={c.get(color)} stopOpacity={0.02} />
          </linearGradient></defs>
          <Area type="monotone" dataKey={dataKey} stroke={c.get(color)} strokeWidth={1.8} fill={`url(#sp-${dataKey})`} dot={false}
            isAnimationActive={false} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

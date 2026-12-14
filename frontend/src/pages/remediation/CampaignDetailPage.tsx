import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { Card, DataTable, Kv, PageHead, Progress, Q } from "../../components/ui";
import { api } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { date, dateTime, num } from "../../lib/format";
import { useT } from "../../lib/i18n";
import {
  CampaignModal, CampaignStatus, Crumb, Due, History, Notes, Owner, Prio, TaskModal, TaskStatus, usePeople,
  type Campaign, type HistoryItem, type Note, type Task,
} from "./shared";
import "./remediation.css";

type Detail = Campaign & { task_list: Task[]; notes: Note[]; history: HistoryItem[] };

export default function CampaignDetailPage() {
  const t = useT();
  const { id } = useParams();
  const { can } = useAuth();
  const people = usePeople();
  const [edit, setEdit] = useState(false);
  const [newTask, setNewTask] = useState(false);
  const q = useQuery({ queryKey: ["rem-campaign", id], queryFn: () => api.get<Detail>(`/remediation/campaigns/${id}`) });
  const manage = can("remediation.manage");
  return (
    <Q q={q} rows={8}>{(c) => (
      <>
        <PageHead crumb={<Crumb to="/remediation?tab=campaigns" label={t("rem.title")} />} title={c.name}
          subtitle={<span className="row" style={{ gap: 8 }}><CampaignStatus status={c.status} /><Prio value={c.priority} />
            <span>{t("rem.created_by_at", { u: c.created_by, at: dateTime(c.created_at) })}</span></span>}
          meta={manage && <>
            <button className="btn" onClick={() => setEdit(true)}>{t("common.edit")}</button>
            <button className="btn primary" onClick={() => setNewTask(true)}>+ {t("rem.new_task")}</button></>} />
        <div className="grid cols-main-side">
          <div className="col gap-4">
            <Card title={t("rem.overview")} icon="flag">
              <div className="rem-stat">
                <div><span>{t("rem.tab.tasks")}</span><b>{num(c.tasks)}</b></div>
                <div><span>{t("rem.ts.completed")}</span><b>{num(c.tasks_done)}</b></div>
                <div><span>{t("rem.overdue")}</span><b className={c.overdue ? "rem-neg" : ""}>{num(c.overdue)}</b></div>
                <div><span>{t("common.progress")}</span><b>{c.progress.toFixed(0)}%</b><Progress value={c.progress} tone={c.progress >= 100 ? "green" : undefined} /></div>
              </div>
              <div className="tiny muted mt-2">{t("rem.campaign_progress_note")}</div>
            </Card>
            <Card title={t("rem.tab.tasks")} subtitle={t("rem.campaign_tasks_sub")} icon="list" bodyClass="">
              <DataTable rows={c.task_list} rowKey={(r) => r.id} empty={t("rem.no_tasks")} columns={[
                { key: "cve", header: t("rem.exposure_cve"), render: (r) => r.exposure_id
                  ? <Link to={`/exposures/${r.exposure_id}`} className="mono nowrap">{r.cve_id}</Link> : <span className="tag">{t("rem.free_form")}</span> },
                { key: "title", header: t("rem.task"), render: (r) => <div style={{ maxWidth: 240 }}><Link to={`/remediation/tasks/${r.id}`} className="strong ellipsis"
                  style={{ display: "block" }} title={r.title}>{r.product || r.title}</Link>{r.version && <div className="sub ellipsis">{r.version}</div>}</div> },
                { key: "owner", header: t("common.owner"), render: (r) => <Owner user={r.owner} people={people.data} /> },
                { key: "due", header: t("rem.due_date"), render: (r) => <Due value={r.due_date} overdue={r.overdue} /> },
                { key: "status", header: t("common.status"), render: (r) => <TaskStatus status={r.status} overdue={r.overdue} /> },
                { key: "p", header: t("common.progress"), width: 100, render: (r) => <div className="row" style={{ gap: 6 }}><div className="grow"><Progress value={r.progress} /></div>
                  <span className="small">{r.progress.toFixed(0)}%</span></div> },
                { key: "prio", header: t("common.priority"), render: (r) => <Prio value={r.priority} /> },
              ]} />
            </Card>
          </div>
          <div className="col gap-4">
            <Card title={t("common.details")} icon="info">
              <Kv items={[
                [t("common.owner"), <Owner user={c.owner} people={people.data} />],
                [t("rem.due_date"), c.due_date ? date(c.due_date) : null],
                [t("common.description"), c.description],
                [t("rem.closed_at"), c.closed_at ? dateTime(c.closed_at) : null],
              ]} />
            </Card>
            <Card title={t("common.notes")} icon="edit">
              <Notes notes={c.notes} path={`/remediation/campaigns/${c.id}/notes`} canAdd={manage} onAdded={() => q.refetch()} />
            </Card>
            <Card title={t("rem.history")} icon="clock"><History items={c.history} /></Card>
          </div>
        </div>
        {edit && <CampaignModal initial={c} onClose={() => { setEdit(false); q.refetch(); }} />}
        {newTask && <TaskModal campaignId={c.id} onClose={() => { setNewTask(false); q.refetch(); }} />}
      </>
    )}</Q>
  );
}

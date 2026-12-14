// Shown on the dashboard until both inputs exist: the software catalogue (from the user) and
// vulnerability intelligence (automatic). Makes explicit that the catalogue is the ONLY thing to provide.
import { useQuery } from "@tanstack/react-query";
import { Icon } from "../components/Icon";
import { api, href } from "../lib/api";
import { useAuth } from "../lib/auth";
import { dateTime, num } from "../lib/format";
import { useT } from "../lib/i18n";
import { InventoryUploadButton } from "./assets/InventoryUpload";

interface Fresh {
  intelligence: { bundles_imported: number; bundle_created_at: string | null };
  inventory: { last_success_at: string | null; last_error: string | null; source: string };
}

export function GettingStarted() {
  const t = useT();
  const { can } = useAuth();
  const q = useQuery({ queryKey: ["freshness"], queryFn: () => api.get<Fresh>("/freshness"), refetchInterval: 30_000 });
  const f = q.data;
  if (!f) return null;
  const haveCatalogue = !!f.inventory.last_success_at;
  const haveIntel = f.intelligence.bundles_imported > 0;
  if (haveCatalogue && haveIntel) return null;
  return (
    <section className="card" style={{ marginBottom: 14 }}>
      <div className="card-body col gap-4">
        <div><h2 style={{ margin: 0 }}>{t("gs.title")}</h2><div className="muted small">{t("gs.subtitle")}</div></div>
        <div className={`callout ${haveCatalogue ? "ok" : "info"}`}>
          <Icon name={haveCatalogue ? "check_circle" : "upload"} />
          <div className="grow col" style={{ gap: 6 }}>
            <b>{t("gs.step1")}</b>
            <span className="small">{haveCatalogue ? t("gs.step1_done", { at: dateTime(f.inventory.last_success_at) }) : t("gs.step1_todo")}</span>
            {f.inventory.last_error && <span className="small" style={{ color: "var(--critical-text)" }}>{f.inventory.last_error}</span>}
            <div className="row wrap" style={{ gap: 8 }}>
              {can("bundles.import") && f.inventory.source === "file" && <InventoryUploadButton primary={!haveCatalogue} />}
              <a className="btn" href={href("/assets/inventory/template")} download><Icon name="download" />{t("gs.template")}</a>
            </div>
            <span className="tiny muted">{t("gs.step1_folder")}</span>
          </div>
        </div>
        <div className={`callout ${haveIntel ? "ok" : "info"}`}>
          <Icon name={haveIntel ? "check_circle" : "refresh"} />
          <div className="grow col" style={{ gap: 4 }}>
            <b>{t("gs.step2")}</b>
            <span className="small">{haveIntel ? t("gs.step2_done", { n: num(f.intelligence.bundles_imported), at: dateTime(f.intelligence.bundle_created_at) }) : t("gs.step2_todo")}</span>
          </div>
        </div>
      </div>
    </section>
  );
}

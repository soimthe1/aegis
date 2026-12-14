// All UI strings. Each area file owns a key prefix; `ar` objects are typed against `en`.
import * as common from "./common";
import * as admin from "./areas/admin";
import * as alerts from "./areas/alerts";
import * as assets from "./areas/assets";
import * as bundles from "./areas/bundles";
import * as dashboard from "./areas/dashboard";
import * as exposures from "./areas/exposures";
import * as health from "./areas/health";
import * as mapping from "./areas/mapping";
import * as remediation from "./areas/remediation";
import * as reports from "./areas/reports";
import * as software from "./areas/software";
import * as vulnerabilities from "./areas/vulnerabilities";

const areas = [common, admin, alerts, assets, bundles, dashboard, exposures, health, mapping, remediation, reports,
  software, vulnerabilities];

export const en = Object.assign({}, ...areas.map((a) => a.en)) as typeof common.en & typeof admin.en & typeof alerts.en &
  typeof assets.en & typeof bundles.en & typeof dashboard.en & typeof exposures.en & typeof health.en &
  typeof mapping.en & typeof remediation.en & typeof reports.en & typeof software.en & typeof vulnerabilities.en;
export const ar = Object.assign({}, ...areas.map((a) => a.ar)) as { [K in keyof typeof en]: string };
export type Key = keyof typeof en;

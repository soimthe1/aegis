"""UI strings: English is the key, Arabic the translation. Language comes from the `lang` cookie
(set by the language switch in the top bar). Technical values (ids, hashes, dates, paths) stay as-is."""
from __future__ import annotations

from typing import Callable

LANGS = ("en", "ar")

AR: dict[str, str] = {
    # shell
    "Aegis Feed Gateway": "بوابة تغذية إيجيس",
    "Overview": "نظرة عامة", "Providers": "المصادر", "Bundles": "الحزم", "Jobs": "المهام", "Settings": "الإعدادات",
    "Search CVE, bundle, job": "ابحث عن CVE أو حزمة أو مهمة", "Search": "بحث",
    "Light": "فاتح", "Dark": "داكن", "Theme": "المظهر", "Language": "اللغة",
    "Sign out": "تسجيل الخروج", "Producer": "المنتج", "Environment": "البيئة", "Worker": "العامل",
    "Pending transfer": "بانتظار النقل", "Failed jobs": "مهام فاشلة", "Status": "الحالة",
    "offline bundle contract": "عقد الحزم دون اتصال",
    # provider card
    "Last success": "آخر نجاح", "Last attempt": "آخر محاولة", "Next sync": "المزامنة التالية",
    "schedule disabled": "الجدولة معطلة", "Cursor": "المؤشر", "Baseline sync": "مزامنة الأساس",
    "complete corpus": "المجموعة كاملة", "not complete": "غير مكتملة", "Dataset version": "إصدار البيانات",
    "Records stored": "السجلات المخزنة", "Last run": "آخر تشغيل", "none": "لا يوجد", "Validation": "التحقق",
    "Failures": "الإخفاقات", "consecutive": "متتالية", "total": "الإجمالي", "Last error": "آخر خطأ",
    "Sync now": "زامن الآن", "Retry": "أعد المحاولة", "new": "جديد", "changed": "معدل", "drift": "انحراف",
    "retries": "إعادات", "incremental": "تزايدي", "snapshot": "لقطة", "fixture": "بيانات تجريبية", "live": "مباشر",
    "baseline": "أساس", "delta": "دلتا", "reconcile": "مطابقة", "auto": "تلقائي",
    # statuses
    "healthy": "سليم", "stale": "قديم", "never synced": "لم تتم المزامنة", "failing": "فاشل",
    "ok": "سليم", "missing": "ناقص", "succeeded": "نجح", "failed": "فشل", "running": "قيد التشغيل",
    "queued": "في الانتظار", "dispatched": "مُرسلة", "superseded": "مستبدلة", "building": "قيد الإنشاء",
    "ready": "جاهزة", "valid": "صالح", "invalid": "غير صالح", "unknown": "غير معروف", "recovery": "استرداد",
    "transferred": "منقولة", "alive": "نشط", "no worker": "لا يوجد عامل", "scheduler": "المجدول",
    "kept": "محفوظ", "pruned": "محذوف", "set": "مضبوط", "not set": "غير مضبوط", "none dispatched": "لم تُرسل",
    # overview
    "Baseline": "الأساس", "Latest delta": "أحدث دلتا", "Next delta": "الدلتا التالية",
    "Dispatch readiness": "جاهزية الإرسال", "Jobs and workers": "المهام والعمال", "Recent errors": "أخطاء حديثة",
    "What": "العنصر", "When": "الوقت", "Error": "الخطأ", "bundle": "حزمة", "job": "مهمة",
    "No worker heartbeat - start the worker process.": "لا توجد نبضات من العامل - شغّل عملية العامل.",
    "signing key": "مفتاح التوقيع", "7-Zip": "7-Zip", "dispatch dir": "مجلد الإرسال",
    "nvd data": "بيانات NVD", "kev data": "بيانات KEV", "epss data": "بيانات EPSS",
    "baseline dispatched": "تم إرسال الأساس", "synced": "متزامن", "none yet": "لا يوجد بعد",
    "no complete baseline sync yet": "لا توجد مزامنة أساس كاملة بعد", "s ago": "ث مضت",
    # providers
    "Recent sync runs": "عمليات المزامنة الأخيرة", "Sync run history": "سجل المزامنة", "Actions": "الإجراءات",
    "Jobs run in the worker. \"Sync now\" runs a baseline when no cursor exists, otherwise an incremental sync.":
        "تعمل المهام في العامل. \"زامن الآن\" ينفذ مزامنة أساس إذا لم يوجد مؤشر، وإلا مزامنة تزايدية.",
    "Full baseline sync": "مزامنة أساس كاملة", "Reconcile now": "طابق الآن",
    "Re-fetch the complete corpus? This can take hours.": "إعادة جلب المجموعة كاملة؟ قد يستغرق ذلك ساعات.",
    "Run a reconciliation (re-fetch and compare content hashes)?": "تشغيل المطابقة (إعادة الجلب ومقارنة البصمات)؟",
    "Last reconciliation": "آخر مطابقة", "drift repaired": "انحراف تم إصلاحه", "Overlap": "التداخل",
    "min, windows of at most": "دقيقة، نوافذ بحد أقصى", "days": "يوم", "Recent jobs": "المهام الأخيرة",
    "Stored snapshots": "اللقطات المخزنة", "To state": "الحالة النهائية", "Records": "السجلات", "Size": "الحجم",
    "Fetched": "تاريخ الجلب", "File": "الملف", "Run": "التشغيل", "Provider": "المصدر", "Mode": "النمط",
    "Started": "البدء", "Duration": "المدة", "Window / version": "النافذة / الإصدار", "New": "جديد",
    "Changed": "معدل", "Drift": "انحراف", "Retries": "إعادات", "No runs yet.": "لا توجد عمليات بعد.",
    "unknown provider": "مصدر غير معروف",
    # bundles
    "Generate": "إنشاء", "Generate delta": "إنشاء دلتا", "Delta (even if empty)": "دلتا (حتى لو فارغة)",
    "Generate baseline": "إنشاء أساس", "Generate a delta even if nothing changed?": "إنشاء دلتا حتى لو لم يتغير شيء؟",
    "Generate a full BASELINE bundle? It holds the complete corpus (large) and supersedes bundles not yet transferred.":
        "إنشاء حزمة أساس كاملة؟ تحتوي على المجموعة كاملة (كبيرة) وتستبدل الحزم غير المنقولة.",
    "Running / queued": "قيد التشغيل / في الانتظار", "Recovery delta": "دلتا استرداد",
    "Generate a recovery delta?": "إنشاء دلتا استرداد؟",
    "From sequence (last one production imported)": "من التسلسل (آخر ما استورده الإنتاج)",
    "or from NVD timestamp (UTC)": "أو من طابع وقت NVD (UTC)", "Reason (shown to production)": "السبب (يظهر للإنتاج)",
    "Generate recovery delta": "إنشاء دلتا استرداد",
    "Dispatched bundles the production operator has not yet acknowledged. Transfer them in sequence order.":
        "حزم مُرسلة لم يؤكد مشغل الإنتاج استلامها بعد. انقلها بترتيب التسلسل.",
    "Mark transferred": "تأشير كمنقولة",
    "Only for a split (air-gapped) installation: dispatched bundles not yet carried across. In the standard single-machine setup the manager imports them directly; nothing to do here.":
        "فقط للتثبيت المنفصل (المعزول): حزم مُرسلة لم تُنقل بعد. في الإعداد القياسي على جهاز واحد يستوردها المدير مباشرة؛ لا شيء مطلوب هنا.",
    "History": "السجل", "Seq": "التسلسل", "Prev": "السابق", "Type": "النوع", "Created": "الإنشاء",
    "Archive SHA-256": "SHA-256 للأرشيف", "Key": "المفتاح", "Transferred": "النقل",
    "No bundles yet. The first bundle must be a baseline.": "لا توجد حزم بعد. يجب أن تكون الحزمة الأولى أساسًا.",
    "Bundle": "الحزمة", "Bundle id": "معرّف الحزمة", "Sequence": "التسلسل", "previous": "السابق",
    "Signing key": "مفتاح التوقيع", "Dispatched": "الإرسال", "by": "بواسطة", "Recovery reason": "سبب الاسترداد",
    "Covers sequences": "يغطي التسلسلات", "Provider states": "حالات المصادر", "Coverage": "التغطية",
    "From → to": "من ← إلى", "Version": "الإصدار", "Total": "الإجمالي", "Mod.": "معدل", "Rej.": "مرفوض",
    "Files": "الملفات", "Path": "المسار", "Media type": "نوع الوسائط", "No data files.": "لا توجد ملفات بيانات.",
    "manifest.json (signed)": "manifest.json (موقّع)", "start": "البداية", "bytes": "بايت",
    # jobs
    "all": "الكل", "Workers": "العمال", "Id": "المعرّف", "Kind": "النوع", "Payload": "البيانات",
    "Attempts": "المحاولات", "Run after": "التشغيل بعد", "Finished": "الانتهاء", "By": "بواسطة",
    "Error / result": "الخطأ / النتيجة", "No jobs.": "لا توجد مهام.", "sync": "مزامنة",
    # settings
    "read-only; edit config/config.yaml (config.prod.yaml in production) and restart":
        "للقراءة فقط؛ عدّل config/config.yaml (config.prod.yaml في الإنتاج) ثم أعد التشغيل",
    "Signing": "التوقيع", "Key id": "معرّف المفتاح", "Public key": "المفتاح العام", "Fingerprint": "البصمة",
    "Executable": "الملف التنفيذي", "Paths and files": "المسارات والملفات", "Config loaded": "الإعدادات المحمّلة",
    "Secrets (environment)": "الأسرار (البيئة)", "Values are never shown.": "لا تُعرض القيم أبدًا.",
    "Effective configuration": "الإعدادات الفعلية", "data": "البيانات", "dispatch": "الإرسال", "work": "العمل",
    # login
    "Sign in": "تسجيل الدخول", "Operator sign-in": "دخول المشغل", "User name": "اسم المستخدم", "Password": "كلمة المرور",
    "Invalid user name or password": "اسم المستخدم أو كلمة المرور غير صحيحة",
    "Sign in with your directory account": "سجّل الدخول بحساب الدليل الخاص بك",
    "The directory (Active Directory) is not reachable; try again later": "تعذّر الوصول إلى الدليل (Active Directory)؛ حاول لاحقًا",
    # relative time
    "never": "أبدًا", "d": "يوم", "h": "ساعة", "min": "دقيقة", "s": "ثانية", "in {x}": "خلال {x}", "{x} ago": "منذ {x}",
    # relative time
    "never": "أبدًا", "d": "يوم", "h": "ساعة", "min": "دقيقة", "s": "ثانية", "in {x}": "خلال {x}", "{x} ago": "منذ {x}",
    # system health
    "System health": "صحة النظام", "Checked": "آخر فحص", "Dependency": "التبعية", "Latency": "زمن الاستجابة",
    "Last check": "آخر فحص", "Detail": "التفاصيل", "degraded": "متدهور", "disabled": "معطل", "down": "متوقف",
    "core": "الأساسيات", "sources": "مصادر البيانات", "bundles": "الحزم", "storage": "التخزين",
    "PostgreSQL": "PostgreSQL", "Worker heartbeat": "نبض العامل", "Scheduler": "المجدول",
    "NVD source": "مصدر NVD", "KEV source": "مصدر KEV", "EPSS source": "مصدر EPSS", "Signing key": "مفتاح التوقيع",
    "Data directory": "مجلد البيانات", "Dispatch directory": "مجلد الإرسال", "Work directory": "مجلد العمل",
    "Source endpoints are checked at most once a minute (cached).": "تُفحص نقاط المصادر مرة واحدة في الدقيقة كحد أقصى (مخزنة مؤقتًا).",
    # search
    "Search results": "نتائج البحث", "CVE records": "سجلات CVE", "Status in NVD": "الحالة في NVD",
    "Last modified": "آخر تعديل", "No matches.": "لا توجد نتائج.", "Enter at least 3 characters.": "أدخل 3 أحرف على الأقل.",
    "In KEV": "في KEV", "EPSS score": "درجة EPSS", "yes": "نعم", "no": "لا",
    # notices
    "Sync job #{id} queued": "تمت جدولة مهمة المزامنة رقم {id}", "Job #{id} already queued": "المهمة رقم {id} مجدولة بالفعل",
    "{kind} job #{id} queued": "تمت جدولة مهمة {kind} رقم {id}", "Marked as transferred": "تم التأشير كمنقولة",
    "Bundle is not dispatched or already marked transferred": "الحزمة غير مُرسلة أو مؤشرة كمنقولة مسبقًا",
    "Job #{id} requeued": "أعيدت جدولة المهمة رقم {id}", "Only failed jobs can be retried": "يمكن إعادة المهام الفاشلة فقط",
    "A recovery delta needs a reason": "دلتا الاسترداد تحتاج إلى سبب", "From sequence must be a number": "يجب أن يكون التسلسل رقمًا",
    "From timestamp must be ISO-8601, e.g. 2026-10-01T06:00:00Z": "يجب أن يكون الطابع الزمني ISO-8601، مثل 2026-10-01T06:00:00Z",
    "Give a from sequence or a from timestamp": "أدخل تسلسل بداية أو طابعًا زمنيًا",
}


def translator(lang: str) -> Callable[..., str]:
    table = AR if lang == "ar" else {}

    def _(text: str, **params) -> str:
        out = table.get(text, text)
        return out.format(**params) if params else out

    return _


def lang_of(request) -> str:
    lang = request.cookies.get("lang", "en")
    return lang if lang in LANGS else "en"


def theme_of(request) -> str:
    theme = request.cookies.get("theme", "light")
    return theme if theme in ("light", "dark") else "light"

"""Human-readable delivery only. Never imported by the machine report path."""
import os

from bintra_reporting.contract import active, cli_result

EXECUTION = {
    "completed": ("The tool completed the request.", "أكملت الأداة الطلب."),
    "failed": ("The request failed.", "فشل تنفيذ الطلب."),
    "denied": ("Access was denied.", "رُفض الوصول."),
    "skipped": ("The tool skipped the check.", "تخطّت الأداة الفحص."),
}
COVERAGE = {
    "complete": ("The check covered the requested scope.", "شمل الفحص النطاق المطلوب."),
    "partial": ("The check covered part of the requested scope.", "شمل الفحص جزءاً من النطاق المطلوب."),
    "none": ("The check returned no evidence.", "لم يقدّم الفحص أدلة."),
    "not_applicable": ("This check does not apply.", "لا ينطبق هذا الفحص."),
}
ISSUES = {
    "access_denied": ("The requested operation was denied.", "رُفضت العملية المطلوبة."),
    "empty_result": ("The tool returned an empty object.", "أعادت الأداة كائناً فارغاً."),
    "execution_failed": ("The tool reported an execution error.", "أبلغت الأداة عن خطأ في التنفيذ."),
    "timeout": ("The time limit expired.", "انتهت المهلة المحددة."),
    "sharing_violation": ("A file sharing conflict blocked the request.", "منع تعارض مشاركة الملف تنفيذ الطلب."),
    "lock_violation": ("A lock blocked access to part of the file.", "منع قفل الوصول إلى جزء من الملف."),
    "fault_context_unavailable": ("The instruction context was unavailable.", "لم يتوفر سياق التعليمة عند العطل."),
    "nonzero_exit": ("The process returned a nonzero exit code.", "أعادت العملية رمز خروج غير صفري."),
    "output_limit_exceeded": ("The output exceeded the size limit.", "تجاوزت المخرجات الحد المسموح للحجم."),
    "comparison_input_unavailable": ("At least one comparison input was unavailable.", "تعذّر الحصول على أحد مدخلات المقارنة على الأقل."),
    "skipped": ("The check did not run.", "لم يُنفّذ الفحص."),
    "not_applicable": COVERAGE["not_applicable"],
    "dry_run": ("The tool validated the plan only.", "تحققت الأداة من الخطة فقط."),
    "partial": ("Some requested results are unavailable.", "تعذّر الحصول على بعض النتائج المطلوبة."),
    "unsupported": ("The tool does not support this operation.", "لا تدعم الأداة هذه العملية."),
    "unavailable": ("The requested resource was unavailable.", "لم يتوفر المورد المطلوب."),
    "not_found": ("The search found no match in the checked scope.", "لم يعثر البحث على تطابق ضمن النطاق المفحوص."),
    "elevation_required": ("This check requires additional permissions.", "يتطلب هذا الفحص صلاحيات إضافية."),
    "queued": ("The task is in the queue.", "المهمة في قائمة الانتظار."),
    "running": ("The task is still running.", "المهمة قيد التنفيذ."),
    "stopping": ("The task is stopping.", "يجري إيقاف المهمة."),
    "warning": ("The tool reported a warning.", "أصدرت الأداة تحذيراً."),
    "non_elevated": ("The check used standard permissions.", "استُخدمت صلاحيات عادية للفحص."),
    "capture_start_failed": ("The capture session failed to start.", "تعذّر بدء جلسة الالتقاط."),
    "no_native_events_observed": ("The capture recorded no native ETW events.", "لم تسجّل الجلسة أحداث ETW أصلية."),
    "semantic_similarity_unknown": ("The comparison did not establish semantic similarity.", "لم تُثبت المقارنة التشابه الدلالي."),
    "pe_no_sections": ("The PE header declares zero sections.", "عدد الأقسام المعلن في ترويسة PE يساوي صفراً."),
    "managed_binding_unverified": ("The local check did not verify runtime assembly binding.", "لم يتحقق الفحص المحلي من ربط التجميعات وقت التشغيل."),
    "all_stages_skipped": ("The tool skipped all stages.", "تخطّت الأداة جميع المراحل."),
    "entropy_source_conflict": ("The entropy measurements disagree.", "تعارضت قياسات الإنتروبيا."),
    "status_unknown": ("The producer returned an unrecognized status.", "أعاد المصدر حالة غير معروفة."),
}
OBSERVATIONS = {
    "not_found_locally": ("The local search did not find a required assembly.", "لم يعثر البحث المحلي على أحد التجميعات المطلوبة."),
    "architecture_mismatch": ("A local assembly has an incompatible architecture.", "وجد الفحص تجميعة محلية ذات معمارية غير متوافقة."),
    "local_candidate": ("The local search found a candidate assembly.", "وجد البحث المحلي تجميعة مرشّحة."),
    "toolhelp_module_baseline": ("The tool recorded module snapshots.", "سجّلت الأداة لقطات للوحدات."),
    "etw_native": ("The tool recorded native ETW events.", "سجّلت الأداة أحداث ETW أصلية."),
    "PE_STRUCTURE_ONLY": ("The similarity score covers PE structure only.", "تخص درجة التشابه بنية ملف PE فقط."),
    "static_cil_int32": ("The entry expression predicts the listed integer outputs without execution.", "استُنتجت المخرجات الحسابية من تعبير نقطة الدخول دون تشغيل الملفين."),
    "PE_AND_NATIVE_FUNCTIONS": ("The comparison covered PE structure and native functions.", "شملت المقارنة بنية ملف PE والدوال الأصلية."),
}
LIMITS = {
    "inactivity_not_established": ("Missing events do not establish inactivity.", "غياب الأحداث لا يثبت غياب النشاط."),
    "fault_location_not_cause": ("The fault location alone does not establish the cause.", "موضع العطل وحده لا يثبت سببه."),
    "address_mapping_inferred": ("The file offset mapping is inferred.", "استنتجت الأداة طريقة تحويل العناوين إلى مواضع داخل الملف."),
    "runtime_dependencies_unverified": ("Static imports do not establish runtime dependencies.", "لا تكفي الاستيرادات الساكنة لتحديد تبعيات وقت التشغيل."),
    "behavioral_equivalence_unverified": ("The comparison did not establish equivalent behavior.", "لم تُثبت المقارنة تكافؤ السلوك."),
    "omissions": ("This view omits some data.", "يحذف هذا العرض بعض البيانات."),
}
LANGUAGES = {"en": 0, "ar": 1}


def statements(result, language=None):
    """Generate short claims from codes only. Do not interpolate untrusted prose."""
    language = language or os.getenv("BINTRA_REPORT_LANGUAGE", "en")
    index = LANGUAGES.get(language, 0)
    lines = [EXECUTION[result["execution"]][index], COVERAGE[result["coverage"]][index]]
    for item in result["evidence"]:
        key = item.get("finding", item["source"])
        if key in OBSERVATIONS:
            lines.append(OBSERVATIONS[key][index])
    for item in result["issues"]:
        code = item["code"]
        if code not in ("skipped", "access_denied", "execution_failed", "partial"):
            lines.append(ISSUES[code][index])
    for limit in result.get("limits", ()):
        lines.append(LIMITS[limit][index])
    if result["view"]["omissions"]:
        lines.append(LIMITS["omissions"][index])
    return list(dict.fromkeys(lines))


def markdown(result):
    title = "خلاصة الفحص" if os.getenv("BINTRA_REPORT_LANGUAGE") == "ar" else "Check summary"
    return "## " + title + "\n\n" + "\n".join("- " + line for line in statements(result)) + "\n\n"


def markdown_intro(command, raw, shown=None):
    if not active(command):
        return ""
    return markdown(cli_result(command, raw, shown))

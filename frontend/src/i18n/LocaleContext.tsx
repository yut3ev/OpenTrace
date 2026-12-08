import React, { createContext, useContext, useEffect, useState } from "react";

export type Locale = "en" | "ar";

const AR_DICT: Record<string, string> = {
  // Navigation & Shell
  Overview: "نظرة عامة",
  Console: "منصة البحث",
  Investigations: "التحقيقات",
  Dossier: "ملف الهدف",
  "Social Intel": "استخبارات السوشيال",
  Telegram: "تيليجرام",
  Leaks: "التسريبات",
  "Image OSINT": "بحث الصور والمستندات",
  "Org Surface": "الشركات والنطاقات",
  "Sources & Modules": "المصادر والمحركات",
  Reports: "التقارير",
  "System Health": "صحة النظام",
  Account: "الحساب",
  "Audit log": "سجل التدقيق",
  "API & Tokens": "مفاتيح الـ API",
  Settings: "الإعدادات",
  Workspace: "مساحة العمل",
  Intelligence: "الاستخبارات",
  Catalog: "الفهرس",
  "Search or jump to…": "ابحث أو انتقل إلى…",
  "Sign out": "تسجيل الخروج",

  // Console
  "Launch New Investigation": "بدء تحقيق جديد",
  Quick: "سريع",
  Standard: "قياسي",
  Deep: "عميق",
  Unified: "موحد",
  "Multi-Field": "متعدد الحقول",
  "Target type": "نوع الهدف",
  "Auto-Pivot: OFF": "التتبع التلقائي: متوقف",

  // Image & Document OSINT
  "Visual OSINT Lab": "مختبر الصور والمستندات",
  "Reverse Image Intelligence": "استخبارات الصور العكسية والمستندات",
  "Upload Photo": "رفع صورة",
  "Image URL": "رابط صورة",
  "Document (PDF/Office)": "تحليل مستند (PDF/Word/Excel)",
  "+ New Photo": "+ صورة جديدة",
  Clear: "مسح",
  "Live Visual Matches": "المطابقات البصرية الحية",
  "Reverse Engines": "محركات البحث العكسي",
  "EXIF & Forensics": "بيانات EXIF والتحليل الجنائي",
  "Open Top 4 Engines ↗": "فتح أقوى 4 محركات ↗",
  "Drop an image here or click to upload": "اسحب صورة هنا أو اضغط للرفع",
  "Drop a PDF, DOCX, XLSX or PPTX file here or click to inspect":
    "اسحب ملف PDF أو Word أو Excel هنا أو اضغط لاستخراج بياناته الجنائية",
  "Run Visual Search": "تشغيل البحث البصري",
  "Forensic Fingerprints": "البصمات الجنائية",
  "Platform Origin Detected": "تم اكتشاف مصدر المنصة",
  "Open Original Post / Photo ↗": "فتح الصورة / المنشور الأصلي ↗",

  // Org & Attack Surface Recon
  "Organization & Attack Surface": "الشركات وسطح الهجوم",
  "Organization & Domain Recon Studio": "استطلاع الشركات والنطاقات وسطح الهجوم",
  "Scan Organization": "فحص الشركة / النطاق",
  "Mapping Surface...": "جاري مسح النطاق...",
  "Tech Stack & Security": "التقنيات وترويسات الأمان",
  "DNS, SPF/DMARC & RDAP": "سجلات DNS وSPF/DMARC وRDAP",
  "Target Domain": "النطاق المستهدف",
  "Security Headers Grade": "تقييم الأمان",
  "Subdomains Found": "النطاقات الفرعية",
  "GitHub Public Repos": "مستودعات GitHub",
  "Public Org Members": "أعضاء المؤسسة",
  "CDN / Edge": "الشبكة / CDN",

  // Evidence Drawer
  "Open Profile ↗": "فتح البروفايل ↗",
  "Copy Summary": "نسخ الملخص",
  "Copy URL": "نسخ الرابط",
  "Archive Snapshot (SHA-256)": "حفظ لقطة موثّقة (SHA-256)",
  "Archiving...": "جاري الأرشفة...",
  "Forensic Snapshot Archived": "تم توثيق لقطة الدليل بنجاح",
  "Download Snapshot (.html) ↗": "تحميل اللقطة (.html) ↗",
  "Linked Accounts": "الحسابات والروابط المرتبطة",
  "Extracted Profile Details": "بيانات البروفايل المستخرجة",
  "Verification Metadata": "بيانات التحقق والتدقيق",

  // Reports
  "Export Format": "صيغة التصدير",
  "Included Sections": "الأقسام المضمّنة",
  "Executive PDF (TLP)": "تقرير PDF تنفيذي (TLP)",
  "Custody ZIP (SHA-256)": "حزمة أدلة ZIP (SHA-256)",
};

interface LocaleContextValue {
  locale: Locale;
  isRtl: boolean;
  toggleLocale: () => void;
  setLocale: (l: Locale) => void;
  t: (english: string) => string;
}

const LocaleContext = createContext<LocaleContextValue>({
  locale: "en",
  isRtl: false,
  toggleLocale: () => {},
  setLocale: () => {},
  t: (s) => s,
});

export function LocaleProvider({ children }: { children: React.ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>(() => {
    try {
      return localStorage.getItem("opentrace_locale") === "ar" ? "ar" : "en";
    } catch {
      return "en";
    }
  });

  useEffect(() => {
    document.documentElement.lang = locale;
    document.documentElement.dir = locale === "ar" ? "rtl" : "ltr";
    try {
      localStorage.setItem("opentrace_locale", locale);
    } catch {
      // ignore
    }
  }, [locale]);

  const setLocale = (l: Locale) => setLocaleState(l);
  const toggleLocale = () => setLocaleState((prev) => (prev === "ar" ? "en" : "ar"));
  const t = (english: string) => (locale === "ar" ? AR_DICT[english] || english : english);

  return (
    <LocaleContext.Provider
      value={{ locale, isRtl: locale === "ar", toggleLocale, setLocale, t }}
    >
      {children}
    </LocaleContext.Provider>
  );
}

export function useLocale() {
  return useContext(LocaleContext);
}

import React, { createContext, useContext, useEffect, useState } from "react";

export type Locale = "en" | "ar";

const AR_NAV_LABELS: Record<string, string> = {
  Overview: "نظرة عامة",
  Console: "منصة البحث",
  Investigations: "التحقيقات",
  Dossier: "ملف الهدف",
  "Social Intel": "استخبارات السوشيال",
  Telegram: "تيليجرام",
  Leaks: "التسريبات",
  "Image OSINT": "بحث الصور",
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
  const t = (english: string) => (locale === "ar" ? AR_NAV_LABELS[english] || english : english);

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

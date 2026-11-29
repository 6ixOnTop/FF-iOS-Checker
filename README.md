<div align="center">

# 🛡 CruelsSS — FF iOS Checker

**فاحص آلي لكشف الغش في Free Fire على iOS — بيحلّل تقرير الخصوصية و سجلات التحليلات من جوة تطبيق Scriptable**

**Automated cheat-indicator scanner for Free Fire on iOS — runs inside Scriptable**

![platform](https://img.shields.io/badge/platform-iOS%20%7C%20Scriptable-blue)
![version](https://img.shields.io/badge/version-2.1-brightgreen)
![languages](https://img.shields.io/badge/languages-العربية%20%7C%20English-orange)

[العربية](#-العربية) · [English](#-english)

</div>

---

## 🇪🇬 العربية

### إيه هو؟
سكريبت Scriptable بيحلّل **App Privacy Report** (`.ndjson`) و **سجل الاستخدام** (`xp_amp_app_usage_dnu*.ips`) من جهاز اللاعب، و يطلّع تقرير بالمؤشرات المشبوهة: بروكسي، VPN، تثبيت خارجي، جيلبريك، نسخ Free Fire معدّلة، و سلوك بعد المباراة.

> ⚠️ النتيجة **مؤشرات آلية فقط**. "لا مؤشرات" مش دليل نزاهة، و القرار النهائي للحكم بعد التحقق اليدوي.

### المميزات
| | |
|---|---|
| 🎯 **نافذة المباراة** | بتدخل بداية و نهاية المباراة، و الخطورة بترتفع للي اشتغل أثناءها |
| 🧠 **حكم حسب السياق** | المتصفح مش بيتعامل كبنية غش، و سيرفرات اللعبة الحقيقية مش بتتعلّم |
| 🕵️ **بروكسي تسجيل الدخول** | تطبيق غير Free Fire بيتصل بنطاقات الدخول الخاصة باللعبة |
| 📦 **نسخ معدّلة** | Bundle ID مشابه لـ Free Fire و غير رسمي |
| 🔍 **فحص المضيفات** | DoH + ASN + rDNS + ip-api + probe مع إحصاء التغطية |
| 📊 **سجل الاستخدام** | `roots_installed`، غياب Free Fire، `adamId` فاضي (مش من App Store) |
| ⏱ **بعد المباراة** | إعادة فتح اللعبة، نشاط شبكة، فتح App Store (إعادة تثبيت نسخة نظيفة) |
| 🧩 **سجلات إضافية** | JetsamEvent و crash: مكتبات محقونة، فئة توقيع الكود، عمليات جيلبريك |
| 📡 **فحوصات حية** | مسارات جيلبريك، IP الخروج، WARP (اختياري على جهاز اللاعب) |
| 🧭 **قائمة تحقق يدوية** | 15 بند، والمرتبط بالنتائج بنجمة ★ |
| 🌐 **لغتان** | عربي و إنجليزي بتبديل من التقرير |

### التشغيل
1. ثبّت **[Scriptable](https://apps.apple.com/app/scriptable/id1405459188)** من App Store.
2. أنشئ سكريبت جديد و الصق **المُحمِّل (Loader)**:
```js
const scriptURL = "https://raw.githubusercontent.com/6ixOnTop/FF-iOS-Checker/refs/heads/main/index.js"
const request = new Request(scriptURL)
const scriptContent = await request.loadString()
eval(scriptContent)
```
3. شغّله و اتّبع الخطوات داخل التطبيق.

### تجهيز الملفات (بعد المباراة مباشرة)
1. **تقرير الخصوصية:** الإعدادات ← الخصوصية و الأمان ← تقرير خصوصية التطبيقات ← تشغيل ← **تصدير** (`.ndjson`).
2. **سجل الاستخدام:** الإعدادات ← الخصوصية و الأمان ← التحليلات و التحسينات ← فعّل المشاركة ← **بيانات التحليلات** ← آخر ملف يبدأ بـ `xp_amp_app_usage_dnu` ← مشاركة ← حفظ في الملفات.
3. **اختياري:** آخر `JetsamEvent` و أي crash log لـ Free Fire.

### طريقة القراءة
| الحكم | المعنى |
|---|---|
| 🔴 مؤشرات غش | مؤشر مؤكد (proxy / جيلبريك / نسخة معدّلة / بنية غش معروفة) |
| 🟠 اشتباه قوي | مؤشرات جدية تحتاج تأكيد يدوي |
| 🟡 مراجعة يدوية | إشارات تحتاج قرار بشري |
| 🟢 لا مؤشرات | مفيش مطابقة — راجع التغطية و القائمة اليدوية |

### نصايح للحكم
- صدّر التقرير **فورًا** بعد المباراة، من غير ما يتقفل التقرير أو يتشغّل وضع الطيران.
- خلّي اللاعب **يسجّل شاشته** طول الفحص.
- البروكسي اليدوي على Wi-Fi مبيسيبش أثر تقريبًا → نفّذ بنود القائمة اليدوية.

---

## 🇬🇧 English

### What is it?
A Scriptable script that analyses the player's **App Privacy Report** (`.ndjson`) and **analytics usage log** (`xp_amp_app_usage_dnu*.ips`) and produces a report of cheat indicators: proxies, VPNs, sideloading, jailbreaks, modded Free Fire clones, and after-match behaviour.

> ⚠️ Results are **automated indicators only**. "Nothing found" is not proof of fair play; the referee decides after manual verification.

### Features
- **Match window** — enter the match start/end; in-match activity raises severity.
- **Context-aware verdicts** — browser traffic isn't treated as cheat infrastructure; real Garena game servers aren't flagged.
- **Proxy login bypass** — a non-Free-Fire app calling Free Fire login hosts.
- **Modded clones** — unofficial Free Fire bundle IDs.
- **Host scoring** — DoH + ASN (Team Cymru) + rDNS + ip-api + probe, with lookup-coverage stats.
- **Usage log** — `roots_installed`, Free Fire missing, empty `adamId` (not from the App Store).
- **After the match** — relaunch, network activity, App Store opened (clean reinstall).
- **Extra logs** — JetsamEvent / crash: injected dylibs, code-signing category, jailbreak processes.
- **Live checks** *(optional)* — jailbreak paths, current egress IP, WARP.
- **Manual checklist** — 15 items; relevant ones are starred.
- **Arabic / English** — switch inside the report.

### Install
1. Install [Scriptable](https://apps.apple.com/app/scriptable/id1405459188).
2. Create a script with the loader above.
3. Run it and follow the on-screen steps.

### Preparing the files (right after the match)
1. **Privacy report:** Settings → Privacy & Security → App Privacy Report → turn on → **Export** (`.ndjson`).
2. **Usage log:** Settings → Privacy & Security → Analytics & Improvements → enable sharing → **Analytics Data** → latest `xp_amp_app_usage_dnu*` → Share → Save to Files.
3. **Optional:** the latest `JetsamEvent` and any Free Fire crash log.

### Verdicts
| Verdict | Meaning |
|---|---|
| 🔴 Cheat indicators found | Confirmed proxy / jailbreak / modded client / known cheat infrastructure |
| 🟠 Strong suspicion | Serious indicators; confirm manually |
| 🟡 Needs manual review | Signals needing a human decision |
| 🟢 No indicators | No rule matched — check coverage and the manual list |

### Notes for the referee
- Export **immediately** after the match; don't toggle the report or use Airplane mode.
- Have the player **screen-record** the whole check.
- A manual Wi-Fi proxy leaves almost no trace — do the manual checklist.

---

## 🧱 Developer notes
- The loader runs the file with `eval`, so: **no top-level `await`**, and don't declare `scriptURL`, `request`, `scriptContent` or `alert` at the top level. The script ends with `main().catch(...)`.
- Only Arabic and English are supported (`Device.language()` decides the default).
- Tested in Node with mocked Scriptable globals (clean case, cheat case, invalid files, offline, i18n key completeness) and rendered in Chromium at 390px. **Not yet validated across many real devices** — please report false positives.

## 📜 License / Credits
Original project by **CRUELS · 6ix**. For fair-play checking only — don't use it to harass players.

// KellerSS — iOS Scanner (Arabic / English)
// Scriptable script: analyzes App Privacy Report (.ndjson) + analytics (.ips)

const DEVICE_LANG = (Device.language() || "en").toLowerCase().substring(0, 2)
const LANG = DEVICE_LANG === "ar" ? "ar" : "en"

// ───────────────────────── Native UI strings ─────────────────────────
const UI = {
  ar: {
    speak: {
      start: "جاري التحليل، انتظر حتى ينتهي.",
      half: "الفحص وصل إلى خمسين بالمئة. انتظر قليلا.",
      probe: "الفحص وصل إلى تسعين بالمئة. أوشك على الانتهاء.",
      done: "انتهى الفحص. راجع النتائج بعناية.",
    },
    next: "فهمت، التالي ←", cancel: "إلغاء", ok: "حسنًا", skip: "تخطي", error: "خطأ",
    s1t: "📋 الخطوة 1 من 3 — تقرير الخصوصية",
    s1m: "اذهب إلى:\n\nالإعدادات ← الخصوصية والأمان ← تقرير خصوصية التطبيقات\n\nمرّر لأسفل واضغط \"تشغيل تقرير خصوصية التطبيقات\"\n\nثم اضغط \"تصدير تقرير خصوصية التطبيقات\" واحفظ ملف .ndjson في أي مكان (الملفات، iCloud...).",
    s2t: "📊 الخطوة 2 من 3 — بيانات التحليلات",
    s2m: "اذهب إلى:\n\nالإعدادات ← الخصوصية والأمان ← التحليلات والتحسينات\n\nفعّل:\n• مشاركة تحليلات iPhone\n• مشاركة تحليلات iCloud\n• المشاركة مع المطورين\n\nثم ارجع واضغط \"بيانات التحليلات\"\nمرّر لأسفل واختر أحدث ملف يبدأ بـ\n\"xp_amp_app_usage_dnu\"\n\nافتح الملف ← أيقونة المشاركة ← حفظ في الملفات.",
    s3t: "✅ الخطوة 3 من 3 — اختيار الملفات",
    s3m: "اختر الآن الملفين المحفوظين.\n\nيمكنك اختيارهما بأي ترتيب — سيتم التعرف عليهما تلقائيًا.\n\n📋 App_Privacy_Report.ndjson\n📊 xp_amp_app_usage_dnu*.ips",
    pick1: "اختيار الملف 1",
    f2t: "الملف 2", f2m: "اختر الملف الثاني (أو تخطَّ لتحليل الأول فقط).", pick2: "اختيار الملف 2",
    readErr: "تعذّرت قراءة الملف 1.",
    sameT: "ملفان من نفس النوع",
    sameNd: "يبدو أن الملفين تقرير خصوصية. اختر ملف xp_amp_app_usage_dnu*.ips كملف ثانٍ.",
    sameIps: "يبدو أن الملفين بيانات تحليلات. اختر App_Privacy_Report.ndjson كملف أول.",
    unkT: "ملف غير معروف",
    unkM: "تعذّر تحديد نوع الملفات.\n\nتأكد أنك اخترت:\n• App_Privacy_Report.ndjson\n• xp_amp_app_usage_dnu*.ips",
    missT: "تقرير الخصوصية مفقود",
    missM: "ملف App_Privacy_Report.ndjson مطلوب.\n\nالإعدادات ← الخصوصية ← تقرير خصوصية التطبيقات ← تصدير",
    invT: "تقرير خصوصية غير صالح",
    invHint: "\n\nصدّره من: الإعدادات ← الخصوصية ← تقرير خصوصية التطبيقات ← تصدير",
    vEmpty: "الملف فارغ أو بلا مدخلات صالحة.",
    vNoNet: "لا توجد مدخلات شبكة أو وصول.\nهذا لا يبدو تقرير خصوصية تطبيقات صالحًا.",
    vNoBundle: "لا يوجد bundleID.\nقد يكون الملف تالفًا أو معدّلًا.",
    vNoTs: "لا يوجد طابع زمني.\nقد يكون الملف تالفًا أو معدّلًا.",
    vBadTs: "الطوابع الزمنية خارج النطاق المتوقع.\nقد يكون الملف قد تم التلاعب به.",
    vFewNet: "كثير من مدخلات الشبكة بلا نطاق/bundleID.\nقد يكون الملف قد تم التلاعب به.",
  },
  en: {
    speak: {
      start: "Analyzing, please wait for it to finish.",
      half: "Scanner at fifty percent. Please wait a little longer.",
      probe: "Scanner at ninety percent. Almost done.",
      done: "Check finished. Analyze the results carefully.",
    },
    next: "Got it, next →", cancel: "Cancel", ok: "OK", skip: "Skip", error: "Error",
    s1t: "📋 Step 1 of 3 — Privacy Report",
    s1m: "Go to:\n\nSettings → Privacy & Security → App Privacy Report\n\nScroll to the bottom and tap\n\"Turn On App Privacy Report\"\n\nThen tap\n\"Export App Privacy Report\"\nand save the .ndjson file anywhere (Files, iCloud, etc).",
    s2t: "📊 Step 2 of 3 — Analytics Data",
    s2m: "Go to:\n\nSettings → Privacy & Security → Analytics & Improvements\n\nEnable:\n• Share iPhone Analytics\n• Share iCloud Analytics\n• Share with App Developers\n\nThen go back and tap\n\"Analytics Data\"\nScroll to the bottom and select the latest file starting with\n\"xp_amp_app_usage_dnu\"\n\nTap the file → Share icon → Save to Files.",
    s3t: "✅ Step 3 of 3 — Select Files",
    s3m: "Now select the 2 saved files.\n\nYou can select them in any order — the script detects them automatically.\n\n📋 App_Privacy_Report.ndjson\n📊 xp_amp_app_usage_dnu*.ips",
    pick1: "Select file 1",
    f2t: "File 2", f2m: "Select the second file (or skip to analyze only the first).", pick2: "Select file 2",
    readErr: "Could not read file 1.",
    sameT: "Same type files",
    sameNd: "Both files look like App Privacy Reports. Select an xp_amp_app_usage_dnu*.ips file as the second file.",
    sameIps: "Both files look like analytics data. Select an App_Privacy_Report.ndjson as the first file.",
    unkT: "Unrecognized file",
    unkM: "Could not identify the file types.\n\nMake sure you selected:\n• App_Privacy_Report.ndjson\n• xp_amp_app_usage_dnu*.ips",
    missT: "Missing App Privacy Report",
    missM: "The App_Privacy_Report.ndjson file is required.\n\nSettings → Privacy → App Privacy Report → Export",
    invT: "Invalid App Privacy Report",
    invHint: "\n\nExport it from: Settings → Privacy → App Privacy Report → Export",
    vEmpty: "File is empty or has no valid entries.",
    vNoNet: "No network or access entries found.\nThis does not look like a valid App Privacy Report.",
    vNoBundle: "No bundleID found.\nThe file may be corrupted or modified.",
    vNoTs: "No timestamp found.\nThe file may be corrupted or modified.",
    vBadTs: "Timestamps outside the expected range.\nThe file may have been tampered with.",
    vFewNet: "Many network entries lack domain/bundleID.\nThe file may have been tampered with.",
  },
}
const U = UI[LANG]

// ───────────────────────── Detection data ─────────────────────────
// Hosting / VPS providers (matched as whole words, not substrings)
const VPS_HOSTING_KEYWORDS = [
  "hostinger", "hstgr", "locaweb", "kinghost", "umbler", "hostgator", "uol host", "uolhost",
  "redehost", "brasileirohost", "dialhost", "serverspace", "melhorhospedagem", "masterweb",
  "superdominios", "plankton", "digitalocean", "linode", "akamai", "vultr", "hetzner", "ovh",
  "ovhcloud", "contabo", "ionos", "godaddy", "siteground", "cloudways", "amazon", "aws",
  "amazonaws", "google cloud", "googlecloud", "microsoft azure", "azure", "alibaba cloud",
  "alibabacloud", "tencent cloud", "tencentcloud", "choopa", "psychz", "m247", "serverius",
  "frantech", "buyvm", "sharktech", "quadranet", "nexeon", "servermania", "hostwinds",
  "racknerd", "dedipath", "spartanhost", "tsohost", "fasthosts", "multacom", "fdcservers",
  "fdc servers", "leaseweb", "colocation america", "b2 net", "path.net", "datacamp", "tzulo",
  "coresite",
]
const VPS_REGEXES = VPS_HOSTING_KEYWORDS.map(kw => ({
  kw, re: new RegExp("(^|[^a-z0-9])" + kw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "([^a-z0-9]|$)"),
}))

const CHEAT_PROXY_ASN = {
  "AS35916": "Multacom (cheat proxy LA)",
  "AS47583": "Hostinger International (cheat proxy BR)",
  "AS60781": "LeaseWeb Netherlands",
  "AS28753": "LeaseWeb Deutschland",
  "AS16276": "OVH SAS",
  "AS14061": "DigitalOcean",
  "AS20473": "Choopa / Vultr",
  "AS8100": "QuadraNet",
  "AS40065": "Cnservers / FDC Servers",
  "AS53667": "FranTech Solutions",
  "AS395954": "Leaseweb USA",
  "AS13335": "Cloudflare (CDN/Proxy)",
  "AS209": "CenturyLink / Lumen",
  "AS7203": "Sharktech",
}

const RDNS_HOSTING_PATTERNS = [
  "hstgr.cloud", "staticip", "srv.", "vps.", "cloud.", "host.", "server.", "dedicated.",
  ".kinghost.net", ".locaweb.com.br", ".umbler.net", ".hostgator.com.br",
  ".digitalocean.com", ".vultr.com", ".linode.com", ".hetzner.com", ".contabo.net",
]

// bundleId: [name, kind, ipsOnly?]
// kinds: mitm | vpn | jb | sideload | tools | dev | other
const APPS = {
  "com.touchingapp.potatsolite": ["PotatsoLite", "mitm"],
  "com.touchingapp.potatso": ["Potatso", "mitm"],
  "com.monite.proxyff": ["ProxyFF", "mitm"],
  "com.shadowrocket.Shadowrocket": ["Shadowrocket", "mitm"],
  "com.liguangming.Shadowrocket": ["Shadowrocket (alt)", "mitm"],
  "com.nssurge.inc.surge-ios": ["Surge", "vpn"],
  "com.luo.quantumultx": ["Quantumult X", "vpn"],
  "group.com.luo.quantumult": ["Quantumult", "vpn"],
  "com.github.shadowsocks": ["Shadowsocks", "vpn"],
  "com.netease.trojan": ["Trojan", "vpn"],
  "com.hiddify.app": ["Hiddify", "vpn"],
  "com.karing.app": ["Karing", "vpn"],
  "com.metacubex.ClashX": ["ClashX", "vpn"],
  "com.ssrss.Ssrss": ["SSR", "vpn"],
  "com.adguard.ios.AdguardPro": ["AdGuard Pro", "vpn"],
  "com.privateinternetaccess.ios": ["PIA VPN", "vpn"],
  "com.anonymousiphone.detoxme": ["Detox", "vpn"],
  "com.futureland.vpnmaster": ["VPN Master", "vpn"],
  "com.cloudflare.1dot1dot1dot1": ["Cloudflare 1.1.1.1 (WARP)", "vpn"],
  "io.nextdns.NextDNS": ["NextDNS", "vpn", true],
  "com.opa334.dopamine": ["Dopamine", "jb"],
  "org.coolstar.sileo": ["Sileo", "jb"],
  "org.coolstar.odyssey": ["Odyssey", "jb"],
  "com.electrateam.unc0ver": ["unc0ver", "jb"],
  "com.tihmstar.checkra1n": ["checkra1n", "jb"],
  "org.taurine.jailbreak": ["Taurine", "jb"],
  "xyz.palera1n.palera1n": ["palera1n", "jb"],
  "com.opa334.TrollStore": ["TrollStore", "jb"],
  "com.opa334.TrollStoreHelper": ["TrollStoreHelper", "jb"],
  "com.opa334.trolldecrypt": ["TrollDecrypt", "jb"],
  "com.opa334.trollfools": ["TrollFools", "jb"],
  "xyz.willy.Zebra": ["Zebra", "jb"],
  "com.cydia.Cydia": ["Cydia", "jb"],
  "live.cclerc.geranium": ["Geranium", "jb"],
  "com.rileytestut.AltStore": ["AltStore", "sideload"],
  "com.altstore.altstoreclassic": ["AltStore Classic", "sideload"],
  "com.sideloadly.sideloadly": ["Sideloadly", "sideload"],
  "com.esign.ios": ["ESign", "sideload"],
  "com.esign.esign": ["ESign (alt)", "sideload"],
  "com.apple.TestFlight": ["TestFlight", "sideload", true],
  "com.iosgods.iosgods": ["iOSGods", "tools"],
  "com.gbox.pubg": ["GBox", "tools"],
  "com.tigisoftware.Filza": ["Filza", "tools"],
  "com.tigisoftware.FilzaFree": ["Filza Free", "tools"],
  "app.ish.iSH": ["iSH", "tools"],
  "com.apple.dt.Xcode": ["Xcode", "dev"],
  "com.apple.Preferences.Developer": ["Developer settings", "dev"],
  "com.apple.developer": ["Apple developer profile", "dev"],
  "developer.apple.wwdc-Release": ["Apple Developer app", "dev", true],
  "com.septudio.SSHClientLite": ["SSH Client Lite", "other"],
  "com.shpion.cleaner": ["Spion Cleaner", "other"],
  "com.ifunbox.ifunbox": ["iFunBox", "other"],
  "com.limneos.adprivacy": ["AdPrivacy", "other"],
  "com.jjcm.nomoread": ["NoMoreAd", "other"],
}
const KIND_CATEGORY = { mitm: "critical", jb: "critical", sideload: "critical", tools: "critical", vpn: "vpn", dev: "developer", other: "warning" }

const SUSPICIOUS_TLDS = [
  ".site", ".store", ".netlify.app", ".xyz", ".pw", ".top", ".click", ".bid", ".win",
  ".stream", ".download", ".icu", ".gq", ".cf", ".ml", ".ga", ".tk", ".monster", ".fun",
  ".rest", ".bar", ".lol",
]
// Substring match in first label
const STRONG_WORDS = ["cheat", "hack", "bypass", "mitm", "inject", "spoof", "crack", "exploit", "payload"]
// Exact token match in first label (avoids "gateway", "forwarding", etc.)
const WEAK_WORDS = ["proxy", "vpn", "socks", "relay", "forward", "gate", "tunnel"]

const SAFE_SUFFIXES = [
  "apple.com", "icloud.com", "mzstatic.com", "google.com", "googleapis.com", "gstatic.com",
  "amazon.com", "microsoft.com", "akamaiedge.net", "cloudfront.net", "fastly.net", "aaplimg.com",
]
const PROBE_SAFE_SUBSTR = ["apple.com", "icloud.com", "google.com", "googleapis.com", "gstatic.com",
  "amazon.com", "microsoft.com", "iphone", "localhost", "akamai", "cloudfront", "fastly", "edgekey", "aaplimg"]

const IGNORED_BUNDLES = new Set(["com.hammerandchisel.discord", "com.zhiliaoapp.musically"])

const FALSE_POSITIVE_IPS = new Set([
  "104.29.152.79", "104.29.152.107", "92.223.118.254", "23.221.214.168", "23.192.36.217",
  "54.69.69.125", "104.29.152.189", "104.29.137.146", "104.29.155.56", "104.29.137.203",
  "104.29.155.129", "104.29.137.125", "104.29.158.97", "104.29.152.95", "104.29.153.53",
  "104.29.159.185", "104.29.157.123", "104.29.152.27", "104.29.157.107", "104.29.137.16",
  "104.29.152.164", "104.29.137.53", "104.29.135.227", "104.29.158.139", "104.29.152.157",
  "104.29.156.174", "104.29.156.24", "104.29.154.91", "104.29.155.27", "104.29.156.120",
  "104.29.137.112",
])

const FF_PROXY_LOGIN_DOMAINS = new Set([
  "version.ffmax.purplevioleto.com", "version.ggwhitehawk.com", "loginbp.ggpolarbear.com",
  "gin.freefiremobile.com", "100067.connect.garena.com", "100067.msdk.garena.com",
  "client.us.freefiremobile.com", "client.sea.freefiremobile.com",
  "sacnetwork.ggblueshark.com", "sacevent.ggblueshark.com",
])
const FF_LEGIT_CALLERS = new Set(["com.dts.freefireth", "com.dts.freefiremax"])

const KNOWN_CHEAT_INFRA = {
  "46.202.145.85": "Fatality Cheats — confirmed server",
  "fatalitycheats.xyz": "Fatality Cheats — official cheat domain",
  "anubisw.online": "Confirmed cheat server — Free Fire",
  "api.baontq.xyz": "Confirmed cheat API — Free Fire",
  "version.ffmax.purplevioleto.com": "Modified Free Fire MAX — confirmed cheat",
  "version.ggwhitehawk.com": "White Hawk cheat — confirmed server",
  "loginbp.ggpolarbear.com": "Polar Bear cheat — confirmed server",
}

const IPS_KEYWORDS = [
  "filza", "esign", "gbox", "sideload", "dopamine", "sileo", "trollstore", "trolldecrypt",
  "trollfools", "trollhelper", "spoofer", "cleaner", "unc0ver", "checkra1n", "jailbreak",
  "cydia", "zebra", "altstore", "iosgods", "geranium", "potatso", "shadowrocket", "surge",
  "quantumult", "hiddify", "shadowsocks", "trojan", "karing", "proxyff", "netlify", "cheat",
  "hack", "bypass", "inject", "tweak", "substrate", "substitute", "libhooker",
]

const FF_LOGIN_SECONDARY = {
  "twitter.com": "tw", "api.twitter.com": "tw",
  "oauth2.googleapis.com": "gm", "accounts.google.com": "gm", "apis.google.com": "gm",
  "api.vk.com": "vk", "login.vk.com": "vk",
}

// ───────────────────────── Helpers ─────────────────────────
function wait(ms) { return new Promise(resolve => Timer.schedule(ms, false, resolve)) }

async function pool(items, size, fn) {
  let out = new Array(items.length), i = 0
  async function worker() { while (i < items.length) { let k = i++; out[k] = await fn(items[k]) } }
  await Promise.all(Array.from({ length: Math.min(size, items.length) }, worker))
  return out
}

function isSafeDomain(d) { return SAFE_SUFFIXES.some(s => d === s || d.endsWith("." + s)) }

function domainFlag(domain) {
  let d = (domain || "").toLowerCase()
  if (!d || isSafeDomain(d)) return null
  for (let tld of SUSPICIOUS_TLDS) if (d.endsWith(tld)) return { c: "tld", a: [tld] }
  let label = d.split(".")[0]
  for (let w of STRONG_WORDS) if (label.includes(w)) return { c: "word", a: [w] }
  let tokens = label.split(/[^a-z0-9]+/)
  for (let w of WEAK_WORDS) if (tokens.includes(w)) return { c: "word", a: [w] }
  return null
}

// ───────────────────────── Parsing ─────────────────────────
function parseNdjson(content) {
  let trimmed = content.trim()
  if (trimmed.startsWith("[")) { try { return JSON.parse(trimmed) } catch (e) {} }
  return trimmed.split("\n").map(l => l.trim()).filter(Boolean)
    .map(l => { try { return JSON.parse(l) } catch (e) { return null } }).filter(Boolean)
}

function parseIpsFile(content) {
  try {
    let lines = content.trim().split("\n").map(l => l.trim()).filter(Boolean)
    let headerLine = lines.find(l => l.startsWith("{"))
    let dataLine = lines.find(l => l.startsWith("["))
    let header = null, entries = []
    try { header = headerLine ? JSON.parse(headerLine) : null } catch (e) {}
    try { entries = dataLine ? JSON.parse(dataLine) : [] } catch (e) {}
    return { header, entries }
  } catch (e) { return { header: null, entries: [] } }
}

function looksLikePrivacyReport(c) {
  let s = c.trim().slice(0, 500)
  return s.includes("networkActivity") || s.includes("bundleID") || s.includes("timeStamp")
}
function looksLikeUsageFile(c) {
  let s = c.trim().slice(0, 300)
  return s.includes("xp_amp_app_usage") || s.includes("roots_installed") || s.includes("usageClientId")
}

function validateReport(entries) {
  if (!entries || entries.length === 0) return { ok: false, reason: U.vEmpty }
  let hasNet = entries.some(e => e.type === "networkActivity")
  let hasAccess = entries.some(e => e.type === "access")
  if (!hasNet && !hasAccess) return { ok: false, reason: U.vNoNet }
  if (!entries.some(e => e.bundleID || (e.accessor && e.accessor.identifier))) return { ok: false, reason: U.vNoBundle }
  if (!entries.some(e => e.timeStamp)) return { ok: false, reason: U.vNoTs }
  let ts = entries.map(e => e.timeStamp).filter(Boolean)
  let valid = ts.filter(t => { let y = parseInt(t.slice(0, 4)); return y >= 2020 && y <= 2030 })
  if (valid.length < ts.length * 0.5) return { ok: false, reason: U.vBadTs }
  let net = entries.filter(e => e.type === "networkActivity")
  if (net.length > 0 && net.filter(e => e.domain && e.bundleID).length < net.length * 0.3) return { ok: false, reason: U.vFewNet }
  return { ok: true }
}

// ───────────────────────── Analytics (.ips) ─────────────────────────
function isFFClone(bid) {
  let b = bid.toLowerCase()
  if (FF_LEGIT_CALLERS.has(bid)) return false
  return b.startsWith("com.dts.freefire") || b.includes("freefir")
}

function analyzeIps(parsed) {
  let results = [], seen = new Set()
  for (let e of parsed.entries || []) {
    let bid = e.bundleId || ""
    if (!bid || seen.has(bid)) continue
    seen.add(bid)
    let reason = null, category = "warning"
    if (APPS[bid]) {
      reason = { c: "app", a: [APPS[bid][0], APPS[bid][1]] }
      category = KIND_CATEGORY[APPS[bid][1]]
    } else if (isFFClone(bid)) {
      reason = { c: "clone", a: [] }
      category = "critical"
    } else if (!bid.startsWith("com.apple.")) {
      let low = bid.toLowerCase()
      let kw = IPS_KEYWORDS.find(k => low.includes(k))
      if (kw) reason = { c: "kw", a: [kw] }
    }
    if (reason) results.push({
      bundleId: bid, version: e.shortAppVersion || "?", eventType: e.eventType || "?",
      count: e.count || 0, reason, category,
    })
  }
  const order = { critical: 0, vpn: 1, warning: 2, developer: 3 }
  return results.sort((a, b) => order[a.category] - order[b.category])
}

// ───────────────────────── IP lookup ─────────────────────────
const FIELDS = "status,country,city,isp,org,hosting,proxy,query,reverse,as"

// ip-api.com free tier: HTTP only, batch endpoint limited to ~15 requests/min
async function lookupBatch(targets) {
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      let req = new Request("http://ip-api.com/batch?fields=" + FIELDS)
      req.method = "POST"
      req.body = Data.fromString(JSON.stringify(targets))
      req.headers = { "Content-Type": "application/json" }
      req.timeoutInterval = 15
      let res = await req.loadJSON()
      if (Array.isArray(res)) return res
    } catch (e) {}
    await wait(5000)
  }
  return null
}

function classifyIP(info, domain) {
  let reasons = [], severity = null
  let df = domainFlag(domain)
  if (df) { severity = "HIGH"; reasons.push(df) }
  if (info.hosting) { severity = "HIGH"; reasons.push({ c: "vps", a: [info.isp] }) }
  if (info.proxy) { severity = "HIGH"; reasons.push({ c: "proxy", a: [] }) }

  let asn = (info.as || "").split(" ")[0].toUpperCase()
  if (CHEAT_PROXY_ASN[asn]) {
    if (asn === "AS13335") {
      if (/^[\d.:]+$/.test(domain || "")) { severity = "HIGH"; reasons.push({ c: "cfdirect", a: [asn] }) }
    } else {
      severity = "HIGH"; reasons.push({ c: "asn", a: [asn, CHEAT_PROXY_ASN[asn]] })
    }
  }

  let rdns = (info.reverse || "").toLowerCase()
  if (rdns) {
    if (RDNS_HOSTING_PATTERNS.some(p => rdns.includes(p))) {
      severity = severity || "HIGH"; reasons.push({ c: "rdns", a: [info.reverse] })
    }
    if (/^srv\d+\.hstgr\.cloud$/.test(rdns)) {
      severity = "HIGH"; reasons.push({ c: "hostinger", a: [info.reverse] })
    }
  } else if (info.hosting) {
    reasons.push({ c: "nordns", a: [] })
  }

  let blob = ((info.org || "") + " " + (info.isp || "") + " " + (info.as || "")).toLowerCase()
  let hit = VPS_REGEXES.find(x => x.re.test(blob))
  if (hit) { severity = severity || "MEDIUM"; reasons.push({ c: "org", a: [hit.kw] }) }

  return { severity, reasons }
}

async function probeHost(domain) {
  let low = domain.toLowerCase()
  if (PROBE_SAFE_SUBSTR.some(s => low.includes(s))) return null
  let result = { status: null, banner: null, online: false, strong: false }
  const STRONG_BANNERS = ["mitmproxy", "squid", "haproxy", "proxy error", "bad gateway"]
  for (let scheme of ["https", "http"]) {
    try {
      let req = new Request(scheme + "://" + domain)
      req.timeoutInterval = 6
      req.allowInsecureRequest = true
      let body = await req.loadString()
      result.online = true
      let resp = req.response || {}
      result.status = resp.statusCode || 0
      let headers = resp.headers || {}
      let server = (headers["Server"] || headers["server"] || "").toLowerCase()
      let combined = server + " " + (body || "").slice(0, 600).toLowerCase()
      if (server) result.banner = server.split("/")[0].trim()
      let sb = STRONG_BANNERS.find(b => combined.includes(b))
      if (sb) { result.banner = result.banner || sb; result.strong = true }
      if ([400, 403, 502, 504].includes(result.status)) result.strong = true
      break
    } catch (e) { result.online = false }
  }
  return result
}

// ───────────────────────── Main analysis ─────────────────────────
async function analyze(entries, ipsBundles) {
  let netEntries = entries.filter(e => e.type === "networkActivity")

  let domainHits = {}, domainBundles = {}
  for (let e of netEntries) {
    if (IGNORED_BUNDLES.has(e.bundleID)) continue
    let d = e.domain || ""
    if (!d) continue
    domainHits[d] = (domainHits[d] || 0) + (e.hits || 1)
    if (!domainBundles[d]) domainBundles[d] = new Set()
    domainBundles[d].add(e.bundleID || "?")
  }
  let allDomains = Object.keys(domainHits).sort((a, b) => domainHits[b] - domainHits[a])
  console.log("Unique domains: " + allDomains.length)

  let allBundles = new Set()
  for (let e of netEntries) if (e.bundleID && !IGNORED_BUNDLES.has(e.bundleID)) allBundles.add(e.bundleID)

  // Cheat / proxy / jailbreak apps seen in network traffic
  function appStats(bid) {
    let es = netEntries.filter(e => e.bundleID === bid)
    return {
      hits: es.reduce((s, e) => s + (e.hits || 1), 0),
      domains: [...new Set(es.map(e => e.domain).filter(Boolean))],
    }
  }
  let cheatAppFindings = []
  for (let bid of allBundles) if (isFFClone(bid)) cheatAppFindings.push({ bundleID: bid, name: null, kind: "clone", ...appStats(bid) })
  for (let [bid, [name, kind, ipsOnly]] of Object.entries(APPS)) {
    if (ipsOnly || !allBundles.has(bid)) continue
    cheatAppFindings.push({ bundleID: bid, name, kind, ...appStats(bid) })
  }

  // FF login/version domains called by a non-FF app (proxy intercepting login)
  let ffLegitSeen = new Set()
  for (let e of netEntries) {
    let d = (e.domain || "").toLowerCase()
    if (FF_LEGIT_CALLERS.has(e.bundleID || "") && FF_PROXY_LOGIN_DOMAINS.has(d)) ffLegitSeen.add(d)
  }
  let proxyLoginMap = {}
  for (let e of netEntries) {
    let d = (e.domain || "").toLowerCase(), bid = e.bundleID || ""
    if (!bid || FF_LEGIT_CALLERS.has(bid) || IGNORED_BUNDLES.has(bid)) continue
    if (!FF_PROXY_LOGIN_DOMAINS.has(d) || ffLegitSeen.has(d)) continue
    let o = proxyLoginMap[d] || (proxyLoginMap[d] = { domain: e.domain, bundles: new Set(), hits: 0 })
    o.bundles.add(bid); o.hits += (e.hits || 1)
  }
  let proxyLoginFindings = Object.values(proxyLoginMap).map(o => ({ domain: o.domain, bundles: [...o.bundles], hits: o.hits }))

  // Known cheat infrastructure
  let knownMap = {}
  for (let e of netEntries) {
    let d = (e.domain || "").toLowerCase(), bid = e.bundleID || ""
    for (let [ind, desc] of Object.entries(KNOWN_CHEAT_INFRA)) {
      let il = ind.toLowerCase()
      if (d !== il && !d.endsWith("." + il)) continue
      if (FF_PROXY_LOGIN_DOMAINS.has(il) && FF_LEGIT_CALLERS.has(bid)) continue
      let k = knownMap[ind] || (knownMap[ind] = { indicator: ind, desc, hits: 0, bundles: new Set() })
      k.hits += (e.hits || 1)
      if (bid) k.bundles.add(bid)
    }
  }
  let knownCheatFindings = Object.values(knownMap).map(k => ({ ...k, bundles: [...k.bundles] }))

  // IP / hosting lookup
  const CHUNK = 100
  let candidates = [], failedChunks = 0
  let totalChunks = Math.ceil(allDomains.length / CHUNK)
  for (let i = 0; i < allDomains.length; i += CHUNK) {
    let chunk = allDomains.slice(i, i + CHUNK)
    let n = Math.floor(i / CHUNK) + 1
    console.log("Batch " + n + "/" + totalChunks)
    let results = await lookupBatch(chunk)
    if (n === Math.ceil(totalChunks / 2) && totalChunks > 1) Speech.speak(U.speak.half)
    if (!results) failedChunks++

    for (let j = 0; j < chunk.length; j++) {
      let info = results ? results[j] : null
      let domain = chunk[j]
      let ip = (info && info.query) || domain
      if (FALSE_POSITIVE_IPS.has(ip) || FALSE_POSITIVE_IPS.has(domain)) continue

      let df = domainFlag(domain)
      let severity = null, reasons = []
      if (info && info.status === "success") {
        let c = classifyIP(info, domain)
        severity = c.severity; reasons = c.reasons
      } else if (df) {
        severity = "HIGH"; reasons = [df]
      }
      if (!severity) continue

      candidates.push({
        severity, domain, ip,
        country: (info && info.country) || "?", city: (info && info.city) || "?",
        isp: (info && info.isp) || "?", org: (info && info.org) || "?",
        as: (info && info.as) || "?", reverse: (info && info.reverse) || "",
        hits: domainHits[domain], bundles: [...domainBundles[domain]].slice(0, 4),
        reasons, domFlag: !!df,
      })
    }
    if (i + CHUNK < allDomains.length) await wait(4200)
  }

  console.log("HTTP probe on " + candidates.length + " suspects")
  Speech.speak(U.speak.probe)
  let probes = await pool(candidates, 8, c => probeHost(c.domain))

  let findings = candidates.map((c, idx) => {
    let probe = probes[idx], severity = c.severity, reasons = [...c.reasons]
    if (probe) {
      if (probe.strong) {
        severity = "HIGH"
        if ([400, 403, 502, 504].includes(probe.status)) reasons.push({ c: "http", a: [String(probe.status)] })
        if (probe.banner) reasons.push({ c: "server", a: [probe.banner] })
      }
      if (!probe.online) reasons.push({ c: "offline", a: [] })
    }
    return { ...c, severity, reasons, probe }
  })

  let asnSet = new Set(Object.keys(CHEAT_PROXY_ASN))
  findings.sort((a, b) => {
    if (a.domFlag !== b.domFlag) return a.domFlag ? -1 : 1
    let ak = asnSet.has((a.as || "").split(" ")[0].toUpperCase()), bk = asnSet.has((b.as || "").split(" ")[0].toUpperCase())
    if (ak !== bk) return ak ? -1 : 1
    if (a.severity !== b.severity) return a.severity === "HIGH" ? -1 : 1
    let ao = !!(a.probe && a.probe.online), bo = !!(b.probe && b.probe.online)
    if (ao !== bo) return ao ? -1 : 1
    return b.hits - a.hits
  })

  // Apps hitting suspicious domains but absent from the analytics file
  let ghostMap = {}
  if (ipsBundles) {
    for (let e of netEntries) {
      let bid = e.bundleID || "", dom = (e.domain || "").toLowerCase()
      if (!bid || bid.startsWith("com.apple.") || IGNORED_BUNDLES.has(bid) || ipsBundles.has(bid)) continue
      if (FF_LEGIT_CALLERS.has(bid) && FF_PROXY_LOGIN_DOMAINS.has(dom)) continue
      let known = Object.keys(KNOWN_CHEAT_INFRA).some(k => dom === k.toLowerCase() || dom.endsWith("." + k.toLowerCase()))
      if (!known && !domainFlag(dom)) continue
      let g = ghostMap[bid] || (ghostMap[bid] = { bundleID: bid, domains: new Set(), hits: 0 })
      g.domains.add(e.domain); g.hits += (e.hits || 1)
    }
  }
  let ghostAppFindings = Object.values(ghostMap).map(g => ({ bundleID: g.bundleID, domains: [...g.domains], hits: g.hits }))

  return { findings, netEntries, cheatAppFindings, knownCheatFindings, ghostAppFindings, proxyLoginFindings, failedChunks }
}

// ───────────────────────── Build report data ─────────────────────────
function buildData(res, ipsFindings, ipsMeta, filename, hasIps) {
  let { findings, netEntries, cheatAppFindings, knownCheatFindings, ghostAppFindings, proxyLoginFindings, failedChunks } = res

  let ts = netEntries.map(e => e.timeStamp).filter(Boolean).sort()
  let first = ts.length ? new Date(ts[0]) : null
  let last = ts.length ? new Date(ts[ts.length - 1]) : null
  let uptimeMin = first && last ? Math.floor((last - first) / 60000) : null
  let staleMin = last ? Math.floor((new Date() - last) / 60000) : null

  let asEntries = netEntries.filter(e => e.bundleID === "com.apple.AppStore" && e.timeStamp).sort((a, b) => b.timeStamp.localeCompare(a.timeStamp))
  let appStore = asEntries.length ? asEntries[0].timeStamp : null

  // Free Fire sessions
  let ffAll = netEntries.filter(e => FF_LEGIT_CALLERS.has(e.bundleID) && e.timeStamp).sort((a, b) => a.timeStamp.localeCompare(b.timeStamp))
  let groups = [], cur = []
  for (let e of ffAll) {
    if (cur.length && new Date(e.timeStamp) - new Date(cur[cur.length - 1].timeStamp) > 120000) { groups.push(cur); cur = [] }
    cur.push(e)
  }
  if (cur.length) groups.push(cur)
  let sessions = groups.map(g => {
    let doms = new Set(g.map(e => e.domain)), anchor = g[g.length - 1], login = null
    if (doms.has("m.facebook.com")) login = "fb"
    else for (let d of doms) if (FF_LOGIN_SECONDARY[d]) { login = FF_LOGIN_SECONDARY[d]; break }
    return login ? { ts: anchor.timeStamp, login } : null
  }).filter(Boolean).sort((a, b) => b.ts.localeCompare(a.ts)).slice(0, 3)
  let ff = sessions.length ? {
    max: ffAll[ffAll.length - 1].bundleID === "com.dts.freefiremax",
    count: ffAll.length, sessions,
  } : null

  let suspectSet = new Set(findings.map(f => f.domain))
  let apps = cheatAppFindings.map(a => ({
    ...a,
    suspect: a.domains.filter(d => suspectSet.has(d)).map(d => {
      let m = findings.find(f => f.domain === d)
      return { domain: d, sev: m.severity, isp: m.isp, country: m.country }
    }),
  }))

  let high = findings.filter(f => f.severity === "HIGH").length
  let med = findings.filter(f => f.severity === "MEDIUM").length
  let critical = proxyLoginFindings.length + knownCheatFindings.length + apps.length
  let uptimeWarn = uptimeMin !== null && uptimeMin < 20
  let stale = staleMin !== null && staleMin > 15

  let verdict = "clean"
  if (high || ipsMeta.rootsInstalled > 0 || ghostAppFindings.length || ipsFindings.length || stale || uptimeWarn || failedChunks) verdict = "warn"
  if (critical || ipsFindings.some(f => f.category === "critical")) verdict = "danger"

  return {
    lang: LANG, verdict, filename,
    meta: {
      start: first ? first.toISOString() : null, end: last ? last.toISOString() : null,
      domains: new Set(netEntries.map(e => e.domain || "")).size, conns: netEntries.length,
      uptimeMin, uptimeWarn, staleMin, stale,
      ios: ipsMeta.iosVersion, roots: ipsMeta.rootsInstalled, hasIps, lookupFailed: failedChunks,
    },
    ff, appStore,
    proxyLogin: proxyLoginFindings, known: knownCheatFindings, apps,
    ips: ipsFindings, ghost: ghostAppFindings,
    findings: findings.map(f => ({
      severity: f.severity, domFlag: f.domFlag, domain: f.domain, ip: f.ip, country: f.country,
      city: f.city, isp: f.isp, org: f.org, reverse: f.reverse, hits: f.hits, bundles: f.bundles,
      reasons: f.reasons, probe: f.probe,
    })),
    counts: { critical, high, med },
  }
}

// ───────────────────────── Client-side translations ─────────────────────────
const I18N = {
  en: {
    eyebrow: "iOS Scanner", credits: "by Keller · Samir · Katiau", file: "File:",
    start: "Start", last: "Last record", domains: "Unique domains", conns: "Total connections",
    ios: "iOS version", rootsCard: "⚠ Root certificates", rootsInstalled: "{0} installed",
    monitored: "Monitored for", short20: "⚠ LESS THAN 20 MIN — the report may not cover the whole match!",
    durDHM: "{0}d {1}h {2}min", durHM: "{0}h {1}min", durM: "{0} min", ago: "{0} ago",
    vClean: "No indicators found", vWarn: "Needs manual review", vDanger: "Cheat indicators found",
    vCleanD: "Nothing matched the detection rules. Still verify the files are recent and complete.",
    vWarnD: "Some suspicious signs were found. Review each item below before deciding.",
    vDangerD: "Confirmed cheat / proxy / jailbreak indicators were detected.",
    lookupFail: "⚠ IP lookup failed for {0} batch(es) (offline or rate-limited). Results may be incomplete — run again.",
    noIps: "ℹ No analytics (.ips) file was provided — installed-app checks were skipped.",
    staleT: "File possibly outdated", staleLast: "Last record:", staleHint: "Suspicion: the file was generated outside the match period to hide activity.",
    ffT: "{0} — sessions in period", ffOpen1: "Last opened", ffOpen2: "2nd last opened", ffOpen3: "3rd last opened",
    ffCount: "{0} launches recorded in the period", ffHint: "If the last launch was after the match → apply W.O.!",
    loginVia: "Login via {0}",
    storeT: "App Store opened", storeHint: "If it was after the match → apply W.O.!",
    sCritical: "Critical", sSuspect: "Suspicious", sPossible: "Possible",
    secCrit: "Proxy / Cheat detections", secCritSub: "Known cheat apps and infrastructure",
    secHigh: "Suspicious IPs", secHighSub: "VPS / hosting / proxy", secMed: "Possible IPs", secMedSub: "Cloud / datacenter infrastructure",
    badgeProxyLogin: "🔒 PROXY LOGIN BYPASS — CRITICAL", badgeKnown: "⚠ CRITICAL — CONFIRMED CHEAT", badgeApp: "⚠ CRITICAL — PROXY/CHEAT APP",
    badgeDomain: "⚠ SUSPICIOUS DOMAIN", badgeSuspect: "SUSPICIOUS", badgePossible: "POSSIBLE",
    lDetect: "Detection", lInterceptor: "Intercepting app", lExpected: "Expected from", lCheat: "Cheat", lIndicator: "Indicator",
    lUsedBy: "Used by", lApp: "App", lSuspIps: "Suspicious IPs", lIp: "IP", lCountry: "Country", lProvider: "Provider",
    lOrg: "Org", lRdns: "rDNS", lHttp: "HTTP", lReason: "Reason",
    proxyLoginWhy: "A Free Fire-only domain was contacted by a non-game app — pattern of a proxy intercepting login",
    indDomain: "Domain detected in the network report", indIp: "IP detected in the network report",
    nSusp: "{0} of {1} domains", noneSusp: "No suspicious IP detected",
    online: "● Online", offline: "● Offline / no response", conn: "{0} connections",
    rootsT: "Suspicious root certificate", rootsD: "{0} root certificate(s) installed (roots_installed: {0})",
    rootsHint: "Root certificates allow HTTPS interception — typical of mitmproxy-style cheat proxies.",
    ipsT: "Suspicious apps installed", ipsSub: "Found in the device usage history",
    ipsHint: "⚠ Apps found in iPhone analytics data — indicate cheat / jailbreak / proxy tools.",
    catCritical: "🚨 CRITICAL", catVpn: "🔒 VPN/PROXY", catDev: "🛠 DEVELOPER", catWarn: "⚠ SUSPICIOUS",
    opened: "▶ Opened", installed: "⬇ Installed",
    ghostT: "Apps with suspicious domains — missing from app_usage", ghostSub: "Present in the network report but not in the analytics data",
    ghostHint: "⚠ The app may have been sideloaded, or the analytics file does not cover the period.",
    ghostMiss: "⚠ Missing in app_usage", hits: "{0} hits", more: "+{0} more",
    ok: "✓ No VPS / hosting / proxy IP detected.",
    footer: "Automated indicators only — always verify manually before taking action.",
    kind_mitm: "Proxy / MITM tool", kind_vpn: "VPN / proxy", kind_jb: "Jailbreak / tweak tool", kind_sideload: "Sideload / installer",
    kind_tools: "Cheat / root file tool", kind_dev: "Developer tool", kind_other: "Suspicious utility",
    r_tld: "Suspicious TLD \"{0}\" — common in cheat servers", r_word: "Suspicious word in domain: \"{0}\"",
    r_vps: "VPS / hosting — ISP: {0}", r_proxy: "Proxy / VPN detected", r_cfdirect: "Cloudflare reached by raw IP — cheat-proxy pattern ({0})",
    r_asn: "Known cheat-proxy ASN: {0} — {1}", r_rdns: "Server-style rDNS: {0}", r_hostinger: "Hostinger VPS (common BR cheat-proxy pattern): {0}",
    r_nordns: "No rDNS (PTR) — typical of a VPS used as proxy", r_org: "ISP/org linked to hosting or cheat proxies: {0}",
    r_http: "HTTP {0} — host is alive but refusing access (proxy-like)", r_server: "Proxy-like server banner: {0}",
    r_offline: "Server offline / no HTTP response", r_app: "{0} — {1}", r_kw: "Suspicious keyword \"{0}\" in bundle ID",
    r_clone: "Suspicious Free Fire clone — modified bundle ID",
  },
  ar: {
    eyebrow: "فاحص iOS", credits: "بواسطة Keller · Samir · Katiau", file: "الملف:",
    start: "البداية", last: "آخر تسجيل", domains: "النطاقات الفريدة", conns: "إجمالي الاتصالات",
    ios: "إصدار iOS", rootsCard: "⚠ شهادات الجذر", rootsInstalled: "{0} مثبتة",
    monitored: "مدة المراقبة", short20: "⚠ أقل من 20 دقيقة — قد لا يغطي التقرير المباراة كاملة!",
    durDHM: "{0} يوم {1} ساعة {2} دقيقة", durHM: "{0} ساعة {1} دقيقة", durM: "{0} دقيقة", ago: "منذ {0}",
    vClean: "لم يتم العثور على مؤشرات", vWarn: "يحتاج مراجعة يدوية", vDanger: "تم العثور على مؤشرات غش",
    vCleanD: "لا شيء طابق قواعد الكشف. ومع ذلك تأكد أن الملفات حديثة وكاملة.",
    vWarnD: "تم العثور على علامات مشبوهة. راجع كل بند أدناه قبل اتخاذ القرار.",
    vDangerD: "تم اكتشاف مؤشرات مؤكدة لغش / بروكسي / جيلبريك.",
    lookupFail: "⚠ فشل فحص عناوين IP لعدد {0} دفعة (لا إنترنت أو تجاوز الحد). قد تكون النتائج ناقصة — أعد الفحص.",
    noIps: "ℹ لم يتم تقديم ملف التحليلات (.ips) — تم تخطي فحص التطبيقات المثبتة.",
    staleT: "الملف قديم على الأرجح", staleLast: "آخر تسجيل:", staleHint: "اشتباه: تم إنشاء الملف خارج فترة المباراة لإخفاء النشاط.",
    ffT: "{0} — الجلسات في الفترة", ffOpen1: "آخر فتح", ffOpen2: "ثاني آخر فتح", ffOpen3: "ثالث آخر فتح",
    ffCount: "{0} تشغيل مسجّل في الفترة", ffHint: "إذا كان آخر تشغيل بعد المباراة ← طبّق الإقصاء (W.O)!",
    loginVia: "تسجيل دخول عبر {0}",
    storeT: "تم فتح App Store", storeHint: "إذا كان بعد المباراة ← طبّق الإقصاء (W.O)!",
    sCritical: "حرج", sSuspect: "مشبوه", sPossible: "محتمل",
    secCrit: "اكتشاف بروكسي / غش", secCritSub: "تطبيقات وبنية غش معروفة",
    secHigh: "عناوين IP مشبوهة", secHighSub: "VPS / استضافة / بروكسي", secMed: "عناوين IP محتملة", secMedSub: "بنية سحابية / مراكز بيانات",
    badgeProxyLogin: "🔒 تجاوز تسجيل الدخول عبر بروكسي — حرج", badgeKnown: "⚠ حرج — غش مؤكد", badgeApp: "⚠ حرج — تطبيق بروكسي/غش",
    badgeDomain: "⚠ نطاق مشبوه", badgeSuspect: "مشبوه", badgePossible: "محتمل",
    lDetect: "الكشف", lInterceptor: "التطبيق المعترض", lExpected: "المتوقع من", lCheat: "الغش", lIndicator: "المؤشر",
    lUsedBy: "مستخدم بواسطة", lApp: "التطبيق", lSuspIps: "عناوين IP مشبوهة", lIp: "IP", lCountry: "الدولة", lProvider: "المزوّد",
    lOrg: "المؤسسة", lRdns: "rDNS", lHttp: "HTTP", lReason: "السبب",
    proxyLoginWhy: "نطاق خاص بـ Free Fire تم الاتصال به من تطبيق غير اللعبة — نمط بروكسي يعترض تسجيل الدخول",
    indDomain: "تم رصد النطاق في تقرير الشبكة", indIp: "تم رصد عنوان IP في تقرير الشبكة",
    nSusp: "{0} من {1} نطاق", noneSusp: "لم يتم رصد IP مشبوه",
    online: "● متصل", offline: "● غير متصل / لا استجابة", conn: "{0} اتصال",
    rootsT: "شهادة جذر مشبوهة", rootsD: "{0} شهادة جذر مثبتة (roots_installed: {0})",
    rootsHint: "شهادات الجذر تتيح اعتراض HTTPS — نمط شائع في بروكسيات الغش مثل mitmproxy.",
    ipsT: "تطبيقات مشبوهة مثبتة", ipsSub: "تم رصدها في سجل استخدام الجهاز",
    ipsHint: "⚠ تطبيقات وُجدت في بيانات تحليلات iPhone — تدل على وجود أدوات غش / جيلبريك / بروكسي.",
    catCritical: "🚨 حرج", catVpn: "🔒 VPN/بروكسي", catDev: "🛠 مطوّر", catWarn: "⚠ مشبوه",
    opened: "▶ تم فتحه", installed: "⬇ تم تثبيته",
    ghostT: "تطبيقات بنطاقات مشبوهة — غائبة عن app_usage", ghostSub: "موجودة في تقرير الشبكة وغير موجودة في بيانات التحليلات",
    ghostHint: "⚠ قد يكون التطبيق مثبتًا بطريقة sideload، أو أن ملف التحليلات لا يغطي الفترة.",
    ghostMiss: "⚠ غائب عن app_usage", hits: "{0} اتصال", more: "+{0} أخرى",
    ok: "✓ لم يتم رصد أي IP لـ VPS / استضافة / بروكسي.",
    footer: "مؤشرات آلية فقط — تحقق يدويًا دائمًا قبل اتخاذ أي إجراء.",
    kind_mitm: "أداة بروكسي / MITM", kind_vpn: "VPN / بروكسي", kind_jb: "أداة جيلبريك / تويكات", kind_sideload: "تثبيت خارجي (Sideload)",
    kind_tools: "أداة غش / ملفات جذر", kind_dev: "أداة مطوّر", kind_other: "أداة مشبوهة",
    r_tld: "امتداد نطاق مشبوه \"{0}\" — شائع في خوادم الغش", r_word: "كلمة مشبوهة في النطاق: \"{0}\"",
    r_vps: "VPS / استضافة — المزوّد: {0}", r_proxy: "تم رصد بروكسي / VPN", r_cfdirect: "الوصول إلى Cloudflare عبر IP مباشر — نمط بروكسي غش ({0})",
    r_asn: "ASN معروف لبروكسي غش: {0} — {1}", r_rdns: "rDNS بنمط خادم: {0}", r_hostinger: "Hostinger VPS (نمط بروكسي غش شائع في البرازيل): {0}",
    r_nordns: "لا يوجد rDNS (PTR) — نموذجي لـ VPS يُستخدم كبروكسي", r_org: "مزوّد/مؤسسة مرتبطة باستضافة أو بروكسي غش: {0}",
    r_http: "HTTP {0} — الخادم يعمل لكنه يرفض الوصول (نمط بروكسي)", r_server: "ترويسة خادم بنمط بروكسي: {0}",
    r_offline: "الخادم غير متصل / لا استجابة HTTP", r_app: "{0} — {1}", r_kw: "كلمة مشبوهة \"{0}\" في bundle ID",
    r_clone: "نسخة مشبوهة من Free Fire — تم تعديل bundle ID",
  },
}

// ───────────────────────── Client renderer (runs inside WebView) ─────────────────────────
function clientMain(D, I18N) {
  var lang = D.lang
  var app = document.getElementById("app")

  function T(k) {
    var s = I18N[lang][k]
    if (s === undefined) s = I18N.en[k]
    if (s === undefined) return k
    for (var i = 1; i < arguments.length; i++) s = s.split("{" + (i - 1) + "}").join(arguments[i])
    return s
  }
  function h(tag, cls, kids, attrs) {
    var e = document.createElement(tag)
    if (cls) e.className = cls
    if (attrs) for (var a in attrs) e.setAttribute(a, attrs[a])
    if (kids !== undefined && kids !== null) {
      if (!Array.isArray(kids)) kids = [kids]
      kids.forEach(function (k) {
        if (k === null || k === undefined || k === false) return
        e.appendChild(typeof k === "object" ? k : document.createTextNode(String(k)))
      })
    }
    return e
  }
  function fmt(iso) {
    if (!iso) return "?"
    return new Date(iso).toLocaleString(lang === "ar" ? "ar-EG-u-nu-latn" : "en-GB",
      { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" })
  }
  function dur(min) {
    if (min === null || min === undefined) return "?"
    var d = Math.floor(min / 1440), hh = Math.floor((min % 1440) / 60), m = min % 60
    if (d > 0) return T("durDHM", d, hh, m)
    if (min >= 60) return T("durHM", Math.floor(min / 60), m)
    return T("durM", min)
  }
  function reasonText(r) {
    var a = (r.a || []).slice()
    if (r.c === "app") a[1] = T("kind_" + a[1])
    return T.apply(null, ["r_" + r.c].concat(a))
  }
  function row(label, val, cls) {
    return h("div", "row", [h("span", "label", label), h("span", "val " + (cls || ""), val)])
  }
  function bundles(list, color) {
    return list.map(function (b) { var s = h("span", "bundle", b); if (color) s.style.color = color; return s })
  }
  function banner(color, icon, title, body, hint) {
    return h("div", "banner " + color, [
      h("div", "b-icon", icon),
      h("div", "b-body", [h("div", "b-title", title)].concat(body || []).concat(hint ? [h("div", "b-hint", hint)] : [])),
    ])
  }
  function sec(cls, icon, title, sub, count) {
    return h("div", "section-header " + cls, [
      h("div", "sh-icon", icon),
      h("div", "sh-text", [h("div", "sh-title", title), h("div", "sh-sub", sub)]),
      h("div", "sh-count", String(count)),
    ])
  }
  function card(cls, badgeText, hits, title, rows) {
    return h("div", "card " + cls, [
      h("div", "card-header", [h("span", "badge " + cls, badgeText), h("span", "conns", T("conn", hits))]),
      h("div", "card-domain", title),
      h("div", "grid", rows),
    ])
  }

  var LOGIN = { fb: ["Facebook", "#1877f2"], tw: ["Twitter/X", "#1da1f2"], gm: ["Gmail", "#ea4335"], vk: ["VK", "#4a76a8"] }
  var CAT = { critical: ["catCritical", "critical"], vpn: ["catVpn", "vpn"], developer: ["catDev", "developer"], warning: ["catWarn", "warning"] }

  function render() {
    app.innerHTML = ""
    document.documentElement.lang = lang
    document.documentElement.dir = lang === "ar" ? "rtl" : "ltr"
    var M = D.meta

    // Hero
    var langBar = h("div", "lang-bar", ["ar", "en"].map(function (l) {
      var b = h("button", "lang-btn" + (l === lang ? " active" : ""), l === "ar" ? "العربية" : "EN")
      b.onclick = function () { lang = l; render() }
      return b
    }))
    var grid = [
      h("div", "hg-card", [h("div", "hg-label", T("start")), h("div", "hg-val", fmt(M.start))]),
      h("div", "hg-card", [h("div", "hg-label", T("last")), h("div", "hg-val", fmt(M.end))]),
      h("div", "hg-card", [h("div", "hg-label", T("domains")), h("div", "hg-val cyan", String(M.domains))]),
      h("div", "hg-card", [h("div", "hg-label", T("conns")), h("div", "hg-val", String(M.conns))]),
    ]
    if (M.ios) grid.push(h("div", "hg-card" + (M.roots > 0 ? "" : " hg-card-full"), [h("div", "hg-label", T("ios")), h("div", "hg-val cyan", M.ios)]))
    if (M.roots > 0) grid.push(h("div", "hg-card hg-card-warn", [h("div", "hg-label", T("rootsCard")), h("div", "hg-val warn", T("rootsInstalled", M.roots))]))
    app.appendChild(h("div", "hero", [
      h("div", "hero-eyebrow", T("eyebrow")),
      h("div", "hero-name", ["Keller", h("span", null, "SS")]),
      h("div", "hero-credits", T("credits")),
      langBar,
      h("div", "hero-file", [h("strong", null, T("file") + " "), D.filename]),
      h("div", "hero-grid", grid),
    ]))

    // Verdict
    var vk = D.verdict === "danger" ? "Danger" : D.verdict === "warn" ? "Warn" : "Clean"
    app.appendChild(h("div", "verdict " + D.verdict, [
      h("div", "v-title", T("v" + vk)), h("div", "v-desc", T("v" + vk + "D")),
    ]))

    // Uptime bar
    var up = h("div", "uptime-bar", [
      h("div", "uptime-dot " + (M.uptimeWarn ? "w" : "g")),
      h("div", "uptime-text", [T("monitored") + " ", h("strong", null, dur(M.uptimeMin))]),
      M.uptimeWarn ? h("span", "uptime-warn", T("short20")) : null,
    ])
    if (M.uptimeWarn) up.className += " warn"
    app.appendChild(up)

    var c = h("div", "content")
    app.appendChild(c)

    if (M.lookupFailed) c.appendChild(banner("red", "📡", T("lookupFail", M.lookupFailed)))
    if (!M.hasIps) c.appendChild(banner("blue", "📊", T("noIps")))

    if (M.stale) c.appendChild(banner("amber", "🕑", T("staleT"),
      [h("div", "b-main", [T("staleLast") + " ", h("strong", null, T("ago", dur(M.staleMin)))])], T("staleHint")))

    if (D.ff) {
      var rows = D.ff.sessions.map(function (s, i) {
        var lg = LOGIN[s.login]
        var badge = h("span", "ff-login", T("loginVia", lg[0]))
        badge.style.color = lg[1]; badge.style.background = lg[1] + "22"; badge.style.borderColor = lg[1] + "55"
        return h("div", "ff-row", [
          h("div", "ff-left", [h("span", "ff-num", T("ffOpen" + (i + 1))), h("span", "ff-ts", fmt(s.ts))]), badge,
        ])
      })
      c.appendChild(banner("green", "🔥", T("ffT", D.ff.max ? "Free Fire MAX" : "Free Fire"),
        rows.concat([h("div", "b-sub", T("ffCount", D.ff.count))]), T("ffHint")))
    }
    if (D.appStore) c.appendChild(banner("yellow", "🛒", T("storeT"), [h("div", "b-main big", fmt(D.appStore))], T("storeHint")))

    // Stats
    var N = D.counts
    c.appendChild(h("div", "summary", [
      h("div", "stat", [h("div", "num c-crit", String(N.critical)), h("div", "lbl", T("sCritical"))]),
      h("div", "stat", [h("div", "num c-high", String(N.high)), h("div", "lbl", T("sSuspect"))]),
      h("div", "stat", [h("div", "num c-med", String(N.med)), h("div", "lbl", T("sPossible"))]),
    ]))

    // Critical
    if (N.critical > 0) {
      c.appendChild(sec("sh-critical", "⚠", T("secCrit"), T("secCritSub"), N.critical))
      D.proxyLogin.forEach(function (p) {
        c.appendChild(card("orange", T("badgeProxyLogin"), p.hits, p.domain, [
          row(T("lDetect"), T("proxyLoginWhy"), "reason bold"),
          row(T("lInterceptor"), bundles(p.bundles, "#ff4400")),
          row(T("lExpected"), bundles(["com.dts.freefireth", "com.dts.freefiremax"], "#44ff88")),
        ]))
      })
      D.known.forEach(function (k) {
        var isDomain = k.indicator.indexOf(".") !== -1 && !/^\d+\.\d+/.test(k.indicator)
        var rows = [row(T("lCheat"), k.desc, "reason bold"), row(T("lIndicator"), T(isDomain ? "indDomain" : "indIp"))]
        if (k.bundles.length) rows.push(row(T("lUsedBy"), bundles(k.bundles)))
        c.appendChild(card("critical", T("badgeKnown"), k.hits, k.indicator, rows))
      })
      D.apps.forEach(function (a) {
        var desc = a.kind === "clone" ? T("r_clone") : T("r_app", a.name, T("kind_" + a.kind))
        var sus = a.suspect.length ? a.suspect.map(function (s) {
          return h("div", "domain-row", [
            h("span", "domain-badge " + s.sev.toLowerCase(), T(s.sev === "HIGH" ? "badgeSuspect" : "badgePossible")),
            " " + s.domain + " — " + s.isp + " (" + s.country + ")",
          ])
        }) : [h("span", "none", T("noneSusp"))]
        c.appendChild(card("critical", T("badgeApp"), a.hits, a.bundleID, [
          row(T("lApp"), desc, "reason"),
          row(T("lSuspIps") + " (" + T("nSusp", a.suspect.length, a.domains.length) + ")", sus),
        ]))
      })
      c.appendChild(h("div", "divider"))
    }

    // Roots
    if (M.roots > 0) c.appendChild(banner("orange", "🔐", T("rootsT"), [h("div", "b-main", T("rootsD", M.roots))], T("rootsHint")))

    // Installed suspicious apps
    if (D.ips.length) {
      c.appendChild(h("div", "banner purple col", [
        h("div", "ips-header", [
          h("span", "b-icon", "📲"),
          h("div", "ips-head-t", [h("div", "b-title", T("ipsT")), h("div", "b-sub", T("ipsSub"))]),
          h("span", "ips-count", String(D.ips.length)),
        ]),
        h("div", "ips-rows", D.ips.map(function (f) {
          var cat = CAT[f.category] || CAT.warning
          return h("div", "ips-row " + cat[1], [
            h("div", "ips-left", [
              h("span", "ips-cat " + cat[1], T(cat[0])),
              h("span", "ips-bundle", f.bundleId),
              h("span", "ips-reason", reasonText(f.reason)),
            ]),
            h("div", "ips-right", [
              h("span", "ips-ver", "v" + f.version),
              h("span", "ips-badge " + (f.eventType === "launches" ? "launched" : "installed"), T(f.eventType === "launches" ? "opened" : "installed")),
            ]),
          ])
        })),
        h("div", "b-hint", T("ipsHint")),
      ]))
    }

    // Ghost apps
    if (D.ghost.length) {
      c.appendChild(h("div", "banner blue col", [
        h("div", "ips-header", [
          h("span", "b-icon", "👻"),
          h("div", "ips-head-t", [h("div", "b-title", T("ghostT")), h("div", "b-sub", T("ghostSub"))]),
          h("span", "ips-count", String(D.ghost.length)),
        ]),
        h("div", "ips-rows", D.ghost.map(function (g) {
          var doms = g.domains.slice(0, 5).map(function (d) { return h("span", "ghost-domain", d) })
          if (g.domains.length > 5) doms.push(h("span", "ghost-more", T("more", g.domains.length - 5)))
          return h("div", "ips-row ghost", [
            h("div", "ips-left", [h("span", "ips-bundle", g.bundleID), h("div", "ghost-domains", doms)]),
            h("div", "ips-right", [h("span", "ghost-hits", T("hits", g.hits)), h("span", "ghost-label", T("ghostMiss"))]),
          ])
        })),
        h("div", "b-hint", T("ghostHint")),
      ]))
    }

    // IP findings
    function findingCard(f) {
      var cls = f.domFlag ? "tld-flag" : f.severity === "HIGH" ? "high" : "medium"
      var badge = f.domFlag ? T("badgeDomain") : T(f.severity === "HIGH" ? "badgeSuspect" : "badgePossible")
      var rows = [
        row(T("lIp"), f.ip), row(T("lCountry"), f.country + " / " + f.city),
        row(T("lProvider"), f.isp, "isp"), row(T("lOrg"), f.org),
      ]
      if (f.reverse) rows.push(row(T("lRdns"), f.reverse, "rdns"))
      if (f.probe) {
        var p = f.probe
        rows.push(row(T("lHttp"), p.online
          ? [h("span", "http-on", T("online")), p.status ? " — HTTP " + p.status : "", p.banner ? [" — ", h("span", "http-banner", p.banner)] : ""].reduce(function (a, x) { return a.concat(x) }, [])
          : [h("span", "http-off", T("offline"))]))
      }
      rows.push(row(T("lReason"), f.reasons.map(function (r) { return h("div", null, reasonText(r)) }), "reason"))
      rows.push(row(T("lUsedBy"), bundles(f.bundles)))
      return card(cls, badge, f.hits, f.domain, rows)
    }
    var high = D.findings.filter(function (f) { return f.severity === "HIGH" })
    var med = D.findings.filter(function (f) { return f.severity === "MEDIUM" })
    if (!D.findings.length) c.appendChild(h("div", "ok", T("ok")))
    if (high.length) { c.appendChild(sec("sh-high", "🚫", T("secHigh"), T("secHighSub"), high.length)); high.forEach(function (f) { c.appendChild(findingCard(f)) }) }
    if (med.length) {
      if (high.length) c.appendChild(h("div", "divider"))
      c.appendChild(sec("sh-medium", "⚠", T("secMed"), T("secMedSub"), med.length))
      med.forEach(function (f) { c.appendChild(findingCard(f)) })
    }
    c.appendChild(h("div", "footer", T("footer")))
  }
  render()
}

// ───────────────────────── Page skeleton ─────────────────────────
const PAGE_HTML = `<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{background:#0a0a0f;color:#e0e0e0;font-family:-apple-system,ui-monospace,monospace;font-size:13px}
[dir=rtl] body{font-family:-apple-system,"Geeza Pro",sans-serif}
.hero{background:linear-gradient(160deg,#0d1b2a,#0a0a12 70%);border-bottom:1px solid #1a2a3a;padding:28px 16px 20px;text-align:center}
.hero-eyebrow{font-size:9px;letter-spacing:3px;color:#00e5ff55;text-transform:uppercase;margin-bottom:8px}
.hero-name{font-size:30px;font-weight:700;color:#fff;margin-bottom:5px;direction:ltr}
.hero-name span{color:#00e5ff}
.hero-credits{font-size:11px;color:#557a94;letter-spacing:1.5px;margin-bottom:16px}
.lang-bar{display:flex;justify-content:center;gap:6px;margin-bottom:14px}
.lang-btn{background:#0d1520;border:1px solid #1a2a3a;border-radius:20px;color:#556;font-size:11px;padding:5px 14px;cursor:pointer;font-family:inherit;font-weight:600}
.lang-btn.active{background:#001a22;border-color:#00e5ff;color:#00e5ff}
.hero-file{font-size:10px;color:#556;word-break:break-all;padding:7px 10px;background:#0d1520;border-radius:7px;border-inline-start:3px solid #00e5ff33;margin-bottom:14px;text-align:start;direction:ltr}
[dir=rtl] .hero-file{direction:rtl}
.hero-file strong{color:#00e5ff99}
.hero-grid{display:grid;grid-template-columns:1fr 1fr;gap:8px}
.hg-card{background:#0d1520;border-radius:8px;padding:9px 12px;border:1px solid #1a2a3a;text-align:start}
.hg-label{font-size:9px;color:#557;letter-spacing:1px;text-transform:uppercase;margin-bottom:3px}
.hg-val{font-size:12px;color:#ccd}
.hg-val.cyan{color:#00e5ff;font-weight:bold;font-size:14px}
.hg-val.warn{color:#ff8800;font-weight:bold;font-size:13px}
.hg-card-warn{background:#1a0a00;border-color:#ff880055}
.hg-card-full{grid-column:1/-1}
.verdict{padding:14px 16px;border-bottom:1px solid #1a2a3a}
.verdict.clean{background:#08180f}.verdict.warn{background:#1a1400}.verdict.danger{background:#1c0612}
.v-title{font-size:16px;font-weight:bold}
.verdict.clean .v-title{color:#4caf50}.verdict.warn .v-title{color:#ffbb00}.verdict.danger .v-title{color:#ff3388}
.v-desc{font-size:11px;color:#99a;margin-top:4px;line-height:1.5}
.uptime-bar{border-bottom:1px solid #1a2a3a;padding:10px 16px;display:flex;align-items:center;gap:8px;flex-wrap:wrap;background:#0d1b2a}
.uptime-bar.warn{background:linear-gradient(90deg,#2a1000,#1a0800)}
.uptime-dot{width:8px;height:8px;border-radius:50%;flex-shrink:0;animation:pulse 2s infinite}
.uptime-dot.g{background:#4caf50;box-shadow:0 0 6px #4caf50}.uptime-dot.w{background:#ff8800;box-shadow:0 0 6px #ff8800}
@keyframes pulse{50%{opacity:.35}}
.uptime-text{font-size:11px;color:#889}.uptime-text strong{color:#fff}
.uptime-warn{background:#3a1800;color:#ff8800;border:1px solid #ff8800;font-size:9px;padding:2px 7px;border-radius:10px;font-weight:bold}
.content{padding:16px}
.banner{display:flex;align-items:flex-start;gap:12px;border-radius:12px;padding:14px;margin-bottom:14px;border:1px solid}
.banner.col{flex-direction:column}
.banner.amber{background:#1a1200;border-color:#8a6000}.banner.green{background:#0a1a00;border-color:#2a5500}
.banner.yellow{background:#1c1800;border-color:#6a5a00}.banner.orange{background:#1a0a00;border-color:#ff880066}
.banner.purple{background:#1a0a1a;border-color:#440044}.banner.blue{background:#0a0a1a;border-color:#3344aa55}
.banner.red{background:#1a0606;border-color:#8a0000}
.b-icon{font-size:24px;flex-shrink:0}
.b-body{flex:1;min-width:0}
.b-title{font-size:12px;font-weight:bold;letter-spacing:.3px;margin-bottom:4px}
.amber .b-title{color:#ffaa00}.green .b-title{color:#5a9900}.yellow .b-title{color:#ffe500}.orange .b-title{color:#ff8800}
.purple .b-title{color:#dd44ff}.blue .b-title{color:#8899ff}.red .b-title{color:#ff5555}
.b-main{font-size:13px;color:#ccc;margin:2px 0}.b-main.big{font-size:18px;font-weight:bold;color:#ffe500}
.b-sub{font-size:10px;color:#667;margin-top:2px}
.b-hint{font-size:10px;color:#889;margin-top:8px;line-height:1.5}
.ff-row{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:5px 0;border-top:1px solid #1a2a10}
.ff-row:first-of-type{border-top:none}
.ff-left{display:flex;flex-direction:column;gap:1px}
.ff-num{font-size:9px;color:#779;text-transform:uppercase}.ff-ts{font-size:13px;font-weight:bold;color:#88ff00}
.ff-login{font-size:9px;font-weight:bold;padding:3px 8px;border-radius:10px;border:1px solid;white-space:nowrap}
.summary{display:flex;gap:8px;margin-bottom:20px}
.stat{flex:1;background:#0d1520;border-radius:10px;padding:12px 6px;text-align:center;border:1px solid #1a2a3a}
.stat .num{font-size:28px;font-weight:bold;line-height:1}
.c-crit{color:#ff00cc}.c-high{color:#ff5555}.c-med{color:#ffbb00}
.stat .lbl{font-size:9px;color:#779;margin-top:4px;letter-spacing:1px;text-transform:uppercase}
.section-header{display:flex;align-items:center;gap:10px;margin:6px 0 14px}
.sh-icon{width:32px;height:32px;border-radius:8px;display:flex;align-items:center;justify-content:center;font-size:16px;flex-shrink:0}
.sh-text{flex:1}.sh-title{font-size:12px;font-weight:bold;text-transform:uppercase}.sh-sub{font-size:10px;color:#779;margin-top:1px}
.sh-count{font-size:11px;font-weight:bold;padding:3px 10px;border-radius:20px;border:1px solid}
.sh-critical .sh-icon,.sh-critical .sh-count{background:#2a0035}.sh-critical .sh-title,.sh-critical .sh-count{color:#ff00cc}.sh-critical .sh-count{border-color:#ff00cc44}
.sh-high .sh-icon,.sh-high .sh-count{background:#2a0808}.sh-high .sh-title,.sh-high .sh-count{color:#ff5555}.sh-high .sh-count{border-color:#ff444444}
.sh-medium .sh-icon,.sh-medium .sh-count{background:#2a2000}.sh-medium .sh-title,.sh-medium .sh-count{color:#ffbb00}.sh-medium .sh-count{border-color:#ffbb0044}
.divider{height:1px;background:#1a2a3a;margin:20px 0}
.card{background:#0d1520;border-radius:12px;margin-bottom:12px;overflow:hidden;border:1px solid #1a2a3a;border-inline-start:4px solid #333}
.card.critical{border-inline-start-color:#ff00cc;background:#110016;border-color:#2a0035}
.card.orange{border-inline-start-color:#ff4400;background:#140800;border-color:#3a1500}
.card.tld-flag{border-inline-start-color:#ff6600;background:#120a00;border-color:#3a1a00}
.card.high{border-inline-start-color:#ff4444;border-color:#2a0808}
.card.medium{border-inline-start-color:#ffbb00;border-color:#2a2000}
.card-header{display:flex;justify-content:space-between;align-items:center;padding:10px 14px 6px}
.badge{font-size:9px;font-weight:bold;padding:3px 9px;border-radius:20px;border:1px solid}
.badge.critical{background:#2a0035;color:#ff00cc;border-color:#ff00cc55}
.badge.orange{background:#1a0800;color:#ff4400;border-color:#ff440055}
.badge.tld-flag{background:#2a1000;color:#ff6600;border-color:#ff660055}
.badge.high{background:#2a0808;color:#ff5555;border-color:#ff444455}
.badge.medium{background:#2a2000;color:#ffbb00;border-color:#ffbb0055}
.conns{font-size:10px;color:#779}
.card-domain{font-size:13px;font-weight:bold;color:#fff;padding:0 14px 10px;word-break:break-all;direction:ltr;text-align:start}
.grid{padding:0 14px 12px}
.row{display:flex;gap:8px;padding:5px 0;border-top:1px solid #1a2a3a;align-items:flex-start}
.label{color:#779;min-width:70px;max-width:90px;font-size:10px;padding-top:1px;flex-shrink:0;line-height:1.4}
.val{color:#bbc;word-break:break-all;flex:1;font-size:11px;line-height:1.5}
.isp{color:#ffbb00}.reason{color:#ff8a80}.reason.bold{font-weight:bold}.rdns{color:#ce93d8;font-style:italic}
.http-on{color:#4caf50;font-weight:bold}.http-off{color:#667;font-weight:bold}.http-banner{color:#ff00cc;font-weight:bold;text-transform:uppercase;font-size:10px}
.none{color:#556}
.bundle{display:inline-block;background:#0d1520;border-radius:5px;padding:2px 6px;font-size:9px;color:#778;margin:1px;word-break:break-all;border:1px solid #1a2a3a;direction:ltr}
.domain-row{padding:3px 0;font-size:11px;color:#bbc;word-break:break-all}
.domain-badge{display:inline-block;font-size:9px;font-weight:bold;padding:1px 5px;border-radius:4px}
.domain-badge.high{background:#2a0808;color:#ff5555}.domain-badge.medium{background:#2a2000;color:#ffbb00}
.ips-header{display:flex;align-items:center;gap:10px;margin-bottom:12px;width:100%}
.ips-head-t{flex:1}
.ips-count{background:#2a0035;color:#dd44ff;border:1px solid #dd44ff55;font-size:13px;font-weight:bold;padding:3px 10px;border-radius:20px}
.blue .ips-count{background:#0a0a2a;color:#6677ee;border-color:#3344aa55}
.ips-rows{display:flex;flex-direction:column;gap:8px;width:100%}
.ips-row{display:flex;justify-content:space-between;align-items:flex-start;gap:8px;border:1px solid;border-radius:8px;padding:8px 10px}
.ips-row.critical{background:#1a0010;border-color:#ff004455}.ips-row.vpn{background:#0a0a1a;border-color:#4455ff44}
.ips-row.developer{background:#0a1a0a;border-color:#44aa4444}.ips-row.warning{background:#1a0a00;border-color:#ff880033}
.ips-row.ghost{background:#0a0a20;border-color:#222244}
.ips-left{display:flex;flex-direction:column;gap:3px;flex:1;min-width:0}
.ips-right{display:flex;flex-direction:column;align-items:flex-end;gap:4px;flex-shrink:0}
.ips-cat{align-self:flex-start;font-size:9px;font-weight:bold;padding:2px 8px;border-radius:10px;border:1px solid}
.ips-cat.critical{background:#2a0015;color:#ff3388;border-color:#ff338855}.ips-cat.vpn{background:#0a0a2a;color:#6699ff;border-color:#6699ff55}
.ips-cat.developer{background:#0a2a0a;color:#44cc44;border-color:#44cc4455}.ips-cat.warning{background:#2a1000;color:#ff8800;border-color:#ff880055}
.ips-bundle{font-size:11px;font-weight:bold;color:#cc88ff;word-break:break-all;direction:ltr;text-align:start}
.ips-reason{font-size:10px;color:#a8a;line-height:1.4}
.ips-ver{font-size:9px;color:#665}
.ips-badge{font-size:9px;font-weight:bold;padding:2px 7px;border-radius:10px;border:1px solid}
.ips-badge.launched{background:#1a0035;color:#aa44ff;border-color:#aa44ff55}.ips-badge.installed{background:#002200;color:#44aa44;border-color:#44aa4455}
.ghost-domains{display:flex;flex-wrap:wrap;gap:4px}
.ghost-domain{font-size:9px;background:#0d0d30;color:#6677cc;border:1px solid #223;padding:1px 6px;border-radius:8px;direction:ltr}
.ghost-more{font-size:9px;color:#667}.ghost-hits{font-size:11px;font-weight:bold;color:#6677ee}
.ghost-label{font-size:9px;color:#778;background:#0a0a1a;padding:2px 6px;border-radius:6px;border:1px solid #223}
.ok{background:#0a1a10;border:1px solid #1a3020;color:#4caf50;padding:20px;border-radius:12px;text-align:center;font-size:14px;margin-bottom:12px}
.footer{font-size:10px;color:#556;text-align:center;margin-top:24px;padding-top:14px;border-top:1px solid #1a2a3a}
</style></head>
<body><div id="app"></div></body></html>`

async function showResult(data) {
  let wv = new WebView()
  await wv.loadHTML(PAGE_HTML, "http://localhost")
  await wv.evaluateJavaScript("(" + clientMain.toString() + ")(" + JSON.stringify(data) + "," + JSON.stringify(I18N) + ")")
  Speech.speak(U.speak.done)
  await wait(1200)
  await wv.present(false)
}

// ───────────────────────── File reading ─────────────────────────
async function readFile(path) {
  let content = null
  let fm = FileManager.iCloud()
  try {
    if (fm.isFileStoredIniCloud && fm.isFileStoredIniCloud(path)) await fm.downloadFileFromiCloud(path)
    content = fm.readString(path)
  } catch (e) {}
  if (!content) { try { content = FileManager.local().readString(path) } catch (e2) {} }
  return content
}

async function msg(title, message) {
  let a = new Alert()
  a.title = title; a.message = message; a.addAction(U.ok)
  await a.present()
}

async function step(title, message, actionLabel) {
  let a = new Alert()
  a.title = title; a.message = message
  a.addAction(actionLabel || U.next)
  a.addCancelAction(U.cancel)
  return (await a.present()) !== -1
}

function classifyContent(content, path) {
  if (looksLikePrivacyReport(content)) return "ndjson"
  if (looksLikeUsageFile(content)) return "ips"
  let name = (path || "").split("/").pop().toLowerCase()
  if (name.endsWith(".ndjson") || name.includes("privacy")) return "ndjson"
  if (name.endsWith(".ips") || name.includes("xp_amp")) return "ips"
  return "unknown"
}

// ───────────────────────── Main ─────────────────────────
async function main() {
  if (!(await step(U.s1t, U.s1m))) return Script.complete()
  if (!(await step(U.s2t, U.s2m))) return Script.complete()
  if (!(await step(U.s3t, U.s3m, U.pick1))) return Script.complete()

  let path1 = await DocumentPicker.openFile()
  if (!path1) return Script.complete()
  let content1 = await readFile(path1)
  if (!content1) return msg(U.error, U.readErr)

  let path2 = null, content2 = null
  let n2 = new Alert()
  n2.title = U.f2t; n2.message = U.f2m
  n2.addAction(U.pick2); n2.addCancelAction(U.skip)
  if ((await n2.present()) !== -1) {
    path2 = await DocumentPicker.openFile()
    if (path2) content2 = await readFile(path2)
  }

  let type1 = classifyContent(content1, path1)
  let type2 = content2 ? classifyContent(content2, path2) : null
  if (type2 && type1 === type2) return msg(U.sameT, type1 === "ndjson" ? U.sameNd : U.sameIps)

  let ndjsonContent = null, ndjsonPath = null, ipsContent = null
  if (type1 === "ndjson" || type2 === "ips") {
    ndjsonContent = content1; ndjsonPath = path1; ipsContent = content2
  } else if (type1 === "ips" || type2 === "ndjson") {
    ipsContent = content1; ndjsonContent = content2; ndjsonPath = path2
  } else return msg(U.unkT, U.unkM)

  if (!ndjsonContent) return msg(U.missT, U.missM)

  let entries = parseNdjson(ndjsonContent)
  let validation = validateReport(entries)
  if (!validation.ok) return msg(U.invT, validation.reason + U.invHint)

  let ipsFindings = [], ipsBundles = null
  let ipsMeta = { iosVersion: null, rootsInstalled: 0 }
  if (ipsContent) {
    let parsed = parseIpsFile(ipsContent)
    ipsFindings = analyzeIps(parsed)
    ipsBundles = new Set((parsed.entries || []).map(e => e.bundleId).filter(Boolean))
    if (parsed.header) {
      let m = (parsed.header.os_version || "").match(/iPhone OS ([\d.]+)/)
      ipsMeta.iosVersion = m ? m[1] : parsed.header.os_version || null
      ipsMeta.rootsInstalled = parsed.header.roots_installed || 0
    }
  }

  let filename = (ndjsonPath || "file").split("/").pop()
  Speech.speak(U.speak.start)

  let res = await analyze(entries, ipsBundles)
  let data = buildData(res, ipsFindings, ipsMeta, filename, !!ipsContent)
  await showResult(data)
}

await main()
Script.complete()

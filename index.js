// ════════════════════════════════════════════════════════════════════════════
//  CruelsSS v2 — iOS Free Fire cheat checker (Arabic / English)
//  Inputs : App Privacy Report (.ndjson) + analytics usage log (.ips)
//           + optional extra analytics logs, match window, live device checks
//  Runs   : Scriptable (iOS).  Only DNS / IP lookups for a short list of
//           suspicious hosts leave the device (never the browsing history).
//  Tip    : every number you may want to tune is in POLICY below.
// ════════════════════════════════════════════════════════════════════════════
const VERSION = "2.1"
const DEVICE_LANG = (Device.language() || "en").toLowerCase().substring(0, 2)
let LANG = DEVICE_LANG === "ar" ? "ar" : "en"

const POLICY = {
  vpnSeverity: "medium",         // a VPN/proxy client by itself: info | medium | high | critical
  vpnInWindowSeverity: "high",   // …when it was active during the match window
  toolInWindowSeverity: "critical", // jailbreak / sideload / MITM tool active during the match
  remoteInWindowSeverity: "high",// remote-control / screen-sharing app active during the match
  sessionGapMs: 120000,          // gap that splits two Free Fire network sessions
  windowPadMin: 10,              // activity this close to the match still counts as "in the window"
  postMatchGraceMin: 3,          // events later than matchEnd + grace are "after the match"
  freshExportMaxMin: 15,         // export older than this (vs. now) → warning
  minCoverageMin: 20,            // monitoring shorter than this → warning
  maxLookupHosts: 600,           // upper bound of hosts sent to DNS / ASN lookups
  lookupBudgetMs: 90000,         // total time budget for the network stage
  doh: true,                     // DNS-over-HTTPS (Google / Cloudflare) + ASN (Team Cymru)
  ipapi: true,                   // enrich the shortlist through ip-api.com (HTTP, free tier)
  probe: true,                   // light HTTP probe of high-scoring hosts
}

// ───────────────────────── Free Fire ─────────────────────────
const FF_LEGIT_CALLERS = new Set(["com.dts.freefireth", "com.dts.freefiremax"])
const isFFLegit = bid => FF_LEGIT_CALLERS.has(bid)
const isFFClone = bid => {
  const b = (bid || "").toLowerCase()
  return !FF_LEGIT_CALLERS.has(bid) && (b.startsWith("com.dts.freefire") || b.includes("freefir"))
}
const isFFAny = bid => isFFLegit(bid) || isFFClone(bid)

// Hosts only the Free Fire client should ever call. A different app calling them = a proxy in the middle.
const FF_PROXY_LOGIN_DOMAINS = new Set([
  "version.ffmax.purplevioleto.com", "version.ggwhitehawk.com", "loginbp.ggpolarbear.com",
  "gin.freefiremobile.com", "100067.connect.garena.com", "100067.msdk.garena.com",
  "client.us.freefiremobile.com", "client.sea.freefiremobile.com",
  "sacnetwork.ggblueshark.com", "sacevent.ggblueshark.com",
])
// Infrastructure confirmed by earlier investigations (first block: raw cheat servers)
const KNOWN_CHEAT_INFRA = {
  "46.202.145.85": "Fatality Cheats — confirmed server",
  "fatalitycheats.xyz": "Fatality Cheats — official cheat domain",
  "anubisw.online": "Confirmed cheat server — Free Fire",
  "api.baontq.xyz": "Confirmed cheat API — Free Fire",
  "version.ffmax.purplevioleto.com": "Modified Free Fire MAX — confirmed cheat",
  "version.ggwhitehawk.com": "White Hawk cheat — confirmed server",
  "loginbp.ggpolarbear.com": "Polar Bear cheat — confirmed server",
}
// Login method of a session (secondary providers; Facebook is detected through m.facebook.com)
const FF_LOGIN_SECONDARY = {
  "twitter.com": "tw", "api.twitter.com": "tw",
  "oauth2.googleapis.com": "gm", "accounts.google.com": "gm", "apis.google.com": "gm",
  "api.vk.com": "vk", "login.vk.com": "vk", "appleid.apple.com": "ap",
}

// Domain families a genuine Free Fire client talks to.  Anything else is "unknown" (not an accusation).
const FF_FAMILIES = [
  ["official", ["freefiremobile.com", "garena.com", "garenanow.com", "ggblueshark.com", "ggpolarbear.com", "ggwhitehawk.com", "purplevioleto.com"]],
  ["google", ["google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "google-analytics.com", "googletagmanager.com", "doubleclick.net", "googlesyndication.com", "googleadservices.com", "firebaseio.com", "firebase.com", "firebaseinstallations.googleapis.com", "crashlytics.com", "app-measurement.com", "gvt1.com", "gvt2.com", "youtube.com", "ytimg.com", "ggpht.com", "admob.com"]],
  ["meta", ["facebook.com", "fbcdn.net", "facebook.net", "fb.com", "fbsbx.com", "instagram.com", "cdninstagram.com", "whatsapp.net", "whatsapp.com"]],
  ["social", ["twitter.com", "twimg.com", "x.com", "vk.com", "vkontakte.ru", "userapi.com", "vk-cdn.net", "line.me", "line-apps.com"]],
  ["apple", ["apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com", "aaplimg.com", "apple-dns.net", "apple.news", "icloud-content.com"]],
  ["unity", ["unity3d.com", "unity.com", "unityads.unity3d.com", "cloud.unity3d.com"]],
  ["sdk", ["adjust.com", "adjust.io", "adjust.world", "appsflyer.com", "applovin.com", "ironsrc.com", "is.com", "supersonicads.com", "vungle.com", "mintegral.com", "mtgglobals.com", "pangleglobal.com", "byteoversea.com", "ibytedtos.com", "inmobi.com", "chartboost.com", "fyber.com", "tapjoy.com", "moloco.com", "smaato.net", "sentry.io", "bugly.qq.com", "qq.com", "gtimg.com", "qpic.cn", "onetrust.com", "cookielaw.org", "singular.net", "branch.io", "bnc.lt", "kochava.com", "digitalturbine.com", "liftoff.io", "tiktokv.com", "tiktokcdn.com", "snapchat.com", "sc-cdn.net"]],
  ["cdn", ["cloudfront.net", "akamaihd.net", "akamaized.net", "akamai.net", "akamaiedge.net", "edgekey.net", "edgesuite.net", "akadns.net", "fastly.net", "fastlylb.net", "fastly-edge.com", "azureedge.net", "llnwd.net", "cdn77.org", "stackpathcdn.com", "cloudflare.com", "cloudflare.net", "cloudflarestorage.com", "cdn.cloudflare.net"]],
  ["cloud", ["amazonaws.com", "aliyuncs.com", "alicdn.com", "myqcloud.com", "qcloud.com", "tencent-cloud.net", "tencentcs.com", "hwcdn.net", "huaweicloud.com", "azure.com", "windows.net", "trafficmanager.net", "appspot.com", "googleusercontent.com"]],
]
const FF_FAMILY_NEUTRAL = new Set(["official", "google", "meta", "social", "apple", "unity", "sdk", "cdn", "cloud"])

// ───────────────────────── Safe / noisy domain families ─────────────────────────
// (never flagged by TLD / keyword rules and never sent to lookups)
const SAFE_SUFFIXES = [
  "apple.com", "icloud.com", "mzstatic.com", "aaplimg.com", "cdn-apple.com", "apple-dns.net", "apple.news", "icloud-content.com", "push.apple.com",
  "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "gvt1.com", "gvt2.com", "youtube.com", "ytimg.com", "ggpht.com", "doubleclick.net", "googlesyndication.com", "google-analytics.com", "googletagmanager.com", "firebaseio.com", "crashlytics.com", "app-measurement.com", "withgoogle.com",
  "facebook.com", "fbcdn.net", "facebook.net", "fb.com", "instagram.com", "cdninstagram.com", "whatsapp.net", "whatsapp.com", "meta.com", "fastly-edge.com",
  "microsoft.com", "live.com", "office.com", "office365.com", "msn.com", "bing.com", "azureedge.net", "windows.net", "msftconnecttest.com", "skype.com", "linkedin.com", "licdn.com",
  "amazon.com", "media-amazon.com", "ssl-images-amazon.com", "cloudfront.net", "akamaiedge.net", "akamaihd.net", "akamai.net", "akamaized.net", "edgekey.net", "edgesuite.net", "akadns.net", "fastly.net", "fastlylb.net",
  "cloudflare.com", "cloudflare-dns.com", "one.one.one.one", "mozilla.org", "mozilla.com", "mozilla.net", "firefox.com",
  "spotify.com", "scdn.co", "spotifycdn.com", "netflix.com", "nflxvideo.net", "nflximg.net", "twitter.com", "twimg.com", "x.com", "t.co", "snapchat.com", "sc-cdn.net",
  "tiktok.com", "tiktokv.com", "tiktokcdn.com", "musical.ly", "byteoversea.com", "ibytedtos.com", "openai.com", "chatgpt.com", "oaistatic.com", "anthropic.com", "claude.ai",
  "garena.com", "garenanow.com", "freefiremobile.com", "ggblueshark.com", "ggpolarbear.com", "ggwhitehawk.com", "purplevioleto.com",
  "digicert.com", "letsencrypt.org", "sectigo.com", "entrust.net", "globalsign.com", "usertrust.com", "verisign.com",
  "wikipedia.org", "wikimedia.org", "whatsapp.com", "telegram.org", "discord.com", "discordapp.com", "discordapp.net", "discord.gg", "discord.media",
]
const SAFE_TLDS = ["apple", "google", "microsoft", "youtube", "amazon", "mozilla"]
// Browsers: their traffic is "the user browsing", not an app talking to a server.
const BROWSER_BUNDLES = new Set([
  "com.apple.mobilesafari", "com.apple.safariviewservice", "com.google.chrome.ios", "org.mozilla.ios.firefox",
  "org.mozilla.ios.focus", "com.brave.ios.browser", "com.microsoft.msedge", "com.opera.operatouch",
  "com.duckduckgo.mobile.ios", "com.vivaldi.vivaldi", "com.kiwibrowser.ios",
])
// Bundles whose traffic is too noisy for domain heuristics (kept from the original tool)
const IGNORED_BUNDLES = new Set(["com.hammerandchisel.discord", "com.zhiliaoapp.musically"])
// Cloudflare ranges flagged as noise in earlier field tests
// Infrastructure Garena itself uses for game servers (raw-IP connections from the real client are normal here)
const FF_GAME_ASN = new Set(["AS63199", "AS21859", "AS45102", "AS37963", "AS132203", "AS45090", "AS55933"])
const FF_GAME_ASNAME_RE = /garena|sea limited|tencent|zenlayer|cds global|alibaba/i
const PUBLIC_DNS_IPS = new Set(["8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220"])
const FALSE_POSITIVE_IPS = new Set([
  "104.29.152.79", "104.29.152.107", "92.223.118.254", "23.221.214.168", "23.192.36.217",
  "54.69.69.125", "104.29.152.189", "104.29.137.146", "104.29.155.56", "104.29.137.203",
  "104.29.155.129", "104.29.137.125", "104.29.158.97", "104.29.152.95", "104.29.153.53",
  "104.29.159.185", "104.29.157.123", "104.29.152.27", "104.29.157.107", "104.29.137.16",
  "104.29.152.164", "104.29.137.53", "104.29.135.227", "104.29.158.139", "104.29.152.157",
  "104.29.156.174", "104.29.156.24", "104.29.154.91", "104.29.155.27", "104.29.156.120",
  "104.29.137.112",
])

// ───────────────────────── Apps ─────────────────────────
// kinds : mitm | vpn | jb | sideload | tools | cleaner | dev | remote | other
// sev   : critical | high | medium | info | "@vpn" (→ POLICY.vpnSeverity)
// [bundleId, name, kind, sev, usageLogOnly?]
const APP_ROWS = [
  ["com.touchingapp.potatsolite", "PotatsoLite", "mitm", "critical"],
  ["com.touchingapp.potatso", "Potatso", "mitm", "critical"],
  ["com.monite.proxyff", "ProxyFF", "mitm", "critical"],
  ["com.shadowrocket.Shadowrocket", "Shadowrocket", "mitm", "high"],
  ["com.liguangming.Shadowrocket", "Shadowrocket", "mitm", "high"],
  ["com.nssurge.inc.surge-ios", "Surge", "vpn", "@vpn"],
  ["com.luo.quantumultx", "Quantumult X", "vpn", "@vpn"],
  ["com.crossutility.quantumult-x", "Quantumult X", "vpn", "@vpn"],
  ["group.com.luo.quantumult", "Quantumult", "vpn", "@vpn"],
  ["com.github.shadowsocks", "Shadowsocks", "vpn", "@vpn"],
  ["com.netease.trojan", "Trojan", "vpn", "@vpn"],
  ["com.hiddify.app", "Hiddify", "vpn", "@vpn"],
  ["com.karing.app", "Karing", "vpn", "@vpn"],
  ["com.metacubex.ClashX", "ClashX", "vpn", "@vpn"],
  ["ws.stash.app", "Stash", "vpn", "@vpn"],
  ["io.nekohasekai.sfavt", "sing-box", "vpn", "@vpn"],
  ["com.ssrss.Ssrss", "SSR", "vpn", "@vpn"],
  ["com.adguard.ios.AdguardPro", "AdGuard Pro", "vpn", "@vpn"],
  ["com.privateinternetaccess.ios", "PIA VPN", "vpn", "@vpn"],
  ["com.anonymousiphone.detoxme", "Detox", "vpn", "@vpn"],
  ["com.futureland.vpnmaster", "VPN Master", "vpn", "@vpn"],
  ["com.cloudflare.1dot1dot1dot1", "Cloudflare 1.1.1.1 (WARP)", "vpn", "@vpn"],
  ["com.wireguard.ios", "WireGuard", "vpn", "@vpn"],
  ["net.openvpn.connect.app", "OpenVPN Connect", "vpn", "@vpn"],
  ["io.nextdns.NextDNS", "NextDNS", "vpn", "info", true],
  ["com.opa334.dopamine", "Dopamine", "jb", "high"],
  ["org.coolstar.sileo", "Sileo", "jb", "high"],
  ["org.coolstar.SileoStore", "Sileo", "jb", "high"],
  ["org.coolstar.odyssey", "Odyssey", "jb", "high"],
  ["com.electrateam.unc0ver", "unc0ver", "jb", "high"],
  ["com.tihmstar.checkra1n", "checkra1n", "jb", "high"],
  ["org.taurine.jailbreak", "Taurine", "jb", "high"],
  ["xyz.palera1n.palera1n", "palera1n", "jb", "high"],
  ["com.opa334.TrollStore", "TrollStore", "jb", "high"],
  ["com.opa334.TrollStoreHelper", "TrollStore Helper", "jb", "high"],
  ["com.opa334.trolldecrypt", "TrollDecrypt", "jb", "high"],
  ["com.opa334.trollfools", "TrollFools", "jb", "high"],
  ["xyz.willy.Zebra", "Zebra", "jb", "high"],
  ["com.cydia.Cydia", "Cydia", "jb", "high"],
  ["com.saurik.Cydia", "Cydia", "jb", "high"],
  ["live.cclerc.geranium", "Geranium", "jb", "high"],
  ["com.rileytestut.AltStore", "AltStore", "sideload", "high"],
  ["com.altstore.altstoreclassic", "AltStore Classic", "sideload", "high"],
  ["com.SideStore.SideStore", "SideStore", "sideload", "high"],
  ["com.sideloadly.sideloadly", "Sideloadly", "sideload", "high"],
  ["com.esign.ios", "ESign", "sideload", "high"],
  ["com.esign.esign", "ESign", "sideload", "high"],
  ["com.kdt.livecontainer", "LiveContainer", "sideload", "high"],
  ["com.iosgods.iosgods", "iOSGods", "tools", "high"],
  ["com.gbox.pubg", "GBox", "tools", "high"],
  ["com.tigisoftware.Filza", "Filza", "tools", "high"],
  ["com.tigisoftware.FilzaFree", "Filza Free", "tools", "high"],
  ["app.ish.iSH", "iSH shell", "tools", "medium"],
  ["com.septudio.SSHClientLite", "SSH Client Lite", "tools", "medium"],
  ["com.shpion.cleaner", "Spion Cleaner", "cleaner", "high"],
  ["com.ifunbox.ifunbox", "iFunBox", "tools", "medium"],
  ["com.limneos.adprivacy", "AdPrivacy", "tools", "medium"],
  ["com.jjcm.nomoread", "NoMoreAd", "tools", "medium"],
  ["com.apple.dt.Xcode", "Xcode", "dev", "medium", true],
  ["com.apple.Preferences.Developer", "Developer settings", "dev", "medium", true],
  ["com.apple.developer", "Apple developer profile", "dev", "medium", true],
  ["developer.apple.wwdc-Release", "Apple Developer app", "dev", "info", true],
  ["com.apple.TestFlight", "TestFlight", "dev", "info", true],
]
const APP_BY_ID = new Map(APP_ROWS.map(r => [r[0].toLowerCase(), { bid: r[0], name: r[1], kind: r[2], sev: r[3], usageOnly: !!r[4] }]))

// Substring keywords on the (lower-case) bundle id: distinctive names only
const APP_KEYWORDS = [
  ["shadowrocket", "Shadowrocket", "mitm", "high"], ["potatso", "Potatso", "mitm", "critical"], ["proxyff", "ProxyFF", "mitm", "critical"],
  ["quantumult", "Quantumult", "vpn", "@vpn"], ["shadowsocks", "Shadowsocks", "vpn", "@vpn"], ["hiddify", "Hiddify", "vpn", "@vpn"],
  ["clashx", "Clash", "vpn", "@vpn"], ["v2ray", "V2Ray client", "vpn", "@vpn"], ["v2box", "V2Box", "vpn", "@vpn"], ["singbox", "sing-box", "vpn", "@vpn"],
  ["wireguard", "WireGuard", "vpn", "@vpn"], ["openvpn", "OpenVPN", "vpn", "@vpn"], ["psiphon", "Psiphon", "vpn", "@vpn"],
  ["nordvpn", "NordVPN", "vpn", "@vpn"], ["expressvpn", "ExpressVPN", "vpn", "@vpn"], ["surfshark", "Surfshark", "vpn", "@vpn"],
  ["protonvpn", "Proton VPN", "vpn", "@vpn"], ["windscribe", "Windscribe", "vpn", "@vpn"], ["tunnelbear", "TunnelBear", "vpn", "@vpn"],
  ["hysteria", "Hysteria", "vpn", "@vpn"], ["vpn", "VPN client", "vpn", "@vpn"], ["proxy", "Proxy client", "vpn", "@vpn"],
  ["dopamine", "Dopamine", "jb", "high"], ["sileo", "Sileo", "jb", "high"], ["trollstore", "TrollStore", "jb", "high"],
  ["trollfools", "TrollFools", "jb", "high"], ["trolldecrypt", "TrollDecrypt", "jb", "high"], ["trollhelper", "TrollHelper", "jb", "high"],
  ["unc0ver", "unc0ver", "jb", "high"], ["checkra1n", "checkra1n", "jb", "high"], ["palera1n", "palera1n", "jb", "high"],
  ["jailbreak", "Jailbreak tool", "jb", "high"], ["cydia", "Cydia", "jb", "high"], ["geranium", "Geranium", "jb", "high"],
  ["substrate", "Tweak injection", "jb", "high"], ["substitute", "Tweak injection", "jb", "high"], ["libhooker", "libhooker", "jb", "high"], ["ellekit", "ElleKit", "jb", "high"],
  ["altstore", "AltStore", "sideload", "high"], ["sidestore", "SideStore", "sideload", "high"], ["sideloadly", "Sideloadly", "sideload", "high"],
  ["sideload", "Sideload tool", "sideload", "high"], ["livecontainer", "LiveContainer", "sideload", "high"], ["tweakbox", "TweakBox", "sideload", "high"],
  ["filza", "Filza", "tools", "high"], ["iosgods", "iOSGods", "tools", "high"],
  ["cheat", "Cheat tool", "tools", "high"], ["aimbot", "Aimbot", "tools", "high"], ["modmenu", "Mod menu", "tools", "high"], ["inject", "Injector", "tools", "high"],
  ["anydesk", "AnyDesk", "remote", "info"], ["teamviewer", "TeamViewer", "remote", "info"], ["rustdesk", "RustDesk", "remote", "info"],
  ["parsec", "Parsec", "remote", "info"], ["splashtop", "Splashtop", "remote", "info"], ["remotedesktop", "Remote Desktop", "remote", "info"],
  ["airdroid", "AirDroid", "remote", "info"], ["apowermirror", "ApowerMirror", "remote", "info"], ["letsview", "LetsView", "remote", "info"],
]
// Whole-token keywords (a token = part of the bundle id between . - _)
const APP_TOKEN_KEYWORDS = [
  ["esign", "ESign", "sideload", "high"], ["ksign", "KSign", "sideload", "high"], ["gbox", "GBox", "tools", "high"],
  ["zebra", "Zebra", "jb", "high"], ["surge", "Surge", "vpn", "@vpn"], ["trojan", "Trojan", "vpn", "@vpn"], ["karing", "Karing", "vpn", "@vpn"],
  ["clash", "Clash", "vpn", "@vpn"], ["tunnel", "Tunnel app", "vpn", "@vpn"], ["hack", "Hack tool", "tools", "high"], ["vnc", "VNC viewer", "remote", "info"],
  ["scarlet", "Scarlet", "sideload", "high"],
]
const KIND_LABEL_KEY = {
  mitm: "kind_mitm", vpn: "kind_vpn", jb: "kind_jb", sideload: "kind_sideload", tools: "kind_tools",
  cleaner: "kind_cleaner", dev: "kind_dev", remote: "kind_remote", other: "kind_other",
}

// ───────────────────────── Hosting / proxy infrastructure ─────────────────────────
// Whole-word matched against ISP / org / AS name (so "bol" no longer matches "symbol")
const VPS_HOSTING_KEYWORDS = [
  "hostinger", "hstgr", "locaweb", "kinghost", "umbler", "hostgator", "uol host", "uolhost", "bol", "bol.com.br", "redehost", "weblink",
  "brasileirohost", "br.host", "dialhost", "serverspace", "melhorhospedagem", "ibrcom", "masterweb", "superdomin", "plankton", "vps.br",
  "digitalocean", "linode", "akamai connected cloud", "vultr", "hetzner", "ovh", "ovhcloud", "contabo", "ionos", "godaddy", "siteground", "cloudways",
  "amazon", "aws", "amazonaws", "google cloud", "googlecloud", "microsoft azure", "azure", "alibaba cloud", "alibabacloud", "tencent cloud", "tencentcloud",
  "hstgr.cloud", "srv.umbler", "kinghost.net", "locaweb.com.br", "choopa", "psychz", "m247", "serverius", "frantech", "buyvm", "sharktech", "quadranet",
  "nexeon", "servermania", "hostwinds", "racknerd", "dedipath", "spartanhost", "cloudie", "tsohost", "wavenet", "fasthosts", "multacom", "telus",
  "fdcservers", "fdc servers", "leaseweb", "colocation america", "b2 net", "b2net", "path.net", "datacamp", "tzulo", "coresite",
  "namecheap", "bluehost", "unifiedlayer", "liquidweb", "scaleway", "upcloud", "oracle cloud", "softlayer", "rackspace", "zenlayer", "cdn77", "colocrossing",
  "hivelocity", "interserver", "dreamhost", "kamatera", "aruba", "strato", "worldstream", "combahton", "ddos-guard", "selectel", "timeweb", "vdsina", "aeza",
  "stark industries", "hostkey", "clouvider", "bandwagon", "dmit", "cloudcone", "virmach", "ramnode", "hosthatch", "ssdnodes",
]
const VPS_REGEXES = VPS_HOSTING_KEYWORDS.map(kw => ({ kw, re: new RegExp("(^|[^a-z0-9])" + kw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "([^a-z0-9]|$)") }))
// ASNs seen behind real cheat proxies (kept from the original tool)
const CHEAT_PROXY_ASN = {
  "AS35916": "Multacom (cheat proxy LA)", "AS47583": "Hostinger International (cheat proxy BR)",
  "AS60781": "LeaseWeb Netherlands", "AS28753": "LeaseWeb Deutschland", "AS16276": "OVH SAS",
  "AS14061": "DigitalOcean", "AS20473": "Choopa / Vultr", "AS8100": "QuadraNet",
  "AS40065": "Cnservers / FDC Servers", "AS53667": "FranTech Solutions", "AS395954": "Leaseweb USA",
  "AS13335": "Cloudflare (CDN/Proxy)", "AS209": "CenturyLink / Lumen", "AS7203": "Sharktech",
}
// Big edge / platform networks: a hit here says nothing about a VPS
const EDGE_ASN = new Set(["AS13335", "AS20940", "AS16625", "AS21342", "AS34164", "AS54113", "AS15169", "AS8075", "AS32934", "AS714", "AS6185", "AS2906", "AS36183", "AS22822"])
const RDNS_VPS_REGEXES = [
  /\.hstgr\.cloud$/, /^srv\d+\./, /(^|[.\-])vps([.\-\d]|$)/, /\.kinghost\.net$/, /\.locaweb\.com\.br$/, /\.umbler\.net$/, /\.hostgator\.com\.br$/,
  /\.vultrusercontent\.com$/, /\.linodeusercontent\.com$/, /\.members\.linode\.com$/, /\.digitalocean\.com$/, /\.clients\.your-server\.de$/,
  /\.contaboserver\.net$/, /\.ip-\d+-\d+-\d+\.eu$/, /\.ovh\.(net|us|ca)$/, /\.kimsufi\.com$/, /\.static\.hvvc\.us$/, /^static\.\d+\.\d+\.\d+\.\d+\.clients/,
  /dedicated|\.server\.|colo(cation)?\./,
]

// ───────────────────────── Domain risk rules ─────────────────────────
const SUSPICIOUS_TLDS = [
  ".site", ".store", ".netlify.app", ".xyz", ".pw", ".top", ".click", ".bid", ".win", ".stream", ".download",
  ".icu", ".gq", ".cf", ".ml", ".ga", ".tk", ".monster", ".fun", ".rest", ".bar", ".lol",
]
const SUFFIX_RULES = [
  { cat: "auth", suffix: ["keyauth.win", "keyauth.cc", "keyauth.com", "auth.gg", "api.auth.gg", "cryptolens.io", "licensegate.io"] },
  { cat: "tunnel", suffix: ["ngrok.io", "ngrok-free.app", "ngrok.app", "ngrok.dev", "trycloudflare.com", "loca.lt", "localtunnel.me", "serveo.net", "localhost.run", "playit.gg", "pinggy.io", "ddns.net", "duckdns.org", "hopto.org", "zapto.org", "sytes.net", "servegame.com", "myftp.org", "no-ip.org", "no-ip.biz", "no-ip.info", "freeddns.org", "dynu.net", "dnsalias.com", "3utilities.com"] },
  { cat: "paste", suffix: ["pastebin.com", "paste.ee", "hastebin.com", "rentry.co", "rentry.org", "ghostbin.com", "controlc.com", "privatebin.net", "raw.githubusercontent.com", "gist.githubusercontent.com"] },
  { cat: "files", suffix: ["transfer.sh", "file.io", "gofile.io", "anonfiles.com", "mediafire.com", "mega.nz", "mega.io", "dl.dropboxusercontent.com", "1fichier.com", "pixeldrain.com", "catbox.moe"] },
  { cat: "bot", suffix: ["api.telegram.org", "t.me", "telegra.ph", "hooks.slack.com"] },
  { cat: "serverless", suffix: ["workers.dev", "pages.dev", "vercel.app", "netlify.app", "herokuapp.com", "onrender.com", "glitch.me", "repl.co", "replit.dev", "replit.app", "fly.dev", "railway.app", "deno.dev", "cyclic.app", "koyeb.app", "github.io", "gitlab.io", "000webhostapp.com", "infinityfreeapp.com", "epizy.com", "rf.gd"] },
]
const WEAK_TOKENS = ["proxy", "vpn", "socks", "tunnel", "forward", "gate", "mitm", "inject", "bypass", "spoof", "crack", "exploit", "payload"]
// Sideload / signing / jailbreak ecosystem (matched against the labels of a domain)
const SIDELOAD_TOKENS_EXACT = ["esign", "ksign", "gbox", "ipa", "ipas", "scarlet", "trollstore", "sideload"]
const SIDELOAD_SUBSTR = ["altstore", "sidestore", "sideloadly", "trollstore", "trollfools", "iosgods", "appvalley", "tutuapp", "tweakbox", "buildstore", "pandahelper", "cydia", "sileo", "unc0ver", "checkra", "palera1n", "chungchi", "signulous", "ipasign", "usescarlet", "jailbreak", "enterprisecert", "iosapp-sign", "ios-sign"]
const CHEAT_GAME_WORDS = ["freefire", "free-fire", "garena", "ffmax", "ffh", "pubg", "codm", "bgmi"]
const CHEAT_WORDS = ["hack", "cheat", "mod", "esp", "aim", "inject", "bypass", "unlock", "panel", "loader", "vip", "diamond", "generator", "antiban", "headshot", "wallhack"]
const CHEAT_STRONG_SUBSTR = ["aimbot", "wallhack", "modmenu", "injector", "antiban", "unbanner", "cheatengine", "spoofer"]
const CHEAT_LEGIT_HACK = ["hackernoon", "hackerone", "hackmd", "hackster", "hackaday", "hackerrank", "hackthebox", "hackthissite", "hackclub", "hackernews", "hackerearth", "cheatsheet", "hackathon"]

// Severity of a rule by who contacted the domain.  null = ignore.
const CTX_SEV = {
  ff: { auth: "high", tunnel: "high", paste: "high", files: "medium", bot: "medium", serverless: "medium", tld: "medium", word: "medium", sideload: "high", cheat: "high", rawip: "info" },
  risk: { auth: "high", tunnel: "high", paste: "medium", files: "medium", bot: "info", serverless: "medium", tld: "medium", word: "medium", sideload: "high", cheat: "high", rawip: "medium" },
  other: { auth: "medium", tunnel: "info", paste: "info", files: null, bot: null, serverless: null, tld: "info", word: null, sideload: "medium", cheat: "medium", rawip: "info" },
  browser: { auth: "medium", sideload: "medium", cheat: "medium", tld: "info" },
  system: {},
}

// ───────────────────────── Usage-log (.ips) extras ─────────────────────────
const IPS_JAILBREAK_PATHS = [
  "/Applications/Cydia.app", "/Applications/Sileo.app", "/Applications/Zebra.app", "/Applications/Filza.app", "/Applications/Installer.app",
  "/Library/MobileSubstrate/MobileSubstrate.dylib", "/Library/MobileSubstrate/DynamicLibraries", "/usr/lib/TweakInject", "/usr/libexec/cydia",
  "/bin/bash", "/usr/sbin/sshd", "/usr/bin/ssh", "/etc/apt", "/private/var/lib/apt", "/private/var/lib/cydia", "/var/jb", "/var/jb/usr",
  "/var/lib/dpkg", "/private/preboot/procursus", "/var/binpack", "/.installed_unc0ver", "/.bootstrapped_electra", "/usr/bin/ldid",
]
const INJECT_IMAGE_RE = /(substrate|substitute|libhooker|ellekit|frida|cycript|tweakinject|\/var\/jb\/|mobilesubstrate|cheat|hack|aimbot|modmenu|injector|dobby|fishhook|\besp\b)/i
const JB_PROCESS_RE = /^(jailbreakd|launchdhook|systemhook|ellekit|substrated|sshd|dropbear|frida-server|frida-helper|trollstorehelper|trollstore|filza|cydia|sileo|zebra|dpkg|apt|ldid|opainject|trollinstaller|esign|ksign|gbox|altstore|sidestore|sideloadly)/i
// XNU cs_validation_category (informational; verify manually)
const CS_CATEGORY = { 2: "TestFlight", 3: "Development", 4: "App Store", 5: "Enterprise", 7: "Local signing" }

// ───────────────────────── Helpers ─────────────────────────
const wait = ms => new Promise(resolve => Timer.schedule(ms, false, resolve))
const lc = s => (s == null ? "" : String(s)).toLowerCase()
const tsOf = v => { if (!v) return NaN; const t = new Date(v).getTime(); return t }
const SEV_RANK = { critical: 4, high: 3, medium: 2, info: 1 }
const maxSev = (a, b) => (SEV_RANK[a] >= SEV_RANK[b] ? a : b)
const resolveSev = s => (s === "@vpn" ? POLICY.vpnSeverity : s)

function isIPv4(s) { return /^(\d{1,3}\.){3}\d{1,3}$/.test(s || "") }
function isIPv6(s) { return !!s && s.indexOf(":") !== -1 && s.indexOf(".") === -1 }
function isIP(s) { return isIPv4(s) || isIPv6(s) }
function underDomain(d, suffix) { return d === suffix || d.endsWith("." + suffix) }
function matchSuffix(d, list) { for (const s of list) if (underDomain(d, s)) return s; return null }
function isSafeDomain(d) {
  if (!d) return false
  if (matchSuffix(d, SAFE_SUFFIXES)) return true
  const tld = d.split(".").pop()
  return SAFE_TLDS.indexOf(tld) !== -1
}
function ffFamily(d) {
  for (const [fam, list] of FF_FAMILIES) if (matchSuffix(d, list)) return fam
  return null
}
async function pool(items, size, fn) {
  const out = new Array(items.length)
  let i = 0
  async function worker() { while (i < items.length) { const k = i++; out[k] = await fn(items[k], k) } }
  await Promise.all(Array.from({ length: Math.min(size, items.length) }, worker))
  return out
}
function uniq(a) { return Array.from(new Set(a)) }
function minOf(a) { let m = Infinity; for (const v of a) if (v < m) m = v; return m }
function maxOf(a) { let m = -Infinity; for (const v of a) if (v > m) m = v; return m }

// ───────────────────────── App classification ─────────────────────────
const APP_KEYWORDS_SORTED = APP_KEYWORDS.slice().sort((a, b) => b[0].length - a[0].length)
const RISK_KINDS = new Set(["mitm", "vpn", "jb", "sideload", "tools", "cleaner", "remote"])
const _clsCache = new Map()
function classifyBundle(bid) {
  if (!bid) return null
  if (_clsCache.has(bid)) return _clsCache.get(bid)
  const res = _classifyBundle(bid)
  _clsCache.set(bid, res)
  return res
}
function _classifyBundle(bid) {
  const low = bid.toLowerCase()
  if (isFFClone(bid)) return { bid, name: bid, kind: "clone", sev: "critical", via: "clone", usageOnly: false }
  if (isFFLegit(bid)) return null
  const exact = APP_BY_ID.get(low)
  if (exact) return { ...exact, sev: resolveSev(exact.sev), via: "exact" }
  if (low.startsWith("com.apple.") || BROWSER_BUNDLES.has(low)) return null
  for (const [id, r] of APP_BY_ID) {
    if (low.startsWith(id.toLowerCase() + ".")) return { ...r, sev: resolveSev(r.sev), via: "prefix" }
  }
  if (low.indexOf("cheatsheet") !== -1) return null
  const tokens = low.split(/[.\-_]/)
  for (const [kw, name, kind, sev] of APP_TOKEN_KEYWORDS) {
    if (tokens.indexOf(kw) !== -1) return { bid, name, kind, sev: resolveSev(sev), via: "token", kw, usageOnly: false }
  }
  for (const [kw, name, kind, sev] of APP_KEYWORDS_SORTED) {
    if (low.indexOf(kw) !== -1) return { bid, name, kind, sev: resolveSev(sev), via: "keyword", kw, usageOnly: false }
  }
  return null
}
// Who is talking?  ff | browser | risk | system | other
function ctxOf(bid) {
  const low = lc(bid)
  if (isFFAny(bid)) return "ff"
  if (BROWSER_BUNDLES.has(low)) return "browser"
  const c = classifyBundle(bid)
  if (c && RISK_KINDS.has(c.kind)) return "risk"
  if (low.startsWith("com.apple.")) return "system"
  return "other"
}

// ───────────────────────── Domain rules ─────────────────────────
function domainRisk(dom) {
  const out = []
  if (!dom) return out
  if (isIPv4(dom)) { if (PUBLIC_DNS_IPS.has(dom)) return out; out.push({ cat: "rawip", hit: dom }); return out }
  if (isSafeDomain(dom)) return out
  for (const r of SUFFIX_RULES) { const s = matchSuffix(dom, r.suffix); if (s) out.push({ cat: r.cat, hit: s }) }
  const labels = dom.split(".")
  const body = labels.length > 1 ? labels.slice(0, -1) : labels
  const tokens = []
  for (const l of body) for (const t of l.split(/[-_]/)) if (t) tokens.push(t)
  const flat = tokens.join("-")
  // sideload / signing / jailbreak ecosystem
  let sl = tokens.find(t => SIDELOAD_TOKENS_EXACT.indexOf(t) !== -1)
  if (!sl) sl = SIDELOAD_SUBSTR.find(s => flat.indexOf(s) !== -1)
  if (sl) out.push({ cat: "sideload", hit: sl })
  // cheat sites
  if (!CHEAT_LEGIT_HACK.some(w => flat.indexOf(w) !== -1)) {
    let ch = CHEAT_STRONG_SUBSTR.find(w => flat.indexOf(w) !== -1)
    if (!ch && CHEAT_GAME_WORDS.some(g => flat.indexOf(g) !== -1)) ch = CHEAT_WORDS.find(w => flat.indexOf(w) !== -1)
    if (!ch) ch = tokens.find(t => t === "cheat" || t === "cheats" || t === "hack" || t === "hacks" || t === "hax")
    if (ch) out.push({ cat: "cheat", hit: ch })
  }
  const weak = tokens.find(t => WEAK_TOKENS.indexOf(t) !== -1)
  if (weak) out.push({ cat: "word", hit: weak })
  const tld = SUSPICIOUS_TLDS.find(t => dom.endsWith(t))
  if (tld) out.push({ cat: "tld", hit: tld })
  return out
}
// Best severity of the rule hits for a given context; returns {sev, hits}
function ruleVerdict(ctx, hits) {
  const m = CTX_SEV[ctx] || {}
  let sev = null
  const used = []
  for (const h of hits) {
    const s = m[h.cat]
    if (!s) continue
    used.push(h)
    sev = sev ? maxSev(sev, s) : s
  }
  return { sev, hits: used }
}

// ───────────────────────── Parsing ─────────────────────────
function parseNdjson(content) {
  const trimmed = content.trim()
  if (trimmed.startsWith("[")) { try { return JSON.parse(trimmed).filter(e => e && typeof e === "object") } catch (e) {} }
  const out = []
  for (const l of trimmed.split("\n")) {
    const s = l.trim()
    if (!s) continue
    try { const o = JSON.parse(s); if (o && typeof o === "object") out.push(o) } catch (e) {}
  }
  return out
}
// .ips: first line = header JSON, the rest = body (object or array)
function parseIpsGeneric(content) {
  const text = content.trim()
  let header = null, body = null
  const nl = text.indexOf("\n")
  const first = nl === -1 ? text : text.slice(0, nl)
  if (first.startsWith("{")) { try { header = JSON.parse(first) } catch (e) {} }
  if (header && nl !== -1) { try { body = JSON.parse(text.slice(nl + 1).trim()) } catch (e) {} }
  if (!header && !body) { try { body = JSON.parse(text) } catch (e) {} }
  if (header && body === null) {
    // legacy layout: header line + data line, possibly with blank lines in between
    const lines = text.split("\n").map(l => l.trim()).filter(Boolean)
    const dl = lines.find(l => l.startsWith("["))
    if (dl) { try { body = JSON.parse(dl) } catch (e) {} }
  }
  return { header, body }
}
function parseUsageLog(content) {
  const g = parseIpsGeneric(content)
  let entries = Array.isArray(g.body) ? g.body : []
  if (!entries.length && g.body && Array.isArray(g.body.data)) entries = g.body.data
  return { header: g.header, entries }
}
function parseIpsTs(s) {
  if (!s) return NaN
  const m = String(s).match(/(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?\s*([+-]\d{2}):?(\d{2})?/)
  if (!m) return tsOf(s)
  const off = (parseInt(m[7], 10) * 60 + Math.sign(parseInt(m[7], 10) || 1) * parseInt(m[8] || "0", 10)) * 60000
  return Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) - off
}
function exportTimeFromName(name) {
  const m = (name || "").match(/(\d{4})-(\d{2})-(\d{2})T(\d{2})_(\d{2})_(\d{2})/)
  if (!m) return NaN
  return new Date(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]).getTime()
}
// What is this file?
function classifyFile(content, name) {
  const head = content.slice(0, 1500)
  const low = lc(name)
  if (head.indexOf("networkActivity") !== -1 || (head.indexOf("bundleID") !== -1 && head.indexOf("timeStamp") !== -1) || low.endsWith(".ndjson")) return "ndjson"
  if (head.indexOf("xp_amp_app_usage") !== -1 || head.indexOf("usageClientId") !== -1 || low.indexOf("xp_amp") !== -1) return "usage"
  if (low.indexOf("jetsam") !== -1 || head.indexOf("\"processes\"") !== -1) return "jetsam"
  if (head.indexOf("\"bug_type\"") !== -1 || low.endsWith(".ips")) {
    if (head.indexOf("roots_installed") !== -1 && head.indexOf("\"[") !== -1) return "usage"
    return "ips"
  }
  return "unknown"
}
// Structure checks (hard failures)
function validateReport(entries) {
  if (!entries || entries.length === 0) return { ok: false, key: "vEmpty" }
  const hasNet = entries.some(e => e.type === "networkActivity")
  const hasAccess = entries.some(e => e.type === "access")
  if (!hasNet && !hasAccess) return { ok: false, key: "vNoNet" }
  if (!entries.some(e => e.bundleID || (e.accessor && e.accessor.identifier))) return { ok: false, key: "vNoBundle" }
  if (!entries.some(e => e.timeStamp)) return { ok: false, key: "vNoTs" }
  const ts = entries.map(e => e.timeStamp).filter(Boolean)
  const valid = ts.filter(t => { const y = parseInt(String(t).slice(0, 4), 10); return y >= 2020 && y <= 2035 })
  if (valid.length < ts.length * 0.5) return { ok: false, key: "vBadTs" }
  const net = entries.filter(e => e.type === "networkActivity")
  if (net.length > 0 && net.filter(e => e.domain && e.bundleID).length < net.length * 0.3) return { ok: false, key: "vFewNet" }
  return { ok: true }
}
function prepareNet(entries) {
  const net = []
  for (const e of entries) {
    if (e.type !== "networkActivity") continue
    const t2 = tsOf(e.timeStamp)
    const f = tsOf(e.firstTimeStamp)
    const t1 = isNaN(f) ? t2 : f
    net.push({
      bid: e.bundleID || "", dom: lc(e.domain), hits: e.hits || 1, t1, t2,
      init: e.initiatedType || "", owner: e.domainOwner || "", dtype: e.domainType || "",
    })
  }
  return net
}
function prepareAccess(entries) {
  const out = []
  for (const e of entries) {
    if (e.type !== "access") continue
    const id = e.accessor && e.accessor.identifier ? e.accessor.identifier : (e.bundleID || "")
    out.push({ bid: id, cat: e.category || "?", kind: e.kind || "", t: tsOf(e.timeStamp) })
  }
  return out
}

// ───────────────────────── Context ─────────────────────────
function buildContext(input, opts) {
  const net = prepareNet(input.entries)
  const access = prepareAccess(input.entries)
  const now = opts.now || Date.now()
  const pts = []
  const lim = now + 5 * 60000
  for (const n of net) { if (!isNaN(n.t1) && n.t1 <= lim) pts.push(n.t1); if (!isNaN(n.t2) && n.t2 <= lim) pts.push(n.t2) }
  const first = pts.length ? minOf(pts) : NaN
  const last = pts.length ? maxOf(pts) : NaN
  const byBundle = new Map()
  for (const n of net) {
    if (!n.bid) continue
    let s = byBundle.get(n.bid)
    if (!s) { s = { bid: n.bid, hits: 0, t1: Infinity, t2: -Infinity, doms: new Map() }; byBundle.set(n.bid, s) }
    s.hits += n.hits
    if (n.t1 < s.t1) s.t1 = n.t1
    if (n.t2 > s.t2) s.t2 = n.t2
    const d = s.doms.get(n.dom) || { dom: n.dom, hits: 0, t1: Infinity, t2: -Infinity }
    d.hits += n.hits; if (n.t1 < d.t1) d.t1 = n.t1; if (n.t2 > d.t2) d.t2 = n.t2
    s.doms.set(n.dom, d)
  }
  let win = null
  if (opts.win && !isNaN(opts.win.start) && !isNaN(opts.win.end) && opts.win.end > opts.win.start) {
    const pad = POLICY.windowPadMin * 60000
    win = { start: opts.win.start, end: opts.win.end, from: opts.win.start - pad, to: opts.win.end + pad }
  }
  return { net, access, now, first, last, byBundle, win, uptimeMin: pts.length ? Math.floor((last - first) / 60000) : null, staleMin: pts.length ? Math.floor((now - last) / 60000) : null }
}
// Relation of an activity interval to the match window: in | spans | out | null (no window)
function winRel(ctx, t1, t2) {
  const w = ctx.win
  if (!w) return null
  const a = isNaN(t1) ? t2 : t1, b = isNaN(t2) ? t1 : t2
  if ((a >= w.from && a <= w.to) || (b >= w.from && b <= w.to)) return "in"
  if (a < w.from && b > w.to) return "spans"
  return "out"
}
const REL_RANK = { in: 3, spans: 2, out: 1 }
const bestRel = (a, b) => (!a ? b : !b ? a : REL_RANK[a] >= REL_RANK[b] ? a : b)

function mkF(id, sev, cat, k, a) { return { id, sev, cat, k, a: a || [], why: [], ev: [], win: null, src: [], note: null } }
function addWhy(f, k, ...a) { f.why.push({ k, a }); return f }
function topDoms(s, n) {
  return Array.from(s.doms.values()).sort((x, y) => y.hits - x.hits).slice(0, n)
    .map(d => ({ app: s.bid, dom: d.dom, hits: d.hits, t1: d.t1, t2: d.t2 }))
}

// ───────────────────────── Free Fire sessions ─────────────────────────
function ffSessions(ctx) {
  const pts = []
  for (const n of ctx.net) {
    if (!isFFAny(n.bid)) continue
    if (!isNaN(n.t1)) pts.push({ t: n.t1, dom: n.dom, bid: n.bid })
    if (!isNaN(n.t2) && n.t2 !== n.t1) pts.push({ t: n.t2, dom: n.dom, bid: n.bid })
  }
  pts.sort((a, b) => a.t - b.t)
  const groups = []
  let cur = []
  for (const p of pts) {
    if (cur.length && p.t - cur[cur.length - 1].t > POLICY.sessionGapMs) { groups.push(cur); cur = [] }
    cur.push(p)
  }
  if (cur.length) groups.push(cur)
  return groups.map(g => {
    const doms = new Set(g.map(p => p.dom))
    let login = null
    if (doms.has("m.facebook.com")) login = "fb"
    else for (const d of doms) if (FF_LOGIN_SECONDARY[d]) { login = FF_LOGIN_SECONDARY[d]; break }
    return { start: g[0].t, end: g[g.length - 1].t, login, bundle: g[g.length - 1].bid, n: g.length, doms: doms.size }
  })
}

// ───────────────────────── Local analysis ─────────────────────────
function runLocal(ctx, input) {
  const F = []
  const checks = []
  const add = f => { F.push(f); return f }
  const chk = (id, st, a) => checks.push({ id, st, a: a || [] })
  const win = ctx.win
  const grace = POLICY.postMatchGraceMin * 60000
  const out = { ff: null, appStore: null, usage: null, sensors: [], timelineKeys: new Set() }

  // 1 ── integrity / freshness / coverage ───────────────────────────────
  {
    let st = "ok"
    const future = ctx.net.filter(n => n.t2 > ctx.now + 5 * 60000 || n.t1 > ctx.now + 5 * 60000).length
    const inverted = ctx.net.filter(n => !isNaN(n.t1) && !isNaN(n.t2) && n.t1 > n.t2 + 1000).length
    const apple = ctx.net.filter(n => n.bid.startsWith("com.apple.")).length
    if (future) { const f = add(mkF("integrity:future", future < 10 && future < ctx.net.length * 0.01 ? "medium" : "high", "integrity", "f_integrity")); addWhy(f, "w_future", future); st = "fail" }
    if (inverted) { const f = add(mkF("integrity:inverted", "medium", "integrity", "f_integrity")); addWhy(f, "w_inverted", inverted); if (st === "ok") st = "warn" }
    if (ctx.net.length > 100 && apple === 0) { const f = add(mkF("integrity:noapple", "medium", "integrity", "f_integrity")); addWhy(f, "w_noApple"); if (st === "ok") st = "warn" }
    chk("c_integrity", st)

    let fresh = "ok"
    if (ctx.staleMin !== null && ctx.staleMin > POLICY.freshExportMaxMin) {
      fresh = "warn"
      const f = add(mkF("fresh:stale", "medium", "freshness", "f_stale", [{ m: ctx.staleMin }]))
      addWhy(f, "w_stale")
    }
    chk("c_fresh", fresh, [{ m: ctx.staleMin }])

    let cov = "ok"
    if (ctx.uptimeMin !== null && ctx.uptimeMin < POLICY.minCoverageMin) {
      cov = "warn"
      addWhy(add(mkF("cov:short", "medium", "coverage", "f_short", [{ m: ctx.uptimeMin }])), "w_short")
    }
    if (win) {
      if (ctx.last < win.end) { cov = "fail"; addWhy(add(mkF("cov:end", "high", "coverage", "f_noCoverEnd")), "w_noCoverEnd") }
      if (ctx.first > win.start) { if (cov === "ok") cov = "warn"; addWhy(add(mkF("cov:start", "medium", "coverage", "f_noCoverStart")), "w_noCoverStart") }
    }
    chk("c_coverage", cov)
  }

  // 2 ── proxy login bypass + known cheat infrastructure ───────────────
  {
    const seenLegit = new Set()
    for (const n of ctx.net) if (isFFLegit(n.bid) && FF_PROXY_LOGIN_DOMAINS.has(n.dom)) seenLegit.add(n.dom)
    const pl = new Map()
    for (const n of ctx.net) {
      if (!n.bid || isFFLegit(n.bid) || IGNORED_BUNDLES.has(n.bid)) continue
      if (!FF_PROXY_LOGIN_DOMAINS.has(n.dom) || seenLegit.has(n.dom)) continue
      const o = pl.get(n.dom) || { dom: n.dom, apps: new Map(), hits: 0, t1: Infinity, t2: -Infinity }
      o.hits += n.hits; if (n.t1 < o.t1) o.t1 = n.t1; if (n.t2 > o.t2) o.t2 = n.t2
      o.apps.set(n.bid, (o.apps.get(n.bid) || 0) + n.hits)
      pl.set(n.dom, o)
    }
    for (const o of pl.values()) {
      const f = add(mkF("proxylogin:" + o.dom, "critical", "proxy_login", "f_proxyLogin", [o.dom]))
      addWhy(f, "w_ffOnlyDomain"); f.win = winRel(ctx, o.t1, o.t2); f.src = ["network"]
      for (const [app, h] of o.apps) f.ev.push({ app, dom: o.dom, hits: h, t1: o.t1, t2: o.t2 })
    }
    chk("c_proxyLogin", pl.size ? "fail" : "ok")

    const km = new Map()
    for (const n of ctx.net) {
      if (isFFLegit(n.bid) && FF_PROXY_LOGIN_DOMAINS.has(n.dom)) continue
      for (const ind of Object.keys(KNOWN_CHEAT_INFRA)) {
        if (!underDomain(n.dom, ind.toLowerCase())) continue
        if (FF_PROXY_LOGIN_DOMAINS.has(ind.toLowerCase()) && isFFLegit(n.bid)) continue
        if (pl.has(ind.toLowerCase())) continue // already reported as a proxy-login bypass
        const o = km.get(ind) || { ind, apps: new Map(), hits: 0, t1: Infinity, t2: -Infinity }
        o.hits += n.hits; if (n.t1 < o.t1) o.t1 = n.t1; if (n.t2 > o.t2) o.t2 = n.t2
        if (n.bid) o.apps.set(n.bid, (o.apps.get(n.bid) || 0) + n.hits)
        km.set(ind, o)
      }
    }
    for (const o of km.values()) {
      const f = add(mkF("infra:" + o.ind, "critical", "known_infra", "f_knownInfra", [o.ind]))
      addWhy(f, "w_desc", KNOWN_CHEAT_INFRA[o.ind]); f.win = winRel(ctx, o.t1, o.t2); f.src = ["network"]
      if (!o.apps.size) f.ev.push({ app: "", dom: o.ind, hits: o.hits, t1: o.t1, t2: o.t2 })
      for (const [app, h] of o.apps) f.ev.push({ app, dom: o.ind, hits: h, t1: o.t1, t2: o.t2 })
    }
    chk("c_infra", km.size ? "fail" : "ok")
  }

  // 3 ── apps seen in the network report ───────────────────────────────
  {
    let st = "ok", cloneSeen = false
    for (const s of ctx.byBundle.values()) {
      const c = classifyBundle(s.bid)
      if (!c || c.usageOnly) continue
      let sev = c.sev
      const rel = winRel(ctx, s.t1, s.t2)
      if (rel === "in" || rel === "spans") {
        if (c.kind === "vpn") sev = maxSev(sev, POLICY.vpnInWindowSeverity)
        else if (c.kind === "remote") sev = maxSev(sev, POLICY.remoteInWindowSeverity)
        else if (c.kind !== "dev" && c.kind !== "clone") sev = maxSev(sev, POLICY.toolInWindowSeverity)
      }
      const f = add(mkF("app:" + s.bid, sev, c.kind === "clone" ? "ff_clone" : c.kind, c.kind === "clone" ? "f_ffClone" : "f_app", c.kind === "clone" ? [s.bid] : [c.name, KIND_LABEL_KEY[c.kind] || "kind_other"]))
      f.win = rel; f.src = ["network"]; f.hits = s.hits; f.bid = s.bid; f.kind = c.kind
      addWhy(f, c.kind === "clone" ? "w_cloneBid" : "w_appNet", s.hits)
      if (c.via === "prefix") addWhy(f, "w_viaPrefix")
      if (c.via === "keyword" || c.via === "token") addWhy(f, "w_viaKeyword", c.kw)
      f.ev = topDoms(s, 4)
      f.t1 = s.t1; f.t2 = s.t2
      if (c.kind === "clone") cloneSeen = true
      if (SEV_RANK[sev] >= 3 && st !== "fail") st = "fail"
      else if (SEV_RANK[sev] === 2 && st === "ok") st = "warn"
    }
    chk("c_apps", st)
    chk("c_ffClone", cloneSeen ? "fail" : "ok")
  }

  // 4 ── Free Fire profile ─────────────────────────────────────────────
  {
    const ffNet = ctx.net.filter(n => isFFAny(n.bid))
    const sessions = ffSessions(ctx)
    const doms = new Map()
    for (const n of ffNet) {
      const d = doms.get(n.dom) || { dom: n.dom, hits: 0, t1: Infinity, t2: -Infinity, apps: new Set() }
      d.hits += n.hits; if (n.t1 < d.t1) d.t1 = n.t1; if (n.t2 > d.t2) d.t2 = n.t2; d.apps.add(n.bid)
      doms.set(n.dom, d)
    }
    const fam = {}
    const unknown = []
    for (const d of doms.values()) {
      d.fam = ffFamily(d.dom) || (matchSuffix(d.dom, SAFE_SUFFIXES) ? "other-safe" : null)
      if (d.fam) { fam[d.fam] = (fam[d.fam] || 0) + 1; continue }
      unknown.push(d)
      const rules = domainRisk(d.dom)
      const v = ruleVerdict("ff", rules)
      d.rules = rules.map(r => r.cat)
      if (v.sev && SEV_RANK[v.sev] >= 2) {
        const f = add(mkF("host:" + d.dom, v.sev, "ff_host", "f_ffHost", [d.dom]))
        for (const h of v.hits) addWhy(f, "w_rule_" + h.cat, h.hit)
        addWhy(f, "w_ffUnknown")
        f.win = winRel(ctx, d.t1, d.t2); f.src = ["network"]; f.ev.push({ app: Array.from(d.apps)[0], dom: d.dom, hits: d.hits, t1: d.t1, t2: d.t2 })
        f.ctx = "ff"
      }
    }
    const loginSessions = sessions.filter(s => s.login)
    out.ff = {
      present: ffNet.length > 0,
      bundles: uniq(ffNet.map(n => n.bid)),
      hits: ffNet.reduce((s, n) => s + n.hits, 0),
      entries: ffNet.length,
      netSessions: sessions.length,
      launches: loginSessions.length,
      recent: loginSessions.slice(-4).reverse().map(s => ({ start: s.start, end: s.end, login: s.login, bundle: s.bundle })),
      last: sessions.length ? sessions[sessions.length - 1].end : null,
      fam, total: doms.size,
      unknown: unknown.sort((a, b) => b.hits - a.hits).slice(0, 25).map(d => ({ d: d.dom, hits: d.hits, t2: d.t2, rules: d.rules || [] })),
      unknownCount: unknown.length,
      sessions,
    }
    chk("c_ffProfile", !ffNet.length ? "skip" : out.ff.unknown.length > 12 ? "warn" : "ok", [unknown.length])

    // match-window relation
    if (win && sessions.length) {
      const inWin = sessions.filter(s => s.end >= win.start && s.start <= win.end)
      if (!inWin.length) addWhy(add(mkF("win:ffabsent", "medium", "window", "f_ffNotInWindow")), "w_ffNotInWindow")
      const after = sessions.filter(s => s.start > win.end + grace)
      const afterLogin = after.filter(s => s.login)
      if (afterLogin.length) {
        const s = afterLogin[0]
        const f = add(mkF("win:ffafter", "high", "post_match", "f_ffAfter", [{ t: s.start }]))
        addWhy(f, "w_ffAfter", afterLogin.length); f.win = "out"
        f.ev = afterLogin.slice(0, 3).map(x => ({ app: x.bundle, dom: "", hits: x.n, t1: x.start, t2: x.end }))
      } else if (after.length) {
        const f = add(mkF("win:ffactivity", "info", "post_match", "f_ffActivityAfter", [{ t: after[0].start }]))
        addWhy(f, "w_ffActivityAfter", after.length)
      }
    }
  }

  // 5 ── App Store ─────────────────────────────────────────────────────
  {
    const as = ctx.net.filter(n => n.bid === "com.apple.AppStore" && !isNaN(n.t2))
    if (as.length) {
      const lastT = maxOf(as.map(n => n.t2))
      out.appStore = { last: lastT, events: as.length, after: null }
      if (win) {
        const after = as.filter(n => n.t2 > win.end + grace || n.t1 > win.end + grace)
        out.appStore.after = after.length > 0
        if (after.length) {
          const f = add(mkF("win:storeafter", "high", "post_match", "f_storeAfter", [{ t: lastT }]))
          addWhy(f, "w_storeAfter"); f.win = "out"
          f.ev = [{ app: "com.apple.AppStore", dom: "", hits: after.length, t1: minOf(after.map(n => n.t1)), t2: lastT }]
        }
      }
    }
    chk("c_post", !win ? "skip" : (out.appStore && out.appStore.after) || F.some(f => f.id === "win:ffafter") ? "fail" : "ok")
  }

  // 6 ── domain rules for everything that is not Free Fire ─────────────
  {
    const groups = new Map()
    const oddTld = new Map()
    for (const n of ctx.net) {
      if (!n.dom || !n.bid || IGNORED_BUNDLES.has(n.bid)) continue
      const cx = ctx.cx || (ctx.cx = new Map())
      let c = cx.get(n.bid)
      if (!c) { c = ctxOf(n.bid); cx.set(n.bid, c) }
      if (c === "ff" || c === "system") continue
      if (FF_PROXY_LOGIN_DOMAINS.has(n.dom)) continue // handled above
      const rules = domainRisk(n.dom)
      if (!rules.length) continue
      const v = ruleVerdict(c, rules)
      if (!v.sev) continue
      const top = v.hits.slice().sort((a, b) => SEV_RANK[CTX_SEV[c][b.cat]] - SEV_RANK[CTX_SEV[c][a.cat]])[0]
      if (v.sev === "info") {
        if (top.cat === "tld") {
          const o = oddTld.get(n.dom) || { dom: n.dom, hits: 0, t1: Infinity, t2: -Infinity, app: n.bid }
          o.hits += n.hits; if (n.t1 < o.t1) o.t1 = n.t1; if (n.t2 > o.t2) o.t2 = n.t2
          oddTld.set(n.dom, o)
        }
        continue
      }
      const key = c + ":" + top.cat
      const g = groups.get(key) || { ctx: c, cat: top.cat, sev: v.sev, items: new Map() }
      g.sev = maxSev(g.sev, v.sev)
      const it = g.items.get(n.dom) || { dom: n.dom, app: n.bid, hits: 0, t1: Infinity, t2: -Infinity, hit: top.hit }
      it.hits += n.hits; if (n.t1 < it.t1) it.t1 = n.t1; if (n.t2 > it.t2) it.t2 = n.t2
      g.items.set(n.dom, it)
      groups.set(key, g)
    }
    for (const [key, g] of groups) {
      const items = Array.from(g.items.values()).sort((a, b) => b.hits - a.hits)
      const kk = g.cat === "sideload" ? "f_sideloadSite" : g.cat === "cheat" ? "f_cheatSite" : "f_riskDomain"
      const f = add(mkF("dom:" + key, g.sev, g.cat === "sideload" ? "sideload_site" : g.cat === "cheat" ? "cheat_site" : "risk_domain", kk, [items.length, "cat_" + g.cat, "ctx_" + g.ctx]))
      f.ctx = g.ctx; f.src = ["network"]; f.domCat = g.cat
      addWhy(f, "w_rule_" + g.cat, items[0].hit)
      addWhy(f, g.ctx === "browser" ? "w_viaBrowser" : g.ctx === "risk" ? "w_viaRiskApp" : "w_viaApp")
      let rel = null
      for (const it of items) rel = bestRel(rel, winRel(ctx, it.t1, it.t2))
      f.win = rel
      f.ev = items.slice(0, 8).map(it => ({ app: it.app, dom: it.dom, hits: it.hits, t1: it.t1, t2: it.t2 }))
      f.count = items.length
    }
    if (oddTld.size) {
      const items = Array.from(oddTld.values()).sort((a, b) => b.hits - a.hits)
      const f = add(mkF("dom:oddtld", "info", "odd_tld", "f_oddTld", [items.length]))
      addWhy(f, "w_oddTld"); f.src = ["network"]; f.count = items.length
      f.ev = items.slice(0, 12).map(it => ({ app: it.app, dom: it.dom, hits: it.hits, t1: it.t1, t2: it.t2 }))
    }
    const sl = groups.has("browser:sideload") || groups.has("other:sideload") || groups.has("risk:sideload")
    chk("c_sideload", sl ? "warn" : "ok")
  }

  // 7 ── analytics usage log ───────────────────────────────────────────
  if (input.usage) {
    const u = input.usage
    const h = u.header || {}
    const osm = String(h.os_version || "").match(/iPhone OS ([\d.]+)/)
    const ios = osm ? osm[1] : (h.os_version || null)
    const roots = Number(h.roots_installed || 0)
    const logT = parseIpsTs(h.timestamp)
    out.usage = { ios, roots, logT: isNaN(logT) ? null : logT, apps: [], count: u.entries.length, bundles: new Set(u.entries.map(e => e.bundleId).filter(Boolean)) }
    let st = "ok"
    if (roots > 0) {
      const f = add(mkF("roots", "high", "roots", "f_roots", [roots]))
      addWhy(f, "w_roots", roots); f.src = ["usage"]
      st = "fail"
    }
    chk("c_roots", st, [roots])
    const seen = new Set()
    for (const e of u.entries) {
      const bid = e.bundleId || ""
      if (!bid || seen.has(bid)) continue
      seen.add(bid)
      const c = classifyBundle(bid)
      if (!c) continue
      const launches = u.entries.filter(x => x.bundleId === bid && (x.eventType === "launches" || x.eventType === "launch")).reduce((s, x) => s + (x.count || 0), 0)
      const installs = u.entries.filter(x => x.bundleId === bid && x.eventType && x.eventType !== "launches" && x.eventType !== "launch").reduce((s, x) => s + (x.count || 0), 0)
      const row = { bid, name: c.name, kind: c.kind, sev: c.sev, ver: e.shortAppVersion || "?", launches, installs, ev: e.eventType || "?" }
      out.usage.apps.push(row)
      let f = F.find(x => x.id === "app:" + bid)
      if (!f) {
        f = add(mkF("app:" + bid, c.sev, c.kind === "clone" ? "ff_clone" : c.kind, c.kind === "clone" ? "f_ffClone" : "f_app", c.kind === "clone" ? [bid] : [c.name, KIND_LABEL_KEY[c.kind] || "kind_other"]))
        f.bid = bid; f.kind = c.kind
        addWhy(f, c.kind === "clone" ? "w_cloneBid" : "w_appUsage")
        if (c.via === "keyword" || c.via === "token") addWhy(f, "w_viaKeyword", c.kw)
      } else addWhy(f, "w_appUsage")
      f.src = uniq(f.src.concat(["usage"]))
      f.usage = { ver: row.ver, launches, installs }
    }
    // is Free Fire in the usage log?  (only meaningful when the log looks as broad as the network report)
    const recentApps = []
    for (const s of ctx.byBundle.values()) {
      if (s.bid.startsWith("com.apple.") || isFFAny(s.bid) || BROWSER_BUNDLES.has(s.bid.toLowerCase())) continue
      if (ctx.last - s.t2 < 24 * 3600000) recentApps.push(s.bid)
    }
    const covered = recentApps.filter(b => out.usage.bundles.has(b)).length
    const coverage = recentApps.length ? covered / recentApps.length : null
    out.usage.coverage = coverage === null ? null : Math.round(coverage * 100)
    const ffEntries = u.entries.filter(e => isFFAny(e.bundleId || ""))
    const ffActive = out.ff && out.ff.present && ctx.byBundle.size && Array.from(ctx.byBundle.values()).some(s => isFFLegit(s.bid) && ctx.last - s.t2 < 24 * 3600000)
    if (ffActive && !ffEntries.length && coverage !== null && coverage >= 0.5) {
      const f = add(mkF("usage:ffmissing", "medium", "install_source", "f_ffNotInUsage"))
      addWhy(f, "w_ffNotInUsage", out.usage.coverage); f.src = ["usage"]
    }
    for (const e of ffEntries) {
      for (const key of ["adamId", "adam_id", "storeItemId"]) {
        if (key in e && !e[key]) {
          const f = add(mkF("usage:noadam:" + (e.bundleId || ""), "high", "install_source", "f_ffNoStore", [e.bundleId]))
          addWhy(f, "w_ffNoStore", key); f.src = ["usage"]
          break
        }
      }
    }
    out.ff && (out.ff.versions = uniq(ffEntries.map(e => (e.bundleId === "com.dts.freefiremax" ? "MAX " : "") + (e.shortAppVersion || "?"))))
    if (out.usage.coverage === null) chk("c_usageNC", "ok"); else chk("c_usage", "ok", [out.usage.coverage])
  } else chk("c_usageNC", "skip")

  // 8 ── extra analytics logs (crash / jetsam) ─────────────────────────
  {
    const extras = input.extras || []
    let st = extras.length ? "ok" : "skip"
    for (const x of extras) {
      const body = x.body || {}
      if (x.kind === "jetsam" && Array.isArray(body.processes)) {
        const hit = uniq(body.processes.map(p => p && p.name).filter(n => n && JB_PROCESS_RE.test(n)))
        if (hit.length) {
          const f = add(mkF("extra:proc:" + x.name, "high", "jb", "f_proc", [hit.length]))
          addWhy(f, "w_proc", hit.slice(0, 6).join(", ")); f.src = ["extra"]; st = "fail"
        }
      } else if (x.kind === "ips") {
        const bid = (x.header && x.header.bundleID) || (body.bundleInfo && body.bundleInfo.CFBundleIdentifier) || ""
        if (!isFFAny(bid) && !/freefire/i.test(String(body.procName || ""))) continue
        const imgs = body.usedImages || body.binaryImages || []
        const bad = []
        const loose = []
        for (const im of imgs) {
          const p = String(Array.isArray(im) ? im[im.length - 1] : (im.path || im.name || ""))
          if (!p) continue
          if (INJECT_IMAGE_RE.test(p)) bad.push(p)
          else if (/\.app\/[^\/]+\.dylib$/i.test(p)) loose.push(p)
        }
        if (bad.length) {
          const f = add(mkF("extra:dylib:" + x.name, "high", "injection", "f_dylib", [bad.length]))
          addWhy(f, "w_dylib", bad.slice(0, 3).map(p => p.split("/").slice(-2).join("/")).join(", ")); f.src = ["extra"]; st = "fail"
        } else if (loose.length) {
          const f = add(mkF("extra:loose:" + x.name, "medium", "injection", "f_dylibLoose", [loose.length]))
          addWhy(f, "w_dylibLoose", loose.slice(0, 3).map(p => p.split("/").pop()).join(", ")); f.src = ["extra"]; if (st === "ok") st = "warn"
        }
        const cat = body.codeSigningValidationCategory
        if (cat === 3 || cat === 5 || cat === 7) {
          const f = add(mkF("extra:sign:" + x.name, "medium", "install_source", "f_signing", [CS_CATEGORY[cat] || cat]))
          addWhy(f, "w_signing", cat, body.codeSigningTeamID || "-"); f.src = ["extra"]; if (st === "ok") st = "warn"
        }
      }
    }
    chk("c_extra", st, [extras.length])
  }

  // 9 ── sensor access (informational) ─────────────────────────────────
  {
    const m = new Map()
    for (const a of ctx.access) {
      if (!a.bid || isNaN(a.t)) continue
      const k = a.bid + "|" + a.cat
      const o = m.get(k) || { bid: a.bid, cat: a.cat, n: 0, t1: Infinity, t2: -Infinity }
      o.n++; if (a.t < o.t1) o.t1 = a.t; if (a.t > o.t2) o.t2 = a.t
      m.set(k, o)
    }
    const rows = Array.from(m.values()).filter(o => !o.bid.startsWith("com.apple.")).sort((a, b) => b.t2 - a.t2).slice(0, 14)
    out.sensors = rows.map(o => ({ bid: o.bid, cat: o.cat, n: o.n, t1: o.t1, t2: o.t2, rel: winRel(ctx, o.t1, o.t2) }))
    if (win) {
      const hot = rows.filter(o => !isFFAny(o.bid) && (o.cat === "microphone" || o.cat === "camera") && winRel(ctx, o.t1, o.t2) !== "out")
      if (hot.length) {
        const f = add(mkF("sensor:window", "info", "sensors", "f_sensorWin", [hot.length]))
        addWhy(f, "w_sensorWin"); f.src = ["network"]
        f.ev = hot.slice(0, 6).map(o => ({ app: o.bid, dom: o.cat, hits: o.n, t1: o.t1, t2: o.t2 }))
      }
    }
  }

  // 10 ── live device checks (optional) ────────────────────────────────
  if (input.live) {
    const L = input.live
    let st = "ok"
    if (L.jbPaths && L.jbPaths.length) {
      const f = add(mkF("live:jb", "critical", "jb", "f_liveJb", [L.jbPaths.length]))
      addWhy(f, "w_liveJb", L.jbPaths.slice(0, 4).join(", ")); f.src = ["live"]; st = "fail"
    }
    if (L.egress && L.egress.ok) {
      const e = L.egress
      if (e.hosting || e.proxy) { addWhy(add(mkF("live:egress", "high", "vpn", "f_liveEgress", [e.ip])), "w_liveEgress", e.isp || "?"); st = "fail" }
      if (e.warp && e.warp !== "off") { addWhy(add(mkF("live:warp", "medium", "vpn", "f_liveWarp")), "w_liveWarp", e.warp); if (st === "ok") st = "warn" }
    }
    if (out.usage && out.usage.ios && L.os && String(L.os) !== String(out.usage.ios)) {
      addWhy(add(mkF("live:osmismatch", "high", "integrity", "f_osMismatch", [out.usage.ios, L.os])), "w_osMismatch"); st = "fail"
    }
    chk("c_live", st)
  } else chk("c_live", "skip")

  // 11 ── correlation ──────────────────────────────────────────────────
  {
    const strongTools = F.some(f => f.cat === "sideload" || f.cat === "jb" || f.cat === "ff_clone" || f.cat === "injection" || f.cat === "roots")
    if (strongTools) {
      for (const f of F) if (f.cat === "sideload_site" && SEV_RANK[f.sev] < 3) { f.sev = "high"; addWhy(f, "w_corrSideload") }
    }
  }
  return { F, checks, out }
}

// ───────────────────────── Network stage ─────────────────────────
// 1. pick a SHORT list of hosts worth looking at (never the browsing history)
// 2. resolve them through DNS-over-HTTPS, map IP → ASN with Team Cymru (also over DoH)
// 3. optionally enrich the shortlist through ip-api.com, probe the worst hosts
function newNetStats() { return { targets: 0, resolved: 0, dead: 0, asn: 0, ipapi: 0, probed: 0, failed: 0, ms: 0, skipped: false, mode: "doh" } }
function ctxCached(ctx, bid) {
  const cx = ctx.cx || (ctx.cx = new Map())
  let c = cx.get(bid)
  if (!c) { c = ctxOf(bid); cx.set(bid, c) }
  return c
}
function selectTargets(ctx) {
  const m = new Map()
  const put = (n, c, pr) => {
    const t = m.get(n.dom) || { dom: n.dom, ctxs: new Set(), hits: 0, apps: new Set(), pr }
    t.ctxs.add(c); t.hits += n.hits; t.apps.add(n.bid); if (pr < t.pr) t.pr = pr
    m.set(n.dom, t)
  }
  for (const n of ctx.net) {
    if (!n.dom || !n.bid || IGNORED_BUNDLES.has(n.bid)) continue
    const c = ctxCached(ctx, n.bid)
    if (c === "system" || c === "browser") continue
    const raw = isIPv4(n.dom)
    if (raw && PUBLIC_DNS_IPS.has(n.dom)) continue
    if (!raw && (isSafeDomain(n.dom) || (c !== "risk" && ffFamily(n.dom)))) continue
    if (FF_PROXY_LOGIN_DOMAINS.has(n.dom)) continue
    if (c === "ff") put(n, "ff", 0)
    else if (c === "risk") put(n, "risk", 1)
    else if (raw) put(n, "other", 2)
  }
  return Array.from(m.values()).sort((a, b) => a.pr - b.pr || b.hits - a.hits).slice(0, POLICY.maxLookupHosts)
}

const DOH = [
  { url: (n, t) => "https://dns.google/resolve?name=" + encodeURIComponent(n) + "&type=" + t, headers: null },
  { url: (n, t) => "https://cloudflare-dns.com/dns-query?name=" + encodeURIComponent(n) + "&type=" + t, headers: { accept: "application/dns-json" } },
]
let _dohPref = 0
async function dohQuery(name, type, st) {
  for (let i = 0; i < DOH.length; i++) {
    const idx = (_dohPref + i) % DOH.length
    try {
      const req = new Request(DOH[idx].url(name, type))
      req.timeoutInterval = 8
      if (DOH[idx].headers) req.headers = DOH[idx].headers
      const j = await req.loadJSON()
      if (j && typeof j.Status === "number") { _dohPref = idx; return j }
    } catch (e) {}
  }
  return null
}
async function resolveHost(dom, st) {
  const j = await dohQuery(dom, "A", st)
  if (!j) return null
  const ans = j.Answer || []
  return {
    status: j.Status,
    ips: ans.filter(a => a.type === 1 && isIPv4(a.data)).map(a => a.data),
    cname: ans.filter(a => a.type === 5).map(a => lc(a.data).replace(/\.$/, "")),
  }
}
const txt = ans => (ans && ans[0] && ans[0].data ? String(ans[0].data).replace(/"/g, "").trim() : "")
function ip2int(ip) { const p = ip.split(".").map(Number); return (((p[0] * 256 + p[1]) * 256 + p[2]) * 256 + p[3]) }
function cidrContains(cidr, ip) {
  const [base, bits] = cidr.split("/")
  const b = parseInt(bits, 10)
  if (!isFinite(b) || !isIPv4(base)) return false
  const size = Math.pow(2, 32 - b)
  return Math.floor(ip2int(ip) / size) === Math.floor(ip2int(base) / size)
}
async function asnLookup(ip, st, cache) {
  for (const c of cache) if (cidrContains(c.prefix, ip)) return c
  const p = ip.split(".")
  const j = await dohQuery(p[3] + "." + p[2] + "." + p[1] + "." + p[0] + ".origin.asn.cymru.com", "TXT", st)
  const t = j && txt(j.Answer)
  if (!t) return null
  const f = t.split("|").map(s => s.trim())
  const asn = "AS" + (f[0] || "").split(/\s+/)[0]
  const rec = { asn, prefix: f[1] || "0.0.0.0/32", cc: f[2] || "" }
  cache.push(rec); st.asn++
  return rec
}
const _asNames = new Map()
async function asNameLookup(asn, st) {
  if (_asNames.has(asn)) return _asNames.get(asn)
  const j = await dohQuery(asn + ".asn.cymru.com", "TXT", st)
  const t = j && txt(j.Answer)
  const name = t ? (t.split("|")[4] || "").trim() : ""
  _asNames.set(asn, name)
  return name
}
async function ptrLookup(ip, st) {
  const p = ip.split(".")
  const j = await dohQuery(p[3] + "." + p[2] + "." + p[1] + "." + p[0] + ".in-addr.arpa", "PTR", st)
  const a = j && j.Answer && j.Answer.find(x => x.type === 12)
  return a ? lc(a.data).replace(/\.$/, "") : ""
}
const IPAPI_FIELDS = "status,country,city,isp,org,as,asname,reverse,mobile,proxy,hosting,query"
async function ipapiBatch(ips, st) {
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const req = new Request("http://ip-api.com/batch?fields=" + IPAPI_FIELDS)
      req.method = "POST"
      req.body = Data.fromString(JSON.stringify(ips))
      req.headers = { "Content-Type": "application/json" }
      req.timeoutInterval = 15
      const res = await req.loadJSON()
      if (Array.isArray(res)) return res
    } catch (e) {}
    await wait(6000)
  }
  return null
}
const hostingAS = name => { const n = lc(name); return !!n && VPS_REGEXES.some(x => x.re.test(n)) }
const DEFAULT_PAGE_RE = /welcome to nginx|apache2 (ubuntu|debian|centos) default page|it works!|test page for the apache|iis windows server|default web site/i
async function probeHost(dom) {
  const res = { online: false, status: null, server: null, sig: false, defaultPage: false }
  for (const scheme of ["https", "http"]) {
    try {
      const req = new Request(scheme + "://" + dom)
      req.timeoutInterval = 6
      req.allowInsecureRequest = true
      const body = await req.loadString()
      const resp = req.response || {}
      const h = {}
      for (const k of Object.keys(resp.headers || {})) h[k.toLowerCase()] = String(resp.headers[k])
      res.online = true; res.status = resp.statusCode || 0
      res.server = (h.server || "").split("/")[0].toLowerCase() || null
      const sample = (res.server || "") + " " + String(body || "").slice(0, 800).toLowerCase()
      if (h.via || h["x-squid-error"] || h["proxy-agent"] || h["proxy-connection"] || /mitmproxy|squid|tinyproxy|privoxy|3proxy|proxy error/.test(sample)) res.sig = true
      if (DEFAULT_PAGE_RE.test(String(body || "").slice(0, 800))) res.defaultPage = true
      break
    } catch (e) {}
  }
  return res
}

function scoreHost(t, rec, rule) {
  const why = []
  let pts = 0
  const asn = rec.asn || ""
  const edge = EDGE_ASN.has(asn) || (rec.cname || []).some(c => matchSuffix(c, ["cloudfront.net", "akamaiedge.net", "edgekey.net", "fastly.net", "cloudflare.net", "azureedge.net", "akadns.net"]))
  const raw = isIPv4(t.dom)
  if (!rule && t.ctxs.has("ff") && !t.ctxs.has("risk") && (FF_GAME_ASN.has(asn) || FF_GAME_ASNAME_RE.test(rec.asname || ""))) {
    return { sev: null, pts: 0, why: [], edge: false, hosting: false, game: true }
  }
  const ownEndpoint = Array.from(t.apps).every(a => { const c = classifyBundle(a); return c && c.kind === "vpn" })
  if (CHEAT_PROXY_ASN[asn]) {
    if (asn === "AS13335") { if (raw && !ownEndpoint) { pts += 2; why.push(["w_cfRaw", asn]) } }
    else { pts += 2; why.push(["w_cheatAsn", asn, CHEAT_PROXY_ASN[asn]]) }
  }
  const api = rec.ipapi || {}
  const hosting = !edge && (api.hosting || hostingAS(rec.asname) || hostingAS(api.isp) || hostingAS(api.org))
  if (hosting) { pts += 1; why.push(["w_hosting", api.isp || rec.asname || asn]) }
  if (api.proxy) { pts += 1; why.push(["w_proxyDb"]) }
  const rd = rec.rdns || (api.reverse || "").toLowerCase()
  if (rd && RDNS_VPS_REGEXES.some(r => r.test(rd))) { pts += 2; why.push(["w_rdnsVps", rd]) }
  if (rd && /^srv\d+\.hstgr\.cloud$/.test(rd)) { pts += 1; why.push(["w_hostinger", rd]) }
  if (raw && hosting) { pts += 1; why.push(["w_rawHost"]) }
  const pr = rec.probe
  if (pr) {
    if (pr.sig) { pts += 2; why.push(["w_probeSig", pr.server || "proxy"]) }
    else if (pr.defaultPage && hosting) { pts += 1; why.push(["w_probeDefault"]) }
  }
  if (rule) pts += rule === "high" ? 3 : rule === "medium" ? 2 : 0
  const strict = t.ctxs.has("ff") || t.ctxs.has("risk")
  let sev = null
  if (strict) sev = pts >= 4 ? "high" : pts >= 2 ? "medium" : pts >= 1 ? "info" : null
  else sev = pts >= 4 ? "medium" : null
  if (rule) sev = sev ? maxSev(sev, rule) : rule
  return { sev, pts, why, edge, hosting }
}

async function lookupAll(targets, hooks) {
  const st = newNetStats()
  const info = new Map()
  st.targets = targets.length
  if (!POLICY.doh || !targets.length) { st.mode = "off"; return { info, st } }
  const t0 = Date.now()
  const cache = []
  let done = 0, half = false
  await pool(targets, 10, async t => {
    if (Date.now() - t0 > POLICY.lookupBudgetMs) { st.skipped = true; return }
    const rec = { dom: t.dom, ips: [], cname: [], dead: false }
    if (isIPv4(t.dom)) rec.ips = [t.dom]
    else {
      const r = await resolveHost(t.dom, st)
      if (!r) st.failed++
      else { rec.ips = r.ips; rec.cname = r.cname; rec.dead = r.status === 3; if (rec.dead) st.dead++ }
    }
    if (rec.ips.length) {
      st.resolved++
      rec.ip = rec.ips[0]
      const a = await asnLookup(rec.ip, st, cache)
      if (a) { rec.asn = a.asn; rec.cc = a.cc; rec.asname = await asNameLookup(a.asn, st) }
    }
    info.set(t.dom, rec)
    done++
    if (!half && done >= targets.length / 2) { half = true; hooks && hooks.onHalf && hooks.onHalf() }
  })
  // reverse DNS only where a VPS is plausible
  const needPtr = Array.from(info.values()).filter(r => r.ip && !EDGE_ASN.has(r.asn || ""))
  await pool(needPtr, 10, async r => { if (Date.now() - t0 < POLICY.lookupBudgetMs) r.rdns = await ptrLookup(r.ip, st) })
  // ip-api enrichment: VPS-like or raw-IP hosts only
  if (POLICY.ipapi) {
    const cand = uniq(Array.from(info.values()).filter(r => r.ip && !EDGE_ASN.has(r.asn || "") && (CHEAT_PROXY_ASN[r.asn] || hostingAS(r.asname) || isIPv4(r.dom))).map(r => r.ip)).slice(0, 200)
    for (let i = 0; i < cand.length; i += 100) {
      const res = await ipapiBatch(cand.slice(i, i + 100), st)
      if (!res) break
      for (const x of res) if (x && x.status === "success") {
        st.ipapi++
        for (const r of info.values()) if (r.ip === x.query) r.ipapi = x
      }
      if (i + 100 < cand.length) await wait(4500)
    }
  }
  st.ms = Date.now() - t0
  return { info, st }
}

// Merge lookup results into the findings list
async function hostStage(ctx, targets, netres, F, hooks) {
  const { info, st } = netres
  const prelim = []
  for (const t of targets) {
    const rec = info.get(t.dom) || {}
    if (FALSE_POSITIVE_IPS.has(rec.ip) || FALSE_POSITIVE_IPS.has(t.dom)) continue
    const primary = t.ctxs.has("ff") ? "ff" : t.ctxs.has("risk") ? "risk" : "other"
    const rv = ruleVerdict(primary, domainRisk(t.dom))
    prelim.push({ t, rec, primary, rule: rv.sev && SEV_RANK[rv.sev] >= 2 ? rv.sev : null })
  }
  for (const p of prelim) p.sc = scoreHost(p.t, p.rec, p.rule)
  // probe only the plausible bad hosts
  if (POLICY.probe) {
    hooks && hooks.onProbe && hooks.onProbe()
    const cand = prelim.filter(p => p.sc.pts >= 2 && !p.sc.edge && !isIPv4(p.t.dom) && p.rec.ip).slice(0, 25)
    await pool(cand, 6, async p => { p.rec.probe = await probeHost(p.t.dom); st.probed++ })
    for (const p of cand) p.sc = scoreHost(p.t, p.rec, p.rule)
  }
  for (const p of prelim) {
    const { t, rec, sc } = p
    let f = F.find(x => x.id === "host:" + t.dom)
    if (!sc.sev || (SEV_RANK[sc.sev] < 2 && !f)) { if (f) f.net = netBlock(rec); continue }
    if (!f) {
      f = mkF("host:" + t.dom, sc.sev, "host", "f_host", [t.dom])
      f.src = ["network"]
      const s = ctx.byBundle.get(Array.from(t.apps)[0])
      const d = s && s.doms.get(t.dom)
      f.ev.push({ app: Array.from(t.apps)[0], dom: t.dom, hits: t.hits, t1: d ? d.t1 : NaN, t2: d ? d.t2 : NaN })
      if (d) f.win = winRel(ctx, d.t1, d.t2)
      F.push(f)
    } else f.sev = maxSev(f.sev, sc.sev)
    for (const w of sc.why) addWhy(f, w[0], ...w.slice(1))
    if (rec.dead) addWhy(f, "w_dead")
    f.net = netBlock(rec)
  }
  const failRatio = st.targets ? (st.failed / st.targets) : 0
  return st.mode === "off" || !st.targets ? "skip" : (st.skipped || failRatio > 0.3 ? "warn" : "ok")
}
function netBlock(r) {
  const a = r.ipapi || {}
  return { ip: r.ip || null, asn: r.asn || null, asname: r.asname || a.asname || null, cc: r.cc || a.country || null, city: a.city || null, isp: a.isp || null, org: a.org || null, rdns: r.rdns || null, hosting: !!a.hosting, proxy: !!a.proxy, dead: !!r.dead, probe: r.probe || null }
}

// ───────────────────────── Live device checks ─────────────────────────
async function runLiveChecks() {
  const L = { os: null, model: null, jbPaths: [], egress: null }
  try { L.os = Device.systemVersion(); L.model = Device.model() } catch (e) {}
  try {
    const fm = FileManager.local()
    for (const p of IPS_JAILBREAK_PATHS) { try { if (fm.fileExists(p)) L.jbPaths.push(p) } catch (e) {} }
  } catch (e) {}
  try {
    const r = new Request("http://ip-api.com/json?fields=status,country,regionName,city,isp,org,as,mobile,proxy,hosting,query")
    r.timeoutInterval = 10
    const j = await r.loadJSON()
    if (j && j.status === "success") L.egress = { ok: true, ip: j.query, country: j.country, city: j.city, isp: j.isp, org: j.org, as: j.as, mobile: !!j.mobile, proxy: !!j.proxy, hosting: !!j.hosting }
  } catch (e) {}
  try {
    const r = new Request("https://www.cloudflare.com/cdn-cgi/trace")
    r.timeoutInterval = 10
    const t = await r.loadString()
    const kv = {}
    String(t).split("\n").forEach(l => { const i = l.indexOf("="); if (i > 0) kv[l.slice(0, i)] = l.slice(i + 1).trim() })
    if (L.egress) { L.egress.warp = kv.warp || null; L.egress.gateway = kv.gateway || null }
    else if (kv.ip) L.egress = { ok: true, ip: kv.ip, country: kv.loc, warp: kv.warp || null, gateway: kv.gateway || null }
  } catch (e) {}
  return L
}

// ───────────────────────── Report assembly ─────────────────────────
const CHECK_ORDER = ["c_integrity", "c_fresh", "c_coverage", "c_infra", "c_proxyLogin", "c_apps", "c_ffClone", "c_ffProfile", "c_hosting", "c_sideload", "c_usage", "c_usageNC", "c_roots", "c_extra", "c_post", "c_live"]
const MANUAL_IDS = ["m_vpn", "m_wifiProxy", "m_shortcuts", "m_profiles", "m_certs", "m_devMode", "m_apps", "m_installSource", "m_safariData", "m_screenTime", "m_battery", "m_cellular", "m_analytics", "m_fresh", "m_record"]

function manualRelevance(F, out) {
  const cats = new Set(F.filter(f => SEV_RANK[f.sev] >= 2).map(f => f.cat))
  const has = (...c) => c.some(x => cats.has(x))
  const rel = new Set(["m_record", "m_screenTime"])
  if (has("vpn", "mitm", "host", "proxy_login", "known_infra", "ff_host")) ["m_vpn", "m_wifiProxy", "m_shortcuts", "m_cellular"].forEach(x => rel.add(x))
  if (has("sideload", "jb", "ff_clone", "injection", "roots", "sideload_site", "tools", "cleaner")) ["m_profiles", "m_devMode", "m_apps", "m_installSource", "m_safariData"].forEach(x => rel.add(x))
  if (has("roots", "mitm")) rel.add("m_certs")
  if (has("sideload_site", "cheat_site")) rel.add("m_safariData")
  if (has("install_source")) rel.add("m_installSource")
  if (has("freshness", "coverage", "integrity")) rel.add("m_fresh")
  if (has("post_match")) { rel.add("m_installSource"); rel.add("m_apps") }
  return MANUAL_IDS.map(id => ({ id, rel: rel.has(id) })).sort((a, b) => (b.rel ? 1 : 0) - (a.rel ? 1 : 0))
}

function buildTimeline(ctx, local) {
  const out = local.out
  let from, to
  if (ctx.win) { from = ctx.win.start - 30 * 60000; to = ctx.win.end + 60 * 60000 }
  else if (out.ff && out.ff.sessions && out.ff.sessions.length) {
    const s = out.ff.sessions[out.ff.sessions.length - 1]
    from = s.start - 45 * 60000; to = s.end + 90 * 60000
  } else return null
  const rows = new Map()
  const keyOf = bid => (isFFAny(bid) ? "ff" : bid === "com.apple.AppStore" ? "store" : ctxCached(ctx, bid) === "risk" ? bid : null)
  for (const n of ctx.net) {
    const k = keyOf(n.bid)
    if (!k) continue
    for (const t of [n.t1, n.t2]) {
      if (isNaN(t) || t < from || t > to) continue
      let r = rows.get(k)
      if (!r) {
        const c = classifyBundle(n.bid)
        r = { key: k, label: k === "ff" ? "Free Fire" : k === "store" ? "App Store" : (c ? c.name : n.bid), kind: k === "ff" ? "ff" : k === "store" ? "store" : (c ? c.kind : "other"), ticks: [] }
        rows.set(k, r)
      }
      r.ticks.push(t)
    }
  }
  const order = { ff: 0, store: 3 }
  const list = Array.from(rows.values()).sort((a, b) => (order[a.key] !== undefined ? order[a.key] : 1) - (order[b.key] !== undefined ? order[b.key] : 1) || b.ticks.length - a.ticks.length).slice(0, 8)
  list.forEach(r => { r.ticks = uniq(r.ticks.map(t => Math.round(t / 15000) * 15000)).sort((a, b) => a - b).slice(0, 400) })
  if (!list.length) return null
  const spans = out.ff && out.ff.sessions ? out.ff.sessions.filter(s => s.end >= from && s.start <= to).map(s => [Math.max(s.start, from), Math.min(s.end, to)]) : []
  return { from, to, win: ctx.win ? { start: ctx.win.start, end: ctx.win.end } : null, rows: list, ffSpans: spans }
}

function assemble(ctx, local, input, netres, hostState, opts) {
  const { F, checks, out } = local
  const st = netres.st
  checks.push({ id: "c_hosting", st: hostState, a: [st.resolved, st.targets] })
  checks.sort((a, b) => CHECK_ORDER.indexOf(a.id) - CHECK_ORDER.indexOf(b.id))
  const relRank = r => (r === "in" ? 2 : r === "spans" ? 1 : 0)
  F.sort((a, b) => SEV_RANK[b.sev] - SEV_RANK[a.sev] || relRank(b.win) - relRank(a.win) || (b.hits || 0) - (a.hits || 0))
  const counts = { critical: 0, high: 0, medium: 0, info: 0 }
  F.forEach(f => counts[f.sev]++)
  const verdict = counts.critical ? "cheat" : counts.high ? "suspect" : counts.medium ? "review" : "clean"
  const why = F.filter(f => SEV_RANK[f.sev] >= 2).slice(0, 5).map(f => ({ sev: f.sev, k: f.k, a: f.a }))
  const ff = out.ff ? Object.assign({}, out.ff) : null
  if (ff) {
    delete ff.sessions
    if (ff.unknown && netres.info) ff.unknown.forEach(u => { const r = netres.info.get(u.d); if (r) u.net = netBlock(r) })
  }
  return {
    v: VERSION, lang: LANG, filename: opts.filename, now: ctx.now,
    verdict, why, counts,
    meta: {
      start: ctx.first, end: ctx.last, conns: ctx.net.length, domains: new Set(ctx.net.map(n => n.dom)).size, apps: ctx.byBundle.size,
      uptimeMin: ctx.uptimeMin, staleMin: ctx.staleMin, exportTime: opts.exportTime,
      ios: out.usage ? out.usage.ios : null, roots: out.usage ? out.usage.roots : 0, hasUsage: !!out.usage, usageCoverage: out.usage ? out.usage.coverage : null,
      extras: (input.extras || []).length,
      net: { targets: st.targets, resolved: st.resolved, dead: st.dead, asn: st.asn, ipapi: st.ipapi, probed: st.probed, failed: st.failed, ms: st.ms, skipped: st.skipped },
    },
    win: ctx.win ? { start: ctx.win.start, end: ctx.win.end } : null,
    checks, findings: F,
    ff, appStore: out.appStore, usageApps: out.usage ? out.usage.apps : [], sensors: out.sensors,
    timeline: buildTimeline(ctx, local),
    live: input.live || null,
    manual: manualRelevance(F, out),
  }
}

async function runAnalysis(input, opts, hooks) {
  const ctx = buildContext(input, opts)
  const local = runLocal(ctx, input)
  const targets = selectTargets(ctx)
  const netres = await lookupAll(targets, hooks)
  const hostState = await hostStage(ctx, targets, netres, local.F, hooks)
  return assemble(ctx, local, input, netres, hostState, opts)
}

// ───────────────────────── Strings (Arabic / English only) ─────────────────────────
const STR = {
  en: {
    // native dialogs
    speak_start: "Analyzing, please wait for it to finish.", speak_half: "Scanner at fifty percent. Please wait a little longer.",
    speak_probe: "Scanner at ninety percent. Almost done.", speak_done: "Check finished. Analyze the results carefully.",
    next: "Got it, next →", cancel: "Cancel", ok: "OK", skip: "Skip", error: "Error",
    s1t: "📋 Step 1 of 3 — Privacy Report",
    s1m: "Go to:\n\nSettings → Privacy & Security → App Privacy Report\n\nScroll to the bottom and tap \"Turn On App Privacy Report\" (if it is off, the report is empty!)\n\nThen tap \"Export App Privacy Report\" and save the .ndjson file (Files, iCloud…).\n\nTip: export it right after the match.",
    s2t: "📊 Step 2 of 3 — Analytics Data",
    s2m: "Go to:\n\nSettings → Privacy & Security → Analytics & Improvements\n\nEnable: Share iPhone Analytics, Share iCloud Analytics, Share with App Developers.\n\nThen tap \"Analytics Data\", scroll down and pick the latest file starting with \"xp_amp_app_usage_dnu\".\n\nOpen it → Share → Save to Files.\n\nOptional: also save the latest JetsamEvent file and any Free Fire crash log.",
    s3t: "✅ Step 3 of 3 — Select Files",
    s3m: "Select the saved files. You can pick several files at once, in any order — the type is detected automatically.\n\n📋 App_Privacy_Report.ndjson (required)\n📊 xp_amp_app_usage_dnu*.ips (recommended)\n🧩 JetsamEvent / crash .ips (optional)",
    pickFiles: "Select files", addMore: "Add more files", startNow: "Start analysis",
    filesT: "Files recognised", ft_ndjson: "Privacy report", ft_usage: "Usage log", ft_jetsam: "Jetsam log", ft_ips: "Crash / other log", ft_unknown: "Unknown file",
    filesMissing: "(missing)", readErr: "Could not read the selected file.",
    noNdjsonT: "Missing App Privacy Report", noNdjsonM: "The App_Privacy_Report.ndjson file is required.\n\nSettings → Privacy & Security → App Privacy Report → Export.",
    invT: "Invalid App Privacy Report", invHint: "\n\nExport it from: Settings → Privacy & Security → App Privacy Report → Export.",
    vEmpty: "File is empty or has no valid entries.", vNoNet: "No network or access entries found. This does not look like a valid App Privacy Report.",
    vNoBundle: "No bundleID found. The file may be corrupted or modified.", vNoTs: "No timestamp found. The file may be corrupted or modified.",
    vBadTs: "Timestamps are outside the expected range. The file may have been tampered with.", vFewNet: "Many network entries lack domain/bundleID. The file may have been tampered with.",
    winAskT: "⏱ Match time", winAskM: "Enter the match start and end. The tool will then check what ran during the match and what happened after it.\n\nThe report covers {0} → {1}.",
    winEnter: "Enter match time", winStartP: "Match START", winEndP: "Match END", winBadT: "Invalid time", winBadM: "The end must be later than the start.",
    winFmtT: "Match time (text)", winFmtM: "Format: HH:mm for today, or YYYY-MM-DD HH:mm", winStartF: "Start", winEndF: "End", winSave: "Save",
    liveAskT: "📡 Live device checks", liveAskM: "Run extra checks on THIS phone (jailbreak files, current VPN/proxy exit IP, WARP)?\n\nChoose Yes only if you are running the script on the checked player's phone.",
    liveRun: "Yes, run on this phone", liveSkip: "No, skip",
    expT: "Report ready", expCopy: "Copy summary", expShare: "Share HTML report", expClose: "Close",
    // summary text
    sumTitle: "CruelsSS report", sumVerdict: "Verdict", sumWin: "Match window", sumNoWin: "No match window", sumFiles: "File", sumFind: "Key findings", sumNone: "No findings.",
    sumFF: "Free Fire last opened", sumStore: "App Store last opened", sumCounts: "Critical {0} · High {1} · Medium {2} · Info {3}", sumNote: "Automated indicators only — verify manually before any decision.",
    // report UI
    eyebrow: "iOS Scanner", credits: "by CRUELS · 6ix", file: "File:", start: "Start", last: "Last record", domains: "Unique domains", conns: "Connections", apps: "Apps seen", monitored: "Monitored for",
    ios: "iOS version", rootsCard: "⚠ Root certificates", rootsInstalled: "{0} installed",
    durDHM: "{0}d {1}h {2}min", durHM: "{0}h {1}min", durM: "{0} min",
    vClean: "No indicators found", vCleanD: "Nothing matched the detection rules. This is not proof of fair play — check coverage and the manual steps below.",
    vReview: "Needs manual review", vReviewD: "Some signals need a human decision. Review each item and the manual checklist.",
    vSuspect: "Strong suspicion", vSuspectD: "Serious indicators were found (proxy / sideload / jailbreak / after-match behaviour). Confirm manually.",
    vCheat: "Cheat indicators found", vCheatD: "Confirmed cheat / proxy / jailbreak indicators were detected.",
    autoNote: "Automated indicators only — always verify manually before taking action.",
    winT: "Match window", winSub: "{0} min · activity within ±10 min counts as “during the match”", noWin: "No match window entered — after-match checks and the in-window severity boost were skipped.",
    s_critical: "Critical", s_high: "High", s_medium: "Medium", s_info: "Info",
    secFindings: "Findings", noFindings: "✓ Nothing to report at this level.",
    wb_in: "⏱ During match", wb_spans: "⏱ Spans the match", wb_out: "Outside window",
    src_network: "network report", src_usage: "usage log", src_extra: "extra log", src_live: "live check",
    lUsage: "Usage log", ev_launch: "opens", ev_install: "installs", more: "+{0} more",
    lIp: "IP", lAsn: "ASN", lProvider: "Provider", lCountry: "Country", lRdns: "rDNS", lFlags: "Flags", lHosting: "hosting/VPS", lProxyDb: "proxy DB", lDead: "no longer resolves", lOnline: "online", lOffline: "offline",
    lookupT: "Lookups: {0}/{1} hosts resolved · {2} enriched · {3}s", lookupSkipped: "time budget reached", lookupFailed: "{0} lookups failed",
    tlT: "Timeline", tlWinNote: "Shaded band = match window. Green bar = Free Fire network sessions. Ticks = network records.", tlNoWinNote: "No window entered: showing the most recent Free Fire session.",
    ffT: "Free Fire profile", ffNone: "No Free Fire network activity in this report.", ffBundles: "Bundles", ffLaunches: "Launches (login events)", ffSessions: "Network sessions", ffVersions: "Versions (usage log)",
    ffRecent: "Latest openings", ffOpen1: "Last opened", ffOpen2: "2nd last", ffOpen3: "3rd last", ffOpen4: "4th last", loginVia: "Login via {0}",
    ffHint: "If a launch happened after the match → apply W.O. (per your tournament rule).", ffFam: "Known domain families", ffUnknown: "Unrecognised domains ({0})",
    fam_official: "Garena", fam_google: "Google", fam_meta: "Meta", fam_social: "Social", fam_apple: "Apple", fam_unity: "Unity", fam_sdk: "SDK/ads", fam_cdn: "CDN", fam_cloud: "Cloud", "fam_other-safe": "Other safe",
    storeT: "App Store last opened", afterMatch: "after the match",
    usageT: "Usage log — flagged apps", usageCov: "The usage log lists {0}% of the apps that were recently active — if low, the log window is narrower than the report.", usageNone: "No flagged app in the usage log.",
    sensT: "Sensor access (non-Apple apps)", liveT: "Live device checks", lvOs: "iOS / model", lvJb: "Jailbreak files", lvNone: "none found", lvIp: "Internet exit", lvMobile: "mobile network", lvFail: "could not be determined",
    manT: "Manual verification checklist", manSub: "Things the report cannot see. ★ = relevant to what was found. Do them in front of the player and screen-record.",
    footer: "CruelsSS v2 — automated indicators only; the referee decides.",
    // check names
    c_integrity: "Report integrity", c_fresh: "Export age: {0}", c_coverage: "Coverage of the match", c_infra: "Known cheat infrastructure", c_proxyLogin: "Proxy login bypass",
    c_apps: "Proxy / sideload / JB apps", c_ffClone: "Free Fire clones", c_ffProfile: "Free Fire traffic profile", c_hosting: "Hosting lookups ({0}/{1})", c_sideload: "Sideload / signing sites",
    c_usage: "Usage log (.ips) — {0}% coverage", c_usageNC: "Usage log (.ips)", c_roots: "Root certificates", c_extra: "Extra logs ({0})", c_post: "After-match behaviour", c_live: "Live device checks",
    // kinds / categories / contexts
    kind_mitm: "Proxy / MITM tool", kind_vpn: "VPN / proxy client", kind_jb: "Jailbreak tool", kind_sideload: "Sideload / signing tool", kind_tools: "Cheat store / root-file tool",
    kind_cleaner: "Trace-cleaning utility", kind_dev: "Developer tool", kind_remote: "Remote control / screen sharing", kind_other: "Suspicious utility",
    cat_auth: "cheat licensing", cat_tunnel: "tunnel / dynamic DNS", cat_paste: "paste / raw files", cat_files: "file sharing", cat_bot: "bot API", cat_serverless: "free hosting",
    cat_tld: "risky ending", cat_word: "suspicious word", cat_sideload: "sideload / signing", cat_cheat: "cheat keyword", cat_rawip: "raw IP",
    ctx_ff: "Free Fire", ctx_risk: "proxy/sideload app", ctx_other: "3rd-party app", ctx_browser: "browser",
    // finding titles
    f_integrity: "Report integrity problem", f_stale: "Report is old ({0})", f_short: "Very short monitoring period ({0})", f_noCoverEnd: "Report ends before the match ended", f_noCoverStart: "Report starts after the match started",
    f_proxyLogin: "Proxy intercepting Free Fire login: {0}", f_knownInfra: "Known cheat infrastructure: {0}", f_ffClone: "Modified Free Fire bundle ID: {0}", f_app: "{0} — {1}",
    f_ffHost: "Free Fire contacted a risky unrecognised host: {0}", f_host: "Host on suspicious infrastructure: {0}", f_ffNotInWindow: "No Free Fire network activity during the match window",
    f_ffAfter: "Free Fire relaunched after the match ({0})", f_ffActivityAfter: "Free Fire network activity after the match ({0})", f_storeAfter: "App Store opened after the match ({0})",
    f_riskDomain: "{0} domain(s) — {1} ({2})", f_sideloadSite: "{0} sideload / signing site(s) contacted", f_cheatSite: "{0} cheat-related site(s) contacted", f_oddTld: "{0} domains with unusual endings (informational)",
    f_roots: "{0} user-installed root certificate(s)", f_ffNotInUsage: "Free Fire is missing from the App Store usage log", f_ffNoStore: "Free Fire has no App Store item id ({0})",
    f_dylib: "{0} injected library(ies) loaded by Free Fire", f_dylibLoose: "{0} unexpected library file(s) inside the Free Fire bundle", f_signing: "Free Fire signed as “{0}” (not App Store)",
    f_proc: "{0} jailbreak / sideload process(es) in a system log", f_sensorWin: "{0} app(s) used mic/camera during the match window", f_liveJb: "{0} jailbreak file path(s) exist on this device",
    f_liveEgress: "Current internet exit {0} is a hosting / proxy network", f_liveWarp: "Cloudflare WARP is active on this device", f_osMismatch: "Files come from iOS {0} but this device runs iOS {1}",
    // reasons
    w_future: "{0} record(s) are dated in the future — the file or the clock was altered.", w_inverted: "{0} record(s) have first-seen later than last-seen.", w_noApple: "No Apple app activity at all — unusual for a real report.",
    w_stale: "Ask for a fresh export made right after the match.", w_short: "The privacy report may have been turned on or reset recently, so earlier activity is not covered.",
    w_noCoverEnd: "The last record is earlier than the match end: the export is too old or incomplete.", w_noCoverStart: "The first record is later than the match start: earlier activity is not covered.",
    w_ffOnlyDomain: "This host is used only by the Free Fire client — another app calling it means a proxy is forwarding the login.", w_desc: "{0}",
    w_cloneBid: "The bundle ID looks like Free Fire but is not an official one — typical of re-signed / modded builds.", w_appNet: "The app generated {0} network connections.",
    w_appUsage: "Present in the analytics usage log.", w_viaPrefix: "Matched as an extension of a known app.", w_viaKeyword: "Bundle ID contains “{0}”.",
    w_rule_auth: "Licensing / key-auth service used by cheat loaders ({0}).", w_rule_tunnel: "Tunnel or dynamic-DNS service ({0}) — often hides a private server.",
    w_rule_paste: "Paste / raw-file host ({0}) — used to feed configs to cheats.", w_rule_files: "File-sharing host ({0}).", w_rule_bot: "Messaging-bot API ({0}).",
    w_rule_serverless: "Free hosting / serverless platform ({0}).", w_rule_tld: "High-risk domain ending “{0}”, common in cheat servers.", w_rule_word: "Domain contains “{0}”.",
    w_rule_sideload: "Sideload / signing / jailbreak keyword “{0}”.", w_rule_cheat: "Cheat-site keyword “{0}”.", w_rule_rawip: "Direct connection to a raw IP address.",
    w_ffUnknown: "Not part of the known Free Fire / SDK / CDN domain families.", w_viaBrowser: "Opened from the browser (a site the user visited).", w_viaRiskApp: "Contacted by a proxy / sideload / remote app.", w_viaApp: "Contacted by a third-party app.",
    w_oddTld: "Mostly browsing noise — listed for completeness only.", w_roots: "A user-installed root certificate lets a proxy decrypt HTTPS (needed by MITM cheats).",
    w_ffNotInUsage: "Free Fire is active but absent from the usage log, which lists {0}% of the other recent apps. Verify where it was installed from.",
    w_ffNoStore: "Field “{0}” is empty for Free Fire: not installed from the App Store.", w_dylib: "Loaded images: {0}.", w_dylibLoose: "Files: {0}.",
    w_signing: "Code-signing category {0}, team {1}. App Store builds use category 4 (verify manually).", w_proc: "Processes: {0}.", w_sensorWin: "Microphone/camera used by another app while the match was running (possible voice help).",
    w_liveJb: "Found: {0}.", w_liveEgress: "Provider: {0}. A VPN or proxy is active right now.", w_liveWarp: "WARP state: {0}.", w_osMismatch: "The files may have been exported from a different phone.",
    w_ffAfter: "{0} login event(s) after the match end — a relaunch after the match may mean W.O.", w_ffActivityAfter: "{0} Free Fire network session(s) after the match end.",
    w_storeAfter: "App Store used after the match end — may mean reinstalling a clean copy to hide a modded one.", w_ffNotInWindow: "The window may be wrong, or the report is incomplete.",
    w_corrSideload: "Raised because other sideload / injection signals exist on the same device.", w_cheatAsn: "Hosted on {0} — {1}, a network seen behind real cheat proxies.",
    w_cfRaw: "Cloudflare reached by raw IP ({0}) — cheat-proxy pattern.", w_hosting: "Hosting / VPS provider: {0}.", w_proxyDb: "Listed as proxy / VPN in the IP database.",
    w_rdnsVps: "Server-style reverse DNS: {0}.", w_hostinger: "Hostinger VPS pattern: {0}.", w_rawHost: "Raw IP on a hosting network.", w_probeSig: "Answers like a proxy server ({0}).",
    w_probeDefault: "Bare default web-server page on a VPS.", w_dead: "The domain no longer resolves.",
    // manual checklist
    m_vpn: "Check VPN status", m_vpn_d: "Settings → VPN, and General → VPN & Device Management → VPN. Any configuration or an ON toggle matters — have the player open it on screen.",
    m_wifiProxy: "Check Wi-Fi proxy / DNS", m_wifiProxy_d: "Settings → Wi-Fi → ⓘ next to the network → Configure Proxy must be Off and DNS Automatic. A manual proxy leaves almost no trace in the privacy report.",
    m_shortcuts: "Check Shortcuts automations", m_shortcuts_d: "Shortcuts → Automation: look for automations that fire when Free Fire opens/closes (turning a VPN or proxy on and off).",
    m_profiles: "Check device-management profiles", m_profiles_d: "Settings → General → VPN & Device Management: an Enterprise App / Developer App entry means sideloaded apps. Profiles can also install VPN, DNS or certificates.",
    m_certs: "Check certificate trust", m_certs_d: "Settings → General → About → Certificate Trust Settings: a user-installed root certificate with full trust enabled allows HTTPS interception.",
    m_devMode: "Check Developer Mode", m_devMode_d: "Settings → Privacy & Security → Developer Mode appears mostly on phones used for development or sideloading. A hint, not proof.",
    m_apps: "Search for known tools", m_apps_d: "Spotlight / App Library: Shadowrocket, Surge, Potatso, Stash, ESign, AltStore, Sideloadly, TrollStore, Filza, Sileo, Cydia, GBox, LiveContainer.",
    m_installSource: "Verify where Free Fire was installed from", m_installSource_d: "App Store → profile → Purchased: Free Fire should be listed for this Apple ID. A re-signed copy usually cannot be updated from the store.",
    m_safariData: "Check Safari website data", m_safariData_d: "Settings → Apps → Safari → Advanced → Website Data (older iOS: Settings → Safari → Advanced). It lists sites that stored data even if the history was cleared.",
    m_screenTime: "Check Screen Time activity", m_screenTime_d: "Settings → Screen Time → See All App & Website Activity: deleted apps often remain listed for the last 7 days.",
    m_battery: "Check battery usage", m_battery_d: "Settings → Battery → last 10 days: VPN, proxy or sideload apps that were used (even if deleted) can appear.",
    m_cellular: "Check mobile-data usage", m_cellular_d: "Settings → Cellular: unusually large data for a VPN/proxy or an unknown app; deleted apps may still be listed.",
    m_analytics: "Search the analytics logs by name", m_analytics_d: "Settings → Privacy & Security → Analytics & Improvements → Analytics Data: search app names (shadowrocket, esign…). Export the latest JetsamEvent and any Free Fire crash log and add them to this tool.",
    m_fresh: "Ask for a fresh export", m_fresh_d: "Export the Privacy Report right after the match, without turning the report off/on or using Airplane mode, and run the tool the same day.",
    m_record: "Screen-record the check", m_record_d: "Ask the player to screen-record the whole procedure (Control Center → Record) so nothing is hidden or switched during the check.",
  },
  ar: {
    speak_start: "جاري التحليل، انتظر حتى ينتهي.", speak_half: "الفحص وصل إلى خمسين بالمئة. انتظر قليلا.",
    speak_probe: "الفحص وصل إلى تسعين بالمئة. أوشك على الانتهاء.", speak_done: "انتهى الفحص. راجع النتائج بعناية.",
    next: "فهمت، التالي ←", cancel: "إلغاء", ok: "حسنًا", skip: "تخطي", error: "خطأ",
    s1t: "📋 الخطوة 1 من 3 — تقرير الخصوصية",
    s1m: "اذهب إلى:\n\nالإعدادات ← الخصوصية والأمان ← تقرير خصوصية التطبيقات\n\nمرّر لأسفل واضغط \"تشغيل تقرير خصوصية التطبيقات\" (إذا كان مغلقًا فالتقرير فارغ!)\n\nثم اضغط \"تصدير تقرير خصوصية التطبيقات\" واحفظ ملف .ndjson (الملفات، iCloud…).\n\nنصيحة: صدّره مباشرة بعد المباراة.",
    s2t: "📊 الخطوة 2 من 3 — بيانات التحليلات",
    s2m: "اذهب إلى:\n\nالإعدادات ← الخصوصية والأمان ← التحليلات والتحسينات\n\nفعّل: مشاركة تحليلات iPhone، مشاركة تحليلات iCloud، المشاركة مع المطورين.\n\nثم اضغط \"بيانات التحليلات\" ومرّر لأسفل واختر أحدث ملف يبدأ بـ \"xp_amp_app_usage_dnu\".\n\nافتحه ← مشاركة ← حفظ في الملفات.\n\nاختياري: احفظ أيضًا أحدث ملف JetsamEvent وأي سجل انهيار لـ Free Fire.",
    s3t: "✅ الخطوة 3 من 3 — اختيار الملفات",
    s3m: "اختر الملفات المحفوظة. يمكنك اختيار عدة ملفات دفعة واحدة وبأي ترتيب — يتم التعرف على النوع تلقائيًا.\n\n📋 App_Privacy_Report.ndjson (مطلوب)\n📊 xp_amp_app_usage_dnu*.ips (موصى به)\n🧩 JetsamEvent / سجل انهيار .ips (اختياري)",
    pickFiles: "اختيار الملفات", addMore: "إضافة ملفات", startNow: "بدء التحليل",
    filesT: "الملفات التي تم التعرف عليها", ft_ndjson: "تقرير الخصوصية", ft_usage: "سجل الاستخدام", ft_jetsam: "سجل Jetsam", ft_ips: "سجل انهيار / آخر", ft_unknown: "ملف غير معروف",
    filesMissing: "(ناقص)", readErr: "تعذّرت قراءة الملف المختار.",
    noNdjsonT: "تقرير الخصوصية مفقود", noNdjsonM: "ملف App_Privacy_Report.ndjson مطلوب.\n\nالإعدادات ← الخصوصية والأمان ← تقرير خصوصية التطبيقات ← تصدير.",
    invT: "تقرير خصوصية غير صالح", invHint: "\n\nصدّره من: الإعدادات ← الخصوصية والأمان ← تقرير خصوصية التطبيقات ← تصدير.",
    vEmpty: "الملف فارغ أو بلا مدخلات صالحة.", vNoNet: "لا توجد مدخلات شبكة أو وصول. هذا لا يبدو تقرير خصوصية تطبيقات صالحًا.",
    vNoBundle: "لا يوجد bundleID. قد يكون الملف تالفًا أو معدّلًا.", vNoTs: "لا يوجد طابع زمني. قد يكون الملف تالفًا أو معدّلًا.",
    vBadTs: "الطوابع الزمنية خارج النطاق المتوقع. قد يكون الملف قد تم التلاعب به.", vFewNet: "كثير من مدخلات الشبكة بلا نطاق/bundleID. قد يكون الملف قد تم التلاعب به.",
    winAskT: "⏱ وقت المباراة", winAskM: "أدخل بداية المباراة ونهايتها. سيفحص السكريبت ما اشتغل أثناء المباراة وما حدث بعدها.\n\nالتقرير يغطي {0} ← {1}.",
    winEnter: "إدخال وقت المباراة", winStartP: "بداية المباراة", winEndP: "نهاية المباراة", winBadT: "وقت غير صالح", winBadM: "يجب أن تكون النهاية بعد البداية.",
    winFmtT: "وقت المباراة (نص)", winFmtM: "الصيغة: HH:mm لليوم، أو YYYY-MM-DD HH:mm", winStartF: "البداية", winEndF: "النهاية", winSave: "حفظ",
    liveAskT: "📡 فحوصات حية للجهاز", liveAskM: "تشغيل فحوصات إضافية على هذا الهاتف (ملفات الجيلبريك، عنوان خروج الإنترنت الحالي VPN/بروكسي، WARP)؟\n\nاختر نعم فقط إذا كنت تشغّل السكريبت على هاتف اللاعب الذي يتم فحصه.",
    liveRun: "نعم، شغّل على هذا الهاتف", liveSkip: "لا، تخطَّ",
    expT: "التقرير جاهز", expCopy: "نسخ الملخص", expShare: "مشاركة تقرير HTML", expClose: "إغلاق",
    sumTitle: "تقرير CruelsSS", sumVerdict: "الحكم", sumWin: "وقت المباراة", sumNoWin: "لم يُدخل وقت المباراة", sumFiles: "الملف", sumFind: "أهم النتائج", sumNone: "لا توجد نتائج.",
    sumFF: "آخر فتح لـ Free Fire", sumStore: "آخر فتح لـ App Store", sumCounts: "حرج {0} · عالٍ {1} · متوسط {2} · معلومة {3}", sumNote: "مؤشرات آلية فقط — تحقق يدويًا قبل أي قرار.",
    eyebrow: "فاحص iOS", credits: "بواسطة CRUELS · 6ix", file: "الملف:", start: "البداية", last: "آخر تسجيل", domains: "النطاقات الفريدة", conns: "الاتصالات", apps: "التطبيقات المرصودة", monitored: "مدة المراقبة",
    ios: "إصدار iOS", rootsCard: "⚠ شهادات الجذر", rootsInstalled: "{0} مثبتة",
    durDHM: "{0} يوم {1} ساعة {2} دقيقة", durHM: "{0} ساعة {1} دقيقة", durM: "{0} دقيقة",
    vClean: "لم يتم العثور على مؤشرات", vCleanD: "لا شيء طابق قواعد الكشف. هذا ليس دليلًا على نزاهة اللعب — راجع التغطية وخطوات التحقق اليدوي أدناه.",
    vReview: "يحتاج مراجعة يدوية", vReviewD: "بعض الإشارات تحتاج قرارًا بشريًا. راجع كل بند وقائمة التحقق اليدوي.",
    vSuspect: "اشتباه قوي", vSuspectD: "تم العثور على مؤشرات جدية (بروكسي / تثبيت خارجي / جيلبريك / سلوك بعد المباراة). أكّد يدويًا.",
    vCheat: "تم العثور على مؤشرات غش", vCheatD: "تم اكتشاف مؤشرات مؤكدة لغش / بروكسي / جيلبريك.",
    autoNote: "مؤشرات آلية فقط — تحقق يدويًا دائمًا قبل اتخاذ أي إجراء.",
    winT: "وقت المباراة", winSub: "{0} دقيقة · النشاط خلال ±10 دقائق يُعتبر \"أثناء المباراة\"", noWin: "لم يتم إدخال وقت المباراة — تم تخطي فحوصات ما بعد المباراة ورفع الخطورة داخل النافذة.",
    s_critical: "حرج", s_high: "عالٍ", s_medium: "متوسط", s_info: "معلومة",
    secFindings: "النتائج", noFindings: "✓ لا شيء للإبلاغ عنه في هذا المستوى.",
    wb_in: "⏱ أثناء المباراة", wb_spans: "⏱ يمتد على المباراة", wb_out: "خارج النافذة",
    src_network: "تقرير الشبكة", src_usage: "سجل الاستخدام", src_extra: "سجل إضافي", src_live: "فحص حي",
    lUsage: "سجل الاستخدام", ev_launch: "فتح", ev_install: "تثبيت", more: "+{0} أخرى",
    lIp: "IP", lAsn: "ASN", lProvider: "المزوّد", lCountry: "الدولة", lRdns: "rDNS", lFlags: "علامات", lHosting: "استضافة/VPS", lProxyDb: "قاعدة بروكسي", lDead: "لم يعد يُحلّ", lOnline: "متصل", lOffline: "غير متصل",
    lookupT: "الفحص: تم حلّ {0}/{1} مضيف · {2} مُثرى · {3} ث", lookupSkipped: "انتهت ميزانية الوقت", lookupFailed: "فشل {0} من الفحوصات",
    tlT: "الخط الزمني", tlWinNote: "الشريط المظلل = وقت المباراة. الشريط الأخضر = جلسات Free Fire. العلامات = سجلات الشبكة.", tlNoWinNote: "لم يُدخل وقت المباراة: يعرض آخر جلسة Free Fire.",
    ffT: "ملف Free Fire", ffNone: "لا يوجد نشاط شبكة لـ Free Fire في هذا التقرير.", ffBundles: "الحزم", ffLaunches: "مرات التشغيل (أحداث تسجيل الدخول)", ffSessions: "جلسات الشبكة", ffVersions: "الإصدارات (سجل الاستخدام)",
    ffRecent: "آخر مرات الفتح", ffOpen1: "آخر فتح", ffOpen2: "ثاني آخر فتح", ffOpen3: "ثالث آخر فتح", ffOpen4: "رابع آخر فتح", loginVia: "تسجيل دخول عبر {0}",
    ffHint: "إذا كان آخر تشغيل بعد المباراة ← طبّق الإقصاء (W.O) حسب قاعدة بطولتك.", ffFam: "عائلات النطاقات المعروفة", ffUnknown: "نطاقات غير معروفة ({0})",
    fam_official: "Garena", fam_google: "Google", fam_meta: "Meta", fam_social: "تواصل", fam_apple: "Apple", fam_unity: "Unity", fam_sdk: "SDK/إعلانات", fam_cdn: "CDN", fam_cloud: "سحابة", "fam_other-safe": "آمن آخر",
    storeT: "آخر فتح لـ App Store", afterMatch: "بعد المباراة",
    usageT: "سجل الاستخدام — التطبيقات المشبوهة", usageCov: "سجل الاستخدام يذكر {0}% من التطبيقات النشطة مؤخرًا — إذا كانت النسبة منخفضة فنافذة السجل أضيق من التقرير.", usageNone: "لا توجد تطبيقات مشبوهة في سجل الاستخدام.",
    sensT: "الوصول للحساسات (تطبيقات غير Apple)", liveT: "فحوصات حية للجهاز", lvOs: "iOS / الطراز", lvJb: "ملفات الجيلبريك", lvNone: "لا يوجد", lvIp: "خروج الإنترنت", lvMobile: "شبكة جوال", lvFail: "تعذّر التحديد",
    manT: "قائمة التحقق اليدوي", manSub: "أشياء لا يراها التقرير. ★ = ذات صلة بما تم العثور عليه. نفّذها أمام اللاعب مع تسجيل الشاشة.",
    footer: "CruelsSS v2 — مؤشرات آلية فقط؛ القرار للحكم.",
    c_integrity: "سلامة التقرير", c_fresh: "عمر التصدير: {0}", c_coverage: "تغطية المباراة", c_infra: "بنية غش معروفة", c_proxyLogin: "تجاوز تسجيل الدخول عبر بروكسي",
    c_apps: "تطبيقات بروكسي / تثبيت خارجي / جيلبريك", c_ffClone: "نسخ Free Fire المعدّلة", c_ffProfile: "ملف حركة Free Fire", c_hosting: "فحص الاستضافة ({0}/{1})", c_sideload: "مواقع التثبيت الخارجي / التوقيع",
    c_usage: "سجل الاستخدام (.ips) — تغطية {0}%", c_usageNC: "سجل الاستخدام (.ips)", c_roots: "شهادات الجذر", c_extra: "سجلات إضافية ({0})", c_post: "السلوك بعد المباراة", c_live: "فحوصات حية للجهاز",
    kind_mitm: "أداة بروكسي / MITM", kind_vpn: "عميل VPN / بروكسي", kind_jb: "أداة جيلبريك", kind_sideload: "أداة تثبيت خارجي / توقيع", kind_tools: "متجر غش / أداة ملفات جذر",
    kind_cleaner: "أداة تنظيف آثار", kind_dev: "أداة مطوّر", kind_remote: "تحكم عن بُعد / مشاركة شاشة", kind_other: "أداة مشبوهة",
    cat_auth: "ترخيص غش", cat_tunnel: "نفق / DNS ديناميكي", cat_paste: "لصق / ملفات خام", cat_files: "مشاركة ملفات", cat_bot: "واجهة بوت", cat_serverless: "استضافة مجانية",
    cat_tld: "امتداد خطر", cat_word: "كلمة مشبوهة", cat_sideload: "تثبيت خارجي / توقيع", cat_cheat: "كلمة غش", cat_rawip: "IP مباشر",
    ctx_ff: "Free Fire", ctx_risk: "تطبيق بروكسي/تثبيت خارجي", ctx_other: "تطبيق خارجي", ctx_browser: "المتصفح",
    f_integrity: "مشكلة في سلامة التقرير", f_stale: "التقرير قديم ({0})", f_short: "فترة المراقبة قصيرة جدًا ({0})", f_noCoverEnd: "التقرير ينتهي قبل نهاية المباراة", f_noCoverStart: "التقرير يبدأ بعد بداية المباراة",
    f_proxyLogin: "بروكسي يعترض تسجيل دخول Free Fire: {0}", f_knownInfra: "بنية غش معروفة: {0}", f_ffClone: "معرّف حزمة Free Fire معدّل: {0}", f_app: "{0} — {1}",
    f_ffHost: "Free Fire اتصلت بمضيف غير معروف وخطر: {0}", f_host: "مضيف على بنية مشبوهة: {0}", f_ffNotInWindow: "لا يوجد نشاط شبكة لـ Free Fire خلال وقت المباراة",
    f_ffAfter: "تم إعادة فتح Free Fire بعد المباراة ({0})", f_ffActivityAfter: "نشاط شبكة لـ Free Fire بعد المباراة ({0})", f_storeAfter: "تم فتح App Store بعد المباراة ({0})",
    f_riskDomain: "{0} نطاق — {1} ({2})", f_sideloadSite: "تم الاتصال بـ {0} موقع تثبيت خارجي / توقيع", f_cheatSite: "تم الاتصال بـ {0} موقع متعلق بالغش", f_oddTld: "{0} نطاق بامتدادات غير معتادة (للعلم فقط)",
    f_roots: "{0} شهادة جذر مثبتة من المستخدم", f_ffNotInUsage: "Free Fire غائبة عن سجل استخدام App Store", f_ffNoStore: "Free Fire بلا معرّف عنصر App Store ({0})",
    f_dylib: "{0} مكتبة محقونة حمّلتها Free Fire", f_dylibLoose: "{0} ملف مكتبة غير متوقع داخل حزمة Free Fire", f_signing: "Free Fire موقّعة كـ \"{0}\" (وليست من App Store)",
    f_proc: "{0} عملية جيلبريك / تثبيت خارجي في سجل النظام", f_sensorWin: "{0} تطبيق استخدم الميكروفون/الكاميرا أثناء المباراة", f_liveJb: "{0} مسار ملف جيلبريك موجود على هذا الجهاز",
    f_liveEgress: "خروج الإنترنت الحالي {0} شبكة استضافة / بروكسي", f_liveWarp: "Cloudflare WARP مفعّل على هذا الجهاز", f_osMismatch: "الملفات من iOS {0} لكن هذا الجهاز يعمل بـ iOS {1}",
    w_future: "{0} سجل بتاريخ مستقبلي — تم تعديل الملف أو الساعة.", w_inverted: "{0} سجل أول ظهور فيه بعد آخر ظهور.", w_noApple: "لا يوجد أي نشاط لتطبيقات Apple — غير معتاد في تقرير حقيقي.",
    w_stale: "اطلب تصديرًا جديدًا مباشرة بعد المباراة.", w_short: "ربما تم تشغيل تقرير الخصوصية أو تصفيره مؤخرًا، فالنشاط الأقدم غير مغطى.",
    w_noCoverEnd: "آخر سجل أبكر من نهاية المباراة: التصدير قديم أو ناقص.", w_noCoverStart: "أول سجل بعد بداية المباراة: النشاط الأقدم غير مغطى.",
    w_ffOnlyDomain: "هذا المضيف يستخدمه عميل Free Fire فقط — اتصال تطبيق آخر به يعني بروكسي يمرّر تسجيل الدخول.", w_desc: "{0}",
    w_cloneBid: "معرّف الحزمة يشبه Free Fire لكنه ليس رسميًا — نمط النسخ المعاد توقيعها / المعدّلة.", w_appNet: "التطبيق أنتج {0} اتصال شبكة.",
    w_appUsage: "موجود في سجل استخدام التحليلات.", w_viaPrefix: "تمت المطابقة كامتداد لتطبيق معروف.", w_viaKeyword: "معرّف الحزمة يحتوي \"{0}\".",
    w_rule_auth: "خدمة ترخيص / مصادقة مفاتيح تستخدمها برامج الغش ({0}).", w_rule_tunnel: "خدمة نفق أو DNS ديناميكي ({0}) — كثيرًا ما تخفي خادمًا خاصًا.",
    w_rule_paste: "مضيف لصق / ملفات خام ({0}) — يُستخدم لتغذية إعدادات الغش.", w_rule_files: "مضيف مشاركة ملفات ({0}).", w_rule_bot: "واجهة بوت مراسلة ({0}).",
    w_rule_serverless: "منصة استضافة مجانية / serverless ({0}).", w_rule_tld: "امتداد نطاق عالي الخطورة \"{0}\" شائع في خوادم الغش.", w_rule_word: "النطاق يحتوي \"{0}\".",
    w_rule_sideload: "كلمة متعلقة بالتثبيت الخارجي / التوقيع / الجيلبريك \"{0}\".", w_rule_cheat: "كلمة موقع غش \"{0}\".", w_rule_rawip: "اتصال مباشر بعنوان IP خام.",
    w_ffUnknown: "ليس ضمن عائلات نطاقات Free Fire / SDK / CDN المعروفة.", w_viaBrowser: "فُتح من المتصفح (موقع زاره المستخدم).", w_viaRiskApp: "اتصل به تطبيق بروكسي / تثبيت خارجي / تحكم عن بُعد.", w_viaApp: "اتصل به تطبيق خارجي.",
    w_oddTld: "غالبًا ضجيج تصفح — مذكور للاكتمال فقط.", w_roots: "شهادة جذر مثبتة من المستخدم تتيح لبروكسي فك تشفير HTTPS (تحتاجها بروكسيات الغش MITM).",
    w_ffNotInUsage: "Free Fire نشطة لكنها غائبة عن سجل الاستخدام الذي يذكر {0}% من التطبيقات النشطة الأخرى. تحقق من مصدر التثبيت.",
    w_ffNoStore: "الحقل \"{0}\" فارغ لـ Free Fire: لم تُثبَّت من App Store.", w_dylib: "المكتبات المحمّلة: {0}.", w_dylibLoose: "الملفات: {0}.",
    w_signing: "فئة توقيع الكود {0}، الفريق {1}. نسخ App Store تستخدم الفئة 4 (تحقق يدويًا).", w_proc: "العمليات: {0}.", w_sensorWin: "ميكروفون/كاميرا استخدمها تطبيق آخر أثناء المباراة (احتمال مساعدة صوتية).",
    w_liveJb: "تم العثور على: {0}.", w_liveEgress: "المزوّد: {0}. هناك VPN أو بروكسي مفعّل الآن.", w_liveWarp: "حالة WARP: {0}.", w_osMismatch: "قد تكون الملفات صُدّرت من هاتف مختلف.",
    w_ffAfter: "{0} حدث تسجيل دخول بعد نهاية المباراة — إعادة الفتح بعد المباراة قد تعني الإقصاء (W.O).", w_ffActivityAfter: "{0} جلسة شبكة لـ Free Fire بعد نهاية المباراة.",
    w_storeAfter: "تم استخدام App Store بعد نهاية المباراة — قد يعني إعادة تثبيت نسخة نظيفة لإخفاء نسخة معدّلة.", w_ffNotInWindow: "قد يكون الوقت المُدخل خاطئًا أو التقرير ناقصًا.",
    w_corrSideload: "تم الرفع لوجود إشارات تثبيت خارجي / حقن أخرى على نفس الجهاز.", w_cheatAsn: "مستضاف على {0} — {1}، شبكة شوهدت خلف بروكسيات غش حقيقية.",
    w_cfRaw: "تم الوصول إلى Cloudflare عبر IP مباشر ({0}) — نمط بروكسي غش.", w_hosting: "مزوّد استضافة / VPS: {0}.", w_proxyDb: "مدرج كبروكسي / VPN في قاعدة بيانات IP.",
    w_rdnsVps: "rDNS بنمط خادم: {0}.", w_hostinger: "نمط Hostinger VPS: {0}.", w_rawHost: "IP مباشر على شبكة استضافة.", w_probeSig: "يستجيب مثل خادم بروكسي ({0}).",
    w_probeDefault: "صفحة خادم ويب افتراضية عارية على VPS.", w_dead: "النطاق لم يعد يُحلّ.",
    m_vpn: "تحقق من حالة VPN", m_vpn_d: "الإعدادات ← VPN، والعام ← VPN وإدارة الجهاز ← VPN. أي إعداد أو مفتاح مفعّل مهم — اطلب من اللاعب فتحه على الشاشة.",
    m_wifiProxy: "تحقق من بروكسي / DNS الواي فاي", m_wifiProxy_d: "الإعدادات ← Wi-Fi ← ⓘ بجانب الشبكة ← تهيئة الوكيل يجب أن تكون \"إيقاف\" وDNS تلقائي. البروكسي اليدوي لا يترك أثرًا يُذكر في تقرير الخصوصية.",
    m_shortcuts: "تحقق من أتمتة الاختصارات", m_shortcuts_d: "تطبيق الاختصارات ← الأتمتة: ابحث عن أتمتة تعمل عند فتح/إغلاق Free Fire (تشغّل وتطفئ VPN أو بروكسي).",
    m_profiles: "تحقق من ملفات إدارة الجهاز", m_profiles_d: "الإعدادات ← عام ← VPN وإدارة الجهاز: وجود \"تطبيق مؤسسة\" أو \"تطبيق مطوّر\" يعني تطبيقات مثبتة خارجيًا. الملفات قد تثبّت أيضًا VPN أو DNS أو شهادات.",
    m_certs: "تحقق من الثقة بالشهادات", m_certs_d: "الإعدادات ← عام ← حول ← إعدادات الثقة بالشهادات: شهادة جذر مثبتة من المستخدم مع تفعيل الثقة الكاملة تتيح اعتراض HTTPS.",
    m_devMode: "تحقق من وضع المطوّر", m_devMode_d: "الإعدادات ← الخصوصية والأمان ← وضع المطوّر يظهر غالبًا على هواتف استُخدمت للتطوير أو التثبيت الخارجي. مؤشر وليس دليلًا.",
    m_apps: "ابحث عن الأدوات المعروفة", m_apps_d: "البحث / مكتبة التطبيقات: Shadowrocket، Surge، Potatso، Stash، ESign، AltStore، Sideloadly، TrollStore، Filza، Sileo، Cydia، GBox، LiveContainer.",
    m_installSource: "تحقق من مصدر تثبيت Free Fire", m_installSource_d: "App Store ← الحساب ← المشتريات: يجب أن تظهر Free Fire لهذا الـ Apple ID. النسخة المعاد توقيعها لا يمكن عادةً تحديثها من المتجر.",
    m_safariData: "تحقق من بيانات مواقع Safari", m_safariData_d: "الإعدادات ← التطبيقات ← Safari ← متقدم ← بيانات المواقع (في iOS الأقدم: الإعدادات ← Safari ← متقدم). تعرض مواقع خزّنت بيانات حتى لو مُسح السجل.",
    m_screenTime: "تحقق من مدة استخدام الشاشة", m_screenTime_d: "الإعدادات ← مدة استخدام الجهاز ← عرض كل نشاط التطبيقات والمواقع: التطبيقات المحذوفة كثيرًا ما تبقى ظاهرة لآخر 7 أيام.",
    m_battery: "تحقق من استهلاك البطارية", m_battery_d: "الإعدادات ← البطارية ← آخر 10 أيام: قد تظهر تطبيقات VPN أو بروكسي أو تثبيت خارجي استُخدمت (حتى لو حُذفت).",
    m_cellular: "تحقق من استهلاك بيانات الجوال", m_cellular_d: "الإعدادات ← بيانات الجوال: استهلاك كبير بشكل غير معتاد لتطبيق VPN/بروكسي أو تطبيق مجهول؛ وقد تظهر التطبيقات المحذوفة.",
    m_analytics: "ابحث في سجلات التحليلات بالاسم", m_analytics_d: "الإعدادات ← الخصوصية والأمان ← التحليلات والتحسينات ← بيانات التحليلات: ابحث بأسماء التطبيقات (shadowrocket، esign…). صدّر أحدث JetsamEvent وأي سجل انهيار لـ Free Fire وأضفها لهذه الأداة.",
    m_fresh: "اطلب تصديرًا جديدًا", m_fresh_d: "صدّر تقرير الخصوصية مباشرة بعد المباراة، دون إيقاف/تشغيل التقرير أو وضع الطيران، وشغّل الأداة في نفس اليوم.",
    m_record: "سجّل الشاشة أثناء الفحص", m_record_d: "اطلب من اللاعب تسجيل الشاشة طوال الإجراء (مركز التحكم ← تسجيل) حتى لا يُخفى شيء أو يُبدَّل أثناء الفحص.",
  },
}
function tr(k, ...a) {
  let s = (STR[LANG] && STR[LANG][k] !== undefined) ? STR[LANG][k] : (STR.en[k] !== undefined ? STR.en[k] : k)
  a.forEach((v, i) => { s = s.split("{" + i + "}").join(String(v)) })
  return s
}

// ───────────────────────── Report renderer (runs inside the WebView) ─────────────────────────
function clientMain(D, I18N) {
  var lang = D.lang
  var filter = "all"
  var app = document.getElementById("app")

  function T(k) {
    var s = I18N[lang][k]
    if (s === undefined) s = I18N.en[k]
    if (s === undefined) return k
    for (var i = 1; i < arguments.length; i++) s = s.split("{" + (i - 1) + "}").join(String(arguments[i]))
    return s
  }
  function p2(n) { return (n < 10 ? "0" : "") + n }
  function fmt(ms) {
    if (ms === null || ms === undefined || isNaN(ms)) return "?"
    var d = new Date(ms)
    return p2(d.getDate()) + "/" + p2(d.getMonth() + 1) + "/" + d.getFullYear() + " " + p2(d.getHours()) + ":" + p2(d.getMinutes())
  }
  function hm(ms) { var d = new Date(ms); return p2(d.getHours()) + ":" + p2(d.getMinutes()) }
  function dur(min) {
    if (min === null || min === undefined) return "?"
    var d = Math.floor(min / 1440), h = Math.floor((min % 1440) / 60), m = min % 60
    if (d > 0) return T("durDHM", d, h, m)
    if (min >= 60) return T("durHM", Math.floor(min / 60), m)
    return T("durM", min)
  }
  function arg(x) {
    if (x && typeof x === "object") { if (x.t !== undefined) return fmt(x.t); if (x.m !== undefined) return dur(x.m) }
    if (typeof x === "string" && /^(kind_|cat_|ctx_)/.test(x)) return T(x)
    return x
  }
  function TT(k, a) { return T.apply(null, [k].concat((a || []).map(arg))) }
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
  var SEVS = ["critical", "high", "medium", "info"]
  function sevBadge(s) { return h("span", "sev " + s, T("s_" + s)) }

  function kv(label, val, cls) { return h("div", "kv", [h("span", "k", label), h("span", "v " + (cls || ""), val)]) }

  function evRows(ev) {
    return (ev || []).map(function (e) {
      var parts = []
      if (e.app) parts.push(h("span", "bundle", e.app))
      if (e.dom) parts.push(h("span", "dom", e.dom))
      var meta = []
      if (e.hits) meta.push("×" + e.hits)
      if (e.t2 && !isNaN(e.t2)) meta.push(fmt(e.t2))
      parts.push(h("span", "meta", meta.join(" · ")))
      return h("div", "ev", parts)
    })
  }
  function netBlock(n) {
    if (!n) return null
    var rows = []
    if (n.ip) rows.push(kv(T("lIp"), n.ip))
    if (n.asn) rows.push(kv(T("lAsn"), n.asn + (n.asname ? " — " + n.asname : "")))
    if (n.isp) rows.push(kv(T("lProvider"), n.isp, "warnv"))
    if (n.cc) rows.push(kv(T("lCountry"), n.cc + (n.city ? " / " + n.city : "")))
    if (n.rdns) rows.push(kv(T("lRdns"), n.rdns, "rdns"))
    var fl = []
    if (n.hosting) fl.push(T("lHosting"))
    if (n.proxy) fl.push(T("lProxyDb"))
    if (n.dead) fl.push(T("lDead"))
    if (n.probe && n.probe.online) fl.push(T("lOnline") + (n.probe.status ? " " + n.probe.status : "") + (n.probe.server ? " · " + n.probe.server : ""))
    else if (n.probe) fl.push(T("lOffline"))
    if (fl.length) rows.push(kv(T("lFlags"), fl.join(" · ")))
    return rows.length ? h("div", "netblock", rows) : null
  }

  function findingCard(f) {
    var badges = [sevBadge(f.sev)]
    if (f.win) badges.push(h("span", "wb " + f.win, T("wb_" + f.win)))
    ;(f.src || []).forEach(function (s) { badges.push(h("span", "src", T("src_" + s))) })
    var body = []
    if (f.why && f.why.length) body.push(h("ul", "why", f.why.map(function (w) { return h("li", null, TT(w.k, w.a)) })))
    if (f.usage) body.push(kv(T("lUsage"), "v" + f.usage.ver + " · " + T("ev_launch") + " " + f.usage.launches + " · " + T("ev_install") + " " + f.usage.installs))
    var ev = evRows(f.ev)
    if (ev.length) body.push(h("div", "evs", ev))
    if (f.count && f.ev && f.count > f.ev.length) body.push(h("div", "more", T("more", f.count - f.ev.length)))
    var nb = netBlock(f.net)
    if (nb) body.push(nb)
    var d = h("details", "card " + f.sev, [
      h("summary", null, [h("div", "c-title", TT(f.k, f.a)), h("div", "c-badges", badges)]),
      h("div", "c-body", body),
    ])
    if (f.sev === "critical") d.setAttribute("open", "")
    return d
  }

  function render() {
    app.innerHTML = ""
    document.documentElement.lang = lang
    document.documentElement.dir = lang === "ar" ? "rtl" : "ltr"
    var M = D.meta

    // hero ------------------------------------------------------------
    var langBar = h("div", "lang-bar", ["ar", "en"].map(function (l) {
      var b = h("button", "lang-btn" + (l === lang ? " active" : ""), l === "ar" ? "العربية" : "EN")
      b.onclick = function () { lang = l; render() }
      return b
    }))
    var grid = [
      h("div", "hg", [h("div", "hg-l", T("start")), h("div", "hg-v", fmt(M.start))]),
      h("div", "hg", [h("div", "hg-l", T("last")), h("div", "hg-v", fmt(M.end))]),
      h("div", "hg", [h("div", "hg-l", T("domains")), h("div", "hg-v cy", String(M.domains))]),
      h("div", "hg", [h("div", "hg-l", T("conns")), h("div", "hg-v", String(M.conns))]),
      h("div", "hg", [h("div", "hg-l", T("apps")), h("div", "hg-v cy", String(M.apps))]),
      h("div", "hg", [h("div", "hg-l", T("monitored")), h("div", "hg-v", dur(M.uptimeMin))]),
    ]
    if (M.ios) grid.push(h("div", "hg", [h("div", "hg-l", T("ios")), h("div", "hg-v cy", M.ios)]))
    if (M.roots > 0) grid.push(h("div", "hg warn", [h("div", "hg-l", T("rootsCard")), h("div", "hg-v", T("rootsInstalled", M.roots))]))
    app.appendChild(h("div", "hero", [
      h("div", "eyebrow", T("eyebrow")),
      h("div", "name", ["Keller", h("span", null, "SS")]),
      h("div", "credits", T("credits") + " · v" + D.v),
      langBar,
      h("div", "file", [h("b", null, T("file") + " "), D.filename]),
      h("div", "hgrid", grid),
    ]))

    // verdict ---------------------------------------------------------
    var vk = { cheat: "vCheat", suspect: "vSuspect", review: "vReview", clean: "vClean" }[D.verdict]
    var vwhy = (D.why || []).map(function (w) { return h("li", null, [sevBadge(w.sev), " ", TT(w.k, w.a)]) })
    app.appendChild(h("div", "verdict " + D.verdict, [
      h("div", "v-t", T(vk)), h("div", "v-d", T(vk + "D")),
      vwhy.length ? h("ul", "v-why", vwhy) : null,
      h("div", "v-note", T("autoNote")),
    ]))

    var c = h("div", "content")
    app.appendChild(c)

    // match window ----------------------------------------------------
    if (D.win) {
      c.appendChild(h("div", "winbar", [
        h("span", "wi", "⏱"),
        h("div", null, [h("b", null, T("winT") + ": "), fmt(D.win.start) + "  →  " + fmt(D.win.end),
          h("div", "sub", T("winSub", Math.round((D.win.end - D.win.start) / 60000)))]),
      ]))
    } else c.appendChild(h("div", "winbar off", [h("span", "wi", "⏱"), h("div", null, T("noWin"))]))

    // checks ----------------------------------------------------------
    var icon = { ok: "✓", warn: "!", fail: "✗", skip: "○" }
    c.appendChild(h("div", "checks", D.checks.map(function (k) {
      return h("div", "chk " + k.st, [h("span", "ci", icon[k.st]), h("span", null, TT(k.id, k.a))])
    })))
    var N = M.net
    if (N && N.targets) c.appendChild(h("div", "lookup", T("lookupT", N.resolved, N.targets, N.ipapi, Math.round(N.ms / 1000)) + (N.skipped ? " — " + T("lookupSkipped") : "") + (N.failed ? " — " + T("lookupFailed", N.failed) : "")))

    // counters / filter ----------------------------------------------
    c.appendChild(h("div", "summary", SEVS.map(function (s) {
      var b = h("button", "stat " + s + (filter === s ? " on" : ""), [h("div", "num", String(D.counts[s])), h("div", "lbl", T("s_" + s))])
      b.onclick = function () { filter = filter === s ? "all" : s; render() }
      return b
    })))

    // timeline --------------------------------------------------------
    var TL = D.timeline
    if (TL) {
      var span = TL.to - TL.from
      var pct = function (t) { return Math.max(0, Math.min(100, ((t - TL.from) / span) * 100)) }
      var rows = TL.rows.map(function (r) {
        var track = h("div", "tl-track")
        if (r.kind === "ff") (TL.ffSpans || []).forEach(function (s) {
          var b = h("div", "tl-span"); b.style.left = pct(s[0]) + "%"; b.style.width = Math.max(0.6, pct(s[1]) - pct(s[0])) + "%"; track.appendChild(b)
        })
        r.ticks.forEach(function (t) { var b = h("div", "tl-tick k-" + r.kind); b.style.left = pct(t) + "%"; track.appendChild(b) })
        if (TL.win) {
          var w = h("div", "tl-win"); w.style.left = pct(TL.win.start) + "%"; w.style.width = (pct(TL.win.end) - pct(TL.win.start)) + "%"; track.appendChild(w)
        }
        return h("div", "tl-row", [h("div", "tl-label k-" + r.kind, r.label), track])
      })
      c.appendChild(h("div", "panel", [
        h("div", "p-t", T("tlT")),
        h("div", "timeline", rows.concat([h("div", "tl-axis", [h("span", null, fmt(TL.from)), h("span", null, fmt(TL.to))])])),
        h("div", "p-n", TL.win ? T("tlWinNote") : T("tlNoWinNote")),
      ]))
    }

    // findings --------------------------------------------------------
    var list = D.findings.filter(function (f) { return filter === "all" || f.sev === filter })
    c.appendChild(h("div", "sec-t", T("secFindings") + " (" + list.length + ")"))
    if (!list.length) c.appendChild(h("div", "ok", T("noFindings")))
    SEVS.forEach(function (s) {
      var g = list.filter(function (f) { return f.sev === s })
      if (!g.length) return
      c.appendChild(h("div", "grp " + s, [sevBadge(s), h("span", null, " " + g.length)]))
      g.forEach(function (f) { c.appendChild(findingCard(f)) })
    })

    // Free Fire panel -------------------------------------------------
    var FF = D.ff
    var ffKids = []
    if (!FF || !FF.present) ffKids.push(h("div", "p-n", T("ffNone")))
    else {
      ffKids.push(kv(T("ffBundles"), FF.bundles.join(" · ")))
      ffKids.push(kv(T("ffLaunches"), String(FF.launches)))
      ffKids.push(kv(T("ffSessions"), String(FF.netSessions)))
      if (FF.versions && FF.versions.length) ffKids.push(kv(T("ffVersions"), FF.versions.join(" · ")))
      var LG = { fb: "Facebook", gm: "Google", tw: "Twitter/X", vk: "VK", ap: "Apple" }
      if (FF.recent && FF.recent.length) {
        ffKids.push(h("div", "p-s", T("ffRecent")))
        FF.recent.forEach(function (s, i) {
          ffKids.push(h("div", "ffrow", [h("span", "k", T("ffOpen" + (i + 1))), h("span", "v", fmt(s.start)), h("span", "lg", T("loginVia", LG[s.login] || "?"))]))
        })
        ffKids.push(h("div", "p-n", T("ffHint")))
      }
      var fam = Object.keys(FF.fam || {}).map(function (k) { return T("fam_" + k) + " " + FF.fam[k] })
      ffKids.push(kv(T("ffFam"), fam.length ? fam.join(" · ") : "—"))
      ffKids.push(h("div", "p-s", T("ffUnknown", FF.unknownCount)))
      if (FF.unknown.length) {
        FF.unknown.slice(0, 14).forEach(function (u) {
          var flag = u.rules && u.rules.length ? h("span", "rule", u.rules.map(function (r) { return T("cat_" + r) }).join("/")) : null
          var n = u.net ? " · " + (u.net.asname || u.net.asn || "") : ""
          ffKids.push(h("div", "ev", [h("span", "dom", u.d), flag, h("span", "meta", "×" + u.hits + n)]))
        })
        if (FF.unknownCount > 14) ffKids.push(h("div", "more", T("more", FF.unknownCount - 14)))
      }
    }
    if (D.appStore) ffKids.push(kv(T("storeT"), fmt(D.appStore.last) + (D.appStore.after === true ? " ⚠ " + T("afterMatch") : "")))
    c.appendChild(h("details", "panel", [h("summary", "p-t", "🔥 " + T("ffT")), h("div", "p-b", ffKids)]))

    // usage-log apps --------------------------------------------------
    if (M.hasUsage) {
      var uk = []
      if (M.usageCoverage !== null && M.usageCoverage !== undefined) uk.push(h("div", "p-n", T("usageCov", M.usageCoverage)))
      if (!D.usageApps.length) uk.push(h("div", "p-n", T("usageNone")))
      D.usageApps.forEach(function (a) {
        uk.push(h("div", "ev", [sevBadge(a.sev), h("span", "bundle", a.bid), h("span", "meta", a.name + " · v" + a.ver + " · " + T("ev_launch") + " " + a.launches + " · " + T("ev_install") + " " + a.installs)]))
      })
      c.appendChild(h("details", "panel", [h("summary", "p-t", "📲 " + T("usageT")), h("div", "p-b", uk)]))
    }

    // sensors ---------------------------------------------------------
    if (D.sensors && D.sensors.length) {
      c.appendChild(h("details", "panel", [h("summary", "p-t", "🎙 " + T("sensT")), h("div", "p-b", D.sensors.map(function (s) {
        return h("div", "ev", [h("span", "bundle", s.bid), h("span", "rule", s.cat), h("span", "meta", "×" + s.n + " · " + fmt(s.t2) + (s.rel === "in" ? " ⏱" : ""))])
      }))]))
    }

    // live ------------------------------------------------------------
    if (D.live) {
      var L = D.live, lk = []
      lk.push(kv(T("lvOs"), (L.os || "?") + (L.model ? " · " + L.model : "")))
      lk.push(kv(T("lvJb"), L.jbPaths && L.jbPaths.length ? L.jbPaths.join(", ") : T("lvNone"), L.jbPaths && L.jbPaths.length ? "bad" : "good"))
      if (L.egress) {
        lk.push(kv(T("lvIp"), L.egress.ip + (L.egress.country ? " · " + L.egress.country : "")))
        if (L.egress.isp) lk.push(kv(T("lProvider"), L.egress.isp + (L.egress.hosting ? " · " + T("lHosting") : "") + (L.egress.proxy ? " · " + T("lProxyDb") : "") + (L.egress.mobile ? " · " + T("lvMobile") : "")))
        if (L.egress.warp) lk.push(kv("WARP", L.egress.warp, L.egress.warp !== "off" ? "bad" : "good"))
      } else lk.push(kv(T("lvIp"), T("lvFail")))
      c.appendChild(h("details", "panel", [h("summary", "p-t", "📡 " + T("liveT")), h("div", "p-b", lk)]))
    }

    // manual checklist ------------------------------------------------
    var mk = D.manual.map(function (m) {
      return h("label", "man" + (m.rel ? " rel" : ""), [
        h("input", null, null, { type: "checkbox" }),
        h("div", null, [h("div", "m-t", (m.rel ? "★ " : "") + T(m.id)), h("div", "m-d", T(m.id + "_d"))]),
      ])
    })
    c.appendChild(h("details", "panel", [h("summary", "p-t", "🧭 " + T("manT")), h("div", "p-b", [h("div", "p-n", T("manSub"))].concat(mk))], D.verdict !== "clean" ? { open: "" } : null))

    c.appendChild(h("div", "footer", T("footer")))
  }
  render()
}

const PAGE_HTML = `<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<style>
:root{--bg:#0a0a0f;--card:#0d1520;--line:#1a2a3a;--txt:#e0e0e0;--mut:#779;--cy:#00e5ff;
--crit:#ff2d95;--high:#ff5555;--med:#ffb020;--info:#5a8dee;--ok:#4caf50}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--txt);font-family:-apple-system,"Geeza Pro",ui-monospace,sans-serif;font-size:13px;-webkit-text-size-adjust:100%}
button{font-family:inherit}
.hero{background:linear-gradient(160deg,#0d1b2a,#0a0a12 70%);border-bottom:1px solid var(--line);padding:26px 16px 18px;text-align:center}
.eyebrow{font-size:9px;letter-spacing:3px;color:#00e5ff66;text-transform:uppercase;margin-bottom:6px}
.name{font-size:30px;font-weight:700;color:#fff;direction:ltr}.name span{color:var(--cy)}
.credits{font-size:11px;color:#557a94;letter-spacing:1px;margin:4px 0 14px}
.lang-bar{display:flex;justify-content:center;gap:6px;margin-bottom:12px}
.lang-btn{background:var(--card);border:1px solid var(--line);border-radius:20px;color:#889;font-size:11px;padding:5px 14px;cursor:pointer;font-weight:600}
.lang-btn.active{background:#001a22;border-color:var(--cy);color:var(--cy)}
.file{font-size:10px;color:#667;word-break:break-all;padding:7px 10px;background:var(--card);border-radius:7px;border-inline-start:3px solid #00e5ff33;margin-bottom:12px;text-align:start;direction:ltr}
.file b{color:#00e5ff99}
.hgrid{display:grid;grid-template-columns:1fr 1fr;gap:8px}
.hg{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:8px 11px;text-align:start}
.hg.warn{background:#1a0a00;border-color:#ff880055}
.hg-l{font-size:9px;color:var(--mut);letter-spacing:1px;text-transform:uppercase;margin-bottom:2px}
.hg-v{font-size:12px;color:#ccd}.hg-v.cy{color:var(--cy);font-weight:700;font-size:14px}
.hg.warn .hg-v{color:#ff8800;font-weight:700}
.verdict{padding:14px 16px;border-bottom:1px solid var(--line)}
.verdict.clean{background:#08180f}.verdict.review{background:#1a1400}.verdict.suspect{background:#1d0d06}.verdict.cheat{background:#1c0612}
.v-t{font-size:17px;font-weight:700}
.clean .v-t{color:var(--ok)}.review .v-t{color:var(--med)}.suspect .v-t{color:#ff7a3d}.cheat .v-t{color:var(--crit)}
.v-d{font-size:11px;color:#99a;margin-top:4px;line-height:1.55}
.v-why{list-style:none;margin-top:10px;display:flex;flex-direction:column;gap:6px}
.v-why li{font-size:12px;line-height:1.5;color:#ccd}
.v-note{font-size:10px;color:#667;margin-top:10px;line-height:1.5}
.content{padding:14px}
.winbar{display:flex;gap:10px;align-items:center;background:#0a1a24;border:1px solid #1d3b4d;border-radius:10px;padding:10px 12px;margin-bottom:12px;font-size:12px}
.winbar.off{background:var(--card);border-color:var(--line);color:var(--mut);font-size:11px}
.winbar .wi{font-size:20px}.winbar .sub{font-size:10px;color:var(--mut);margin-top:2px}
.checks{display:grid;grid-template-columns:1fr 1fr;gap:6px;margin-bottom:10px}
.chk{display:flex;gap:7px;align-items:center;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:6px 8px;font-size:10.5px;line-height:1.35}
.chk .ci{width:16px;height:16px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:10px;font-weight:700;flex-shrink:0}
.chk.ok .ci{background:#12301a;color:var(--ok)}.chk.warn .ci{background:#33260a;color:var(--med)}.chk.fail .ci{background:#3a0f12;color:var(--high)}.chk.skip .ci{background:#1a2230;color:#667}
.chk.skip{color:#667}
.lookup{font-size:10px;color:#667;margin-bottom:12px;line-height:1.5}
.summary{display:flex;gap:8px;margin-bottom:16px}
.stat{flex:1;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:10px 4px;text-align:center;cursor:pointer;color:inherit}
.stat.on{border-color:#fff8}
.stat .num{font-size:24px;font-weight:700;line-height:1}
.stat.critical .num{color:var(--crit)}.stat.high .num{color:var(--high)}.stat.medium .num{color:var(--med)}.stat.info .num{color:var(--info)}
.stat .lbl{font-size:9px;color:var(--mut);margin-top:4px;letter-spacing:.8px;text-transform:uppercase}
.sev{display:inline-block;font-size:9px;font-weight:700;padding:2px 8px;border-radius:20px;border:1px solid;white-space:nowrap}
.sev.critical{background:#2a0035;color:var(--crit);border-color:#ff2d9555}.sev.high{background:#2a0808;color:var(--high);border-color:#ff555555}
.sev.medium{background:#2a2000;color:var(--med);border-color:#ffb02055}.sev.info{background:#0d1a30;color:var(--info);border-color:#5a8dee55}
.sec-t{font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:1px;color:#9ab;margin:6px 0 10px}
.grp{margin:14px 0 8px;font-size:11px;color:#9ab}
.card{background:var(--card);border:1px solid var(--line);border-inline-start:4px solid #333;border-radius:12px;margin-bottom:10px;overflow:hidden}
.card.critical{border-inline-start-color:var(--crit);background:#110016}.card.high{border-inline-start-color:var(--high)}
.card.medium{border-inline-start-color:var(--med)}.card.info{border-inline-start-color:var(--info)}
.card summary{list-style:none;cursor:pointer;padding:10px 12px}.card summary::-webkit-details-marker{display:none}
.c-title{font-size:12.5px;font-weight:700;color:#fff;word-break:break-word;margin-bottom:6px;direction:auto}
.c-badges{display:flex;flex-wrap:wrap;gap:5px}
.wb{font-size:9px;padding:2px 7px;border-radius:20px;border:1px solid #1d3b4d;color:#7fd}
.wb.in{background:#2a0808;color:#ff8a80;border-color:#ff555566}.wb.spans{background:#2a2000;color:var(--med);border-color:#ffb02055}.wb.out{color:#789}
.src{font-size:9px;padding:2px 7px;border-radius:20px;background:#101a28;color:#789}
.c-body{padding:2px 12px 12px}
.why{margin:4px 0 8px;padding-inline-start:18px;font-size:11.5px;line-height:1.65;color:#cbd}
.ev{display:flex;flex-wrap:wrap;gap:5px;align-items:center;padding:4px 0;border-top:1px solid var(--line);font-size:11px}
.bundle{background:#0d1520;border:1px solid var(--line);border-radius:5px;padding:1px 6px;font-size:9.5px;color:#889;word-break:break-all;direction:ltr}
.dom{color:#cfe;word-break:break-all;direction:ltr}.meta{color:var(--mut);font-size:10px}
.rule{font-size:9px;padding:1px 6px;border-radius:10px;background:#2a1000;color:#ff9a4d}
.more{font-size:10px;color:var(--mut);padding:4px 0}
.netblock{margin-top:8px;padding-top:6px;border-top:1px dashed var(--line)}
.kv{display:flex;gap:8px;padding:4px 0;border-top:1px solid var(--line);align-items:flex-start}
.kv .k{color:var(--mut);min-width:78px;max-width:100px;font-size:10px;flex-shrink:0;line-height:1.5}
.kv .v{flex:1;color:#bbc;word-break:break-all;font-size:11px;line-height:1.5}
.v.warnv{color:var(--med)}.v.rdns{color:#ce93d8;font-style:italic}.v.bad{color:var(--high);font-weight:700}.v.good{color:var(--ok)}
.panel{background:var(--card);border:1px solid var(--line);border-radius:12px;margin:14px 0;padding:12px}
details.panel{padding:0}details.panel>summary{padding:12px;cursor:pointer;list-style:none}details.panel>summary::-webkit-details-marker{display:none}
details.panel .p-b{padding:0 12px 12px}
.p-t{font-size:12px;font-weight:700;color:#cde;margin-bottom:6px}
details.panel>summary.p-t{margin-bottom:0}
.p-s{font-size:11px;font-weight:700;color:#9ab;margin:10px 0 4px}
.p-n{font-size:10.5px;color:var(--mut);line-height:1.6;margin:6px 0}
.ffrow{display:flex;gap:8px;align-items:center;flex-wrap:wrap;padding:5px 0;border-top:1px solid var(--line)}
.ffrow .k{font-size:9.5px;color:var(--mut);min-width:84px}.ffrow .v{font-weight:700;color:#9f6;font-size:12.5px}
.ffrow .lg{font-size:9.5px;padding:2px 8px;border-radius:10px;background:#12202e;color:#7cf}
.timeline{direction:ltr}
.tl-row{display:flex;align-items:center;gap:8px;margin:5px 0}
.tl-label{width:84px;font-size:9.5px;color:#9ab;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;flex-shrink:0}
.tl-label.k-ff{color:#9f6}.tl-label.k-vpn,.tl-label.k-mitm{color:var(--med)}.tl-label.k-jb,.tl-label.k-sideload,.tl-label.k-tools,.tl-label.k-cleaner{color:var(--high)}
.tl-label.k-remote{color:#c9f}.tl-label.k-store{color:#7cf}
.tl-track{position:relative;flex:1;height:16px;background:#0a1018;border-radius:4px;overflow:hidden}
.tl-win{position:absolute;top:0;bottom:0;background:#00e5ff22;border-inline:1px solid #00e5ff88}
.tl-span{position:absolute;top:5px;height:6px;background:#4c8a2a66;border-radius:3px}
.tl-tick{position:absolute;top:2px;width:2px;height:12px;background:#9f6;border-radius:1px}
.tl-tick.k-vpn,.tl-tick.k-mitm{background:var(--med)}.tl-tick.k-jb,.tl-tick.k-sideload,.tl-tick.k-tools,.tl-tick.k-cleaner{background:var(--high)}
.tl-tick.k-remote{background:#c9f}.tl-tick.k-store{background:#7cf}
.tl-axis{display:flex;justify-content:space-between;font-size:9px;color:var(--mut);margin-top:6px;padding-inline-start:92px}
.man{display:flex;gap:10px;align-items:flex-start;padding:9px 0;border-top:1px solid var(--line)}
.man input{margin-top:3px;width:16px;height:16px;accent-color:var(--cy);flex-shrink:0}
.m-t{font-size:12px;font-weight:700;color:#cde}.man.rel .m-t{color:var(--med)}
.m-d{font-size:11px;color:#99a;line-height:1.6;margin-top:3px}
.ok{background:#0a1a10;border:1px solid #1a3020;color:var(--ok);padding:18px;border-radius:12px;text-align:center;font-size:13px}
.footer{font-size:10px;color:#556;text-align:center;margin-top:22px;padding-top:12px;border-top:1px solid var(--line)}
</style></head>
<body><div id="app"></div></body></html>`

// ───────────────────────── Orchestration (testable) ─────────────────────────
function pad2(n) { return (n < 10 ? "0" : "") + n }
function fmtDT(ms) {
  if (ms === null || ms === undefined || isNaN(ms)) return "?"
  const d = new Date(ms)
  return pad2(d.getDate()) + "/" + pad2(d.getMonth() + 1) + "/" + d.getFullYear() + " " + pad2(d.getHours()) + ":" + pad2(d.getMinutes())
}

// files: [{name, content}] → { ok:false, key, kinds } | { ok:true, input, filename, exportTime, kinds }
function prepareInput(files) {
  const kinds = files.map(f => ({ name: f.name, kind: classifyFile(f.content, f.name) }))
  let entries = null, filename = "", usage = null
  const extras = []
  files.forEach((f, i) => {
    const kind = kinds[i].kind
    if (kind === "ndjson") {
      const e = parseNdjson(f.content)
      if (!entries || e.length > entries.length) { entries = e; filename = f.name }
    } else if (kind === "usage") {
      const u = parseUsageLog(f.content)
      if (!usage || u.entries.length > usage.entries.length) usage = u
    } else if (kind === "jetsam" || kind === "ips") {
      const g = parseIpsGeneric(f.content)
      extras.push({ kind, name: f.name, header: g.header || {}, body: (g.body && !Array.isArray(g.body)) ? g.body : (g.header && kind === "jetsam" ? g.header : {}) })
    }
  })
  if (!entries) return { ok: false, key: null, kinds }
  const v = validateReport(entries)
  if (!v.ok) return { ok: false, key: v.key, kinds }
  return { ok: true, input: { entries, usage, extras }, filename, exportTime: exportTimeFromName(filename), kinds }
}

async function analyzeFiles(files, opts, hooks) {
  const p = prepareInput(files)
  if (!p.ok) return p
  const input = p.input
  if (opts && opts.live) input.live = opts.live
  const D = await runAnalysis(input, { filename: p.filename, exportTime: p.exportTime, win: opts && opts.win, now: opts && opts.now }, hooks || {})
  if (input.live && D.live && D.live.os && D.meta.ios && String(D.live.os).split(".")[0] !== String(D.meta.ios).split(".")[0]) {
    D.findings.push(mkOsMismatch(D))
  }
  return { ok: true, D, kinds: p.kinds }
}
function mkOsMismatch(D) {
  const f = mkF("live:os", "medium", "integrity", "f_osMismatch", [D.meta.ios, D.live.os])
  addWhy(f, "w_osMismatch"); f.src = ["live"]
  D.counts.medium++
  return f
}

function buildSummary(D) {
  const L = []
  L.push("🛡 " + tr("sumTitle") + " v" + D.v)
  L.push(tr("sumVerdict") + ": " + tr({ clean: "vClean", review: "vReview", suspect: "vSuspect", cheat: "vCheat" }[D.verdict]))
  L.push(tr("sumFiles") + ": " + (D.filename || "-"))
  L.push(D.win ? tr("sumWin") + ": " + fmtDT(D.win.start) + " → " + fmtDT(D.win.end) : tr("sumNoWin"))
  L.push(tr("sumCounts", D.counts.critical, D.counts.high, D.counts.medium, D.counts.info))
  const fmtA = a => (a || []).map(x => (x && typeof x === "object") ? (x.t !== undefined ? fmtDT(x.t) : x.m !== undefined ? x.m + " min" : String(x)) : (typeof x === "string" && /^(kind_|cat_|ctx_)/.test(x) ? tr(x) : x))
  const top = D.findings.filter(f => SEV_RANK[f.sev] >= 2).slice(0, 8)
  L.push("")
  L.push(tr("sumFind") + ":")
  if (!top.length) L.push("• " + tr("sumNone"))
  top.forEach(f => L.push("• [" + tr("s_" + f.sev) + "] " + tr(f.k, ...fmtA(f.a))))
  if (D.ff && D.ff.last) L.push("\n" + tr("sumFF") + ": " + fmtDT(D.ff.last))
  if (D.appStore && D.appStore.last) L.push(tr("sumStore") + ": " + fmtDT(D.appStore.last))
  L.push("\n" + tr("sumNote"))
  return L.join("\n")
}

// ───────────────────────── Native UI flow (Scriptable) ─────────────────────────
// Dialogs use ONLY normal actions (never addCancelAction) and pause briefly after each one:
// newer Scriptable builds drop an alert that is presented right after a cancel-action alert closes.
async function choose(title, msg, labels) {
  const a = new Alert()
  a.title = title
  a.message = msg
  labels.forEach(l => a.addAction(l))
  const i = await a.presentAlert()
  await wait(350)
  return i
}
async function say(title, msg, buttons) { return await choose(title, msg, buttons || [tr("ok")]) }
function speak(k) { try { Speech.speak(tr(k), { language: LANG === "ar" ? "ar-SA" : "en-US", rate: 0.5 }) } catch (e) {} }

async function pickFiles() {
  const files = []
  const fm = FileManager.local()
  while (true) {
    let paths = []
    try { paths = await DocumentPicker.open(["public.item"]) } catch (e) { paths = [] }
    for (const p of paths || []) {
      try { files.push({ name: p.split("/").pop(), content: fm.readString(p) }) } catch (e) { await say(tr("error"), tr("readErr")) }
    }
    const rows = files.map(f => "• " + f.name + " — " + tr("ft_" + classifyFile(f.content, f.name)))
    const hasNd = files.some(f => classifyFile(f.content, f.name) === "ndjson")
    const labels = (hasNd ? [tr("startNow")] : []).concat([tr("addMore"), tr("cancel")])
    const i = await choose(tr("filesT"), rows.join("\n") + (hasNd ? "" : "\n\n" + tr("ft_ndjson") + " " + tr("filesMissing")), labels)
    if (i === labels.length - 1) return null
    if (hasNd && i === 0) return files
  }
}

async function askWindow(files) {
  let lo = NaN, hi = NaN
  try {
    const nd = files.find(f => classifyFile(f.content, f.name) === "ndjson")
    const ts = parseNdjson(nd.content).map(e => tsOf(e.timeStamp)).filter(t => !isNaN(t))
    if (ts.length) { lo = minOf(ts); hi = maxOf(ts) }
  } catch (e) {}
  if ((await choose(tr("winAskT"), tr("winAskM", fmtDT(lo), fmtDT(hi)), [tr("winEnter"), tr("skip")])) !== 0) return null
  const dp1 = new DatePicker()
  dp1.initialDate = new Date(isNaN(hi) ? Date.now() : hi - 30 * 60000)
  let s
  try { s = await dp1.pickDateAndTime() } catch (e) { return null }
  const dp2 = new DatePicker()
  dp2.initialDate = new Date(s.getTime() + 20 * 60000)
  let e2
  try { e2 = await dp2.pickDateAndTime() } catch (e) { return null }
  if (e2.getTime() <= s.getTime()) { await say(tr("winBadT"), tr("winBadM")); return await askWindow(files) }
  return { start: s.getTime(), end: e2.getTime() }
}

async function askLive() {
  const i = await choose(tr("liveAskT"), tr("liveAskM"), [tr("liveRun"), tr("liveSkip")])
  if (i !== 0) return null
  try { return await runLiveChecks() } catch (e) { return null }
}

async function showReport(D) {
  const wv = new WebView()
  await wv.loadHTML(PAGE_HTML)
  const js = "(" + clientMain.toString() + ")(" + JSON.stringify(D) + "," + JSON.stringify(STR) + ")"
  await wv.evaluateJavaScript(js, false)
  const summary = buildSummary(D)
  // present() resolves when the user closes the page; offer export right after
  await wv.present(true)
  while (true) {
    const i = await choose(tr("expT"), "", [tr("expCopy"), tr("expShare"), tr("expClose")])
    if (i === 2) break
    if (i === 0) { try { Pasteboard.copyString(summary) } catch (e) {} }
    if (i === 1) {
      try {
        const html = await wv.getHTML()
        await DocumentPicker.exportString(html, "CruelsSS-" + Date.now() + ".html")
      } catch (e) {}
    }
  }
}

async function main() {
  await say(tr("s1t"), tr("s1m"), [tr("next")])
  await say(tr("s2t"), tr("s2m"), [tr("next")])
  await say(tr("s3t"), tr("s3m"), [tr("pickFiles")])
  const files = await pickFiles()
  if (!files) return
  const prep = prepareInput(files)
  if (!prep.ok) {
    if (prep.key) await say(tr("invT"), tr(prep.key) + tr("invHint"))
    else await say(tr("noNdjsonT"), tr("noNdjsonM"))
    return
  }
  let win = null, live = null
  try { win = await askWindow(files) } catch (e) { win = null }
  try { live = await askLive() } catch (e) { live = null }
  speak("speak_start")
  const res = await analyzeFiles(files, { win, live }, { onHalf: () => speak("speak_half"), onProbe: () => speak("speak_probe") })
  if (!res.ok) { await say(tr("invT"), res.key ? tr(res.key) : tr("noNdjsonM")); return }
  speak("speak_done")
  await showReport(res.D)
}

if (typeof __KELLER_TEST__ !== "undefined") {
  module.exports = { analyzeFiles, prepareInput, buildSummary, STR, tr, clientMain, PAGE_HTML, fmtDT, runLocal, buildContext, classifyBundle, domainRisk, setLang: l => { LANG = l } }
} else {
  main().catch(async e => { try { await say(tr("error"), String(e && e.message ? e.message : e)) } catch (_) {} })
}

//! LightGBM categorical feature encoding tables for the smart proxy group.
//!
//! Clean-room boundary: the static tables below are *data* — the training
//! vocabulary that forms part of the published model's input contract
//! (keyword -> category code, country code -> category code, port sets and
//! ranges, IP network categories). They were carried over as data tables from
//! the reference implementation's table definitions
//! (`component/smart/lightgbm/lightgbm.go` for the 32-slot schema and
//! `component/smart/lightgbm/features_v1.go` for the legacy 30-slot schema),
//! because a model trained against that vocabulary only produces meaningful
//! predictions when the same strings map to the same codes. No reference
//! logic code was translated: the encoding functions in this file are written
//! from the behaviour spec in `design/03-smart-spec.md` sections B-2.2/B-2.3
//! (code values and match priorities). Table order is match priority and
//! must not be re-sorted.
//!
//! Two schemas exist because the model file declares either 30 (V1, legacy)
//! or 32 (V2, current) features; slots 19/20/21/22/25 (ASN, country, address,
//! port, connection type) use different category codes in each generation, so
//! both vocabularies are kept whole.
//!
//! Points where the spec does not pin down a detail are marked `SPEC-GAP`
//! below and use the most conservative reading of the spec text; they are
//! candidates for golden-vector verification against the reference.

use std::net::IpAddr;

/// Which LightGBM feature schema a loaded model declares.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum FeatureSchema {
    /// Legacy 30-slot model; legacy category codes.
    V1,
    /// Current 32-slot model.
    V2,
}

/// One IP network category row: network address (host-order integer; IPv4
/// addresses occupy the low 32 bits), prefix length and category code.
struct IpNet {
    is_v6: bool,
    network: u128,
    prefix_len: u8,
    category: i32,
}

// ---- V2 (32-slot schema) tables ----

const V2_ASN_KEYWORDS: &[(&str, i32)] = &[
    ("google", 100),
    ("amazon", 101),
    ("microsoft", 102),
    ("facebook", 103),
    ("apple", 104),
    ("cloudflare", 105),
    ("akamai", 106),
    ("fastly", 107),
    ("netflix", 108),
    ("alibaba", 109),
    ("tencent", 110),
    ("baidu", 111),
    ("huawei", 112),
    ("bytedance", 113),
    ("tiktok", 113),
    ("xiaomi", 114),
    ("salesforce", 115),
    ("adobe", 116),
    ("nvidia", 117),
    ("chinatelecom", 120),
    ("china telecom", 120),
    ("chinanet", 120),
    ("chinaunicom", 121),
    ("china unicom", 121),
    ("chinamobile", 122),
    ("china mobile", 122),
    ("cmnet", 122),
    ("chinaedu", 123),
    ("china education", 123),
    ("cernet", 123),
    ("cstnet", 124),
    ("verizon", 140),
    ("comcast", 141),
    ("at&t", 142),
    ("sprint", 143),
    ("t-mobile", 144),
    ("tmobile", 144),
    ("level3", 145),
    ("level 3", 145),
    ("lumen", 145),
    ("centurylink", 145),
    ("ntt", 146),
    ("kddi", 147),
    ("softbank", 148),
    ("telstra", 149),
    ("singtel", 150),
    ("starhub", 151),
    ("m1", 152),
    ("pccw", 153),
    ("hkbn", 154),
    ("smartone", 155),
    ("hgc", 156),
    ("cht", 157),
    ("chunghwa", 157),
    ("hinet", 157),
    ("fetnet", 158),
    ("far eastone", 158),
    ("twm", 159),
    ("taiwan mobile", 159),
    ("hkt", 160),
    ("deutsche telekom", 161),
    ("vodafone", 162),
    ("telefonica", 163),
    ("optus", 164),
    ("bell canada", 165),
    ("rogers communications", 166),
    ("telus", 167),
    ("rakuten", 168),
    ("korea telecom", 169),
    ("viettel", 170),
    ("pldt", 171),
    ("sk broadband", 172),
    ("charter communications", 173),
    ("cdn77", 180),
    ("limelight", 181),
    ("edgecast", 182),
    ("edgio", 182),
    ("stackpath", 183),
    ("imperva", 184),
    ("oracle", 185),
    ("ibm", 186),
    ("digitalocean", 187),
    ("linode", 188),
    ("ovh", 189),
    ("hetzner", 190),
    ("vultr", 191),
    ("cogent", 192),
    ("leaseweb", 193),
    ("upyun", 194),
    ("qingcloud", 195),
    ("ucloud", 196),
    ("contabo", 197),
    ("rackspace", 198),
    ("bunnyway", 199),
    ("bunnycdn", 199),
    ("netactuate", 200),
    ("wangsu", 201),
    ("kingsoft", 202),
    ("scaleway", 203),
    ("ionos", 204),
    ("twitter", 220),
    ("twitch", 221),
    ("discord", 222),
    ("spotify", 223),
    ("github", 224),
    ("steam", 225),
    ("blizzard", 226),
    ("riotgames", 227),
    ("riot games", 227),
    ("epicgames", 228),
    ("electronic arts", 229),
    ("valve", 230),
    ("mozilla", 231),
    ("reddit", 232),
    ("openai", 233),
    ("bilibili", 234),
    ("cern", 240),
    ("stanford", 241),
    ("tsinghua", 242),
    ("pku", 243),
    ("visa", 250),
    ("mastercard", 251),
    ("paypal", 252),
    ("stripe", 253),
    ("alipay", 254),
    ("wechatpay", 255),
    ("unionpay", 256),
    ("hkix", 260),
    ("linx", 261),
    ("jpix", 262),
    ("equinix", 263),
    ("sgix", 264),
    ("de-cix", 265),
    ("ams-ix", 266),
];

const V2_COUNTRY_CODES: &[(&str, i32)] = &[
    ("CN", 100),
    ("HK", 101),
    ("TW", 102),
    ("JP", 103),
    ("KR", 104),
    ("SG", 105),
    ("US", 106),
    ("CA", 107),
    ("GB", 108),
    ("DE", 109),
    ("FR", 110),
    ("RU", 111),
    ("AU", 112),
    ("IN", 113),
    ("BR", 114),
    ("IT", 115),
    ("ES", 116),
    ("NL", 117),
    ("SE", 118),
    ("CH", 119),
    ("PL", 120),
    ("TR", 121),
    ("MX", 122),
    ("ZA", 123),
    ("AR", 124),
    ("ID", 125),
    ("TH", 126),
    ("VN", 127),
    ("PH", 128),
    ("MY", 129),
    ("MO", 130),
    ("AE", 131),
    ("AT", 132),
    ("BD", 133),
    ("BE", 134),
    ("CL", 135),
    ("CO", 136),
    ("CZ", 137),
    ("DK", 138),
    ("EG", 139),
    ("FI", 140),
    ("GR", 141),
    ("IE", 142),
    ("IL", 143),
    ("IS", 144),
    ("KE", 145),
    ("KH", 146),
    ("KZ", 147),
    ("LK", 148),
    ("LU", 149),
    ("MA", 150),
    ("MM", 151),
    ("NG", 152),
    ("NO", 153),
    ("NZ", 154),
    ("PE", 155),
    ("PK", 156),
    ("PT", 157),
    ("RO", 158),
    ("SA", 159),
    ("UA", 160),
];

const V2_WELL_KNOWN_PORTS: &[(u16, i32)] = &[
    (22, 100),
    (25, 101),
    (53, 102),
    (80, 103),
    (110, 104),
    (123, 120),
    (143, 105),
    (389, 130),
    (443, 106),
    (445, 122),
    (465, 107),
    (587, 121),
    (636, 131),
    (784, 102),
    (853, 102),
    (993, 108),
    (995, 109),
    (1194, 110),
    (1433, 124),
    (1521, 125),
    (1812, 111),
    (2049, 126),
    (3306, 112),
    (3389, 123),
    (5053, 102),
    (5353, 102),
    (5355, 102),
    (5432, 113),
    (5672, 128),
    (5900, 127),
    (6379, 114),
    (6660, 116),
    (6665, 116),
    (6666, 116),
    (6667, 116),
    (6668, 116),
    (6669, 116),
    (8000, 117),
    (8008, 117),
    (8080, 117),
    (8443, 118),
    (8853, 102),
    (8883, 119),
    (9200, 129),
    (9953, 102),
    (11211, 132),
    (27017, 115),
];

const V2_PORT_RANGES: &[(u16, u16, i32)] = &[(0, 1023, 8), (1024, 49151, 9), (49152, 65535, 10)];

const V2_API_PORTS: &[u16] = &[
    8080, 8443, 9000, 9001, 9002, 3000, 3001, 5000, 5001, 8000, 8001, 8888, 4000, 4001, 6000, 6001,
    7000, 7001,
];

const V2_DNS_PORTS: &[u16] = &[53, 853, 784, 5053, 5353, 5355, 8853, 9953];

const V2_GAME_PORTS: &[u16] = &[
    25565, 27015, 27016, 27017, 27018, 27019, 27020, 27031, 27036, 3074, 3478, 3479, 3659, 6250,
    7000, 7001, 7002, 7003, 7004, 8393, 8394, 9000, 9001, 9330, 9331, 9339, 14000, 14001, 14002,
    14003, 14004, 14008, 16000, 18000, 18060, 18120, 18180, 18240, 18300, 19000, 19132, 20000,
    20001, 20002, 22100, 22101, 22102, 30000, 30001, 30002, 30003, 30004, 35000, 35001, 35002,
    40000, 40001, 40002, 50000, 50001, 50002, 50505, 65010, 65050, 3724, 6112, 6881,
];

const V2_COMM_PORTS: &[u16] = &[
    5060, 5061, 1720, 1080, 1443, 3478, 3479, 5349, 5350, 5222, 5269, 5938, 6881, 6882, 6883, 6884,
    6885, 6886, 6887, 6888, 6889, 8801, 8802, 8443, 10000, 10001, 19302, 19303, 50000, 50001,
    50002, 50003, 50004, 50005, 55000, 55001, 1863, 5228, 34784,
];

// category: 1 = game, 2 = communication, 3 = mixed (source table values)

const V2_GAME_COMM_RANGES: &[(u16, u16, i32)] = &[
    (3000, 3999, 3),
    (5000, 5999, 2),
    (6000, 7000, 3),
    (8000, 9000, 3),
    (10000, 20000, 3),
    (27000, 28000, 1),
    (30000, 32000, 1),
    (49000, 50000, 2),
    (50000, 55000, 3),
    (55000, 60000, 2),
];

const V2_STREAMING_KEYWORDS: &[&str] = &[
    "youtube",
    "netflix",
    "hulu",
    "spotify",
    "tiktok",
    "douyin",
    "youku",
    "iqiyi",
    "bilibili",
    "twitch",
    "hbo",
    "disney",
    "vimeo",
    "vod",
    "stream",
    "video",
    "media",
    "movie",
    "tv",
    "music",
    "audio",
    "cdm",
    "cdn",
    "content",
    "live",
    "livestream",
    "replay",
    "shorts",
    "kuaishou",
    "huya",
    "douyu",
    "googlevideo",
    "ytimg",
    "primevideo",
    "hotstar",
    "wetv",
    "kugou",
    "acfun",
];

const V2_GAME_KEYWORDS: &[&str] = &[
    "game",
    "play.google",
    "steam",
    "xbox",
    "playstation",
    "nintendo",
    "ea.com",
    "riotcdn",
    "blizzard",
    "ubisoft",
    "epic",
    "cod.",
    "callofduty",
    "minecraft",
    "roblox",
    "pubg",
    "fortnite",
    "valorant",
    "riotgames",
    "leagueoflegends",
    "warzone",
    "apex",
    "apexlegends",
    "overwatch",
    "dota",
    "csgo",
    "counterstrike",
    "hearthstone",
    "battlenet",
    "battle.net",
    "genshin",
    "mihoyo",
    "hoyoverse",
    "lol",
    "arenaofvalor",
    "honorofkings",
];

const V2_COMM_KEYWORDS: &[&str] = &[
    "meet",
    "zoom",
    "teams",
    "voip",
    "sip",
    "call",
    "chat",
    "conference",
    "webex",
    "discord",
    "slack",
    "telegram",
    "signal",
    "whatsapp",
    "skype",
    "wechat",
    "voicechat",
    "videocall",
    "rtc",
    "webrtc",
    "jitsi",
    "mumble",
    "ventrilo",
    "teamspeak",
    "discord.gg",
    "meeting",
    "huddle",
    "gather",
    "qq",
    "msn",
    "icq",
    "line.me",
    "linecorp",
    "line-apps",
    "line-scdn",
    "kakao",
    "viber",
    "imo.im",
    "element.io",
];

const V2_API_KEYWORDS: &[&str] = &[
    "api.cloudflare.com",
    "api.amazonaws.com",
    "api.azure.com",
    "googleapis.com",
    "api.fastly.com",
    "api.maxcdn.com",
    "api.keycdn.com",
    "api.bunnycdn.com",
    "api.digitalocean.com",
    "api.vultr.com",
    "api.linode.com",
    "api.hetzner.com",
    "amazonaws.com",
    "api.vercel.com",
    "api.netlify.com",
    "api.heroku.com",
    "api.railway.app",
    "api.render.com",
    "api.fly.io",
    "registry.npmjs.org",
    "pypi.org",
    "hub.docker.com",
    "registry.docker.io",
    "rubygems.org",
    "crates.io",
    "api.datadog.com",
    "api.newrelic.com",
    "api.segment.com",
    "api.mixpanel.com",
    "api.amplitude.com",
    "api.hotjar.com",
    "api.sentry.io",
    "api.rollbar.com",
    "api.auth0.com",
    "api.okta.com",
    "api.twilio.com",
    "api.sendgrid.com",
    "api.mailgun.com",
    "api.stripe.com",
    "ecs.aliyuncs.com",
    "api.qcloud.com",
    "api.ucloud.cn",
    "api.huaweicloud.com",
    "api.baidubce.com",
    "api.volcengine.com",
    "gateway.",
    "api-gateway.",
    "apigateway.",
    "/api/",
    "/v1/",
    "/v2/",
    "/v3/",
    "/v4/",
    "/rest/",
    "/graphql/",
    "rest.",
    "graphql.",
    "webhook.",
    "rpc.",
];

const V2_DNS_KEYWORDS: &[&str] = &[
    "8.8.8.8",
    "8.8.4.4",
    "1.1.1.1",
    "1.0.0.1",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "dns.cloudflare.com",
    "one.one.one.one",
    "family.cloudflare-dns.com",
    "security.cloudflare-dns.com",
    "dns.quad9.net",
    "dns9.quad9.net",
    "dns10.quad9.net",
    "dns11.quad9.net",
    "doh.opendns.com",
    "doh.familyshield.opendns.com",
    "doh.sandbox.opendns.com",
    "mozilla.cloudflare-dns.com",
    "firefox.dns.nextdns.io",
    "nextdns.io",
    "dns.adguard.com",
    "dns-family.adguard.com",
    "dns-unfiltered.adguard.com",
    "doh.cleanbrowsing.org",
    "family-filter-dns.cleanbrowsing.org",
    "dot.cloudflare-dns.com",
    "dot.alidns.com",
    "dot.dns.sb",
    "dot.360.cn",
    "doh.pub",
    "dns.pub",
    "doh.360.cn",
    "dns.alidns.com",
    "doh.alidns.com",
    "doh.dns.sb",
    "rubyfish.cn",
    "dns.rubyfish.cn",
    "pdns.fkgfw.cf",
    "commons.host",
    "odvr.nic.cz",
    "doh.libredns.gr",
    "dns.digitale-gesellschaft.ch",
    "dns.switch.ch",
    "jp.tiar.app",
    "jp.tiarap.org",
    "kaitain.restena.lu",
    "dns.twnic.tw",
    "dns.hinet.net",
    "dns",
    "doh",
    "doq",
    "dot",
    "resolver",
    "nameserver",
    "recursive",
    "authoritative",
    "secure-dns",
    "private-dns",
];

const V2_IP_NETWORKS: &[IpNet] = &[
    IpNet {
        is_v6: false,
        network: 167772160,
        prefix_len: 8,
        category: 10,
    }, // 10.0.0.0/8
    IpNet {
        is_v6: false,
        network: 2886729728,
        prefix_len: 12,
        category: 10,
    }, // 172.16.0.0/12
    IpNet {
        is_v6: false,
        network: 3232235520,
        prefix_len: 16,
        category: 10,
    }, // 192.168.0.0/16
    IpNet {
        is_v6: false,
        network: 2130706432,
        prefix_len: 8,
        category: 11,
    }, // 127.0.0.0/8
    IpNet {
        is_v6: false,
        network: 2851995648,
        prefix_len: 16,
        category: 12,
    }, // 169.254.0.0/16
    IpNet {
        is_v6: false,
        network: 1681915904,
        prefix_len: 10,
        category: 13,
    }, // 100.64.0.0/10
    IpNet {
        is_v6: false,
        network: 3221225984,
        prefix_len: 24,
        category: 13,
    }, // 192.0.2.0/24
    IpNet {
        is_v6: false,
        network: 3325256704,
        prefix_len: 24,
        category: 13,
    }, // 198.51.100.0/24
    IpNet {
        is_v6: false,
        network: 3405803776,
        prefix_len: 24,
        category: 13,
    }, // 203.0.113.0/24
    IpNet {
        is_v6: false,
        network: 4026531840,
        prefix_len: 4,
        category: 13,
    }, // 240.0.0.0/4
    IpNet {
        is_v6: true,
        network: 1,
        prefix_len: 128,
        category: 11,
    }, // ::1/128
    IpNet {
        is_v6: true,
        network: 338288524927261089654018896841347694592,
        prefix_len: 10,
        category: 12,
    }, // fe80::/10
    IpNet {
        is_v6: true,
        network: 334965454937798799971759379190646833152,
        prefix_len: 7,
        category: 10,
    }, // fc00::/7
    IpNet {
        is_v6: true,
        network: 42540766411282592856903984951653826560,
        prefix_len: 32,
        category: 13,
    }, // 2001:db8::/32
    IpNet {
        is_v6: true,
        network: 338953138925153547590470800371487866880,
        prefix_len: 8,
        category: 13,
    }, // ff00::/8
];

// ---- V1 (30-slot legacy schema) tables ----

// The legacy ASN table is a Go map in the reference (no defined match

// order); entries are kept here in source listing order, which fixes a

// deterministic priority where several keywords match.

const V1_ASN_KEYWORDS: &[(&str, i32)] = &[
    ("google", 1),
    ("amazon", 2),
    ("microsoft", 3),
    ("facebook", 4),
    ("apple", 5),
    ("cloudflare", 6),
    ("akamai", 7),
    ("fastly", 8),
    ("netflix", 9),
    ("alibaba", 10),
    ("tencent", 11),
    ("baidu", 12),
    ("chinatelecom", 13),
    ("chinaunicom", 14),
    ("chinamobile", 15),
    ("chinaedu", 16),
    ("cstnet", 17),
    ("cdn77", 20),
    ("limelight", 21),
    ("edgecast", 22),
    ("stackpath", 23),
    ("imperva", 24),
    ("oracle", 25),
    ("ibm", 26),
    ("digitalocean", 27),
    ("linode", 28),
    ("ovh", 29),
    ("hetzner", 30),
    ("vultr", 31),
    ("cogent", 32),
    ("leaseweb", 33),
    ("upyun", 34),
    ("qingcloud", 35),
    ("ucloud", 36),
    ("verizon", 40),
    ("comcast", 41),
    ("att", 42),
    ("sprint", 43),
    ("tmobile", 44),
    ("level3", 45),
    ("ntt", 46),
    ("kddi", 47),
    ("softbank", 48),
    ("telstra", 49),
    ("singtel", 50),
    ("starhub", 51),
    ("m1", 52),
    ("pccw", 53),
    ("hkbn", 54),
    ("smartone", 55),
    ("hgc", 56),
    ("cht", 57),
    ("fetnet", 58),
    ("twm", 59),
    ("twitter", 70),
    ("twitch", 71),
    ("discord", 72),
    ("spotify", 73),
    ("github", 74),
    ("steam", 75),
    ("blizzard", 76),
    ("riotgames", 77),
    ("epicgames", 78),
    ("ea", 79),
    ("bytedance", 80),
    ("bilibili", 81),
    ("netactuate", 82),
    ("hkix", 90),
    ("linx", 91),
    ("jpix", 92),
    ("equinix", 93),
    ("sgix", 94),
    ("de-cix", 95),
    ("ams-ix", 96),
    ("cern", 100),
    ("mit", 101),
    ("stanford", 102),
    ("tsinghua", 103),
    ("pku", 104),
    ("visa", 110),
    ("mastercard", 111),
    ("paypal", 112),
    ("stripe", 113),
    ("alipay", 114),
    ("wechatpay", 115),
];

const V1_COUNTRY_CODES: &[(&str, i32)] = &[
    ("CN", 1),
    ("HK", 2),
    ("TW", 3),
    ("JP", 4),
    ("KR", 5),
    ("SG", 6),
    ("US", 7),
    ("CA", 8),
    ("GB", 9),
    ("DE", 10),
    ("FR", 11),
    ("RU", 12),
    ("AU", 13),
    ("IN", 14),
    ("BR", 15),
    ("IT", 16),
    ("ES", 17),
    ("NL", 18),
    ("SE", 19),
    ("CH", 20),
    ("PL", 21),
    ("TR", 22),
    ("MX", 23),
    ("ZA", 24),
    ("AR", 25),
    ("ID", 26),
    ("TH", 27),
    ("VN", 28),
    ("PH", 29),
    ("MY", 30),
    ("MO", 31),
];

const V1_WELL_KNOWN_PORTS: &[(u16, i32)] = &[
    (22, 1),
    (25, 2),
    (53, 3),
    (80, 4),
    (110, 5),
    (143, 6),
    (443, 7),
    (465, 8),
    (784, 3),
    (853, 3),
    (993, 9),
    (995, 10),
    (1194, 11),
    (1812, 12),
    (3306, 13),
    (5053, 3),
    (5353, 3),
    (5355, 3),
    (5432, 14),
    (6379, 15),
    (8853, 3),
    (9953, 3),
    (27017, 16),
    (6660, 17),
    (6665, 17),
    (6666, 17),
    (6667, 17),
    (6668, 17),
    (6669, 17),
    (8000, 18),
    (8008, 18),
    (8080, 18),
    (8443, 19),
    (8883, 20),
];

const V1_PORT_RANGES: &[(u16, u16, i32)] = &[(0, 1023, 20), (1024, 49151, 21), (49152, 65535, 22)];

const V1_API_PORTS: &[u16] = &[
    8080, 8443, 9000, 9001, 9002, 3000, 3001, 5000, 5001, 8000, 8001, 8888, 4000, 4001, 6000, 6001,
    7000, 7001,
];

const V1_DNS_PORTS: &[u16] = &[53, 853, 784, 5053, 5353, 5355, 8853, 9953];

const V1_GAME_PORTS: &[u16] = &[
    25565, 27015, 27016, 27017, 27018, 27019, 27020, 27031, 27036, 3074, 3478, 3479, 3659, 6250,
    7000, 7001, 7002, 7003, 7004, 8393, 8394, 9000, 9001, 9330, 9331, 9339, 14000, 14001, 14002,
    14003, 14004, 14008, 16000, 18000, 18060, 18120, 18180, 18240, 18300, 19000, 19132, 20000,
    20001, 20002, 22100, 22101, 22102, 30000, 30001, 30002, 30003, 30004, 35000, 35001, 35002,
    40000, 40001, 40002, 50000, 50001, 50002, 50505, 65010, 65050, 3724, 6112, 6881,
];

const V1_COMM_PORTS: &[u16] = &[
    5060, 5061, 1720, 1080, 1443, 3478, 3479, 5349, 5350, 5222, 5269, 5938, 6881, 6882, 6883, 6884,
    6885, 6886, 6887, 6888, 6889, 8801, 8802, 8443, 10000, 10001, 19302, 19303, 50000, 50001,
    50002, 50003, 50004, 50005, 55000, 55001, 1863, 5228, 34784,
];

// category: 1 = game, 2 = communication, 3 = mixed (source table values)

const V1_GAME_COMM_RANGES: &[(u16, u16, i32)] = &[
    (3000, 3999, 3),
    (5000, 5999, 2),
    (6000, 7000, 3),
    (8000, 9000, 3),
    (10000, 20000, 3),
    (27000, 28000, 1),
    (30000, 32000, 1),
    (49000, 50000, 2),
    (50000, 55000, 3),
    (55000, 60000, 2),
];

const V1_STREAMING_KEYWORDS: &[&str] = &[
    "youtube",
    "netflix",
    "hulu",
    "spotify",
    "tiktok",
    "douyin",
    "youku",
    "iqiyi",
    "bilibili",
    "twitch",
    "hbo",
    "disney",
    "vimeo",
    "vod",
    "stream",
    "video",
    "media",
    "movie",
    "tv",
    "music",
    "audio",
    "cdm",
    "cdn",
    "content",
    "live",
    "livestream",
    "replay",
    "shorts",
    "kuaishou",
    "huya",
    "douyu",
];

const V1_GAME_KEYWORDS: &[&str] = &[
    "game",
    "play",
    "steam",
    "xbox",
    "playstation",
    "nintendo",
    "ea.com",
    "riot",
    "blizzard",
    "ubisoft",
    "epic",
    "cod",
    "minecraft",
    "roblox",
    "pubg",
    "fortnite",
    "valorant",
    "riotgames",
    "leagueoflegends",
    "warzone",
    "apex",
    "apexlegends",
    "overwatch",
    "dota",
    "csgo",
    "counterstrike",
    "hearthstone",
    "battlenet",
    "battle.net",
    "genshin",
    "mihoyo",
    "hoyoverse",
    "lol",
    "arenaofvalor",
    "honorofkings",
];

const V1_COMM_KEYWORDS: &[&str] = &[
    "meet",
    "zoom",
    "teams",
    "voip",
    "sip",
    "call",
    "chat",
    "conference",
    "webex",
    "discord",
    "slack",
    "telegram",
    "signal",
    "whatsapp",
    "skype",
    "wechat",
    "voicechat",
    "videocall",
    "rtc",
    "webrtc",
    "jitsi",
    "mumble",
    "ventrilo",
    "teamspeak",
    "discord.gg",
    "meeting",
    "conference",
    "huddle",
    "gather",
    "qq",
    "msn",
    "icq",
    "line",
    "kakao",
    "viber",
    "imo",
    "element",
];

const V1_API_KEYWORDS: &[&str] = &[
    "api.cloudflare.com",
    "api.amazonaws.com",
    "api.azure.com",
    "googleapis.com",
    "api.fastly.com",
    "api.maxcdn.com",
    "api.keycdn.com",
    "api.bunnycdn.com",
    "api.digitalocean.com",
    "api.vultr.com",
    "api.linode.com",
    "api.hetzner.com",
    "api.vercel.com",
    "api.netlify.com",
    "api.heroku.com",
    "api.railway.app",
    "api.render.com",
    "api.fly.io",
    "registry.npmjs.org",
    "pypi.org",
    "hub.docker.com",
    "registry.docker.io",
    "rubygems.org",
    "crates.io",
    "api.datadog.com",
    "api.newrelic.com",
    "api.segment.com",
    "api.mixpanel.com",
    "api.amplitude.com",
    "api.hotjar.com",
    "api.sentry.io",
    "api.rollbar.com",
    "api.auth0.com",
    "api.okta.com",
    "api.twilio.com",
    "api.sendgrid.com",
    "api.mailgun.com",
    "api.stripe.com",
    "ecs.aliyuncs.com",
    "api.qcloud.com",
    "api.ucloud.cn",
    "api.huaweicloud.com",
    "api.baidubce.com",
    "api.volcengine.com",
    "gateway.",
    "api-gateway.",
    "apigateway.",
    "/api/",
    "/v1/",
    "/v2/",
    "/v3/",
    "/v4/",
    "/rest/",
    "/graphql/",
    "rest.",
    "graphql.",
    "webhook.",
    "rpc.",
];

const V1_DNS_KEYWORDS: &[&str] = &[
    "8.8.8.8",
    "8.8.4.4",
    "1.1.1.1",
    "1.0.0.1",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "dns.cloudflare.com",
    "one.one.one.one",
    "family.cloudflare-dns.com",
    "security.cloudflare-dns.com",
    "dns.quad9.net",
    "dns9.quad9.net",
    "dns10.quad9.net",
    "dns11.quad9.net",
    "doh.opendns.com",
    "doh.familyshield.opendns.com",
    "doh.sandbox.opendns.com",
    "mozilla.cloudflare-dns.com",
    "firefox.dns.nextdns.io",
    "dns.adguard.com",
    "dns-family.adguard.com",
    "dns-unfiltered.adguard.com",
    "doh.cleanbrowsing.org",
    "family-filter-dns.cleanbrowsing.org",
    "dot.cloudflare-dns.com",
    "dot.alidns.com",
    "dot.dns.sb",
    "dot.360.cn",
    "doh.pub",
    "dns.pub",
    "doh.360.cn",
    "dns.alidns.com",
    "doh.alidns.com",
    "doh.dns.sb",
    "rubyfish.cn",
    "dns.rubyfish.cn",
    "pdns.fkgfw.cf",
    "commons.legacyHost",
    "odvr.nic.cz",
    "doh.libredns.gr",
    "dns.digitale-gesellschaft.ch",
    "dns.switch.ch",
    "jp.tiar.app",
    "jp.tiarap.org",
    "kaitain.restena.lu",
    "dns.twnic.tw",
    "dns.hinet.net",
    "dns",
    "doh",
    "doq",
    "dot",
    "resolver",
    "nameserver",
    "recursive",
    "authoritative",
    "secure-dns",
    "private-dns",
];

// category values are the source table's 1..=4; the emitted feature

// code adds 100 (spec B section 2.3: private/loopback/link-local/special

// = 101..=104, public IPv4/IPv6 = 110/111).

const V1_IP_NETWORKS: &[IpNet] = &[
    IpNet {
        is_v6: false,
        network: 167772160,
        prefix_len: 8,
        category: 1,
    }, // 10.0.0.0/8
    IpNet {
        is_v6: false,
        network: 2886729728,
        prefix_len: 12,
        category: 1,
    }, // 172.16.0.0/12
    IpNet {
        is_v6: false,
        network: 3232235520,
        prefix_len: 16,
        category: 1,
    }, // 192.168.0.0/16
    IpNet {
        is_v6: false,
        network: 2130706432,
        prefix_len: 8,
        category: 2,
    }, // 127.0.0.0/8
    IpNet {
        is_v6: false,
        network: 2851995648,
        prefix_len: 16,
        category: 3,
    }, // 169.254.0.0/16
    IpNet {
        is_v6: true,
        network: 1,
        prefix_len: 128,
        category: 2,
    }, // ::1/128
    IpNet {
        is_v6: true,
        network: 338288524927261089654018896841347694592,
        prefix_len: 10,
        category: 3,
    }, // fe80::/10
    IpNet {
        is_v6: true,
        network: 334965454937798799971759379190646833152,
        prefix_len: 7,
        category: 1,
    }, // fc00::/7
    IpNet {
        is_v6: true,
        network: 42540766411282592856903984951653826560,
        prefix_len: 32,
        category: 4,
    }, // 2001:db8::/32
];

/// TLD suffixes checked after domain keywords, in spec order
/// (.cn/.com/.net/.org/.gov/.edu). Codes are V2 110..=115, V1 10..=15.
const TLD_SUFFIXES: &[&str] = &[".cn", ".com", ".net", ".org", ".gov", ".edu"];

/// ASN-number segment thresholds for the no-keyword fallback. The spec only
/// states that the fallback yields five allocation-era segments (V2 codes
/// 1..=5, V1 codes 50..=54) without giving the boundaries.
/// SPEC-GAP: boundaries chosen as <1k / <10k / <50k / <200k / rest.
const ASN_SEGMENT_BOUNDS: &[u32] = &[1_000, 10_000, 50_000, 200_000];

/// Database service ports for the connection-type derivation. The spec names
/// the priority (database below web, above file transfer) but not the port
/// list; these are the database entries of the well-known port tables.
/// SPEC-GAP: exact list unverified.
const DATABASE_PORTS: &[u16] = &[1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017];

/// File-transfer service ports for the connection-type derivation.
/// SPEC-GAP: exact list unverified (see `DATABASE_PORTS`).
const FILE_TRANSFER_PORTS: &[u16] = &[21, 139, 445, 873, 2049];

/// Ports at or above this value fall back to "realtime" in the
/// connection-type derivation when nothing else matched.
/// SPEC-GAP: threshold unverified.
const HIGH_PORT_FALLBACK: u16 = 10_000;

/// Slot 19: category code for the target ASN string.
///
/// The lowercased string is substring-matched against the schema's ASN
/// keyword table in table order (first match wins). With no keyword match, a
/// bare ASN number (`AS12345` or `12345`) maps to an allocation-era segment
/// code. Empty or unrecognised input is 0.
pub(crate) fn asn_feature(schema: FeatureSchema, asn: &str) -> f64 {
    let lower = asn.trim().to_lowercase();
    if lower.is_empty() {
        return 0.0;
    }
    let table = match schema {
        FeatureSchema::V1 => V1_ASN_KEYWORDS,
        FeatureSchema::V2 => V2_ASN_KEYWORDS,
    };
    for (keyword, code) in table {
        if lower.contains(keyword) {
            return f64::from(*code);
        }
    }
    match parse_asn_number(&lower) {
        Some(number) => {
            let segment = ASN_SEGMENT_BOUNDS
                .iter()
                .filter(|bound| number >= **bound)
                .count() as i32;
            let base = match schema {
                FeatureSchema::V1 => 50,
                FeatureSchema::V2 => 1,
            };
            f64::from(base + segment)
        }
        None => 0.0,
    }
}

/// Extract an ASN number from a lowercased string shaped like `12345`,
/// `as12345`, or containing a standalone `as12345` token.
fn parse_asn_number(lower: &str) -> Option<u32> {
    let bytes = lower.as_bytes();
    let digits_from = |start: usize| -> Option<u32> {
        let mut end = start;
        while end < bytes.len() && bytes[end].is_ascii_digit() {
            end += 1;
        }
        if end == start {
            None
        } else {
            lower[start..end].parse().ok()
        }
    };
    if bytes.first().is_some_and(u8::is_ascii_digit) {
        return digits_from(0);
    }
    // Standalone "as" prefix: not preceded by an alphanumeric character.
    for (i, _) in lower.match_indices("as") {
        let boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if boundary {
            if let Some(number) = digits_from(i + 2) {
                return Some(number);
            }
        }
    }
    None
}

/// Slot 20 (and slot 30 exit region, same table): category code for a
/// country code. Listed codes use the table; an unlisted non-empty code is
/// hashed into a reserved band (V2: `1 + h % 20`, V1: `30 + h % 20`, with
/// `h = h * 31 + rune`); empty input is 0. Input is uppercased first, which
/// the spec requires for the exit-region slot and is harmless for GeoIP
/// codes (already uppercase).
pub(crate) fn country_feature(schema: FeatureSchema, code: &str) -> f64 {
    let upper = code.trim().to_uppercase();
    if upper.is_empty() {
        return 0.0;
    }
    let table = match schema {
        FeatureSchema::V1 => V1_COUNTRY_CODES,
        FeatureSchema::V2 => V2_COUNTRY_CODES,
    };
    for (country, category) in table {
        if upper == *country {
            return f64::from(*category);
        }
    }
    let mut hash: i64 = 0;
    for ch in upper.chars() {
        hash = hash * 31 + i64::from(ch as u32);
    }
    let band = (hash % 20) as i32;
    let base = match schema {
        FeatureSchema::V1 => 30,
        FeatureSchema::V2 => 1,
    };
    f64::from(base + band)
}

/// Slot 21: address category code.
///
/// With a non-empty `host` the domain branch applies: an IP literal is code
/// 1, then domain keywords match by priority DNS > API > game >
/// communication > streaming, then the TLD suffix, then domain depth
/// (two or more dots vs fewer). With an empty `host` the IP branch classifies
/// `ip` against the network table (private/loopback/link-local/special,
/// else public IPv4/IPv6). Both empty is 0.
pub(crate) fn address_feature(schema: FeatureSchema, host: &str, ip: Option<IpAddr>) -> f64 {
    let host = host.trim();
    if !host.is_empty() {
        return domain_feature(schema, host);
    }
    match ip {
        Some(ip) => ip_feature(schema, ip),
        None => 0.0,
    }
}

fn domain_feature(schema: FeatureSchema, host: &str) -> f64 {
    let lower = host.trim_end_matches('.').to_lowercase();
    let literal = lower
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(&lower);
    if literal.parse::<IpAddr>().is_ok() {
        // SPEC-GAP: the spec gives IP-literal = 1 for V2 only; V1 uses the
        // same code (1 is unassigned in the V1 domain code space).
        return 1.0;
    }
    // Keyword priority: DNS > API > game > communication > streaming.
    let (groups, codes): (&[&[&str]], [i32; 5]) = match schema {
        FeatureSchema::V2 => (
            &[
                V2_DNS_KEYWORDS,
                V2_API_KEYWORDS,
                V2_GAME_KEYWORDS,
                V2_COMM_KEYWORDS,
                V2_STREAMING_KEYWORDS,
            ],
            [104, 103, 101, 102, 100],
        ),
        FeatureSchema::V1 => (
            &[
                V1_DNS_KEYWORDS,
                V1_API_KEYWORDS,
                V1_GAME_KEYWORDS,
                V1_COMM_KEYWORDS,
                V1_STREAMING_KEYWORDS,
            ],
            [6, 5, 3, 4, 2],
        ),
    };
    for (keywords, code) in groups.iter().zip(codes) {
        if keywords.iter().any(|keyword| lower.contains(keyword)) {
            return f64::from(code);
        }
    }
    for (index, suffix) in TLD_SUFFIXES.iter().enumerate() {
        if lower.ends_with(suffix) {
            let base = match schema {
                FeatureSchema::V1 => 10,
                FeatureSchema::V2 => 110,
            };
            return f64::from(base + index as i32);
        }
    }
    let deep = lower.matches('.').count() >= 2;
    match (schema, deep) {
        (FeatureSchema::V2, true) => 2.0,
        (FeatureSchema::V2, false) => 3.0,
        (FeatureSchema::V1, true) => 30.0,
        (FeatureSchema::V1, false) => 31.0,
    }
}

fn ip_feature(schema: FeatureSchema, ip: IpAddr) -> f64 {
    // Normalise IPv4-mapped IPv6 so it classifies as IPv4.
    let ip = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    };
    let (is_v6, value, bits) = match ip {
        IpAddr::V4(v4) => (false, u128::from(u32::from(v4)), 32u8),
        IpAddr::V6(v6) => (true, u128::from(v6), 128u8),
    };
    let table = match schema {
        FeatureSchema::V1 => V1_IP_NETWORKS,
        FeatureSchema::V2 => V2_IP_NETWORKS,
    };
    for net in table {
        if net.is_v6 != is_v6 {
            continue;
        }
        let shift = bits - net.prefix_len;
        if (value >> shift) == (net.network >> shift) {
            let code = match schema {
                // V1 table categories 1..=4 emit as 101..=104.
                FeatureSchema::V1 => net.category + 100,
                FeatureSchema::V2 => net.category,
            };
            return f64::from(code);
        }
    }
    match (schema, is_v6) {
        (FeatureSchema::V2, false) => 14.0,
        (FeatureSchema::V2, true) => 15.0,
        (FeatureSchema::V1, false) => 110.0,
        (FeatureSchema::V1, true) => 111.0,
    }
}

/// Slot 22: port category code.
///
/// Priority: DNS port set > API port set > game port set > communication
/// port set > well-known port table > game/communication port ranges >
/// system/registered/dynamic port ranges. Codes per schema: V2 DNS 7, API 6,
/// game 1, communication 2, ranges 3/4/5 (game/communication/mixed), port
/// classes 8/9/10; V1 DNS 36, API 35, game 30, communication 31, ranges
/// 32/33/34, port classes 20/21/22.
pub(crate) fn port_feature(schema: FeatureSchema, port: u16) -> f64 {
    let (dns, api, game, comm, well_known, game_comm, classes, set_codes, range_offset) =
        match schema {
            FeatureSchema::V2 => (
                V2_DNS_PORTS,
                V2_API_PORTS,
                V2_GAME_PORTS,
                V2_COMM_PORTS,
                V2_WELL_KNOWN_PORTS,
                V2_GAME_COMM_RANGES,
                V2_PORT_RANGES,
                [7, 6, 1, 2],
                2,
            ),
            FeatureSchema::V1 => (
                V1_DNS_PORTS,
                V1_API_PORTS,
                V1_GAME_PORTS,
                V1_COMM_PORTS,
                V1_WELL_KNOWN_PORTS,
                V1_GAME_COMM_RANGES,
                V1_PORT_RANGES,
                [36, 35, 30, 31],
                31,
            ),
        };
    for (set, code) in [dns, api, game, comm].iter().zip(set_codes) {
        if set.contains(&port) {
            return f64::from(code);
        }
    }
    for (known_port, code) in well_known {
        if *known_port == port {
            return f64::from(*code);
        }
    }
    for (min, max, category) in game_comm {
        if port >= *min && port <= *max {
            // Table category 1/2/3 (game/communication/mixed) shifted into
            // the schema's range-code band.
            return f64::from(category + range_offset);
        }
    }
    for (min, max, code) in classes {
        if port >= *min && port <= *max {
            return f64::from(*code);
        }
    }
    0.0
}

/// Slot 25: connection-type code derived from the address code, port code
/// and raw port. Meanings are shared by both schemas: 1 web, 2 streaming,
/// 3 realtime (game/communication), 4 database, 5 file transfer, 6 API,
/// 7 DNS. Priority per spec: DNS > API > realtime > streaming > web >
/// database > file transfer > high-port realtime fallback > 0.
pub(crate) fn connection_type_feature(
    schema: FeatureSchema,
    address_code: f64,
    port_code: f64,
    port: u16,
) -> f64 {
    // Per-schema code values for the categories named in the spec.
    let (addr_dns, addr_api, addr_game, addr_comm, addr_streaming) = match schema {
        FeatureSchema::V2 => (104.0, 103.0, 101.0, 102.0, 100.0),
        FeatureSchema::V1 => (6.0, 5.0, 3.0, 4.0, 2.0),
    };
    let (port_dns, port_api) = match schema {
        FeatureSchema::V2 => (7.0, 6.0),
        FeatureSchema::V1 => (36.0, 35.0),
    };
    let realtime_port_codes: &[f64] = match schema {
        // Game set, communication set, game/communication/mixed ranges.
        FeatureSchema::V2 => &[1.0, 2.0, 3.0, 4.0, 5.0],
        FeatureSchema::V1 => &[30.0, 31.0, 32.0, 33.0, 34.0],
    };
    let web_port_codes: &[f64] = match schema {
        // Well-known HTTP/HTTPS codes.
        FeatureSchema::V2 => &[103.0, 106.0],
        FeatureSchema::V1 => &[4.0, 7.0],
    };
    let database_port_codes: &[f64] = match schema {
        // Well-known MySQL/PostgreSQL/Redis/MongoDB/MSSQL/Oracle/
        // Elasticsearch/memcached codes (V1 table has the first four).
        FeatureSchema::V2 => &[112.0, 113.0, 114.0, 115.0, 124.0, 125.0, 129.0, 132.0],
        FeatureSchema::V1 => &[13.0, 14.0, 15.0, 16.0],
    };
    let file_port_codes: &[f64] = match schema {
        // Well-known SMB/NFS codes; the V1 table has neither.
        FeatureSchema::V2 => &[122.0, 126.0],
        FeatureSchema::V1 => &[],
    };
    let (dns_ports, api_ports) = match schema {
        FeatureSchema::V2 => (V2_DNS_PORTS, V2_API_PORTS),
        FeatureSchema::V1 => (V1_DNS_PORTS, V1_API_PORTS),
    };

    if address_code == addr_dns || port_code == port_dns || dns_ports.contains(&port) {
        return 7.0;
    }
    if address_code == addr_api || port_code == port_api || api_ports.contains(&port) {
        return 6.0;
    }
    if address_code == addr_game
        || address_code == addr_comm
        || realtime_port_codes.contains(&port_code)
    {
        return 3.0;
    }
    if address_code == addr_streaming {
        return 2.0;
    }
    if port == 80 || port == 443 || web_port_codes.contains(&port_code) {
        return 1.0;
    }
    if DATABASE_PORTS.contains(&port) || database_port_codes.contains(&port_code) {
        return 4.0;
    }
    if FILE_TRANSFER_PORTS.contains(&port) || file_port_codes.contains(&port_code) {
        return 5.0;
    }
    if port >= HIGH_PORT_FALLBACK {
        return 3.0;
    }
    0.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn asn_keywords_and_segments() {
        // V2 keyword codes and segment fallback.
        assert_eq!(asn_feature(FeatureSchema::V2, "AS15169 Google LLC"), 100.0);
        assert_eq!(asn_feature(FeatureSchema::V2, "China Telecom"), 120.0);
        assert_eq!(asn_feature(FeatureSchema::V2, "AS12345"), 3.0);
        assert_eq!(asn_feature(FeatureSchema::V2, "999"), 1.0);
        assert_eq!(asn_feature(FeatureSchema::V2, ""), 0.0);
        assert_eq!(asn_feature(FeatureSchema::V2, "unknown isp"), 0.0);
        // V1 keyword codes and segment fallback (50..=54).
        assert_eq!(asn_feature(FeatureSchema::V1, "AS15169 Google LLC"), 1.0);
        assert_eq!(asn_feature(FeatureSchema::V1, "ByteDance"), 80.0);
        assert_eq!(asn_feature(FeatureSchema::V1, "AS12345"), 52.0);
        assert_eq!(asn_feature(FeatureSchema::V1, ""), 0.0);
    }

    #[test]
    fn country_codes_and_hash_band() {
        assert_eq!(country_feature(FeatureSchema::V2, "CN"), 100.0);
        assert_eq!(country_feature(FeatureSchema::V2, "US"), 106.0);
        assert_eq!(country_feature(FeatureSchema::V2, "cn"), 100.0);
        // Unlisted: h = 90*31+90 = 2880, 2880 % 20 = 0 -> band base.
        assert_eq!(country_feature(FeatureSchema::V2, "ZZ"), 1.0);
        assert_eq!(country_feature(FeatureSchema::V2, ""), 0.0);
        assert_eq!(country_feature(FeatureSchema::V1, "CN"), 1.0);
        assert_eq!(country_feature(FeatureSchema::V1, "MO"), 31.0);
        assert_eq!(country_feature(FeatureSchema::V1, "ZZ"), 30.0);
        assert_eq!(country_feature(FeatureSchema::V1, ""), 0.0);
    }

    #[test]
    fn address_domain_branch() {
        // V2 keyword priority and codes.
        assert_eq!(
            address_feature(FeatureSchema::V2, "www.youtube.com", None),
            100.0
        );
        assert_eq!(
            address_feature(FeatureSchema::V2, "dns.google", None),
            104.0
        );
        assert_eq!(
            address_feature(FeatureSchema::V2, "gateway.example.com", None),
            103.0
        );
        assert_eq!(
            address_feature(FeatureSchema::V2, "game.example.com", None),
            101.0
        );
        assert_eq!(
            address_feature(FeatureSchema::V2, "chat.example.com", None),
            102.0
        );
        // TLD and depth fallbacks.
        assert_eq!(
            address_feature(FeatureSchema::V2, "example.cn", None),
            110.0
        );
        assert_eq!(
            address_feature(FeatureSchema::V2, "example.com", None),
            111.0
        );
        assert_eq!(
            address_feature(FeatureSchema::V2, "a.b.example.xyz", None),
            2.0
        );
        assert_eq!(address_feature(FeatureSchema::V2, "example.xyz", None), 3.0);
        // IP literal host.
        assert_eq!(address_feature(FeatureSchema::V2, "1.2.3.4", None), 1.0);
        // V1 codes.
        assert_eq!(
            address_feature(FeatureSchema::V1, "www.youtube.com", None),
            2.0
        );
        assert_eq!(address_feature(FeatureSchema::V1, "dns.google", None), 6.0);
        assert_eq!(address_feature(FeatureSchema::V1, "example.cn", None), 10.0);
        assert_eq!(
            address_feature(FeatureSchema::V1, "a.b.example.xyz", None),
            30.0
        );
        assert_eq!(
            address_feature(FeatureSchema::V1, "example.xyz", None),
            31.0
        );
        assert_eq!(address_feature(FeatureSchema::V1, "1.2.3.4", None), 1.0);
    }

    #[test]
    fn address_ip_branch() {
        let v4 = |a, b, c, d| Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d)));
        assert_eq!(
            address_feature(FeatureSchema::V2, "", v4(192, 168, 1, 1)),
            10.0
        );
        assert_eq!(
            address_feature(FeatureSchema::V2, "", v4(127, 0, 0, 1)),
            11.0
        );
        assert_eq!(
            address_feature(FeatureSchema::V2, "", v4(169, 254, 1, 1)),
            12.0
        );
        assert_eq!(
            address_feature(FeatureSchema::V2, "", v4(100, 64, 1, 1)),
            13.0
        );
        assert_eq!(address_feature(FeatureSchema::V2, "", v4(8, 8, 8, 8)), 14.0);
        assert_eq!(
            address_feature(FeatureSchema::V2, "", Some(IpAddr::V6(Ipv6Addr::LOCALHOST))),
            11.0
        );
        assert_eq!(
            address_feature(
                FeatureSchema::V2,
                "",
                Some(IpAddr::V6("2606:4700:4700::1111".parse().unwrap()))
            ),
            15.0
        );
        assert_eq!(address_feature(FeatureSchema::V2, "", None), 0.0);
        // V1: table categories + 100, public 110/111; CGNAT is not in the
        // legacy network table, so it falls through to public IPv4.
        assert_eq!(
            address_feature(FeatureSchema::V1, "", v4(192, 168, 1, 1)),
            101.0
        );
        assert_eq!(
            address_feature(FeatureSchema::V1, "", v4(127, 0, 0, 1)),
            102.0
        );
        assert_eq!(
            address_feature(FeatureSchema::V1, "", v4(100, 64, 1, 1)),
            110.0
        );
        assert_eq!(
            address_feature(FeatureSchema::V1, "", v4(8, 8, 8, 8)),
            110.0
        );
        assert_eq!(
            address_feature(
                FeatureSchema::V1,
                "",
                Some(IpAddr::V6("2606:4700:4700::1111".parse().unwrap()))
            ),
            111.0
        );
        assert_eq!(address_feature(FeatureSchema::V1, "", None), 0.0);
    }

    #[test]
    fn port_codes() {
        // V2 priority: DNS > API > game > communication > well-known >
        // game/comm ranges > port classes.
        assert_eq!(port_feature(FeatureSchema::V2, 53), 7.0);
        assert_eq!(port_feature(FeatureSchema::V2, 8080), 6.0);
        assert_eq!(port_feature(FeatureSchema::V2, 25565), 1.0);
        assert_eq!(port_feature(FeatureSchema::V2, 5060), 2.0);
        assert_eq!(port_feature(FeatureSchema::V2, 443), 106.0);
        assert_eq!(port_feature(FeatureSchema::V2, 22), 100.0);
        assert_eq!(port_feature(FeatureSchema::V2, 3500), 5.0); // mixed range
        assert_eq!(port_feature(FeatureSchema::V2, 1025), 9.0); // registered
        assert_eq!(port_feature(FeatureSchema::V2, 61000), 10.0); // dynamic
                                                                  // V1 codes.
        assert_eq!(port_feature(FeatureSchema::V1, 53), 36.0);
        assert_eq!(port_feature(FeatureSchema::V1, 8080), 35.0);
        assert_eq!(port_feature(FeatureSchema::V1, 25565), 30.0);
        assert_eq!(port_feature(FeatureSchema::V1, 5060), 31.0);
        assert_eq!(port_feature(FeatureSchema::V1, 443), 7.0);
        assert_eq!(port_feature(FeatureSchema::V1, 22), 1.0);
        assert_eq!(port_feature(FeatureSchema::V1, 3500), 34.0); // mixed range
        assert_eq!(port_feature(FeatureSchema::V1, 1025), 21.0); // registered
        assert_eq!(port_feature(FeatureSchema::V1, 61000), 22.0); // dynamic
    }

    #[test]
    fn connection_types() {
        // V2 priority chain.
        assert_eq!(
            connection_type_feature(FeatureSchema::V2, 104.0, 106.0, 443),
            7.0
        );
        assert_eq!(
            connection_type_feature(FeatureSchema::V2, 103.0, 106.0, 443),
            6.0
        );
        assert_eq!(
            connection_type_feature(FeatureSchema::V2, 101.0, 106.0, 443),
            3.0
        );
        assert_eq!(
            connection_type_feature(FeatureSchema::V2, 100.0, 106.0, 443),
            2.0
        );
        assert_eq!(
            connection_type_feature(FeatureSchema::V2, 111.0, 106.0, 443),
            1.0
        );
        assert_eq!(
            connection_type_feature(FeatureSchema::V2, 111.0, 112.0, 3306),
            4.0
        );
        assert_eq!(
            connection_type_feature(FeatureSchema::V2, 111.0, 122.0, 445),
            5.0
        );
        assert_eq!(
            connection_type_feature(FeatureSchema::V2, 111.0, 9.0, 12345),
            3.0
        );
        assert_eq!(
            connection_type_feature(FeatureSchema::V2, 111.0, 100.0, 22),
            0.0
        );
        // V1 codes, same meanings.
        assert_eq!(
            connection_type_feature(FeatureSchema::V1, 6.0, 7.0, 443),
            7.0
        );
        assert_eq!(
            connection_type_feature(FeatureSchema::V1, 2.0, 7.0, 443),
            2.0
        );
        assert_eq!(
            connection_type_feature(FeatureSchema::V1, 11.0, 7.0, 443),
            1.0
        );
        assert_eq!(
            connection_type_feature(FeatureSchema::V1, 11.0, 13.0, 3306),
            4.0
        );
    }
}

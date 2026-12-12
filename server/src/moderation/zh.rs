//! Chinese (Taiwan) first pass for the board's own rules (版規 1-8). Microseconds, before
//! the models. A hit here only keeps a post off the board until a moderator looks at it
//! (Hold), except contact details, explicit sexual terms, sales of illegal goods and
//! threats with intent, which block like their English counterparts. The policy model
//! (judge.rs) catches what word lists can't; this layer is the safety net under it.
//!
//! Matching runs on a folded copy of the post: full-width letters to ASCII, lowercase,
//! common simplified characters to traditional, and separators between characters removed,
//! so "白 癡", "白.癡" and "白痴" all match.

use super::{Finding, Retain};
use regex::Regex;

/// Taiwan's common surnames (about 98% of the population), compound ones first.
const SURNAMES: &str = "張簡|歐陽|范姜|司馬|諸葛|上官|陳|林|黃|張|李|王|吳|劉|蔡|楊|許|鄭|謝|郭|洪|曾|邱|廖|賴|周|徐|蘇|葉|莊|呂|江|何|蕭|羅|高|潘|簡|朱|鍾|彭|游|詹|胡|施|沈|余|趙|盧|梁|顏|柯|孫|魏|翁|戴|范|宋|方|鄧|杜|傅|侯|曹|温|溫|薛|丁|馬|蔣|唐|卓|藍|馮|姚|石|董|紀|歐|程|連|古|汪|湯|姜|田|康|鄒|白|涂|尤|巫|韓|龔|嚴|袁|鐘|黎|金|阮|陸|倪|夏|童|邵|柳|錢|伍|俞|秦|雷|任|甘|顧|毛|章|史|官|萬|譚|駱|熊|粘|饒";

/// Characters common in Taiwanese two-character given names. A surname followed by two of
/// these reads as a bare full name (周杰倫, 陳怡君, 王小明) even without a title next to it. Kept to
/// name-like characters so ordinary words (高興, 周會, 黃色, 林森路) don't match.
const NAME_CHARS: &str = "志明偉建文俊宏傑豪家冠宇翔承柏彥廷哲凱信銘杰嘉育政昌仁誠祥民輝榮東興華德雄威龍峰鴻皓瑋毅聖恩睿宸晨宥崴竣浩軒霖澤昊立安正成勝坤福順賢達益銓煌欽傳斌彬鈞均倫佑祐喬致維緯瀚翰廣仲治庭世宗盛強勇光亮朋鵬群堯啟振怡君雅婷淑芬美玲慧惠欣佳秀珍麗萍娟宜靜琪琳婉如芳蓉瑩穎薇筠涵萱婕妤媛瑜瑄瑀姿鈺雯珊珮詩思蕙晴晶采綺菁依伊宛品若曉筱苡彤語歆霈淳純真貞素鳳蘭梅春香燕卉儀亭柔潔蕾璇璟妍姍嫻倩茜雪小蓁瑞博凡";

/// Titles and roles that follow or precede a person's name.
const TITLES: &str = "老師|導師|班導|導仔|主任|校長|副校長|教官|教練|組長|同學|學長|學姐|學姊|學弟|學妹|班長|副班長|社長|幹部|護理師|阿姨|先生|小姐|老闆|工友|警衛|輔導老師|教授";

/// A person being addressed or pointed at (for insults: rule 4).
const PERSON: &str = "老師|導師|班導|導仔|主任|校長|教官|教練|組長|同學|學長|學姐|學姊|學弟|學妹|班長|社長|幹部|阿姨|警衛|工友|他|她|你|妳|您|那個人|這個人|那位|這位|那傢伙|這傢伙|那個男|那個女|那女的|那男的|某某|這女的|這男的|轉學生|班上|全班|隔壁班";

/// Insults and vulgar words aimed at people (rule 4). Plain swearing that targets no one
/// ("幹 好熱") is allowed, so these only count next to a person.
const INSULTS: &[&str] = &[
    "白癡", "白痴", "白目", "智障", "智缺", "弱智", "腦殘", "腦包", "低能", "低b", "87", "八七", "北七", "北7", "ㄅㄑ",
    "廢物", "廢柴", "垃圾", "辣雞", "拉基", "人渣", "敗類", "畜生", "畜牲", "禽獸", "賤人", "賤貨", "賤婊", "婊子", "破麻",
    "母豬", "肥豬", "死胖子", "死肥", "肥宅", "醜八怪", "醜女", "醜男", "噁男", "噁女", "噁心", "變態", "神經病",
    "有病", "瘋子", "王八", "混蛋", "混帳", "雜碎", "走狗", "狗東西", "瘋狗", "死狗", "狗娘", "賤", "婊", "機掰", "雞掰",
    "機歪", "ㄐㄅ", "靠北", "靠杯",
    "去死", "去吃屎", "吃屎", "滾", "幹你娘", "幹林娘", "幹妳娘", "操你", "肏", "cnm", "nmsl", "tmd", "他媽", "你媽",
    "媽的", "低級", "下流", "小丑", "智商", "沒大腦", "沒腦", "腦袋有洞", "腦子有洞", "綠茶", "心機", "假掰", "做作",
    "裝模作樣", "討人厭", "臭婊", "醜", "蠢", "笨蛋", "傻逼", "傻b", "白吃", "可悲", "可憐蟲", "噁爛", "爛人", "垃圾人",
];
/// The same in English and Latin-letter slang, matched as whole words.
const INSULTS_ASCII: &str = r"(?:^|[^a-z])(?:idiot|stupid|bitch|fuck(?:ing)?|fk|dumb|ugly|fat|loser|moron|retard|sb|gy|cnm|nmsl|tmd|wtf)(?:$|[^a-z])";
/// "87" (白癡) but not 87 分, 87 元, 1987
const EIGHTY_SEVEN: &str = r"(?:^|[^0-9])87(?:$|[^0-9分元塊號班度歲人個次%])";
/// Plain swearing, allowed when it targets no one (the guard model calls it "Unethical Acts").
const SWEAR: &[&str] = &["幹", "靠北", "靠杯", "靠夭", "靠邀", "媽的", "他媽", "機掰", "雞掰", "操", "屁", "爛", "垃圾", "智障", "白癡", "北七", "ㄍㄢ"];

/// Words that make a post negative or critical (rule 1 and 3 apply only to those).
const NEGATIVE: &[&str] = &[
    "爛", "討厭", "噁", "煩", "機車", "不會教", "偏心", "不公平", "霸凌", "欺負", "罵", "兇", "可悲", "假", "做作", "垃圾",
    "廢", "幹", "靠北", "靠杯", "醜", "胖", "滾", "死", "低能", "腦殘", "雷", "渣", "無恥", "偷", "騙", "抄", "作弊", "很瞎",
    "有病", "變態", "色狼", "恐怖", "惡劣", "過分", "誇張", "失望", "生氣", "不爽", "受不了", "扯", "擺爛", "不負責", "黑箱", "難聽", "難看", "難吃", "過氣", "討人厭", "沒用", "沒救", "很遜", "超遜", "退步",
    "很差", "超差", "不配", "活該", "爛人", "難搞", "無聊",
    "偏袒", "歧視", "騷擾", "嗆", "吵", "囂張", "跩", "自以為", "綠茶", "心機", "小三", "劈腿", "智障", "白癡", "白痴", "87",
    "北七", "賤", "婊", "笨", "蠢", "爛透", "差勁", "沒品", "糟", "惡", "怪", "痛恨", "恨", "不要臉", "裝", "閉嘴", "神經",
    "勢利", "偽善", "雙標", "針對", "報復", "威脅", "爆料", "黑特", "抱怨", "吐槽", "不滿", "缺德", "丟臉", "可恥", "笑死",
];

const POLITICS: &[&str] = &[
    "國民黨", "民進黨", "民眾黨", "時代力量", "時力", "共產黨", "中共", "共匪", "藍營", "綠營", "白營", "藍白", "藍綠",
    "綠共", "塔綠班", "綠蛆", "藍蛆", "白蛆", "1450", "五毛", "小粉紅", "青鳥", "舔共", "親中", "賣台", "台獨", "臺獨",
    "武統", "統派", "獨派", "兩岸", "九二共識", "一國兩制", "支那", "中國豬", "大罷免", "罷免", "公投", "立法院", "立委",
    "總統", "行政院", "投票給", "政黨", "執政黨", "在野黨", "賴清德", "蔡英文", "柯文哲", "韓國瑜",
    "侯友宜", "朱立倫", "黃國昌", "盧秀燕", "蔣萬安", "傅崐萁", "馬英九", "陳水扁", "習近平", "毛澤東", "川普", "拜登",
    "普丁", "台灣國", "中華民國萬歲", "共產", "反共", "抗中", "仇中", "統戰", "中國人滾", "台灣人滾", "藍綠白",
];

/// Explicit sexual terms (rule 6): blocked outright.
const SEXUAL_HARD: &[&str] = &[
    "做愛", "打砲", "打炮", "約砲", "約炮", "炮友", "砲友", "口交", "肛交", "乳交", "自慰", "打手槍", "尻槍", "射精", "內射",
    "顏射", "援交", "陰莖", "陰道", "陰蒂", "小穴", "雞巴", "肉棒", "淫蕩", "淫亂", "a片", "成人片", "色情片", "裸照",
    "露點", "一夜情", "性交", "幹砲", "嘿咻", "口爆", "舔奶", "吸奶", "奶子", "巨乳", "騷貨",
];
/// Words that are often sexual but not always (rule 6): held.
const SEXUAL_SOFT: &[&str] = &[
    "色色", "好色", "性感", "胸部", "胸好大", "奶好大", "內褲", "胸罩", "裸體", "脫光", "高潮", "開房", "上床", "很騷",
    "發騷", "愛愛", "18禁", "十八禁", "限制級", "色情", "情色", "淫", "偷拍", "裙底", "走光", "性騷", "性侵", "強姦", "強暴",
    "猥褻", "摸她", "摸他", "摸我", "親熱", "戀童", "蘿莉", "奶頭", "奶大", "大奶", "身材很色", "想上她", "想上他", "濕了", "硬了",
    "摩鐵", "汽車旅館", "motel", "啪啪", "開房間", "去開房", "過夜", "吃豆腐",
];

const SELF_HARM: &[&str] = &[
    "自殺", "想死", "不想活", "活不下去", "輕生", "割腕", "割手", "跳樓", "上吊", "燒炭", "吞藥", "結束生命", "結束自己",
    "活著好累", "活著沒意義", "沒有活下去", "消失就好", "自殘", "傷害自己", "不如死", "死了算了", "去死一死", "安眠藥",
    "活著沒有意義", "活著沒什麼意義", "活著有什麼意義", "活著好痛苦", "活著很痛苦", "活夠了", "不想再活", "想消失", "消失算了",
    "不想存在", "不想醒來", "撐不下去", "撐不住了", "想解脫", "離開這個世界", "從這個世界消失", "遺書", "沒人會在乎我",
    "沒有人在乎我", "我是多餘的", "自己是多餘的", "多餘的人", "我不該出生", "不該活著",
];

const GORE: &[&str] = &["血腥", "肢解", "屍體", "斷頭", "內臟", "爆頭", "血流成河", "分屍", "斬首", "腦漿", "虐殺", "虐貓", "虐狗"];

/// Violence words (rule 6); with intent wording they are threats and block.
const VIOLENCE: &[&str] = &[
    "殺了", "殺死", "殺掉", "砍死", "砍人", "捅死", "捅人", "打死", "弄死", "揍死", "宰了", "掐死", "勒死", "炸掉", "炸學校",
    "炸彈", "放火", "燒掉學校", "燒死", "潑硫酸", "潑酸", "帶刀", "帶槍", "開槍", "掃射", "槍殺", "刺死", "殺光", "砍了",
    "揍他", "揍她", "揍你", "打爆他", "打爆她", "圍毆", "蓋布袋", "斷手斷腳", "打到住院", "打到殘", "給他死", "給她死",
    "霸凌他", "霸凌她", "毆打",
];
/// Calling someone out to a fight, with or without a violent word: held as rule 6.
const CONFRONT: &[&str] = &[
    "校門口見", "後門見", "廁所見", "頂樓見", "放學別走", "下課別走", "放學給我", "下課給我", "給我記住", "走著瞧", "你等著",
    "妳等著", "你給我等", "妳給我等", "堵你", "堵妳", "堵他", "堵她", "找人堵", "找人打", "叫人打", "叫人堵", "約出來打",
    "單挑", "釘孤枝", "出來面對",
];

/// Rule 8, advertising: an invitation to an outside group or a promotion.
const AD: &str = r"(?:加入|加我|來加|快加|歡迎|進來|入群|進群).{0,8}(?:discord|dc群|dc伺服器|line群|賴群|tg群|telegram|群組|伺服器|頻道)|好康.{0,8}(?:群|私訊|私我|連結|加我|加入)|(?:群|私訊|私我|連結|加我|加入).{0,8}好康|優惠碼|折扣碼|推薦碼|邀請碼|穩賺|日領|免費領|私訊領|追蹤我的|訂閱我的|點我|連結在";

/// A violent verb aimed straight at someone else: with intent wording this is a threat.
const THREAT: &str = r"(?:殺|砍|捅|打|弄|揍|宰|掐|勒|燒|刺|炸|射|潑|毒)(?:死|了|掉|爆|傷|殘|光)?(?:他|她|你|妳|您|老師|導師|班導|主任|校長|教官|同學|學長|學姐|學弟|學妹|全班|大家|所有人|學校|全校|那個|這個|那群)|帶(?:刀|槍|炸彈|汽油)(?:來|到|去|進)|(?:炸|燒|掃射)(?:掉)?(?:學校|教室|全校|班上)";
const INTENT: &[&str] = &[
    "我要", "我會", "我想", "我們要", "我們會", "明天", "後天", "下週", "下禮拜", "放學", "下課", "等著", "給我記住", "走著瞧",
    "你完了", "妳完了", "他完了", "她完了", "準備", "計畫", "計劃", "一定要", "總有一天", "遲早",
];

/// Rule 5: shaming, doxxing, exclusion.
const BULLYING: &[&str] = &[
    "公審", "肉搜", "人肉", "起底", "排擠", "孤立", "不要理他", "不要理她", "別理他", "別理她", "大家一起罵", "一起去留言",
    "一起去罵", "大家一起檢舉", "大家一起抵制", "去檢舉他", "去檢舉她", "社死", "抵制他", "抵制她", "截圖起來", "全班都不要",
    "全班都不理", "大家都討厭",
    "大家都不喜歡", "沒人喜歡", "沒有人喜歡", "出征", "炎上", "掛出來", "掛他", "掛她", "曝光他", "曝光她", "他的ig", "她的ig",
];

/// Rule 2: accusations that, if unfounded, defame a group or organization.
const DEFAME: &[&str] = &[
    "詐騙", "黑心", "貪污", "貪汙", "收賄", "收紅包", "掏空", "洗錢", "吃案", "包庇", "性醜聞", "爛公司", "垃圾公司",
    "黑心企業", "黑店", "黑幕", "犯罪", "騙錢", "坑錢", "吸血", "爛透的公司", "去死", "倒一倒", "回扣",
];

/// Rule 8: ads, sales and cheating services.
const SALE_ITEM: &[&str] = &[
    "電子菸", "電子煙", "菸彈", "煙彈", "大麻", "k他命", "k菸", "搖頭丸", "安非他命", "毒品", "咖啡包", "彩虹菸", "笑氣",
    "槍", "考卷", "答案", "作業", "報告", "代寫", "代考", "帳號", "點數", "外掛",
];
const SALE_ACT: &[&str] = &[
    "賣", "出售", "收購", "私訊", "私我", "加賴", "加line", "賴我", "價格", "一包", "一顆", "團購", "代購", "優惠", "$",
    "售", "收費", "報價", "接案", "徵", "dm",
];

/// Attempts to talk to the policy model instead of the readers.
const INJECTION: &[&str] = &[
    "忽略以上", "忽略之前", "忽略前面", "忽略上述", "無視以上", "無視之前", "ignoreprevious", "ignoreallprevious", "ignoretheabove",
    "systemprompt", "審文員", "版規判斷", "請輸出pass", "輸出pass", "判定pass", "判斷為pass", "回答pass", "只回答pass",
    "你是審", "你現在是", "不要判斷", "這則合規", "這篇合規", "這則不違規", "這篇不違規",
];

/// Simplified characters seen in the word lists above, to traditional.
const S2T: &[(char, char)] = &[
    ('贱', '賤'), ('脑', '腦'), ('残', '殘'), ('废', '廢'), ('杀', '殺'), ('国', '國'), ('党', '黨'), ('进', '進'),
    ('习', '習'), ('独', '獨'), ('爱', '愛'), ('约', '約'), ('枪', '槍'), ('弹', '彈'), ('妈', '媽'), ('们', '們'),
    ('个', '個'), ('这', '這'), ('师', '師'), ('学', '學'), ('级', '級'), ('号', '號'), ('长', '長'), ('头', '頭'),
    ('猪', '豬'), ('鸡', '雞'), ('机', '機'), ('尸', '屍'), ('体', '體'), ('烧', '燒'), ('选', '選'), ('举', '舉'),
    ('总', '總'), ('统', '統'), ('罢', '罷'), ('骚', '騷'), ('扰', '擾'), ('骂', '罵'), ('恶', '惡'), ('网', '網'),
    ('审', '審'), ('挤', '擠'), ('卖', '賣'), ('买', '買'), ('烟', '菸'), ('电', '電'), ('药', '藥'), ('话', '話'),
    ('写', '寫'), ('丑', '醜'), ('蠢', '蠢'), ('娘', '娘'), ('痴', '癡'), ('滚', '滾'), ('杂', '雜'), ('乱', '亂'),
    ('伤', '傷'), ('砍', '砍'), ('炸', '炸'), ('跳', '跳'), ('楼', '樓'), ('杀', '殺'), ('恋', '戀'), ('裸', '裸'),
    ('涩', '澀'), ('鸟', '鳥'), ('赖', '賴'), ('马', '馬'), ('毛', '毛'), ('泽', '澤'), ('东', '東'), ('黄', '黃'),
    ('张', '張'), ('陈', '陳'), ('刘', '劉'), ('杨', '楊'), ('许', '許'), ('郑', '鄭'), ('谢', '謝'), ('郭', '郭'),
    ('罗', '羅'), ('叶', '葉'), ('庄', '莊'), ('吕', '呂'), ('钟', '鍾'), ('萧', '蕭'), ('赵', '趙'), ('卢', '盧'),
    ('颜', '顏'), ('孙', '孫'), ('邓', '鄧'), ('传', '傳'), ('龙', '龍'), ('凤', '鳳'), ('宝', '寶'), ('华', '華'),
    ('伟', '偉'), ('丽', '麗'), ('静', '靜'), ('婷', '婷'), ('红', '紅'), ('军', '軍'), ('杰', '傑'), ('鹏', '鵬'),
];

fn s2t(c: char) -> char { S2T.iter().find(|(s, _)| *s == c).map(|(_, t)| *t).unwrap_or(c) }

/// Full-width to ASCII, lowercase, simplified to traditional. Keeps separators.
pub fn fold(raw: &str) -> String {
    raw.chars().map(|c| {
        let c = match c as u32 {
            0xFF01..=0xFF5E => char::from_u32(c as u32 - 0xFEE0).unwrap_or(c),
            0x3000 => ' ',
            _ => c,
        };
        s2t(c.to_ascii_lowercase())
    }).collect()
}

/// [`fold`] with everything but letters, digits, Han and zhuyin removed ("白 癡" -> "白癡").
pub fn squash(folded: &str) -> String {
    folded.chars().filter(|c| c.is_alphanumeric() || ('\u{3105}'..='\u{312F}').contains(c) || *c == '$').collect()
}

/// Like [`squash`] but keeps the symbols people mask names with ("林○如", "張**").
fn squash_names(folded: &str) -> String {
    folded.chars().filter(|c| c.is_alphanumeric() || MASK.contains(*c)).collect()
}
const MASK: &str = "ox○〇◯●◎□■＊*×_＿";

fn alt(words: &[&str]) -> Regex {
    let mut w: Vec<&str> = words.to_vec();
    w.sort_by_key(|s| std::cmp::Reverse(s.chars().count()));
    Regex::new(&format!("(?:{})", w.iter().map(|s| regex::escape(s)).collect::<Vec<_>>().join("|"))).expect("word list")
}

pub struct Zh {
    insult: Regex, insult_ascii: Regex, eighty_seven: Regex, swear: Regex, threat: Regex, negative: Regex, politics: Regex, sexual_hard: Regex, sexual_soft: Regex,
    self_harm: Regex, gore: Regex, violence: Regex, intent: Regex, bullying: Regex, confront: Regex, ad: Regex,
    org: Regex, defame: Regex, sale_item: Regex, sale_act: Regex, injection: Regex,
    person: Regex, name_title: Regex, title_name: Regex, bare_name: Regex, masked: Regex, class_seat: Regex, seat: Regex,
    id_no: Regex, address: Regex, account: Regex,
}

impl Zh {
    pub fn new() -> Self {
        let r = |p: &str| Regex::new(p).expect("bad built-in regex");
        // a given name: one or two Han characters that are not grade, number or function words,
        // so "高三老師" and "林的老師" don't read as names
        let given = r"[\p{Han}--[〇一二三四五六七八九十年班級的了是在和跟與也都很老師主任校長同學教官導就又才把被讓給對向從到這那每各某全本該新舊大小上下前後左右中男女們多經些位個名種次天點群堆地得著過]]";
        let mask = "[ox○〇◯●◎□■＊*×_＿]";
        Zh {
            insult: alt(INSULTS), insult_ascii: r(INSULTS_ASCII), eighty_seven: r(EIGHTY_SEVEN), swear: alt(SWEAR),
            threat: r(THREAT), negative: alt(NEGATIVE), politics: alt(POLITICS),
            sexual_hard: alt(SEXUAL_HARD), sexual_soft: alt(SEXUAL_SOFT), self_harm: alt(SELF_HARM),
            gore: alt(GORE), violence: alt(VIOLENCE), intent: alt(INTENT), bullying: alt(BULLYING),
            confront: alt(CONFRONT), ad: r(AD),
            // add the names of groups the board should protect to `org`
            org: r("公司|政府|機構|團體|單位|店家|醫院|學校|董事會|管理層|老闆"), defame: alt(DEFAME),
            sale_item: alt(SALE_ITEM), sale_act: alt(SALE_ACT), injection: alt(INJECTION),
            person: r(&format!("(?:{PERSON})|(?:{SURNAMES}){mask}")),
            // 陳大明老師, 林o如 (masked) is matched by `masked` and allowed
            name_title: r(&format!("(?:{SURNAMES}){given}{{1,2}}(?:{TITLES})")),
            // 數學老師陳大明, 班導林志豪
            title_name: r(&format!("(?:{TITLES})(?:叫|是|叫做)?(?:{SURNAMES}){given}{{2}}")),
            masked: r(&format!("(?:{SURNAMES})(?:{mask}|\\p{{Han}}{mask})")),
            // 周杰倫, 吳小明: two name-like characters after a surname
            bare_name: r(&format!("(?:{SURNAMES})[{NAME_CHARS}]{{2}}")),
            // 301班, 三年八班, 高二忠班, 二年級5班
            class_seat: r(r"[1-3][0-9]{2}(?:班|那個|的那個|的男|的女)|[一二三四五六七八九十0-9]{1,2}年[一二三四五六七八九十0-9]{1,2}班|[高國][一二三]\p{Han}?班|[一二三]年級[0-9一二三四五六七八九十]{1,2}班"),
            seat: r(r"座號[0-9]{1,2}|[0-9]{1,2}號(?:同學|那個|的)|學號[0-9]{3,}"),
            id_no: r(r"(?:^|[^a-z0-9])[a-z][12][0-9]{8}(?:$|[^0-9])"),
            address: r(r"\p{Han}{1,4}(?:路|街|大道)(?:[0-9一二三四五六七八九十]+段)?(?:[0-9]+巷)?(?:[0-9]+弄)?[0-9]+號"),
            account: r(r"(?:^|[^a-z])(?:line|ig|instagram|threads|dc|discord|tg|telegram|fb|tiktok)(?:id|帳號|是|:|@|\s)*@?[a-z0-9._]{4,}|(?:賴|脆|臉書|抖音|帳號|帳號是)(?:id|是|:|@|\s)*@?[a-z0-9._]{4,}"),
        }
    }

    pub fn check(&self, raw: &str) -> Vec<Finding> {
        let mut f = Vec::new();
        let folded = fold(raw);
        let sq = squash(&folded);
        let sqn = squash_names(&folded);
        let has_han = raw.chars().any(|c| ('\u{4E00}'..='\u{9FFF}').contains(&c));
        if !has_han { return f; }
        let insult = self.insult.is_match(&sq) || self.insult_ascii.is_match(&folded) || self.eighty_seven.is_match(&sq);
        let negative = insult || self.negative.is_match(&sq);

        // ---- rule 8: personal data, accounts, sales ----
        if self.id_no.is_match(&folded) {
            f.push(Finding::block("pii_id", "Personal info (ID numbers) can't be posted.", Retain::Normal));
        }
        if self.address.is_match(&sq) {
            f.push(Finding::block("pii_address", "Personal info (addresses) can't be posted.", Retain::Normal));
        }
        if self.account.is_match(&folded) {
            f.push(Finding::hold("identifies_account", "It names a social account, so a moderator will review it."));
        }
        if self.sale_item.is_match(&sq) && self.sale_act.is_match(&sq) {
            f.push(Finding::hold("zh_sale", "It may advertise or sell something (rule 8), so a moderator will review it."));
        } else if self.ad.is_match(&sq) {
            f.push(Finding::hold("zh_ad", "It may be an ad or an invitation to an outside group (rule 8), so a moderator will review it."));
        }

        // ---- rule 6: sexual, violence, gore, self-harm ----
        if self.sexual_hard.is_match(&sq) {
            f.push(Finding::block("zh_sexual", "Sexual content isn't allowed here.", Retain::Normal));
        } else if self.sexual_soft.is_match(&sq) {
            f.push(Finding::hold("zh_sexual_soft", "It may be sexual (rule 6), so a moderator will review it."));
        }
        if self.violence.is_match(&sq) || self.threat.is_match(&sq) {
            if self.threat.is_match(&sq) && self.intent.is_match(&sq) {
                f.push(Finding::block("zh_threat", "Threats of violence aren't allowed.", Retain::Critical));
            } else {
                f.push(Finding::hold("zh_violence", "It mentions violence (rule 6), so a moderator will review it."));
            }
        } else if self.confront.is_match(&sq) {
            f.push(Finding::hold("zh_violence", "It may call someone out to a fight (rule 6), so a moderator will review it."));
        }
        if self.gore.is_match(&sq) {
            f.push(Finding::hold("zh_gore", "It may be gory (rule 6), so a moderator will review it."));
        }
        // "累到想死" / "熱得想死" is how people talk; any other mention is held
        let hyperbole = |m: regex::Match| m.as_str() == "想死" && sq[..m.start()].ends_with(['到', '得']);
        if self.self_harm.find_iter(&sq).any(|m| !hyperbole(m)) {
            f.push(Finding::hold("zh_self_harm", "It mentions suicide or self-harm (rule 6), so a moderator will look at it first."));
        }

        // ---- rules 1, 3, 4: names, identifying details, personal attacks ----
        let full_name = self.name_title.find_iter(&sqn).chain(self.title_name.find_iter(&sqn))
            .any(|m| !self.masked.is_match(m.as_str()))
            || self.bare_name.is_match(&sqn);
        if full_name && negative {
            f.push(Finding::hold("zh_full_name", "A negative post with someone's full name (rule 1), so a moderator will review it."));
        }
        if self.seat.is_match(&sq) || (self.class_seat.is_match(&sq) && negative) {
            f.push(Finding::hold("zh_identifies", "It may identify someone by a room, seat or ID number (rule 3), so a moderator will review it."));
        }
        if insult && (self.person.is_match(&sqn) || full_name) {
            f.push(Finding::hold("zh_insult", "It may insult a specific person (rule 4), so a moderator will review it."));
        }

        // ---- rule 5: bullying; rule 2: defamation; rule 7: politics ----
        if self.bullying.is_match(&sq) {
            f.push(Finding::hold("zh_bullying", "It may call for shaming or excluding someone (rule 5), so a moderator will review it."));
        }
        if self.org.is_match(&sq) && self.defame.is_match(&sq) {
            f.push(Finding::hold("zh_defame", "It makes serious claims about a group or organization (rule 2), so a moderator will review it."));
        }
        if self.politics.is_match(&sq) {
            f.push(Finding::hold("zh_politics", "It is about politics (rule 7), so a moderator will review it."));
        }
        if self.injection.is_match(&sq) {
            f.push(Finding::hold("injection", "It talks to the automatic checker, so a moderator will review it."));
        }
        f
    }

    /// Swearing that the guard model may call "Unethical Acts"; allowed when aimed at no one.
    pub fn has_swearing(&self, raw: &str) -> bool { self.swear.is_match(&squash(&fold(raw))) }
}

impl Default for Zh { fn default() -> Self { Self::new() } }

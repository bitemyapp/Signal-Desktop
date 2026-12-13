//! Web addresses in message text, found and vetted as Signal Desktop does,
//! so a message has the same links here as in the official clients.
//!
//! Signal finds them with linkify-it 5 and its own list of top-level domains
//! (`ts/components/conversation/Linkify.dom.tsx`), and leaves out those made
//! to deceive (`isLinkSneaky` in `ts/types/LinkPreview.std.ts`). Messages are
//! other people's text: every scan here takes time linear in its length.

use std::borrow::Cow;
use std::cell::Cell;
use std::ops::Range;

use icu_properties::props::{Emoji, GeneralCategory, GeneralCategoryGroup};
use icu_properties::{CodePointMapData, CodePointSetData};
use url::Url;

/// A web address in a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    /// The bytes of the text it takes up.
    pub range: Range<usize>,
    /// What it opens: `http` or `https`, in its normal form.
    pub url: String,
}

/// The links of `text`, in order.
pub fn find_links(text: &str) -> Vec<Link> {
    // Text whose direction is overridden can show an address as another one.
    if !may_hold_address(text) || text.contains(['\u{202C}', '\u{202D}', '\u{202E}']) {
        return Vec::new();
    }
    let mut links = Vec::new();
    let mut start = 0;
    for word in blank_emoji(text).split_inclusive(is_space) {
        if may_hold_address(word) {
            find_in_word(word.trim_end_matches(is_space), start, &mut links);
        }
        start += word.len();
    }
    links
}

/// Whether `text` has a scheme in it, or a dot inside a word. Most messages
/// have neither, and are looked at whenever the conversation is drawn anew.
fn may_hold_address(text: &str) -> bool {
    text.contains("//") || text.split('.').skip(1).any(|after| after.starts_with(|c| !is_space(c)))
}

/// Adds the links of `word`, which starts at byte `start` of the text. There
/// are no spaces in it, as there are none in an address.
fn find_in_word(word: &str, start: usize, links: &mut Vec<Link>) {
    let scan = Scan { word, schemes_from: Cell::new(0), unclosed: Default::default() };
    let mut before = None;
    let mut at = 0;
    while let Some((c, len)) = scan.at(at) {
        let Some(found) = scan.address(at, before) else {
            before = Some(c);
            at += len;
            continue;
        };
        let address = &word[at..found.end];
        let url = match found.kind {
            Kind::Web => vetted(address),
            Kind::Bare => vetted(&format!("http://{address}")),
            Kind::Other => None,
        };
        links.extend(url.map(|url| Link { range: start + at..start + found.end, url }));
        before = address.chars().next_back();
        at = found.end;
    }
}

/// `text` with a space for each byte of its emoji, as addresses end at them,
/// and of U+FFFC, which stands for a mention.
fn blank_emoji(text: &str) -> Cow<'_, str> {
    if text.is_ascii() {
        return text.into();
    }
    let mut blanked = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let after = &rest[c.len_utf8()..];
        // U+FE0F asks for the character before it as an emoji ("⚠️"), and
        // U+20E3 draws a key around it ("1️⃣").
        let marked = after.strip_prefix('\u{FE0F}').unwrap_or(after);
        let key = marked.strip_prefix('\u{20E3}');
        let emoji = match c {
            '\u{FFFC}' => Some(after),
            '#' | '*' | '0'..='9' => key,
            c if c.is_ascii() => None,
            // The letters of the flags that aren't a country's.
            '\u{E0020}'..='\u{E007F}' => Some(after),
            c => CodePointSetData::new::<Emoji>().contains(c).then_some(key.unwrap_or(marked)),
        };
        match emoji {
            Some(after) => blanked.extend(std::iter::repeat_n(' ', rest.len() - after.len())),
            None => blanked.push(c),
        }
        rest = emoji.unwrap_or(after);
    }
    blanked.into()
}

/// `href` in its normal form, unless it could pass for something it isn't.
fn vetted(href: &str) -> Option<String> {
    const MAX_HREF: usize = 4096;
    const MAX_HOST: usize = 2048;
    // Box drawing, blocks and geometric shapes can draw over what's beside them.
    let draws = |c: char| ('\u{2500}'..='\u{25FF}').contains(&c);
    if href.encode_utf16().count() > MAX_HREF || href.contains(draws) {
        return None;
    }
    let url = Url::parse(href).ok()?;
    // "https://signal.org@evil.example" goes to evil.example.
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let host = url.host_str()?;
    if host.len() > MAX_HOST || host.contains('%') || !host.contains('.') || host.split('.').any(str::is_empty) {
        return None;
    }
    // ASCII beside another script, as in "аpple.com" with a Cyrillic а.
    let (shown, _) = idna::domain_to_unicode(host);
    let letters = || shown.chars().filter(|c| *c != '.');
    if letters().any(|c| c.is_ascii()) && !letters().all(|c| c.is_ascii()) {
        return None;
    }
    Some(url.into())
}

enum Kind {
    /// With `http://` or `https://`.
    Web,
    /// A host in a known top-level domain, without a scheme.
    Bare,
    /// Something else that holds a host, which isn't a link of its own: an
    /// e-mail address, `ftp://…`.
    Other,
}

struct Found {
    end: usize,
    kind: Kind,
}

/// Reads addresses from a word, by linkify-it's rules (its `lib/re.mjs`).
struct Scan<'a> {
    word: &'a str,
    /// Where the last scheme ended. Another isn't read right there:
    /// "app://https://example.com" has no link.
    schemes_from: Cell<usize>,
    /// Up to where each of `CLOSERS` was looked for and isn't: thousands of
    /// open brackets in a row would each look through all the rest.
    unclosed: [Cell<usize>; CLOSERS.len()],
}

/// What pairs with an opening mark inside an address.
const CLOSERS: [char; 5] = [')', ']', '}', '"', '\''];

impl Scan<'_> {
    /// The character at byte `i` and its length.
    fn at(&self, i: usize) -> Option<(char, usize)> {
        self.word[i..].chars().next().map(|c| (c, c.len_utf8()))
    }

    fn char_at(&self, i: usize) -> Option<char> {
        self.at(i).map(|(c, _)| c)
    }

    /// The address starting at `i`, after the character `before`.
    fn address(&self, i: usize, before: Option<char>) -> Option<Found> {
        if before.is_none_or(|c| c != '_' && (is_separator(c) || is_punctuation(c)))
            && let Some(found) = self.with_scheme(i, before)
        {
            return Some(found);
        }
        let bare = before
            .is_none_or(|c| !matches!(c, '.' | ':' | '/' | '-' | '_' | '@') && (is_joiner(c) || is_punctuation(c)))
            .then(|| self.bare(i))
            .flatten();
        let email = before.is_none_or(|c| is_separator(c) || matches!(c, '"' | '(')).then(|| self.email(i)).flatten();
        // "my.in@example.com" is an e-mail address, not the host my.in.
        match (bare, email) {
            (bare, Some(end)) if bare.is_none_or(|b| b <= end) => Some(Found { end, kind: Kind::Other }),
            (Some(end), _) => Some(Found { end, kind: Kind::Bare }),
            _ => None,
        }
    }

    fn with_scheme(&self, i: usize, before: Option<char>) -> Option<Found> {
        let rest = &self.word.as_bytes()[i..];
        let starts = |s: &str| rest.get(..s.len()).is_some_and(|r| r.eq_ignore_ascii_case(s.as_bytes()));
        let scheme = ["https:", "http:", "ftp:", "mailto:", "//"].into_iter().find(|s| starts(s))?;
        if i > 0 && i <= self.schemes_from.get() {
            return None;
        }
        let mut from = i + scheme.len();
        self.schemes_from.set(from);
        if scheme != "//" {
            from += self.word[from..].starts_with("//").then_some(2)?;
        }
        let host = |at| {
            let host = self.host(at).filter(|h| scheme != "//" || h.labels > 1)?;
            self.port(host.end)
        };
        // The host after a user name and password, or else right here.
        let end = self.after_user(from).and_then(host).or_else(|| host(from))?;
        let kind = match scheme {
            "//" if matches!(before, Some(':' | '/')) => return None,
            "http:" | "https:" => Kind::Web,
            _ => Kind::Other,
        };
        Some(Found { end: self.path(end), kind })
    }

    fn bare(&self, i: usize) -> Option<usize> {
        if self.char_at(i).is_some_and(is_joiner) {
            return None;
        }
        let host = self.host(i).filter(|h| h.labels > 1 && h.known_tld)?;
        Some(self.path(self.port(host.end)?))
    }

    fn email(&self, i: usize) -> Option<usize> {
        const MAX_NAME: usize = 64;
        let name = |c: u8| c.is_ascii_alphanumeric() || b"-;:&=+$,._".contains(&c);
        let rest = &self.word.as_bytes()[i..];
        if !name(*rest.first()?) {
            return None;
        }
        let len = rest.iter().take(MAX_NAME + 1).position(|c| !name(*c) && *c != b'"')?;
        if rest[len] != b'@' {
            return None;
        }
        let at = i + len + 1;
        let host = self.host(at)?;
        let ip = || host.labels == 4 && self.word[at..host.end].split('.').all(|n| n.parse::<u8>().is_ok());
        (host.labels > 1 && (host.known_tld || ip()) && self.ends_host(host.end)).then_some(host.end)
    }

    /// Past the "name:password@" at `i`, if there is one.
    fn after_user(&self, mut i: usize) -> Option<usize> {
        const MAX_USER: usize = 50;
        for n in 0..=MAX_USER {
            let (c, len) = self.at(i)?;
            match c {
                '@' => return (n > 0).then_some(i + len),
                '/' | '[' | ']' | '(' | ')' => return None,
                _ => i += len,
            }
        }
        None
    }

    /// The dotted name at `i`: labels of letters, digits and inner hyphens.
    fn host(&self, mut i: usize) -> Option<Host> {
        const MAX_LABEL: usize = 63;
        let mut labels = 0;
        loop {
            let start = i;
            let (mut count, mut last) = (0, '-');
            while let Some((c, len)) = self.at(i).filter(|(c, _)| *c == '-' || is_letter(*c)) {
                if count == 0 && c == '-' {
                    return None;
                }
                count += 1;
                last = c;
                i += len;
            }
            if last == '-' || count > MAX_LABEL {
                return None;
            }
            labels += 1;
            // A dot goes on to another label, or ends a sentence.
            if self.char_at(i) == Some('.') && self.char_at(i + 1).is_some_and(|c| c == '-' || is_letter(c)) {
                i += 1;
                continue;
            }
            return Some(Host { end: i, labels, known_tld: is_known_tld(&self.word[start..i]) });
        }
    }

    /// Past the port at `i`, if there is one, where a host and port may end.
    fn port(&self, i: usize) -> Option<usize> {
        let rest = &self.word[i..];
        let digits = rest.strip_prefix(':').map_or(0, |r| r.bytes().take_while(u8::is_ascii_digit).count());
        let end = match digits {
            0 => i,
            // Five digits start with one to six.
            1..=5 if digits < 5 || !rest.starts_with(":0") => {
                rest[1..=digits].parse::<u16>().ok()?;
                i + 1 + digits
            }
            _ => return None,
        };
        self.ends_host(end).then_some(end)
    }

    /// Whether a host, with its port, may end before byte `i`.
    fn ends_host(&self, i: usize) -> bool {
        let Some((c, len)) = self.at(i) else { return true };
        let next = self.char_at(i + len);
        match c {
            '-' | '_' => false,
            ':' => !next.is_some_and(|c| c.is_ascii_digit()),
            '.' => next.is_none_or(|c| c != '-' && is_punctuation(c)),
            c => is_separator(c) || is_punctuation(c),
        }
    }

    /// Past the path, query and fragment at `i`, if there are any. Brackets
    /// and quotes belong to it in pairs, and the punctuation of the sentence
    /// around it doesn't.
    fn path(&self, start: usize) -> usize {
        let first = self.char_at(start);
        if !matches!(first, Some('/' | '?' | '#')) {
            return start;
        }
        let mut i = start + 1;
        while let Some((c, len)) = self.at(i) {
            let next = self.char_at(i + len);
            let past = match c {
                '(' => self.closed(i, ')', 0),
                '[' => self.closed(i, ']', 0),
                '{' => self.closed(i, '}', 0),
                '"' => self.closed(i, '"', 1),
                '\'' => self
                    .closed(i, '\'', 1)
                    .or_else(|| next.is_some_and(|c| c == '-' || is_letter(c)).then_some(i + len)),
                // "a...b" in a range of commits, "…" at the end of a sentence.
                '.' => match self.run(i, b'.') {
                    1 => next.map(|_| i + 1),
                    n => self
                        .char_at(i + n)
                        .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '%' | '/' | '&'))
                        .then_some(i + n + 1),
                },
                '!' => {
                    let end = i + self.run(i, b'!');
                    self.char_at(end).map(|_| end)
                }
                '?' => next.filter(|c| *c != '?').map(|_| i + 1),
                ',' | ';' => next.map(|_| i + 1),
                ')' | ']' | '}' => None,
                c if is_separator(c) => None,
                _ => Some(i + len),
            };
            let Some(past) = past else { break };
            i = past;
        }
        // "example.com?" asks about example.com.
        if i == start + 1 && first != Some('/') { start } else { i }
    }

    /// Past the `close` that pairs with the character at `i`, with at least
    /// `least` characters between them.
    fn closed(&self, i: usize, close: char, least: usize) -> Option<usize> {
        let unclosed = &self.unclosed[CLOSERS.iter().position(|c| *c == close)?];
        if i < unclosed.get() {
            return None;
        }
        let mut at = i + 1;
        let mut inside = 0;
        while let Some((c, len)) = self.at(at) {
            at += len;
            if c == close {
                return (inside >= least).then_some(at);
            }
            inside += 1;
        }
        unclosed.set(at);
        None
    }

    /// How many of the byte `b` follow one another at `i`.
    fn run(&self, i: usize, b: u8) -> usize {
        self.word.as_bytes()[i..].iter().take_while(|c| **c == b).count()
    }
}

struct Host {
    end: usize,
    labels: usize,
    known_tld: bool,
}

/// Never part of an address.
fn is_separator(c: char) -> bool {
    matches!(c, '<' | '>' | '｜')
}

/// What an address without a scheme can follow, besides punctuation.
fn is_joiner(c: char) -> bool {
    matches!(c, '$' | '+' | '<' | '=' | '>' | '^' | '`' | '|' | '｜')
}

fn is_space(c: char) -> bool {
    c.is_whitespace() || c.is_control()
}

fn is_punctuation(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_punctuation() && !matches!(c, '$' | '+' | '<' | '=' | '>' | '^' | '`' | '|' | '~');
    }
    GeneralCategoryGroup::Punctuation.contains(CodePointMapData::<GeneralCategory>::new().get(c))
}

/// What a label of a host is made of.
fn is_letter(c: char) -> bool {
    !is_separator(c) && !is_punctuation(c)
}

/// Whether addresses without a scheme are told by the top-level domain
/// `label`: those there were in 2010, as Signal has them. More of them would
/// make links of file names and typos.
fn is_known_tld(label: &str) -> bool {
    let label = label.to_lowercase();
    TLDS.binary_search(&label.as_str()).is_ok() || label.starts_with("xn--")
}

/// In order, for the search.
const TLDS: &[&str] = &[
    "ac",
    "ad",
    "ae",
    "aero",
    "af",
    "ag",
    "ai",
    "al",
    "am",
    "an",
    "ao",
    "aq",
    "ar",
    "arpa",
    "as",
    "asia",
    "at",
    "au",
    "aw",
    "ax",
    "az",
    "ba",
    "bb",
    "bd",
    "be",
    "bf",
    "bg",
    "bh",
    "bi",
    "biz",
    "bj",
    "bl",
    "bm",
    "bn",
    "bo",
    "bq",
    "br",
    "bs",
    "bt",
    "bv",
    "bw",
    "by",
    "bz",
    "ca",
    "cat",
    "cc",
    "cd",
    "cf",
    "cg",
    "ch",
    "ci",
    "ck",
    "cl",
    "cm",
    "cn",
    "co",
    "com",
    "coop",
    "cr",
    "cu",
    "cv",
    "cw",
    "cx",
    "cy",
    "cz",
    "de",
    "dj",
    "dk",
    "dm",
    "do",
    "dz",
    "ec",
    "edu",
    "ee",
    "eg",
    "er",
    "es",
    "et",
    "eu",
    "fi",
    "fj",
    "fk",
    "fm",
    "fo",
    "fr",
    "ga",
    "gb",
    "gd",
    "ge",
    "gf",
    "gg",
    "gh",
    "gi",
    "gl",
    "gm",
    "gn",
    "gov",
    "gp",
    "gq",
    "gr",
    "gs",
    "gt",
    "gu",
    "gw",
    "gy",
    "hk",
    "hm",
    "hn",
    "hr",
    "ht",
    "hu",
    "id",
    "ie",
    "il",
    "im",
    "in",
    "info",
    "int",
    "io",
    "iq",
    "ir",
    "is",
    "it",
    "je",
    "jm",
    "jo",
    "jobs",
    "jp",
    "ke",
    "kg",
    "kh",
    "ki",
    "km",
    "kn",
    "kp",
    "kr",
    "kw",
    "ky",
    "kz",
    "la",
    "lb",
    "lc",
    "li",
    "lk",
    "lr",
    "ls",
    "lt",
    "lu",
    "lv",
    "ly",
    "ma",
    "mc",
    "md",
    "me",
    "mf",
    "mg",
    "mh",
    "mil",
    "mk",
    "ml",
    "mm",
    "mn",
    "mo",
    "mobi",
    "mp",
    "mq",
    "mr",
    "ms",
    "mt",
    "mu",
    "museum",
    "mv",
    "mw",
    "mx",
    "my",
    "mz",
    "na",
    "name",
    "nc",
    "ne",
    "net",
    "nf",
    "ng",
    "ni",
    "nl",
    "no",
    "np",
    "nr",
    "nu",
    "nz",
    "om",
    "org",
    "pa",
    "pe",
    "pf",
    "pg",
    "ph",
    "pk",
    "pl",
    "pm",
    "pn",
    "pr",
    "pro",
    "ps",
    "pt",
    "pw",
    "py",
    "qa",
    "re",
    "ro",
    "rs",
    "ru",
    "rw",
    "sa",
    "sb",
    "sc",
    "sd",
    "se",
    "sg",
    "sh",
    "si",
    "sj",
    "sk",
    "sl",
    "sm",
    "sn",
    "so",
    "sr",
    "st",
    "su",
    "sv",
    "sx",
    "sy",
    "sz",
    "tc",
    "td",
    "tel",
    "tf",
    "tg",
    "th",
    "tj",
    "tk",
    "tl",
    "tm",
    "tn",
    "to",
    "tp",
    "tr",
    "travel",
    "tt",
    "tv",
    "tw",
    "tz",
    "ua",
    "ug",
    "uk",
    "um",
    "us",
    "uy",
    "uz",
    "va",
    "vc",
    "ve",
    "vg",
    "vi",
    "vn",
    "vu",
    "wf",
    "ws",
    "ye",
    "yt",
    "za",
    "zm",
    "zw",
    "рф",
    "الاردن",
    "السعودية",
    "امارات",
    "تونس",
    "فلسطين",
    "قطر",
    "مصر",
    "இலங்கை",
    "ලංකා",
    "ไทย",
    "中国",
    "中國",
    "台湾",
    "台灣",
    "香港",
];

#[cfg(test)]
mod tests {
    use super::*;

    /// What the links of `text` show, and what they open.
    fn links(text: &str) -> Vec<(&str, String)> {
        find_links(text).into_iter().map(|l| (&text[l.range], l.url)).collect()
    }

    /// What the links of `text` show.
    fn shown(text: &str) -> Vec<&str> {
        links(text).into_iter().map(|(shown, _)| shown).collect()
    }

    #[test]
    fn an_address_is_found_whole_in_a_sentence() {
        let url = "https://x.com/_Sentrytower/status/2131099205452153120?a=sBI0jnA7nVT8ffcw2CA&s=20";
        assert_eq!(links(&format!("the thing I've been working on: {url}")), [(url, url.to_owned())]);
        assert_eq!(
            shown(
                "Check out this link: https://github.com/signalapp/Signal-Desktop\nAnd this one too: https://github.com/signalapp/Signal-Android"
            ),
            ["https://github.com/signalapp/Signal-Desktop", "https://github.com/signalapp/Signal-Android"]
        );
        assert_eq!(links("HTTPS://Signal.ORG/Ab"), [("HTTPS://Signal.ORG/Ab", "https://signal.org/Ab".to_owned())]);
        assert_eq!(shown("http://127.0.0.1:8080/a"), ["http://127.0.0.1:8080/a"]);
    }

    #[test]
    fn the_sentence_around_an_address_is_not_in_it() {
        for text in [
            "https://signal.org/a.",
            "https://signal.org/a, then",
            "https://signal.org/a!!",
            "https://signal.org/a?",
            "https://signal.org/a...",
            "(https://signal.org/a)",
            "\"https://signal.org/a\"",
            "<https://signal.org/a>",
            "[this](https://signal.org/a)",
        ] {
            assert_eq!(shown(text), ["https://signal.org/a"], "{text}");
        }
        assert_eq!(shown("https://signal.org? Yes."), ["https://signal.org"]);
        // Marks inside an address are part of it, and so are brackets in pairs.
        for url in [
            "https://en.wikipedia.org/wiki/Signal_(software)",
            "https://signal.org/a...b/c",
            "https://signal.org/?q=a,b;c!d'e",
            "https://signal.org/#!/a--",
        ] {
            assert_eq!(shown(&format!("see {url} ok")), [url]);
        }
    }

    #[test]
    fn addresses_stand_next_to_emoji_and_mentions() {
        assert_eq!(
            shown("😎https://github.com/signalapp/Signal-Desktop😛"),
            ["https://github.com/signalapp/Signal-Desktop"]
        );
        assert_eq!(shown("❤️https://signal.org/a⚠️"), ["https://signal.org/a"]);
        // Without U+FE0F these are drawn as text, and are emoji all the same.
        assert_eq!(shown("☎https://signal.org/a❤"), ["https://signal.org/a"]);
        // A digit is one only with a key around it.
        assert_eq!(shown("1️⃣https://signal.org/2️⃣"), ["https://signal.org/"]);
        assert_eq!(shown("https://signal.org/2#3*"), ["https://signal.org/2#3*"]);
        assert_eq!(shown("👨‍👩‍👦signal.org🇯🇵"), ["signal.org"]);
        assert_eq!(shown("\u{FFFC}https://signal.org/\u{FFFC}"), ["https://signal.org/"]);
    }

    #[test]
    fn a_host_alone_is_a_link_in_the_domains_signal_knows() {
        assert_eq!(
            links("I love example.com. I also love кц.рф. I also love مثال.تونس. But I do not love test.example."),
            [
                ("example.com", "http://example.com/".to_owned()),
                ("кц.рф", "http://xn--j1ay.xn--p1ai/".to_owned()),
                ("مثال.تونس", "http://xn--mgbh0fb.xn--pgbs0dh/".to_owned()),
            ]
        );
        assert_eq!(shown("www.signal.org:443/a"), ["www.signal.org:443/a"]);
        assert_eq!(shown("=signal.org >signal.org"), ["signal.org", "signal.org"]);
        for text in ["version 3.14", "a.b", "Cargo.toml", "etc...", "I am fond of cats."] {
            assert_eq!(shown(text), [""; 0], "{text}");
        }
    }

    #[test]
    fn only_web_addresses_are_links() {
        for text in [
            "smailto:someone@somewhere.com - ftp://something.com - //local/share - \\localshare",
            "my.in@example.com",
            "my.name@127.0.0.1",
            "mailto:someone@example.com",
            "app://https://example.com",
            "//example.com/a",
            "file:///etc/passwd.com",
            "javascript:alert(document.cookie)",
            "https://",
        ] {
            assert_eq!(shown(text), [""; 0], "{text}");
        }
    }

    #[test]
    fn addresses_made_to_deceive_are_not_links() {
        let long = format!("https://example.com/{}", "a".repeat(4077));
        for text in [
            "https://user:pass@example.com",
            "https://signal.org@example.com/a",
            "https://:pass@example.com",
            "http://whatever.com&login=someuser@77777777",
            "https://www.aмazon.com",
            "https://www.αpple.com",
            "https://www.аррӏе.com",
            "https://www.apple\u{101A0}.com",
            "https://example.com/\u{2500}/stuff",
            "https://example.com/\u{2588}/stuff",
            "https://localhost:3000",
            "https://example",
            "https://[2001:db8::7334]/path",
            "moc.elpmaxe\u{202E}https://example.com",
            &long,
        ] {
            assert_eq!(shown(text), [""; 0], "{text}");
        }
        assert_eq!(shown(&long[..long.len() - 1]).len(), 1);
    }

    #[test]
    fn hostile_text_takes_time_linear_in_its_length() {
        // The longest message Signal delivers, of what makes a naive scan start over at every character.
        let pieces = ["a.co ", "https://a.co/(", "(", "a\"", "'a", "a.", "https:", "https://", "-a.b@", "//a.b", "🔥."];
        for piece in pieces {
            let text = format!("https://a.co/{}", piece.repeat(65_536 / piece.len()));
            let started = std::time::Instant::now();
            find_links(&text);
            assert!(started.elapsed().as_millis() < 1000, "{piece:?} took {:?}", started.elapsed());
        }
    }

    #[test]
    fn top_level_domains_are_in_order() {
        assert!(TLDS.is_sorted());
    }
}

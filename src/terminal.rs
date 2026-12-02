use std::ffi::OsStr;
use std::io::{self, IsTerminal};

#[derive(Clone, Copy)]
pub enum Language {
    C,
    Ir,
    Disassembly,
}

#[derive(Clone, Copy)]
pub struct Terminal {
    interactive: bool,
    color: bool,
}

impl Terminal {
    pub fn stdout() -> Self {
        Self::detect(io::stdout().is_terminal())
    }

    pub fn stderr() -> Self {
        Self::detect(io::stderr().is_terminal())
    }

    fn detect(interactive: bool) -> Self {
        Self::new(
            interactive,
            std::env::var_os("NO_COLOR").as_deref(),
            std::env::var_os("TERM").as_deref(),
        )
    }

    fn new(interactive: bool, no_color: Option<&OsStr>, term: Option<&OsStr>) -> Self {
        Self {
            interactive,
            color: interactive
                && no_color.is_none_or(OsStr::is_empty)
                && term != Some(OsStr::new("dumb")),
        }
    }

    pub fn interactive(self) -> bool {
        self.interactive
    }

    fn paint(self, text: &str, style: &str) -> String {
        if self.color && !text.is_empty() {
            format!("\x1b[{style}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }

    pub fn heading(self, text: &str) -> String {
        self.paint(text, "1")
    }

    pub fn muted(self, text: &str) -> String {
        self.paint(text, "2")
    }

    pub fn address(self, text: &str) -> String {
        self.paint(text, "36")
    }

    pub fn success(self, text: &str) -> String {
        self.paint(text, "32")
    }

    pub fn warning(self, text: &str) -> String {
        self.paint(text, "33")
    }

    pub fn error(self, text: &str) -> String {
        self.paint(text, "1;31")
    }

    pub fn block(self, title: &str, metadata: &str, text: &str, language: Language) -> String {
        if !self.interactive {
            return text.to_owned();
        }
        format!(
            "{}\n{}\n\n{}{}",
            self.heading(title),
            self.muted(metadata),
            self.code(text, language),
            if text.ends_with('\n') { "\n" } else { "\n\n" },
        )
    }

    fn code(self, text: &str, language: Language) -> String {
        if !self.color {
            return text.to_owned();
        }
        if matches!(language, Language::Disassembly) {
            return self.disassembly(text);
        }
        let mut out = String::with_capacity(text.len());
        let mut index = 0;
        while index < text.len() {
            let rest = &text[index..];
            let first = rest.chars().next().expect("remaining text");
            let (length, style) = if rest.starts_with("/*") {
                (rest.find("*/").map_or(rest.len(), |end| end + 2), Some("2"))
            } else if rest.starts_with("//") {
                (rest.find('\n').unwrap_or(rest.len()), Some("2"))
            } else if matches!(first, '\'' | '"') {
                (quoted(rest, first), Some("32"))
            } else if first.is_ascii_digit() {
                (
                    rest.find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.')
                        .unwrap_or(rest.len()),
                    Some("35"),
                )
            } else if first.is_ascii_alphabetic() || first == '_' {
                let length = rest
                    .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .unwrap_or(rest.len());
                (length, keyword(&rest[..length], language))
            } else {
                (first.len_utf8(), None)
            };
            let token = &rest[..length];
            match style {
                Some(style) => out.push_str(&self.paint(token, style)),
                None => out.push_str(token),
            }
            index += length;
        }
        out
    }

    fn disassembly(self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        for line in text.split_inclusive('\n') {
            let mut index = 0;
            let address_end = line.find(char::is_whitespace).unwrap_or(line.len());
            if line.starts_with("0x")
                && address_end > 2
                && line[2..address_end]
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit())
            {
                out.push_str(&self.address(&line[..address_end]));
                index = address_end;
            }
            if line[index..].trim_start().starts_with("(undecodable:") {
                out.push_str(&line[index..]);
                continue;
            }
            let mut mnemonic = true;
            while index < line.len() {
                let rest = &line[index..];
                let first = rest.chars().next().expect("remaining line");
                let (length, style) = if rest.starts_with(';') || rest.starts_with("//") {
                    (rest.find('\n').unwrap_or(rest.len()), Some("2"))
                } else if matches!(first, '\'' | '"') {
                    mnemonic = false;
                    (quoted(rest, first), Some("32"))
                } else if let Some((length, number)) = assembly_number(rest) {
                    mnemonic = false;
                    (length, number.then_some("35"))
                } else if assembly_word(first) {
                    let length = rest
                        .char_indices()
                        .skip(1)
                        .find(|&(_, ch)| !assembly_word(ch))
                        .map_or(rest.len(), |(index, _)| index);
                    let word = &rest[..length];
                    let style = if mnemonic
                        && word
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.')
                    {
                        if matches!(
                            word,
                            "lock"
                                | "rep"
                                | "repe"
                                | "repz"
                                | "repne"
                                | "repnz"
                                | "xacquire"
                                | "xrelease"
                                | "bnd"
                                | "notrack"
                        ) {
                            Some("2")
                        } else {
                            mnemonic = false;
                            Some(assembly_mnemonic(word, &rest[length..]))
                        }
                    } else {
                        mnemonic = false;
                        (!line[..index].ends_with(':') && assembly_register(word)).then_some("36")
                    };
                    (length, style)
                } else {
                    (first.len_utf8(), None)
                };
                let token = &rest[..length];
                match style {
                    Some(style) => out.push_str(&self.paint(token, style)),
                    None => out.push_str(token),
                }
                index += length;
            }
        }
        out
    }
}

fn assembly_word(character: char) -> bool {
    character.is_ascii_alphanumeric()
        || matches!(character, '_' | '.' | '@' | '$' | '#' | '%')
        || (!character.is_ascii() && !character.is_whitespace())
}

fn assembly_mnemonic(word: &str, operands: &str) -> &'static str {
    match word {
        "call" | "callq" | "bl" | "blr" => "1;35",
        "ret" | "retq" | "retf" | "iret" | "iretd" | "iretq" | "retaa" | "retab" => "1;34",
        "b" | "br" | "cbz" | "cbnz" | "tbz" | "tbnz" | "loop" | "loope" | "loopne" | "loopz"
        | "loopnz" => "34",
        _ if word.starts_with('j') || word.starts_with("b.") => "34",
        "push" | "pop" | "ldr" | "ldrb" | "ldrh" | "ldrsb" | "ldrsh" | "ldrsw" | "ldur"
        | "ldurb" | "ldurh" | "ldursb" | "ldursh" | "ldursw" | "ldp" | "ldpsw" | "ldnp"
        | "ldar" | "ldarb" | "ldarh" | "ldxr" | "ldxrb" | "ldxrh" | "ldaxr" | "ldaxrb"
        | "ldaxrh" | "str" | "strb" | "strh" | "stur" | "sturb" | "sturh" | "stp" | "stnp"
        | "stlr" | "stlrb" | "stlrh" | "stxr" | "stxrb" | "stxrh" | "stlxr" | "stlxrb"
        | "stlxrh" => "33",
        _ if (word.starts_with("mov") || word.starts_with("vmov")) && assembly_memory(operands) => {
            "33"
        }
        _ => "1",
    }
}

fn assembly_memory(mut text: &str) -> bool {
    while let Some(first) = text.chars().next() {
        if first == '[' {
            return true;
        }
        if first == ';' || text.starts_with("//") {
            return false;
        }
        let length = if matches!(first, '\'' | '"') {
            quoted(text, first)
        } else {
            first.len_utf8()
        };
        text = &text[length..];
    }
    false
}

fn assembly_register(word: &str) -> bool {
    fn numbered(word: &str, prefix: &str, limit: u8) -> bool {
        word.strip_prefix(prefix).is_some_and(|digits| {
            !digits.is_empty()
                && (digits.len() == 1 || !digits.starts_with('0'))
                && digits.parse::<u8>().is_ok_and(|index| index <= limit)
        })
    }
    let word = word.strip_prefix('%').unwrap_or(word);
    if matches!(
        word,
        "rax"
            | "rbx"
            | "rcx"
            | "rdx"
            | "rsi"
            | "rdi"
            | "rbp"
            | "rsp"
            | "rip"
            | "eax"
            | "ebx"
            | "ecx"
            | "edx"
            | "esi"
            | "edi"
            | "ebp"
            | "esp"
            | "eip"
            | "ax"
            | "bx"
            | "cx"
            | "dx"
            | "si"
            | "di"
            | "bp"
            | "sp"
            | "ip"
            | "al"
            | "ah"
            | "bl"
            | "bh"
            | "cl"
            | "ch"
            | "dl"
            | "dh"
            | "sil"
            | "dil"
            | "bpl"
            | "spl"
            | "cs"
            | "ds"
            | "es"
            | "fs"
            | "gs"
            | "ss"
            | "wsp"
            | "xzr"
            | "wzr"
            | "fp"
            | "lr"
    ) {
        return true;
    }
    const NUMBERED: [(&str, u8); 14] = [
        ("xmm", 31),
        ("ymm", 31),
        ("zmm", 31),
        ("mm", 7),
        ("k", 7),
        ("x", 30),
        ("w", 30),
        ("q", 31),
        ("d", 31),
        ("s", 31),
        ("h", 31),
        ("b", 31),
        ("z", 31),
        ("p", 15),
    ];
    if NUMBERED
        .iter()
        .any(|(prefix, limit)| numbered(word, prefix, *limit))
    {
        return true;
    }
    let extended = word.strip_suffix(['b', 'w', 'd']).unwrap_or(word);
    if extended.strip_prefix('r').is_some_and(|digits| {
        digits
            .parse::<u8>()
            .is_ok_and(|index| (8..=15).contains(&index))
            && !digits.starts_with('0')
    }) {
        return true;
    }
    let (base, arrangement) = word
        .split_once('.')
        .map_or((word, None), |(base, suffix)| (base, Some(suffix)));
    numbered(base, "v", 31)
        && arrangement.is_none_or(|suffix| {
            matches!(
                suffix,
                "b" | "h" | "s" | "d" | "8b" | "16b" | "4h" | "8h" | "2s" | "4s" | "1d" | "2d"
            )
        })
}

fn assembly_number(text: &str) -> Option<(usize, bool)> {
    let marker = usize::from(text.starts_with(['#', '$']));
    let sign = usize::from(text[marker..].starts_with(['+', '-']));
    let start = marker + sign;
    let Some(first_byte) = text.as_bytes().get(start) else {
        return None;
    };
    if !first_byte.is_ascii_digit() {
        return None;
    }
    let length = text[start..]
        .find(|ch: char| !assembly_word(ch))
        .map_or(text.len(), |end| start + end);
    let value = &text[start..length];
    let hexadecimal = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .or_else(|| value.strip_suffix(['h', 'H']));
    let number = match hexadecimal {
        Some(digits) => !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_hexdigit()),
        None => value.parse::<f64>().is_ok(),
    };
    Some((length, number))
}

fn quoted(text: &str, quote: char) -> usize {
    let mut escaped = false;
    for (index, ch) in text.char_indices().skip(1) {
        if escaped {
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == quote {
            return index + ch.len_utf8();
        }
    }
    text.len()
}

fn keyword(word: &str, language: Language) -> Option<&'static str> {
    match language {
        Language::C => match word {
            "if" | "else" | "for" | "while" | "do" | "switch" | "case" | "default" | "break"
            | "continue" | "goto" | "return" | "sizeof" => Some("34"),
            "bool" | "char" | "short" | "int" | "long" | "float" | "double" | "void" | "signed"
            | "unsigned" | "const" | "struct" | "union" | "enum" | "typedef" => Some("36"),
            _ if word.ends_with("_t") => Some("36"),
            _ => None,
        },
        Language::Ir => match word {
            "fn" | "br" | "brif" | "ret" | "call" | "select" | "switch" => Some("34"),
            "unsupported" => Some("33"),
            _ => None,
        },
        Language::Disassembly => None,
    }
}

#[cfg(test)]
mod tests;

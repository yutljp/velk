use super::*;

fn uncolored(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.next() == Some('[') {
            for ch in chars.by_ref() {
                if ch == 'm' {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[test]
fn color_requires_a_terminal_and_respects_standard_suppression() {
    assert!(Terminal::new(true, None, None).color);
    assert!(Terminal::new(true, Some(OsStr::new("")), None).color);
    for terminal in [
        Terminal::new(false, None, None),
        Terminal::new(true, Some(OsStr::new("1")), None),
        Terminal::new(true, Some(OsStr::new("0")), None),
        Terminal::new(true, None, Some(OsStr::new("dumb"))),
    ] {
        assert!(!terminal.color);
        assert_eq!(terminal.error("error:"), "error:");
    }
}

#[test]
fn code_coloring_preserves_text_and_quoted_or_commented_tokens() {
    let terminal = Terminal::new(true, None, None);
    let code = "/* return 0x1\nπ */\nint32_t f(void) {\n    const char *s = \"return \\\"/* 0x2\";\n    return '\\'' + 0x3; // if 7\n}\n";
    let colored = terminal.code(code, Language::C);
    assert_eq!(uncolored(&colored), code);
    assert!(colored.contains("\x1b[2m/* return 0x1\nπ */\x1b[0m"));
    assert!(colored.contains("\x1b[32m\"return \\\"/* 0x2\"\x1b[0m"));
    assert!(colored.contains("\x1b[34mreturn\x1b[0m"));
    assert!(colored.contains("\x1b[35m0x3\x1b[0m"));
    for language in [Language::C, Language::Ir, Language::Disassembly] {
        for code in ["", "ret #0xff\n", "0x10          ret\n", "\tπ + 0.5"] {
            assert_eq!(uncolored(&terminal.code(code, language)), code);
            assert_eq!(Terminal::new(false, None, None).code(code, language), code);
        }
    }
}

#[test]
fn disassembly_distinguishes_control_flow_memory_and_registers() {
    let terminal = Terminal::new(true, None, None);
    let code = concat!(
        "0x10          call 0x20\n",
        "0x14          je 0x30\n",
        "0x18          ret\n",
        "0x1c          mov rax,[rbx+8]\n",
        "0x20          lea rax,[rbx+8]\n",
        "0x24          std\n",
        "0x28          lock add qword ptr [rax],1\n",
        "0x2c          b.eq 0x40\n",
        "0x30          ldp x29,x30,[sp],#0x10\n",
        "0x34          fadd v0.4s,v1.4s,v2.4s\n",
    );
    let colored = terminal.code(code, Language::Disassembly);
    assert_eq!(uncolored(&colored), code);
    for (token, style) in [
        ("0x10", "36"),
        ("call", "1;35"),
        ("je", "34"),
        ("ret", "1;34"),
        ("mov", "33"),
        ("ldp", "33"),
        ("b.eq", "34"),
        ("lea", "1"),
        ("std", "1"),
        ("lock", "2"),
        ("add", "1"),
        ("rax", "36"),
        ("x29", "36"),
        ("v0.4s", "36"),
        ("#0x10", "35"),
    ] {
        assert!(
            colored.contains(&format!("\x1b[{style}m{token}\x1b[0m")),
            "{token}"
        );
    }
    assert!(!colored.contains("\x1b[33mlea\x1b[0m"));
    assert!(!colored.contains("\x1b[33mstd\x1b[0m"));
    for code in ["0x10 mov rax,rbx ; [x0]", "0x10 mov rax,\"[x0]\""] {
        let colored = terminal.code(code, Language::Disassembly);
        assert_eq!(uncolored(&colored), code);
        assert!(colored.contains("\x1b[1mmov\x1b[0m"));
    }
}

#[test]
fn assembly_operands_keep_quotes_comments_and_symbol_boundaries() {
    let terminal = Terminal::new(true, None, None);
    let code = concat!(
        "0x10 mov %rax,$-0x1 ; x0 #2 π\n",
        "0x14 ldr x0,[x1,#0x8] // rax 0xff\n",
        "0x18 data \"x0; // #0xff\\\" π\" // w0\n",
        "0x1c mov r8d,x0_handler,π_x0,foo::rax,x31,w31,r16,x00,v32.4s,.x0,$rax,x0\u{301}\n",
        "0x20 mov fs:[rax],0FFh\n",
    );
    let colored = terminal.code(code, Language::Disassembly);
    assert_eq!(uncolored(&colored), code);
    assert!(colored.contains("\x1b[36m%rax\x1b[0m"));
    assert!(colored.contains("\x1b[35m$-0x1\x1b[0m"));
    assert!(colored.contains("\x1b[35m#0x8\x1b[0m"));
    assert!(colored.contains("\x1b[35m0FFh\x1b[0m"));
    assert!(colored.contains("\x1b[36mfs\x1b[0m:"));
    assert!(colored.contains("\x1b[2m; x0 #2 π\x1b[0m"));
    assert!(colored.contains("\x1b[2m// rax 0xff\x1b[0m"));
    assert!(colored.contains("\x1b[32m\"x0; // #0xff\\\" π\"\x1b[0m"));
    assert!(colored.contains("x0_handler,π_x0,foo::rax,x31,w31,r16,x00,v32.4s,.x0,$rax,x0\u{301}"));
}

#[test]
fn assembly_colors_preserve_malformed_lines_and_suppressed_output() {
    let terminal = Terminal::new(true, None, None);
    for code in [
        "",
        "0x10",
        "0x10 ret",
        "0x10 ret\r\n",
        "0x10 data \"π",
        "0x10 data '\\'",
        "0x10 mov rax,0x1g,123label,#,$\n",
        "0x10          (undecodable: x0 / π #0xff)\n",
        "\tπ_x0 + 0.5\n",
    ] {
        assert_eq!(uncolored(&terminal.code(code, Language::Disassembly)), code);
        for terminal in [
            Terminal::new(false, None, None),
            Terminal::new(true, Some(OsStr::new("1")), None),
            Terminal::new(true, None, Some(OsStr::new("dumb"))),
        ] {
            assert_eq!(terminal.code(code, Language::Disassembly), code);
        }
    }
    let undecodable = "0x10          (undecodable: x0 / π #0xff)\n";
    let colored = terminal.code(undecodable, Language::Disassembly);
    assert!(colored.ends_with("          (undecodable: x0 / π #0xff)\n"));
    let malformed = terminal.code("0x10 mov rax,0x1g,123label", Language::Disassembly);
    assert!(malformed.ends_with("0x1g,123label"));
}

#[test]
fn only_terminal_blocks_add_framing_and_keep_code_indentation() {
    let code = "int f(void) {\n    return 1;\n}\n";
    assert_eq!(
        Terminal::new(false, None, None).block("Pseudo-C", "file", code, Language::C),
        code,
    );
    let plain = Terminal::new(true, Some(OsStr::new("1")), None);
    let expected = format!("Pseudo-C\nfile\n\n{code}\n");
    assert_eq!(plain.block("Pseudo-C", "file", code, Language::C), expected);
    assert_eq!(
        uncolored(&Terminal::new(true, None, None).block("Pseudo-C", "file", code, Language::C)),
        expected,
    );
    let padded = format!("{:<14}", "0x10");
    assert_eq!(
        uncolored(&Terminal::new(true, None, None).address(&padded)),
        padded
    );
}

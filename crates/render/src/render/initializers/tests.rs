fn fold(
    declarations: &mut String,
    body: &str,
    candidates: impl Iterator<Item = (String, String)>,
) -> String {
    super::fold(declarations, body, candidates, super::Placement::Scoped)
}

#[test]
fn unused_constant_assignments_keep_addresses_reads_and_effects() {
    let mut body = String::from(
        "    unused = 0x1000;\n    used = 1;\n    keep(&used);\n    effect = call();\n    read = 2;\n    return read;\n",
    );
    super::drop_unused_constants(
        &mut body,
        ["unused", "used", "effect", "read"]
            .into_iter()
            .map(str::to_owned),
    );
    assert!(!body.contains("unused"));
    assert!(body.contains("used = 1;"));
    assert!(body.contains("effect = call();"));
    assert!(body.contains("read = 2;"));
}

#[test]
fn additional_return_values_keep_their_initialization() {
    let mut body = "    extra = 0;\n    return 1; /* also returns extra */\n".to_owned();
    let original = body.clone();
    super::drop_unused_constants(&mut body, std::iter::once("extra".to_owned()));
    assert_eq!(body, original);
}

#[test]
fn initializers_preserve_order_and_prior_uses() {
    let mut declarations = "    int x;\n    int y;\n    int z;\n".to_owned();
    let body = "    consume(&x);\n    x = 3;\n    y = x;\n    z = z + 1;\n    if (x) {\n        x = 4;\n    }\n";
    let actual = fold(
        &mut declarations,
        body,
        ["x", "y", "z"]
            .into_iter()
            .map(|name| (name.into(), format!("int {name}"))),
    );
    assert_eq!(declarations, "    int x;\n    int z;\n");
    assert_eq!(actual, body.replace("    y = x;", "    int y = x;"));
}

#[test]
fn declarations_keep_names_used_by_other_initializers_or_labels() {
    for (original, body) in [
        ("    int x;\n    int *p = &x;\n", "    x = 3;\n"),
        (
            "    int x;\n",
            "    if (flag) goto later;\nlabel:\n    x = 3;\nlater:\n    use(x);\n",
        ),
        (
            "    int x;\n",
            "    if (flag) {\n        x = 3;\n    }\n    use(x);\n",
        ),
    ] {
        let mut declarations = original.to_owned();
        let actual = fold(
            &mut declarations,
            body,
            std::iter::once(("x".into(), "int x".into())),
        );
        assert_eq!(declarations, original);
        assert_eq!(actual, body);
    }
}

#[test]
fn nested_initializers_keep_uses_in_other_scopes_and_following_labels() {
    let body = "    if (flag) {\n        x = 3;\n        consume(x);\n        y = 4;\n    }\n    consume(y);\nlabel:\n    y = 5;\n    z = 6;\n    consume(z);\n";
    let mut declarations = "    int x;\n    int y;\n    int z;\n".to_owned();
    let actual = fold(
        &mut declarations,
        body,
        ["x", "y", "z"]
            .into_iter()
            .map(|name| (name.into(), format!("int {name}"))),
    );
    assert_eq!(declarations, "    int y;\n");
    assert_eq!(
        actual,
        body.replace("        x = 3;", "        int x = 3;")
            .replace("    z = 6;", "    int z = 6;")
    );
}

#[test]
fn nested_initializers_keep_escaping_addresses_and_reentered_values() {
    for body in [
        "    if (flag) {\n        x = 3;\n        save(&x);\n    }\n    use_saved();\n",
        "    if (flag) {\n        x = 3;\n    inner:\n        consume(x);\n    }\n    goto inner;\n",
        "    if (flag) {\n        x = 3;\n        if (other) {\n        inner:\n            consume(x);\n        }\n    }\n    goto inner;\n",
    ] {
        let mut declarations = "    int x;\n".to_owned();
        let actual = fold(
            &mut declarations,
            body,
            std::iter::once(("x".into(), "int x".into())),
        );
        assert_eq!(declarations, "    int x;\n");
        assert_eq!(actual, body);
    }
}

#[test]
fn guards_allow_later_initializers_but_nested_uses_keep_declarations() {
    let body =
        "    if (flag) {\n        consume(&x);\n        return;\n    }\n    x = 3;\n    y = 4;\n";
    let mut declarations = "    int x;\n    int y;\n".to_owned();
    let actual = fold(
        &mut declarations,
        body,
        ["x", "y"]
            .into_iter()
            .map(|name| (name.into(), format!("int {name}"))),
    );
    assert_eq!(declarations, "    int x;\n");
    assert_eq!(actual, body.replace("    y = 4;", "    int y = 4;"));
}

#[test]
fn nested_initializers_stay_in_scope_and_cannot_be_bypassed() {
    for (body, folded) in [
        (
            "    if (flag) {\n        x = 3;\n        pointer = &x;\n    }\n    use(*pointer);\n",
            false,
        ),
        (
            "    if (flag) {\n        x = 3;\n        use(x);\n    }\n",
            true,
        ),
        (
            "    while (flag) {\n        x = next();\n        use(x);\n    }\n",
            true,
        ),
        (
            "    if (flag) {\n        x = 3;\n    }\n    use(x);\n",
            false,
        ),
        (
            "    if (flag) goto label;\n    x = 3;\nlabel:\n    use(x);\n",
            false,
        ),
        (
            "    switch (flag) {\n    case 1:\n        x = 3;\n    case 2:\n        use(x);\n    }\n",
            false,
        ),
        (
            "    x = 3;\nlabel:\n    use(x);\n    if (flag) goto label;\n",
            true,
        ),
    ] {
        let mut declarations = "    int x;\n".to_owned();
        let actual = fold(
            &mut declarations,
            body,
            std::iter::once(("x".into(), "int x".into())),
        );
        let expected = if folded {
            body.replace("x = ", "int x = ")
        } else {
            body.to_owned()
        };
        assert_eq!(actual, expected, "{body}");
        assert_eq!(declarations.is_empty(), folded, "{body}");
    }
    let body = "    if (flag) {\n        x = object;\n        pointer = &x->field;\n    }\n    use(pointer);\n";
    let mut declarations = "    struct item *x;\n".to_owned();
    let actual = fold(
        &mut declarations,
        body,
        std::iter::once(("x".into(), "struct item *x".into())),
    );
    assert!(declarations.is_empty());
    assert_eq!(
        actual,
        body.replace("x = object", "struct item *x = object")
    );
}

#[test]
fn output_comments_allow_an_initializer() {
    let body = "    x = result; /* also returned by the call */\n    use(x);\n";
    let mut declarations = "    int x;\n".to_owned();
    let actual = fold(
        &mut declarations,
        body,
        std::iter::once(("x".into(), "int x".into())),
    );
    assert!(declarations.is_empty());
    assert_eq!(actual, body.replace("x = result", "int x = result"));
}

#[test]
fn for_initializers_keep_uses_inside_the_loop() {
    for (body, folded) in [
        (
            "    for (x = 0; x < n; ++x) {\n        use(x);\n    }\n",
            true,
        ),
        (
            "    for (x = 0; x < n; ++x) {\n        use(x);\n    }\n    use(x);\n",
            false,
        ),
        (
            "    for (x = x + 1; x < n; ++x) {\n        use(x);\n    }\n",
            false,
        ),
        (
            "    if (flag) goto loop_body;\n    for (x = 0; x < n; ++x) {\nloop_body:\n        use(x);\n    }\n",
            false,
        ),
    ] {
        let mut declarations = "    int x;\n".to_owned();
        let actual = fold(
            &mut declarations,
            body,
            std::iter::once(("x".into(), "int x".into())),
        );
        assert_eq!(declarations.is_empty(), folded, "{body}");
        let expected = if folded {
            body.replace("for (x =", "for (int x =")
        } else {
            body.to_owned()
        };
        assert_eq!(actual, expected);
    }
}

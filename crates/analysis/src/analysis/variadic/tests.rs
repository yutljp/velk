use velk_base::target::Isa;
use velk_ir::ir::{BinOp, Expr, FunctionIr, Stmt};
use velk_types::types::{CType, Param};

#[test]
fn an_o32_function_that_saves_its_last_registers_takes_further_arguments() {
    use velk_arch::arch::mips32::SP;
    use velk_ir::ir::{Block, RegRef};
    use velk_types::types::Convention;
    let slot = |offset: u64| Expr::bin(BinOp::Add, Expr::reg(SP, 64), Expr::Const(offset));
    let assign = |register: u16, value: Expr| Stmt::Assign {
        dest: RegRef {
            index: register,
            width: 64,
        },
        value,
        at: None,
    };
    let save = |register: u16, offset: u64| Stmt::Store {
        addr: slot(offset),
        value: Expr::reg(register, 32),
        width: 4,
        at: None,
    };
    let open = assign(
        SP,
        Expr::bin(BinOp::Sub, Expr::reg(SP, 64), Expr::Const(0x28)),
    );
    let from = |stmts: Vec<Stmt>, convention| {
        super::further_arguments_from(
            &[Block {
                start: 0x1000,
                stmts,
            }],
            convention,
        )
    };
    // a1..a3 go to their places above a frame of 0x28 bytes, and the
    // address of the first is taken: f(a0, ...).
    let saves = vec![
        open.clone(),
        save(3, 0x2c),
        save(4, 0x30),
        save(5, 0x34),
        assign(3, slot(0x2c)),
    ];
    assert_eq!(from(saves.clone(), Convention::O32), 1);
    assert_eq!(from(saves, Convention::SysV), 0);
    // The address taken in a later block, where only some paths need the
    // list; not past a move of the stack pointer.
    let later = |second: Vec<Stmt>| {
        super::further_arguments_from(
            &[
                Block {
                    start: 0x1000,
                    stmts: vec![open.clone(), save(3, 0x2c), save(4, 0x30), save(5, 0x34)],
                },
                Block {
                    start: 0x1010,
                    stmts: second,
                },
            ],
            Convention::O32,
        )
    };
    assert_eq!(later(vec![assign(3, slot(0x2c))]), 1);
    let close = assign(
        SP,
        Expr::bin(BinOp::Add, Expr::reg(SP, 64), Expr::Const(0x28)),
    );
    assert_eq!(later(vec![close, assign(3, slot(0x2c))]), 0);
    // From a2 on: f(a0, a1, ...).
    assert_eq!(
        from(
            vec![
                open.clone(),
                save(4, 0x30),
                save(5, 0x34),
                assign(3, slot(0x30))
            ],
            Convention::O32
        ),
        2
    );
    // No address taken: the saves are those of unoptimized code.
    assert_eq!(
        from(
            vec![open.clone(), save(3, 0x2c), save(4, 0x30), save(5, 0x34)],
            Convention::O32
        ),
        0
    );
    // The last register is not saved.
    assert_eq!(
        from(
            vec![
                open.clone(),
                save(3, 0x2c),
                save(4, 0x30),
                assign(3, slot(0x2c))
            ],
            Convention::O32
        ),
        0
    );
    // A register written before it is stored holds no argument.
    assert_eq!(
        from(
            vec![
                open,
                assign(5, Expr::Const(0)),
                save(3, 0x2c),
                save(4, 0x30),
                save(5, 0x34),
                assign(3, slot(0x2c)),
            ],
            Convention::O32
        ),
        0
    );
}

#[test]
fn o32_words_follow_the_conversions_of_the_format() {
    assert_eq!(super::o32_argument_words("plain", 1), (1, vec![]));
    assert_eq!(super::o32_argument_words("%d and %s", 1), (3, vec![]));
    assert_eq!(super::o32_argument_words("100%% %c", 1), (2, vec![]));
    // A 64-bit value starts at an even word: word 1 is skipped.
    assert_eq!(super::o32_argument_words("%lld", 1), (4, vec![1]));
    assert_eq!(super::o32_argument_words("%d %llu", 1), (4, vec![]));
    // A long is one word.
    assert_eq!(super::o32_argument_words("%lu and %lx", 1), (3, vec![]));
    assert_eq!(super::o32_argument_words("%zu %Lf", 1), (4, vec![]));
    assert_eq!(super::o32_argument_words("%f %d", 2), (5, vec![]));
    assert_eq!(super::o32_argument_words("%d %f %d", 2), (7, vec![3]));
}

/// An `AArch64` entry saving x`from`..x7 and every vector argument register.
fn saves_from_register(from: u16) -> FunctionIr {
    let sp = velk_arch::arch::stack_pointer(Isa::AArch64);
    let store = |register: u16, offset: i64| Stmt::Store {
        addr: Expr::bin(BinOp::Add, Expr::reg(sp, 64), Expr::Const(offset as u64)),
        value: Expr::reg(register, 64),
        width: 8,
        at: None,
    };
    let mut stmts: Vec<Stmt> = (from..8)
        .map(|register| store(register, -0x40 + 8 * i64::from(register)))
        .collect();
    for (position, register) in (32u16..48).step_by(2).enumerate() {
        stmts.push(store(register, -0xc0 + 16 * position as i64));
        stmts.push(store(register + 1, -0xb8 + 16 * position as i64));
    }
    stmts.push(Stmt::Ret {
        value: Expr::reg(0, 64),
        at: None,
    });
    let mut ir = FunctionIr::single_block(Isa::AArch64, stmts);
    ir.params = (0..8)
        .map(|index| Param {
            index,
            name: format!("a{index}"),
            ty: CType::I64,
        })
        .collect();
    ir
}

#[test]
fn the_saved_registers_past_the_named_ones_are_the_further_arguments() {
    let mut ir = saves_from_register(1);
    super::mark_variadic(&mut ir);
    assert!(ir.variadic);
    assert_eq!(ir.params.len(), 1);
    super::drop_register_saves(&mut ir);
    assert_eq!(ir.blocks[0].stmts.len(), 1);
    // Saving every argument register is an unoptimized function's spill
    // of its parameters.
    let mut ir = saves_from_register(0);
    super::mark_variadic(&mut ir);
    assert!(!ir.variadic);
    assert_eq!(ir.params.len(), 8);
}
#[test]
fn declared_input_reads_keep_saved_registers_as_parameters() {
    let image = velk_loader::loader::Image::from_code(Isa::AArch64, 0, Vec::new());
    for attached in [false, true] {
        let mut ir = saves_from_register(1);
        let mut call = crate::lift::call(
            velk_types::types::CallKind::Invoke,
            &image,
            &|_| Default::default(),
            Some(0x1000),
        );
        let Stmt::Call {
            args,
            floats_named,
            abi,
            ..
        } = &mut call
        else {
            unreachable!()
        };
        *args = Some(vec![Expr::reg(0, 64)]);
        *floats_named = true;
        *abi = attached.then(|| crate::passes::test_call_abi(vec![3], false));
        let position = ir.blocks[0].stmts.len() - 1;
        ir.blocks[0].stmts.insert(position, call);
        super::mark_variadic(&mut ir);
        assert_eq!(ir.variadic, !attached);
        assert_eq!(ir.params.len(), if attached { 8 } else { 1 });
    }
}

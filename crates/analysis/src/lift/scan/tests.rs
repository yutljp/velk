use super::{aarch64, scan, x86};
use velk_base::target::{Format, Isa};
use velk_loader::loader::discover::{self, Decode, Scan};
use velk_loader::loader::{Image, NameSource};

fn decoder(isa: Isa) -> &'static dyn Decode {
    scan(isa).and_then(Scan::decoder).expect("decoder")
}

fn direct_calls(image: &mut Image) {
    discover::direct_calls(image, decoder(image.isa));
}

fn refine_sizes(image: &mut Image) {
    discover::refine_sizes(image, decoder(image.isa));
}

fn startup_main(image: &mut Image) {
    discover::startup_main(image, scan(image.isa).expect("scan"));
}

fn drop_scanned_starts(image: &mut Image, starts: &std::collections::HashSet<u64>) -> bool {
    image.drop_scanned_starts(starts, scan(image.isa))
}

#[test]
fn call_discovery_follows_section_mappings() {
    use velk_base::target::Isa;
    use velk_loader::loader::{Image, NameSource};

    for isa in [Isa::I386, Isa::X86_64] {
        for overlapping in [false, true] {
            let mut code = vec![0xcc; 37];
            code[..5].copy_from_slice(&[0xb8, 1, 0, 0, 0]);
            code[5..10].copy_from_slice(&[0xe8, if overlapping { 0x12 } else { 6 }, 0, 0, 0]);
            code[10..15].copy_from_slice(&[0xe8, 9, 0, 0, 0]);
            for offset in [15, 16, 24, 28] {
                code[offset] = 0xc3;
            }
            code[32..37].copy_from_slice(&[0xe8, 6, 0, 0, 0]);
            let mut image = Image::from_code(isa, 0x1000, code);
            let first = &mut image.sections[0];
            first.size = if overlapping { 32 } else { 5 };
            first.file_size = first.size;
            let mut second = first.clone();
            second.vaddr = 0x1005;
            second.size = if overlapping { 5 } else { 27 };
            second.file_size = second.size;
            second.file_offset = Some(if overlapping { 32 } else { 5 });
            image.sections.push(second);
            velk_loader::loader::upsert(
                &mut image.functions,
                0x1000,
                Some("caller".to_owned()),
                Some(32),
                NameSource::Symtab,
            );
            direct_calls(&mut image);
            let addresses: Vec<u64> = image.functions.keys().copied().collect();
            assert_eq!(
                addresses,
                vec![0x1000, 0x1010, 0x1018],
                "{isa:?}, overlapping={overlapping}"
            );
        }
    }
}

#[test]
fn call_discovery_reads_available_instructions_in_truncated_sections() {
    use velk_base::target::Isa;
    use velk_loader::loader::{Image, NameSource};

    for isa in [Isa::I386, Isa::X86_64] {
        let mut code = vec![0xcc; 32];
        code[..5].copy_from_slice(&[0xb8, 1, 0, 0, 0]);
        code[5..10].copy_from_slice(&[0xe8, 6, 0, 0, 0]);
        code[10] = 0xc3;
        code[16] = 0xc3;
        let mut image = Image::from_code(isa, 0x1000, code);
        image.sections[0].file_size = 64;
        velk_loader::loader::upsert(
            &mut image.functions,
            0x1000,
            Some("caller".to_owned()),
            Some(32),
            NameSource::Symtab,
        );
        direct_calls(&mut image);
        let addresses: Vec<u64> = image.functions.keys().copied().collect();
        assert_eq!(addresses, vec![0x1000, 0x1010], "{isa:?}");
    }
}

#[test]
fn size_estimation_preserves_shared_entries_after_scanned_starts_are_removed() {
    use velk_base::target::Isa;
    use velk_loader::loader::{Image, NameSource};
    let mut code = vec![0x90; 32];
    code[31] = 0xc3;
    let mut image = Image::from_code(Isa::X86_64, 0, code);
    velk_loader::loader::upsert(&mut image.functions, 0, None, Some(32), NameSource::Symtab);
    image.functions.get_mut(&0).unwrap().size_estimated = true;
    discover::add_entry(&mut image, 8);
    discover::add_entry(&mut image, 16);
    velk_loader::loader::upsert(&mut image.functions, 24, None, None, NameSource::Prologue);
    assert!(drop_scanned_starts(
        &mut image,
        &std::collections::HashSet::from([24])
    ));
    assert_eq!(image.functions[&0].size, Some(32));
    assert_eq!(image.functions[&8].size, Some(24));
    assert_eq!(image.functions[&16].size, Some(16));
}

#[test]
fn called_branch_targets_are_entries_but_uncalled_labels_are_not() {
    use velk_base::target::Isa;
    use velk_loader::loader::Image;

    for isa in [Isa::X86_64, Isa::I386] {
        // jmp 7; call 7; ret. Both entries reach 7 before calls are added.
        let mut image = Image::from_code(isa, 0, vec![0xeb, 5, 0xe8, 0, 0, 0, 0, 0xc3]);
        velk_loader::loader::upsert(&mut image.functions, 0, None, None, NameSource::Entry);
        velk_loader::loader::upsert(&mut image.functions, 2, None, None, NameSource::Entry);
        // A call to its next instruction is a PC materialization idiom.
        direct_calls(&mut image);
        assert!(!image.functions.contains_key(&7));

        let mut image = Image::from_code(isa, 0, vec![0xeb, 6, 0xe8, 1, 0, 0, 0, 0xc3, 0xc3]);
        velk_loader::loader::upsert(&mut image.functions, 0, None, None, NameSource::Entry);
        velk_loader::loader::upsert(&mut image.functions, 2, None, None, NameSource::Entry);
        direct_calls(&mut image);
        assert!(image.functions.contains_key(&8));
        assert!(!image.functions.contains_key(&7));
    }
}

fn words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

#[test]
fn a_jump_table_case_after_the_dispatch_is_no_function() {
    // add rax, rcx; jmp rax; (case) ret; int3
    let code = [0x48, 0x01, 0xc8, 0xff, 0xe0, 0xc3, 0xcc];
    assert!(x86::function_starts(&code, 0, 64).is_empty());
}

#[test]
fn a_function_after_a_call_that_does_not_return_is_found() {
    // call 0; int3; (next function) ret
    let code = [0xe8, 0xfb, 0xff, 0xff, 0xff, 0xcc, 0xc3];
    assert_eq!(x86::function_starts(&code, 0, 64), vec![6]);
}

#[test]
fn a_function_after_a_halt_is_found() {
    // hlt; (next function) ret
    assert_eq!(x86::function_starts(&[0xf4, 0xc3], 0, 64), vec![1]);
}

#[test]
fn a_called_function_is_found_though_a_tail_jump_targets_it() {
    // jmp 3; int3; (3) ret; (4) call 3; ret
    let code = [0xeb, 0x01, 0xcc, 0xc3, 0xe8, 0xfa, 0xff, 0xff, 0xff, 0xc3];
    assert_eq!(x86::function_starts(&code, 0, 64), vec![3, 4]);
}

#[test]
fn a_function_after_an_indirect_tail_call_is_found() {
    // AArch64: mov x2, x0; br x2; (next function) ret
    let code = words(&[0xaa00_03e2, 0xd61f_0040, 0xd65f_03c0]);
    assert_eq!(
        aarch64::function_starts(&code, 0, &Default::default()),
        vec![8]
    );
}

#[test]
fn code_a_later_cbz_targets_continues_the_function() {
    // ret; (0x4, reached only by the cbz below) mov x0, #0; cbz x0, -4
    let code = words(&[0xd65f_03c0, 0xd280_0000, 0xb4ff_ffe0]);
    let starts = aarch64::function_starts(&code, 0, &Default::default());
    assert!(!starts.contains(&4), "{starts:?}");
}

#[test]
fn function_discovery_decodes_legacy_increment_opcodes() {
    let code = [0xc3, 0x40, 0x90, 0xc3];
    assert_eq!(x86::function_starts(&code, 0, 32), vec![1]);
    assert_eq!(x86::function_starts(&code, 0, 64), vec![3]);
}

#[test]
fn freestanding_entry_does_not_prove_main() {
    let mut code = vec![
        0xe8, 59, 0, 0, 0, 0xb8, 60, 0, 0, 0, 0xbf, 0, 0, 0, 0, 0x0f, 0x05,
    ];
    code.resize(65, 0xc3);
    let mut image = Image::from_code(Isa::X86_64, 0, code);
    image.format = Format::Elf;
    image.entry = Some(0);
    startup_main(&mut image);
    assert_ne!(
        image
            .functions
            .get(&64)
            .and_then(|function| function.name.as_deref()),
        Some("main")
    );
}

#[test]
fn startup_arguments_require_a_known_value_and_runtime_call() {
    for load in [
        vec![0x48, 0xc7, 0xc7, 0x40, 0, 0, 0], // mov rdi, 64
        vec![0xbf, 0x40, 0, 0, 0],             // mov edi, 64
        vec![0x48, 0x8d, 0x3d, 0x39, 0, 0, 0], // lea rdi, [rip+57]
    ] {
        for (intervening, expected) in [
            (vec![], true),
            (vec![0x48, 0x89, 0xf7], false), // mov rdi, rsi
            (vec![0x40, 0xb7, 1], false),    // mov dil, 1
            (vec![0x66, 0xbf, 1, 0], false), // mov di, 1
            (vec![0x74, 0], false),          // conditional control flow
            (vec![0xe8, 0, 0, 0, 0], false), // another call
        ] {
            for name in ["__libc_start_main", "unknown"] {
                let mut code = load.clone();
                code.extend_from_slice(&intervening);
                let slot = code.len() as u64 + 6;
                code.extend_from_slice(&[0xff, 0x15, 0, 0, 0, 0]);
                code.resize(65, 0xc3);
                let mut image = Image::from_code(Isa::X86_64, 0, code);
                image.format = Format::Elf;
                image.entry = Some(0);
                image.imports.insert(slot, name.to_owned());
                startup_main(&mut image);
                assert_eq!(
                    image.functions.contains_key(&64),
                    expected && name == "__libc_start_main"
                );
            }
        }
    }
}

#[test]
fn terminators_keep_adjacent_call_entries_separate() {
    use velk_base::target::Isa;
    use velk_loader::loader::{Image, NameSource};

    for terminal in [0xc3, 0xf4, 0xcc] {
        let mut image = Image::from_code(
            Isa::X86_64,
            0,
            vec![0xb8, 7, 0, 0, 0, terminal, 0xb8, 9, 0, 0, 0, 0xc3],
        );
        velk_loader::loader::upsert(&mut image.functions, 0, None, Some(12), NameSource::Call);
        velk_loader::loader::upsert(&mut image.functions, 6, None, Some(6), NameSource::Call);
        for function in image.functions.values_mut() {
            function.size_estimated = true;
        }
        refine_sizes(&mut image);
        assert_eq!(image.functions[&0].size, Some(6));
        assert_eq!(image.functions[&6].size, Some(6));
    }
}

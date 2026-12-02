//! Executes parsed binary, script and transport operations.

use std::path::Path;
use std::process::ExitCode;

use serde_json::json;
use velk::error::{Error, Result};
use velk::sigs::Database;
use velk::{mcp, script};

use super::Command;
use crate::terminal::{Language, Terminal};
use crate::{cli_output, decompile_functions, write_json};

fn compare_binaries(
    path: &Path,
    other: &Path,
    project: Option<&Path>,
    other_project: Option<&Path>,
    input_options: &velk::service::OpenOptions,
    carry_annotations: bool,
    signature_options: &velk::service::SignatureOptions,
) -> Result<velk::compare::Report> {
    let mut first = match crate::open_binary(path, project, input_options, signature_options) {
        Ok(binary) => binary,
        Err(error) => return Err(error),
    };
    let mut second =
        match crate::open_binary(other, other_project, input_options, signature_options) {
            Ok(binary) => binary,
            Err(error) => return Err(error),
        };
    velk::compare::compare(&mut first, &mut second, carry_annotations, None)
}

pub(crate) fn run(
    command: Command,
    project: Option<&Path>,
    input_options: &velk::service::OpenOptions,
    decode_strings: bool,
    signature_options: &velk::service::SignatureOptions,
) -> Result<ExitCode> {
    match command {
        Command::Api { topic } => {
            if topic.is_empty() {
                for (name, _) in mcp::TOPICS {
                    println!("{name}");
                }
            } else if let Some((_, text)) = mcp::TOPICS.iter().find(|(name, _)| *name == topic) {
                print!("{text}");
            } else {
                eprintln!("error: unknown API topic {topic:?}; use velk --api-docs to list topics");
                return Ok(ExitCode::FAILURE);
            }
        }
        Command::Similar {
            path,
            target,
            other,
            limit,
            json: as_json,
        } => {
            let mut binary =
                match crate::open_binary(&path, project, input_options, signature_options) {
                    Ok(binary) => binary,
                    Err(error) => return Err(error),
                };
            let addr = match binary.find(&target) {
                Ok(function) => function.addr,
                Err(error) => return Err(error),
            };
            let report = if let Some(other) = other {
                let mut destination =
                    match crate::open_binary(&other, None, input_options, signature_options) {
                        Ok(binary) => binary,
                        Err(error) => return Err(error),
                    };
                match velk::similar::search(&mut binary, addr, &mut destination, limit, None) {
                    Ok(report) => report,
                    Err(error) => return Err(error),
                }
            } else {
                match binary.similar(addr, limit, None) {
                    Ok(report) => report,
                    Err(error) => return Err(error),
                }
            };
            if as_json {
                println!("{}", json!(report));
            } else {
                print_similar(&report);
            }
        }
        Command::Compare {
            path,
            other,
            other_project,
            carry_annotations,
        } => {
            let result = compare_binaries(
                &path,
                &other,
                project,
                other_project.as_deref(),
                input_options,
                carry_annotations,
                signature_options,
            );
            return Ok(match result {
                Ok(report) => {
                    println!("{}", json!(report));
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!(
                        "{}",
                        json!({"code": "comparison_error", "message": error.to_string()})
                    );
                    ExitCode::FAILURE
                }
            });
        }
        Command::Explore {
            path,
            start,
            options,
            json,
            opaque,
            options_json,
        } => {
            let mut options = *options;
            let binary = match crate::open_binary(&path, project, input_options, signature_options)
            {
                Ok(binary) => binary,
                Err(error) => return Err(error),
            };
            if let Some(text) = options_json {
                options = match overlay_options(&text, options) {
                    Ok(options) => options,
                    Err(error) => return Err(error),
                };
            }
            if opaque {
                let report = match velk::symbolic::branch_feasibility(&binary, &start, &options) {
                    Ok(report) => report,
                    Err(error) => return Err(error),
                };
                println!("{:#}", json!(report));
                return Ok(ExitCode::SUCCESS);
            }
            let result = if options.returns.is_some() {
                velk::symbolic::solve(&binary, &start, &options)
            } else {
                velk::symbolic::explore(&binary, &start, &options)
            };
            let report = match result {
                Ok(report) => report,
                Err(error) => return Err(error),
            };
            if json {
                println!("{:#}", json!(report));
            } else {
                if let Err(error) = print_exploration(&report) {
                    return Err(error);
                }
            }
            return Ok(if report.found {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            });
        }
        Command::Emulate {
            path,
            start,
            options,
            json,
        } => {
            let binary = match crate::open_binary(&path, project, input_options, signature_options)
            {
                Ok(binary) => binary,
                Err(error) => return Err(error),
            };
            let options: velk::emulation::Options = match options {
                Some(text) => match serde_json::from_str(&text) {
                    Ok(options) => options,
                    Err(error) => {
                        return Err(Error::Emulation(format!("invalid options: {error}")));
                    }
                },
                None => velk::emulation::Options::default(),
            };
            let report = match velk::emulation::run(&binary, &start, &options, None) {
                Ok(report) => report,
                Err(error) => return Err(error),
            };
            if json {
                println!("{:#}", json!(report));
            } else {
                print_emulation(&report);
            }
            return Ok(
                if matches!(report.reason.as_str(), "return" | "end address" | "exit") {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                },
            );
        }
        Command::Navigation { path, query } => {
            let mut binary =
                match crate::open_binary(&path, project, input_options, signature_options) {
                    Ok(binary) => binary,
                    Err(error) => return Err(error),
                };
            match velk::xrefs::query::run(&mut binary, query, None) {
                Ok(value) => {
                    use std::io::Write;
                    // A listing has millions of lines, and standard output
                    // writes each line on its own.
                    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
                    writeln!(out, "{value:#}")
                        .and_then(|()| out.flush())
                        .expect("failed printing to stdout");
                }
                Err(error) => return Err(error),
            }
        }
        Command::Iocs {
            path,
            json: as_json,
        } => {
            let mut binary =
                match crate::open_binary(&path, project, input_options, signature_options) {
                    Ok(binary) => binary,
                    Err(error) => return Err(error),
                };
            let indicators = match binary.iocs(None) {
                Ok(indicators) => indicators,
                Err(error) => return Err(error),
            };
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&indicators).expect("indicators serialize")
                );
            } else {
                print_indicators(indicators);
            }
        }

        Command::Functions { path, limit, json } => {
            let binary = match crate::open_binary(&path, project, input_options, signature_options)
            {
                Ok(binary) => binary,
                Err(error) => return Err(error),
            };
            if json {
                cli_output::print_functions_json(&binary, limit);
            } else {
                cli_output::print_functions(&binary, limit);
            }
        }
        Command::Classes { path } => {
            let binary = match crate::open_binary(&path, project, input_options, signature_options)
            {
                Ok(binary) => binary,
                Err(error) => return Err(error),
            };
            println!("{:#}", json!(binary.image().classes()));
        }
        Command::Sections { path } => {
            let binary = match crate::open_binary(&path, project, input_options, signature_options)
            {
                Ok(binary) => binary,
                Err(error) => return Err(error),
            };
            cli_output::print_sections(&binary);
        }
        Command::Card {
            path,
            function,
            budget,
        } => {
            let mut binary =
                match crate::open_binary(&path, project, input_options, signature_options) {
                    Ok(binary) => binary,
                    Err(error) => return Err(error),
                };
            let addr = match binary.find(&function) {
                Ok(found) => found.addr,
                Err(error) => return Err(error),
            };
            let card = match binary.card(addr, budget, None, None) {
                Ok(card) => card,
                Err(error) => return Err(error),
            };
            println!("{:#}", json!(card));
        }
        Command::Decompile {
            path,
            functions,
            addresses,
            json,
        } => {
            let mut binary =
                match crate::open_binary(&path, project, input_options, signature_options) {
                    Ok(binary) => binary,
                    Err(error) => return Err(error),
                };
            binary.set_string_decoding(decode_strings);
            binary.set_instruction_addresses(addresses || json);
            let addresses = match decompile_addresses(&binary, &functions, json) {
                Ok(addresses) => addresses,
                Err(error) => return Err(error),
            };
            return Ok(decompile_functions(
                &mut binary,
                &addresses,
                &functions.join(", "),
                None,
                json,
            ));
        }
        Command::Disasm {
            path,
            function,
            limit,
            json: as_json,
        } => {
            let binary = match crate::open_binary(&path, project, input_options, signature_options)
            {
                Ok(binary) => binary,
                Err(error) => return Err(error),
            };
            let addr = match binary.find(&function) {
                Ok(found) => found.addr,
                Err(error) => return Err(error),
            };
            let listing = match binary.disasm(addr, limit.unwrap_or(usize::MAX)) {
                Ok(listing) => listing,
                Err(error) => return Err(error),
            };
            if as_json {
                println!("{}", json!(listing));
                return Ok(ExitCode::SUCCESS);
            }
            let lines = velk::disasm::format_lines(&listing);
            if Terminal::stdout().interactive() {
                let code: String = lines.iter().map(|line| format!("{line}\n")).collect();
                cli_output::print_code(&binary, addr, &function, &code, Language::Disassembly);
            } else {
                for line in lines {
                    println!("{line}");
                }
            }
        }
        Command::Ir { path, function } => {
            let mut binary =
                match crate::open_binary(&path, project, input_options, signature_options) {
                    Ok(binary) => binary,
                    Err(error) => return Err(error),
                };
            let addr = match binary.find(&function) {
                Ok(found) => found.addr,
                Err(error) => return Err(error),
            };
            let code = match binary.analysis(addr, None) {
                Ok(analysis) => analysis.ir.render(),
                Err(error) => return Err(error),
            };
            cli_output::print_code(&binary, addr, &function, &code, Language::Ir);
        }
        Command::BuildSignatures { path, output } => {
            let database = if input_options.arch.is_some() || input_options.raw.is_some() {
                let mut binary =
                    match crate::open_binary(&path, project, input_options, signature_options) {
                        Ok(binary) => binary,
                        Err(error) => return Err(error),
                    };
                match binary.build_signatures(None) {
                    Ok(result) => result.database,
                    Err(error) => return Err(error),
                }
            } else {
                match velk::sigs::build(&path, None) {
                    Ok(database) => database,
                    Err(error) => return Err(error),
                }
            };
            if let Err(error) = write_json(&output, &json!(database)) {
                return Err(error);
            }
            eprintln!(
                "{}",
                Terminal::stderr().success(&format!(
                    "{} entries -> {}",
                    database.entries.len(),
                    output.display(),
                )),
            );
        }
        Command::Identify { path, limit } => {
            let mut binary =
                match crate::open_binary(&path, project, input_options, signature_options) {
                    Ok(binary) => binary,
                    Err(error) => return Err(error),
                };
            let identification = match binary.identify(&Database::new(Vec::new()), None) {
                Ok(identification) => identification,
                Err(error) => return Err(error),
            };
            cli_output::print_identification(&binary, &identification, limit);
        }
        Command::Run { script } => return run_script(script),
        Command::Mcp => {
            if let Err(error) = mcp::serve() {
                return Err(error);
            }
        }
        Command::Serve => {
            if let Err(error) = velk::serve::serve() {
                return Err(error);
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Prints the candidates of a similarity search with the evidence for each, and
/// then the functions that could not be compared.
fn print_similar(report: &velk::similar::Report) {
    for candidate in &report.matches {
        println!(
            "{:.6}  0x{:x}  {}",
            candidate.score,
            candidate.function.addr,
            candidate.function.name.as_deref().unwrap_or("<unnamed>")
        );
        for evidence in &candidate.evidence {
            println!(
                "  {}: {:.6} x {:.2}  {}",
                evidence.feature,
                evidence.similarity,
                evidence.weight,
                evidence.shared.join(", ")
            );
        }
    }
    for failure in &report.failures {
        eprintln!("0x{:x}: {}", failure.function, failure.error);
    }
}

/// Reads symbolic options from `text` and lets the options given on the command
/// line replace the ones that they set.
fn overlay_options(
    text: &str,
    options: velk::symbolic::Options,
) -> Result<velk::symbolic::Options> {
    let mut parsed: velk::symbolic::Options = match serde_json::from_str(text) {
        Ok(parsed) => parsed,
        Err(error) => {
            return Err(velk::error::Error::Symbolic(format!(
                "invalid symbolic options: {error}"
            )));
        }
    };
    if options.returns.is_some() {
        parsed.returns = options.returns;
    }
    if options.stdin != 0 {
        parsed.stdin = options.stdin;
    }
    if !options.find.is_empty() {
        parsed.find = options.find;
    }
    if !options.avoid.is_empty() {
        parsed.avoid = options.avoid;
    }
    Ok(parsed)
}

/// Prints a symbolic exploration as text: the reason it stopped, the inputs it
/// found, and the path it took. Fails when an input memory address is not valid.
fn print_exploration(report: &velk::symbolic::Report) -> Result<()> {
    println!("{} ({} states)", report.reason, report.paths);
    if let Some(inputs) = &report.inputs {
        print_symbolic_bytes("stdin", &inputs.stdin);
        print_symbolic_bytes("stdout", &inputs.stdout);
        for (path, bytes) in &inputs.files {
            print_symbolic_bytes(&format!("file[{path:?}]"), bytes);
        }
        for (path, bytes) in &inputs.file_outputs {
            print_symbolic_bytes(&format!("file output[{path:?}]"), bytes);
        }
        for (index, bytes) in inputs.argv.iter().enumerate() {
            print_symbolic_bytes(&format!("argv[{index}]"), bytes);
        }
        let mut range_start = None;
        let mut previous = None;
        let mut bytes = Vec::new();
        let mut memory: Vec<_> = inputs.memory.iter().collect();
        memory.sort_by_key(|(address, _)| velk::addr::parse(address));
        for (address, byte) in memory {
            let Some(address) = velk::addr::parse(address) else {
                return Err(Error::Symbolic(format!(
                    "invalid input memory address: {address}"
                )));
            };
            if previous.and_then(|value: u64| value.checked_add(1)) != Some(address)
                && let Some(start) = range_start.take()
            {
                print_symbolic_bytes(&format!("memory[0x{start:x}]"), &bytes);
                bytes.clear();
            }
            range_start.get_or_insert(address);
            previous = Some(address);
            bytes.push(*byte);
        }
        if let Some(start) = range_start {
            print_symbolic_bytes(&format!("memory[0x{start:x}]"), &bytes);
        }
        println!("Arguments: {}", json!(inputs.arguments));
        println!("Registers: {}", json!(inputs.registers));
    }
    match (report.path.first(), report.path.last()) {
        (Some(first), Some(last)) => {
            println!("Path: {} addresses ({first} -> {last})", report.path.len())
        }
        _ => println!("Path: 0 addresses"),
    }
    for diagnostic in &report.diagnostics {
        println!("{diagnostic}");
    }
    Ok(())
}

/// Prints the result of an emulation as text: why it stopped, its output, the
/// files it wrote and the memory it was asked to read.
fn print_emulation(report: &velk::emulation::Report) {
    println!(
        "Stop: {} at {}\nReturn: {}",
        report.reason, report.address, report.return_value
    );
    if let Some(error) = &report.error {
        println!("Error: {error}");
    }
    println!("stdout:\n{}\nstderr:\n{}", report.stdout, report.stderr);
    for (path, bytes) in &report.files {
        print_symbolic_bytes(&format!("file[{path:?}]"), bytes);
    }
    for read in &report.reads {
        println!("{}: {}", read.address, read.value);
    }
}

/// Prints indicators grouped by kind, each with its sources and the places
/// that refer to it.
fn print_indicators(indicators: Vec<velk::iocs::Indicator>) {
    let mut current = String::new();
    for indicator in indicators {
        if current != indicator.kind {
            current.clone_from(&indicator.kind);
            println!("{}", current);
        }
        println!("  {} [{}]", indicator.value, indicator.sources.join(", "));
        for reference in indicator.references {
            println!(
                "    function {} at {}",
                velk::addr::format(reference.function),
                velk::addr::format(reference.address)
            );
        }
    }
}

/// Finds the addresses of the functions to decompile: every function when none
/// is named or one is `*`, otherwise those named. A `main` that was not
/// identified gives the entry function, with a note.
fn decompile_addresses(
    binary: &velk::service::Binary,
    functions: &[String],
    json: bool,
) -> Result<Vec<u64>> {
    if functions.is_empty() || functions.iter().any(|function| function == "*") {
        return Ok(binary.image().functions.keys().copied().collect());
    }
    let mut addresses = Vec::new();
    for target in functions {
        match binary.find(target) {
            Ok(found) => addresses.push(found.addr),
            Err(Error::StrippedFunctionName {
                entry: Some(entry), ..
            }) if target == "main" => {
                if json {
                    eprintln!(
                        "main was not identified; showing the entry function at 0x{entry:x}."
                    );
                } else {
                    println!(
                        "/* main was not identified; showing the entry function at 0x{entry:x}. */"
                    );
                }
                addresses.push(entry);
            }
            Err(error) => return Err(error),
        }
    }
    Ok(addresses)
}

fn print_symbolic_bytes(label: &str, bytes: &[u8]) {
    let escaped: String = bytes
        .iter()
        .flat_map(|byte| std::ascii::escape_default(*byte))
        .map(char::from)
        .collect();
    let hex: Vec<String> = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    println!("{label}: \"{escaped}\" (hex: {})", hex.join(" "));
}

fn run_script(script: std::path::PathBuf) -> Result<ExitCode> {
    let code = match std::fs::read_to_string(&script) {
        Ok(code) => code,
        Err(source) => {
            return Err(Error::Io {
                path: script,
                source,
            });
        }
    };
    let engine = match script::Engine::new() {
        Ok(engine) => engine,
        Err(error) => return Err(error),
    };
    let outcome = engine.run(&code, None);
    if !outcome.output.is_empty() {
        println!("{}", outcome.output);
    }
    if let Some(error) = outcome.error {
        eprintln!("error: {error}");
        return Ok(ExitCode::FAILURE);
    }
    Ok(ExitCode::SUCCESS)
}

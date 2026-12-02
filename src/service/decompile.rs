//! Rendering one function as pseudo-C with its annotations and comments.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::time::Instant;

use super::{Binary, cached};
use crate::analysis::Analysis;
use crate::deadline::passed;
use crate::error::{Error, Result};
use crate::render;
use crate::sigs::Database;

impl Binary {
    pub fn decompile(
        &mut self,
        addr: u64,
        signatures: Option<&Database>,
        deadline: Option<Instant>,
    ) -> Result<String> {
        self.decompile_with_dependencies(addr, signatures, deadline)
            .map(|rendered| rendered.code)
    }

    /// Renders pseudo-C and the external segment-base reads its caller must bind.
    pub fn decompile_with_dependencies(
        &mut self,
        addr: u64,
        signatures: Option<&Database>,
        deadline: Option<Instant>,
    ) -> Result<render::Rendered> {
        if let Err(error) = self.refresh_project() {
            return Err(error);
        }
        let decoded_strings = if self.string_decoding {
            self.decoded_strings_at(addr, deadline).to_vec()
        } else {
            Vec::new()
        };
        let overrides = match self.project_signatures(deadline) {
            Ok(overrides) => overrides,
            Err(error) => return Err(error),
        };
        let addr = self.program.image.code_address(addr);
        if !self.program.image.functions.contains_key(&addr) {
            return Err(Error::NoFunctionAt(addr));
        }
        let identified = match self.identify_selected(addr, signatures, deadline) {
            Ok(identified) => identified,
            Err(error) => return Err(error),
        };
        if let Err(error) = self.prepare_structures(addr, deadline) {
            return Err(error);
        }
        let Some(function) = self.program.image.functions.get(&addr) else {
            return Err(Error::NoFunctionAt(addr));
        };
        match cached(&mut self.shared_analyses, &self.program, function, deadline) {
            Ok(Ok(_)) => {}
            Ok(Err(source)) => {
                return Err(Error::Lift {
                    addr,
                    source: source.clone(),
                });
            }
            Err(error) => return Err(error),
        };
        let Some(Ok(analysis)) = self.shared_analyses.get(&addr) else {
            unreachable!("successful analysis is cached");
        };
        self.render_analysis(
            analysis,
            &overrides,
            identified.as_deref(),
            &decoded_strings,
            deadline,
        )
    }

    pub(super) fn render_analysis(
        &self,
        analysis: &Analysis,
        overrides: &std::collections::BTreeMap<u64, crate::types::DeclaredSignature>,
        identified: Option<&str>,
        decoded_strings: &[crate::eval::emulation::DecodedString],
        deadline: Option<Instant>,
    ) -> Result<render::Rendered> {
        if let Err(error) = passed(deadline) {
            return Err(error);
        }
        let mut ir = std::borrow::Cow::Borrowed(&analysis.ir);
        let mut symbols = std::borrow::Cow::Borrowed(&self.symbols);
        if let Err(error) = self.apply_project(&mut ir, &mut symbols, overrides) {
            return Err(error);
        }
        let api_hashes = crate::api_hashes::recover(&self.program, &ir, deadline);
        if api_hashes.iter().any(|hash| !hash.candidates.is_empty()) {
            crate::api_hashes::add_comments(&api_hashes, &ir, symbols.to_mut());
        }
        let mut function_symbols = render::FunctionSymbols::new_with_analysis(&symbols, analysis);
        function_symbols.addresses = self.instruction_addresses;
        let mut rendered = render::render_with_symbols(
            &ir,
            &analysis.references,
            &function_symbols,
            &self.data_ranges,
        );
        crate::string_decoding::annotate(&mut rendered.code, decoded_strings, &ir, &symbols);
        crate::api_hashes::annotate(&mut rendered.code, &api_hashes);
        if let Some(project) = &self.project
            && let Err(error) = project.validate_rendered_names(&ir, &rendered.code)
        {
            return Err(error);
        }
        if let Err(error) = self.add_heading(&mut rendered.code, &ir, identified) {
            return Err(error);
        }
        Ok(rendered)
    }

    /// Applies the project's annotations to `ir` and `symbols`, and gives
    /// `ir` the declared signatures of its callees. A direct call whose
    /// argument count differs from its callee's declared one is an error.
    fn apply_project(
        &self,
        ir: &mut Cow<'_, crate::ir::FunctionIr>,
        symbols: &mut Cow<'_, render::Symbols>,
        overrides: &BTreeMap<u64, crate::types::DeclaredSignature>,
    ) -> Result<()> {
        let Some(project) = &self.project else {
            return Ok(());
        };
        if let Err(error) = project.apply(ir.to_mut(), symbols.to_mut()) {
            return Err(error);
        }
        for (&target, signature) in overrides {
            let statements = ir.blocks.iter().flat_map(|block| &block.stmts);
            for stmt in statements {
                if let crate::ir::Stmt::Call {
                    target: Some(callee),
                    through: None,
                    args,
                    ..
                } = stmt
                    && *callee == target
                    && args
                        .as_ref()
                        .is_none_or(|args| args.len() != signature.params.len())
                {
                    return Err(crate::project::error(
                        "unsupported_signature",
                        format!("call to 0x{target:x} has an incompatible argument count"),
                    ));
                }
            }
            ir.to_mut()
                .callee_signatures
                .insert(target, signature.clone());
        }
        Ok(())
    }

    /// Puts before the code of a function what precedes it in the output:
    /// its exception handlers and classes, the library function it was
    /// identified as, and the project's comments and declarations.
    fn add_heading(
        &self,
        code: &mut String,
        ir: &crate::ir::FunctionIr,
        identified: Option<&str>,
    ) -> Result<()> {
        let addr = ir.addr;
        code.insert_str(
            0,
            &render::seh::comments(&self.program.image.exception_handlers, addr),
        );
        code.insert_str(
            0,
            &render::seh::cpp_comments(&self.program.image.exception_regions, addr),
        );
        code.insert_str(0, &render::classes::comments(ir, &self.program.image));
        if let Some(name) = identified {
            code.insert_str(0, &self.identified_comment(addr, name));
        }
        if let Some(project) = &self.project {
            let declarations = match project.declarations() {
                Ok(text) => text,
                Err(error) => return Err(error),
            };
            code.insert_str(0, &project.comments(ir));
            code.insert_str(0, &declarations);
        }
        Ok(())
    }

    /// The comment that names the library function at `addr` as `name`,
    /// with the signature sets that agree on it.
    fn identified_comment(&self, addr: u64, name: &str) -> String {
        format!(
            "/* identified: {}{} */\n",
            name.replace("*/", "* /"),
            self.program
                .image
                .functions
                .get(&addr)
                .and_then(|function| function.library.as_ref())
                .map(|evidence| format!(
                    "; {}; exact",
                    evidence
                        .candidates
                        .iter()
                        .map(|candidate| candidate.set.replace("*/", "* /"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
                .unwrap_or_default()
        )
    }

    pub(super) fn project_signatures(
        &mut self,
        deadline: Option<Instant>,
    ) -> Result<std::collections::BTreeMap<u64, crate::types::DeclaredSignature>> {
        let Some(project) = self.project.clone() else {
            return Ok(Default::default());
        };
        let targets: std::collections::BTreeSet<_> = project
            .annotations
            .iter()
            .filter_map(|annotation| match annotation.target {
                crate::project::Target::Parameter { function, .. }
                    if annotation.c_type.is_some() =>
                {
                    Some(function)
                }
                crate::project::Target::Signature { function } => Some(function),
                _ => None,
            })
            .collect();
        let mut signatures = std::collections::BTreeMap::new();
        for target in targets {
            let mut ir = match self.analysis(target, deadline) {
                Ok(analysis) => analysis.ir.clone(),
                Err(error) => return Err(error),
            };
            if let Err(error) = project.apply(&mut ir, &mut self.symbols.clone()) {
                return Err(error);
            }
            let parameters = match crate::project::scalar_parameters(&ir) {
                Ok(parameters) => parameters,
                Err(error) => return Err(error),
            };
            signatures.insert(
                target,
                crate::types::DeclaredSignature {
                    params: parameters,
                    ret: ir.ret_type.clone(),
                    variadic: false,
                    abi: Err(crate::types::AbiIssue::UnsupportedType),
                },
            );
        }
        Ok(signatures)
    }
}

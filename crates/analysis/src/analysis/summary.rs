//! What each function is as a callee: how many arguments it reads and
//! whether it can return. A function's summary depends on its callees', so
//! summaries are settled one strongly connected part of the call graph at a
//! time, callees first, repeating within a part until nothing changes. Parts
//! that do not call each other, and the functions of one round within a
//! part, are summarized in parallel. The result is the same whichever
//! function is asked about first, and however many threads there are.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use super::{UNKNOWN_SIZE, signature};
use crate::lift::{call_summary, lift_shared};
use velk_ir::ir::{Block, Stmt};
use velk_loader::loader::{Image, NameSource, Summary};
use velk_program::program::Program;
use velk_types::types::Registers;

/// Library functions that never return, known by name because their code
/// lies in another module.
const NORETURN_IMPORTS: &[&str] = &[
    "abort",
    "exit",
    "_exit",
    "_Exit",
    "quick_exit",
    "__stack_chk_fail",
    "__assert_fail",
    "__assert_rtn",
    "__cxa_throw",
    "__cxa_rethrow",
    "__cxa_bad_cast",
    "__cxa_bad_typeid",
    "__cxa_throw_bad_array_new_length",
    "_Unwind_Resume",
    "longjmp",
    "_longjmp",
    "siglongjmp",
    "__longjmp_chk",
    "pthread_exit",
    "err",
    "errx",
    "verr",
    "verrx",
    "__fortify_fail",
    "__chk_fail",
    "ExitProcess",
];

/// Functions of the Go and Rust runtimes that never return, which the
/// analysis cannot always prove: they throw, panic or exit through code it
/// does not follow. Names match exactly, or by prefix where they end in `*`.
const NORETURN_RUNTIME: &[&str] = &[
    "runtime.throw",
    "runtime.fatal",
    "runtime.fatalthrow",
    "runtime.fatalpanic",
    "runtime.gopanic",
    "runtime.Goexit",
    "runtime.panicdivide",
    "runtime.panicshift",
    "runtime.panicmem*",
    "runtime.panicIndex*",
    "runtime.panicSlice*",
    "runtime.goPanic*",
    "runtime.panicdottype*",
    "runtime.panicnildottype",
    "runtime.panicunsafe*",
    "os.Exit",
    "core::panicking::panic*",
    "core::panicking::assert_failed*",
    "core::option::unwrap_failed",
    "core::option::expect_failed",
    "core::result::unwrap_failed",
    "core::slice::index::slice_*",
    "core::str::slice_error_fail*",
    "alloc::alloc::handle_alloc_error",
    "alloc::raw_vec::capacity_overflow",
    "alloc::raw_vec::handle_error",
    "std::process::abort",
    "std::process::exit",
    "std::panicking::begin_panic*",
    "std::panicking::rust_panic_with_hook",
    "__rustc::rust_panic",
    "std::sys::pal::unix::abort_internal",
];

/// Functions whose code never returns that the caller still sees return:
/// `runtime.mcall` leaves for another stack, and the goroutine resumes past
/// the call when it is scheduled again.
const RETURNING_RUNTIME: &[&str] = &["runtime.mcall"];

fn runtime_noreturn(name: &str) -> bool {
    NORETURN_RUNTIME
        .iter()
        .any(|known| match known.split_once('*') {
            Some((prefix, _)) => name.starts_with(prefix),
            None => name == *known,
        })
}

/// The summary of the function at `addr`, computing it and those of every
/// function it reaches on first use.
///
/// # Panics
///
/// Panics if a summaries or lift cache lock was poisoned by another thread.
pub fn summary(program: &Program, addr: u64) -> Summary {
    let image = &program.image;
    if let Some(known) = program.summaries.read().expect("summaries lock").get(&addr) {
        return *known;
    }
    let mut cache = program.summaries.write().expect("summaries lock");
    if let Some(known) = cache.get(&addr) {
        return *known;
    }
    if let Some(known) = known_runtime_summary(image, addr) {
        cache.insert(addr, known);
        return known;
    }
    if !image.functions.contains_key(&addr) {
        let entered = summary_for_interior_entry(program, addr);
        cache.insert(addr, entered);
        return entered;
    }
    summarize(program, &[addr], &mut cache, Bodies::Kept);
    cache.get(&addr).copied().unwrap_or_default()
}

/// Summarizes `roots`, which have no summary yet, and every function they
/// reach that has none.
fn summarize(program: &Program, roots: &[u64], cache: &mut HashMap<u64, Summary>, bodies: Bodies) {
    let image = &program.image;
    let known_runtime = image.go && image.isa == velk_base::target::Isa::X86_64;
    let mut runtime = HashMap::new();
    let (edges, recursive) = call_graph(program, roots, cache, &mut runtime, known_runtime, bodies);
    let parts = strongly_connected_components(roots, &edges);
    let settled = settle_parts(program, &parts, &recursive, &edges, cache, &runtime, bodies);
    cache.extend(runtime);
    cache.extend(settled);
}

/// Known Go runtime functions need no body analysis when their effects are known.
fn known_runtime_summary(image: &Image, addr: u64) -> Option<Summary> {
    if !image.go || image.isa != velk_base::target::Isa::X86_64 {
        return None;
    }
    let Some(function) = image.functions.get(&addr) else {
        return None;
    };
    let Some(name) = function.name.as_deref() else {
        return None;
    };
    let convention = crate::lift::convention_of(image, addr);
    let (arity, floats, noreturn, narrow_return, stack) = if name == "runtime.morestack_noctxt" {
        let stack = if convention == velk_types::types::Convention::GoAbi0 {
            let Some(arg_size) = image
                .go_argument_sizes
                .get()
                .and_then(|sizes| sizes.get(&addr))
                .copied()
            else {
                return None;
            };
            let Some(bytes) = arg_size.checked_add(7) else {
                return None;
            };
            let Ok(stack) = usize::try_from(bytes / 8) else {
                return None;
            };
            if stack != 1 {
                return None;
            }
            stack
        } else {
            1
        };
        (Some(0), Some(0), true, false, stack)
    } else if convention.go_registers() {
        match name {
            "runtime.panicdivide" => (Some(0), Some(0), true, false, 0),
            _ if runtime_noreturn(name) => {
                let Some(prototype) = velk_prototypes::prototypes::runtime(name) else {
                    return None;
                };
                (
                    Some(prototype.fixed()),
                    Some(prototype.floats()),
                    true,
                    prototype.narrow_return(),
                    0,
                )
            }
            _ if name.starts_with("runtime.") => {
                let Some(prototype) = velk_prototypes::prototypes::runtime(name) else {
                    return None;
                };
                (
                    Some(prototype.fixed()),
                    Some(prototype.floats()),
                    false,
                    prototype.narrow_return(),
                    0,
                )
            }
            _ => return None,
        }
    } else {
        return None;
    };
    if arity.is_some_and(|arity| arity > convention.arguments().len())
        || floats.is_some_and(|floats| floats > convention.float_arguments().len())
    {
        return None;
    }
    let clobbers = if name == "runtime.morestack_noctxt" {
        let mut clobbers = Registers::default();
        clobbers.insert(velk_arch::arch::x86::RDX);
        clobbers
    } else if noreturn {
        Registers::default()
    } else {
        convention.clobbered().iter().copied().collect()
    };
    Some(Summary {
        arity,
        floats,
        stack,
        narrow_return,
        clobbers: Some(clobbers),
        noreturn,
        ..Summary::default()
    })
}

/// Whether a callee can require parameter types that change under C promotions.
pub fn needs_parameter_analysis(program: &Program, addr: u64) -> bool {
    let image = &program.image;
    let Some(function) = image.functions.get(&addr) else {
        return false;
    };
    if function.sources.contains(&NameSource::Plt) {
        return false;
    }
    let summary = summary(program, addr);
    // A float argument is printed as the float it is only when the
    // callee's parameter says which.
    if summary.promoted_parameters != Some(false) || summary.floats.is_some_and(|count| count > 0) {
        return true;
    }
    velk_loader::loader::dwarf::has_promoted_parameters(image, addr)
        || matches!(super::calls::declaration(image, addr), Ok(Some(declaration))
            if declaration.signature.params.iter().any(|(_, ty)| velk_types::types::promoted_parameter(ty)))
}

/// What `prepare` does with the bodies it lifted without callee summaries.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Bodies {
    /// Kept for a caller that reads every body next.
    Kept,
    /// Dropped as the summaries settle; what needs one lifts again.
    Dropped,
}

/// Settles summaries before independent callers share the worker pool. Workers
/// must not wait for this cache's write lock while its owner joins nested work.
pub fn prepare(
    program: &Program,
    deadline: Option<std::time::Instant>,
    bodies: Bodies,
) -> velk_base::error::Result<()> {
    let image = &program.image;
    // Functions that do not reach each other settle on different threads
    // only when they are summarized together.
    const TOGETHER: usize = 512;
    let functions: Vec<u64> = image.functions.keys().copied().collect();
    for chunk in functions.chunks(TOGETHER) {
        if let Err(error) = velk_base::deadline::passed(deadline) {
            return Err(error);
        }
        let mut cache = program.summaries.write().expect("summaries lock");
        let mut roots = Vec::new();
        for &addr in chunk {
            if cache.contains_key(&addr) {
                continue;
            }
            match known_runtime_summary(image, addr) {
                Some(known) => {
                    cache.insert(addr, known);
                }
                None => roots.push(addr),
            }
        }
        if !roots.is_empty() {
            summarize(program, &roots, &mut cache, bodies);
        }
    }
    velk_base::deadline::passed(deadline)
}

/// What a call into the middle of a function, as Go's into its code that
/// zeroes or copies a block, knows of the code from there on: the
/// registers it changes. The rest is left unknown.
fn summary_for_interior_entry(program: &Program, addr: u64) -> Summary {
    let image = &program.image;
    let Some((_, function)) = image.functions.range(..addr).next_back() else {
        return Summary::default();
    };
    let Some(end) = function.size.map(|size| function.addr + size) else {
        return Summary::default();
    };
    if addr >= end || function.sources.contains(&NameSource::Plt) {
        return Summary::default();
    }
    // Its own calls are taken as the convention has them.
    let Ok(blocks) = lift_shared(program, addr, end - addr, &|_| Summary::default()) else {
        return Summary::default();
    };
    Summary {
        clobbers: super::clobbers::clobbers(
            &blocks,
            crate::lift::convention_of(image, function.addr),
            velk_arch::arch::stack_pointer(image.isa),
        ),
        ..Summary::default()
    }
}

/// The functions a body calls or jumps to, among the known functions, and
/// whether it calls itself.
fn callees(program: &Program, addr: u64) -> (Vec<u64>, bool) {
    let image = &program.image;
    let Some(blocks) = body(program, addr, &|_| Summary::default()) else {
        return (Vec::new(), false);
    };
    let mut out: Vec<u64> = blocks
        .iter()
        .flat_map(|block| &block.stmts)
        .filter_map(|stmt| match stmt {
            Stmt::Call {
                target: Some(target),
                ..
            } => Some(*target),
            _ => None,
        })
        .filter(|target| image.functions.contains_key(target))
        .collect();
    out.sort_unstable();
    out.dedup();
    let calls_itself = out.contains(&addr);
    out.retain(|target| *target != addr);
    (out, calls_itself)
}

#[expect(
    clippy::rc_buffer,
    reason = "Shared blocks retain Vec ownership so an unshared lift can be taken without cloning its blocks."
)]
pub(super) fn body(
    program: &Program,
    addr: u64,
    summaries: crate::lift::Summaries<'_>,
) -> Option<Arc<Vec<Block>>> {
    let image = &program.image;
    let Some((size, starts)) = lifted_as(image, addr) else {
        return None;
    };
    if starts.is_empty() {
        lift_shared(program, addr, size, summaries).ok()
    } else {
        crate::lift::lift_shared_with_targets(program, addr, size, &starts, summaries).ok()
    }
}

/// The size and the extra block starts `body` lifts the function at `addr`
/// with.
fn lifted_as(image: &Image, addr: u64) -> Option<(u64, HashSet<u64>)> {
    let Some(function) = image.functions.get(&addr) else {
        return None;
    };
    let size = function.size.unwrap_or(UNKNOWN_SIZE);
    let extent = addr..addr.saturating_add(size);
    let landing_pads = image.landing_pads_of(extent.clone());
    Some((
        size,
        super::exceptions::exception_starts(&landing_pads, extent),
    ))
}

/// The calls of every function reachable from `roots` and not yet
/// summarized, to others of them, and those of them that call themselves.
/// Each round lifts the functions the one before found, in parallel.
fn call_graph(
    program: &Program,
    roots: &[u64],
    known: &HashMap<u64, Summary>,
    runtime: &mut HashMap<u64, Summary>,
    use_runtime: bool,
    bodies: Bodies,
) -> (HashMap<u64, Vec<u64>>, HashSet<u64>) {
    let image = &program.image;
    velk_base::timing::scope!("summary::call_graph");
    let mut edges = HashMap::new();
    let mut recursive = HashSet::new();
    let mut round = roots.to_vec();
    while !round.is_empty() {
        let found = velk_base::parallel::map(&round, |addr| {
            let found = callees(program, *addr);
            // A function that calls another is lifted again once its
            // callees are summarized, so only the body of one that calls
            // nothing is worth keeping until then: every function of the
            // binary is lifted here before the first is settled.
            if bodies == Bodies::Dropped
                && (found.1 || !found.0.is_empty())
                && let Some((size, starts)) = lifted_as(image, *addr)
            {
                program.lifts.forget(*addr, size, &starts);
            }
            found
        });
        let mut next = Vec::new();
        for (addr, (callees, calls_itself)) in round.into_iter().zip(found) {
            if calls_itself {
                recursive.insert(addr);
            }
            if use_runtime {
                for callee in &callees {
                    if !known.contains_key(callee)
                        && !runtime.contains_key(callee)
                        && let Some(summary) = known_runtime_summary(image, *callee)
                    {
                        runtime.insert(*callee, summary);
                    }
                }
            }
            let callees: Vec<u64> = callees
                .into_iter()
                .filter(|callee| !known.contains_key(callee) && !runtime.contains_key(callee))
                .collect();
            next.extend(&callees);
            edges.insert(addr, callees);
        }
        next.sort_unstable();
        next.dedup();
        next.retain(|addr| !edges.contains_key(addr));
        round = next;
    }
    (edges, recursive)
}

/// The strongly connected parts of the call graph from `roots`, callees
/// before callers.
fn strongly_connected_components(roots: &[u64], edges: &HashMap<u64, Vec<u64>>) -> Vec<Vec<u64>> {
    struct Node {
        index: usize,
        low: usize,
        on_stack: bool,
    }
    let mut nodes: HashMap<u64, Node> = HashMap::new();
    let mut stack: Vec<u64> = Vec::new();
    let mut parts = Vec::new();
    let mut counter = 0;
    // Each frame: a function and how far through its callees the walk is.
    let mut walk: Vec<(u64, usize)> = Vec::new();
    let mut enter = |addr: u64,
                     nodes: &mut HashMap<u64, Node>,
                     stack: &mut Vec<u64>,
                     walk: &mut Vec<(u64, usize)>| {
        nodes.insert(
            addr,
            Node {
                index: counter,
                low: counter,
                on_stack: true,
            },
        );
        counter += 1;
        stack.push(addr);
        walk.push((addr, 0));
    };
    for &root in roots {
        if nodes.contains_key(&root) {
            continue;
        }
        enter(root, &mut nodes, &mut stack, &mut walk);
        while let Some((addr, next)) = walk.last().copied() {
            if let Some(callee) = edges[&addr].get(next).copied() {
                walk.last_mut().expect("frame").1 += 1;
                match nodes.get(&callee) {
                    None => enter(callee, &mut nodes, &mut stack, &mut walk),
                    Some(node) if node.on_stack => {
                        let index = node.index;
                        let low = &mut nodes.get_mut(&addr).expect("entered").low;
                        *low = (*low).min(index);
                    }
                    Some(_) => {}
                }
                continue;
            }
            walk.pop();
            let (index, low) = {
                let node = &nodes[&addr];
                (node.index, node.low)
            };
            if let Some((parent, _)) = walk.last() {
                let parent_low = &mut nodes.get_mut(parent).expect("entered").low;
                *parent_low = (*parent_low).min(low);
            }
            if low == index {
                let mut part = Vec::new();
                while let Some(member) = stack.pop() {
                    nodes.get_mut(&member).expect("entered").on_stack = false;
                    part.push(member);
                    if member == addr {
                        break;
                    }
                }
                part.sort_unstable();
                parts.push(part);
            }
        }
    }
    parts
}

/// Settles each part once the parts it calls are, those that do not
/// depend on each other on different threads. A part reads only the
/// summaries of its callees, which are final by then, so the order the
/// parts go in changes nothing.
fn settle_parts(
    program: &Program,
    parts: &[Vec<u64>],
    recursive: &HashSet<u64>,
    edges: &HashMap<u64, Vec<u64>>,
    known: &HashMap<u64, Summary>,
    runtime: &HashMap<u64, Summary>,
    bodies: Bodies,
) -> HashMap<u64, Summary> {
    let image = &program.image;
    velk_base::timing::scope!("summary::settle_parts");
    let part_of: HashMap<u64, usize> = parts
        .iter()
        .enumerate()
        .flat_map(|(index, part)| part.iter().map(move |addr| (*addr, index)))
        .collect();
    let mut waiting = vec![0; parts.len()];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); parts.len()];
    for (index, part) in parts.iter().enumerate() {
        let mut called: Vec<usize> = part
            .iter()
            .flat_map(|addr| &edges[addr])
            .map(|callee| part_of[callee])
            .filter(|callee| *callee != index)
            .collect();
        called.sort_unstable();
        called.dedup();
        waiting[index] = called.len();
        for callee in called {
            dependents[callee].push(index);
        }
    }
    let settled: HashMap<u64, OnceLock<Summary>> = part_of
        .keys()
        .map(|addr| (*addr, OnceLock::new()))
        .collect();
    let outside = |target: u64| {
        settled
            .get(&target)
            .and_then(OnceLock::get)
            .or_else(|| known.get(&target))
            .or_else(|| runtime.get(&target))
            .copied()
    };
    let work = |index: usize| {
        let part = &parts[index];
        let cyclic = part.len() > 1 || recursive.contains(&part[0]);
        for (addr, summary) in settle(program, part, cyclic, edges, &outside) {
            settled[&addr].set(summary).expect("settled once");
        }
        // The summaries are what is kept of a settled part: a body lifted
        // with them is needed again only to decompile the function itself.
        for &addr in part {
            if let Some((size, starts)) = lifted_as(image, addr) {
                match bodies {
                    Bodies::Kept => program.lifts.forget_summarized(addr, size, &starts),
                    Bodies::Dropped => program.lifts.forget(addr, size, &starts),
                }
            }
        }
    };
    let pool = if parts.len() <= 1 {
        None
    } else {
        velk_base::parallel::pool()
    };
    match pool {
        Some(pool) if pool.current_num_threads() > 1 => {
            let ready: Vec<usize> = (0..parts.len())
                .filter(|&index| waiting[index] == 0)
                .collect();
            let pending = PendingParts {
                waiting: waiting.into_iter().map(AtomicUsize::new).collect(),
                dependents,
                work,
            };
            pool.scope(|scope| {
                let pending = &pending;
                for index in ready {
                    scope.spawn(move |scope| pending.run(scope, index));
                }
            });
        }
        _ => {
            // strongly_connected_components puts every callee before its callers.
            for index in 0..parts.len() {
                work(index);
            }
        }
    }
    settled
        .into_iter()
        .map(|(addr, summary)| (addr, summary.into_inner().expect("every part settled")))
        .collect()
}

struct PendingParts<F> {
    waiting: Vec<AtomicUsize>,
    dependents: Vec<Vec<usize>>,
    work: F,
}

impl<F: Fn(usize) + Sync> PendingParts<F> {
    fn run<'scope>(&'scope self, scope: &rayon::Scope<'scope>, mut index: usize) {
        loop {
            (self.work)(index);
            let mut next = None;
            for &dependent in &self.dependents[index] {
                if self.waiting[dependent].fetch_sub(1, Ordering::AcqRel) == 1
                    && let Some(ready) = next.replace(dependent)
                {
                    scope.spawn(move |scope| self.run(scope, ready));
                }
            }
            let Some(ready) = next else { return };
            index = ready;
        }
    }
}

/// Summarizes the functions of one part, whose callees outside it are
/// settled, as `outside` gives them.
/// A part that is no cycle needs one pass: nothing in it depends on itself.
/// In a cycle, a function is summarized again only when one it calls
/// changed.
fn settle(
    program: &Program,
    part: &[u64],
    cyclic: bool,
    edges: &HashMap<u64, Vec<u64>>,
    outside: &(dyn Fn(u64) -> Option<Summary> + Sync),
) -> HashMap<u64, Summary> {
    let image = &program.image;
    if !cyclic {
        let addr = part[0];
        let initial = assumed(image, addr, /* cyclic */ false);
        let lookup = |target| {
            if target == addr {
                initial
            } else {
                outside(target).unwrap_or_default()
            }
        };
        let (found, _) = compute(program, addr, &lookup, None, /* with_clobbers */ true);
        return HashMap::from([(addr, merge(initial, found))]);
    }
    // Who calls each function, within the part.
    let members: HashSet<u64> = part.iter().copied().collect();
    let mut callers: HashMap<u64, Vec<u64>> = HashMap::new();
    for caller in part {
        for callee in edges.get(caller).into_iter().flatten() {
            if members.contains(callee) {
                callers.entry(*callee).or_default().push(*caller);
            }
        }
        // One calling itself depends on itself.
        callers.entry(*caller).or_default().push(*caller);
    }
    // Settle register changes before recovering arguments across calls in
    // the cycle, which may preserve argument registers.
    let clobbers = settle_clobbers(program, part, &callers, outside);
    let mut current: HashMap<u64, Summary> = part
        .iter()
        .map(|addr| (*addr, assumed(image, *addr, /* cyclic */ true)))
        .collect();
    // Start from what can only grow: no arguments, and returning unless the
    // name says otherwise; a pass can only add arguments and remove
    // returns and narrow returns, so the work ends.
    // Each round summarizes again, in parallel, every function one it calls
    // changed in the round before.
    let mut pending: Vec<u64> = part.to_vec();
    let mut passes: HashMap<u64, usize> = HashMap::new();
    let mut seen: HashMap<u64, CachedSignature> = HashMap::new();
    let mut unsettled = false;
    while !pending.is_empty() {
        pending.retain(|addr| {
            let count = passes.entry(*addr).or_default();
            *count += 1;
            unsettled |= *count > 8;
            *count <= 8
        });
        let found = {
            let lookup = |target: u64| {
                let mut summary = current
                    .get(&target)
                    .copied()
                    .or_else(|| outside(target))
                    .unwrap_or_default();
                if !image.go
                    && image.isa != velk_base::target::Isa::AArch64
                    && let Some(known) = clobbers.get(&target)
                {
                    summary.clobbers = *known;
                }
                summary
            };
            velk_base::parallel::map(&pending, |addr| {
                compute(
                    program,
                    *addr,
                    &lookup,
                    seen.get(addr),
                    /* with_clobbers */ false,
                )
            })
        };
        let mut next = Vec::new();
        for (addr, (found, lifted)) in pending.iter().zip(found) {
            if let Some(lifted) = lifted {
                seen.insert(*addr, lifted);
            }
            let merged = merge(current[addr], found);
            // A caller reads only what its lift and its narrow return do.
            let heard = |summary: Summary| (call_summary(summary), summary.narrow_return);
            if heard(merged) != heard(current[addr]) {
                next.extend(callers.get(addr).into_iter().flatten());
            }
            current.insert(*addr, merged);
        }
        next.sort_unstable();
        next.dedup();
        pending = next;
    }
    // Given up on before it settled, a narrow return is still only assumed.
    if unsettled {
        for summary in current.values_mut() {
            summary.narrow_return = false;
        }
    }
    for (addr, clobbers) in clobbers {
        current.get_mut(&addr).expect("a member").clobbers = clobbers;
    }
    current
}

/// What a function of a part is taken to be before its first pass.
fn assumed(image: &Image, addr: u64, cyclic: bool) -> Summary {
    let named = by_name(image, addr);
    let none = cyclic.then_some(0);
    Summary {
        arity: named.arity.or(none),
        floats: named.floats.or(none),
        inputs: cyclic.then_some(Registers::default()),
        narrow_return: true,
        ..named
    }
}

/// The registers each function of a cycle changes, from none: a function
/// changes what some way out of it does, its callees' changes included.
/// Each round finds them again, in parallel, for every function one it
/// calls changed in the round before. A round can only add registers, so
/// the work ends; given up on before it does, they are not known.
fn settle_clobbers(
    program: &Program,
    part: &[u64],
    callers: &HashMap<u64, Vec<u64>>,
    outside: &(dyn Fn(u64) -> Option<Summary> + Sync),
) -> HashMap<u64, Option<Registers>> {
    let image = &program.image;
    // Each function is lifted once, the rest of the cycle as the settling
    // of the other fields starts it: each call returns unless the name says
    // otherwise, which only adds ways out, and passes no arguments. What
    // its calls into the cycle change is then looked up each round.
    let lookup = |target: u64| match part.binary_search(&target) {
        Ok(_) => assumed(image, target, true),
        Err(_) => outside(target).unwrap_or_default(),
    };
    let bodies: HashMap<u64, Option<Vec<Block>>> = part
        .iter()
        .copied()
        .zip(velk_base::parallel::map(part, |addr| {
            own_body(program, *addr, &lookup)
        }))
        .collect();
    let convention = |addr: u64| crate::lift::convention_of(image, addr);
    let sp = velk_arch::arch::stack_pointer(image.isa);
    let mut current: HashMap<u64, Option<Registers>> = part
        .iter()
        .map(|addr| (*addr, Some(Registers::default())))
        .collect();
    let mut pending: Vec<u64> = part.to_vec();
    let mut passes: HashMap<u64, usize> = HashMap::new();
    while !pending.is_empty() {
        for addr in &pending {
            let count = passes.entry(*addr).or_default();
            *count += 1;
            if *count > 8 {
                return part.iter().map(|addr| (*addr, None)).collect();
            }
        }
        let found = {
            let known = |target: u64| current.get(&target).copied();
            velk_base::parallel::map(&pending, |addr| {
                bodies[addr].as_ref().and_then(|blocks| {
                    super::clobbers::clobbers_knowing(blocks, convention(*addr), sp, &known)
                })
            })
        };
        let mut next = Vec::new();
        for (addr, found) in pending.iter().zip(found) {
            let merged = match (current[addr], found) {
                (Some(a), Some(b)) => Some(Registers(a.0 | b.0)),
                _ => None,
            };
            if merged != current[addr] {
                next.extend(callers.get(addr).into_iter().flatten());
            }
            current.insert(*addr, merged);
        }
        next.sort_unstable();
        next.dedup();
        pending = next;
    }
    current
}

/// The body of the function at `addr` as its own registers flow through
/// it, lifted knowing of its callees what `summaries` says: none for a
/// linkage stub, whose callee is in another module.
fn own_body(
    program: &Program,
    addr: u64,
    summaries: crate::lift::Summaries<'_>,
) -> Option<Vec<Block>> {
    let image = &program.image;
    let Some(function) = image.functions.get(&addr) else {
        return None;
    };
    if function.sources.contains(&NameSource::Plt) {
        return None;
    }
    let Some(blocks) = body(program, addr, summaries) else {
        return None;
    };
    Some(without_stack_growth(image, &blocks))
}

/// The blocks, less those growing a Go stack, which restart the function
/// with its registers as they came in.
fn without_stack_growth(image: &Image, blocks: &[Block]) -> Vec<Block> {
    let mut blocks = blocks.to_vec();
    if image.go {
        super::go_entry::drop_stack_growth_check(&mut blocks, image);
    }
    blocks
}

/// The registers the function at `addr`, lifted as `blocks`, changes.
fn clobbers_of(image: &Image, addr: u64, blocks: &[Block]) -> Option<Registers> {
    let convention = crate::lift::convention_of(image, addr);
    let sp = velk_arch::arch::stack_pointer(image.isa);
    if !image.go {
        return super::clobbers::clobbers(blocks, convention, sp);
    }
    super::clobbers::clobbers(&without_stack_growth(image, blocks), convention, sp)
}

/// What a function is known to be once a pass finds `next`: what only
/// grows keeps the most either says.
fn merge(current: Summary, next: Summary) -> Summary {
    Summary {
        promoted_parameters: match (current.promoted_parameters, next.promoted_parameters) {
            (Some(a), Some(b)) => Some(a || b),
            (a, b) => a.or(b),
        },
        arity: match (current.arity, next.arity) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        },
        floats: match (current.floats, next.floats) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        },
        pointers: current.pointers | next.pointers,
        inputs: match (current.inputs, next.inputs) {
            (Some(a), Some(b)) => Some(Registers(a.0 | b.0)),
            (_, next) => next,
        },
        noreturn: current.noreturn || next.noreturn,
        stack: current.stack.max(next.stack),
        stack_widths: next.stack_widths,
        stack_results: next.stack_results,
        indirect_result: current.indirect_result || next.indirect_result,
        narrow_return: current.narrow_return && next.narrow_return,
        float_return: next.float_return,
        further_from: current.further_from.max(next.further_from),
        clobbers: next.clobbers,
    }
}

/// What the name alone says: a known library function that never returns.
fn by_name(image: &Image, addr: u64) -> Summary {
    let Some(function) = image.functions.get(&addr) else {
        return Summary::default();
    };
    let Some(name) = function.name.as_deref() else {
        return Summary::default();
    };
    named(image, name, function.sources.contains(&NameSource::Plt))
}

/// What is known of an imported function another module defines, by its
/// name.
pub(crate) fn import(image: &Image, name: &str) -> Summary {
    named(image, name, true)
}

/// What a function's name says; an import's also gives the arguments its
/// prototype takes.
fn named(image: &Image, name: &str, imported: bool) -> Summary {
    let unprefixed = name
        .strip_prefix('_')
        .filter(|_| image.format == velk_base::target::Format::MachO)
        .unwrap_or(name);
    let noreturn = NORETURN_IMPORTS.contains(&unprefixed) || runtime_noreturn(unprefixed);
    let prototype = imported
        .then(|| velk_prototypes::prototypes::for_image(name, image))
        .flatten();
    Summary {
        arity: prototype.map(velk_prototypes::prototypes::Prototype::fixed),
        promoted_parameters: None,
        // A variadic function may read floating-point arguments its format
        // string asks for.
        floats: prototype
            .filter(|prototype| !prototype.variadic)
            .map(velk_prototypes::prototypes::Prototype::floats),
        inputs: None,
        pointers: prototype.map_or(0, velk_prototypes::prototypes::Prototype::pointers),
        noreturn,
        stack: 0,
        stack_widths: [0; 16],
        stack_results: [(0, 0); 9],
        indirect_result: false,
        narrow_return: prototype.is_some_and(velk_prototypes::prototypes::Prototype::narrow_return),
        float_return: prototype
            .and_then(|prototype| prototype.ret.precision())
            .map_or(0, |precision| precision.bits() / 8),
        clobbers: None,
        further_from: 0,
    }
}

/// A body, its signature and exception ranges, kept when both inputs agree.
struct CachedSignature {
    #[allow(
        clippy::rc_buffer,
        reason = "The cache retains the body allocation for pointer identity checks."
    )]
    blocks: Arc<Vec<Block>>,
    signature: Arc<signature::Signature>,
    landing_pads: LandingPads,
}

type LandingPads = Vec<(u64, Vec<(u64, u64)>)>;

/// The signature of `function` from its body `blocks`. On the 64-bit ARM
/// and RISC-V conventions, a function that never writes the return register
/// and whose callers all ignore it is read as returning nothing, so that
/// the register is no parameter it returns unchanged.
fn recover_signature(
    program: &Program,
    function: &velk_loader::loader::Function,
    blocks: &[Block],
    landing_pads: &[(u64, Vec<(u64, u64)>)],
) -> signature::Signature {
    let image = &program.image;
    let returns_nothing = matches!(
        crate::lift::convention_of(image, function.addr),
        velk_types::types::Convention::Aapcs64
            | velk_types::types::Convention::Lp64
            | velk_types::types::Convention::GoArm64
    ) && !blocks.iter().flat_map(|block| &block.stmts).any(|stmt| {
        velk_ir::ir::visit::statement_registers(stmt)
            .0
            .contains(&velk_arch::arch::RETURN)
    }) && super::results::ignored_by_callers(program, function.addr);
    if !returns_nothing {
        return signature::recover_for(image, function, blocks, landing_pads);
    }
    let mut blocks = blocks.to_vec();
    for stmt in blocks.iter_mut().flat_map(|block| &mut block.stmts) {
        if let Stmt::Ret { value, .. } = stmt {
            *value = velk_ir::ir::Expr::Const(0);
        }
    }
    signature::recover_for(image, function, &blocks, landing_pads)
}

/// How many of `registers` pass arguments to a function of `signature`.
fn argument_count(
    signature: &signature::Signature,
    convention: velk_types::types::Convention,
    registers: &[u16],
) -> usize {
    // Under o32 a float argument takes the place of general registers,
    // so the registers a call reads run up to the last one named.
    if convention == velk_types::types::Convention::O32 {
        return registers
            .iter()
            .rposition(|register| {
                signature
                    .params
                    .iter()
                    .any(|param| param.index == *register)
            })
            .map_or(0, |last| last + 1);
    }
    // A Go closure's context is no argument a call passes in order.
    signature
        .params
        .iter()
        .filter(|param| param.name != "closure" && registers.contains(&param.index))
        .count()
}

/// The summary of the function at `addr` from its body; the registers it
/// changes are left unknown unless `with_clobbers`.
fn compute(
    program: &Program,
    addr: u64,
    summaries: crate::lift::Summaries<'_>,
    seen: Option<&CachedSignature>,
    with_clobbers: bool,
) -> (Summary, Option<CachedSignature>) {
    let image = &program.image;
    let named = by_name(image, addr);
    let Some(function) = image.functions.get(&addr) else {
        return (named, None);
    };
    // A linkage stub only jumps on: its callee is in another module.
    if function.sources.contains(&NameSource::Plt) {
        return (named, None);
    }
    let Some(blocks) = body(program, addr, summaries) else {
        return (named, None);
    };
    let convention = crate::lift::convention_of(image, addr);
    let extent = addr..addr.saturating_add(function.size.unwrap_or(UNKNOWN_SIZE));
    let landing_pads = image.landing_pads_of(extent);
    let signature = match seen {
        Some(before)
            if Arc::ptr_eq(&before.blocks, &blocks) && before.landing_pads == landing_pads =>
        {
            before.signature.clone()
        }
        _ => Arc::new(recover_signature(program, function, &blocks, &landing_pads)),
    };
    let count = |registers: &[u16]| argument_count(&signature, convention, registers);
    let declared_no_arguments = matches!(
        convention,
        velk_types::types::Convention::Aapcs64 | velk_types::types::Convention::Lp64
    ) && count(convention.arguments()) == 1
        && signature.params[0].index == velk_arch::arch::RETURN
        && matches!(super::calls::declaration(image, addr), Ok(Some(declaration))
            if declaration.signature.ret == velk_types::types::CType::Void
                && declaration.signature.params.is_empty()
                && !declaration.signature.variadic);
    let wide_return = velk_arch::arch::pointer_bytes(image.isa) == 4
        && crate::lift::pairs32::types(program, addr)
            .is_some_and(|(_, ret)| crate::lift::pairs32::wide(&ret));
    let runtime = super::go_types::runtime(image, addr);
    // Go's function table gives the bytes of a function's arguments, among
    // them a spill slot of at least one byte for each argument a register
    // passes: no more registers carry arguments than that.
    let argument_bytes = image
        .go_argument_sizes
        .get()
        .filter(|_| image.go)
        .and_then(|sizes| sizes.get(&addr))
        .map_or(usize::MAX, |&bytes| bytes as usize)
        // Its function data may list each register that passes one.
        .min(velk_loader::loader::go::argument_registers(image, addr).unwrap_or(usize::MAX));
    let summary = Summary {
        promoted_parameters: (!image.go).then(|| {
            signature.params.iter().any(|param| velk_types::types::promoted_parameter(&param.ty))
                || signature.stack_widths.iter().any(|width| *width < 4)
                // Optimization can expose a parameter passed unchanged to a prototype.
                || blocks.iter().flat_map(|block| &block.stmts).any(|stmt| {
                    velk_prototypes::prototypes::called(image, stmt).is_some_and(|prototype| {
                        prototype.params.iter().any(velk_types::types::promoted_parameter)
                    })
                })
        }),
        arity: Some(
            if let Some(prototype) = runtime {
                prototype.fixed()
            } else if declared_no_arguments {
                0
            } else {
                count(convention.arguments())
            }
            .min(argument_bytes),
        ),
        floats: Some(count(convention.float_arguments()).min(argument_bytes)),
        inputs: if runtime.is_some() {
            None
        } else {
            signature
                .inputs
                .map(|inputs| Registers(inputs.0 & signature.arguments.0))
        },
        pointers: runtime.map_or_else(
            || {
                convention
                    .arguments()
                    .iter()
                    .enumerate()
                    .filter(|(_, register)| {
                        signature
                            .params
                            .iter()
                            .any(|param| param.index == **register && param.ty.is_pointer())
                    })
                    .fold(0, |bits, (position, _)| bits | 1 << position)
            },
            |_| 0,
        ),
        noreturn: named.noreturn
            || (!can_return(&blocks)
                && !function
                    .name
                    .as_deref()
                    .is_some_and(|name| RETURNING_RUNTIME.contains(&name))),
        stack: signature.stack.len(),
        stack_widths: std::array::from_fn(|slot| match signature.stack_widths.get(slot) {
            Some(8) | None => 0,
            Some(width) => *width,
        }),
        stack_results: std::array::from_fn(|position| {
            match (
                signature.stack_results.get(position),
                convention.stack_arguments(),
            ) {
                (Some((at, width)), Some(start)) => ((at - start) as u16, *width),
                _ => (0, 0),
            }
        }),
        indirect_result: signature.indirect_result,
        // One returning on the stack leaves nothing in the return register.
        narrow_return: runtime.map_or_else(
            || {
                !wide_return
                    && signature.stack_results.is_empty()
                    && crate::passes::widths::returns_32(&blocks, &|target| {
                        summaries(target).narrow_return
                    })
            },
            velk_prototypes::prototypes::Prototype::narrow_return,
        ),
        // What the debug information declares, or else what the body
        // leaves in the float return register on every path.
        float_return: match (runtime, super::calls::declaration(image, addr)) {
            (Some(prototype), _) => prototype.ret.precision(),
            (None, Ok(Some(declaration))) => declaration.signature.ret.precision(),
            (None, _) if signature.stack_results.is_empty() => {
                super::float_result::float_result_of(&blocks, program, addr, &|target| {
                    summaries(target).float_return
                })
            }
            (None, _) => None,
        }
        .map_or(0, |precision| precision.bits() / 8),
        clobbers: with_clobbers
            .then(|| clobbers_of(image, addr, &blocks))
            .flatten(),
        further_from: if runtime.is_none() {
            super::variadic::further_arguments_from(&blocks, convention)
        } else {
            0
        },
    };
    (
        summary,
        Some(CachedSignature {
            blocks,
            signature,
            landing_pads,
        }),
    )
}

/// Whether some path from the entry reaches a return, an unknown jump, or
/// the end of the code; a call that does not return ends its block in a trap.
fn can_return(blocks: &[Block]) -> bool {
    if blocks.is_empty() {
        return true;
    }
    let mut seen = vec![false; blocks.len()];
    let mut work = vec![0];
    while let Some(index) = work.pop() {
        if std::mem::replace(&mut seen[index], true) {
            continue;
        }
        let block = &blocks[index];
        match block.stmts.last() {
            Some(Stmt::Ret { .. } | Stmt::BrIndirect { .. } | Stmt::Br { target: None, .. }) => {
                return true;
            }
            Some(Stmt::Trap { .. }) => {}
            last => {
                let next = velk_ir::ir::cfg::block_successors(blocks, index);
                // Code that runs off the end of what was lifted may go anywhere.
                let terminated = matches!(
                    last,
                    Some(
                        Stmt::Br { .. }
                            | Stmt::Brif { .. }
                            | Stmt::BrifFlags { .. }
                            | Stmt::Switch { .. }
                    )
                );
                if next.is_empty() && !terminated {
                    return true;
                }
                work.extend(next);
            }
        }
    }
    false
}

#[cfg(test)]
mod tests;

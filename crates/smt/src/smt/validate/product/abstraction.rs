//! A query with each computation the solvers reason about slowly made an
//! unknown function of the bit-vectors it reads: floating-point arithmetic
//! that yields a bit-vector or a truth value, products of two values that
//! are not constants, and division by one. Two computations of one form
//! over the same values are still equal, so a rewrite that keeps them alike
//! is proved without the solver reasoning about them: a proof of the
//! abstracted query is one of the query. Its models are any functions, so
//! they serve only to drop invariant candidates.

use std::cell::RefCell;
use std::collections::HashMap;

use crate::smt::validate::integer::{Sexp, parse, print};

/// Operations that take floating-point values to a bit-vector or a truth
/// value; `fp.to_sbv` and `fp.to_ubv` are indexed ones.
const CROSSING: [&str; 13] = [
    "fp.to_ieee_bv",
    "fp.isNaN",
    "fp.lt",
    "fp.leq",
    "fp.gt",
    "fp.geq",
    "fp.eq",
    "fp.isZero",
    "fp.isInfinite",
    "fp.isNegative",
    "fp.isPositive",
    "fp.isNormal",
    "fp.isSubnormal",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sort {
    Bool,
    Bits(u32),
    /// Memory, or anything else the abstraction passes by.
    Other,
}

#[derive(Default)]
struct Abstraction {
    symbols: HashMap<String, Sort>,
    scopes: RefCell<Vec<HashMap<String, Sort>>>,
    /// The function of each form and argument widths, with its result.
    functions: HashMap<(String, Vec<u32>), (String, Sort)>,
    order: Vec<(String, Vec<u32>, Sort)>,
}

/// `query` with its slow computations abstracted, or none when it has none
/// or a form the abstraction does not know.
pub(super) fn abstracted(query: &str) -> Option<String> {
    if !["(fp.", "(bvmul", "div ", "rem ", "(bvsmod"]
        .iter()
        .any(|operation| query.contains(operation))
    {
        return None;
    }
    let commands = parse(query)?;
    let mut abstraction = Abstraction::default();
    let mut options = Vec::new();
    let mut rest = Vec::new();
    for command in &commands {
        let Sexp::List(items) = command else {
            return None;
        };
        let [Sexp::Atom(keyword), ..] = items.as_slice() else {
            return None;
        };
        match (keyword.as_str(), &items[1..]) {
            ("set-option", _) => options.push(print(command)),
            ("declare-const", [Sexp::Atom(name), sort])
            | ("declare-fun", [Sexp::Atom(name), Sexp::List(_), sort]) => {
                abstraction.symbols.insert(name.clone(), declared(sort));
                rest.push(print(command));
            }
            ("define-fun", [Sexp::Atom(name), Sexp::List(parameters), sort, body])
                if parameters.is_empty() =>
            {
                let body = abstraction.term(body)?;
                abstraction.symbols.insert(name.clone(), declared(sort));
                rest.push(format!(
                    "(define-fun {name} () {} {})",
                    print(sort),
                    print(&body)
                ));
            }
            ("assert", [term]) => {
                rest.push(format!("(assert {})", print(&abstraction.term(term)?)));
            }
            _ => return None,
        }
    }
    if abstraction.order.is_empty() {
        return None;
    }
    let mut text = options.join("\n");
    for (name, widths, result) in &abstraction.order {
        let arguments: Vec<String> = widths
            .iter()
            .map(|width| format!("(_ BitVec {width})"))
            .collect();
        let result = match result {
            Sort::Bool => "Bool".to_owned(),
            Sort::Bits(width) => format!("(_ BitVec {width})"),
            Sort::Other => return None,
        };
        text.push_str(&format!(
            "\n(declare-fun {name} ({}) {result})",
            arguments.join(" ")
        ));
    }
    for command in rest {
        text.push('\n');
        text.push_str(&command);
    }
    text.push('\n');
    Some(text)
}

fn declared(sort: &Sexp) -> Sort {
    match sort {
        Sexp::Atom(atom) if atom == "Bool" => Sort::Bool,
        Sexp::List(items) => match items.as_slice() {
            [
                Sexp::Atom(underscore),
                Sexp::Atom(bitvec),
                Sexp::Atom(width),
            ] if underscore == "_" && bitvec == "BitVec" => {
                width.parse().map_or(Sort::Other, Sort::Bits)
            }
            _ => Sort::Other,
        },
        Sexp::Atom(_) => Sort::Other,
    }
}

/// The operator of `term`: its head, or the name of an indexed head.
fn operator(term: &Sexp) -> Option<&str> {
    let Sexp::List(items) = term else {
        return None;
    };
    match items.first()? {
        Sexp::Atom(atom) => Some(atom),
        Sexp::List(indexed) => match indexed.as_slice() {
            [Sexp::Atom(underscore), Sexp::Atom(name), ..] if underscore == "_" => Some(name),
            _ => None,
        },
    }
}

/// The index `at` of an indexed head.
fn index(term: &Sexp, at: usize) -> Option<u32> {
    let Sexp::List(items) = term else {
        return None;
    };
    let Sexp::List(indexed) = items.first()? else {
        return None;
    };
    match indexed.get(at + 2)? {
        Sexp::Atom(number) => number.parse().ok(),
        Sexp::List(_) => None,
    }
}

fn crossing(term: &Sexp) -> bool {
    nonlinear(term)
        || operator(term).is_some_and(|name| {
            CROSSING.contains(&name) || matches!(name, "fp.to_sbv" | "fp.to_ubv")
        })
}

/// Whether `term` multiplies two values that are not constants, or divides
/// by one.
fn nonlinear(term: &Sexp) -> bool {
    let Sexp::List(items) = term else {
        return false;
    };
    let constant = |item: &Sexp| match item {
        Sexp::Atom(atom) => atom.starts_with('#'),
        Sexp::List(parts) => matches!(
            parts.as_slice(),
            [Sexp::Atom(underscore), Sexp::Atom(value), _]
                if underscore == "_" && value.starts_with("bv")
        ),
    };
    match operator(term) {
        Some("bvmul") => items[1..].iter().filter(|item| !constant(item)).count() > 1,
        Some("bvudiv" | "bvsdiv" | "bvurem" | "bvsrem" | "bvsmod") => {
            items.get(2).is_some_and(|divisor| !constant(divisor))
        }
        _ => false,
    }
}

/// Whether `term` is a floating-point value.
fn floating(term: &Sexp) -> bool {
    operator(term).is_some_and(|name| {
        matches!(
            name,
            "to_fp" | "to_fp_unsigned" | "fp" | "+zero" | "-zero" | "+oo" | "-oo" | "NaN"
        ) || (name.starts_with("fp.") && !crossing(term))
    })
}

/// The width in bits of the floating-point value `term`.
fn float_bits(term: &Sexp) -> Option<u32> {
    match operator(term)? {
        "to_fp" | "to_fp_unsigned" | "+zero" | "-zero" | "+oo" | "-oo" | "NaN" => {
            Some(index(term, 0)? + index(term, 1)?)
        }
        _ => {
            let Sexp::List(items) = term else {
                return None;
            };
            items[1..]
                .iter()
                .filter(|item| floating(item))
                .find_map(float_bits)
        }
    }
}

impl Abstraction {
    fn sort(&self, term: &Sexp) -> Option<Sort> {
        match term {
            Sexp::Atom(atom) => {
                let scoped = self
                    .scopes
                    .borrow()
                    .iter()
                    .rev()
                    .find_map(|scope| scope.get(atom).copied());
                if let Some(sort) = scoped.or_else(|| self.symbols.get(atom).copied()) {
                    return Some(sort);
                }
                match atom.as_str() {
                    "true" | "false" => Some(Sort::Bool),
                    _ if atom.starts_with("#x") => Some(Sort::Bits(4 * (atom.len() as u32 - 2))),
                    _ if atom.starts_with("#b") => Some(Sort::Bits(atom.len() as u32 - 2)),
                    _ => None,
                }
            }
            Sexp::List(items) => {
                let name = operator(term)?;
                let operand = |at: usize| self.sort(items.get(at)?);
                let bits = |sort: Option<Sort>| match sort {
                    Some(Sort::Bits(width)) => Some(width),
                    _ => None,
                };
                Some(match name {
                    _ if matches!(items.first(), Some(Sexp::List(_))) => match name {
                        "extract" => Sort::Bits(index(term, 0)? - index(term, 1)? + 1),
                        "zero_extend" | "sign_extend" => {
                            Sort::Bits(index(term, 0)? + bits(operand(1))?)
                        }
                        "repeat" => Sort::Bits(index(term, 0)? * bits(operand(1))?),
                        "rotate_left" | "rotate_right" => operand(1)?,
                        "fp.to_sbv" | "fp.to_ubv" => Sort::Bits(index(term, 0)?),
                        _ => return None,
                    },
                    "_" => match items.get(2)? {
                        Sexp::Atom(width) => Sort::Bits(width.parse().ok()?),
                        Sexp::List(_) => return None,
                    },
                    "fp.to_ieee_bv" => Sort::Bits(float_bits(items.get(1)?)?),
                    "concat" => Sort::Bits(
                        items[1..]
                            .iter()
                            .map(|item| bits(self.sort(item)))
                            .sum::<Option<u32>>()?,
                    ),
                    "ite" => operand(2)?,
                    "select" => Sort::Bits(8),
                    "store" => Sort::Other,
                    "let" => {
                        let Sexp::List(bindings) = items.get(1)? else {
                            return None;
                        };
                        let mut scope = HashMap::new();
                        for binding in bindings {
                            let Sexp::List(pair) = binding else {
                                return None;
                            };
                            let [Sexp::Atom(bound), value] = pair.as_slice() else {
                                return None;
                            };
                            scope.insert(bound.clone(), self.sort(value)?);
                        }
                        self.scopes.borrow_mut().push(scope);
                        let sort = self.sort(items.get(2)?);
                        self.scopes.borrow_mut().pop();
                        sort?
                    }
                    "=" | "distinct" | "and" | "or" | "not" | "=>" | "xor" | "bvult" | "bvule"
                    | "bvugt" | "bvuge" | "bvslt" | "bvsle" | "bvsgt" | "bvsge" => Sort::Bool,
                    _ if CROSSING.contains(&name) => Sort::Bool,
                    _ if name.starts_with("bv") => operand(1)?,
                    _ => self
                        .order
                        .iter()
                        .find(|(function, ..)| function == name)
                        .map(|(.., result)| *result)?,
                })
            }
        }
    }

    /// `term` with its slow computations abstracted.
    fn term(&mut self, term: &Sexp) -> Option<Sexp> {
        let Sexp::List(items) = term else {
            return Some(term.clone());
        };
        if crossing(term) {
            let mut leaves = Vec::new();
            let form = self.form(term, &mut leaves)?;
            let widths = leaves
                .iter()
                .map(|(original, _)| match self.sort(original)? {
                    Sort::Bits(width) => Some(width),
                    _ => None,
                })
                .collect::<Option<Vec<u32>>>()?;
            let result = self.sort(term)?;
            let key = (print(&form), widths.clone());
            let name = if let Some((name, _)) = self.functions.get(&key) {
                name.clone()
            } else {
                let name = format!("vlk.opaque{}", self.order.len());
                self.functions.insert(key, (name.clone(), result));
                self.order.push((name.clone(), widths, result));
                name
            };
            return Some(if leaves.is_empty() {
                Sexp::Atom(name)
            } else {
                let mut applied = vec![Sexp::Atom(name)];
                applied.extend(leaves.into_iter().map(|(_, leaf)| leaf));
                Sexp::List(applied)
            });
        }
        if operator(term) == Some("let") {
            let Sexp::List(bindings) = items.get(1)? else {
                return None;
            };
            let mut scope = HashMap::new();
            let mut abstracted = Vec::new();
            for binding in bindings {
                let Sexp::List(pair) = binding else {
                    return None;
                };
                let [Sexp::Atom(bound), value] = pair.as_slice() else {
                    return None;
                };
                scope.insert(bound.clone(), self.sort(value)?);
                abstracted.push(Sexp::List(vec![
                    Sexp::Atom(bound.clone()),
                    self.term(value)?,
                ]));
            }
            self.scopes.borrow_mut().push(scope);
            let body = self.term(items.get(2)?);
            self.scopes.borrow_mut().pop();
            return Some(Sexp::List(vec![
                items[0].clone(),
                Sexp::List(abstracted),
                body?,
            ]));
        }
        Some(Sexp::List(
            items
                .iter()
                .map(|item| self.term(item))
                .collect::<Option<Vec<Sexp>>>()?,
        ))
    }

    /// The form of the floating-point computation `term`, each bit-vector
    /// it reads a numbered placeholder, with those bit-vectors, as given and
    /// abstracted, in `leaves`.
    fn form(&mut self, term: &Sexp, leaves: &mut Vec<(Sexp, Sexp)>) -> Option<Sexp> {
        let Sexp::List(items) = term else {
            return Some(term.clone());
        };
        let converts =
            nonlinear(term) || matches!(operator(term), Some("to_fp" | "to_fp_unsigned"));
        let mut form = vec![items[0].clone()];
        for item in &items[1..] {
            let kept = match item {
                Sexp::Atom(atom)
                    if converts
                        && (matches!(atom.as_str(), "RNE" | "RNA" | "RTP" | "RTN" | "RTZ")
                            || atom.chars().all(|c| c.is_ascii_digit() || c == '.')) =>
                {
                    item.clone()
                }
                _ if converts && !floating(item) => {
                    let abstracted = self.term(item)?;
                    leaves.push((item.clone(), abstracted));
                    Sexp::Atom(format!("#{}", leaves.len() - 1))
                }
                _ => self.form(item, leaves)?,
            };
            form.push(kept);
        }
        Some(Sexp::List(form))
    }
}

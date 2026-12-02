use std::collections::HashMap;

pub(super) enum Placement {
    Assignments,
    Scoped,
}

/// Declare locals at their first assignment when all uses remain in its scope.
pub(super) fn fold(
    declarations: &mut String,
    body: &str,
    candidates: impl Iterator<Item = (String, String)>,
    placement: Placement,
) -> String {
    let lines: Vec<&str> = body.split_inclusive('\n').collect();
    let discovery = discover(declarations, body, &lines, candidates, placement);
    *declarations = discovery.declarations;
    let replacements = discovery.replacements;
    let mut result = String::with_capacity(body.len());
    for (position, line) in lines.iter().enumerate() {
        result.push_str(replacements.get(&position).map_or(*line, String::as_str));
    }
    result
}

struct Discovery {
    declarations: String,
    replacements: HashMap<usize, String>,
}

fn discover(
    declarations: &str,
    body: &str,
    lines: &[&str],
    candidates: impl Iterator<Item = (String, String)>,
    placement: Placement,
) -> Discovery {
    let mut declarations = declarations.to_owned();
    let candidates: HashMap<_, _> = candidates.collect();
    let mut scopes = Vec::with_capacity(lines.len());
    let mut stack = Vec::new();
    let mut labels = HashMap::new();
    let mut jumps = Vec::new();
    for (position, line) in lines.iter().enumerate() {
        let text = line.trim();
        if text.starts_with('}') {
            stack.pop();
        }
        scopes.push(stack.clone());
        if text.ends_with(':') {
            labels.insert(text.trim_end_matches(':'), position);
        }
        for (at, _) in text.match_indices("goto ") {
            let name = text[at + 5..].split(';').next().unwrap_or("");
            jumps.push((position, name));
        }
        if text.ends_with('{') {
            stack.push(position);
        }
    }
    let mut replacements = HashMap::new();
    for (name, declaration) in candidates {
        let search = super::variables::WordSearch::new(&name);
        let Some(position) = lines.iter().position(|line| search.contains(line)) else {
            continue;
        };
        let line = lines[position];
        let for_initializer = if matches!(placement, Placement::Scoped)
            && line.trim_end().ends_with('{')
            && line.matches(';').count() == 2
        {
            line.trim_start()
                .strip_prefix("for (")
                .and_then(|header| header.split_once(';'))
        } else {
            None
        };
        let assignment = for_initializer.map_or(line.trim_start(), |(init, _)| init);
        let Some(value) = assignment.strip_prefix(&format!("{name} = ")) else {
            continue;
        };
        let terminated = for_initializer.is_some()
            || line.trim_end().ends_with(';')
            || (matches!(placement, Placement::Scoped)
                && line
                    .split_once("; /*")
                    .is_some_and(|(_, comment)| comment.trim_end().ends_with("*/")));
        if !terminated || search.contains(value) {
            continue;
        }
        if matches!(placement, Placement::Assignments) {
            // Score exit merging with the existing assignment placement rules.
            let indentation = line.len() - line.trim_start().len();
            let after_label = lines[..position]
                .iter()
                .rev()
                .find(|line| {
                    let text = line.trim();
                    !text.is_empty() && !text.starts_with("/*")
                })
                .is_some_and(|line| line.trim_end().ends_with(':'));
            let consumed: usize = lines[..=position].iter().map(|line| line.len()).sum();
            if indentation < 4
                || after_label
                || (indentation != 4 && !scoped_uses(&body[consumed..], indentation, &search))
            {
                continue;
            }
        } else {
            let mut scope = scopes[position].clone();
            if for_initializer.is_some() {
                scope.push(position);
            }
            let scope = &scope;
            // An escaped pointer can keep the object live beyond a nested block.
            let address = format!("&{name}");
            if !scope.is_empty()
                && body.match_indices(&address).any(|(at, value)| {
                    let tail = &body[at + value.len()..];
                    !tail.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                        && !tail.starts_with("->")
                        && !tail.starts_with('[')
                })
            {
                continue;
            }
            if lines
                .iter()
                .enumerate()
                .skip(position + 1)
                .any(|(at, line)| search.contains(line) && !scopes[at].starts_with(scope))
            {
                continue;
            }
            let last_use = lines
                .iter()
                .rposition(|line| search.contains(line))
                .expect("first assignment mentions the local");
            // A switch dispatch or a goto must not bypass the initializer.
            if lines
                .iter()
                .enumerate()
                .take(last_use + 1)
                .skip(position + 1)
                .any(|(at, line)| {
                    let text = line.trim();
                    scopes[at] == *scope && (text.starts_with("case ") || text == "default:")
                })
                || jumps.iter().any(|(source, target)| {
                    labels.get(target).is_some_and(|target| {
                        *target >= position
                            && scopes[*target].starts_with(scope)
                            && (*source < position || !scopes[*source].starts_with(scope))
                    })
                })
            {
                continue;
            }
        }
        let old = format!("    {declaration};\n");
        let Some(at) = declarations.find(&old) else {
            continue;
        };
        let mut others = declarations.clone();
        others.replace_range(at..at + old.len(), "");
        if search.contains(&others) {
            continue;
        }
        declarations.replace_range(at..at + old.len(), "");
        if for_initializer.is_none()
            && position > 0
            && lines[position - 1].trim_end().ends_with(':')
        {
            replacements.insert(
                position - 1,
                format!("{};\n", lines[position - 1].trim_end()),
            );
        }
        let indent = &line[..line.len() - line.trim_start().len()];
        let initialized = match for_initializer {
            Some((_, rest)) => format!("{indent}for ({declaration} = {value};{rest}"),
            None if value.trim_end().ends_with(" */") => {
                let (plain, at) = super::addresses::line_origin(value);
                if at.is_some() {
                    format!("{indent}{declaration} = {plain}\n")
                } else {
                    format!("{indent}{declaration} = {value}")
                }
            }
            None => format!("{indent}{declaration} = {value}"),
        };
        replacements.insert(position, initialized);
    }
    Discovery {
        declarations,
        replacements,
    }
}

// A less-indented line bounds the scope conservatively, including case labels.
fn scoped_uses(body: &str, indentation: usize, search: &super::variables::WordSearch<'_>) -> bool {
    let mut offset = 0;
    for line in body.split_inclusive('\n') {
        let text = line.trim_start();
        if !text.trim().is_empty()
            && !text.starts_with("/*")
            && line.len() - text.len() < indentation
        {
            return !search.contains(&body[offset..]);
        }
        if text.trim_end().ends_with(':') || (line.contains('&') && search.contains(line)) {
            return false;
        }
        offset += line.len();
    }
    true
}

/// Removes constant assignments to scalar locals whose values and addresses are unused.
pub(super) fn drop_unused_constants(body: &mut String, names: impl Iterator<Item = String>) {
    for name in names {
        let search = super::variables::WordSearch::new(&name);
        let prefix = format!("{name} = ");
        let unused = body
            .lines()
            .filter(|line| search.contains(line))
            .all(|line| {
                let Some(value) = line
                    .trim()
                    .strip_prefix(&prefix)
                    .and_then(|value| value.strip_suffix(';'))
                else {
                    return false;
                };
                let value = value.trim_end_matches(['U', 'L']).trim_start_matches('-');
                match value.strip_prefix("0x") {
                    Some(hex) => {
                        !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
                    }
                    None => !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()),
                }
            });
        if unused {
            *body = body
                .split_inclusive('\n')
                .filter(|line| !super::function::code_mentions(line, &name))
                .collect();
        }
    }
}

#[cfg(test)]
mod tests;

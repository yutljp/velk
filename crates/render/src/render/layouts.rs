use std::collections::HashMap;

use velk_ir::ir::FunctionIr;

use super::naming::Layout;

pub(super) fn add_debug(ir: &FunctionIr, arrays: &mut HashMap<String, Layout>) {
    for definition in &ir.definitions {
        let Some(name) = definition.name.strip_prefix("struct ") else {
            continue;
        };
        if ir
            .definitions
            .iter()
            .filter(|other| other.name == definition.name)
            .count()
            != 1
            || ir.structures.iter().any(|other| other.name == name)
            || !velk_analysis::analysis::layouts::usable(ir, definition, name)
        {
            arrays.remove(name);
            continue;
        }
        arrays.insert(
            name.to_owned(),
            Layout {
                size: definition.size,
            },
        );
    }
}

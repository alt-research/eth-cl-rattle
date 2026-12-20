// Which columns of data a node keeps (EIP-7594).

use crate::cases::{Case, member, number, wide_number};
use json::Json;

fn numbers(value: &Json) -> Result<Vec<u64>, String> {
    let mut list = Vec::new();
    for item in value.items() {
        list.push(number(item)?);
    }
    Ok(list)
}

pub fn run(case: &Case) -> Result<(), String> {
    let s = case.spec()?;
    let meta = case.yaml("meta.yaml")?;
    let ours = if case.handler == "get_custody_groups" {
        let node = match member(&meta, "node_id")? {
            Json::Number(digits) | Json::Text(digits) => wide_number(digits)?,
            _ => return Err("expected a number".to_string()),
        };
        let mut name = node;
        name.reverse();
        let count = number(member(&meta, "custody_group_count")?)?;
        sidecars::custody_groups(&s, &name, count)
    } else {
        sidecars::columns_of_group(&s, number(member(&meta, "custody_group")?)?)
    };
    if ours == Some(numbers(member(&meta, "result")?)?) {
        Ok(())
    } else {
        Err(format!("got {ours:?}"))
    }
}

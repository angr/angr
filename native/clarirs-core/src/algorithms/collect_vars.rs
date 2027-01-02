use std::collections::HashSet;

use crate::{cache::GenericCache, prelude::*};

use super::walk::walk;

#[expect(clippy::mutable_key_type)]
pub fn collect_vars<'c>(ast: &AstRef<'c>) -> Result<HashSet<AstRef<'c>>, ClarirsError> {
    let mut vars: HashSet<AstRef<'c>> = HashSet::new();
    let mut names: HashSet<InternedString> = HashSet::new();

    walk(
        ast.clone(),
        |node| {
            if names.len() == ast.variables().len() || !node.symbolic() {
                return Ok(Some(()));
            }
            if node.depth() == 1
                && let Some(name) = node.variables().iter().next()
                && names.insert(name.clone())
            {
                vars.insert(node.clone());
            }
            Ok(None)
        },
        |_, _| Ok(()),
        &GenericCache::default(),
    )?;

    Ok(vars)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[expect(clippy::mutable_key_type)]
    fn test_collect_vars() -> Result<(), ClarirsError> {
        let ctx = Context::new();

        let ast = ctx.add(
            &ctx.bvs("a", 64)?,
            &ctx.mul(&ctx.bvs("b", 64)?, &ctx.bvs("c", 64)?)?,
        )?;
        let var_ast = ast.clone();

        let vars = collect_vars(&var_ast)?;

        assert_eq!(vars.len(), 3);

        Ok(())
    }

    #[test]
    #[expect(clippy::mutable_key_type)]
    fn test_collect_vars_with_repeated_vars() -> Result<(), ClarirsError> {
        let ctx = Context::new();

        let ast = ctx.add(
            &ctx.bvs("a", 64)?,
            &ctx.mul(&ctx.bvs("a", 64)?, &ctx.bvs("c", 64)?)?,
        )?;
        let var_ast = ast.clone();

        let vars = collect_vars(&var_ast)?;

        assert_eq!(vars.len(), 2);

        Ok(())
    }
}

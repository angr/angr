use crate::prelude::*;

#[test]
fn test_prim() -> Result<(), ClarirsError> {
    let ctx = Context::default();
    let true_ast = ctx.true_()?;
    let false_ast = ctx.false_()?;
    let sym_ast = ctx.bools("test")?;

    assert_eq!(true_ast.simplify()?, true_ast);
    assert_eq!(false_ast.simplify()?, false_ast);
    assert_eq!(sym_ast.simplify()?, sym_ast);

    Ok(())
}

#[test]
fn test_xor_double_negation() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let x = ctx.bools("x")?;
    let y = ctx.bools("y")?;
    let not_x = ctx.not(&x)?;
    let not_y = ctx.not(&y)?;

    // Test: ¬x ⊕ ¬y = x ⊕ y
    let xor_not_not = ctx.xor2(&not_x, &not_y)?.simplify()?;
    let xor_plain = ctx.xor2(&x, &y)?.simplify()?;
    assert_eq!(xor_not_not, xor_plain);

    // Verify with concrete values
    let true_ast = ctx.true_()?;
    let false_ast = ctx.false_()?;

    // ¬T ⊕ ¬T = F ⊕ F = F, and T ⊕ T = F
    let not_true = ctx.not(&true_ast)?;
    let result = ctx.xor2(&not_true, &not_true)?.simplify()?;
    assert_eq!(result, false_ast);

    // ¬T ⊕ ¬F = F ⊕ T = T, and T ⊕ F = T
    let not_false = ctx.not(&false_ast)?;
    let result2 = ctx.xor2(&not_true, &not_false)?.simplify()?;
    assert_eq!(result2, true_ast);

    // ¬F ⊕ ¬T = T ⊕ F = T, and F ⊕ T = T
    let result3 = ctx.xor2(&not_false, &not_true)?.simplify()?;
    assert_eq!(result3, true_ast);

    // ¬F ⊕ ¬F = T ⊕ T = F, and F ⊕ F = F
    let result4 = ctx.xor2(&not_false, &not_false)?.simplify()?;
    assert_eq!(result4, false_ast);

    Ok(())
}

#[test]
fn test_not() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let true_ast = ctx.true_()?;
    let false_ast = ctx.false_()?;
    let sym_ast = ctx.bools("test")?;

    let table = vec![
        (&true_ast, &true_ast, &true_ast),
        (&true_ast, &false_ast, &false_ast),
        (&true_ast, &sym_ast, &sym_ast),
        (&false_ast, &true_ast, &false_ast),
        (&false_ast, &false_ast, &false_ast),
        (&false_ast, &sym_ast, &false_ast),
        (&sym_ast, &true_ast, &sym_ast),
        (&sym_ast, &false_ast, &false_ast),
        (&sym_ast, &sym_ast, &sym_ast),
    ];

    for (lhs, rhs, expected) in table {
        assert_eq!(
            &ctx.and2(lhs, rhs)?.simplify()?,
            expected,
            "lhs: {lhs:?}, rhs: {rhs:?}"
        );
    }

    Ok(())
}

#[test]
fn test_or() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let true_ast = ctx.true_()?;
    let false_ast = ctx.false_()?;
    let sym_ast = ctx.bools("test")?;

    let table = vec![
        (&true_ast, &true_ast, &true_ast),
        (&true_ast, &false_ast, &true_ast),
        (&true_ast, &sym_ast, &true_ast),
        (&false_ast, &true_ast, &true_ast),
        (&false_ast, &false_ast, &false_ast),
        (&false_ast, &sym_ast, &sym_ast),
        (&sym_ast, &true_ast, &true_ast),
        (&sym_ast, &false_ast, &sym_ast),
        (&sym_ast, &sym_ast, &sym_ast),
    ];

    for (lhs, rhs, expected) in table {
        assert_eq!(
            &ctx.or2(lhs, rhs)?.simplify()?,
            expected,
            "lhs: {lhs:?}, rhs: {rhs:?}"
        );
    }

    Ok(())
}

#[test]
fn test_xor() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let true_ast = ctx.true_()?;
    let false_ast = ctx.false_()?;
    let sym_ast = ctx.bools("test")?;
    let not_sym_ast = ctx.not(&sym_ast)?;

    let table = vec![
        (&true_ast, &true_ast, &false_ast),
        (&true_ast, &false_ast, &true_ast),
        (&true_ast, &sym_ast, &not_sym_ast),
        (&false_ast, &true_ast, &true_ast),
        (&false_ast, &false_ast, &false_ast),
        (&false_ast, &sym_ast, &sym_ast),
        (&sym_ast, &true_ast, &not_sym_ast),
        (&sym_ast, &false_ast, &sym_ast),
        (&sym_ast, &sym_ast, &false_ast),
    ];

    for (lhs, rhs, expected) in table {
        assert_eq!(
            &ctx.xor2(lhs, rhs)?.simplify()?,
            expected,
            "lhs: {lhs:?}, rhs: {rhs:?}"
        );
    }

    Ok(())
}

#[test]
fn test_if() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let true_ast = ctx.true_()?;
    let false_ast = ctx.false_()?;
    let sym_ast = ctx.bools("test")?;
    let not_sym_ast = ctx.not(&sym_ast)?;

    let table = vec![
        (&true_ast, &true_ast, &true_ast, &true_ast),
        (&true_ast, &true_ast, &false_ast, &true_ast),
        (&true_ast, &true_ast, &sym_ast, &true_ast),
        (&true_ast, &false_ast, &true_ast, &false_ast),
        (&true_ast, &false_ast, &false_ast, &false_ast),
        (&true_ast, &false_ast, &sym_ast, &false_ast),
        (&true_ast, &sym_ast, &true_ast, &sym_ast),
        (&true_ast, &sym_ast, &false_ast, &sym_ast),
        (&true_ast, &sym_ast, &sym_ast, &sym_ast),
        (&false_ast, &true_ast, &true_ast, &true_ast),
        (&false_ast, &true_ast, &false_ast, &false_ast),
        (&false_ast, &true_ast, &sym_ast, &sym_ast),
        (&false_ast, &false_ast, &true_ast, &true_ast),
        (&false_ast, &false_ast, &false_ast, &false_ast),
        (&false_ast, &false_ast, &sym_ast, &sym_ast),
        (&false_ast, &sym_ast, &true_ast, &true_ast),
        (&false_ast, &sym_ast, &false_ast, &false_ast),
        (&false_ast, &sym_ast, &sym_ast, &sym_ast),
        (&sym_ast, &true_ast, &true_ast, &true_ast),
        (&sym_ast, &true_ast, &false_ast, &sym_ast),
        (&sym_ast, &true_ast, &sym_ast, &sym_ast),
        (&sym_ast, &false_ast, &true_ast, &not_sym_ast),
        (&sym_ast, &false_ast, &false_ast, &false_ast),
        (&sym_ast, &false_ast, &sym_ast, &false_ast),
        (&sym_ast, &sym_ast, &true_ast, &true_ast),
        (&sym_ast, &sym_ast, &false_ast, &sym_ast),
        (&sym_ast, &sym_ast, &sym_ast, &sym_ast),
    ];

    for (cond, then_, else_, expected) in table {
        assert_eq!(
            &ctx.ite(cond, then_, else_)?.simplify()?,
            expected,
            "cond: {cond:?}, then_branch: {then_:?}, else_branch: {else_:?}"
        );
    }

    Ok(())
}

#[test]
fn test_eq() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let true_ast = ctx.true_()?;
    let false_ast = ctx.false_()?;
    let sym_ast = ctx.bools("test")?;
    let not_sym_ast = ctx.not(&sym_ast)?;

    let table = vec![
        (&true_ast, &true_ast, &true_ast),
        (&true_ast, &false_ast, &false_ast),
        (&true_ast, &sym_ast, &sym_ast),
        (&false_ast, &true_ast, &false_ast),
        (&false_ast, &false_ast, &true_ast),
        (&false_ast, &sym_ast, &not_sym_ast),
        (&sym_ast, &true_ast, &sym_ast),
        (&sym_ast, &false_ast, &not_sym_ast),
        // Note: sym == sym does NOT simplify to true (NaN consideration)
    ];

    for (lhs, rhs, expected) in table {
        assert_eq!(
            &ctx.eq_(lhs, rhs)?.simplify()?,
            expected,
            "lhs: {lhs:?}, rhs: {rhs:?}"
        );
    }

    Ok(())
}

#[test]
fn test_neq() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let true_ast = ctx.true_()?;
    let false_ast = ctx.false_()?;
    let sym_ast = ctx.bools("test")?;
    let not_sym_ast = ctx.not(&sym_ast)?;

    let table = vec![
        (&true_ast, &true_ast, &false_ast),
        (&true_ast, &false_ast, &true_ast),
        (&true_ast, &sym_ast, &not_sym_ast),
        (&false_ast, &true_ast, &true_ast),
        (&false_ast, &false_ast, &false_ast),
        (&false_ast, &sym_ast, &sym_ast),
        (&sym_ast, &true_ast, &not_sym_ast),
        (&sym_ast, &false_ast, &sym_ast),
        // Note: sym != sym does NOT simplify to false (NaN consideration)
    ];

    for (lhs, rhs, expected) in table {
        assert_eq!(
            &ctx.neq(lhs, rhs)?.simplify()?,
            expected,
            "lhs: {lhs:?}, rhs: {rhs:?}"
        );
    }

    Ok(())
}

#[test]
fn test_bv_eq_neq_constant_canonicalized_to_right() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let x = ctx.bvs("x", 64)?;
    let zero = ctx.bvv(BitVec::from((0u64, 64)))?;
    let five = ctx.bvv(BitVec::from((5u64, 64)))?;

    // A lone constant is moved to the right so `C op x` and `x op C` intern to
    // the same node; consumers may then rely on the constant being args[1].
    for c in [&zero, &five] {
        assert_eq!(ctx.neq(c, &x)?.simplify()?, ctx.neq(&x, c)?.simplify()?);
        assert_eq!(ctx.eq_(c, &x)?.simplify()?, ctx.eq_(&x, c)?.simplify()?);

        let simplified = ctx.neq(c, &x)?.simplify()?;
        let AstOp::Neq(lhs, rhs) = simplified.op() else {
            panic!("expected Neq, got {:?}", simplified.op())
        };
        assert!(matches!(rhs.op(), AstOp::BVV(_)), "constant should be rhs");
        assert!(matches!(lhs.op(), AstOp::BVS(..)), "symbol should be lhs");
    }

    // Two symbols keep their order (nothing to canonicalize).
    let y = ctx.bvs("y", 64)?;
    let simplified = ctx.neq(&x, &y)?.simplify()?;
    assert!(matches!(simplified.op(), AstOp::Neq(..)));

    Ok(())
}

#[test]
fn test_ult() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let table = vec![
        (
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.bvv(BitVec::from((2, 8)))?,
            ctx.true_()?,
        ),
        (
            ctx.bvv(BitVec::from((2, 8)))?,
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.false_()?,
        ),
        (
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.false_()?,
        ),
        (ctx.bvs("a", 8)?, ctx.bvs("a", 8)?, ctx.false_()?),
    ];

    for (lhs, rhs, expected) in table {
        assert_eq!(
            &ctx.ult(&lhs, &rhs)?.simplify()?,
            &expected,
            "lhs: {lhs:?}, rhs: {rhs:?}"
        );
    }

    Ok(())
}

#[test]
fn test_ule() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let table = vec![
        (
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.bvv(BitVec::from((2, 8)))?,
            ctx.true_()?,
        ),
        (
            ctx.bvv(BitVec::from((2, 8)))?,
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.false_()?,
        ),
        (
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.true_()?,
        ),
        (ctx.bvs("a", 8)?, ctx.bvs("a", 8)?, ctx.true_()?),
    ];

    for (lhs, rhs, expected) in table {
        assert_eq!(
            &ctx.ule(&lhs, &rhs)?.simplify()?,
            &expected,
            "lhs: {lhs:?}, rhs: {rhs:?}"
        );
    }

    Ok(())
}

#[test]
fn test_ugt() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let table = vec![
        (
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.bvv(BitVec::from((2, 8)))?,
            ctx.false_()?,
        ),
        (
            ctx.bvv(BitVec::from((2, 8)))?,
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.true_()?,
        ),
        (
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.false_()?,
        ),
        (ctx.bvs("a", 8)?, ctx.bvs("a", 8)?, ctx.false_()?),
    ];

    for (lhs, rhs, expected) in table {
        assert_eq!(
            &ctx.ugt(&lhs, &rhs)?.simplify()?,
            &expected,
            "lhs: {lhs:?}, rhs: {rhs:?}"
        );
    }

    Ok(())
}

#[test]
fn test_uge() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let table = vec![
        (
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.bvv(BitVec::from((2, 8)))?,
            ctx.false_()?,
        ),
        (
            ctx.bvv(BitVec::from((2, 8)))?,
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.true_()?,
        ),
        (
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.true_()?,
        ),
        (ctx.bvs("a", 8)?, ctx.bvs("a", 8)?, ctx.true_()?),
    ];

    for (lhs, rhs, expected) in table {
        assert_eq!(
            &ctx.uge(&lhs, &rhs)?.simplify()?,
            &expected,
            "lhs: {lhs:?}, rhs: {rhs:?}"
        );
    }

    Ok(())
}

#[test]
fn test_slt() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let table = vec![
        (
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.bvv(BitVec::from((2, 8)))?,
            ctx.true_()?,
        ),
        (
            ctx.bvv(BitVec::from((2, 8)))?,
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.false_()?,
        ),
        (
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.false_()?,
        ),
        (
            ctx.bvv(BitVec::from((255, 8)))?,
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.true_()?,
        ),
        (
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.bvv(BitVec::from((255, 8)))?,
            ctx.false_()?,
        ),
        (ctx.bvs("a", 8)?, ctx.bvs("a", 8)?, ctx.false_()?),
    ];

    for (lhs, rhs, expected) in table {
        assert_eq!(
            &ctx.slt(&lhs, &rhs)?.simplify()?,
            &expected,
            "lhs: {lhs:?}, rhs: {rhs:?}"
        );
    }

    Ok(())
}

#[test]
fn test_sle() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let table = vec![
        (
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.bvv(BitVec::from((2, 8)))?,
            ctx.true_()?,
        ),
        (
            ctx.bvv(BitVec::from((2, 8)))?,
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.false_()?,
        ),
        (
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.true_()?,
        ),
        (
            ctx.bvv(BitVec::from((255, 8)))?,
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.true_()?,
        ),
        (
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.bvv(BitVec::from((255, 8)))?,
            ctx.false_()?,
        ),
        (ctx.bvs("a", 8)?, ctx.bvs("a", 8)?, ctx.true_()?),
    ];

    for (lhs, rhs, expected) in table {
        assert_eq!(
            &ctx.sle(&lhs, &rhs)?.simplify()?,
            &expected,
            "lhs: {lhs:?}, rhs: {rhs:?}"
        );
    }

    Ok(())
}

#[test]
fn test_sgt() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let table = vec![
        (
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.bvv(BitVec::from((2, 8)))?,
            ctx.false_()?,
        ),
        (
            ctx.bvv(BitVec::from((2, 8)))?,
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.true_()?,
        ),
        (
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.false_()?,
        ),
        (
            ctx.bvv(BitVec::from((255, 8)))?,
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.false_()?,
        ),
        (
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.bvv(BitVec::from((255, 8)))?,
            ctx.true_()?,
        ),
        (ctx.bvs("a", 8)?, ctx.bvs("a", 8)?, ctx.false_()?),
    ];

    for (lhs, rhs, expected) in table {
        assert_eq!(
            &ctx.sgt(&lhs, &rhs)?.simplify()?,
            &expected,
            "lhs: {lhs:?}, rhs: {rhs:?}"
        );
    }

    Ok(())
}

#[test]
fn test_sge() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let table = vec![
        (
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.bvv(BitVec::from((2, 8)))?,
            ctx.false_()?,
        ),
        (
            ctx.bvv(BitVec::from((2, 8)))?,
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.true_()?,
        ),
        (
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.true_()?,
        ),
        (
            ctx.bvv(BitVec::from((255, 8)))?,
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.false_()?,
        ),
        (
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.bvv(BitVec::from((255, 8)))?,
            ctx.true_()?,
        ),
        (ctx.bvs("a", 8)?, ctx.bvs("a", 8)?, ctx.true_()?),
    ];

    for (lhs, rhs, expected) in table {
        assert_eq!(
            &ctx.sge(&lhs, &rhs)?.simplify()?,
            &expected,
            "lhs: {lhs:?}, rhs: {rhs:?}"
        );
    }

    Ok(())
}

#[test]
fn test_boolean_identity_simplifications() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let x = ctx.bools("x")?;
    let not_x = ctx.not(&x)?.simplify()?;

    // x && !x == false
    let simplified = ctx.and2(&x, &not_x)?.simplify()?;
    assert_eq!(simplified, ctx.false_()?);

    let simplified = ctx.and2(&not_x, &x)?.simplify()?;
    assert_eq!(simplified, ctx.false_()?);

    // x || !x == true
    let simplified = ctx.or2(&x, &not_x)?.simplify()?;
    assert_eq!(simplified, ctx.true_()?);

    let simplified = ctx.or2(&not_x, &x)?.simplify()?;
    assert_eq!(simplified, ctx.true_()?);

    // x ^ !x == true
    let simplified = ctx.xor2(&x, &not_x)?.simplify()?;
    assert_eq!(simplified, ctx.true_()?);

    let simplified = ctx.xor2(&not_x, &x)?.simplify()?;
    assert_eq!(simplified, ctx.true_()?);

    Ok(())
}

#[test]
fn test_booleq_identity_simplification_without_floats() -> Result<(), ClarirsError> {
    // BoolEq(x, x) should simplify to true
    let ctx = Context::default();
    let a = ctx.bvs("a", 64)?;
    let b = ctx.bvs("b", 64)?;

    let neq = ctx.neq(&a, &b)?;
    let eq_check = ctx.eq_(&neq, &neq)?;
    let simplified = eq_check.simplify()?;

    assert!(
        matches!(simplified.op(), crate::ast::AstOp::BoolV(true)),
        "BoolEq(x, x) should simplify to true when no floats are involved, got: {:?}",
        simplified.op()
    );
    Ok(())
}

#[test]
fn test_booleq_identity_simplification_with_floats() -> Result<(), ClarirsError> {
    // BoolEq(x, x) SHOULD simplify to true even when x involves floats.
    // NaN != NaN applies to fp== itself, but bool== of two identical boolean
    // expressions is always true: whatever value (fp== A B) takes, both sides
    // are the same expression and thus equal.
    let ctx = Context::default();
    let a = ctx.fps("a", clarirs_num::FSort::f64())?;
    let b = ctx.fps("b", clarirs_num::FSort::f64())?;

    let fp_eq = ctx.fp_eq(&a, &b)?;
    let eq_check = ctx.eq_(&fp_eq, &fp_eq)?;
    let simplified = eq_check.simplify()?;

    assert!(
        matches!(simplified.op(), crate::ast::AstOp::BoolV(true)),
        "BoolEq(x, x) should simplify to true even when floats are involved, got: {:?}",
        simplified.op()
    );
    Ok(())
}

#[test]
fn test_relocatable_annotations_preserved_through_simplification() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let annotation = Annotation::new(AnnotationType::Uninitialized, true, true);

    // Create an expression that will be simplified: true && x => x
    let x = ctx.bools("x")?;
    let true_ast = ctx.true_()?;

    // Annotate x with a relocatable+eliminatable annotation
    let annotated_x = ctx.annotate(&x, vec![annotation.clone()])?;
    let expr = ctx.and2(&true_ast, &annotated_x)?;

    let simplified = expr.simplify()?;

    // The annotation should be preserved on the simplified result
    assert!(
        simplified.annotations().contains(&annotation),
        "Relocatable annotation should be preserved through simplification, got annotations: {:?}",
        simplified.annotations()
    );

    Ok(())
}

#[test]
fn test_non_eliminatable_non_relocatable_blocks_simplification() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    // SimplificationAvoidance is !eliminatable && !relocatable
    let annotation = Annotation::new(AnnotationType::SimplificationAvoidance, false, false);

    // Create an expression that would normally simplify: true && x => x
    let x = ctx.bools("x")?;
    let true_ast = ctx.true_()?;
    let expr = ctx.and2(&true_ast, &x)?;

    // Annotate the expression with a blocking annotation
    let annotated = ctx.annotate(&expr, vec![annotation])?;

    // Simplification should be blocked — the expression should remain unchanged
    let simplified = annotated.simplify()?;
    assert_eq!(
        simplified, annotated,
        "Non-eliminatable, non-relocatable annotation should block simplification"
    );

    Ok(())
}

#[test]
fn test_eliminatable_non_relocatable_does_not_block_simplification() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    // An eliminatable, non-relocatable annotation should NOT block simplification
    let annotation = Annotation::new(AnnotationType::Uninitialized, true, false);

    // Create an expression that would normally simplify: true && x => x
    let x = ctx.bools("x")?;
    let true_ast = ctx.true_()?;
    let expr = ctx.and2(&true_ast, &x)?;

    // Annotate the expression
    let annotated = ctx.annotate(&expr, vec![annotation])?;

    // Simplification should proceed since the annotation is eliminatable
    let simplified = annotated.simplify()?;

    // The result should be simplified (x, not the original and-expression)
    // The non-relocatable annotation is dropped since it can't move to the new expression
    assert_eq!(
        simplified.annotations().len(),
        0,
        "Non-relocatable annotation should be dropped after simplification"
    );

    Ok(())
}

#[test]
fn test_flatten_with_identity_keeps_argument_count() -> Result<(), ClarirsError> {
    let ctx = Context::new();
    let x = ctx.bools("x")?;
    let y = ctx.bools("y")?;
    let z = ctx.bools("z")?;

    // Flattening the nested node and dropping the identity leaves as many
    // arguments as before, so a length comparison misses the change.
    let nested_and = ctx.and(vec![
        x.clone(),
        ctx.true_()?,
        ctx.and(vec![y.clone(), z.clone()])?,
    ])?;
    assert_eq!(
        nested_and.simplify()?,
        ctx.and(vec![x.clone(), y.clone(), z.clone()])?
    );

    let nested_or = ctx.or(vec![
        x.clone(),
        ctx.false_()?,
        ctx.or(vec![y.clone(), z.clone()])?,
    ])?;
    assert_eq!(nested_or.simplify()?, ctx.or(vec![x, y, z])?);

    Ok(())
}

#[test]
fn test_zero_ext_cmp_equal_inner_widths_compares_inners() -> Result<(), ClarirsError> {
    let ctx = Context::new();
    let x = ctx.bvs("x", 8)?;
    let y = ctx.bvs("y", 8)?;
    let a = ctx.zero_ext(&x, 56)?;
    let b = ctx.zero_ext(&y, 56)?;

    assert_eq!(ctx.eq_(&a, &b)?.simplify()?, ctx.eq_(&x, &y)?);
    assert_eq!(ctx.neq(&a, &b)?.simplify()?, ctx.neq(&x, &y)?);
    assert_eq!(ctx.ult(&a, &b)?.simplify()?, ctx.ult(&x, &y)?);
    assert_eq!(ctx.ule(&a, &b)?.simplify()?, ctx.ule(&x, &y)?);
    assert_eq!(ctx.ugt(&a, &b)?.simplify()?, ctx.ugt(&x, &y)?);
    assert_eq!(ctx.uge(&a, &b)?.simplify()?, ctx.uge(&x, &y)?);

    Ok(())
}

#[test]
fn test_zero_ext_cmp_unequal_inner_widths_not_rewritten() -> Result<(), ClarirsError> {
    let ctx = Context::new();
    let x = ctx.bvs("x", 8)?;
    let y = ctx.bvs("y", 32)?;
    // Both operands are 64 bits, so every comparison below is well-formed.
    let a = ctx.zero_ext(&x, 56)?;
    let b = ctx.zero_ext(&y, 32)?;

    // Comparing the inner values would build an 8-bit against a 32-bit operand.
    assert_eq!(ctx.eq_(&a, &b)?.simplify()?, ctx.eq_(&a, &b)?);
    assert_eq!(ctx.neq(&a, &b)?.simplify()?, ctx.neq(&a, &b)?);
    assert_eq!(ctx.ult(&a, &b)?.simplify()?, ctx.ult(&a, &b)?);
    assert_eq!(ctx.ule(&a, &b)?.simplify()?, ctx.ule(&a, &b)?);
    assert_eq!(ctx.ugt(&a, &b)?.simplify()?, ctx.ugt(&a, &b)?);
    assert_eq!(ctx.uge(&a, &b)?.simplify()?, ctx.uge(&a, &b)?);

    Ok(())
}

#[test]
fn test_masked_cmp_constant_outside_mask() -> Result<(), ClarirsError> {
    let ctx = Context::new();
    let x = ctx.bvs("x", 8)?;
    let bv8 = |v: u64| ctx.bvv(BitVec::from((v, 8)));

    // (x & 0x10) == 0x12 is unsatisfiable: bit 1 of the constant lies outside the mask.
    let masked = ctx.and2(&x, bv8(0x10)?)?;
    assert_eq!(ctx.eq_(&masked, bv8(0x12)?)?.simplify()?, ctx.false_()?);
    assert_eq!(ctx.neq(&masked, bv8(0x12)?)?.simplify()?, ctx.true_()?);

    // Same through a nested Or: ((x | 0x10) & 0x10) is always 0x10, never 0x12.
    let or_masked = ctx.and2(ctx.or2(&x, bv8(0x10)?)?, bv8(0x10)?)?;
    assert_eq!(ctx.eq_(&or_masked, bv8(0x12)?)?.simplify()?, ctx.false_()?);
    assert_eq!(ctx.neq(&or_masked, bv8(0x12)?)?.simplify()?, ctx.true_()?);

    // (x & 0xf0) < 0x15 holds for x[7:4] == 1, so it must not become x[7:4] < 1.
    let high_nibble = ctx.and2(&x, bv8(0xf0)?)?;
    assert_ne!(
        ctx.ult(&high_nibble, bv8(0x15)?)?.simplify()?,
        ctx.ult(ctx.extract(&x, 7, 4)?, ctx.bvv(BitVec::from((1, 4)))?)?
    );

    // Constants that fit in the mask are still narrowed to the masked bits.
    assert_eq!(
        ctx.eq_(&masked, bv8(0x10)?)?.simplify()?,
        ctx.eq_(ctx.extract(&x, 4, 4)?, ctx.bvv(BitVec::from((1, 1)))?)?
    );
    assert_eq!(
        ctx.ult(&high_nibble, bv8(0x20)?)?.simplify()?,
        ctx.ult(ctx.extract(&x, 7, 4)?, ctx.bvv(BitVec::from((2, 4)))?)?
    );

    Ok(())
}

#[test]
fn test_masked_cmp_matches_concrete_evaluation() -> Result<(), ClarirsError> {
    // Every masked-AND comparison rewrite must agree with folding the original
    // expression once x is concrete, whether or not the constant fits in the mask.
    let ctx = Context::new();
    let x = ctx.bvs("x", 8)?;
    let bv8 = |v: u64| ctx.bvv(BitVec::from((v, 8)));

    for mask in [0x01u64, 0x10, 0x0f, 0x3c, 0xf0, 0xff] {
        let masked = ctx.and2(&x, bv8(mask)?)?;
        for c in [
            0x00u64, 0x01, 0x05, 0x10, 0x12, 0x15, 0x20, 0x3c, 0xf0, 0xff,
        ] {
            let c = bv8(c)?;
            for expr in [
                ctx.eq_(&masked, &c)?,
                ctx.neq(&masked, &c)?,
                ctx.ult(&masked, &c)?,
                ctx.ule(&masked, &c)?,
                ctx.ugt(&masked, &c)?,
                ctx.uge(&masked, &c)?,
            ] {
                let simplified = expr.simplify()?;
                for val in 0..=0xffu64 {
                    let v = bv8(val)?;
                    let rewritten = simplified.replace(&x, &v)?.simplify()?;
                    let folded = expr.replace(&x, &v)?.simplify()?;
                    assert_eq!(rewritten, folded, "{expr:?} at x = {val:#x}");
                }
            }
        }
    }

    Ok(())
}

#[test]
fn test_ite_absorbs_nested_ite_on_same_condition() -> Result<(), ClarirsError> {
    let ctx = Context::new();
    let c = ctx.bools("c")?;
    let a = ctx.bools("a")?;
    let b = ctx.bools("b")?;
    let d = ctx.bools("d")?;
    let inner = ctx.ite(&c, &a, &b)?;

    assert_eq!(
        ctx.ite(&c, &inner, &d)?.simplify()?,
        ctx.ite(&c, &a, &d)?.simplify()?
    );
    assert_eq!(
        ctx.ite(&c, &d, &inner)?.simplify()?,
        ctx.ite(&c, &d, &b)?.simplify()?
    );
    // The absorbed branches feed the bool-specific rewrites: If(c, If(c, true, b), false) -> c
    assert_eq!(
        ctx.ite(&c, ctx.ite(&c, ctx.true_()?, &b)?, ctx.false_()?)?
            .simplify()?,
        c
    );
    Ok(())
}

#[test]
fn test_fp_eq_is_ieee_and_eq_is_identity() -> Result<(), ClarirsError> {
    use clarirs_num::Float;
    let ctx = Context::default();
    let nan = ctx.fpv(Float::from(f64::NAN))?;
    let pos_zero = ctx.fpv(Float::from(0.0f64))?;
    let neg_zero = ctx.fpv(Float::from(-0.0f64))?;

    // fp.eq: NaN equals nothing, +0 equals -0.
    assert_eq!(ctx.fp_eq(&nan, &nan)?.simplify()?, ctx.false_()?);
    assert_eq!(ctx.fp_eq(&pos_zero, &neg_zero)?.simplify()?, ctx.true_()?);
    // =: NaN equals NaN, +0 differs from -0, as in Z3.
    assert_eq!(ctx.eq_(&nan, &nan)?.simplify()?, ctx.true_()?);
    assert_eq!(ctx.neq(&nan, &nan)?.simplify()?, ctx.false_()?);
    assert_eq!(ctx.eq_(&pos_zero, &neg_zero)?.simplify()?, ctx.false_()?);
    assert_eq!(ctx.neq(&pos_zero, &neg_zero)?.simplify()?, ctx.true_()?);
    Ok(())
}

#[test]
fn test_fp_eq_is_not_reflexive() -> Result<(), ClarirsError> {
    let ctx = Context::default();
    let x = ctx.fps("x", clarirs_num::FSort::f64())?;

    // x = x holds for every value, NaN included.
    assert_eq!(ctx.eq_(&x, &x)?.simplify()?, ctx.true_()?);
    assert_eq!(ctx.neq(&x, &x)?.simplify()?, ctx.false_()?);

    // fp.eq x x fails for NaN, so it must survive simplification.
    let fp_eq = ctx.fp_eq(&x, &x)?;
    assert!(matches!(fp_eq.op(), AstOp::FpEq(..)));
    assert_eq!(fp_eq.simplify()?, fp_eq);

    // IEEE inequality is Not(FpEq), as in Z3, with no op of its own, and
    // survives simplification as such.
    let fp_neq = ctx.not(&fp_eq)?;
    assert_eq!(fp_neq.simplify()?, fp_neq);
    Ok(())
}

#[test]
fn test_rerun_cache_keeps_relocatable_annotations() -> Result<(), ClarirsError> {
    use std::sync::Arc;

    let ctx = Context::new();
    let annotation = Annotation::new(AnnotationType::Uninitialized, true, true);
    let annotated_x = ctx.annotate(ctx.bools("x")?, vec![annotation])?;
    let expr = ctx.make_ast_exact(
        AstOp::And(vec![ctx.true_()?, annotated_x.clone()]),
        Default::default(),
    )?;

    assert!(Arc::ptr_eq(&expr.simplify()?, &annotated_x));
    assert!(Arc::ptr_eq(&expr.simplify()?, &annotated_x));
    Ok(())
}

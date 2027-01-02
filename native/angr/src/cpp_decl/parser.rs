//! Recursive-descent parser for one translation unit that holds function declarations.
//!
//! The strict mode follows the cxxheaderparser code paths reachable from a namespace-level declaration, statement
//! by statement, so that it accepts and rejects the same inputs. Function names in comments refer to
//! cxxheaderparser/parser.py.

use std::borrow::Cow;

use super::ast::*;
use super::lexer::{PHONY, TT, Tok};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PErr {
    /// A CxxParseError.
    Parse,
    /// An error that cxxheaderparser raises as a non-parse exception. The parser never recovers from it.
    Fatal,
    /// A C++ construct that this parser does not support.
    Unsupported,
}

type R<T> = Result<T, PErr>;

const MAX_DEPTH: u32 = 150;

#[derive(Default, Clone, Copy)]
struct Mods {
    var_only: bool,
    meth_only: bool,
    both: bool,
    friend: bool,
}

impl Mods {
    fn validate(&self, var_ok: bool, meth_ok: bool) -> R<()> {
        if (!var_ok && self.var_only)
            || (!meth_ok && self.meth_only)
            || (!meth_ok && !var_ok && self.both)
            || self.friend
        {
            return Err(PErr::Parse);
        }
        Ok(())
    }
}

fn is_fund_kw(t: TT) -> bool {
    is_compound_fund(t)
        || matches!(
            t,
            TT::KwBool | TT::KwChar8 | TT::KwChar16 | TT::KwChar32 | TT::KwWchar | TT::KwVoid
        )
}

fn is_compound_fund(t: TT) -> bool {
    matches!(
        t,
        TT::KwUnsigned
            | TT::KwSigned
            | TT::KwSigned2
            | TT::KwShort
            | TT::KwInt
            | TT::KwLong
            | TT::KwFloat
            | TT::KwDouble
            | TT::KwComplex
            | TT::KwChar
            | TT::KwInt8
            | TT::KwInt16
            | TT::KwInt32
            | TT::KwInt64
            | TT::KwInt128
    )
}

fn is_compound_start(t: TT) -> bool {
    matches!(t, TT::KwStruct | TT::KwEnum | TT::KwClass | TT::KwUnion)
}

fn is_pqname_start(t: TT) -> bool {
    matches!(
        t,
        TT::KwAuto
            | TT::KwDecltype
            | TT::Name
            | TT::KwOperator
            | TT::KwTemplate
            | TT::KwTypename
            | TT::DblColon
            | TT::KwFinal
    ) || is_compound_start(t)
        || is_fund_kw(t)
}

fn is_attribute_start(t: TT) -> bool {
    matches!(
        t,
        TT::KwAttribute | TT::KwDeclspec | TT::DblLBracket | TT::KwAlignas
    )
}

fn is_parameter_start(t: TT) -> bool {
    is_pqname_start(t)
        || is_attribute_start(t)
        || matches!(
            t,
            TT::KwConst
                | TT::KwConstexpr
                | TT::KwConsteval
                | TT::KwExtern
                | TT::KwInline
                | TT::KwStatic
                | TT::KwThreadLocal
                | TT::KwThread
                | TT::KwExplicit
                | TT::KwVirtual
                | TT::KwVolatile
                | TT::KwVolatile2
                | TT::KwMutable
                | TT::KwInline2
                | TT::KwInline3
                | TT::KwForceinline
                | TT::KwThis
                | TT::Ellipsis
                | TT::RParen
        )
}

fn is_msvc_convention(v: &str) -> bool {
    matches!(
        v,
        "__cdecl" | "__clrcall" | "__stdcall" | "__fastcall" | "__thiscall" | "__vectorcall"
    )
}

fn balanced_end(t: TT) -> Option<TT> {
    Some(match t {
        TT::Lt => TT::Gt,
        TT::LBrace => TT::RBrace,
        TT::LParen => TT::RParen,
        TT::LBracket => TT::RBracket,
        TT::DblLBracket => TT::DblRBracket,
        _ => return None,
    })
}

fn is_end_balanced(t: TT) -> bool {
    matches!(
        t,
        TT::Gt | TT::RBrace | TT::RBracket | TT::RParen | TT::DblRBracket
    )
}

/// _strip_enclosing_parens
fn strip_enclosing_parens<'a, 'b>(mut toks: &'b [Tok<'a>]) -> &'b [Tok<'a>] {
    while toks.len() >= 2 && toks[0].ty == TT::LParen && toks[toks.len() - 1].ty == TT::RParen {
        let mut depth = 0i32;
        let mut at = toks.len() - 1;
        for (i, t) in toks.iter().enumerate() {
            if t.ty == TT::LParen {
                depth += 1;
            } else if t.ty == TT::RParen {
                depth -= 1;
                if depth == 0 {
                    at = i;
                    break;
                }
            }
        }
        if at != toks.len() - 1 {
            break;
        }
        toks = &toks[1..toks.len() - 1];
    }
    toks
}

pub struct Parser<'a> {
    /// Remaining tokens, last one first.
    lex: Vec<Tok<'a>>,
    bounded: bool,
    anon_id: u32,
    depth: u32,
    pub ext: bool,
    /// The text that the tokens were cut from.
    src: &'a str,
    /// The last token of the operator name being read.
    op_last: &'a str,
    /// The last token that we took from the token stream.
    last: &'a str,
    pub funcs: Vec<Func<'a>>,
    pub methods: Vec<Func<'a>>,
}

impl<'a> Parser<'a> {
    pub fn new(mut toks: Vec<Tok<'a>>, ext: bool, src: &'a str) -> Self {
        toks.reverse();
        Parser {
            lex: toks,
            bounded: false,
            anon_id: 0,
            depth: 0,
            ext,
            src,
            op_last: "",
            last: "",
            funcs: Vec::new(),
            methods: Vec::new(),
        }
    }

    /// The source text from the start of `a` to the end of `b`, if both are cut from the source.
    fn span(&self, a: &'a str, b: &'a str) -> Option<&'a str> {
        let base = self.src.as_ptr() as usize;
        let pa = a.as_ptr() as usize;
        let pb = b.as_ptr() as usize + b.len();
        if pa >= base && pb <= base + self.src.len() && pa <= pb {
            self.src.get(pa - base..pb - base)
        } else {
            None
        }
    }

    /// The source text from the start of `a` to the start of `b` without trailing spaces.
    fn span_before(&self, a: &'a str, b: &'a str) -> Option<&'a str> {
        let base = self.src.as_ptr() as usize;
        let pa = a.as_ptr() as usize;
        let pb = b.as_ptr() as usize;
        if pa >= base && pb <= base + self.src.len() && pa <= pb {
            self.src.get(pa - base..pb - base).map(str::trim_end)
        } else {
            None
        }
    }

    /// Extended: the number of tokens of a parameter list that belongs to the name before the list. The list is
    /// the parameter list of an enclosing function, such as `f(int)::local`, or of a lambda, such as `'lambda'(int)`.
    fn scope_len(&self, lambda: bool) -> Option<usize> {
        let n = self.lex.len();
        if n == 0 || self.lex[n - 1].ty != TT::LParen {
            return None;
        }
        let mut depth = 0;
        let mut k = 0;
        loop {
            if k >= n {
                return None;
            }
            let t = self.lex[n - 1 - k];
            k += 1;
            match t.ty {
                TT::LParen => depth += 1,
                TT::RParen => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                TT::Placeholder | TT::LBrace | TT::RBrace => return None,
                _ => {}
            }
        }
        let mut j = k;
        while j < n
            && matches!(
                self.lex[n - 1 - j].ty,
                TT::KwConst | TT::KwVolatile | TT::Amp | TT::DblAmp
            )
        {
            j += 1;
        }
        if j < n && self.lex[n - 1 - j].ty == TT::DblColon {
            return Some(j);
        }
        if lambda { Some(k) } else { None }
    }

    /// Build a name segment. The extended grammar also reads a second template argument list and a scope.
    fn finish_segment(
        &mut self,
        name: Cow<'a, str>,
        spec: Option<Vec<TArg<'a>>>,
        mut is_op: bool,
    ) -> R<(Seg<'a>, bool)> {
        if !self.ext {
            return Ok((
                Seg::Name {
                    name,
                    spec,
                    ext: None,
                },
                is_op,
            ));
        }
        let mut spec2 = None;
        if !is_op && spec.is_some() && self.token_is(TT::Lt)?.is_some() {
            spec2 = Some(self.parse_template_specialization()?);
        }
        let mut scope = None;
        let lambda = name.starts_with("'lambda");
        if let Some(n) = self.scope_len(lambda) {
            let at = self.lex.len() - n;
            let (first, last) = (self.lex[self.lex.len() - 1].val, self.lex[at].val);
            scope = Some(match self.span(first, last) {
                Some(s) => Cow::Borrowed(s),
                None => Cow::Owned(
                    self.lex[at..]
                        .iter()
                        .rev()
                        .map(|t| t.val)
                        .collect::<Vec<_>>()
                        .join(" "),
                ),
            });
            self.lex.truncate(at);
            self.last = last;
            // The scope is not the parameter list of an operator declaration.
            is_op = false;
        }
        let ext = if spec2.is_some() || scope.is_some() {
            Some(Box::new(SegExt { spec2, scope }))
        } else {
            None
        };
        Ok((Seg::Name { name, spec, ext }, is_op))
    }

    /// Extended: a function that is declared without a parameter list, which is an MSVC vcall thunk.
    fn finish_paramless(
        &mut self,
        ret: Option<Ty<'a>>,
        pqname: PQName<'a>,
        conv: Option<&'a str>,
    ) -> R<bool> {
        let multiple = pqname.segs.len() > 1;
        let mut f = Func {
            ret,
            name: pqname,
            params: Vec::new(),
            vararg: false,
            conv,
            is_method: multiple,
            has_body: false,
            trailing: false,
            is_const: false,
        };
        if multiple {
            self.parse_method_end(&mut f)?;
            self.methods.push(f);
        } else {
            self.parse_fn_end(&mut f, false)?;
            self.funcs.push(f);
        }
        Ok(true)
    }

    // Token stream accessors. Each accessor returns a parse error on an exhausted bounded stream.

    #[inline]
    fn token(&mut self) -> R<Tok<'a>> {
        match self.lex.pop() {
            Some(t) => {
                self.last = t.val;
                Ok(t)
            }
            None => Err(if self.bounded {
                PErr::Parse
            } else {
                PErr::Fatal
            }),
        }
    }

    #[inline]
    fn token_eof_ok(&mut self) -> R<Option<Tok<'a>>> {
        match self.lex.pop() {
            Some(t) => {
                self.last = t.val;
                Ok(Some(t))
            }
            None if self.bounded => Err(PErr::Parse),
            None => Ok(None),
        }
    }

    #[inline]
    fn token_if(&mut self, f: impl Fn(TT) -> bool) -> R<Option<Tok<'a>>> {
        match self.lex.last() {
            Some(t) if f(t.ty) => {
                self.last = t.val;
                Ok(self.lex.pop())
            }
            Some(_) => Ok(None),
            None if self.bounded => Err(PErr::Parse),
            None => Ok(None),
        }
    }

    #[inline]
    fn token_is(&mut self, ty: TT) -> R<Option<Tok<'a>>> {
        self.token_if(|t| t == ty)
    }

    #[inline]
    fn token_if_val(&mut self, f: impl Fn(&str) -> bool) -> R<Option<Tok<'a>>> {
        match self.lex.last() {
            Some(t) if f(t.val) => {
                self.last = t.val;
                Ok(self.lex.pop())
            }
            Some(_) => Ok(None),
            None if self.bounded => Err(PErr::Parse),
            None => Ok(None),
        }
    }

    #[inline]
    fn peek_if(&mut self, f: impl Fn(TT) -> bool) -> R<bool> {
        match self.lex.last() {
            Some(t) => Ok(f(t.ty)),
            None if self.bounded => Err(PErr::Parse),
            None => Ok(false),
        }
    }

    #[inline]
    fn must_be(&mut self, f: impl Fn(TT) -> bool) -> R<Tok<'a>> {
        let t = self.token()?;
        if f(t.ty) { Ok(t) } else { Err(PErr::Parse) }
    }

    #[inline]
    fn return_token(&mut self, t: Tok<'a>) {
        self.lex.push(t);
    }

    fn return_tokens(&mut self, toks: &[Tok<'a>]) {
        self.lex.extend(toks.iter().rev().copied());
    }

    /// The error of `raise self._parse_error(None)`, which reads one more token for its message.
    fn err_next(&mut self) -> PErr {
        match self.token() {
            Ok(_) => PErr::Parse,
            Err(e) => e,
        }
    }

    /// _bounded_token_stream
    fn bounded<T>(&mut self, toks: &[Tok<'a>], f: impl FnOnce(&mut Self) -> R<T>) -> R<(T, bool)> {
        let mut v: Vec<Tok<'a>> = Vec::with_capacity(toks.len() + 1);
        v.push(PHONY);
        v.extend(toks.iter().rev().copied());
        let old = std::mem::replace(&mut self.lex, v);
        let old_bounded = std::mem::replace(&mut self.bounded, true);
        let old_anon = self.anon_id;
        let old_depth = self.depth;
        let r = f(self);
        let has_tokens = !self.lex.is_empty();
        self.lex = old;
        self.bounded = old_bounded;
        self.anon_id = old_anon;
        self.depth = old_depth;
        r.map(|x| (x, has_tokens))
    }

    fn enter(&mut self) -> R<()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            Err(PErr::Fatal)
        } else {
            Ok(())
        }
    }

    /// _consume_value_until
    fn consume_value_until(&mut self, out: &mut Toks<'a>, stop: impl Fn(TT) -> bool) -> R<()> {
        while let Some(t) = self.token_if(|t| !stop(t))? {
            if balanced_end(t.ty).is_some() {
                self.consume_balanced(t, out)?;
            } else {
                out.push(t);
            }
        }
        Ok(())
    }

    /// _consume_balanced_tokens. We append the group with both of its ends to `out`.
    fn consume_balanced(&mut self, init: Tok<'a>, out: &mut Toks<'a>) -> R<()> {
        let mut stack: Vec<TT> = Vec::with_capacity(8);
        stack.push(balanced_end(init.ty).ok_or(PErr::Fatal)?);
        out.push(init);
        loop {
            let tok = self.token()?;
            out.push(tok);
            if is_end_balanced(tok.ty) {
                let expected = stack.pop().ok_or(PErr::Fatal)?;
                if tok.ty != expected {
                    // A stray `<` or `>` is taken for a comparison.
                    if tok.ty != TT::Gt && expected != TT::Gt {
                        return Err(PErr::Parse);
                    }
                    match stack.iter().rposition(|&m| m == tok.ty) {
                        Some(pos) => stack.truncate(pos),
                        None => {
                            stack.push(expected);
                            continue;
                        }
                    }
                }
                if stack.is_empty() {
                    return Ok(());
                }
                continue;
            }
            if let Some(end) = balanced_end(tok.ty) {
                stack.push(end);
            }
        }
    }

    fn balanced_group(&mut self, init: Tok<'a>) -> R<Toks<'a>> {
        let mut v = Vec::new();
        self.consume_balanced(init, &mut v)?;
        Ok(v)
    }

    /// _discard_contents
    fn discard_contents(&mut self, start: TT, end: TT) -> R<()> {
        let mut level = 1;
        loop {
            let t = self.token()?;
            if t.ty == start {
                level += 1;
            } else if t.ty == end {
                level -= 1;
                if level == 0 {
                    return Ok(());
                }
            }
        }
    }

    /// parse
    pub fn parse_unit(&mut self) -> R<()> {
        while let Some(tok) = self.token_eof_ok()? {
            match tok.ty {
                TT::KwExtension | TT::Semi => {}
                TT::KwAttribute => self.consume_gcc_attribute()?,
                TT::KwDeclspec => self.consume_declspec()?,
                TT::KwAlignas | TT::DblLBracket => self.consume_attribute_specifier_seq(tok)?,
                TT::KwExtern => {
                    if let Some(etok) = self.token_if(|t| t == TT::Str || t == TT::KwTemplate)? {
                        if etok.ty == TT::Str {
                            if self.peek_if(|t| t == TT::LBrace)? {
                                return Err(PErr::Unsupported);
                            }
                            self.return_token(etok);
                        } else {
                            return Err(PErr::Unsupported);
                        }
                    }
                    self.parse_declarations(tok, false, false, true)?;
                }
                TT::KwInline | TT::KwInline3 => {
                    if self.peek_if(|t| t == TT::KwNamespace)? {
                        return Err(PErr::Unsupported);
                    }
                    self.parse_declarations(tok, false, false, true)?;
                }
                TT::KwTemplate => self.parse_template()?,
                TT::KwNamespace | TT::KwTypedef | TT::KwUsing => {
                    return Err(PErr::Unsupported);
                }
                TT::KwStaticAssert | TT::KwStaticAssert2 => {
                    self.must_be(|t| t == TT::LParen)?;
                    self.discard_contents(TT::LParen, TT::RParen)?;
                }
                TT::KwFriend
                | TT::KwPrivate
                | TT::KwProtected
                | TT::KwPublic
                | TT::LBrace
                | TT::RBrace => {
                    return Err(PErr::Parse);
                }
                _ => self.parse_declarations(tok, false, false, true)?,
            }
        }
        Ok(())
    }

    /// _parse_template_type_parameter
    fn parse_template_type_parameter(&mut self) -> R<()> {
        self.token_is(TT::Ellipsis)?;
        self.token_is(TT::Name)?;
        if self.token_is(TT::Eq)?.is_some() {
            let mut v = Vec::new();
            self.consume_value_until(&mut v, |t| t == TT::Comma || t == TT::Gt)?;
        }
        Ok(())
    }

    /// _parse_template_decl
    fn parse_template_decl(&mut self) -> R<()> {
        self.enter()?;
        self.must_be(|t| t == TT::Lt)?;
        if self.token_is(TT::Gt)?.is_none() {
            loop {
                let tok = self.token()?;
                match tok.ty {
                    TT::KwTemplate => {
                        self.parse_template_decl()?;
                        self.must_be(|t| t == TT::KwClass || t == TT::KwTypename)?;
                        self.parse_template_type_parameter()?;
                    }
                    TT::KwClass => self.parse_template_type_parameter()?,
                    TT::KwTypename => {
                        let ptok = self.token()?;
                        let is_type_param =
                            matches!(ptok.ty, TT::Ellipsis | TT::Eq | TT::Comma | TT::Gt)
                                || (ptok.ty == TT::Name
                                    && self
                                        .peek_if(|t| matches!(t, TT::Eq | TT::Comma | TT::Gt))?);
                        self.return_token(ptok);
                        if is_type_param {
                            self.parse_template_type_parameter()?;
                        } else {
                            self.parse_parameter(Some(tok), false, TT::Gt)?;
                        }
                    }
                    _ => {
                        self.parse_parameter(Some(tok), false, TT::Gt)?;
                    }
                }
                let tok = self.must_be(|t| t == TT::Comma || t == TT::Gt)?;
                if tok.ty == TT::Gt {
                    break;
                }
            }
        }
        self.depth -= 1;
        Ok(())
    }

    /// _parse_template
    fn parse_template(&mut self) -> R<()> {
        if !self.peek_if(|t| t == TT::Lt)? {
            // _parse_template_instantiation
            if self
                .token_if(|t| t == TT::KwClass || t == TT::KwStruct)?
                .is_none()
            {
                let tok = self.token()?;
                return self.parse_declarations(tok, true, false, false);
            }
            if let Some(a) = self.token_if(is_attribute_start)? {
                self.consume_attribute(a)?;
            }
            let (name, _) = self.parse_pqname(None, false, false, false)?;
            if !matches!(name.segs.last(), Some(Seg::Name { spec: Some(_), .. })) {
                return Err(self.err_next());
            }
            self.must_be(|t| t == TT::Semi)?;
            return Ok(());
        }
        self.parse_template_decl()?;
        let mut tok = self.token()?;
        if tok.ty == TT::KwTemplate {
            while tok.ty == TT::KwTemplate {
                self.parse_template_decl()?;
                tok = self.token()?;
            }
            return self.parse_declarations(tok, true, true, true);
        }
        if tok.ty == TT::KwRequires {
            self.parse_requires()?;
            tok = self.token()?;
        }
        match tok.ty {
            TT::KwUsing => Err(PErr::Unsupported),
            TT::KwFriend => Err(PErr::Parse),
            _ if tok.val == "concept" => {
                self.must_be(|t| t == TT::Name)?;
                self.must_be(|t| t == TT::Eq)?;
                let mut v = Vec::new();
                self.consume_value_until(&mut v, |t| t == TT::Comma || t == TT::Semi)
            }
            _ => self.parse_declarations(tok, true, false, true),
        }
    }

    /// _parse_requires
    fn parse_requires(&mut self) -> R<()> {
        let mut tok = self.token()?;
        loop {
            if tok.ty == TT::LParen {
                self.balanced_group(tok)?;
                tok = self.token()?;
            } else if tok.ty == TT::KwRequires {
                tok = self.must_be(|t| t == TT::LParen || t == TT::LBrace)?;
                if tok.ty == TT::LParen {
                    self.balanced_group(tok)?;
                    tok = self.must_be(|t| t == TT::LBrace)?;
                }
                self.balanced_group(tok)?;
                tok = self.token()?;
            } else if tok.val == "true" || tok.val == "false" {
                tok = self.token()?;
            } else {
                // _parse_requires_segment
                if tok.ty == TT::DblColon {
                    tok = self.token()?;
                }
                loop {
                    if tok.ty == TT::KwDecltype {
                        let open = self.must_be(|t| t == TT::LParen)?;
                        self.balanced_group(open)?;
                    } else if tok.ty != TT::Name {
                        return Err(PErr::Parse);
                    }
                    tok = self.token()?;
                    if tok.val == "<" {
                        self.balanced_group(tok)?;
                        tok = self.token()?;
                    }
                    if tok.ty == TT::DblColon {
                        tok = self.token()?;
                        continue;
                    }
                    break;
                }
            }
            if tok.val != "&&" && tok.val != "||" {
                break;
            }
            tok = self.token()?;
        }
        self.return_token(tok);
        Ok(())
    }

    /// _parse_attribute_list_tokens
    fn parse_attribute_list(&mut self, end: TT, double: bool) -> R<()> {
        let mut has_name = false;
        loop {
            let tok = self.token()?;
            if is_end_balanced(tok.ty) {
                if tok.ty != end {
                    return Err(PErr::Parse);
                }
                if double {
                    self.must_be(|t| t == end)?;
                }
                return Ok(());
            } else if balanced_end(tok.ty).is_some() {
                let mut sink = Vec::new();
                self.consume_balanced(tok, &mut sink)?;
                if !has_name {
                    return Err(self.err_next());
                }
                has_name = false;
            } else {
                has_name = tok.ty != TT::Comma;
            }
        }
    }

    /// _consume_gcc_attribute
    fn consume_gcc_attribute(&mut self) -> R<()> {
        loop {
            self.must_be(|t| t == TT::LParen)?;
            self.must_be(|t| t == TT::LParen)?;
            self.parse_attribute_list(TT::RParen, true)?;
            if self.token_is(TT::KwAttribute)?.is_none() {
                return Ok(());
            }
        }
    }

    /// _consume_declspec
    fn consume_declspec(&mut self) -> R<()> {
        self.must_be(|t| t == TT::LParen)?;
        self.parse_attribute_list(TT::RParen, false)
    }

    /// _consume_attribute_specifier_seq
    fn consume_attribute_specifier_seq(&mut self, mut tok: Tok<'a>) -> R<()> {
        loop {
            if tok.ty == TT::DblLBracket {
                self.parse_attribute_list(TT::DblRBracket, false)?;
            } else if tok.ty == TT::KwAlignas {
                let next = self.must_be(|t| t == TT::LParen)?;
                self.balanced_group(next)?;
            } else {
                self.return_token(tok);
                return Ok(());
            }
            match self.token_if(|t| t == TT::DblLBracket || t == TT::KwAlignas)? {
                Some(t) => tok = t,
                None => return Ok(()),
            }
        }
    }

    /// _consume_attribute
    fn consume_attribute(&mut self, tok: Tok<'a>) -> R<()> {
        match tok.ty {
            TT::KwAttribute => self.consume_gcc_attribute(),
            TT::KwDeclspec => self.consume_declspec(),
            _ => self.consume_attribute_specifier_seq(tok),
        }
    }

    /// _consume_decl_attributes
    fn consume_decl_attributes(&mut self) -> R<()> {
        while let Some(tok) = self.token_if(is_attribute_start)? {
            self.consume_attribute(tok)?;
        }
        Ok(())
    }

    /// _parse_template_specialization
    fn parse_template_specialization(&mut self) -> R<Vec<TArg<'a>>> {
        self.enter()?;
        let mut args = Vec::new();
        loop {
            let mut raw: Toks<'a> = Vec::new();
            self.consume_value_until(&mut raw, |t| matches!(t, TT::Comma | TT::Gt | TT::Ellipsis))?;
            let mut dtype = None;
            if !raw.is_empty() && is_pqname_start(raw[0].ty) {
                let r = self.bounded(&raw, |p| {
                    let d = p.parse_type_id(None)?;
                    p.must_be(|t| t == TT::Placeholder)?;
                    Ok(d)
                });
                match r {
                    Ok((d, false)) => dtype = Some(d),
                    Ok((_, true)) | Err(PErr::Parse) => {}
                    Err(e) => return Err(e),
                }
            }
            let mut pack = false;
            if self.token_is(TT::Ellipsis)?.is_some() {
                if raw.is_empty() {
                    return Err(PErr::Parse);
                }
                pack = true;
            }
            match dtype {
                Some(d) => args.push(TArg {
                    arg: TArgV::Type(d),
                    pack,
                }),
                None => {
                    if pack && raw.last().map(|t| t.val) == Some("sizeof") {
                        raw.push(Tok {
                            ty: TT::Ellipsis,
                            val: "...",
                        });
                        let tok = self.must_be(|t| t == TT::LParen)?;
                        self.consume_balanced(tok, &mut raw)?;
                    }
                    args.push(TArg {
                        arg: TArgV::Value(raw),
                        pack,
                    });
                }
            }
            let tok = self.must_be(|t| t == TT::Comma || t == TT::Gt)?;
            if tok.ty == TT::Gt {
                break;
            }
        }
        self.depth -= 1;
        Ok(args)
    }

    /// _parse_pqname_fundamental
    fn parse_pqname_fundamental(&mut self, tok: Tok<'a>) -> R<Seg<'a>> {
        if is_compound_fund(tok.ty) {
            if !self.peek_if(is_compound_fund)? {
                return Ok(Seg::Fund(Cow::Borrowed(tok.val)));
            }
            let mut s = String::from(tok.val);
            while let Some(t) = self.token_if(is_compound_fund)? {
                s.push(' ');
                s.push_str(t.val);
            }
            return Ok(Seg::Fund(Cow::Owned(s)));
        }
        Ok(Seg::Fund(Cow::Borrowed(tok.val)))
    }

    /// Extended: the operator name as it is written. None for a conversion operator, which the strict rule
    /// parses.
    fn ext_operator(&mut self, op_tok: &'a str) -> R<Option<&'a str>> {
        let Some(sym) = self.token_is(TT::OpSym)? else {
            return Ok(None);
        };
        match self.span(op_tok, sym.val) {
            Some(w) => Ok(Some(w)),
            None => Err(PErr::Parse),
        }
    }

    fn last_op_span(&self, op_tok: &'a str) -> Option<&'a str> {
        self.span(op_tok, self.op_last)
    }

    /// _parse_pqname_name
    fn parse_pqname_name(&mut self, tok: Tok<'a>) -> R<(Seg<'a>, bool)> {
        let mut is_op = false;
        let name = if tok.val == "operator" {
            // _parse_pqname_name_operator
            if let Some(w) = self.ext_operator(tok.val)? {
                let spec = if self.token_is(TT::Lt)?.is_some() {
                    Some(self.parse_template_specialization()?)
                } else {
                    None
                };
                return self.finish_segment(Cow::Borrowed(w), spec, true);
            }
            let first = self.token()?;
            let mut s = String::from("operator");
            s.push_str(first.val);
            self.op_last = first.val;
            if first.val == "(" {
                let t = self.must_be(|t| t == TT::RParen)?;
                s.push_str(t.val);
                self.op_last = t.val;
            } else {
                while let Some(t) = self.token_if(|t| t != TT::LParen)? {
                    s.push_str(t.val);
                    self.op_last = t.val;
                }
            }
            is_op = true;
            // Extended: keep the operator as written instead of gluing its tokens.
            let written = if self.ext {
                self.last_op_span(tok.val)
            } else {
                None
            };
            match written {
                Some(w) => Cow::Borrowed(w),
                None => Cow::Owned(s),
            }
        } else {
            Cow::Borrowed(tok.val)
        };
        let spec = if self.token_is(TT::Lt)?.is_some() {
            Some(self.parse_template_specialization()?)
        } else {
            None
        };
        self.finish_segment(name, spec, is_op)
    }

    /// _parse_pqname. The returned flag is true if the name ends with an operator.
    fn parse_pqname(
        &mut self,
        tok: Option<Tok<'a>>,
        fn_ok: bool,
        compound_ok: bool,
        fund_ok: bool,
    ) -> R<(PQName<'a>, bool)> {
        let mut classkey: Option<Cow<'static, str>> = None;
        let mut segs: Vec<Seg<'a>> = Vec::with_capacity(4);
        let mut is_op = false;
        let mut has_typename = false;
        let mut tok = match tok {
            Some(t) => t,
            None => self.token()?,
        };
        let first = tok.val;
        self.last = first;
        if !is_pqname_start(tok.ty) {
            return Err(PErr::Parse);
        }
        if tok.ty == TT::KwAuto {
            return Ok((PQName::auto(), false));
        }
        if is_compound_start(tok.ty) {
            if !compound_ok {
                return Err(PErr::Parse);
            }
            let mut key: Cow<'static, str> = Cow::Borrowed(match tok.ty {
                TT::KwStruct => "struct",
                TT::KwEnum => "enum",
                TT::KwClass => "class",
                _ => "union",
            });
            if tok.ty == TT::KwEnum
                && let Some(t) = self.token_if(|t| t == TT::KwClass || t == TT::KwStruct)?
            {
                key = Cow::Borrowed(if t.ty == TT::KwClass {
                    "enum class"
                } else {
                    "enum struct"
                });
            }
            if let Some(t) = self.token_if(is_attribute_start)? {
                self.consume_attribute(t)?;
            }
            match self.token_if(|t| t == TT::Name || t == TT::DblColon)? {
                Some(t) => tok = t,
                None => {
                    self.anon_id += 1;
                    return Ok((
                        PQName {
                            segs: vec![Seg::Anon(self.anon_id)],
                            classkey: Some(key),
                            has_typename: false,
                            text: None,
                        },
                        false,
                    ));
                }
            }
            classkey = Some(key);
        } else if tok.ty == TT::KwTypename {
            has_typename = true;
            tok = self.token()?;
            if !is_pqname_start(tok.ty) {
                return Err(PErr::Parse);
            }
        }
        if tok.ty == TT::DblColon {
            segs.push(Seg::Name {
                name: Cow::Borrowed(""),
                spec: None,
                ext: None,
            });
            tok = self.must_be(|t| matches!(t, TT::Name | TT::KwTemplate | TT::KwOperator))?;
        }
        loop {
            if tok.ty == TT::KwDecltype {
                // _parse_pqname_decltype_specifier
                let open = self.must_be(|t| t == TT::LParen)?;
                let mut g = self.balanced_group(open)?;
                g.pop();
                g.remove(0);
                segs.push(Seg::Decltype(g));
            } else if (is_fund_kw(tok.ty) || tok.val == "nullptr_t")
                && (fund_ok || tok.ty != TT::Name)
            {
                if !fund_ok {
                    return Err(PErr::Parse);
                }
                segs.push(self.parse_pqname_fundamental(tok)?);
                break;
            } else {
                if tok.ty == TT::KwTemplate {
                    tok = self.must_be(|t| t == TT::Name)?;
                }
                let (seg, op) = self.parse_pqname_name(tok)?;
                segs.push(seg);
                if op {
                    if !fn_ok {
                        return Err(PErr::Parse);
                    }
                    is_op = true;
                    break;
                }
            }
            let name_end = self.last;
            let Some(colon) = self.token_is(TT::DblColon)? else {
                break;
            };
            if self.ext
                && self.peek_if(|t| t == TT::LParen)?
                && segs
                    .last()
                    .and_then(|s| s.name_attr())
                    .is_some_and(|n| n.starts_with('\''))
            {
                // Extended: the constructor of a closure or an unnamed type has no name, such as `'lambda'(int)::(int)`
                segs.push(Seg::Name {
                    name: Cow::Borrowed(""),
                    spec: None,
                    ext: None,
                });
                break;
            }
            let next = self.must_be(|t| {
                matches!(
                    t,
                    TT::Name | TT::KwOperator | TT::KwTemplate | TT::KwDecltype
                )
            })?;
            if next.ty == TT::KwOperator && !fn_ok {
                if self.ext {
                    // Extended: an operator can be the scope of a local type, such as `A::operator=(A&&)::'lambda'()`
                    let saved = (self.lex.clone(), self.depth);
                    match self.parse_pqname_name(next) {
                        Ok((seg, false)) if self.peek_if(|t| t == TT::DblColon)? => {
                            segs.push(seg);
                            self.token()?;
                            tok = self.must_be(|t| {
                                matches!(t, TT::Name | TT::KwTemplate | TT::KwDecltype)
                            })?;
                            continue;
                        }
                        _ => (self.lex, self.depth) = saved,
                    }
                }
                self.return_token(next);
                self.return_token(colon);
                self.last = name_end;
                break;
            }
            tok = next;
        }
        let text = self.span(first, self.last);
        Ok((
            PQName {
                segs,
                classkey,
                has_typename,
                text,
            },
            is_op,
        ))
    }

    /// _parse_parameter
    fn parse_parameter(
        &mut self,
        tok: Option<Tok<'a>>,
        concept_ok: bool,
        end: TT,
    ) -> R<(Param<'a>, bool)> {
        let tok = match tok {
            Some(t) => t,
            None => self.token()?,
        };
        let type_start = tok.val;
        let mut at_type = false;
        let parsed = if tok.ty == TT::KwAuto {
            at_type = true;
            Ty::Type {
                name: PQName::auto(),
                c: false,
                v: false,
            }
        } else {
            let (parsed, mods) = self.parse_type(Some(tok), false)?;
            let Some(mut parsed) = parsed else {
                return Err(self.err_next());
            };
            mods.validate(false, false)?;
            if concept_ok && self.token_is(TT::KwAuto)?.is_some() {
                at_type = true;
                if let Ty::Type { name, .. } = &mut parsed {
                    *name = PQName::auto();
                }
            }
            parsed
        };
        let mut dtype = self.cv_ptr_or_fn(parsed, true, true)?;
        if self.ext && self.peek_if(|t| t == TT::Name)? {
            // Extended: a type that is local to a function template is printed with that function's return type
            // in front (`char const* f<int>(int)::'lambda'(long)`). The return type is kept as a name prefix.
            let saved = (self.lex.clone(), self.depth);
            let scoped = match self.parse_pqname(None, false, false, false) {
                Ok((name, _)) => {
                    let has_scope = name
                        .segs
                        .iter()
                        .any(|s| matches!(s, Seg::Name { ext: Some(e), .. } if e.scope.is_some()));
                    if has_scope { Some(name) } else { None }
                }
                Err(_) => None,
            };
            match scoped {
                Some(mut name) => {
                    name.classkey = Some(Cow::Owned(dtype.format()));
                    name.text = name.text.and_then(|t| self.span(type_start, t));
                    dtype = self.cv_ptr_or_fn(
                        Ty::Type {
                            name,
                            c: false,
                            v: false,
                        },
                        true,
                        true,
                    )?;
                }
                None => (self.lex, self.depth) = saved,
            }
        }
        if matches!(dtype, Ty::Fn(_)) {
            dtype = Ty::Ptr {
                to: Box::new(dtype),
                c: false,
                v: false,
                r: false,
            };
        }
        let mut pack = false;
        if self.token_is(TT::Ellipsis)?.is_some() {
            pack = true;
            if let Some(open) = self.token_is(TT::LParen)? {
                let g = self.balanced_group(open)?;
                let inner = strip_enclosing_parens(&g[1..g.len() - 1]);
                self.return_tokens(inner);
            }
        }
        let name = self
            .token_if(|t| t == TT::Name || t == TT::KwFinal)?
            .map(|t| t.val);
        if name.is_some_and(|n| !n.is_empty()) && self.token_is(TT::LParen)?.is_some() {
            let f = self.parse_function_type(dtype, None)?;
            dtype = Ty::Ptr {
                to: Box::new(Ty::Fn(Box::new(f))),
                c: false,
                v: false,
                r: false,
            };
        }
        if let Some(open) = self.token_is(TT::LBracket)? {
            dtype = self.parse_array_type(open, dtype)?;
        }
        let mut default = None;
        if self.token_is(TT::Eq)?.is_some() {
            let mut v = Vec::new();
            self.consume_value_until(&mut v, |t| t == TT::Comma || t == end)?;
            default = Some(v);
        }
        if at_type && self.token_is(TT::Ellipsis)?.is_some() {
            pack = true;
        }
        Ok((
            Param {
                ty: dtype,
                name,
                default,
                pack,
            },
            at_type,
        ))
    }

    /// _parse_parameters. The returned flag is true if there is an abbreviated template parameter.
    fn parse_parameters(&mut self, concept_ok: bool) -> R<(Vec<Param<'a>>, bool, bool)> {
        if self.token_is(TT::RParen)?.is_some() {
            return Ok((Vec::new(), false, false));
        }
        self.enter()?;
        let mut params = Vec::new();
        let mut vararg = false;
        let mut any_at = false;
        loop {
            if self.token_is(TT::Ellipsis)?.is_some() {
                vararg = true;
                self.must_be(|t| t == TT::RParen)?;
                break;
            }
            let (p, at) = self.parse_parameter(None, concept_ok, TT::RParen)?;
            params.push(p);
            any_at |= at;
            let tok = self.must_be(|t| matches!(t, TT::Comma | TT::RParen | TT::Ellipsis))?;
            if tok.ty == TT::Ellipsis {
                vararg = true;
                self.must_be(|t| t == TT::RParen)?;
                break;
            }
            if tok.ty == TT::RParen {
                break;
            }
        }
        // fn(void) is fn()
        if params.len() == 1
            && let Ty::Type { name, .. } = &params[0].ty
            && name.segs.len() == 1
            && name.segs[0].name_attr() == Some("void")
        {
            params.clear();
        }
        self.depth -= 1;
        Ok((params, vararg, any_at))
    }

    /// _parse_trailing_return_type
    fn parse_trailing_return_type(&mut self, ret: Option<&Ty<'a>>) -> R<Ty<'a>> {
        match ret {
            Some(Ty::Type {
                name,
                c: false,
                v: false,
            }) if name.is_plain_auto() => {}
            _ => return Err(PErr::Parse),
        }
        let d = self.parse_type_id(None)?;
        if matches!(d, Ty::Array { .. } | Ty::Fn(_)) {
            return Err(self.err_next());
        }
        Ok(d)
    }

    /// _parse_type_id
    fn parse_type_id(&mut self, tok: Option<Tok<'a>>) -> R<Ty<'a>> {
        let (parsed, mods) = self.parse_type(tok, false)?;
        let Some(parsed) = parsed else {
            return Err(self.err_next());
        };
        mods.validate(false, false)?;
        let mut d = self.cv_ptr_or_fn(parsed, true, false)?;
        while let Some(open) = self.token_is(TT::LBracket)? {
            d = self.parse_array_type(open, d)?;
        }
        Ok(d)
    }

    /// _parse_fn_end. Returns true if the function has a body.
    fn parse_fn_end(&mut self, f: &mut Func<'a>, template: bool) -> R<()> {
        if self.token_is(TT::KwThrow)?.is_some() {
            let open = self.must_be(|t| t == TT::LParen)?;
            self.balanced_group(open)?;
        } else if self.token_is(TT::KwNoexcept)?.is_some()
            && let Some(open) = self.token_is(TT::LParen)?
        {
            self.balanced_group(open)?;
        }
        self.consume_decl_attributes()?;
        if self.token_is(TT::Arrow)?.is_some() {
            f.ret = Some(self.parse_trailing_return_type(f.ret.as_ref())?);
            f.trailing = true;
        }
        if self.token_is(TT::KwRequires)?.is_some() {
            if !template {
                return Err(PErr::Parse);
            }
            self.parse_requires()?;
        }
        self.consume_decl_attributes()?;
        if self.token_is(TT::LBrace)?.is_some() {
            self.discard_contents(TT::LBrace, TT::RBrace)?;
            f.has_body = true;
        } else if self.token_is(TT::Eq)?.is_some()
            && self.token_if_val(|v| v == "delete")?.is_none()
        {
            return Err(self.err_next());
        }
        Ok(())
    }

    /// _discard_ctor_initializer
    fn discard_ctor_initializer(&mut self) -> R<()> {
        loop {
            let mut tok = self.token()?;
            if tok.ty == TT::DblColon {
                tok = self.token()?;
            }
            if tok.ty == TT::KwDecltype {
                let open = self.must_be(|t| t == TT::LParen)?;
                self.balanced_group(open)?;
                tok = self.token()?;
            }
            loop {
                if tok.ty == TT::Lt {
                    self.balanced_group(tok)?;
                    tok = self.token()?;
                    continue;
                }
                if tok.ty != TT::LBrace && tok.ty != TT::LParen {
                    tok = self.token()?;
                    continue;
                }
                if tok.ty == TT::LBrace {
                    self.discard_contents(TT::LBrace, TT::RBrace)?;
                } else {
                    self.discard_contents(TT::LParen, TT::RParen)?;
                }
                tok = self.token()?;
                break;
            }
            if tok.ty == TT::Ellipsis {
                tok = self.token()?;
            }
            if tok.ty == TT::Comma {
                continue;
            } else if tok.ty == TT::LBrace {
                return self.discard_contents(TT::LBrace, TT::RBrace);
            } else {
                return Err(PErr::Parse);
            }
        }
    }

    /// _parse_method_end
    fn parse_method_end(&mut self, m: &mut Func<'a>) -> R<()> {
        loop {
            let tok = self.token()?;
            let v = tok.val;
            if v == ":" || v == "{" {
                m.has_body = true;
                if v == ":" {
                    self.discard_ctor_initializer()?;
                } else {
                    self.discard_contents(TT::LBrace, TT::RBrace)?;
                }
                break;
            } else if v == "=" {
                let t = self.token()?;
                if !matches!(t.val, "0" | "delete" | "default") {
                    return Err(PErr::Parse);
                }
                break;
            } else if tok.ty == TT::KwVolatile
                || tok.ty == TT::KwVolatile2
                || matches!(v, "override" | "final" | "&" | "&&")
            {
            } else if v == "const" {
                m.is_const = true;
            } else if v == "->" {
                m.ret = Some(self.parse_trailing_return_type(m.ret.as_ref())?);
                m.trailing = true;
                if self.token_is(TT::LBrace)?.is_some() {
                    self.discard_contents(TT::LBrace, TT::RBrace)?;
                    m.has_body = true;
                    break;
                }
            } else if v == "throw" {
                let open = self.must_be(|t| t == TT::LParen)?;
                self.balanced_group(open)?;
            } else if v == "noexcept" {
                if let Some(open) = self.token_is(TT::LParen)? {
                    self.balanced_group(open)?;
                }
            } else if v == "requires" {
                self.parse_requires()?;
            } else if is_attribute_start(tok.ty) {
                self.consume_attribute(tok)?;
            } else {
                self.return_token(tok);
                break;
            }
        }
        if !m.has_body {
            self.consume_decl_attributes()?;
        }
        Ok(())
    }

    /// _parse_function for a namespace-level declaration. Returns true if we consumed the end of the statement.
    fn parse_function(
        &mut self,
        ret: Option<Ty<'a>>,
        pqname: PQName<'a>,
        mut template: bool,
        conv: Option<&'a str>,
        is_guide: bool,
    ) -> R<bool> {
        if !pqname.segs.last().is_some_and(|s| s.is_name()) {
            return Err(self.err_next());
        }
        let (params, vararg, any_at) = self.parse_parameters(true)?;
        template |= any_at;
        let multiple = pqname.segs.len() > 1;
        let mut f = Func {
            ret,
            name: pqname,
            params,
            vararg,
            conv,
            is_method: multiple,
            has_body: false,
            trailing: false,
            is_const: false,
        };
        if multiple {
            self.parse_method_end(&mut f)?;
            if !f.has_body && !template {
                return Err(self.err_next());
            }
            let done = f.has_body || f.trailing;
            self.methods.push(f);
            Ok(done)
        } else if is_guide {
            if self.token_is(TT::Arrow)?.is_none() {
                return Err(self.err_next());
            }
            let auto = Ty::Type {
                name: PQName::auto(),
                c: false,
                v: false,
            };
            self.parse_trailing_return_type(Some(&auto))?;
            Ok(false)
        } else {
            if f.ret.is_none() {
                return Err(PErr::Fatal);
            }
            self.parse_fn_end(&mut f, template)?;
            let done = f.has_body || f.trailing;
            self.funcs.push(f);
            Ok(done)
        }
    }

    /// _parse_function_type_qualifiers
    fn parse_function_type_qualifiers(&mut self, f: &mut FnType<'a>) -> R<()> {
        while let Some(t) =
            self.token_if(|t| matches!(t, TT::KwConst | TT::KwVolatile | TT::KwVolatile2))?
        {
            if t.ty == TT::KwConst {
                f.c = true;
            } else {
                f.v = true;
            }
        }
        if let Some(t) = self.token_if(|t| t == TT::Amp || t == TT::DblAmp)? {
            f.refq = Some(if t.ty == TT::Amp { "&" } else { "&&" });
        }
        if self.token_is(TT::KwNoexcept)?.is_some() {
            let mut toks = Vec::new();
            if let Some(open) = self.token_is(TT::LParen)? {
                toks = self.balanced_group(open)?;
                toks.pop();
                toks.remove(0);
            }
            f.noexcept = Some(toks);
        }
        Ok(())
    }

    /// _parse_function_type
    fn parse_function_type(&mut self, ret: Ty<'a>, conv: Option<&'a str>) -> R<FnType<'a>> {
        let (params, vararg, _) = self.parse_parameters(false)?;
        let mut f = FnType {
            ret,
            params,
            vararg,
            trailing: false,
            noexcept: None,
            conv,
            c: false,
            v: false,
            refq: None,
        };
        self.parse_function_type_qualifiers(&mut f)?;
        if self.token_is(TT::Arrow)?.is_some() {
            f.ret = self.parse_trailing_return_type(Some(&f.ret))?;
            f.trailing = true;
        }
        Ok(f)
    }

    /// _parse_array_type
    fn parse_array_type(&mut self, tok: Tok<'a>, mut dtype: Ty<'a>) -> R<Ty<'a>> {
        if matches!(dtype, Ty::Ref { .. } | Ty::MoveRef { .. } | Ty::Fn(_)) {
            return Err(PErr::Parse);
        }
        self.enter()?;
        let mut toks = self.balanced_group(tok)?;
        if let Some(open) = self.token_is(TT::LBracket)? {
            dtype = self.parse_array_type(open, dtype)?;
        }
        toks.pop();
        toks.remove(0);
        self.depth -= 1;
        Ok(Ty::Array {
            of: Box::new(dtype),
            size: if toks.is_empty() { None } else { Some(toks) },
        })
    }

    /// _try_parse_member_pointer_operator. Returns `dtype` unchanged if there is no member pointer.
    fn try_member_pointer(&mut self, dtype: Ty<'a>, first: Tok<'a>) -> R<Result<Ty<'a>, Ty<'a>>> {
        let mut toks: Toks<'a> = Vec::with_capacity(8);
        toks.push(first);
        let mut tok = first;
        let name_like = |t: TT| matches!(t, TT::Name | TT::KwFinal | TT::KwDecltype);
        if tok.ty == TT::DblColon {
            match self.token_if(name_like)? {
                Some(t) => {
                    tok = t;
                    toks.push(t);
                }
                None => {
                    self.return_tokens(&toks);
                    return Ok(Err(dtype));
                }
            }
        }
        loop {
            if tok.ty == TT::KwDecltype {
                match self.token_is(TT::LParen)? {
                    Some(p) => self.consume_balanced(p, &mut toks)?,
                    None => {
                        self.return_tokens(&toks);
                        return Ok(Err(dtype));
                    }
                }
            } else if let Some(lt) = self.token_is(TT::Lt)? {
                self.consume_balanced(lt, &mut toks)?;
            }
            let Some(colon) = self.token_is(TT::DblColon)? else {
                self.return_tokens(&toks);
                return Ok(Err(dtype));
            };
            if self.token_is(TT::Star)?.is_some() {
                // _parse_member_pointer_classname
                let (cls, _) = self.bounded(&toks, |p| {
                    let (n, _) = p.parse_pqname(None, false, false, false)?;
                    p.must_be(|t| t == TT::Placeholder)?;
                    Ok(n)
                })?;
                if matches!(dtype, Ty::Ref { .. } | Ty::MoveRef { .. }) {
                    return Err(PErr::Parse);
                }
                return Ok(Ok(Ty::MPtr {
                    to: Box::new(dtype),
                    cls,
                    c: false,
                    v: false,
                    r: false,
                }));
            }
            toks.push(colon);
            if let Some(t) = self.token_is(TT::KwTemplate)? {
                toks.push(t);
            }
            match self.token_if(name_like)? {
                Some(t) => {
                    tok = t;
                    toks.push(t);
                }
                None => {
                    self.return_tokens(&toks);
                    return Ok(Err(dtype));
                }
            }
        }
    }

    /// _parse_cv_ptr
    fn cv_ptr(&mut self, dtype: Ty<'a>) -> R<Ty<'a>> {
        let d = self.cv_ptr_or_fn(dtype, false, false)?;
        if matches!(d, Ty::Fn(_)) {
            return Err(PErr::Parse);
        }
        Ok(d)
    }

    fn cv_ptr_or_fn(&mut self, dtype: Ty<'a>, nonptr_fn: bool, gpn_ok: bool) -> R<Ty<'a>> {
        self.enter()?;
        let (d, _) = self.cv_ptr_or_fn_impl(dtype, nonptr_fn, gpn_ok, false)?;
        self.depth -= 1;
        Ok(d)
    }

    /// _parse_cv_ptr_or_fn. With `probe`, the returned flag is true if the returned type is a new object.
    fn cv_ptr_or_fn_impl(
        &mut self,
        mut dtype: Ty<'a>,
        nonptr_fn: bool,
        gpn_ok: bool,
        probe: bool,
    ) -> R<(Ty<'a>, bool)> {
        // Pointers nest without recursion here, so we bound the depth of the type tree explicitly
        let mut chain = 0u32;
        loop {
            chain += 1;
            if chain > 4 * MAX_DEPTH {
                return Err(PErr::Fatal);
            }
            if self.ext && nonptr_fn && !matches!(dtype, Ty::Fn(_)) {
                // Extended: MSVC prints a function type as `void __cdecl(int)`.
                let n = self.lex.len();
                if n >= 2
                    && is_msvc_convention(self.lex[n - 1].val)
                    && self.lex[n - 2].ty == TT::LParen
                {
                    let conv = self.token()?.val;
                    self.token()?;
                    dtype = Ty::Fn(Box::new(self.parse_function_type(dtype, Some(conv))?));
                    continue;
                }
            }
            if let Some(mp) = self
                .token_if(|t| matches!(t, TT::Name | TT::KwFinal | TT::KwDecltype | TT::DblColon))?
            {
                match self.try_member_pointer(dtype, mp)? {
                    Ok(m) => {
                        dtype = m;
                        if probe {
                            return Ok((dtype, true));
                        }
                        continue;
                    }
                    Err(d) => dtype = d,
                }
            }
            let Some(tok) = self.token_if(|t| {
                matches!(
                    t,
                    TT::Star
                        | TT::KwConst
                        | TT::KwVolatile
                        | TT::KwVolatile2
                        | TT::KwRestrict
                        | TT::KwRestrict2
                        | TT::KwRestrict3
                        | TT::LParen
                )
            })?
            else {
                break;
            };
            match tok.ty {
                TT::Star => {
                    if matches!(dtype, Ty::Ref { .. } | Ty::MoveRef { .. }) {
                        return Err(PErr::Parse);
                    }
                    dtype = Ty::Ptr {
                        to: Box::new(dtype),
                        c: false,
                        v: false,
                        r: false,
                    };
                    if probe {
                        return Ok((dtype, true));
                    }
                }
                TT::KwConst => match &mut dtype {
                    Ty::Ptr { c, .. } | Ty::MPtr { c, .. } | Ty::Type { c, .. } => *c = true,
                    _ => return Err(PErr::Parse),
                },
                TT::KwVolatile | TT::KwVolatile2 => match &mut dtype {
                    Ty::Ptr { v, .. } | Ty::MPtr { v, .. } | Ty::Type { v, .. } => *v = true,
                    _ => return Err(PErr::Parse),
                },
                TT::KwRestrict | TT::KwRestrict2 | TT::KwRestrict3 => match &mut dtype {
                    Ty::Ptr { r, .. } | Ty::MPtr { r, .. } | Ty::Ref { r, .. } => *r = true,
                    _ => return Err(PErr::Parse),
                },
                _ => {
                    let toks = self.balanced_group(tok)?;
                    let mut inner = strip_enclosing_parens(&toks[1..toks.len() - 1]);
                    let mut conv = None;
                    if !inner.is_empty() && is_msvc_convention(inner[0].val) {
                        conv = Some(inner[0].val);
                        inner = strip_enclosing_parens(&inner[1..]);
                    }
                    let nameish = |t: TT| t == TT::Name || t == TT::KwFinal;
                    let mut grouped = gpn_ok
                        && ((inner.len() == 1 && nameish(inner[0].ty))
                            || (inner.len() == 2
                                && inner[0].ty == TT::Ellipsis
                                && nameish(inner[1].ty)));
                    if !inner.is_empty() && !grouped {
                        // Probe the group with a dummy base type to see whether it holds a declarator.
                        self.enter()?;
                        let dummy = Ty::Type {
                            name: PQName {
                                segs: Vec::new(),
                                classkey: None,
                                has_typename: false,
                                text: None,
                            },
                            c: false,
                            v: false,
                        };
                        let ((_, changed), _) = self
                            .bounded(inner, |p| p.cv_ptr_or_fn_impl(dummy, false, gpn_ok, true))?;
                        self.depth -= 1;
                        grouped = changed;
                    }
                    if grouped && probe {
                        return Ok((dtype, true));
                    }
                    if !grouped {
                        if !nonptr_fn {
                            self.return_tokens(&toks);
                            break;
                        }
                        self.return_tokens(&toks[1..]);
                        // Parentheses around the first parameter are not a grouped declarator.
                        while let Some(g) = self.token_is(TT::LParen)? {
                            let pt = self.balanced_group(g)?;
                            self.return_tokens(strip_enclosing_parens(&pt[1..pt.len() - 1]));
                        }
                        if matches!(dtype, Ty::Fn(_)) {
                            return Err(PErr::Fatal);
                        }
                        dtype = Ty::Fn(Box::new(self.parse_function_type(dtype, None)?));
                        continue;
                    }
                    if let Some(ap) = self.token_if(|t| t == TT::LBracket || t == TT::LParen)? {
                        if matches!(dtype, Ty::Fn(_)) {
                            return Err(PErr::Fatal);
                        }
                        if ap.ty == TT::LBracket {
                            dtype = self.parse_array_type(ap, dtype)?;
                        } else {
                            dtype = Ty::Fn(Box::new(self.parse_function_type(dtype, conv)?));
                        }
                    }
                    self.return_tokens(inner);
                    dtype = self.cv_ptr_or_fn(dtype, nonptr_fn, gpn_ok)?;
                    break;
                }
            }
        }
        if let Some(tok) = self.token_if(|t| t == TT::Amp || t == TT::DblAmp)? {
            if matches!(dtype, Ty::Ref { .. } | Ty::MoveRef { .. }) {
                return Err(PErr::Fatal);
            }
            dtype = if tok.ty == TT::Amp {
                Ty::Ref {
                    to: Box::new(dtype),
                    r: false,
                }
            } else {
                Ty::MoveRef {
                    to: Box::new(dtype),
                }
            };
            if probe {
                return Ok((dtype, true));
            }
            if self.peek_if(|t| {
                matches!(
                    t,
                    TT::LParen | TT::KwRestrict | TT::KwRestrict2 | TT::KwRestrict3
                )
            })? {
                dtype = self.cv_ptr_or_fn(dtype, nonptr_fn, gpn_ok)?;
            }
        }
        Ok((dtype, false))
    }

    /// _parse_type
    fn parse_type(&mut self, tok: Option<Tok<'a>>, operator_ok: bool) -> R<(Option<Ty<'a>>, Mods)> {
        let mut c = false;
        let mut v = false;
        let mut mods = Mods::default();
        let mut tok = match tok {
            Some(t) => t,
            None => self.token()?,
        };
        let mut pqname: Option<PQName<'a>> = None;
        let mut optional = false;
        loop {
            let tt = tok.ty;
            if is_pqname_start(tt) {
                if pqname.is_some() {
                    break;
                }
                if operator_ok && tt == TT::KwOperator {
                    optional = true;
                    break;
                }
                pqname = Some(self.parse_pqname(Some(tok), false, true, true)?.0);
            } else if matches!(tt, TT::Star | TT::Amp | TT::DblAmp | TT::LParen) {
                if pqname.is_none() {
                    return Err(PErr::Parse);
                }
                break;
            } else {
                match tt {
                    TT::KwConst => c = true,
                    TT::KwFriend => mods.friend = true,
                    TT::KwConstexpr | TT::KwConsteval => mods.both = true,
                    TT::KwThreadLocal | TT::KwThread => mods.var_only = true,
                    TT::KwExtern => {
                        self.token_is(TT::Str)?;
                        mods.both = true;
                    }
                    TT::KwInline | TT::KwInline2 | TT::KwInline3 | TT::KwForceinline => {
                        mods.both = true
                    }
                    TT::KwStatic => mods.both = true,
                    TT::KwExplicit => {
                        mods.meth_only = true;
                        if let Some(open) = self.token_is(TT::LParen)? {
                            self.balanced_group(open)?;
                        }
                    }
                    TT::KwVirtual => mods.meth_only = true,
                    TT::KwMutable => mods.var_only = true,
                    TT::KwVolatile | TT::KwVolatile2 => v = true,
                    _ if is_attribute_start(tt) => self.consume_attribute(tok)?,
                    _ => break,
                }
            }
            tok = self.token()?;
        }
        let parsed = match pqname {
            Some(name) => Some(Ty::Type { name, c, v }),
            None => {
                if !optional {
                    return Err(PErr::Parse);
                }
                None
            }
        };
        self.return_token(tok);
        Ok((parsed, mods))
    }

    /// _parse_decl for a namespace-level declaration
    fn parse_decl(
        &mut self,
        parsed_type: &mut Ty<'a>,
        template: bool,
        multi: bool,
        allow_fields: bool,
    ) -> R<bool> {
        let d = self.cv_ptr(parsed_type.clone())?;
        // The declarators are built on the shared base type object, whose cv flags they may set.
        if let (Some((bc, bv)), Ty::Type { c, v, .. }) = (d.base_flags(), &mut *parsed_type) {
            *c = bc;
            *v = bv;
        }
        let mut dtype = Some(d);
        let mut pqname: Option<PQName<'a>> = None;
        let mut is_op = false;
        let mut conv: Option<Tok<'a>> = None;
        let mut is_guide = false;

        if let Some(tok) = self.token_is(TT::LParen)? {
            if let Some(Ty::Type { name, .. }) = &dtype {
                let segs = &name.segs;
                if segs.len() > 1 {
                    let cls = segs[segs.len() - 2].name_attr();
                    let ret = segs[segs.len() - 1].name_attr();
                    if let Some(cls) = cls.filter(|c| !c.is_empty()) {
                        let is_ctor = ret == Some(cls);
                        let is_dtor = ret.is_some_and(|r| {
                            r.len() == cls.len() + 1 && r.starts_with('~') && &r[1..] == cls
                        });
                        if is_ctor || is_dtor {
                            if let Some(Ty::Type { name, .. }) = dtype.take() {
                                pqname = Some(name);
                            }
                            self.return_token(tok);
                        }
                    }
                }
            }
            if let Some(d) = dtype.take() {
                let toks = self.balanced_group(tok)?;
                if self.peek_if(|t| t == TT::Arrow)? {
                    self.return_tokens(&toks);
                    if let Ty::Type { name, .. } = &*parsed_type {
                        pqname = Some(name.clone());
                    }
                    is_guide = true;
                    dtype = Some(d);
                } else {
                    self.return_tokens(strip_enclosing_parens(&toks[1..toks.len() - 1]));
                    dtype = Some(self.cv_ptr(d)?);
                }
            }
        }
        if dtype.is_some() {
            conv = self.token_if_val(is_msvc_convention)?;
            if let Some(tok) = self.token_if(is_pqname_start)? {
                let (n, op) = self.parse_pqname(Some(tok), true, false, false)?;
                pqname = Some(n);
                is_op = op;
            }
        }
        if let Some(tok) = self.token_is(TT::LParen)? {
            let Some(name) = pqname.take() else {
                return Err(self.err_next());
            };
            if !self.peek_if(is_parameter_start)? {
                self.return_token(tok);
                pqname = Some(name);
            } else {
                return self.parse_function(dtype, name, template, conv.map(|t| t.val), is_guide);
            }
        } else if self.ext
            && dtype.is_some()
            && pqname.as_ref().is_some_and(|n| {
                n.segs
                    .last()
                    .and_then(|s| s.name_attr())
                    .is_some_and(|s| s.contains("`vcall'"))
            })
        {
            let name = pqname.take().ok_or(PErr::Fatal)?;
            return self.finish_paramless(dtype, name, conv.map(|t| t.val));
        } else if conv.is_some() {
            return Err(PErr::Parse);
        }
        if is_op {
            return Err(self.err_next());
        }
        let Some(dtype) = dtype else {
            return Err(PErr::Parse);
        };
        if !allow_fields {
            return Err(self.err_next());
        }
        if multi {
            return Err(PErr::Parse);
        }
        self.parse_field(dtype, pqname)?;
        Ok(false)
    }

    /// _parse_field for a namespace-level variable
    fn parse_field(&mut self, mut dtype: Ty<'a>, pqname: Option<PQName<'a>>) -> R<()> {
        match &pqname {
            None => return Err(PErr::Parse),
            Some(n) => {
                if !n.segs.last().is_some_and(|s| s.is_name()) {
                    return Err(PErr::Parse);
                }
            }
        }
        if let Some(open) = self.token_is(TT::LBracket)? {
            dtype = self.parse_array_type(open, dtype)?;
        }
        let _ = dtype;
        if self.token_is(TT::Colon)?.is_some() {
            return Err(PErr::Parse);
        }
        self.consume_decl_attributes()?;
        if self.token_is(TT::Eq)?.is_some() {
            let mut v = Vec::new();
            self.consume_value_until(&mut v, |t| t == TT::Comma || t == TT::Semi)?;
        } else if let Some(open) = self.token_if(|t| t == TT::LBrace || t == TT::LParen)? {
            self.balanced_group(open)?;
        }
        Ok(())
    }

    /// _parse_operator_conversion
    fn parse_operator_conversion(&mut self, template: bool, parsed_type: Option<Ty<'a>>) -> R<()> {
        let op_tok = self.must_be(|t| t == TT::KwOperator)?;
        let (ctype, cmods) = self.parse_type(None, false)?;
        let Some(ctype) = ctype else {
            return Err(self.err_next());
        };
        cmods.validate(false, false)?;
        // `operator~` is not a conversion operator
        if matches!(&ctype, Ty::Type { name, .. } if matches!(name.segs.as_slice(), [Seg::Name { name: n, spec: None, .. }] if n == "~"))
        {
            return Err(PErr::Parse);
        }
        let mut rtype = self.cv_ptr(ctype)?;
        let lparen = self.must_be(|t| t == TT::LParen)?;
        let op_seg = Seg::Name {
            name: Cow::Borrowed("operator"),
            spec: None,
            ext: None,
        };
        let pqname = match parsed_type {
            Some(Ty::Type { name, c, v }) => {
                // The qualifiers of the leading name go to the conversion type.
                let mut cur = &mut rtype;
                loop {
                    match cur {
                        Ty::Type { c: bc, v: bv, .. } => {
                            *bc |= c;
                            *bv |= v;
                            break;
                        }
                        Ty::Ptr { to, .. }
                        | Ty::MPtr { to, .. }
                        | Ty::Ref { to, .. }
                        | Ty::MoveRef { to } => cur = to,
                        Ty::Array { of, .. } => cur = of,
                        Ty::Fn(f) => cur = &mut f.ret,
                    }
                }
                let text = name.text.and_then(|t| self.span_before(t, lparen.val));
                let mut segs = name.segs;
                segs.push(op_seg);
                PQName {
                    segs,
                    classkey: None,
                    has_typename: false,
                    text,
                }
            }
            _ => PQName {
                segs: vec![op_seg],
                classkey: None,
                has_typename: false,
                text: self.span_before(op_tok.val, lparen.val),
            },
        };
        if self.parse_function(Some(rtype), pqname, template, None, false)? {
            return Ok(());
        }
        self.must_be(|t| t == TT::Semi)?;
        Ok(())
    }

    /// _parse_declarations
    fn parse_declarations(
        &mut self,
        tok: Tok<'a>,
        mut template: bool,
        multi: bool,
        allow_fields: bool,
    ) -> R<()> {
        let (parsed, mods) = self.parse_type(Some(tok), true)?;
        if mods.friend {
            return Err(PErr::Parse);
        }
        if let Some(Ty::Type { name, .. }) = &parsed {
            if let Some(key) = &name.classkey {
                // _maybe_parse_class_enum_decl
                if self.token_is(TT::Semi)?.is_some() {
                    mods.validate(false, false)?;
                    if key == "enum" || (template && key.starts_with("enum")) {
                        return Err(self.err_next());
                    }
                    return Ok(());
                }
                if self.peek_if(|t| {
                    matches!(t, TT::Colon | TT::KwFinal | TT::KwExplicit | TT::LBrace)
                })? {
                    mods.validate(true, false)?;
                    return Err(PErr::Unsupported);
                }
            }
            if self.token_if_val(|v| v == "auto")?.is_some() {
                template = true;
            }
        }
        mods.validate(true, false)?;
        let Some(mut parsed) = parsed else {
            return self.parse_operator_conversion(template, None);
        };
        if let Some(q) = self.token_is(TT::DblColon)? {
            if let Some(o) = self.token_is(TT::KwOperator)? {
                self.return_token(o);
                return self.parse_operator_conversion(template, Some(parsed));
            }
            self.return_token(q);
        }
        loop {
            if self.parse_decl(&mut parsed, template, multi, allow_fields)? {
                break;
            }
            if self.token_is(TT::KwAttribute)?.is_some() {
                self.consume_gcc_attribute()?;
            }
            let tok = self.must_be(|t| t == TT::Comma || t == TT::Semi)?;
            if tok.ty == TT::Semi {
                break;
            }
        }
        Ok(())
    }
}

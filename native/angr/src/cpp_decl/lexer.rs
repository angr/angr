//! A tokenizer that reproduces the PLY lexer of cxxheaderparser.
//! The extended mode adds the tokens that only demanglers print.

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum TT {
    FloatConst,
    HexFloatConst,
    IntHex,
    IntBin,
    IntOct,
    IntDec,
    IntChar,
    CharConst,
    WChar,
    U8Char,
    U16Char,
    U32Char,
    Str,
    WStr,
    U8Str,
    U16Str,
    U32Str,
    /// Any user-defined literal.
    Ud,
    Name,
    Ellipsis,
    DblLBracket,
    DblRBracket,
    DblColon,
    DblAmp,
    DblPipe,
    Arrow,
    ShiftLeft,
    Divide,
    Lt,
    Gt,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Semi,
    Colon,
    Comma,
    Backslash,
    Pipe,
    Percent,
    Caret,
    Bang,
    Star,
    Minus,
    Plus,
    Amp,
    Eq,
    Quote,
    Dot,
    Question,
    Placeholder,
    /// Extended: the symbol of an operator function name
    OpSym,
    // Keywords that the parser tells apart.
    KwAttribute,
    KwExtension,
    KwAlignas,
    KwAuto,
    KwBool,
    KwChar,
    KwChar8,
    KwChar16,
    KwChar32,
    KwClass,
    KwConst,
    KwConstexpr,
    KwConsteval,
    KwDecltype,
    KwDeclspec,
    KwDouble,
    KwComplex,
    KwEnum,
    KwExplicit,
    KwExtern,
    KwFinal,
    KwFloat,
    KwForceinline,
    KwFriend,
    KwInline,
    KwInline2,
    KwInline3,
    KwInt,
    KwInt8,
    KwInt16,
    KwInt32,
    KwInt64,
    KwInt128,
    KwLong,
    KwMutable,
    KwNamespace,
    KwNoexcept,
    KwOperator,
    KwPrivate,
    KwProtected,
    KwPublic,
    KwRequires,
    KwRestrict,
    KwRestrict2,
    KwRestrict3,
    KwShort,
    KwSigned,
    KwSigned2,
    KwStatic,
    KwStaticAssert,
    KwStaticAssert2,
    KwStruct,
    KwTemplate,
    KwThis,
    KwThreadLocal,
    KwThread,
    KwThrow,
    KwTypedef,
    KwTypename,
    KwUnion,
    KwUnsigned,
    KwUsing,
    KwVirtual,
    KwVoid,
    KwVolatile,
    KwVolatile2,
    KwWchar,
    /// Any other keyword.
    KwOther,
}

fn keyword(s: &str) -> Option<TT> {
    use TT::*;
    Some(match s {
        "__attribute__" => KwAttribute,
        "__extension__" => KwExtension,
        "alignas" => KwAlignas,
        "auto" => KwAuto,
        "bool" => KwBool,
        "char" => KwChar,
        "char8_t" => KwChar8,
        "char16_t" => KwChar16,
        "char32_t" => KwChar32,
        "class" => KwClass,
        "const" => KwConst,
        "constexpr" => KwConstexpr,
        "consteval" => KwConsteval,
        "decltype" => KwDecltype,
        "__declspec" => KwDeclspec,
        "double" => KwDouble,
        "_Complex" => KwComplex,
        "enum" => KwEnum,
        "explicit" => KwExplicit,
        "extern" => KwExtern,
        "final" => KwFinal,
        "float" => KwFloat,
        "__forceinline" => KwForceinline,
        "friend" => KwFriend,
        "inline" => KwInline,
        "__inline" => KwInline2,
        "__inline__" => KwInline3,
        "int" => KwInt,
        "__int8" => KwInt8,
        "__int16" => KwInt16,
        "__int32" => KwInt32,
        "__int64" => KwInt64,
        "__int128" => KwInt128,
        "long" => KwLong,
        "mutable" => KwMutable,
        "namespace" => KwNamespace,
        "noexcept" => KwNoexcept,
        "operator" => KwOperator,
        "private" => KwPrivate,
        "protected" => KwProtected,
        "public" => KwPublic,
        "requires" => KwRequires,
        "__restrict__" => KwRestrict,
        "__restrict" => KwRestrict2,
        "restrict" => KwRestrict3,
        "short" => KwShort,
        "signed" => KwSigned,
        "__signed__" => KwSigned2,
        "static" => KwStatic,
        "static_assert" => KwStaticAssert,
        "_Static_assert" => KwStaticAssert2,
        "struct" => KwStruct,
        "template" => KwTemplate,
        "this" => KwThis,
        "thread_local" => KwThreadLocal,
        "__thread" => KwThread,
        "throw" => KwThrow,
        "typedef" => KwTypedef,
        "typename" => KwTypename,
        "union" => KwUnion,
        "unsigned" => KwUnsigned,
        "using" => KwUsing,
        "virtual" => KwVirtual,
        "void" => KwVoid,
        "volatile" => KwVolatile,
        "__volatile__" => KwVolatile2,
        "wchar_t" => KwWchar,
        "alignof" | "asm" | "break" | "case" | "catch" | "concept" | "const_cast" | "continue"
        | "default" | "delete" | "do" | "dynamic_cast" | "else" | "export" | "false" | "for"
        | "goto" | "if" | "new" | "nullptr" | "register" | "reinterpret_cast" | "return"
        | "sizeof" | "static_cast" | "switch" | "true" | "try" | "typeid" | "while" => KwOther,
        _ => return None,
    })
}

impl TT {
    pub fn is_keyword(self) -> bool {
        self as u8 >= TT::KwAttribute as u8
    }

    fn starts_udl(self) -> bool {
        (self as u8) <= TT::U32Str as u8
    }

    /// Whether `tokfmt` puts a space on the left and on the right of the token.
    pub fn spacing(self) -> (u8, u8) {
        match self {
            TT::Gt => (0, 2),
            TT::RParen => (0, 1),
            TT::LParen => (1, 0),
            TT::Comma => (0, 3),
            TT::Star => (1, 2),
            TT::Amp => (0, 2),
            TT::Name | TT::Ellipsis => (2, 2),
            TT::Ud => (0, 0),
            t if t.starts_udl() || t.is_keyword() => (2, 2),
            _ => (0, 0),
        }
    }
}

#[derive(Copy, Clone, Debug)]
pub struct Tok<'a> {
    pub ty: TT,
    pub val: &'a str,
}

pub const PHONY: Tok<'static> = Tok {
    ty: TT::Placeholder,
    val: "",
};

/// A lexer failure. `Unsupported` marks a C++ construct that this lexer does not support.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LexErr {
    Illegal,
    Unsupported,
}

#[inline]
fn is_hex(b: u8) -> bool {
    b.is_ascii_hexdigit()
}

#[inline]
fn is_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'~'
}

#[inline]
fn is_name_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

struct Lx<'a> {
    s: &'a [u8],
    /// Accept the constructs that only demanglers print.
    ext: bool,
}

impl<'a> Lx<'a> {
    #[inline]
    fn at(&self, i: usize) -> u8 {
        if i < self.s.len() { self.s[i] } else { 0 }
    }

    fn span(&self, mut i: usize, f: impl Fn(u8) -> bool) -> usize {
        let start = i;
        while i < self.s.len() && f(self.s[i]) {
            i += 1;
        }
        i - start
    }

    fn int_suffix(&self, i: usize) -> usize {
        let a = self.at(i);
        let b = self.at(i + 1);
        let c = self.at(i + 2);
        let u = |x: u8| x == b'u' || x == b'U';
        let l = |x: u8| x == b'l' || x == b'L';
        if u(a) && ((b == b'l' && c == b'l') || (b == b'L' && c == b'L')) {
            3
        } else if (a == b'l' && b == b'l') || (a == b'L' && b == b'L') {
            if u(c) { 3 } else { 2 }
        } else if u(a) && l(b) {
            2
        } else if l(a) {
            if u(b) { 2 } else { 1 }
        } else if u(a) {
            1
        } else {
            0
        }
    }

    fn exponent(&self, i: usize, e1: u8, e2: u8) -> usize {
        let a = self.at(i);
        if a != e1 && a != e2 {
            return 0;
        }
        let mut j = i + 1;
        if self.at(j) == b'+' || self.at(j) == b'-' {
            j += 1;
        }
        let d = self.span(j, |b| b.is_ascii_digit());
        if d == 0 { 0 } else { j + d - i }
    }

    fn float_suffix(&self, i: usize) -> usize {
        matches!(self.at(i), b'F' | b'f' | b'L' | b'l') as usize
    }

    /// The numeric rules in PLY order. Returns None for the bad-octal error.
    fn number(&self, i: usize) -> Option<Option<(TT, usize)>> {
        let d = self.span(i, |b| b.is_ascii_digit());
        // FLOAT_CONST
        let frac = if self.at(i + d) == b'.' {
            let f = self.span(i + d + 1, |b| b.is_ascii_digit());
            if f > 0 {
                Some(d + 1 + f)
            } else if d > 0 {
                Some(d + 1)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(n) = frac {
            let n = n + self.exponent(i + n, b'e', b'E');
            return Some(Some((TT::FloatConst, n + self.float_suffix(i + n))));
        }
        if d == 0 {
            return Some(None);
        }
        let e = self.exponent(i + d, b'e', b'E');
        if e > 0 {
            let n = d + e;
            return Some(Some((TT::FloatConst, n + self.float_suffix(i + n))));
        }
        let hexq = |b: u8| is_hex(b) || b == b'\'';
        if self.at(i) == b'0' && matches!(self.at(i + 1), b'x' | b'X') {
            // HEX_FLOAT_CONST
            let h1 = self.span(i + 2, hexq);
            let p = i + 2 + h1;
            let mut m = 0;
            if h1 > 0 && self.exponent(p, b'p', b'P') > 0 {
                m = p + self.exponent(p, b'p', b'P') - i;
            } else if self.at(p) == b'.' {
                let h2 = self.span(p + 1, hexq);
                let q = p + 1 + h2;
                if h2 > 0 && self.exponent(q, b'p', b'P') > 0 {
                    m = q + self.exponent(q, b'p', b'P') - i;
                } else if h1 > 0 && self.exponent(p + 1, b'p', b'P') > 0 {
                    m = p + 1 + self.exponent(p + 1, b'p', b'P') - i;
                }
            }
            if m > 0 {
                return Some(Some((TT::HexFloatConst, m + self.float_suffix(i + m))));
            }
            if h1 > 0 {
                return Some(Some((TT::IntHex, 2 + h1 + self.int_suffix(p))));
            }
        }
        if self.at(i) == b'0' && matches!(self.at(i + 1), b'b' | b'B') {
            let b1 = self.span(i + 2, |b| b == b'0' || b == b'1' || b == b'\'');
            if b1 > 0 {
                return Some(Some((TT::IntBin, 2 + b1 + self.int_suffix(i + 2 + b1))));
            }
        }
        if self.at(i) == b'0' {
            let o = self.span(i + 1, |b| (b'0'..=b'7').contains(&b));
            if matches!(self.at(i + 1 + o), b'8' | b'9') {
                return None;
            }
            let o = self.span(i + 1, |b| (b'0'..=b'7').contains(&b) || b == b'\'');
            return Some(Some((TT::IntOct, 1 + o + self.int_suffix(i + 1 + o))));
        }
        let n = 1 + self.span(i + 1, |b| b.is_ascii_digit() || b == b'\'');
        Some(Some((TT::IntDec, n + self.int_suffix(i + n))))
    }

    /// Length of one cconst_char at `i`, or 0.
    fn cchar(&self, i: usize) -> usize {
        if i >= self.s.len() {
            return 0;
        }
        let b = self.s[i];
        if b == b'\'' || b == b'\n' {
            return 0;
        }
        if b != b'\\' {
            let mut n = 1;
            while i + n < self.s.len() && (self.s[i + n] & 0xC0) == 0x80 {
                n += 1;
            }
            return n;
        }
        if i + 1 >= self.s.len() {
            return 0;
        }
        let n = self.s[i + 1];
        if n == b'x' {
            let h = self.span(i + 2, is_hex);
            return 2 + h;
        }
        if n.is_ascii_digit() {
            return 1 + self.span(i + 1, |b| b.is_ascii_digit());
        }
        if n.is_ascii_alphabetic() || b"._~!=&^-\\?'\"".contains(&n) {
            return 2;
        }
        0
    }

    /// Returns the token length of a character constant with `lo..=hi` chars at `i`.
    fn char_const(&self, i: usize, lo: usize, hi: usize) -> usize {
        if self.at(i) != b'\'' {
            return 0;
        }
        let mut p = i + 1;
        let mut n = 0;
        while n < hi {
            let c = self.cchar(p);
            if c == 0 {
                break;
            }
            p += c;
            n += 1;
        }
        if n >= lo && self.at(p) == b'\'' && p < self.s.len() {
            p + 1 - i
        } else {
            0
        }
    }

    /// UNMATCHED_QUOTE and BAD_CHAR_CONST, the two error rules for a quote at `i`.
    fn bad_quote(&self, i: usize) -> bool {
        let mut p = i + 1;
        loop {
            let c = self.cchar(p);
            if c == 0 {
                break;
            }
            p += c;
        }
        if p >= self.s.len() || self.s[p] == b'\n' {
            return true;
        }
        let closes = |from: usize| -> bool {
            let mut q = from;
            while q < self.s.len() && self.s[q] != b'\'' && self.s[q] != b'\n' {
                q += 1;
            }
            q < self.s.len() && self.s[q] == b'\''
        };
        let c1 = self.cchar(i + 1);
        if c1 > 0 {
            let q = i + 1 + c1;
            if q < self.s.len() && self.s[q] != b'\'' && self.s[q] != b'\n' && closes(q) {
                return true;
            }
        }
        if self.at(i + 1) == b'\'' && i + 1 < self.s.len() {
            return true;
        }
        if self.at(i + 1) == b'\\' && i + 2 < self.s.len() {
            let n = self.s[i + 2];
            let ok = n.is_ascii_alphanumeric() || b"._~^!=&-\\?'\"".contains(&n);
            if !ok {
                let mut q = i + 3;
                while q < self.s.len() && (self.s[q] & 0xC0) == 0x80 {
                    q += 1;
                }
                if closes(q) {
                    return true;
                }
            }
        }
        false
    }

    /// Returns the length of the string literal that starts at `i`. None for a lexer error.
    fn string(&self, i: usize) -> Option<usize> {
        let mut p = i + 1;
        while p < self.s.len() {
            let b = self.s[p];
            if b == b'"' {
                return Some(p + 1 - i);
            }
            if b == b'\n' {
                return None;
            }
            if b == b'\\' {
                let n = self.at(p + 1);
                if p + 1 < self.s.len()
                    && (n.is_ascii_alphanumeric() || b"._~!=&^-\\?'\"".contains(&n))
                {
                    p += 2;
                    continue;
                }
                return None;
            }
            p += 1;
        }
        None
    }

    /// Extended: the operator symbol after the `operator` keyword at `i`. Returns the number of spaces before the
    /// symbol and the length of the symbol. We make the symbol one token so that `operator<` or `operator()` does
    /// not break bracket matching.
    fn ext_operator(&self, i: usize) -> Option<(usize, usize)> {
        const SYMBOLS: [&str; 44] = [
            "new[]", "delete[]", "co_await", "delete", "new", "<=>", "<<=", ">>=", "->*", "()",
            "[]", "->", "++", "--", "<<", ">>", "==", "!=", "<=", ">=", "&&", "||", "+=", "-=",
            "*=", "/=", "%=", "^=", "&=", "|=", "+", "-", "*", "/", "%", "^", "&", "|", "~", "!",
            "=", "<", ">", ",",
        ];
        let s = self.s;
        if !s[i..].starts_with(b"operator")
            || (i > 0 && is_name_char(s[i - 1]))
            || is_name_char(self.at(i + 8))
        {
            return None;
        }
        let gap = self.span(i + 8, |c| c == b' ');
        let body = &s[i + 8 + gap..];
        let mut sym = SYMBOLS
            .iter()
            .copied()
            .find(|p| body.starts_with(p.as_bytes()))?;
        if sym == "<<" && !matches!(body.get(2), Some(b'(' | b'<' | b' ')) {
            // `operator<` with template arguments, such as `operator<<long>(...)`
            sym = "<";
        }
        if sym.as_bytes()[0].is_ascii_alphabetic() && is_name_char(self.at(i + 8 + gap + sym.len()))
        {
            return None;
        }
        Some((gap, sym.len()))
    }

    /// Extended: the length of a name at `i` that only a demangler prints. We make the name one token.
    /// These names are MSVC backtick names with their `{...}` suffixes, `<lambda_1>`, `(anonymous namespace)`,
    /// `'lambda'`, and names with an `[abi:tag]`.
    fn ext_name(&self, i: usize) -> Result<Option<usize>, LexErr> {
        let s = self.s;
        let b = s[i];
        if b == b'(' {
            return Ok(if s[i..].starts_with(b"(anonymous namespace)") {
                Some(21)
            } else {
                None
            });
        }
        if b == b'\'' {
            for p in [&b"'lambda"[..], b"'unnamed", b"'block-literal"] {
                if s[i..].starts_with(p) {
                    let d = self.span(i + p.len(), |c| c.is_ascii_digit());
                    if self.at(i + p.len() + d) == b'\'' {
                        return Ok(Some(p.len() + d + 1));
                    }
                }
            }
            return Ok(None);
        }
        // `<lambda_1>` and its destructor `~<lambda_1>`
        let lt = if b == b'~' && self.at(i + 1) == b'<' {
            i + 1
        } else {
            i
        };
        if s[lt] == b'<' {
            let prev = if i > 0 { s[i - 1] } else { b' ' };
            if is_name_char(prev) || prev == b'>' {
                return Ok(None);
            }
            if [&b"<lambda"[..], b"<unnamed", b"<auto>"]
                .iter()
                .any(|p| s[lt..].starts_with(p))
            {
                let n = self.span(lt + 1, |c| is_name_char(c) || c == b'-');
                if self.at(lt + 1 + n) == b'>' {
                    return Ok(Some(lt - i + n + 2));
                }
            }
            return Ok(None);
        }
        if !(is_name_start(b) || b == b'`') {
            return Ok(None);
        }
        let mut p = i;
        let mut special = false;
        while p < s.len() {
            let c = s[p];
            if is_name_char(c) || (p == i && c == b'~') {
                p += 1;
            } else if c == b'`' {
                // A quote after a space opens a plain quote: `dynamic initializer for 'x''.
                let mut depth = 1;
                let mut q = p + 1;
                while q < s.len() && depth > 0 {
                    match s[q] {
                        b'`' => depth += 1,
                        b'\'' if s[q - 1] == b' ' => depth += 1,
                        b'\'' => depth -= 1,
                        b'\n' => return Err(LexErr::Illegal),
                        _ => {}
                    }
                    q += 1;
                }
                if depth > 0 {
                    return Err(LexErr::Illegal);
                }
                p = q;
                special = true;
                if self.at(p) == b'{' {
                    let mut depth = 0;
                    let mut q = p;
                    while q < s.len() {
                        match s[q] {
                            b'{' => depth += 1,
                            b'}' => {
                                depth -= 1;
                                if depth == 0 {
                                    break;
                                }
                            }
                            b'\n' => break,
                            _ => {}
                        }
                        q += 1;
                    }
                    if q < s.len() && s[q] == b'}' {
                        p = q + 1;
                    }
                }
            } else if c == b'[' && s[p..].starts_with(b"[abi:") {
                match s[p..].iter().position(|&c| c == b']') {
                    Some(e) => p += e + 1,
                    None => break,
                }
                special = true;
            } else {
                break;
            }
        }
        Ok(if special { Some(p - i) } else { None })
    }

    fn raw_string(&self, i: usize) -> usize {
        // i points at R
        if self.at(i) != b'R' || self.at(i + 1) != b'"' {
            return 0;
        }
        let d0 = i + 2;
        let mut p = d0;
        while p < self.s.len() && p - d0 <= 16 {
            let b = self.s[p];
            if b == b'(' {
                break;
            }
            if b.is_ascii_whitespace() || b == 0x0b || b == b')' || b == b'\\' {
                return 0;
            }
            p += 1;
        }
        if p >= self.s.len() || self.s[p] != b'(' || p - d0 > 16 {
            return 0;
        }
        let delim = &self.s[d0..p];
        let mut q = p + 1;
        while q < self.s.len() {
            if self.s[q] == b')'
                && self.s[q + 1..].starts_with(delim)
                && self.at(q + 1 + delim.len()) == b'"'
                && q + 1 + delim.len() < self.s.len()
            {
                return q + 2 + delim.len() - i;
            }
            q += 1;
        }
        0
    }
}

/// Tokenize the whole input. Whitespace, newlines and comments are dropped.
pub fn lex(src: &str, ext: bool) -> Result<Vec<Tok<'_>>, LexErr> {
    let lx = Lx {
        s: src.as_bytes(),
        ext,
    };
    let s = lx.s;
    let mut out: Vec<Tok> = Vec::with_capacity(src.len() / 3 + 4);
    // The tokens of one raw line. None stands for a discarded token.
    let mut line_len = 0usize;
    let mut prev_backslash_direct = false;
    let mut i = 0;
    // Whether the previous raw token can start a user-defined literal, and whether it is adjacent.
    let mut udl_prev = false;
    'outer: while i < s.len() {
        let b = s[i];
        if b == b'\r' {
            i += 1;
            udl_prev = false;
            continue;
        }
        if lx.ext {
            if let Some(n) = lx.ext_name(i)? {
                out.push(Tok {
                    ty: TT::Name,
                    val: &src[i..i + n],
                });
                line_len += 1;
                i += n;
                udl_prev = false;
                prev_backslash_direct = false;
                continue;
            }
            if let Some((gap, n)) = lx.ext_operator(i) {
                out.push(Tok {
                    ty: TT::KwOperator,
                    val: &src[i..i + 8],
                });
                out.push(Tok {
                    ty: TT::OpSym,
                    val: &src[i + 8 + gap..i + 8 + gap + n],
                });
                line_len += 2;
                i += 8 + gap + n;
                udl_prev = false;
                prev_backslash_direct = false;
                continue;
            }
            // Qualifiers and tags that carry no type information.
            let skip = [&b"__unaligned"[..], b"__ptr64", b"__ptr32"]
                .iter()
                .find(|p| {
                    s[i..].starts_with(p)
                        && !is_name_char(lx.at(i + p.len()))
                        && (i == 0 || !is_name_char(s[i - 1]))
                })
                .map(|p| p.len())
                .or_else(|| {
                    if s[i..].starts_with(b"[abi:") {
                        s[i..].iter().position(|&c| c == b']').map(|e| e + 1)
                    } else {
                        None
                    }
                });
            if let Some(n) = skip {
                i += n;
                udl_prev = false;
                prev_backslash_direct = false;
                continue;
            }
        }
        let (ty, n): (Option<TT>, usize) = 'tok: {
            if b.is_ascii_digit() || b == b'.' {
                match lx.number(i) {
                    None => return Err(LexErr::Illegal),
                    Some(Some((t, n))) => break 'tok (Some(t), n),
                    Some(None) => {}
                }
            }
            if b == b'\'' {
                let n = lx.char_const(i, 2, 4);
                if n > 0 {
                    break 'tok (Some(TT::IntChar), n);
                }
                let n = lx.char_const(i, 1, 1);
                if n > 0 {
                    break 'tok (Some(TT::CharConst), n);
                }
                if lx.bad_quote(i) {
                    return Err(LexErr::Illegal);
                }
                break 'tok (Some(TT::Quote), 1);
            }
            if b == b'L' || b == b'u' || b == b'U' || b == b'R' {
                let (plen, cty, sty) = if b == b'L' {
                    (1, TT::WChar, TT::WStr)
                } else if b == b'u' && lx.at(i + 1) == b'8' {
                    (2, TT::U8Char, TT::U8Str)
                } else if b == b'u' {
                    (1, TT::U16Char, TT::U16Str)
                } else if b == b'U' {
                    (1, TT::U32Char, TT::U32Str)
                } else {
                    (0, TT::CharConst, TT::Str)
                };
                if plen > 0 {
                    let n = lx.char_const(i + plen, 1, 1);
                    if n > 0 {
                        break 'tok (Some(cty), plen + n);
                    }
                }
                let n = lx.raw_string(i + plen);
                if n > 0 {
                    break 'tok (Some(sty), plen + n);
                }
                if plen > 0
                    && lx.at(i + plen) == b'"'
                    && let Some(n) = lx.string(i + plen)
                {
                    break 'tok (Some(sty), plen + n);
                }
            }
            if b == b'"' {
                match lx.string(i) {
                    Some(n) => break 'tok (Some(TT::Str), n),
                    None => return Err(LexErr::Illegal),
                }
            }
            if is_name_start(b) {
                let n = 1 + lx.span(i + 1, is_name_char);
                let v = &src[i..i + n];
                break 'tok (Some(keyword(v).unwrap_or(TT::Name)), n);
            }
            if b == b'#' || (b == b'%' && lx.at(i + 1) == b':') {
                let p = i + if b == b'#' { 1 } else { 2 };
                let ws = lx.span(p, |b| b == b' ' || b == b'\t');
                if s[p + ws..].starts_with(b"pragma") || s[p + ws..].starts_with(b"include ") {
                    return Err(LexErr::Unsupported);
                }
                let eol = p + lx.span(p, |b| b != b'\n');
                let rest = &s[p..eol];
                if rest.starts_with(b"warning") {
                    break 'tok (None, eol - i);
                }
                // `# 12 "file"` and `#line 12 "file"` are dropped.
                let q = if rest[ws..].starts_with(b"line ") {
                    Some(ws + 5)
                } else if ws > 0 && rest[ws - 1] == b' ' {
                    Some(ws)
                } else {
                    None
                };
                if let Some(q) = q {
                    let d = rest[q..].iter().take_while(|b| b.is_ascii_digit()).count();
                    if d > 0
                        && rest[q + d..].starts_with(b" \"")
                        && rest[q + d + 2..].contains(&b'"')
                    {
                        break 'tok (None, eol - i);
                    }
                }
                return Err(LexErr::Illegal);
            }
            if b == b'<' && s[i..].starts_with(b"<:<:") {
                out.push(Tok {
                    ty: TT::DblLBracket,
                    val: "[[",
                });
                line_len += 1;
                i += 4;
                udl_prev = false;
                prev_backslash_direct = false;
                continue 'outer;
            }
            if b == b':' && s[i..].starts_with(b":>:>") {
                out.push(Tok {
                    ty: TT::DblRBracket,
                    val: "]]",
                });
                line_len += 1;
                i += 4;
                udl_prev = false;
                prev_backslash_direct = false;
                continue 'outer;
            }
            if b == b'<' && lx.at(i + 1) == b':' {
                let c2 = lx.at(i + 2);
                let c3 = lx.at(i + 3);
                let blocked = c2 == b':' && i + 3 < s.len() && c3 != b':' && c3 != b'>';
                if !blocked {
                    out.push(Tok {
                        ty: TT::LBracket,
                        val: "[",
                    });
                    line_len += 1;
                    i += 2;
                    udl_prev = false;
                    prev_backslash_direct = false;
                    continue 'outer;
                }
            }
            if (b == b':' && lx.at(i + 1) == b'>')
                || (b == b'<' && lx.at(i + 1) == b'%')
                || (b == b'%' && lx.at(i + 1) == b'>')
            {
                let (ty, val) = match b {
                    b':' => (TT::RBracket, "]"),
                    b'<' => (TT::LBrace, "{"),
                    _ => (TT::RBrace, "}"),
                };
                out.push(Tok { ty, val });
                line_len += 1;
                i += 2;
                udl_prev = false;
                prev_backslash_direct = false;
                continue 'outer;
            }
            if b == b'/' {
                if lx.at(i + 1) == b'/' {
                    let mut n = lx.span(i, |b| b != b'\n');
                    if i + n < s.len() {
                        n += 1;
                    }
                    break 'tok (None, n);
                }
                if lx.at(i + 1) == b'*'
                    && let Some(off) = src[i + 2..].find("*/")
                {
                    let mut n = 2 + off + 2;
                    if lx.at(i + n) == b'\n' && i + n < s.len() {
                        n += 1;
                    }
                    break 'tok (None, n);
                }
                break 'tok (Some(TT::Divide), 1);
            }
            if b == b'\n' {
                let n = lx.span(i, |b| b == b'\n');
                // A backslash directly before the newline joins the lines.
                if line_len + 1 > 2 && prev_backslash_direct {
                    out.pop();
                    line_len -= 1;
                } else {
                    line_len = 0;
                }
                i += n;
                udl_prev = false;
                prev_backslash_direct = false;
                continue 'outer;
            }
            if b == b' ' || b == b'\t' {
                break 'tok (None, lx.span(i, |b| b == b' ' || b == b'\t'));
            }
            let two = (b, lx.at(i + 1));
            match two {
                (b'.', b'.') if lx.at(i + 2) == b'.' => break 'tok (Some(TT::Ellipsis), 3),
                (b'[', b'[') => break 'tok (Some(TT::DblLBracket), 2),
                (b']', b']') => break 'tok (Some(TT::DblRBracket), 2),
                (b':', b':') => break 'tok (Some(TT::DblColon), 2),
                (b'&', b'&') => break 'tok (Some(TT::DblAmp), 2),
                (b'|', b'|') => break 'tok (Some(TT::DblPipe), 2),
                (b'-', b'>') => break 'tok (Some(TT::Arrow), 2),
                (b'<', b'<') => break 'tok (Some(TT::ShiftLeft), 2),
                _ => {}
            }
            let t = match b {
                b'<' => TT::Lt,
                b'>' => TT::Gt,
                b'(' => TT::LParen,
                b')' => TT::RParen,
                b'{' => TT::LBrace,
                b'}' => TT::RBrace,
                b'[' => TT::LBracket,
                b']' => TT::RBracket,
                b';' => TT::Semi,
                b':' => TT::Colon,
                b',' => TT::Comma,
                b'\\' => TT::Backslash,
                b'|' => TT::Pipe,
                b'%' => TT::Percent,
                b'^' => TT::Caret,
                b'!' => TT::Bang,
                b'*' => TT::Star,
                b'-' => TT::Minus,
                b'+' => TT::Plus,
                b'&' => TT::Amp,
                b'=' => TT::Eq,
                b'.' => TT::Dot,
                b'?' => TT::Question,
                _ => return Err(LexErr::Illegal),
            };
            (Some(t), 1)
        };
        line_len += 1;
        match ty {
            None => {
                udl_prev = false;
                prev_backslash_direct = false;
            }
            Some(ty) => {
                let val = &src[i..i + n];
                if udl_prev && ty == TT::Name && val.as_bytes()[0] == b'_' {
                    // we merge the suffix into the literal before it
                    let prev = out.last_mut().unwrap();
                    let start = i - prev.val.len();
                    prev.val = &src[start..i + n];
                    prev.ty = TT::Ud;
                    line_len -= 1;
                    udl_prev = false;
                } else {
                    out.push(Tok { ty, val });
                    udl_prev = ty.starts_udl();
                }
                prev_backslash_direct = ty == TT::Backslash;
            }
        }
        i += n;
    }
    Ok(out)
}

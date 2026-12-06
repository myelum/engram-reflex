//! Per-item declaration state machines (`StaticDecl`, `FnDecl`) and omitted-opener
//! speculative `extern` block runner for `rust_foreign_block`.

use crate::rust_diff_lexer::RustDiffLexer;
use crate::rust_diff_tokens::is_rust_whitespace;

#[derive(Clone, Copy, Default)]
pub(crate) struct DelimDepth {
    pub(crate) paren: usize,
    pub(crate) bracket: usize,
    pub(crate) angle: usize,
    pub(crate) brace: usize,
}

impl DelimDepth {
    pub(crate) fn is_zero(self) -> bool {
        self.paren == 0 && self.bracket == 0 && self.angle == 0 && self.brace == 0
    }

    pub(crate) fn update(&mut self, byte: u8) {
        match byte {
            b'(' => self.paren = self.paren.saturating_add(1),
            b')' => self.paren = self.paren.saturating_sub(1),
            b'[' => self.bracket = self.bracket.saturating_add(1),
            b']' => self.bracket = self.bracket.saturating_sub(1),
            b'<' => self.angle = self.angle.saturating_add(1),
            b'>' => self.angle = self.angle.saturating_sub(1),
            b'{' => self.brace = self.brace.saturating_add(1),
            b'}' => self.brace = self.brace.saturating_sub(1),
            _ => {}
        }
    }
}

pub(crate) enum ItemStep {
    Continue,
    Invalid,
    Complete { added: bool, unambiguous: bool },
    CompleteMacro { added: bool },
}

#[derive(Clone, Copy)]
pub(crate) struct StaticDecl {
    pub(crate) added: bool,
    saw_name: bool,
    saw_colon: bool,
    pub(crate) depth: DelimDepth,
}

impl StaticDecl {
    pub(crate) fn new(added: bool) -> Self {
        Self {
            added,
            saw_name: false,
            saw_colon: false,
            depth: DelimDepth::default(),
        }
    }

    pub(crate) fn on_ident(&mut self, ident: &str, is_kw: bool, added: bool) -> ItemStep {
        if is_kw && ident == "Self" {
            return ItemStep::Invalid;
        }
        self.added |= added;
        if !self.saw_colon && !(is_kw && ident == "mut") {
            self.saw_name = true;
        }
        ItemStep::Continue
    }

    pub(crate) fn on_punct(&mut self, byte: u8, added: bool) -> ItemStep {
        self.added |= added;
        if !self.depth.is_zero() {
            self.depth.update(byte);
            return ItemStep::Continue;
        }
        match byte {
            b':' => self.saw_colon = true,
            b'=' | b'{' | b'}' => return ItemStep::Invalid,
            b';' => {
                if self.saw_name && self.saw_colon {
                    return ItemStep::Complete {
                        added: self.added,
                        unambiguous: true,
                    };
                }
                return ItemStep::Invalid;
            }
            _ => self.depth.update(byte),
        }
        ItemStep::Continue
    }
}

#[derive(Clone, Copy)]
pub(crate) struct FnDecl {
    has_pub: bool,
    has_safe: bool,
    has_variadic: bool,
    pub(crate) added: bool,
    saw_name: bool,
    can_start_generics: bool,
    in_fn_generics: bool,
    in_first_params: bool,
    before_first_param_sep: bool,
    saw_params: bool,
    pub(crate) depth: DelimDepth,
}

impl FnDecl {
    pub(crate) fn new(has_pub: bool, has_safe: bool, added: bool) -> Self {
        Self {
            has_pub,
            has_safe,
            has_variadic: false,
            added,
            saw_name: false,
            can_start_generics: false,
            in_fn_generics: false,
            in_first_params: false,
            before_first_param_sep: false,
            saw_params: false,
            depth: DelimDepth::default(),
        }
    }

    pub(crate) fn mid_params(paren_depth: usize) -> Self {
        Self {
            saw_name: true,
            in_first_params: true,
            before_first_param_sep: paren_depth == 1,
            depth: DelimDepth {
                paren: paren_depth,
                ..DelimDepth::default()
            },
            ..Self::new(false, false, false)
        }
    }

    pub(crate) fn mid_return() -> Self {
        Self {
            saw_name: true,
            saw_params: true,
            ..Self::new(false, false, false)
        }
    }

    pub(crate) fn on_ellipsis(&mut self, added: bool) -> bool {
        if self.in_first_params && self.depth.paren == 1 {
            self.has_variadic = true;
            self.added |= added;
            return true;
        }
        false
    }

    pub(crate) fn on_ident(
        &mut self,
        ident: &str,
        after_apostrophe: bool,
        is_kw: bool,
        added: bool,
    ) -> ItemStep {
        let bad_self = self.in_first_params
            && self.depth.paren == 1
            && self.before_first_param_sep
            && is_kw
            && ident == "self";
        if (is_kw && ident == "Self")
            || (self.in_fn_generics && !after_apostrophe)
            || bad_self
            || (!self.saw_name && after_apostrophe)
        {
            return ItemStep::Invalid;
        }
        self.added |= added;
        if !self.saw_name {
            self.saw_name = true;
            self.can_start_generics = true;
        }
        ItemStep::Continue
    }

    pub(crate) fn on_punct(&mut self, byte: u8, added: bool) -> ItemStep {
        self.added |= added;
        if !self.saw_name {
            return ItemStep::Invalid;
        }
        if !self.depth.is_zero() {
            if self.in_first_params && self.depth.paren == 1 && matches!(byte, b':' | b',') {
                self.before_first_param_sep = false;
            }
            self.depth.update(byte);
            if self.in_fn_generics && self.depth.angle == 0 {
                self.in_fn_generics = false;
            }
            if self.in_first_params && self.depth.paren == 0 {
                self.in_first_params = false;
                self.saw_params = true;
            }
            return ItemStep::Continue;
        }
        match byte {
            b'<' if self.can_start_generics && !self.saw_params => {
                self.depth.angle = 1;
                self.in_fn_generics = true;
                self.can_start_generics = false;
            }
            b'(' if !self.saw_params => {
                self.depth.paren = 1;
                self.in_first_params = true;
                self.before_first_param_sep = true;
                self.can_start_generics = false;
            }
            b'{' | b'}' | b'=' => return ItemStep::Invalid,
            b';' => {
                if self.saw_params {
                    let unambiguous = self.has_pub || self.has_safe || self.has_variadic;
                    return ItemStep::Complete {
                        added: self.added,
                        unambiguous,
                    };
                }
                return ItemStep::Invalid;
            }
            _ => self.depth.update(byte),
        }
        ItemStep::Continue
    }
}

/// Fast pre-check for hunks that could contain a foreign-block item (`static`, `fn`, `type`, or `)` + `;`).
pub(crate) fn hunk_may_contain_foreign_decl(hunk_post_lines: &[(bool, &str)]) -> bool {
    hunk_post_lines.iter().any(|&(_, l)| l.contains(';'))
        && hunk_post_lines.iter().any(|&(_, l)| {
            l.contains("static") || l.contains("fn") || l.contains("type") || l.contains(')')
        })
}

/// Fast pre-check for hunks that could contain an unambiguous foreign-only declaration.
pub(crate) fn hunk_may_contain_unambiguous_foreign(hunk_post_lines: &[(bool, &str)]) -> bool {
    hunk_post_lines.iter().any(|&(_, l)| l.contains(';'))
        && hunk_post_lines
            .iter()
            .any(|&(_, l)| l.contains("static") || l.contains("fn"))
}

/// Evaluate a mid-file Rust hunk under speculative omitted-opener `extern { ... }` states
/// (item boundary, mid-signature parameter tail, or pre-hunk block comment close).
pub(crate) fn scan_speculative_extern_block(hunk_post_lines: &[(bool, &str)]) -> bool {
    let (mut paren_bal, mut paren_deficit): (isize, usize) = (0, 0);
    let (mut block_bal, mut block_deficit): (isize, usize) = (0, 0);
    for &(_, line) in hunk_post_lines {
        let b = line.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'(' {
                paren_bal = paren_bal.saturating_add(1);
            } else if b[i] == b')' {
                paren_bal = paren_bal.saturating_sub(1);
                if paren_bal < 0 {
                    paren_deficit = paren_deficit.max(paren_bal.unsigned_abs());
                }
            } else if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
                block_bal = block_bal.saturating_add(1);
                i += 2;
                continue;
            } else if i + 1 < b.len() && b[i] == b'*' && b[i + 1] == b'/' {
                block_bal = block_bal.saturating_sub(1);
                if block_bal < 0 {
                    block_deficit = block_deficit.max(block_bal.unsigned_abs());
                }
                i += 2;
                continue;
            }
            i += 1;
        }
    }
    let run = |comment_depth: usize, mid_fn_parens: usize, mid_return: bool| {
        let mut lexer =
            RustDiffLexer::with_speculative_extern(comment_depth, mid_fn_parens, mid_return);
        for &(is_added, line) in hunk_post_lines {
            lexer.lex_line_with_flag(line, is_added);
        }
        lexer.speculative_extern_found()
    };
    if run(0, 0, false) {
        return true;
    }
    if paren_deficit > 0 && paren_deficit <= 8 && run(0, paren_deficit, false) {
        return true;
    }
    if starts_with_fn_return_tail(hunk_post_lines) && run(0, 0, true) {
        return true;
    }
    (1..=block_deficit.min(8)).any(|d| run(d, 0, false))
}

fn starts_with_fn_return_tail(hunk_post_lines: &[(bool, &str)]) -> bool {
    for &(_, line) in hunk_post_lines {
        let trimmed = line.trim_start_matches(is_rust_whitespace);
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        if trimmed.starts_with("->") {
            return true;
        }
        if let Some(rest) = trimmed.strip_prefix("where") {
            return rest.is_empty()
                || !rest
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
        }
        return false;
    }
    false
}

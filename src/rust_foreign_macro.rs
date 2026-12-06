//! Macro-invocation, attribute, and `pub(...)` visibility state machines for
//! speculative `extern { ... }` block scanning.

use crate::rust_foreign_items::ItemStep;

#[derive(Clone, Copy)]
pub(crate) struct AttrState {
    bracket_depth: usize,
    is_inner: bool,
    pub(crate) attr_added: bool,
    pub(crate) has_outer_attr: bool,
}

impl AttrState {
    pub(crate) fn open(
        is_inner: bool,
        added: bool,
        attr_added: bool,
        has_outer_attr: bool,
    ) -> Self {
        Self {
            bracket_depth: 1,
            is_inner,
            attr_added: attr_added || (!is_inner && added),
            has_outer_attr: has_outer_attr || !is_inner,
        }
    }

    pub(crate) fn note_token(&mut self, added: bool) {
        self.attr_added |= !self.is_inner && added;
    }

    pub(crate) fn open_nested(&mut self, added: bool) {
        self.bracket_depth = self.bracket_depth.saturating_add(1);
        self.note_token(added);
    }

    /// Update bracket depth; returns `true` when the attribute closes (`depth == 0`).
    pub(crate) fn on_punct(&mut self, byte: u8, added: bool) -> bool {
        self.note_token(added);
        if byte == b'[' {
            self.bracket_depth = self.bracket_depth.saturating_add(1);
        } else if byte == b']' {
            self.bracket_depth = self.bracket_depth.saturating_sub(1);
        }
        self.bracket_depth == 0
    }
}

#[derive(Clone, Copy)]
pub(crate) struct PubState {
    pub(crate) vis_parens: usize,
    saw_vis: bool,
    pub(crate) added: bool,
}

impl PubState {
    pub(crate) fn new(added: bool) -> Self {
        Self {
            vis_parens: 0,
            saw_vis: false,
            added,
        }
    }

    /// Update optional `(...)` visibility path; returns `false` on invalid punct outside parens.
    pub(crate) fn on_punct(&mut self, byte: u8, added: bool) -> bool {
        self.added |= added;
        if byte == b'(' && (self.vis_parens > 0 || !self.saw_vis) {
            self.vis_parens = self.vis_parens.saturating_add(1);
            self.saw_vis = true;
            true
        } else if byte == b')' && self.vis_parens > 0 {
            self.vis_parens -= 1;
            true
        } else {
            self.vis_parens > 0
        }
    }
}

#[derive(Clone, Copy)]
enum MacroPhase {
    Path {
        expect_ident: bool,
        pending_colon: bool,
        saw_bang: bool,
    },
    Body {
        open: u8,
        close: u8,
        depth: usize,
        awaiting_semi: bool,
    },
}

#[derive(Clone, Copy)]
pub(crate) struct MacroDecl {
    pub(crate) added: bool,
    phase: MacroPhase,
}

impl MacroDecl {
    pub(crate) fn from_ident(ident: &str, is_kw: bool, added: bool) -> Option<Self> {
        if is_kw
            && matches!(
                ident,
                "let"
                    | "if"
                    | "else"
                    | "match"
                    | "for"
                    | "while"
                    | "loop"
                    | "return"
                    | "break"
                    | "continue"
                    | "struct"
                    | "enum"
                    | "union"
                    | "trait"
                    | "impl"
                    | "mod"
                    | "use"
                    | "const"
                    | "extern"
                    | "async"
                    | "move"
                    | "where"
                    | "in"
                    | "as"
                    | "ref"
                    | "mut"
                    | "dyn"
                    | "Self"
                    | "true"
                    | "false"
            )
        {
            return None;
        }
        Some(Self {
            added,
            phase: MacroPhase::Path {
                expect_ident: false,
                pending_colon: false,
                saw_bang: false,
            },
        })
    }

    pub(crate) fn from_leading_colon(added: bool) -> Self {
        Self {
            added,
            phase: MacroPhase::Path {
                expect_ident: true,
                pending_colon: true,
                saw_bang: false,
            },
        }
    }

    pub(crate) fn on_ident(&mut self, after_apostrophe: bool, added: bool) -> ItemStep {
        self.added |= added;
        match &mut self.phase {
            MacroPhase::Path {
                expect_ident,
                pending_colon,
                saw_bang,
            } => {
                if !*saw_bang && !*pending_colon && *expect_ident && !after_apostrophe {
                    *expect_ident = false;
                    ItemStep::Continue
                } else {
                    ItemStep::Invalid
                }
            }
            MacroPhase::Body {
                awaiting_semi: false,
                ..
            } => ItemStep::Continue,
            MacroPhase::Body {
                awaiting_semi: true,
                ..
            } => ItemStep::Invalid,
        }
    }

    pub(crate) fn on_non_delim(&mut self, added: bool) -> ItemStep {
        self.added |= added;
        if matches!(
            self.phase,
            MacroPhase::Body {
                awaiting_semi: false,
                ..
            }
        ) {
            ItemStep::Continue
        } else {
            ItemStep::Invalid
        }
    }

    pub(crate) fn on_attr_open(&mut self, added: bool) -> ItemStep {
        self.added |= added;
        if let MacroPhase::Body {
            open,
            depth,
            awaiting_semi: false,
            ..
        } = &mut self.phase
        {
            if *open == b'[' {
                *depth = depth.saturating_add(1);
            }
            ItemStep::Continue
        } else {
            ItemStep::Invalid
        }
    }

    pub(crate) fn on_punct(&mut self, byte: u8, added: bool) -> ItemStep {
        self.added |= added;
        match &mut self.phase {
            MacroPhase::Path {
                expect_ident,
                pending_colon,
                saw_bang,
            } => {
                if *saw_bang {
                    let close = match byte {
                        b'(' => b')',
                        b'[' => b']',
                        b'{' => b'}',
                        _ => return ItemStep::Invalid,
                    };
                    self.phase = MacroPhase::Body {
                        open: byte,
                        close,
                        depth: 1,
                        awaiting_semi: false,
                    };
                    ItemStep::Continue
                } else if *pending_colon {
                    if byte == b':' {
                        *pending_colon = false;
                        *expect_ident = true;
                        ItemStep::Continue
                    } else {
                        ItemStep::Invalid
                    }
                } else if *expect_ident {
                    ItemStep::Invalid
                } else if byte == b':' {
                    *pending_colon = true;
                    ItemStep::Continue
                } else if byte == b'!' {
                    *saw_bang = true;
                    ItemStep::Continue
                } else {
                    ItemStep::Invalid
                }
            }
            MacroPhase::Body {
                open,
                close,
                depth,
                awaiting_semi,
            } => {
                if *awaiting_semi {
                    return if byte == b';' {
                        ItemStep::CompleteMacro { added: self.added }
                    } else {
                        ItemStep::Invalid
                    };
                }
                if byte == *open {
                    *depth = depth.saturating_add(1);
                } else if byte == *close {
                    *depth = depth.saturating_sub(1);
                    if *depth == 0 {
                        if *open == b'{' {
                            return ItemStep::CompleteMacro { added: self.added };
                        }
                        *awaiting_semi = true;
                    }
                }
                ItemStep::Continue
            }
        }
    }
}

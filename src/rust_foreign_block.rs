//! Foreign-block (`extern "..." { ... }`) declaration validator and unambiguous
//! foreign-item detector for offline `pr.v1` Rust diff scanning.
//!
//! Operates in two modes driven by `RustDiffLexer`'s code token stream (comments,
//! strings, and char/byte literals already stripped):
//! - `Unambiguous`: detects added Rust declarations syntactically legal ONLY inside
//!   an `extern` block (bodiless `static`, bodiless `pub fn`, `safe fn`, `safe static`,
//!   and C-variadic bodiless `fn(..., ...);`), resetting cleanly on non-foreign tokens.
//! - `SpeculativeExtern`: validates an omitted-opener mid-file hunk up to its
//!   enclosing `}` against Rust's `ExternBlock` item grammar (foreign `static`, `fn`,
//!   `type`, attributes, and macro invocations such as `make_foreign!();`).
//!
//! ## Fail-closed ambiguity policy on partial diffs
//! Matching `src/cargo_ffi_scan.rs`, `pr.v1` `uses_unsafe_ffi` is a safety-critical
//! fail-closed gate and the offline scanner receives only diff text without full-file
//! context. A mid-file hunk such as `fn existing();\n+ fn added();\n}` (even under a
//! `trait` hunk header, since a default trait method may legally nest `extern "C" { ... }`)
//! is lexically compatible with an omitted-opener foreign block and intentionally fails
//! closed (`true`). Unambiguous non-foreign hunks (`trait` opener inside the hunk,
//! `self`/`Self`, type/const generic `<T>`, function bodies, `async`/`const`, initialized
//! statics, struct/enum fields, or normal statements) still return `false`.

use crate::rust_foreign_items::{FnDecl, ItemStep, StaticDecl};
use crate::rust_foreign_macro::{AttrState, MacroDecl, PubState};

#[derive(Clone, Copy, PartialEq, Eq)]
enum TrackerMode {
    Unambiguous,
    SpeculativeExtern,
}

#[derive(Clone, Copy)]
enum ItemState {
    ExpectItem {
        attr_added: bool,
        has_outer_attr: bool,
    },
    InAttr(AttrState),
    AfterPub(PubState),
    ExpectFnOrStatic {
        has_pub: bool,
        has_safe: bool,
        added: bool,
    },
    InStatic(StaticDecl),
    InFn(FnDecl),
    InMacro(MacroDecl),
    InType {
        added: bool,
        saw_name: bool,
    },
}

const EXPECT_FRESH: ItemState = ItemState::ExpectItem {
    attr_added: false,
    has_outer_attr: false,
};

pub(crate) struct ForeignBlockTracker {
    mode: TrackerMode,
    extern_open: bool,
    invalid: bool,
    completed_items: usize,
    found_added: bool,
    state: ItemState,
}

impl ForeignBlockTracker {
    pub(crate) fn new_unambiguous() -> Self {
        Self::with_mode(TrackerMode::Unambiguous, EXPECT_FRESH)
    }

    pub(crate) fn new_speculative_extern(mid_fn_parens: usize, mid_return: bool) -> Self {
        let state = if mid_fn_parens > 0 {
            ItemState::InFn(FnDecl::mid_params(mid_fn_parens))
        } else if mid_return {
            ItemState::InFn(FnDecl::mid_return())
        } else {
            EXPECT_FRESH
        };
        Self::with_mode(TrackerMode::SpeculativeExtern, state)
    }

    fn with_mode(mode: TrackerMode, state: ItemState) -> Self {
        Self {
            mode,
            extern_open: true,
            invalid: false,
            completed_items: 0,
            found_added: false,
            state,
        }
    }

    pub(crate) fn speculative_extern_found(&self) -> bool {
        self.mode == TrackerMode::SpeculativeExtern
            && !self.invalid
            && self.completed_items > 0
            && (self.found_added || self.in_progress_item_added())
    }

    fn in_progress_item_added(&self) -> bool {
        match self.state {
            ItemState::ExpectItem { .. } | ItemState::InAttr(_) => false,
            ItemState::AfterPub(p) => p.added,
            ItemState::ExpectFnOrStatic { added, .. } | ItemState::InType { added, .. } => added,
            ItemState::InStatic(s) => s.added,
            ItemState::InFn(f) => f.added,
            ItemState::InMacro(m) => m.added,
        }
    }

    fn is_active(&self) -> bool {
        self.extern_open && !self.invalid
    }

    fn fail_or_reset(&mut self) {
        if self.mode == TrackerMode::SpeculativeExtern {
            self.invalid = true;
        } else {
            self.state = EXPECT_FRESH;
        }
    }

    fn apply_step(&mut self, next_state: ItemState, step: ItemStep) -> bool {
        match step {
            ItemStep::Continue => {
                self.state = next_state;
                false
            }
            ItemStep::Invalid => {
                self.fail_or_reset();
                false
            }
            ItemStep::Complete { added, unambiguous } => self.complete_item(added, unambiguous),
            ItemStep::CompleteMacro { added } => {
                self.found_added |= added;
                self.state = EXPECT_FRESH;
                false
            }
        }
    }

    fn complete_item(&mut self, item_added: bool, unambiguous: bool) -> bool {
        self.completed_items = self.completed_items.saturating_add(1);
        self.found_added |= item_added;
        self.state = EXPECT_FRESH;
        self.mode == TrackerMode::Unambiguous && unambiguous && item_added
    }

    pub(crate) fn on_attr_open(&mut self, is_inner: bool, added: bool) {
        if !self.is_active() {
            return;
        }
        match self.state {
            ItemState::ExpectItem {
                attr_added,
                has_outer_attr,
            } => {
                self.state =
                    ItemState::InAttr(AttrState::open(is_inner, added, attr_added, has_outer_attr));
            }
            ItemState::InAttr(mut a) => {
                a.open_nested(added);
                self.state = ItemState::InAttr(a);
            }
            ItemState::InMacro(mut m) => {
                let step = m.on_attr_open(added);
                let _ = self.apply_step(ItemState::InMacro(m), step);
            }
            _ => self.fail_or_reset(),
        }
    }

    pub(crate) fn on_literal(&mut self, added: bool) {
        if !self.is_active() {
            return;
        }
        match self.state {
            ItemState::InAttr(mut a) => {
                a.note_token(added);
                self.state = ItemState::InAttr(a);
            }
            ItemState::InStatic(mut s) if !s.depth.is_zero() => {
                s.added |= added;
                self.state = ItemState::InStatic(s);
            }
            ItemState::InFn(mut f) if !f.depth.is_zero() => {
                f.added |= added;
                self.state = ItemState::InFn(f);
            }
            ItemState::InMacro(mut m) => {
                let step = m.on_non_delim(added);
                let _ = self.apply_step(ItemState::InMacro(m), step);
            }
            _ => self.fail_or_reset(),
        }
    }

    pub(crate) fn on_ellipsis(&mut self, added: bool) -> bool {
        if !self.is_active() {
            return false;
        }
        match self.state {
            ItemState::InFn(mut f) => {
                if f.on_ellipsis(added) {
                    self.state = ItemState::InFn(f);
                } else {
                    self.fail_or_reset();
                }
            }
            ItemState::InAttr(mut a) => {
                a.note_token(added);
                self.state = ItemState::InAttr(a);
            }
            ItemState::InMacro(mut m) => {
                let step = m.on_non_delim(added);
                let _ = self.apply_step(ItemState::InMacro(m), step);
            }
            _ => self.fail_or_reset(),
        }
        false
    }

    pub(crate) fn on_arrow(&mut self, added: bool) -> bool {
        if !self.is_active() {
            return false;
        }
        match self.state {
            ItemState::InAttr(mut a) => {
                a.note_token(added);
                self.state = ItemState::InAttr(a);
            }
            ItemState::InStatic(mut s) => {
                s.added |= added;
                self.state = ItemState::InStatic(s);
            }
            ItemState::InFn(mut f) => {
                f.added |= added;
                self.state = ItemState::InFn(f);
            }
            ItemState::InMacro(mut m) => {
                let step = m.on_non_delim(added);
                let _ = self.apply_step(ItemState::InMacro(m), step);
            }
            _ => self.fail_or_reset(),
        }
        false
    }

    fn start_item_from_kw(&mut self, ident: &str, has_pub: bool, added: bool) -> bool {
        self.state = match ident {
            "pub" if !has_pub => ItemState::AfterPub(PubState::new(added)),
            "safe" | "unsafe" => ItemState::ExpectFnOrStatic {
                has_pub,
                has_safe: ident == "safe",
                added,
            },
            "static" => ItemState::InStatic(StaticDecl::new(added)),
            "fn" => ItemState::InFn(FnDecl::new(has_pub, false, added)),
            "type" => ItemState::InType {
                added,
                saw_name: false,
            },
            _ => return false,
        };
        true
    }

    pub(crate) fn on_ident(
        &mut self,
        ident: &str,
        after_apostrophe: bool,
        is_raw_ident: bool,
        added: bool,
    ) -> bool {
        if !self.is_active() {
            return false;
        }
        let is_kw = !after_apostrophe && !is_raw_ident;
        match self.state {
            ItemState::ExpectItem { attr_added, .. } => {
                let item_added = attr_added || added;
                if is_kw && self.start_item_from_kw(ident, false, item_added) {
                    return false;
                }
                if self.mode == TrackerMode::SpeculativeExtern
                    && !after_apostrophe
                    && let Some(m) = MacroDecl::from_ident(ident, is_kw, item_added)
                {
                    self.state = ItemState::InMacro(m);
                } else {
                    self.fail_or_reset();
                }
            }
            ItemState::InAttr(mut a) => {
                a.note_token(added);
                self.state = ItemState::InAttr(a);
            }
            ItemState::AfterPub(mut p) => {
                p.added |= added;
                if p.vis_parens > 0 {
                    self.state = ItemState::AfterPub(p);
                } else if !(is_kw && self.start_item_from_kw(ident, true, p.added)) {
                    self.fail_or_reset();
                }
            }
            ItemState::ExpectFnOrStatic {
                has_pub,
                has_safe,
                added: prev_added,
            } => {
                let cur_added = prev_added || added;
                if is_kw && ident == "fn" {
                    self.state = ItemState::InFn(FnDecl::new(has_pub, has_safe, cur_added));
                } else if is_kw && ident == "static" {
                    self.state = ItemState::InStatic(StaticDecl::new(cur_added));
                } else {
                    self.fail_or_reset();
                }
            }
            ItemState::InStatic(mut s) => {
                let step = s.on_ident(ident, is_kw, added);
                return self.apply_step(ItemState::InStatic(s), step);
            }
            ItemState::InFn(mut f) => {
                let step = f.on_ident(ident, after_apostrophe, is_kw, added);
                return self.apply_step(ItemState::InFn(f), step);
            }
            ItemState::InMacro(mut m) => {
                let step = m.on_ident(after_apostrophe, added);
                return self.apply_step(ItemState::InMacro(m), step);
            }
            ItemState::InType {
                added: prev_added,
                saw_name,
            } => {
                if saw_name || after_apostrophe || (is_kw && ident == "Self") {
                    self.fail_or_reset();
                } else {
                    self.state = ItemState::InType {
                        added: prev_added || added,
                        saw_name: true,
                    };
                }
            }
        }
        false
    }

    pub(crate) fn on_punct(&mut self, byte: u8, added: bool) -> bool {
        if !self.is_active() {
            return false;
        }
        match self.state {
            ItemState::ExpectItem {
                attr_added,
                has_outer_attr,
            } => {
                if byte == b'}' && self.mode == TrackerMode::SpeculativeExtern {
                    if has_outer_attr {
                        self.invalid = true;
                    } else {
                        self.extern_open = false;
                    }
                } else if byte == b':' && self.mode == TrackerMode::SpeculativeExtern {
                    self.state =
                        ItemState::InMacro(MacroDecl::from_leading_colon(attr_added || added));
                } else if byte != b';' || has_outer_attr {
                    self.fail_or_reset();
                }
                false
            }
            ItemState::InAttr(mut a) => {
                self.state = if a.on_punct(byte, added) {
                    ItemState::ExpectItem {
                        attr_added: a.attr_added,
                        has_outer_attr: a.has_outer_attr,
                    }
                } else {
                    ItemState::InAttr(a)
                };
                false
            }
            ItemState::AfterPub(mut p) => {
                if p.on_punct(byte, added) {
                    self.state = ItemState::AfterPub(p);
                } else {
                    self.fail_or_reset();
                }
                false
            }
            ItemState::ExpectFnOrStatic { .. } => {
                self.fail_or_reset();
                false
            }
            ItemState::InStatic(mut s) => {
                let step = s.on_punct(byte, added);
                self.apply_step(ItemState::InStatic(s), step)
            }
            ItemState::InFn(mut f) => {
                let step = f.on_punct(byte, added);
                self.apply_step(ItemState::InFn(f), step)
            }
            ItemState::InMacro(mut m) => {
                let step = m.on_punct(byte, added);
                self.apply_step(ItemState::InMacro(m), step)
            }
            ItemState::InType {
                added: prev_added,
                saw_name,
            } => {
                if byte == b';' && saw_name {
                    return self.complete_item(prev_added || added, false);
                }
                self.fail_or_reset();
                false
            }
        }
    }
}

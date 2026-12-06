//! Foreign-block (`extern "..." { ... }`) declaration validator and unambiguous
//! foreign-item detector for offline `pr.v1` Rust diff scanning.
//!
//! Operates in two modes driven by `RustDiffLexer`'s code token stream (comments,
//! strings, and char/byte literals already stripped):
//! - `Unambiguous`: detects added Rust declarations syntactically legal ONLY inside
//!   an `extern` block (bodiless `static`, bodiless `pub fn`, `safe fn`, `safe static`,
//!   and C-variadic bodiless `fn(..., ...);`), resetting cleanly on non-foreign tokens.
//! - `SpeculativeExtern`: validates an omitted-opener mid-file hunk up to its
//!   enclosing `}` against Rust's `ExternBlock` item grammar.

use crate::rust_foreign_items::{FnDecl, ItemStep, StaticDecl};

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
    InAttr {
        bracket_depth: usize,
        is_inner: bool,
        attr_added: bool,
        has_outer_attr: bool,
    },
    AfterPub {
        vis_parens: usize,
        saw_vis: bool,
        added: bool,
    },
    ExpectFnOrStatic {
        has_pub: bool,
        has_safe: bool,
        added: bool,
    },
    InStatic(StaticDecl),
    InFn(FnDecl),
    InType {
        added: bool,
        saw_name: bool,
    },
}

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
        Self::with_mode(
            TrackerMode::Unambiguous,
            ItemState::ExpectItem {
                attr_added: false,
                has_outer_attr: false,
            },
        )
    }

    pub(crate) fn new_speculative_extern(mid_fn_parens: usize, mid_return: bool) -> Self {
        let state = if mid_fn_parens > 0 {
            ItemState::InFn(FnDecl::mid_params(mid_fn_parens))
        } else if mid_return {
            ItemState::InFn(FnDecl::mid_return())
        } else {
            ItemState::ExpectItem {
                attr_added: false,
                has_outer_attr: false,
            }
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
            ItemState::ExpectItem { .. } | ItemState::InAttr { .. } => false,
            ItemState::AfterPub { added, .. }
            | ItemState::ExpectFnOrStatic { added, .. }
            | ItemState::InType { added, .. } => added,
            ItemState::InStatic(s) => s.added,
            ItemState::InFn(f) => f.added,
        }
    }

    fn is_active(&self) -> bool {
        self.extern_open && !self.invalid
    }

    fn fail_or_reset(&mut self) {
        if self.mode == TrackerMode::SpeculativeExtern {
            self.invalid = true;
        } else {
            self.state = ItemState::ExpectItem {
                attr_added: false,
                has_outer_attr: false,
            };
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
        }
    }

    fn complete_item(&mut self, item_added: bool, unambiguous: bool) -> bool {
        self.completed_items = self.completed_items.saturating_add(1);
        self.found_added |= item_added;
        self.state = ItemState::ExpectItem {
            attr_added: false,
            has_outer_attr: false,
        };
        self.mode == TrackerMode::Unambiguous && unambiguous && item_added
    }

    pub(crate) fn on_attr_open(&mut self, is_inner: bool, added: bool) {
        if !self.is_active() {
            return;
        }
        match &mut self.state {
            ItemState::ExpectItem {
                attr_added,
                has_outer_attr,
            } => {
                self.state = ItemState::InAttr {
                    bracket_depth: 1,
                    is_inner,
                    attr_added: *attr_added || (!is_inner && added),
                    has_outer_attr: *has_outer_attr || !is_inner,
                };
            }
            ItemState::InAttr {
                bracket_depth,
                is_inner: cur_inner,
                attr_added,
                ..
            } => {
                *bracket_depth = bracket_depth.saturating_add(1);
                *attr_added |= !*cur_inner && added;
            }
            _ => self.fail_or_reset(),
        }
    }

    pub(crate) fn on_literal(&mut self, added: bool) {
        if !self.is_active() {
            return;
        }
        match &mut self.state {
            ItemState::InAttr {
                is_inner,
                attr_added,
                ..
            } => *attr_added |= !*is_inner && added,
            ItemState::InStatic(s) if !s.depth.is_zero() => s.added |= added,
            ItemState::InFn(f) if !f.depth.is_zero() => f.added |= added,
            _ => self.fail_or_reset(),
        }
    }

    pub(crate) fn on_ellipsis(&mut self, added: bool) -> bool {
        if !self.is_active() {
            return false;
        }
        match &mut self.state {
            ItemState::InFn(f) => {
                if !f.on_ellipsis(added) {
                    self.fail_or_reset();
                }
            }
            ItemState::InAttr {
                is_inner,
                attr_added,
                ..
            } => *attr_added |= !*is_inner && added,
            _ => self.fail_or_reset(),
        }
        false
    }

    pub(crate) fn on_arrow(&mut self, added: bool) -> bool {
        if !self.is_active() {
            return false;
        }
        match &mut self.state {
            ItemState::InAttr {
                is_inner,
                attr_added,
                ..
            } => *attr_added |= !*is_inner && added,
            ItemState::InStatic(s) => s.added |= added,
            ItemState::InFn(f) => f.added |= added,
            _ => self.fail_or_reset(),
        }
        false
    }

    fn start_item_from_kw(&mut self, ident: &str, has_pub: bool, added: bool) -> bool {
        match ident {
            "pub" if !has_pub => {
                self.state = ItemState::AfterPub {
                    vis_parens: 0,
                    saw_vis: false,
                    added,
                };
                true
            }
            "safe" | "unsafe" => {
                self.state = ItemState::ExpectFnOrStatic {
                    has_pub,
                    has_safe: ident == "safe",
                    added,
                };
                true
            }
            "static" => {
                self.state = ItemState::InStatic(StaticDecl::new(added));
                true
            }
            "fn" => {
                self.state = ItemState::InFn(FnDecl::new(has_pub, false, added));
                true
            }
            "type" => {
                self.state = ItemState::InType {
                    added,
                    saw_name: false,
                };
                true
            }
            _ => false,
        }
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
                if !(is_kw && self.start_item_from_kw(ident, false, attr_added || added)) {
                    self.fail_or_reset();
                }
            }
            ItemState::InAttr {
                is_inner,
                ref mut attr_added,
                ..
            } => *attr_added |= !is_inner && added,
            ItemState::AfterPub {
                vis_parens,
                added: prev_added,
                ..
            } => {
                let cur_added = prev_added || added;
                if vis_parens > 0 {
                    if let ItemState::AfterPub { added: a, .. } = &mut self.state {
                        *a = cur_added;
                    }
                    return false;
                }
                if !(is_kw && self.start_item_from_kw(ident, true, cur_added)) {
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
            ItemState::InType {
                added: prev_added,
                saw_name,
            } => {
                if saw_name || after_apostrophe || (is_kw && ident == "Self") {
                    self.fail_or_reset();
                    return false;
                }
                self.state = ItemState::InType {
                    added: prev_added || added,
                    saw_name: true,
                };
            }
        }
        false
    }

    pub(crate) fn on_punct(&mut self, byte: u8, added: bool) -> bool {
        if !self.is_active() {
            return false;
        }
        match self.state {
            ItemState::ExpectItem { has_outer_attr, .. } => {
                if byte == b'}' && self.mode == TrackerMode::SpeculativeExtern {
                    if has_outer_attr {
                        self.invalid = true;
                    } else {
                        self.extern_open = false;
                    }
                } else if byte != b';' || has_outer_attr {
                    self.fail_or_reset();
                }
                false
            }
            ItemState::InAttr {
                mut bracket_depth,
                is_inner,
                mut attr_added,
                has_outer_attr,
            } => {
                attr_added |= !is_inner && added;
                if byte == b'[' {
                    bracket_depth = bracket_depth.saturating_add(1);
                } else if byte == b']' {
                    bracket_depth = bracket_depth.saturating_sub(1);
                }
                self.state = if bracket_depth == 0 {
                    ItemState::ExpectItem {
                        attr_added,
                        has_outer_attr,
                    }
                } else {
                    ItemState::InAttr {
                        bracket_depth,
                        is_inner,
                        attr_added,
                        has_outer_attr,
                    }
                };
                false
            }
            ItemState::AfterPub {
                mut vis_parens,
                mut saw_vis,
                added: prev_added,
            } => {
                let cur_added = prev_added || added;
                if byte == b'(' && (vis_parens > 0 || !saw_vis) {
                    vis_parens = vis_parens.saturating_add(1);
                    saw_vis = true;
                } else if byte == b')' && vis_parens > 0 {
                    vis_parens -= 1;
                } else if vis_parens == 0 {
                    self.fail_or_reset();
                    return false;
                }
                self.state = ItemState::AfterPub {
                    vis_parens,
                    saw_vis,
                    added: cur_added,
                };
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

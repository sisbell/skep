//! What a board answered within one reading, by the request.
//!
//! Two readers of one board can rest on one thing: the one finds a file and the other judges
//! who signed it. Over one [`Answered`] they send each request once, so neither meets an
//! answer that the other did not. What failed is not kept: a request that is made again after
//! a failure is sent again.

use std::cell::RefCell;
use std::collections::HashMap;

use serde_json::Value;

use super::answers::ListAnswer;

/// The answers of one reading, each by its request.
#[derive(Default)]
pub(crate) struct Answered {
    documents: RefCell<HashMap<String, Value>>,
    lists: RefCell<HashMap<String, ListAnswer>>,
}

impl Answered {
    /// Returns what was answered to `frame`, or asks by `ask` and keeps it.
    pub(crate) fn document<E>(&self, frame: &Value, ask: impl FnOnce() -> Result<Value, E>) -> Result<Value, E> {
        let asked = frame.to_string();
        if let Some(held) = self.documents.borrow().get(&asked) {
            return Ok(held.clone());
        }
        let answer = ask()?;
        self.documents.borrow_mut().insert(asked, answer.clone());
        Ok(answer)
    }

    /// Returns what was answered to `frame`, where it was asked.
    pub(crate) fn held(&self, frame: &Value) -> Option<Value> {
        self.documents.borrow().get(&frame.to_string()).cloned()
    }

    /// Returns what [`Answered::document`] does, for an answer that is read as a list.
    #[cfg_attr(not(feature = "tree"), allow(dead_code))]
    pub(crate) fn list<E>(&self, frame: &Value, ask: impl FnOnce() -> Result<ListAnswer, E>) -> Result<ListAnswer, E> {
        let asked = frame.to_string();
        if let Some(held) = self.lists.borrow().get(&asked) {
            return Ok(held.clone());
        }
        if let Some(held) = self.documents.borrow().get(&asked) {
            return Ok(ListAnswer::from(held.clone()));
        }
        let answer = ask()?;
        self.lists.borrow_mut().insert(asked, answer.clone());
        Ok(answer)
    }
}

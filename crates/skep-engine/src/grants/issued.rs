//! What one account has shared: each grant of its doc 1 with the fold's state
//! (PUB-1289, PUB-3047 to PUB-3055).
//!
//! The fold holds, for each grant that counted, its place in its key's
//! population, and it holds nothing in the order of accounts; of a grant that
//! counted for nothing it keeps the address alone, and of one taken back not
//! which state it named. What it lacks is read off the links here: the class's
//! own links in the one doc 1, in address order, the retracted ones among
//! them, as the fold itself reads them (PUB-1280). Each is a would-be grant by
//! its form or it is not ([`would_be_grant`]), and a would-be grant's state is
//! one look in its key's population. So the walk decides nothing that the fold
//! decides, and keeps nothing beside it.
//!
//! Two things are not this module's. Who owns what a grant names is asked when
//! the answer is made, by M10 (`skep_febe`'s read): the fold counts a grant as
//! standing whoever owns what lies under it, and the read says of one whose
//! issuer owns nothing of it that it counts for nothing. And where a page ends
//! is M10's too: the walk is lazy, so a page pays for the links it takes.

use std::ops::Bound::{Excluded, Unbounded};

use skep_address::{checked_inc, validate, Address};
use skep_febe::{IssuedGrantRecord, IssuedLink, IssuedState};
use skep_links::{enc, LinkView, View};
use skep_namespace::first_document_address;

use super::{admitted_issuer, is_typed, state_named, would_be_grant, GrantKey, Grants, Member, NamedState};
use crate::types::{t_grant, t_replaces};
use crate::world::World;

impl World {
    /// Returns the links of the grants class in `account`'s doc 1 past `past`,
    /// in address order, each with the grant it is and the state the fold
    /// gives that grant, or with none where it is no grant by its form.
    ///
    /// A link that is no grant is handed over all the same, its address alone:
    /// a page is ended by the links it looked at, which one hand may have left
    /// there in any number (PUB-3051). A link whose type is another than the
    /// class's own address, one beneath it among them, is not of the class and
    /// is not looked at; one that gives the class twice is looked at, and is no
    /// grant (PUB-3046).
    ///
    /// Empty where `account` holds no seat or has no doc 1 yet. `past` is cut
    /// at and never looked up.
    ///
    /// **Cost.** The seek, and for each link taken: its slots, one look at the
    /// link's next address, where a grant's named state stands, and one look
    /// in the grant's key's population. Nothing of it grows with what the
    /// account has shared besides, nor with the board, but by the logarithm of
    /// a seek.
    ///
    /// # Panics
    ///
    /// Panics where the link store breaks its own postcondition: a key of the
    /// class that names no resident link.
    pub fn issued_grants<'w>(&'w self, account: &Address, past: Option<&Address>) -> impl Iterator<Item = IssuedLink> + 'w {
        let home = first_document_address(account)
            .filter(|home| admitted_issuer(&self.namespace, &self.drafts, home).as_ref() == Some(account));
        let (account, past) = (account.clone(), past.cloned());
        home.into_iter()
            .flat_map(move |home| self.links.typed_in_past(&home, &enc([t_grant()]), past.as_ref(), View::Audit))
            .map(move |at| {
                let value = self.links.readlink(&at).expect("a key of the class names a resident link (M7's postcondition)");
                let grant = self.grant_at(&account, &at, value);
                IssuedLink { at, grant }
            })
    }

    /// Returns the grant that the link `value` at `at`, in `issuer`'s doc 1,
    /// is, with its state; `None` where its form is no grant's.
    fn grant_at(&self, issuer: &Address, at: &Address, value: LinkView<'_>) -> Option<IssuedGrantRecord> {
        if !is_typed(value, t_grant()) {
            return None;
        }
        let from = validate(value.from_slot().sole_address()?).ok()?;
        let (content_prefix, grantee) = would_be_grant(from, value)?;
        // The pair stands at the record's own next address or nowhere, and is
        // read by it: a retraction takes no link from its address.
        let next = checked_inc(at, 0).expect("inc at the last component preserves T4");
        let pair = self.links.readlink(&next).filter(|pair| is_typed(*pair, t_replaces()));
        let replaces = match pair.and_then(|pair| state_named(at, pair)) {
            Some(NamedState::Record(named)) => Some(named),
            // A pair that names no one state leaves its grant of neither kind:
            // the fold holds it in no population, which the state below says.
            Some(NamedState::Empty | NamedState::NoneOfThem) | None => None,
        };
        let key = GrantKey { issuer: issuer.clone(), content_prefix, grantee };
        let state = self.grants.state_of(at, &key);
        let GrantKey { content_prefix, grantee, .. } = key;
        Some(IssuedGrantRecord { content_prefix, grantee, replaces, state })
    }
}

impl Grants {
    /// Returns the state of the would-be grant at `at`, whose key is `key`.
    ///
    /// Read off the key's population, which holds every grant honored for the
    /// key and every revocation that withdrew one, in deposit order, and no
    /// more than one grant that stands: so a grant that is no member was
    /// honored for nothing, the member that follows one is its revocation, and
    /// one that none follows stands.
    fn state_of(&self, at: &Address, key: &GrantKey) -> IssuedState {
        let Some(population) = self.populations.get(key).filter(|population| population.get(at) == Some(&Member::Grant)) else {
            return IssuedState::CountsForNothing;
        };
        match population.range((Excluded(at), Unbounded)).next() {
            None => IssuedState::Stands,
            Some((by, _)) => IssuedState::TakenBack { by: by.clone() },
        }
    }
}

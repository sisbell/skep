use skep_address::subtree_of;
use skep_identity::CredentialKind;
use skep_links::Link;

use skep_engine::types::t_enroll;

use super::*;
use crate::auth::policy::addr_of;

/// The bytes an ispan placed by reference is priced at, in its shot's placing
/// record: its start and its width, as the request spells them.
fn placed_by_reference(ispan: &skep_arrangement::Ispan) -> u64 {
    skep_links::stored_tumbler_bytes(ispan.i_start().tumbler()) + skep_address::written::natural_len(ispan.width())
}

/// The bytes a kept place on a piece of a stray ispan is priced at: the
/// table's change around the piece, an ispan of the request's own whose start
/// is priced at the last ordinal the ispan reaches.
fn stray_place(ispan: &skep_arrangement::Ispan) -> u64 {
    let reach = skep_address::shift(ispan.i_start().tumbler(), ispan.width());
    skep_links::KEPT_PLACE_BYTES - skep_links::PLACED_ISPAN_BYTES
        + skep_links::stored_tumbler_bytes(&reach)
        + skep_address::written::natural_len(ispan.width())
}

/// An in-memory engine built through M10 alone, its board unclaimed, with
/// two bootstrap-delegated accounts — the MAKER `1.0.1` (principal 900) and
/// ANOTHER `1.0.2` (901) — each holding its born-published home, and the
/// maker a private draft beside it; the exec closure every cell below writes
/// through. The shape the supersession cell builds, lifted out so the fence
/// cells and the correspondence cell build theirs the same way.
struct TwoAccounts {
    engine: skep_engine::Engine,
    febe: skep_febe::OperationSurface<skep_engine::World>,
    maker: (PrincipalId, skep_febe::SessionId),
    other: (PrincipalId, skep_febe::SessionId),
    home: String,
    other_home: String,
    draft: String,
}

impl TwoAccounts {
    fn open() -> TwoAccounts {
        use serde_json::json;
        use skep_febe::OperationSurface;
        use skep_kernel::{CheckpointPolicy, Durability, KernelConfig, SaltSource};

        let engine = skep_engine::Engine::open(KernelConfig {
            durability: Durability::InMemory,
            checkpoint: CheckpointPolicy::Manual,
            salt: SaltSource::Seeded(0),
        })
        .expect("in-memory genesis cannot fail");
        let febe = OperationSurface::new(Box::new(engine.stores()), std::num::NonZeroUsize::MIN);
        let (maker_id, other_id) = (PrincipalId(900), PrincipalId(901));
        let boot = febe.bootstrap_session();
        let delegate = |prefix: &str, id: PrincipalId| json!({"op": "delegate", "new_prefix": prefix, "new_id": id.0});
        exec(&febe, boot, delegate("1.0.1", maker_id));
        exec(&febe, boot, delegate("1.0.2", other_id));
        let (maker, other) = (febe.open_session(maker_id), febe.open_session(other_id));
        let mint = |sid, account: &str| exec(&febe, sid, json!({"op": "create_new_document", "account": account})).to_string();
        let (home, other_home) = (mint(maker, "1.0.1"), mint(other, "1.0.2"));
        let draft = mint(maker, "1.0.1");
        TwoAccounts { engine, febe, maker: (maker_id, maker), other: (other_id, other), home, other_home, draft }
    }

    /// Claims the board for the maker through M10 alone.
    ///
    /// The ceremony's last three steps: the genesis atom into the maker's
    /// home, its enroll link and the claim (as `commits::feed::attest`'s
    /// tests claim their boards).
    ///
    /// # Panics
    ///
    /// Panics where a step is refused or the board does not read claimed.
    fn claim(&self) {
        use serde_json::json;
        use skep_engine::types::t_claim;
        use skep_identity::{encode_enroll, Enrollment};
        use skep_signature::{HybridSigner, TAG_MLDSA65_ED25519};

        let (_, maker) = self.maker;
        let key = |n: u8| {
            HybridSigner::from_seed(TAG_MLDSA65_ED25519, &[n; 32])
                .expect("tag 1")
                .public_key()
                .clone()
        };
        let genesis = encode_enroll(&[
            Enrollment::new(key(1), true, None).expect("no label"),
            Enrollment::new(key(2), false, None).expect("no label"),
        ]);
        let home = self.home.as_str();
        let atom = exec(
            &self.febe,
            maker,
            json!({"op": "insert", "doc": home, "at": {"subspace": "1", "ordinal": "1"},
                   "values": [{"atom": genesis}], "deposit": t_enroll().to_string(),
                   "as_of": self.febe.log_position().0}),
        )
        .to_string();
        let link = |from: &str, to: &[&str], ty: &Address| {
            json!({"op": "make_link", "home": home, "from": {"addrs": [from]},
                   "to": {"addrs": to}, "ty": {"addrs": [ty.to_string()]}})
        };
        exec(&self.febe, maker, link(&atom, &["1.0.1"], t_enroll()));
        exec(&self.febe, maker, link("1.0.1", &[], t_claim()));
        assert!(
            self.engine.kernel().snapshot().world().identity().claimant().is_some(),
            "the premise: claimed"
        );
    }

    /// Mints the maker one document more, born published or private.
    fn mint(&self, published: bool) -> String {
        let mut op = serde_json::json!({"op": "create_new_document", "account": "1.0.1"});
        if published {
            op["published"] = true.into();
        }
        exec(&self.febe, self.maker.1, op).to_string()
    }

    /// Writes the maker a link typed the commons type at `path` (`31.1`),
    /// homed in `home`: `from` empty, `to` the home by address.
    fn typed_link(&self, home: &str, path: &str) -> Address {
        exec(
            &self.febe,
            self.maker.1,
            serde_json::json!({"op": "make_link", "home": home, "from": {"addrs": []},
                "to": {"addrs": [home]}, "ty": {"addrs": [format!("1.1.0.1.0.1.0.3.{path}")]}}),
        )
    }

    /// Answers the nullify class over the board as it stands: `caller`
    /// retracting `target`, the record filed in `home`.
    fn nullify_answer(
        &self,
        home: &str,
        target: &Address,
        caller: PrincipalId,
    ) -> Option<CredentialRefusal> {
        let lock = crate::auth::CredentialLock::new();
        let home = crate::codec::wire_address(home).expect("a home's address");
        let op = Op::Nullify { home, target: target.clone() };
        let snap = self.engine.kernel().snapshot();
        let held = lock.read();
        nullify_refusal(&held, snap.world(), &op, caller)
    }
}

/// Returns a publication onto the maker's home that retracts: `retract` its
/// list, `originals` its rider's, one entry apiece and nothing else.
fn publication_retracting(retract: Vec<Address>, originals: Vec<Address>) -> Op {
    use skep_arrangement::Shot;
    use skep_links::{OriginalEntry, PublishDeposits};
    Op::Publish {
        target: PublishTarget::Document(addr_of(&[1, 0, 1, 0, 1])),
        shot: Shot {
            base: None,
            draft: None,
            also: vec![],
            keep_base: false,
            ispans: vec![],
            stretches: Vec::new(),
        },
        places: vec![],
        also_places: vec![],
        deposits: PublishDeposits {
            retract,
            originals: originals
                .into_iter()
                .map(|old| OriginalEntry { old, rest: vec![] })
                .collect(),
            ..PublishDeposits::default()
        },
    }
}

/// The steps M5 charges a re-window of `entries` places holding `pieces`
/// pieces, `apart` of them opening apart from the place before them, in a
/// draft whose ispan-list stands `levels` levels tall (`substitution_steps`'
/// card): the greater of the commit that lands, its check and its record's
/// one fold, and of the one that refuses.
fn charged(levels: usize, entries: usize, pieces: usize, apart: usize) -> usize {
    let descent = 2 * levels + 15;
    let judged = 2 * entries + 3 * pieces;
    let stretches = if levels == 1 { 17 * (apart + 1) } else { (apart - 1) * (4 * levels + 46) + 5 * levels + 63 };
    let landed = judged + pieces.div_ceil(7) + apart * descent + entries + 2 * pieces + stretches;
    let refused = judged + entries * (descent + 1) + (pieces + entries).div_ceil(7);
    landed.max(refused)
}

/// THE PRICE AHEAD OF THE LOCK (the link-sets design §5.7, W8 (1)): the
/// producer answers the five terms where a publication is priced past a
/// budget, and nothing inside them. THE ENTRIES' HOLD: the maker holds a
/// link in each of sixteen documents under its account, and a read-with
/// list of the wire's 4,096 entries over them is the hold exactly, where
/// the shot names no draft; one entry more is refused on it, the reads far
/// inside their own budget. THE READS' BUDGET, the entries at their hold:
/// the maker's draft fragmented into sixteen ispans by sixteen inserts at
/// its first position — each value's identity above the last's, so no ispan
/// merges, and the list one leaf — and a shot of stray ispans over it, one
/// carrying a kept place, prices the one place at M5's bound for a list of
/// one leaf and each ispan a lookup; with as many ispans as bring the total
/// to the budget it is admitted, and one ispan more in the draft, which
/// stands its tree a level taller, is forty-one steps past it, refused with
/// every term named; with NO place carried the same shot re-windows
/// nothing. The other's account prices no homes of the maker's, and an op
/// that is no publish is nothing's.
#[test]
fn a_publications_reads_priced_past_the_budget_are_refused_ahead_of_the_lock() {
    use serde_json::json;
    use skep_address::Nat;
    use skep_arrangement::{HasM5, VPos};
    use skep_febe::{EndArg, LinkEntry, MemberSpan, NamedAddress, PublishDeposits, PublishTarget, Ispan, Shot, ShotIspan};
    use skep_kernel::MAX_TXN_BYTES;
    use skep_links::{
        stored_tumbler_bytes, KEPT_PLACE_BYTES, MAX_PUBLICATION_ENTRY_READS, MAX_PUBLICATION_READS, PLACED_ISPAN_BYTES, READ_WITH_BYTES,
        REWINDOWED_DRAFT_BYTES, SHOT_BYTES,
    };

    use crate::auth::policy::{publication_read_refusal, PublicationReadRefusal};

    /// The wire's cap on one list: with the maker's link-holding homes, the
    /// entries' hold is their product.
    const LIST: usize = 4096;
    assert_eq!(HOMES * LIST, MAX_PUBLICATION_ENTRY_READS, "the premise: sixteen homes of 4,096 entries are the entries' hold");

    let board = TwoAccounts::open();
    let (maker_id, maker) = board.maker;
    let draft = crate::codec::wire_address(&board.draft).expect("the draft's address");
    let home = crate::codec::wire_address(&board.home).expect("the home's address");
    let fragment = |count: usize| {
        for _ in 0..count {
            exec(&board.febe, maker, json!({"op": "insert", "doc": board.draft, "at": {"subspace": "1", "ordinal": "1"}, "values": ["a"], "as_of": board.febe.log_position().0}));
        }
    };
    let shot = |draft: Option<Address>, ispans: usize| Shot {
        base: None,
        draft,
        also: vec![],
        keep_base: false,
        ispans: vec![ShotIspan { origin: home.clone(), ispan: Ispan::new(addr_of(&[1, 0, 1, 0, 1, 0, 1, 1]), Nat::from(1u32)).expect("an ispan") }; ispans],
        stretches: Vec::new(),
    };
    let publish_at = |shot: Shot, places: Vec<Option<VPos>>, read_with: usize| Op::Publish {
        target: PublishTarget::Document(home.clone()),
        shot,
        places,
        also_places: Vec::new(),
        deposits: PublishDeposits { claim: false, links: Vec::new(), retract: Vec::new(), read_with: vec![home.clone(); read_with], supersede: Vec::new(), originals: Vec::new(), require_head: false, base_ispans: Vec::new() },
    };
    // The homes: a link in the maker's home, in its draft, and in each of
    // fourteen documents minted beside them.
    let holds_a_link = |doc: &str| {
        exec(&board.febe, maker, json!({"op": "make_link", "home": doc, "from": {"addrs": []}, "to": {"addrs": []}, "ty": {"addrs": ["1.1.0.1.0.1.0.3.13"]}}));
    };
    holds_a_link(&board.home);
    let snap = board.engine.kernel().snapshot();
    // One home: the wire's whole list is far inside the hold.
    assert_eq!(publication_read_refusal(snap.world(), &publish_at(shot(None, 0), Vec::new(), LIST), maker_id), None, "one link-holding home: 4,096 entries of the hold's 65,536");
    holds_a_link(&board.draft);
    for _ in 2..HOMES {
        let minted = exec(&board.febe, maker, json!({"op": "create_new_document", "account": "1.0.1"})).to_string();
        holds_a_link(&minted);
    }
    // THE ENTRIES' HOLD: sixteen homes, a list one entry past the hold.
    let snap = board.engine.kernel().snapshot();
    let over = publish_at(shot(None, 0), Vec::new(), LIST + 1);
    let staged = SHOT_BYTES + (LIST as u64 + 1) * READ_WITH_BYTES;
    assert!(staged <= MAX_TXN_BYTES, "the read-withs stage inside the transaction budget: {staged}");
    let held = publication_read_refusal(snap.world(), &over, maker_id);
    assert_eq!(
        held,
        Some(PublicationReadRefusal {
            homes: HOMES,
            entries: LIST + 1,
            rewindow: 0,
            fence: 0,
            by_reference: 0,
            total: MAX_PUBLICATION_ENTRY_READS + HOMES,
            budget: MAX_PUBLICATION_READS,
            entry_budget: MAX_PUBLICATION_ENTRY_READS,
            staged_bytes: staged,
            byte_budget: MAX_TXN_BYTES,
        }),
        "sixteen homes times one entry past the list that is the hold"
    );
    let held = held.expect("refused");
    assert!(held.entries_over() && !held.reads_over() && !held.bytes_over(), "the hold, with the reads a tenth of their budget: {held:?}");
    assert_eq!(held.entry_reads(), MAX_PUBLICATION_ENTRY_READS + HOMES, "the product the hold was passed by");
    assert_eq!(publication_read_refusal(snap.world(), &publish_at(shot(None, 0), Vec::new(), LIST), maker_id), None, "at the hold");
    // THE READS' BUDGET, the entries at their hold: stray ispans, each a
    // lookup, the first carrying a kept place at the draft's first position
    // — one place of one piece — as many as bring the total to the budget
    // where the draft's sixteen ispans are one leaf.
    fragment(16);
    let snap = board.engine.kernel().snapshot();
    assert_eq!(snap.world().m5().content_ispan_count(&draft), 16, "sixteen inserts at the front: sixteen ispans");
    assert_eq!((charged(1, 1, 1, 1), charged(2, 1, 1, 1)), (60, 101), "one place: in a list of one leaf, and of two levels");
    let windows = MAX_PUBLICATION_READS - MAX_PUBLICATION_ENTRY_READS - 60;
    let placed = || publish_at(shot(Some(draft.clone()), windows), vec![Some(VPos::content(Nat::from(1u32)))], LIST);
    assert_eq!(publication_read_refusal(snap.world(), &placed(), maker_id), None, "the entries at their hold, one place in a list of one leaf and a lookup an ispan: the budget");
    fragment(1);
    let snap = board.engine.kernel().snapshot();
    // The staged bytes beside the reads: the shot, the rendering draft's
    // address in its slot, the by-reference placements, the re-windowed
    // draft's one record with the draft's address in it and the stray
    // place's change (no record covers it: one piece), and the read-withs —
    // inside the transaction budget. The ispans are the request's own, each
    // priced as the request spells it, under the table's figures for an
    // ispan and a kept place at their widest.
    let stray = Ispan::new(addr_of(&[1, 0, 1, 0, 1, 0, 1, 1]), Nat::from(1u32)).expect("an ispan");
    assert!(placed_by_reference(&stray) < PLACED_ISPAN_BYTES && stray_place(&stray) < KEPT_PLACE_BYTES);
    let staged = SHOT_BYTES
        + stored_tumbler_bytes(draft.tumbler())
        + windows as u64 * placed_by_reference(&stray)
        + stray_place(&stray)
        + (REWINDOWED_DRAFT_BYTES + stored_tumbler_bytes(draft.tumbler()))
        + LIST as u64 * READ_WITH_BYTES;
    assert!(staged <= MAX_TXN_BYTES, "{staged}");
    let taller = publication_read_refusal(snap.world(), &placed(), maker_id);
    assert_eq!(
        taller,
        Some(PublicationReadRefusal {
            homes: HOMES,
            entries: LIST,
            rewindow: 101,
            fence: 0,
            by_reference: windows,
            total: MAX_PUBLICATION_READS + 41,
            budget: MAX_PUBLICATION_READS,
            entry_budget: MAX_PUBLICATION_ENTRY_READS,
            staged_bytes: staged,
            byte_budget: MAX_TXN_BYTES,
        }),
        "a seventeenth ispan stands the draft's tree a level taller, forty-one steps past the budget: every term named"
    );
    assert!(taller.is_some_and(|refusal| refusal.reads_over() && !refusal.entries_over() && !refusal.bytes_over()), "the reads' budget, the entries inside their hold");
    let unplaced = publish_at(shot(Some(draft.clone()), windows), Vec::new(), LIST);
    assert_eq!(publication_read_refusal(snap.world(), &unplaced, maker_id), None, "no place carried: the re-window places nothing, and its term is nothing");
    let one_more = publish_at(shot(Some(draft.clone()), windows + 60 + 1), Vec::new(), LIST);
    assert_eq!(publication_read_refusal(snap.world(), &one_more, maker_id).map(|refusal| (refusal.by_reference, refusal.total)), Some((windows + 61, MAX_PUBLICATION_READS + 1)), "and the ispans alone, placed by reference, are past it one lookup over");
    assert_eq!(publication_read_refusal(snap.world(), &over, board.other.0), None, "the other holds no link-holding home");
    assert_eq!(publication_read_refusal(snap.world(), &Op::Fork { published: None }, maker_id), None, "no publish, no price");
    // THE BYTES' TERM (lane F4): the staged bytes past the transaction budget
    // with the reads inside theirs — seven hundred `links` entries whose
    // `from` names the member's 4096 positions over a 4096-ispan shot, each
    // resolving to up to 4096 stored spans — refused with the bytes named;
    // one such entry is inside both budgets.
    let wide = |count: usize| Op::Publish {
        target: PublishTarget::Document(home.clone()),
        shot: shot(None, 4096),
        places: Vec::new(),
        also_places: Vec::new(),
        deposits: PublishDeposits {
            claim: false,
            links: (0..count)
                .map(|_| LinkEntry {
                    home: NamedAddress::Member,
                    from: EndArg::Member(vec![MemberSpan { ordinal: 1, width: 4096 }]),
                    to: EndArg::Addrs(Vec::new()),
                    ty: EndArg::Addrs(vec![NamedAddress::Address(addr_of(&[1, 1, 0, 1, 0, 1, 0, 3, 13]))]),
                    old: None,
                })
                .collect(),
            retract: Vec::new(),
            read_with: Vec::new(),
            supersede: Vec::new(),
            originals: Vec::new(),
            require_head: false,
            base_ispans: Vec::new(),
        },
    };
    assert_eq!(publication_read_refusal(snap.world(), &wide(1), maker_id), None, "one wide entry is inside both budgets");
    let refusal = publication_read_refusal(snap.world(), &wide(700), maker_id).expect("seven hundred are past the transaction budget");
    assert!(refusal.bytes_over() && !refusal.reads_over(), "the bytes, not the reads: {refusal:?}");
    assert_eq!((refusal.homes, refusal.entries, refusal.rewindow, refusal.fence, refusal.by_reference, refusal.byte_budget), (HOMES, 700, 0, 0, 4096, MAX_TXN_BYTES));
    assert!(refusal.staged_bytes > MAX_TXN_BYTES && refusal.staged_bytes < 2 * MAX_TXN_BYTES, "{}", refusal.staged_bytes);
}

/// THE PRICE READ AND THE REFUSAL ARE ONE PRICE. A publication naming more
/// daughters than the reads' budget holds, over the maker's sixteen
/// link-holding homes, is refused ahead of the lock with every term named;
/// the read door's `publish_cost` of the same members answers those terms
/// figure for figure — the homes, each daughter an entry, the re-window's
/// steps, the fence's stabs, a claim staged a daughter — beside the three
/// budgets the refusal holds them to, off the same snapshot. Inside the
/// budgets the refusal says nothing and the read answers the same way.
#[test]
fn the_price_read_answers_the_figures_the_refusal_names_daughters_among_them() {
    use serde_json::json;
    use skep_address::Nat;
    use skep_arrangement::VPos;
    use skep_febe::{PublishDeposits, PublishTarget, Request, Response, Ispan, Shot, ShotIspan};
    use skep_links::{ReadPrice, CLAIM_BYTES, MAX_PUBLICATION_READS};

    use crate::auth::policy::publication_read_refusal;

    let board = TwoAccounts::open();
    let (maker_id, maker) = board.maker;
    let draft = crate::codec::wire_address(&board.draft).expect("the draft's address");
    let home = crate::codec::wire_address(&board.home).expect("the home's address");
    hold_links_in_sixteen(&board, maker, "1.0.1", &board.home, false);
    exec(&board.febe, maker, json!({"op": "insert", "doc": board.draft, "at": {"subspace": "1", "ordinal": "1"}, "values": ["a"], "as_of": board.febe.log_position().0}));
    // The draft's one ispan, placed, and `daughters` members superseded.
    let members = |daughters: usize| {
        let first = crate::codec::wire_address(&format!("{}.0.1.1", board.draft)).expect("the draft's first content address");
        let ispan = Ispan::new(first, Nat::from(1u32)).expect("an ispan");
        let shot = Shot { base: None, draft: Some(draft.clone()), also: vec![], keep_base: false, ispans: vec![ShotIspan { origin: draft.clone(), ispan }], stretches: Vec::new() };
        let deposits = PublishDeposits { supersede: vec![home.clone(); daughters], ..PublishDeposits::default() };
        (PublishTarget::Document(home.clone()), shot, vec![Some(VPos::content(Nat::from(1u32)))], deposits)
    };
    let priced = |daughters: usize| -> (ReadPrice, u64) {
        let (target, shot, places, deposits) = members(daughters);
        match board.febe.execute(maker, Request::from(Op::PublishCost { target, shot, places, also_places: Vec::new(), deposits })) {
            Response::PublishCost { price, as_of } => (price, as_of.0),
            other => panic!("no price answered: {other:?}"),
        }
    };
    let refused = |daughters: usize| {
        let (target, shot, places, deposits) = members(daughters);
        let snap = board.engine.kernel().snapshot();
        publication_read_refusal(snap.world(), &Op::Publish { target, shot, places, also_places: Vec::new(), deposits }, maker_id)
    };
    let over = MAX_PUBLICATION_READS / HOMES;
    assert_eq!(over * HOMES, MAX_PUBLICATION_READS, "the premise: the homes times the daughters are the budget");
    let refusal = refused(over).expect("the homes × the daughters, past the budget with the ispan's steps");
    let (price, as_of) = priced(over);
    assert_eq!(
        (price.homes, price.entries, price.rewindow, price.fence, price.by_reference, price.staged_bytes),
        (refusal.homes, refusal.entries, refusal.rewindow, refusal.fence, refusal.by_reference, refusal.staged_bytes),
        "the read's six figures are the refusal's"
    );
    assert_eq!(price.units, 1, "and the read's seventh, no term of the refusal: the draft's one typed byte, one unit");
    assert_eq!((price.total(), ReadPrice::BUDGET, ReadPrice::ENTRY_BUDGET, ReadPrice::BYTE_BUDGET), (refusal.total, refusal.budget, refusal.entry_budget, refusal.byte_budget), "and its total and budgets");
    assert!(refusal.entries_over() && refusal.reads_over() && price.entry_reads() == refusal.entry_reads(), "so many daughters over the sixteen homes are past the entries' hold and the reads' budget both, by the price's own judgment");
    assert_eq!((price.homes, price.entries, price.rewindow, price.fence, price.by_reference), (HOMES, over, 60, 1, 0), "each daughter an entry over each home; the draft's one place, in a list of one leaf; its fence stab; no ispan placed by reference");
    assert_eq!(as_of, board.febe.log_position().0, "read at the head, and nothing written");
    // Inside the budgets: no refusal, and the same read.
    assert_eq!(refused(2), None);
    let (few, _) = priced(2);
    assert_eq!((few.entries, price.staged_bytes - few.staged_bytes), (2, (over as u64 - 2) * CLAIM_BYTES), "a claim staged a daughter");
    assert!(!few.over_budget());
}

/// THE REFUSAL's DETAIL COUNTS NO RECORD THE CALLER MAY NOT READ. The
/// maker's home holds three published words three ways: by a shot that
/// left no correspondence record, by a publication of the maker's private
/// draft as one ispan — ONE record homed in that draft — and by a publication
/// of its three positions as three ispans — THREE records homed there, naming
/// the same three words. The other account, which may not read the maker's
/// draft, sends a publication past the transaction budget that places a
/// stray ispan of those words in a document of its own: the refusal ahead of
/// the lock names every term, and names the SAME terms on all three boards
/// — the stray one piece, whatever the maker's draft holds. The maker,
/// refused for the same request, is priced with the records it may read:
/// one piece where one record or none names the words, three where three
/// do, and a kept place's change more for each.
#[test]
fn the_refusal_ahead_of_the_lock_prices_a_stray_place_at_the_callers_class() {
    use serde_json::json;
    use skep_address::Nat;
    use skep_arrangement::{Caller, VPos};
    use skep_febe::{EndArg, LinkEntry, NamedAddress, PublishDeposits, PublishTarget, Ispan, Shot, ShotIspan};
    use skep_links::KEPT_PLACE_BYTES;

    use crate::auth::policy::publication_read_refusal;

    // The board after the maker's three words are published into its home,
    // `records` correspondence records left in its draft for them.
    let published = |records: usize| -> TwoAccounts {
        let board = TwoAccounts::open();
        let (maker_id, maker) = board.maker;
        exec(&board.febe, maker, json!({"op": "insert", "doc": board.draft, "at": {"subspace": "1", "ordinal": "1"}, "values": ["abc"], "as_of": board.febe.log_position().0}));
        let (draft, home) = (crate::codec::wire_address(&board.draft).expect("the draft"), crate::codec::wire_address(&board.home).expect("the home"));
        let word = |ordinal: u32, width: u32| ShotIspan {
            origin: draft.clone(),
            ispan: Ispan::new(crate::codec::wire_address(&format!("{}.0.1.{ordinal}", board.draft)).expect("a content address"), Nat::from(width)).expect("an ispan"),
        };
        let shot = |ispans: Vec<ShotIspan>| Shot { base: None, draft: Some(draft.clone()), also: vec![], keep_base: false, ispans, stretches: Vec::new() };
        match records {
            // M5's shot alone: the words minted, no record written.
            0 => {
                let class = World::visible_to(Caller::Principal(maker_id));
                board.engine.vstream().publish(Caller::Principal(maker_id), &home, &shot(vec![word(1, 3)]), &class).expect("the shot commits");
            }
            // The publication: a record a draft-native piece.
            1 | 3 => {
                let ispans = if records == 1 { vec![word(1, 3)] } else { vec![word(1, 1), word(3, 1), word(2, 1)] };
                let op = Op::Publish { target: PublishTarget::Document(home.clone()), shot: shot(ispans), places: Vec::new(), also_places: Vec::new(), deposits: PublishDeposits::default() };
                assert!(matches!(board.febe.execute(maker, skep_febe::Request::from(op)), skep_febe::Response::AckAddr { .. }), "the publication commits");
            }
            _ => unreachable!("three boards"),
        }
        board
    };
    let boards = [published(0), published(1), published(3)];
    // The request: a stray ispan of the home's three published words, placed
    // at the first position of a document of the caller's, beside four
    // `links` entries whose slots spell enough spans, of numbers so long, to pass
    // the transaction budget — so the refusal speaks, and names every term.
    let request = |board: &TwoAccounts, into: &str| {
        let (home, into) = (crate::codec::wire_address(&board.home).expect("the home"), crate::codec::wire_address(into).expect("the caller's document"));
        let words = Ispan::new(crate::codec::wire_address(&format!("{}.0.1.1", board.home)).expect("the home's first word"), Nat::from(3u32)).expect("an ispan");
        let spans = heavy_spans();
        let wide = LinkEntry { home: NamedAddress::Member, from: EndArg::Spans(spans.clone()), to: EndArg::Spans(spans), ty: EndArg::Addrs(vec![NamedAddress::Address(addr_of(&[1, 1, 0, 1, 0, 1, 0, 3, 13]))]), old: None };
        Op::Publish {
            target: PublishTarget::Document(into.clone()),
            shot: Shot { base: None, draft: Some(into), also: vec![], keep_base: false, ispans: vec![ShotIspan { origin: home, ispan: words }], stretches: Vec::new() },
            places: vec![Some(VPos::content(Nat::from(1u32)))],
            also_places: Vec::new(),
            deposits: PublishDeposits { links: vec![wide; 4], ..PublishDeposits::default() },
        }
    };
    let refused = |board: &TwoAccounts, caller: PrincipalId, into: &str| {
        let snap = board.engine.kernel().snapshot();
        publication_read_refusal(snap.world(), &request(board, into), caller).expect("past the transaction budget: refused, every term named")
    };
    // The other account: its figures do not move with the maker's draft.
    let unread: Vec<_> = boards.iter().map(|board| refused(board, board.other.0, &board.other_home)).collect();
    assert!(unread[0].bytes_over() && !unread[0].reads_over(), "premise: the bytes speak: {:?}", unread[0]);
    assert_eq!(unread[1], unread[0], "one record in a draft the caller may not read moves no term of the detail");
    assert_eq!(unread[2], unread[0], "nor do three");
    assert_eq!((unread[0].rewindow, unread[0].by_reference), (charged(1, 1, 1, 1), 1), "the stray's one place of one piece, in a document of no ispans, and its one lookup");
    // The maker, who reads its own draft, is priced with its records.
    let read: Vec<_> = boards.iter().map(|board| refused(board, board.maker.0, &board.other_home)).collect();
    assert_eq!(read.iter().map(|refusal| refusal.rewindow).collect::<Vec<_>>(), [charged(1, 1, 1, 1), charged(1, 1, 1, 1), charged(1, 1, 3, 1)], "a piece a record the caller may read");
    // Each piece's place is a change around a piece of the request's own
    // ispan, the home's three words.
    let words = Ispan::new(crate::codec::wire_address(&format!("{}.0.1.1", boards[2].home)).expect("the home's first word"), Nat::from(3u32)).expect("an ispan");
    assert_eq!(read[2].staged_bytes - read[1].staged_bytes, 2 * stray_place(&words), "and a kept place's change a piece");
    assert!(stray_place(&words) < KEPT_PLACE_BYTES);
}

/// THE REFUSAL's DETAIL COUNTS NO UNIT OF A DRAFT THE CALLER MAY NOT READ.
/// The maker's private draft holds its first three positions three ways —
/// one typed ispan of three bytes, three atoms, and one byte with nothing
/// after it. The other account, which may not read that draft, sends a
/// publication past the transaction budget that NAMES it as its draft and
/// re-inserts those three positions: the refusal is answered ahead of the
/// lock, before the store has asked who owns the draft, and it names the
/// SAME terms on all three boards — no byte of a re-insert in them, however
/// the draft holds its content. The maker, refused for the same request,
/// is priced the units it may read: the three boards three ways.
#[test]
fn the_refusal_ahead_of_the_lock_counts_no_unit_of_a_draft_the_caller_may_not_read() {
    use skep_address::Nat;
    use skep_arrangement::{AsOf, Caller, Deposit, VPos};
    use skep_content::Val;
    use skep_febe::{EndArg, LinkEntry, NamedAddress, PublishDeposits, PublishTarget, Ispan, Shot, ShotIspan};
    use skep_links::REINSERTED_UNIT_BYTES;

    use crate::auth::policy::publication_read_refusal;

    // The board whose maker's draft holds `values` from its first position.
    let holding = |values: Vec<Val>| -> TwoAccounts {
        let board = TwoAccounts::open();
        let draft = crate::codec::wire_address(&board.draft).expect("the draft");
        let at = AsOf::Typed(board.engine.kernel().current_seq());
        board.engine.vstream().insert(Caller::Principal(board.maker.0), &draft, VPos::content(Nat::from(1u32)), values, Deposit::Undeclared, at).expect("the insert commits");
        board
    };
    let boards = [
        holding(vec![Val::new(*b"a"), Val::new(*b"b"), Val::new(*b"c")]),
        holding(vec![Val::new(&b"AA"[..]), Val::new(&b"BBB"[..]), Val::new(&b"CCCC"[..])]),
        holding(vec![Val::new(*b"a")]),
    ];
    // The request: the maker's draft named, its first three positions
    // re-inserted into a document of the caller's, beside four
    // `links` entries whose slots spell enough spans, of numbers so long, to pass
    // the transaction budget — so the refusal speaks, and its bytes are stated.
    let request = |board: &TwoAccounts, into: &str| {
        let (draft, into) = (crate::codec::wire_address(&board.draft).expect("the draft"), crate::codec::wire_address(into).expect("the caller's document"));
        let words = Ispan::new(crate::codec::wire_address(&format!("{}.0.1.1", board.draft)).expect("the draft's first position"), Nat::from(3u32)).expect("an ispan");
        let spans = heavy_spans();
        let wide = LinkEntry { home: NamedAddress::Member, from: EndArg::Spans(spans.clone()), to: EndArg::Spans(spans), ty: EndArg::Addrs(vec![NamedAddress::Address(addr_of(&[1, 1, 0, 1, 0, 1, 0, 3, 13]))]), old: None };
        Op::Publish {
            target: PublishTarget::Document(into),
            shot: Shot { base: None, draft: Some(draft.clone()), also: vec![], keep_base: false, ispans: vec![ShotIspan { origin: draft, ispan: words }], stretches: Vec::new() },
            places: Vec::new(),
            also_places: Vec::new(),
            deposits: PublishDeposits { links: vec![wide; 4], ..PublishDeposits::default() },
        }
    };
    let refused = |board: &TwoAccounts, caller: PrincipalId| {
        let snap = board.engine.kernel().snapshot();
        publication_read_refusal(snap.world(), &request(board, &board.other_home), caller).expect("past the transaction budget: refused, its bytes stated")
    };
    // The other account: its figures do not move with the maker's draft.
    let unread: Vec<_> = boards.iter().map(|board| refused(board, board.other.0)).collect();
    assert!(unread[0].bytes_over(), "premise: the bytes speak: {:?}", unread[0]);
    assert_eq!(unread[1], unread[0], "three atoms in a draft the caller may not read move no term of the detail");
    assert_eq!(unread[2], unread[0], "nor does a position holding nothing");
    // The maker, who reads its own draft, is priced what the draft holds.
    let read: Vec<_> = boards.iter().map(|board| refused(board, board.maker.0)).collect();
    assert_eq!(read[0].staged_bytes - unread[0].staged_bytes, REINSERTED_UNIT_BYTES + 3, "one run of three typed bytes: a unit and its bytes, the whole of what the class withholds");
    assert_eq!(read[1].staged_bytes - unread[1].staged_bytes, 3 * REINSERTED_UNIT_BYTES + (2 + 3 + 4), "three atoms: a unit each, at its own bytes");
    assert_eq!(read[2].staged_bytes - unread[2].staged_bytes, REINSERTED_UNIT_BYTES + 1, "the one byte ahead of the hole");
}

/// THE REFUSAL's DETAIL COUNTS NO ISPAN OF A DRAFT THE CALLER MAY NOT READ.
/// The maker's private draft holds one content ispan, then seventeen — an
/// insert at its first position each, so its list stands one leaf and then
/// two levels. The other account, which may not read that draft and holds
/// sixteen link-holding homes, sends a publication whose reads pass the budget
/// on a read-with list, and NAMES the maker's draft — as its `draft`, or
/// among `also` — with one stray ispan placed in it: the refusal is answered
/// ahead of the lock, before the store has asked who owns the draft, and it
/// names the SAME terms on both boards — the one placed piece and the
/// ispan's one lookup, and nothing of the draft. The maker, refused for the
/// same request, is priced the place at the height its draft's tree
/// stands: eighty steps more on the second board.
#[test]
fn the_refusal_ahead_of_the_lock_counts_no_ispan_of_a_draft_the_caller_may_not_read() {
    use serde_json::json;
    use skep_address::Nat;
    use skep_arrangement::{HasM5, VPos};
    use skep_febe::{AlsoPlaces, PublishDeposits, PublishTarget, Ispan, Shot, ShotIspan};
    use skep_links::MAX_PUBLICATION_READS;

    use crate::auth::policy::publication_read_refusal;

    let wire = |text: &str| crate::codec::wire_address(text).expect("an address");
    // The board whose maker's draft holds `ispans` content ispans, each account
    // holding a link in sixteen homes.
    let holding = |ispans: usize| -> TwoAccounts {
        let board = TwoAccounts::open();
        for (session, home) in [(board.maker.1, &board.home), (board.other.1, &board.other_home)] {
            let account = home.split(".0.").take(2).collect::<Vec<_>>().join(".0.");
            hold_links_in_sixteen(&board, session, &account, home, false);
        }
        for _ in 0..ispans {
            exec(&board.febe, board.maker.1, json!({"op": "insert", "doc": board.draft, "at": {"subspace": "1", "ordinal": "1"}, "values": ["a"], "as_of": board.febe.log_position().0}));
        }
        assert_eq!(board.engine.kernel().snapshot().world().m5().content_ispan_count(&wire(&board.draft)), ispans, "premise: an insert at the front, an ispan");
        board
    };
    // The request: one stray ispan of the maker's home, placed at the first
    // position of the maker's draft — the rendering draft, or an `also`
    // draft beside a document of the caller's — and a read-with list that
    // brings the caller's sixteen homes to the reads' budget, so the one placed
    // piece is past it and the refusal names every term.
    let request = |board: &TwoAccounts, among_also: bool| {
        let (draft, home, theirs) = (wire(&board.draft), wire(&board.home), wire(&board.other_home));
        let stray = ShotIspan { origin: home.clone(), ispan: Ispan::new(wire(&format!("{}.0.1.1", board.home)), Nat::from(1u32)).expect("an ispan") };
        let place = Some(VPos::content(Nat::from(1u32)));
        let (shot, places, also_places) = if among_also {
            (Shot { base: None, draft: Some(theirs.clone()), also: vec![draft.clone()], keep_base: false, ispans: vec![stray], stretches: Vec::new() }, Vec::new(), vec![AlsoPlaces { draft, places: vec![place] }])
        } else {
            (Shot { base: None, draft: Some(draft), also: vec![], keep_base: false, ispans: vec![stray], stretches: Vec::new() }, vec![place], Vec::new())
        };
        let deposits = PublishDeposits { read_with: vec![home; MAX_PUBLICATION_READS / HOMES], ..PublishDeposits::default() };
        Op::Publish { target: PublishTarget::Document(theirs), shot, places, also_places, deposits }
    };
    let refused = |board: &TwoAccounts, caller: PrincipalId, among_also: bool| {
        let snap = board.engine.kernel().snapshot();
        publication_read_refusal(snap.world(), &request(board, among_also), caller).expect("past the reads' budget: refused, every term named")
    };
    let boards = [holding(1), holding(17)];
    for among_also in [false, true] {
        // The other account: its terms do not move with the maker's draft.
        let unread: Vec<_> = boards.iter().map(|board| refused(board, board.other.0, among_also)).collect();
        assert!(unread[0].reads_over(), "premise: the reads speak: {:?}", unread[0]);
        assert_eq!(unread[1], unread[0], "sixteen more ispans in a draft the caller may not read move no term of the detail (among `also`: {among_also})");
        assert_eq!(
            (unread[0].homes, unread[0].rewindow, unread[0].by_reference, unread[0].total),
            (HOMES, 1, 1, MAX_PUBLICATION_READS + 2),
            "its homes' entries, the one placed piece and the stray's one lookup: nothing of the draft (among `also`: {among_also})"
        );
        // The maker, who reads its own draft, is priced the place at the
        // height its draft's tree stands: one leaf, and two levels.
        let read: Vec<_> = boards.iter().map(|board| refused(board, board.maker.0, among_also)).collect();
        assert_eq!(read.iter().map(|refusal| refusal.rewindow).collect::<Vec<_>>(), [charged(1, 1, 1, 1), charged(2, 1, 1, 1)], "the one place, in a list of one leaf and of two levels (among `also`: {among_also})");
        assert_eq!(read[1].total - read[0].total, 41, "forty-one steps more");
    }
}

/// THE REFUSAL's DETAIL PRICES NO STORED TYPE OF A LINK THE CALLER MAY NOT
/// READ. The maker's private draft holds, at its first link address,
/// nothing, a link typed one address, or a link typed three. The other
/// account and a principal seated at no account, neither of whom may read
/// that draft, each send a publication past the transaction budget whose
/// `originals` entry names that address with a rest: the refusal is
/// answered ahead of the lock, before the plan has asked whose the
/// original is, and it names the SAME terms on all three boards — the
/// rest's fresh mark priced at the figure of an address where no link
/// stands. The maker, refused for the same request, is priced the type its
/// link stores: the three boards three ways, by the spans of the type slot.
#[test]
fn the_refusal_ahead_of_the_lock_prices_no_stored_type_of_a_link_the_caller_may_not_read() {
    use serde_json::json;
    use skep_address::Nat;
    use skep_febe::{EndArg, LinkEntry, MemberSpan, NamedAddress, OriginalEntry, PublishDeposits, PublishTarget, Ispan, Shot, ShotIspan};
    use skep_links::stored_span_bytes;

    use crate::auth::policy::publication_read_refusal;

    let wire = |text: &str| crate::codec::wire_address(text).expect("an address");
    // The board whose maker's draft holds a link typed the draft's own
    // `types` type addresses — none where `types` is zero — beside the
    // address the draft's first link takes.
    let typed = |types: u32| -> (TwoAccounts, Address) {
        let board = TwoAccounts::open();
        let first = wire(&format!("{}.0.2.1", board.draft));
        if types > 0 {
            let ty: Vec<String> = (1..=types).map(|k| format!("{}.0.3.6.{k}", board.draft)).collect();
            let link = exec(&board.febe, board.maker.1, json!({"op": "make_link", "home": board.draft, "from": {"addrs": [board.draft]}, "to": {"addrs": []}, "ty": {"addrs": ty}}));
            assert_eq!(link, first, "premise: the draft's first link");
        }
        (board, first)
    };
    let boards = [typed(0), typed(1), typed(3)];
    // The bytes each board's link stores its type slot in, where one stands.
    let stored: Vec<Option<u64>> = boards
        .iter()
        .map(|(board, first)| {
            let snap = board.engine.kernel().snapshot();
            snap.world().links().readlink(first).map(|link| link.type_slot().spans().map(stored_span_bytes).sum())
        })
        .collect();
    let (narrow, wide) = (stored[1].expect("a link of one type span"), stored[2].expect("a link of three"));
    assert!(stored[0].is_none() && wide == 3 * narrow, "premise: no link, one type span and three: {stored:?}");
    // The request: 4,096 ispans placed by reference and seven hundred
    // `links` entries whose `from` names the member's 4,096 positions — past
    // the transaction budget, so the refusal speaks and states its bytes —
    // and the rider naming the address with a rest.
    let request = |board: &TwoAccounts, old: &Address| {
        let (home, theirs) = (wire(&board.home), wire(&board.other_home));
        let by_reference = ShotIspan { origin: home.clone(), ispan: Ispan::new(wire(&format!("{}.0.1.1", board.home)), Nat::from(1u32)).expect("an ispan") };
        let entry = LinkEntry {
            home: NamedAddress::Member,
            from: EndArg::Member(vec![MemberSpan { ordinal: 1, width: 4096 }]),
            to: EndArg::Addrs(Vec::new()),
            ty: EndArg::Addrs(vec![NamedAddress::Address(addr_of(&[1, 1, 0, 1, 0, 1, 0, 3, 13]))]),
            old: None,
        };
        let rest = Ispan::new(wire(&format!("{}.0.1.1", board.draft)), Nat::from(1u32)).expect("an ispan").iextent();
        Op::Publish {
            target: PublishTarget::Document(theirs),
            shot: Shot { base: None, draft: None, also: vec![], keep_base: false, ispans: vec![by_reference; 4096], stretches: Vec::new() },
            places: Vec::new(),
            also_places: Vec::new(),
            deposits: PublishDeposits { links: vec![entry; 700], originals: vec![OriginalEntry { old: old.clone(), rest: vec![rest] }], ..PublishDeposits::default() },
        }
    };
    let refused = |(board, first): &(TwoAccounts, Address), caller: PrincipalId| {
        let snap = board.engine.kernel().snapshot();
        publication_read_refusal(snap.world(), &request(board, first), caller).expect("past the transaction budget: refused, its bytes stated")
    };
    // The other account, and a principal M3 seats nowhere: neither reads the
    // maker's draft, and the terms of neither move with what its link holds.
    let unseated = PrincipalId(4242);
    for (reader, caller) in [("another account", boards[0].0.other.0), ("a principal seated at no account", unseated)] {
        let unread: Vec<_> = boards.iter().map(|board| refused(board, caller)).collect();
        assert!(unread[0].bytes_over() && !unread[0].reads_over(), "{reader}: premise: the bytes speak: {:?}", unread[0]);
        assert_eq!(unread[1], unread[0], "{reader}: a link in a draft it may not read moves no term of the detail");
        assert_eq!(unread[2], unread[0], "{reader}: nor does the width of its type");
    }
    // The maker, who reads its own draft, is priced the type its link
    // stores; and where no link stands, the figure the others are answered.
    let read: Vec<_> = boards.iter().map(|board| refused(board, board.0.maker.0)).collect();
    let absent = refused(&boards[0], boards[0].0.other.0).staged_bytes;
    assert_eq!(read[0].staged_bytes, absent, "no link at the address: the one figure every caller is answered");
    assert_eq!(read[2].staged_bytes - read[1].staged_bytes, wide - narrow, "the type slot as stored: two spans more");
    assert_ne!(read[1].staged_bytes, absent, "and the link's one type span is not the absent link's figure");
}

/// THE REFUSAL's DETAIL COUNTS NO HOME THE CALLER MAY NOT READ. The node's
/// own principal is seated at the node, under which every account's
/// documents lie. The maker holds one link in its published home and two
/// private drafts minted beside its first, and on a second board each of
/// those two holds a link. The node's principal, which reads no draft of
/// the maker's, sends a publication whose reads pass the budget on a
/// read-with list: the refusal is answered ahead of the lock, and it names
/// the SAME terms on both boards — ONE home, the published one, whatever
/// the private drafts hold. The maker, refused for the same request, is
/// priced its own homes, its two drafts among them on the second board, as
/// it was before the homes were counted at the caller's class.
#[test]
fn the_refusal_ahead_of_the_lock_counts_no_home_the_caller_may_not_read() {
    use serde_json::json;
    use skep_febe::{PublishDeposits, PublishTarget, Shot};
    use skep_links::MAX_PUBLICATION_READS;
    use skep_namespace::{HasM3, BOOTSTRAP_PRINCIPAL};

    use crate::auth::policy::publication_read_refusal;

    let wire = |text: &str| crate::codec::wire_address(text).expect("an address");
    let link_in = |board: &TwoAccounts, home: &str| {
        exec(&board.febe, board.maker.1, json!({"op": "make_link", "home": home, "from": {"addrs": []}, "to": {"addrs": []}, "ty": {"addrs": ["1.1.0.1.0.1.0.3.13"]}}));
    };
    // The board whose maker holds a link in sixteen published homes, and in
    // `linked` of the two private drafts it mints beside its first.
    let holding = |linked: usize| -> (TwoAccounts, Vec<Address>) {
        let board = TwoAccounts::open();
        hold_links_in_sixteen(&board, board.maker.1, "1.0.1", &board.home, true);
        let drafts: Vec<Address> = (0..2).map(|_| exec(&board.febe, board.maker.1, json!({"op": "create_new_document", "account": "1.0.1"}))).collect();
        for draft in &drafts[..linked] {
            link_in(&board, &draft.to_string());
        }
        (board, drafts)
    };
    // The request: the maker's published home named, no shot ispan, and a
    // read-with list one entry past a sixteenth of the reads' budget — past it
    // on sixteen homes.
    let entries = MAX_PUBLICATION_READS / HOMES + 1;
    let request = |board: &TwoAccounts| {
        let home = wire(&board.home);
        Op::Publish {
            target: PublishTarget::Document(home.clone()),
            shot: Shot { base: None, draft: None, also: vec![], keep_base: false, ispans: vec![], stretches: Vec::new() },
            places: Vec::new(),
            also_places: Vec::new(),
            deposits: PublishDeposits { read_with: vec![home; entries], ..PublishDeposits::default() },
        }
    };
    let refused = |(board, _): &(TwoAccounts, Vec<Address>), caller: PrincipalId| {
        let snap = board.engine.kernel().snapshot();
        publication_read_refusal(snap.world(), &request(board), caller).expect("past the reads' budget: refused, every term named")
    };
    let boards = [holding(0), holding(2)];
    for (board, drafts) in &boards {
        let snap = board.engine.kernel().snapshot();
        let world = snap.world();
        assert_eq!(world.m3().principal_prefix(BOOTSTRAP_PRINCIPAL).map(ToString::to_string).as_deref(), Some("1"), "premise: seated at the node");
        assert!(drafts.iter().all(|draft| !world.readable(Some(BOOTSTRAP_PRINCIPAL), draft)), "premise: it reads no draft of the maker's");
        assert!(world.readable(Some(BOOTSTRAP_PRINCIPAL), &wire(&board.home)), "premise: and reads the published home");
    }
    // The node's principal: sixteen homes on both boards, the published ones.
    let unread: Vec<_> = boards.iter().map(|board| refused(board, BOOTSTRAP_PRINCIPAL)).collect();
    assert!(unread[0].reads_over(), "premise: the reads speak: {:?}", unread[0]);
    assert_eq!(unread[1], unread[0], "two private drafts holding a link move no term of the detail");
    assert_eq!((unread[0].homes, unread[0].total), (HOMES, HOMES * entries), "the homes it may read, and their entries");
    // The maker, who reads its own drafts, is priced each home it holds.
    let read: Vec<_> = boards.iter().map(|board| refused(board, board.0.maker.0)).collect();
    assert_eq!(read.iter().map(|refusal| refusal.homes).collect::<Vec<_>>(), [HOMES, HOMES + 2], "its homes, and its two drafts once they hold a link");
    assert_eq!(read[1].total, (HOMES + 2) * entries, "every home times every entry");
}

/// The most spans a slot holds, each from an ordinal of some two thousand
/// bytes: what they store is counted by their bytes, and so a few such slots
/// weigh what hundreds of ordinary ones do.
fn heavy_spans() -> Vec<skep_address::Span> {
    use skep_address::{validate, Nat, Tumbler};

    (1..=4096u32)
        .map(|k| {
            let ordinal = Nat::from_bytes_le(&[&k.to_le_bytes()[..], &[1; 2_000]].concat());
            let parts: Vec<Nat> = [1u32, 0, 1, 0, 1, 0, 1].map(Nat::from).into_iter().chain([ordinal]).collect();
            subtree_of(validate(Tumbler::new(parts).expect("a tumbler")).expect("an address").tumbler())
        })
        .collect()
}

/// The link-holding homes the tests below give an account, so that a list of a
/// sixteenth of the reads' budget is past it: every home is asked of every
/// entry, and it is the product that is priced.
const HOMES: usize = 16;

/// Has `session` hold a link in `home`, and in as many documents minted under
/// `account` beside it as make [`HOMES`] of them.
fn hold_links_in_sixteen(board: &TwoAccounts, session: skep_febe::SessionId, account: &str, home: &str, published: bool) {
    use serde_json::json;

    let link_in = |home: &str| {
        exec(&board.febe, session, json!({"op": "make_link", "home": home, "from": {"addrs": []}, "to": {"addrs": []}, "ty": {"addrs": ["1.1.0.1.0.1.0.3.13"]}}));
    };
    link_in(home);
    for _ in 1..HOMES {
        link_in(&exec(&board.febe, session, json!({"op": "create_new_document", "account": account, "published": published})).to_string());
    }
}

/// Executes `frame` through M10 as `sid`, answering the ack's address.
///
/// # Panics
///
/// Panics where the frame does not parse or the surface answers anything but
/// an `ack_addr`.
fn exec(febe: &skep_febe::OperationSurface<skep_engine::World>, sid: skep_febe::SessionId, frame: serde_json::Value) -> Address {
    use skep_febe::{Codec, Response};

    use crate::codec::JsonCodec;

    let req = JsonCodec.parse(frame.to_string().as_bytes()).unwrap_or_else(|e| panic!("{frame}: {:?}", e.detail));
    match febe.execute(sid, req) {
        Response::AckAddr { addr, .. } => addr,
        other => panic!("{frame}: {}", String::from_utf8_lossy(&JsonCodec.marshal(&other))),
    }
}

/// THE BASE AHEAD OF THE LOCK (§5.1's key (iii) as E4 2.1 re-says it): the
/// maker's draft `abc` published as its home's first member, a publication
/// off that member whose `links` entry names an original has the member's
/// ispans over its positions `1 ..= base_extent` set on its deposits — cut
/// where the extent stops inside an ispan — and one naming no original, or
/// standing off the bare document, carries none.
#[test]
fn a_publications_base_ispans_are_set_ahead_of_the_lock_where_an_entry_names_an_original() {
    use serde_json::json;
    use skep_address::Nat;
    use skep_arrangement::{Base, HasM5};
    use skep_febe::{EndArg, LinkEntry, NamedAddress, PublishDeposits, PublishTarget, Ispan, Shot};

    use crate::auth::policy::publication_base;

    let board = TwoAccounts::open();
    let (_, maker) = board.maker;
    exec(&board.febe, maker, json!({"op": "insert", "doc": board.draft, "at": {"subspace": "1", "ordinal": "1"}, "values": ["abc"], "as_of": board.febe.log_position().0}));
    let draft_word = format!("{}.0.1.1", board.draft);
    let member = exec(&board.febe, maker, json!({"op": "publish", "doc": board.home, "draft": board.draft, "ispans": [{"origin": board.draft, "i_start": draft_word, "width": "3"}]}));
    let home = crate::codec::wire_address(&board.home).expect("the home's address");
    let publish = |base: &Address, extent: u32, old: Option<Address>| Op::Publish {
        target: PublishTarget::Document(home.clone()),
        shot: Shot { base: Some(Base { member: base.clone(), extent: Nat::from(extent) }), draft: None, also: Vec::new(), keep_base: false, ispans: Vec::new(), stretches: Vec::new() },
        places: Vec::new(),
        also_places: Vec::new(),
        deposits: PublishDeposits {
            links: vec![LinkEntry { home: NamedAddress::Member, from: EndArg::Addrs(Vec::new()), to: EndArg::Addrs(Vec::new()), ty: EndArg::Addrs(vec![NamedAddress::Address(home.clone())]), old }],
            ..PublishDeposits::default()
        },
    };
    let snap = board.engine.kernel().snapshot();
    let based = |mut op: Op| -> Vec<Ispan> {
        publication_base(snap.world(), &mut op);
        let Op::Publish { deposits, .. } = op else { unreachable!("a publish") };
        deposits.base_ispans
    };
    let ispans: Vec<Ispan> = snap.world().m5().content_ispans(&member).map(|ispan| ispan.to_ispan()).collect();
    assert_eq!(ispans.len(), 1, "the premise: the member's one ispan of three");
    let original = Some(addr_of(&[1, 0, 1, 0, 64, 0, 2, 1]));
    assert_eq!(based(publish(&member, 3, original.clone())), ispans, "the member's positions 1..3");
    assert_eq!(based(publish(&member, 2, original.clone())), vec![Ispan::new(ispans[0].i_start().clone(), Nat::from(2u32)).expect("an ispan")], "cut where the extent stops");
    assert!(based(publish(&member, 3, None)).is_empty(), "no entry names an original: no read");
    assert!(based(publish(&home, 3, original)).is_empty(), "the bare document keys nothing");
}

/// Checks the sole-writer fence's correspondence half (the link-sets design
/// §5.7, the `replaces` fence's twin).
///
/// Over an unclaimed board, where ownership alone decides the producer: a
/// `make_link`, an `emit` and an `edit_link` successor typed the class by
/// the home's owner answer `correspondence_not_standalone`; from another
/// account they answer nothing — the destination's `not_owner` is
/// `execute`'s, downstream, the ordering pin; the parent `counterpart`
/// `3.102`, alone or beside the subtype it covers, is no class and answers
/// nothing; a `Resolve` and an I-span slot name content and answer nothing;
/// and the `replaces` half keeps its own token through the one producer.
#[test]
fn the_sole_writer_fence_refuses_the_correspondence_class_to_the_owner_alone() {
    use skep_engine::types::{t_correspondence, t_replaces};
    use skep_febe::SuccessorSpec;

    use crate::auth::CredentialLock;

    let board = TwoAccounts::open();
    let snap = board.engine.kernel().snapshot();
    let world = snap.world();
    let lock = CredentialLock::new();
    let home = crate::codec::wire_address(&board.home).expect("the home's address");
    let draft = crate::codec::wire_address(&board.draft).expect("the draft's address");
    let other_home = crate::codec::wire_address(&board.other_home).expect("the other home's address");
    let parent = addr_of(&[1, 1, 0, 1, 0, 1, 0, 3, 102]);
    let fence = |op: &Op, principal: PrincipalId| sole_writer_refusal(&lock.read(), world, op, principal);
    let make_link = |home: &Address, ty: SlotArg| Op::MakeLink {
        home: home.clone(),
        from: SlotArg::Addrs(Vec::new()),
        to: SlotArg::Addrs(Vec::new()),
        ty,
        replaces: None,
    };
    let emit = |home: &Address, ty: &Address| Op::Emit { home: home.clone(), ty: enc([ty]), from: home.clone(), to: Vec::new() };
    let edit_link = |home: &Address, ty: SlotArg| Op::EditLink {
        original: home.clone(),
        successor: SuccessorSpec { from: Vec::new().into(), to: Vec::new().into(), ty },
        d_s: home.clone(),
        d_a: home.clone(),
    };
    let addrs = |ty: &Address| SlotArg::Addrs(vec![ty.clone()]);
    let (maker, other) = (board.maker.0, board.other.0);
    let token = Some(CredentialRefusal::CorrespondenceNotStandalone);

    // The owner, at each door, in the published home and in the draft alike.
    for home in [&home, &draft] {
        assert_eq!(fence(&make_link(home, addrs(t_correspondence())), maker), token, "make_link into {home}");
        assert_eq!(fence(&emit(home, t_correspondence()), maker), token, "emit into {home}");
        assert_eq!(fence(&edit_link(home, addrs(t_correspondence())), maker), token, "edit_link into {home}");
        // Beside a subtype of its own: one coverage class, the fence's.
        let beside = SlotArg::Addrs(vec![t_correspondence().clone(), addr_of(&[1, 1, 0, 1, 0, 1, 0, 3, 102, 1, 1])]);
        assert_eq!(fence(&make_link(home, beside), maker), token, "the class beside its own subtype");
    }
    // Another account: nothing here — `not_owner` is `execute`'s, downstream.
    assert_eq!(fence(&make_link(&home, addrs(t_correspondence())), other), None);
    assert_eq!(fence(&emit(&home, t_correspondence()), other), None);
    assert_eq!(fence(&edit_link(&home, addrs(t_correspondence())), other), None);
    // …and the owner of one home of an edit's two is no owner of both.
    let straddling = Op::EditLink {
        original: home.clone(),
        successor: SuccessorSpec { from: Vec::new().into(), to: Vec::new().into(), ty: addrs(t_correspondence()) },
        d_s: home.clone(),
        d_a: other_home.clone(),
    };
    assert_eq!(fence(&straddling, maker), None, "an edit naming another's home: `not_owner` downstream");
    // The parent is no class, alone or covering its subtype.
    assert_eq!(fence(&make_link(&home, addrs(&parent)), maker), None, "the parent counterpart");
    assert_eq!(fence(&emit(&home, &parent), maker), None);
    let covering = SlotArg::Addrs(vec![parent.clone(), t_correspondence().clone()]);
    assert_eq!(fence(&make_link(&home, covering), maker), None, "the parent covers the subtype: counterpart's class");
    // The content forms name no class.
    assert_eq!(fence(&make_link(&home, SlotArg::Resolve(Vec::new())), maker), None);
    assert_eq!(fence(&make_link(&home, SlotArg::Spans(vec![subtree_of(t_correspondence().tumbler())])), maker), None);
    // The `replaces` half, through the one producer.
    assert_eq!(fence(&make_link(&home, addrs(t_replaces())), maker), Some(CredentialRefusal::ReplacesNotStandalone));
    assert_eq!(fence(&make_link(&home, addrs(t_replaces())), other), None);
    assert_eq!(CredentialRefusal::CorrespondenceNotStandalone.token(), "correspondence_not_standalone");
    assert_eq!(CredentialRefusal::CorrespondenceNotStandalone.disposition(), skep_febe::Disposition::Permanent);
}

/// Checks the correspondence class's `nullify` cell (PUB-6.64's member; the
/// link-sets design §5.7).
///
/// The class has no writer until the publish shot's lane lands — every door
/// refuses it — so the one link of the class here is STAGED DIRECTLY into
/// the kernel, as a replayed journal frame reaches M7's fold: an M7 record
/// decoded from its own serde shape, with none of M7's write gates between,
/// at the address M3 mints for the maker's draft. The board is CLAIMED
/// through M10 (the ceremony, no head), so entitlement decides the answer:
/// the maker's `nullify` of the record, homed in its draft, answers
/// `nullify_audit_view`; another account's answers nothing — `not_owner`
/// downstream, the ordering pin; and a link typed the parent `counterpart`
/// `3.102`, deposited through `make_link` as any client may, is an ordinary
/// link whose owner's retraction this producer admits.
#[test]
fn a_correspondence_records_nullify_is_refused_to_its_owner_and_falls_through_for_a_stranger() {
    use serde_json::json;
    use skep_engine::types::t_correspondence;
    use skep_links::LinkRec;

    use crate::auth::CredentialLock;

    let board = TwoAccounts::open();
    let (maker_id, maker) = board.maker;
    let (other_id, _) = board.other;
    board.claim();

    // The parent-typed link, through the door every client has.
    let draft = board.draft.as_str();
    let counterpart = exec(
        &board.febe,
        maker,
        json!({"op": "make_link", "home": draft, "from": {"addrs": []}, "to": {"addrs": []},
               "ty": {"addrs": ["1.1.0.1.0.1.0.3.102"]}}),
    );
    // The correspondence record, staged directly: M3's mint for the draft's
    // link subspace, then M7's deposit record decoded from its serde shape —
    // `LinkRec` being `#[non_exhaustive]`, no crate but M7 builds one by
    // literal.
    let draft_addr = crate::codec::wire_address(draft).expect("the draft's address");
    let ispan = addr_of(&[1, 0, 1, 0, 65, 0, 1, 1]);
    let member = addr_of(&[1, 0, 1, 0, 1, 1, 0, 1, 1]);
    let value = Link::triple(enc([&ispan]), enc([&member]), enc([t_correspondence()]));
    let (record, _) = board
        .engine
        .kernel()
        .transact(&[], |stg| {
            let (addr, m3rec) = stg.working().m3().mint_link(&draft_addr).expect("a registered draft mints a link");
            stg.push(skep_engine::Record::Namespace(m3rec));
            let raw = json!({"Deposit": {
                "addr": serde_json::to_value(addr.tumbler()).expect("a tumbler serializes"),
                "value": serde_json::to_value(&value).expect("a link serializes"),
            }});
            let rec: LinkRec = serde_json::from_value(raw).expect("M7's record decodes from its own serde shape");
            stg.push(skep_engine::Record::Links(rec));
            Ok::<Address, ()>(addr)
        })
        .expect("the staged deposit commits");

    let snap = board.engine.kernel().snapshot();
    let world = snap.world();
    assert_eq!(world.links().readlink(&record).map(|l| l.type_slot().clone()), Some(enc([t_correspondence()])), "the record stands, typed the class");
    let lock = CredentialLock::new();
    let class_of = |target: &Address, caller: PrincipalId| {
        let op = Op::Nullify { home: draft_addr.clone(), target: target.clone() };
        nullify_refusal(&lock.read(), world, &op, caller)
    };
    assert_eq!(class_of(&record, maker_id), Some(CredentialRefusal::NullifyAuditView), "the owner: PUB-6.64's cell");
    assert_eq!(class_of(&record, other_id), None, "a stranger: nothing here, `not_owner` downstream");
    assert_eq!(class_of(&counterpart, maker_id), None, "the parent counterpart: an ordinary link, its retraction admitted");
    // THE RIDER's CLASS CELL (the link-sets design §5.7 (vi′)): a publication
    // whose `originals` names the record — behind whatever claim the owner
    // may have asserted onto a copy, which the store's plan alone would
    // admit — is refused by the same producer at the entry's index in the
    // rider, `audit_view`, so the record stays active; the counterpart
    // passes, and a stranger's request answers nothing here. The `retract`
    // list is judged first: an entry of each refused names the `retract`
    // list's.
    use crate::auth::policy::{retract_class_refusal, RetractClassRefusal, RetractList};
    let rider = |caller: PrincipalId, originals: Vec<Address>| {
        retract_class_refusal(
            &lock.read(),
            world,
            &publication_retracting(vec![], originals),
            caller,
        )
    };
    assert_eq!(
        rider(maker_id, vec![counterpart.clone(), record.clone()]),
        Some(RetractClassRefusal { list: RetractList::Originals, index: 1, cause: "audit_view" }),
        "the record named in the rider: refused at its entry, the counterpart passing"
    );
    assert_eq!(rider(other_id, vec![record.clone()]), None, "a stranger's rider: nothing here");
    assert_eq!(
        retract_class_refusal(
            &lock.read(),
            world,
            &publication_retracting(vec![record.clone()], vec![record.clone()]),
            maker_id
        ),
        Some(RetractClassRefusal { list: RetractList::Retract, index: 0, cause: "audit_view" }),
        "the retract list is judged ahead of the rider"
    );
    assert!(world.links().is_active(&record), "the record stands: nothing here writes");
}

/// Checks that a file tree's states are permanent where the tree is
/// published, and its owner's to retract where it is private.
///
/// A snapshot, a piece and a link typed at the family's bare parent are one
/// class, asked at the maker's published home and at its private draft: the
/// owner is answered `nullify_audit_view` at the first and nothing at the
/// second, where the link is an ordinary one. A stranger is answered nothing
/// at either, filing from the link's home or from a home of its own, so it
/// meets the store's `not_owner` and is told nothing of the class.
#[test]
fn a_trees_states_are_kept_in_a_published_home_and_retracted_in_a_private_one() {
    let board = TwoAccounts::open();
    board.claim();
    let (maker, other) = (board.maker.0, board.other.0);
    for path in ["31", "31.1", "31.2"] {
        for (home, answer) in
            [(&board.home, Some(CredentialRefusal::NullifyAuditView)), (&board.draft, None)]
        {
            let state = board.typed_link(home, path);
            assert_eq!(
                board.nullify_answer(home, &state, maker),
                answer,
                "3.{path} in {home}: its owner"
            );
            for filed in [home, &board.other_home] {
                assert_eq!(
                    board.nullify_answer(filed, &state, other),
                    None,
                    "3.{path} in {home}: a stranger filing in {filed}"
                );
            }
        }
    }
}

/// Every type at which a judgment or a landing's link is kept: each kind, the
/// parent itself, and a number beneath it that has no row yet.
const JUDGMENTS_AND_LANDINGS_LINKS: [&str; 8] =
    ["63.8", "63.8.1", "63.8.2", "63.8.3", "63.8.4", "67", "67.1", "67.2"];

/// Checks that a judgment and a landing's link are permanent in a published
/// home, and their writer's to retract in a private one.
///
/// Each kind is asked, the bare parent, and a kind that has no number yet
/// (CHANGE-SETS-1087, CHANGE-SETS-1088, CHANGE-SETS-1298). Where the link
/// stands in public its writer is refused wherever the retraction would stand:
/// beside it, in another published document, in a private one. Where it stands
/// in private nothing answers, a retraction filed in public among them. A
/// stranger is answered nothing at either. The links that lead from a change
/// and the kinds beside a judgment are ordinary links in both homes.
#[test]
fn a_judgment_and_a_landings_link_are_kept_in_public_and_retracted_in_private() {
    let board = TwoAccounts::open();
    board.claim();
    let (maker, other) = (board.maker.0, board.other.0);
    let elsewhere = board.mint(true);
    for (path, kept) in JUDGMENTS_AND_LANDINGS_LINKS
        .map(|path| (path, true))
        .into_iter()
        .chain(["66", "66.1", "66.2", "63", "63.1", "63.7", "63.9", "68"].map(|path| (path, false)))
    {
        for (home, public) in [(&board.home, true), (&board.draft, false)] {
            let link = board.typed_link(home, path);
            let answer = (kept && public).then_some(CredentialRefusal::NullifyAuditView);
            for filed in [&board.home, &elsewhere, &board.draft] {
                assert_eq!(
                    board.nullify_answer(filed, &link, maker),
                    answer,
                    "3.{path} in {home}: its writer filing in {filed}"
                );
            }
            for filed in [home, &board.other_home] {
                assert_eq!(
                    board.nullify_answer(filed, &link, other),
                    None,
                    "3.{path} in {home}: a stranger filing in {filed}"
                );
            }
        }
    }
}

/// Checks that a client is told of a type what the refusal does with it.
///
/// Each type is asked of [`keeps_in_public`] and, by its writer, of the
/// refusal at a link of it in a published home: the two agree at a judgment
/// and at a landing's links, at each kind, the parent and a kind with no
/// number yet, and at the types beside them (CHANGE-SETS-1417).
#[test]
fn what_a_client_is_told_of_a_type_is_what_the_refusal_does() {
    let board = TwoAccounts::open();
    board.claim();
    let ask = |path: &str| {
        keeps_in_public(&crate::codec::wire_address(&format!("1.1.0.1.0.1.0.3.{path}")).expect("a type"))
    };
    for path in JUDGMENTS_AND_LANDINGS_LINKS {
        assert!(ask(path), "3.{path} is kept");
    }
    for path in ["66", "66.1", "63", "63.1", "5", "14", "28", "56", "64", "65.1", "27.1"] {
        assert!(!ask(path), "3.{path} is not");
    }
    for path in JUDGMENTS_AND_LANDINGS_LINKS.into_iter().chain(["66.1", "63.1", "5", "14", "28", "31.1", "42.2", "61", "27.1"]) {
        let home = board.mint(true);
        let link = board.typed_link(&home, path);
        assert_eq!(
            board.nullify_answer(&home, &link, board.maker.0).is_some(),
            ask(path),
            "3.{path}: the answer is the refusal's"
        );
    }
    assert!(!keeps_in_public(&supersedes_type()), "a claim waits on its two ends");
}

/// Checks that a publication's two lists keep a published judgment and a
/// published landing's link as a `nullify` does.
///
/// Each type is named behind an entry that passes, a link that leads from a
/// change: in public it is refused `audit_view` at its own index in `retract`
/// and in the rider, and in private it passes in both.
#[test]
fn a_publication_that_retracts_a_judgment_or_a_landings_link_is_refused_at_the_entry() {
    use crate::auth::policy::{retract_class_refusal, RetractClassRefusal, RetractList};
    use crate::auth::CredentialLock;

    let board = TwoAccounts::open();
    board.claim();
    let lock = CredentialLock::new();
    let judged = |retract: Vec<Address>, originals: Vec<Address>| {
        let op = publication_retracting(retract, originals);
        let snap = board.engine.kernel().snapshot();
        retract_class_refusal(&lock.read(), snap.world(), &op, board.maker.0)
    };
    for published in [true, false] {
        let home = board.mint(published);
        let passes = board.typed_link(&home, "66.1");
        for path in JUDGMENTS_AND_LANDINGS_LINKS {
            let link = board.typed_link(&home, path);
            let refused = |list: RetractList| {
                published.then_some(RetractClassRefusal { list, index: 1, cause: "audit_view" })
            };
            let entries = || vec![passes.clone(), link.clone()];
            assert_eq!(
                judged(entries(), vec![]),
                refused(RetractList::Retract),
                "3.{path}, published {published}: `retract`"
            );
            assert_eq!(
                judged(vec![], entries()),
                refused(RetractList::Originals),
                "3.{path}, published {published}: `originals`"
            );
        }
    }
}

/// Checks that a tree's names are permanent where their published home holds
/// a snapshot, and nowhere else.
///
/// Each kind of name — a path, a mode's value, a symlink — is asked in eight
/// homes of the maker's. It is refused where the home is published and holds a
/// snapshot, one typed at the family's bare parent, or one its owner
/// retracted before the class was asked, which stands in the home still. It
/// is an ordinary link where the published home holds no state, though the
/// homes beside it do; where it holds a piece alone, a part of a state no link
/// of the home names; where it holds a tree's designation alone; and in a
/// private home, whatever that holds.
#[test]
fn a_trees_names_are_kept_only_where_their_published_home_holds_a_snapshot() {
    let board = TwoAccounts::open();
    board.claim();
    let (maker, other) = (board.maker.0, board.other.0);

    let holding = |published: bool, states: &[&str]| {
        let home = board.mint(published);
        for path in states {
            board.typed_link(&home, path);
        }
        home
    };
    let retracted = holding(true, &[]);
    let snapshot = board.typed_link(&retracted, "31.1");
    exec(
        &board.febe,
        board.maker.1,
        serde_json::json!({"op": "nullify", "home": retracted, "target": snapshot.to_string()}),
    );
    for (home, kept, what) in [
        (holding(true, &["31.1"]), true, "a snapshot"),
        (holding(true, &["31"]), true, "a state typed at the parent"),
        (holding(true, &["31.2", "31.1"]), true, "a piece, then a snapshot"),
        (retracted, true, "a snapshot retracted before"),
        (holding(true, &[]), false, "no state, other homes holding one"),
        (holding(true, &["31.2"]), false, "a piece alone"),
        (holding(true, &["28"]), false, "a designation alone"),
        (holding(false, &["31.1"]), false, "a snapshot, the home private"),
    ] {
        let answer = || kept.then_some(CredentialRefusal::NullifyAuditView);
        for path in ["27.1", "27.2.1", "27.3"] {
            let name = board.typed_link(&home, path);
            assert_eq!(
                board.nullify_answer(&home, &name, maker),
                answer(),
                "3.{path} beside {what}: its owner"
            );
            assert_eq!(
                board.nullify_answer(&home, &name, other),
                None,
                "3.{path} beside {what}: a stranger"
            );
        }
    }
}

/// Checks that a publication's two lists judge a file tree's links as a
/// `nullify` does.
///
/// A snapshot, a piece and a name beside the snapshot, each behind an entry
/// that passes, are refused `audit_view` at their own index in `retract` and
/// in the rider, where the tree is published. The same three of a private
/// tree pass in both lists.
#[test]
fn a_publication_that_retracts_a_trees_states_or_names_is_refused_at_the_entry() {
    use crate::auth::policy::{retract_class_refusal, RetractClassRefusal, RetractList};
    use crate::auth::CredentialLock;

    let board = TwoAccounts::open();
    board.claim();
    let lock = CredentialLock::new();
    let judged = |retract: Vec<Address>, originals: Vec<Address>| {
        let op = publication_retracting(retract, originals);
        let snap = board.engine.kernel().snapshot();
        retract_class_refusal(&lock.read(), snap.world(), &op, board.maker.0)
    };
    for published in [true, false] {
        let tree = board.mint(published);
        let designation = board.typed_link(&tree, "28");
        for path in ["31.1", "31.2", "27.1"] {
            let link = board.typed_link(&tree, path);
            let refused = |list: RetractList| {
                published.then_some(RetractClassRefusal { list, index: 1, cause: "audit_view" })
            };
            let entries = || vec![designation.clone(), link.clone()];
            assert_eq!(
                judged(entries(), vec![]),
                refused(RetractList::Retract),
                "3.{path}, published {published}: `retract`"
            );
            assert_eq!(
                judged(vec![], entries()),
                refused(RetractList::Originals),
                "3.{path}, published {published}: `originals`"
            );
        }
    }
}

/// Checks that a tree's designation is its owner's to retract, beside a
/// snapshot in the same published home.
///
/// The designation is of neither class, whatever the home holds: its
/// retraction takes the tree off its owner's listing, and changes no state
/// and no name. The snapshot beside it, asked by the same caller, is refused.
#[test]
fn a_trees_designation_is_retracted_beside_a_snapshot() {
    let board = TwoAccounts::open();
    board.claim();
    let snapshot = board.typed_link(&board.home, "31.1");
    let designation = board.typed_link(&board.home, "28");
    let answer = |target: &Address| board.nullify_answer(&board.home, target, board.maker.0);
    assert_eq!(answer(&designation), None, "the designation: an ordinary link");
    assert_eq!(
        answer(&snapshot),
        Some(CredentialRefusal::NullifyAuditView),
        "the snapshot beside it"
    );
}

/// Checks the two types the look for a snapshot asks for.
///
/// They are the kind `snapshot`, read off the vocabulary's table by its name,
/// and its family's parent, the engine's pin: the two addresses are spelled
/// out here, so a row renumbered or a name moved to another kind fails here.
/// The piece is neither.
#[test]
fn the_look_for_a_snapshot_asks_for_the_kind_and_its_parent() {
    let snapshot = addr_of(&[1, 1, 0, 1, 0, 1, 0, 3, 31, 1]);
    let parent = addr_of(&[1, 1, 0, 1, 0, 1, 0, 3, 31]);
    assert_eq!(snapshot_type(), snapshot);
    assert_eq!(*SNAPSHOT_TYPES, [enc([&snapshot]), enc([&parent])]);
}

/// Checks that PUB-2.15's projection is address arithmetic and total.
///
/// A version member answers its document, a document answers itself, a
/// member of a member peels to the same document — and off the document
/// tier the arithmetic changes nothing (an account has no document field;
/// an element's field is its document's own). The projection the gate
/// reads is M5's, so this pins the one spelling the daemon shares with the
/// write path.
#[test]
fn a_version_member_projects_to_its_document() {
    let doc = addr_of(&[1, 0, 1, 0, 1]);
    assert_eq!(trunk_of(&doc), doc, "a document is its own trunk");
    assert_eq!(trunk_of(&addr_of(&[1, 0, 1, 0, 1, 1])), doc, "a version");
    assert_eq!(trunk_of(&addr_of(&[1, 0, 1, 0, 1, 1, 2])), doc, "a version of a version");
    let acct = addr_of(&[1, 0, 1]);
    assert_eq!(trunk_of(&acct), acct);
    let element = addr_of(&[1, 0, 1, 0, 1, 0, 1, 1]);
    assert_eq!(trunk_of(&element), element);
}

/// Checks the write path's input as wired.
///
/// Every pinned class address classifies to its own arm, the credential
/// kinds answer through the same input as `kind_of` does, the edition
/// class is *no* class (PUB-6.32 — its owner's retraction is admitted),
/// and a content span is nothing. The wiring itself — the `LazyLock`
/// constructing without the prefix-free assertion firing — is what the
/// first call proves.
#[test]
fn the_write_path_input_recognizes_every_pinned_class() {
    let types = write_types();
    let unit = |a: &Address| vec![subtree_of(a.tumbler())];
    assert_eq!(
        types.target_class(&unit(t_enroll())),
        Some(TargetClass::Credential(CredentialKind::Enroll))
    );
    assert_eq!(types.target_class(&unit(t_grant())), Some(TargetClass::Grant));
    for (class, addr) in [
        (AuditClass::SuccessorOf, t_successor_of()),
        (AuditClass::DelegatorEndorsement, t_endorse()),
        (AuditClass::ConsumptionMarker, t_consumption_marker()),
        (AuditClass::JournalDesignation, t_journal_designation()),
        (AuditClass::RailRecord, t_rail_record()),
        (AuditClass::StewardClassification, t_steward_classification()),
        (AuditClass::Replaces, t_replaces()),
        (AuditClass::Binding, t_binding()),
        (AuditClass::TakedownRecord, t_takedown()),
        (AuditClass::PolicyLink, t_policy_link()),
        (AuditClass::Supersession, &supersedes_type()),
        (AuditClass::Correspondence, t_correspondence()),
        (AuditClass::TreeState, t_tree_state()),
        (AuditClass::TreeName, t_file_metadata()),
        (AuditClass::Judgment, t_judgment()),
        (AuditClass::LandingLink, t_landing_link()),
    ] {
        assert_eq!(
            types.target_class(&unit(addr)),
            Some(TargetClass::AuditView(class)),
            "{} is {class:?}",
            addr.tumbler()
        );
    }
    // The correspondence class is a subtype row under counterpart `3.102`
    // (the link-sets design §5.7): the parent is no class — an ordinary type
    // a picker lists, its owner's retraction admitted.
    assert_eq!(types.target_class(&unit(&addr_of(&[1, 1, 0, 1, 0, 1, 0, 3, 102]))), None);
    // The supersession class's address is M7's reserved ghost tumbler,
    // read from M7 and spelled here only to pin the reading: a stored
    // claim's type slot is exactly that class.
    assert_eq!(supersedes_type(), addr_of(&[1, 1, 0, 1, 0, 1, 0, 1, 4]));
    let claim = skep_links::supersession_claim(
        &addr_of(&[1, 0, 1, 0, 1, 0, 2, 1]),
        &addr_of(&[1, 0, 1, 0, 1, 0, 2, 2]),
    );
    assert_eq!(
        types.target_class(claim.type_slot()),
        Some(TargetClass::AuditView(AuditClass::Supersession))
    );
    // The registry's subtype rows are their kinds' members by prefix
    // (REG-1.21); the endpoint is no class at all (REG-1.11, REG-1.46).
    for (class, addr) in [
        (AuditClass::TakedownRecord, skep_engine::types::t_takedown_lifted()),
        (AuditClass::PolicyLink, skep_engine::types::t_disavowal()),
        (AuditClass::PolicyLink, skep_engine::types::t_succession_policy()),
    ] {
        assert_eq!(types.target_class(&unit(addr)), Some(TargetClass::AuditView(class)));
    }
    assert_eq!(types.target_class(&unit(skep_engine::types::t_endpoint())), None);
    // A file tree's kinds are their families' members by the same rule: a
    // snapshot and a piece, a path, a mode's value and a symlink. The tree's
    // designation is under neither parent.
    for (class, path) in [
        (AuditClass::TreeState, &[31, 1][..]),
        (AuditClass::TreeState, &[31, 2]),
        (AuditClass::TreeName, &[27, 1]),
        (AuditClass::TreeName, &[27, 2, 1]),
        (AuditClass::TreeName, &[27, 3]),
    ] {
        let kind = addr_of(&[&[1, 1, 0, 1, 0, 1, 0, 3], path].concat());
        assert_eq!(
            types.target_class(&unit(&kind)),
            Some(TargetClass::AuditView(class)),
            "3.{path:?}"
        );
    }
    assert_eq!(types.target_class(&unit(&addr_of(&[1, 1, 0, 1, 0, 1, 0, 3, 28]))), None);
    // The edition class (3.14) is read under the active view: no class.
    assert_eq!(types.target_class(&unit(skep_engine::types::t_edition())), None);
    // A content I-span names nothing here either.
    let content = subtree_of(addr_of(&[1, 0, 1, 0, 1, 0, 1, 1]).tumbler());
    assert_eq!(types.target_class(&[content]), None);
    // A subtype by prefix is its class's member (L10): `endorse.trust`.
    let trust = addr_of(&[1, 1, 0, 1, 0, 1, 0, 3, 42, 2]);
    assert_eq!(
        types.target_class(&unit(&trust)),
        Some(TargetClass::AuditView(AuditClass::DelegatorEndorsement))
    );
}

/// Checks the supersession claim's two keys (PUB-6.64; skep #677).
///
/// The board is built through M10 alone and left unclaimed, where
/// [`nullify_refusal`] answers a class's token to every caller, so the
/// class decision is read bare. A claim in its maker's private notes is a
/// member where its `new` is homed in a published document and its `old`
/// is the maker's own: an ordinary link in the maker's account, or a
/// credential whose subject is the maker's account wherever it is homed —
/// the genesis a first rotation's trail names, in another account's doc 1.
/// The same claim over another account's ordinary link is an ordinary
/// link, and so is one over a credential naming another account, in the
/// maker's own home as anywhere, and one whose `new` is private. The keys
/// are facts of the claim: the maker and another account asking get one
/// answer.
#[test]
fn a_supersession_claim_is_a_member_only_over_its_makers_own_old() {
    use serde_json::json;

    use crate::auth::CredentialLock;

    let board = TwoAccounts::open();
    let (engine, febe) = (&board.engine, &board.febe);
    let exec = |sid, frame: serde_json::Value| -> Address { exec(febe, sid, frame) };
    let (maker_id, maker) = board.maker;
    let (other_id, other) = board.other;
    // Each account's home, born published; the maker's private notes.
    let (home, other_home, notes) = (board.home.clone(), board.other_home.clone(), board.draft.clone());
    let link = |sid, doc: &str, n: u32| -> String {
        exec(
            sid,
            json!({"op": "make_link", "home": doc, "from": {"addrs": []},
                   "to": {"addrs": []}, "ty": {"addrs": [format!("{doc}.0.3.6.{n}")]}}),
        )
        .to_string()
    };
    // An enroll-typed link naming `subject`: the class is its type slot's,
    // so the record atom a deposit's `from` names is left out.
    let credential = |sid, doc: &str, subject: &str| -> String {
        exec(
            sid,
            json!({"op": "make_link", "home": doc, "from": {"addrs": []},
                   "to": {"addrs": [subject]}, "ty": {"addrs": [t_enroll().to_string()]}}),
        )
        .to_string()
    };
    let own_old = link(maker, &notes, 1);
    let published_new = link(maker, &home, 2);
    let private_new = link(maker, &notes, 3);
    let foreign_old = link(other, &other_home, 4);
    // The maker's genesis as its registrar would home it, in another
    // account's doc 1; a credential the maker filed for another account in
    // its own; one naming the maker in its own.
    let makers_genesis = credential(other, &other_home, "1.0.1");
    let others_credential = credential(maker, &home, "1.0.2");
    let makers_credential = credential(maker, &home, "1.0.1");
    let claim = |old: &str, new: &str| {
        exec(maker, json!({"op": "assert_sup", "home": notes, "old": old, "new": new}))
    };
    let own = claim(&own_old, &published_new);
    let over_another = claim(&foreign_old, &published_new);
    let private = claim(&own_old, &private_new);
    let over_makers_genesis = claim(&makers_genesis, &published_new);
    let over_others_credential = claim(&others_credential, &published_new);
    let over_makers_credential = claim(&makers_credential, &published_new);

    let snap = engine.kernel().snapshot();
    let world = snap.world();
    assert!(world.identity().claimant().is_none(), "the premise: unclaimed, every caller told");
    let notes = crate::codec::wire_address(&notes).expect("the notes' address");
    let lock = CredentialLock::new();
    for caller in [maker_id, other_id] {
        let class_of = |target: &Address| {
            let op = Op::Nullify { home: notes.clone(), target: target.clone() };
            nullify_refusal(&lock.read(), world, &op, caller)
        };
        let member = |why: &str| format!("{caller:?}: {why}, a published `new`: a member");
        let audit_view = Some(CredentialRefusal::NullifyAuditView);
        assert_eq!(class_of(&own), audit_view, "{}", member("the maker's own `old`"));
        assert_eq!(
            class_of(&over_makers_genesis),
            audit_view,
            "{}",
            member("a credential naming the maker, homed in another's doc 1")
        );
        assert_eq!(
            class_of(&over_makers_credential),
            audit_view,
            "{}",
            member("a credential naming the maker, homed in its own")
        );
        let ordinary = |why: &str| format!("{caller:?}: {why}: an ordinary link");
        assert_eq!(class_of(&over_another), None, "{}", ordinary("another's `old`"));
        assert_eq!(class_of(&private), None, "{}", ordinary("a private `new`"));
        assert_eq!(
            class_of(&over_others_credential),
            None,
            "{}",
            ordinary("a credential naming another account, homed in the maker's own")
        );
    }
}

/// Three accounts for the well-known mint's cells, the third holding nothing.
///
/// [`TwoAccounts`]' board with a third bootstrap-delegated account `1.0.3`,
/// principal 902's, which holds no document: the answer is the board, that
/// account and its principal.
fn a_board_with_a_homeless_account() -> (TwoAccounts, Address, PrincipalId) {
    let board = TwoAccounts::open();
    let homeless_id = PrincipalId(902);
    let boot = board.febe.bootstrap_session();
    let homeless = exec(
        &board.febe,
        boot,
        serde_json::json!({"op": "delegate", "new_prefix": "1.0.3", "new_id": homeless_id.0}),
    );
    (board, homeless, homeless_id)
}

/// Checks the well-known creation's door on an unclaimed board (the mailbox
/// design §2, §3).
///
/// At every slot alike — the mailbox's, the bio's, the link page's and the
/// policy document's. Through the whole admission, on a board where the
/// pre-claim gate answers
/// `claim_first` to every write it does not know: a mint naming the system
/// account answers `system_account_no_well_known`, permanent, whoever names
/// it — an account holder, the owner of an account with no document, the
/// system principal itself; the owner of the account that holds no document,
/// naming it, answers `mint_home_first`; and the mint slot answers nothing
/// to the maker naming its own account, which holds its home, or to a
/// stranger naming the empty account, so each meets the gate's `claim_first`
/// — the stranger told nothing of the account, whom M10's store answers
/// `not_owner` with nothing committed. The producer alone answers nothing
/// either for the address of no registered account, asked by the principal
/// that owns the space it names, or for any other op.
#[test]
fn the_well_known_mints_door_answers_its_two_tokens_ahead_of_the_pre_claim_gate() {
    use skep_febe::{Disposition, RejectCode, Request, Response};
    use skep_namespace::{WellKnownSlot, SYSTEM_PRINCIPAL};

    use crate::auth::CredentialLock;

    let (board, homeless, homeless_id) = a_board_with_a_homeless_account();
    let snap = board.engine.kernel().snapshot();
    let world = snap.world();
    assert!(world.identity().claimant().is_none(), "the premise: unclaimed");
    assert!(
        world.m3().is_registered_account(&homeless) && !world.m3().has_documents(&homeless),
        "the premise: registered, and holding no document"
    );
    let lock = CredentialLock::new();
    let (maker, other) = (board.maker.0, board.other.0);
    let own = addr_of(&[1, 0, 1]);
    let no_well_known = CredentialRefusal::SystemAccountNoWellKnown;
    assert_eq!(no_well_known.token(), "system_account_no_well_known");
    assert_eq!(no_well_known.disposition(), Disposition::Permanent);
    let unregistered = addr_of(&[1, 0, 9]);
    assert!(
        world.m3().is_effective_owner(BOOTSTRAP_PRINCIPAL, &unregistered),
        "the premise: the bootstrap principal owns the space"
    );
    for slot in WellKnownSlot::ALL {
        let mint = |account: &Address| Op::CreateWellKnownDocument { account: account.clone(), slot };
        let admission = |account: &Address, caller: PrincipalId| {
            plain_admission(&lock.read(), world, &mint(account), caller, None, None)
        };
        let door = |account: &Address, caller: PrincipalId| {
            well_known_mint_refusal(&lock.read(), world, &mint(account), caller)
        };

        // The system account: its token, whoever names it.
        for caller in [maker, other, homeless_id, SYSTEM_PRINCIPAL, BOOTSTRAP_PRINCIPAL] {
            assert_eq!(
                admission(&system_account(), caller),
                Err(no_well_known.clone()),
                "{slot:?}: {caller:?} naming the system account"
            );
        }
        // An account with no document: its owner is told to mint the home
        // first.
        assert_eq!(
            admission(&homeless, homeless_id),
            Err(CredentialRefusal::MintHomeFirst),
            "{slot:?}: the owner of an account holding no document"
        );
        // An account holding its home: the mint slot passes, and the
        // pre-claim gate's wildcard answers.
        assert_eq!(door(&own, maker), None, "{slot:?}: the owner of an account holding its home");
        assert_eq!(
            admission(&own, maker),
            Err(CredentialRefusal::ClaimFirst),
            "{slot:?}: an unclaimed board admits no well-known creation"
        );
        // A stranger naming the empty account: nothing here, so the answer
        // is the one a stranger naming a full account meets — and
        // `not_owner` is the store's.
        for stranger in [maker, other] {
            assert_eq!(
                door(&homeless, stranger),
                None,
                "{slot:?}: {stranger:?} naming another's empty account"
            );
            assert_eq!(
                admission(&homeless, stranger),
                admission(&own, other),
                "{slot:?}: {stranger:?}: the answer tells nothing of the account"
            );
        }
        let before = board.febe.log_position();
        match board.febe.execute(board.other.1, Request::from(mint(&homeless))) {
            Response::Rejected(rej) => assert_eq!(rej.code, RejectCode::NotOwner, "{slot:?}: {rej:?}"),
            other => panic!("{slot:?}: a stranger's creation is refused: {other:?}"),
        }
        assert_eq!(board.febe.log_position(), before, "the refusal commits nothing");
        // The address of no registered account: the store's
        // `not_an_account`, never `mint_home_first`.
        assert_eq!(
            door(&unregistered, BOOTSTRAP_PRINCIPAL),
            None,
            "{slot:?}: an unregistered account"
        );
    }
    // Every other op is another producer's.
    let fork = Op::Fork { published: None };
    assert_eq!(
        well_known_mint_refusal(&lock.read(), world, &fork, homeless_id),
        None,
        "a fork is mint-first's"
    );
}

/// Checks the well-known creation's door on a claimed board (the mailbox
/// design §2, §3; PUB-6.43).
///
/// The board claimed by the maker through M10. At every slot the system
/// account's token answers as on the unclaimed board, whoever names it, and
/// the owner of the account holding no document answers `mint_home_first`.
/// Where the mint slot answers nothing the board-state pair reads the slot's
/// own state. The mailbox is private, so the publish-class gate stands aside:
/// a bare session's creation is admitted with nothing for its marker slot, as
/// a `stage` is, and a signed session's too, an `attest` it presents dropped
/// unverified — M10 then mints the mailbox at slot 2. The bio, the link page
/// and the policy document are created published, so their creation is
/// publish-class for the account's owner: a bare session answers
/// `signed_session_required`, and a signed one reaches the write-path check,
/// which on this board, where no head is written, answers
/// `attestation_invalid:board_unavailable` ahead of asking for the member. A
/// stranger naming another's account is told nothing here at any slot, and
/// M10's store answers `not_owner`.
#[test]
fn a_claimed_board_reads_the_slots_own_state_and_keeps_the_two_tokens_at_every_slot() {
    use skep_febe::{RejectCode, Request, Response};
    use skep_identity::Fingerprint;
    use skep_kernel::Attestation;
    use skep_namespace::{mailbox_address, WellKnownSlot, SYSTEM_PRINCIPAL};

    use crate::auth::policy::AttestFault;
    use crate::auth::CredentialLock;

    let (board, homeless, homeless_id) = a_board_with_a_homeless_account();
    board.claim();
    let snap = board.engine.kernel().snapshot();
    let world = snap.world();
    let lock = CredentialLock::new();
    let (maker, other) = (board.maker.0, board.other.0);
    let own = addr_of(&[1, 0, 1]);
    // A signed session's two marks, as the gate reads them: the key that
    // opened it, by fingerprint, and the member a frame presented.
    let key = Fingerprint::parse_hex(&"07".repeat(32)).expect("a fingerprint's hex");
    let presented = || Attestation::new(1, vec![0xA5; 8]).expect("a tag over a blob");

    for slot in WellKnownSlot::ALL {
        let mint = |account: &Address| Op::CreateWellKnownDocument { account: account.clone(), slot };
        let admission = |account: &Address, caller: PrincipalId| {
            plain_admission(&lock.read(), world, &mint(account), caller, None, None)
        };
        let signed = |account: &Address, caller: PrincipalId, attest: Option<Attestation>| {
            plain_admission(&lock.read(), world, &mint(account), caller, Some(&key), attest)
        };

        for caller in [maker, other, homeless_id, SYSTEM_PRINCIPAL] {
            assert_eq!(
                admission(&system_account(), caller),
                Err(CredentialRefusal::SystemAccountNoWellKnown),
                "{slot:?}: {caller:?} naming the system account"
            );
            assert_eq!(
                signed(&system_account(), caller, Some(presented())),
                Err(CredentialRefusal::SystemAccountNoWellKnown),
                "{slot:?}: {caller:?} naming the system account, signed"
            );
        }
        assert_eq!(
            admission(&homeless, homeless_id),
            Err(CredentialRefusal::MintHomeFirst),
            "{slot:?}: the owner of an account holding no document"
        );
        assert_eq!(
            signed(&homeless, homeless_id, Some(presented())),
            Err(CredentialRefusal::MintHomeFirst),
            "{slot:?}: the same owner in a signed session: the home first, whatever it signs"
        );
        if slot.born_published() {
            assert_eq!(
                admission(&own, maker),
                Err(CredentialRefusal::SignedSessionRequired),
                "{slot:?}: the owner, bare: a published creation is publish-class"
            );
            for attest in [None, Some(presented())] {
                assert_eq!(
                    signed(&own, maker, attest),
                    Err(CredentialRefusal::AttestationInvalid(AttestFault::BoardUnavailable)),
                    "{slot:?}: the owner, signed: the write-path check is reached"
                );
            }
        } else {
            assert_eq!(
                admission(&own, maker),
                Ok(None),
                "{slot:?}: the owner, bare: admitted, its marker slot empty"
            );
            for attest in [None, Some(presented())] {
                assert_eq!(
                    signed(&own, maker, attest),
                    Ok(None),
                    "{slot:?}: the owner, signed: admitted, an `attest` dropped unverified"
                );
            }
        }
        for attest in [None, Some(presented())] {
            assert_eq!(admission(&homeless, other), Ok(None), "{slot:?}: a stranger, bare");
            assert_eq!(
                signed(&homeless, other, attest),
                Ok(None),
                "{slot:?}: a stranger: nothing here, `not_owner` downstream"
            );
        }
        match board.febe.execute(board.other.1, Request::from(mint(&homeless))) {
            Response::Rejected(rej) => assert_eq!(rej.code, RejectCode::NotOwner, "{slot:?}: {rej:?}"),
            other => panic!("{slot:?}: a stranger's creation is refused: {other:?}"),
        }
    }

    let mailbox = Op::CreateWellKnownDocument { account: own.clone(), slot: WellKnownSlot::Mailbox };
    match board.febe.execute(board.maker.1, Request::from(mailbox)) {
        Response::AckAddr { addr, .. } => {
            assert_eq!(Some(addr), mailbox_address(&own), "the mailbox, at slot 2")
        }
        other => panic!("the owner's mint is acked: {other:?}"),
    }
}

/// Checks that a minting `publish` into an empty account is refused
/// `mint_home_first` (PUB-1.18, PUB-8.22; the mailbox design §3).
///
/// A `publish` at its mint form mints its edition under the account it
/// names, through the bare mint, so on an account holding no document that
/// edition would be the account's doc 1, minted with no mailbox beside it:
/// the mint class refuses it, in `well_known_mint_refusal`'s form, keyed on
/// the request's account. On [`a_board_with_a_homeless_account`]'s
/// unclaimed board: the empty account's owner is refused `mint_home_first`
/// by the producer and by the whole admission, the mint slot standing ahead
/// of the pre-claim gate's `claim_first`; a caller who does not own the
/// account — the maker, the bootstrap principal above it — falls through
/// and is answered what a stranger naming a full account is; the address of
/// no registered account, asked by the principal owning its space, falls
/// through to the store's own answer; and the document form names no
/// account and is the producer's never. Once the owner has minted its home
/// through `create_new_document` the same request answers `None` here.
#[test]
fn a_minting_publish_into_an_empty_account_is_refused_mint_home_first() {
    use skep_arrangement::Shot;
    use skep_links::{PublishDeposits, PublishTarget};

    use crate::auth::CredentialLock;

    let (board, homeless, homeless_id) = a_board_with_a_homeless_account();
    let lock = CredentialLock::new();
    let publish = |target: PublishTarget| Op::Publish {
        target,
        shot: Shot { base: None, draft: None, also: vec![], keep_base: false, ispans: vec![], stretches: Vec::new() },
        places: vec![],
        also_places: vec![],
        deposits: PublishDeposits::default(),
    };
    let mint = |account: &Address| publish(PublishTarget::Mint { account: account.clone() });
    let own = addr_of(&[1, 0, 1]);

    let snap = board.engine.kernel().snapshot();
    let world = snap.world();
    assert!(world.identity().claimant().is_none(), "the premise: unclaimed");
    assert!(
        world.m3().is_registered_account(&homeless) && !world.m3().has_documents(&homeless),
        "the premise: registered, and holding no document"
    );
    let door = |account: &Address, caller: PrincipalId| {
        mint_home_refusal(&lock.read(), world, &mint(account), caller)
    };
    let admission = |op: &Op, caller: PrincipalId| {
        plain_admission(&lock.read(), world, op, caller, None, None)
    };
    assert_eq!(door(&homeless, homeless_id), Some(CredentialRefusal::MintHomeFirst), "the owner");
    assert_eq!(
        admission(&mint(&homeless), homeless_id),
        Err(CredentialRefusal::MintHomeFirst),
        "the mint slot answers ahead of the pre-claim gate"
    );
    for stranger in [board.maker.0, BOOTSTRAP_PRINCIPAL] {
        assert_eq!(door(&homeless, stranger), None, "{stranger:?}: not the account's owner");
        assert_eq!(
            admission(&mint(&homeless), stranger),
            admission(&mint(&own), board.other.0),
            "{stranger:?}: the answer tells nothing of the account"
        );
    }
    let unregistered = addr_of(&[1, 0, 9]);
    assert!(world.m3().is_effective_owner(BOOTSTRAP_PRINCIPAL, &unregistered), "the premise");
    assert_eq!(door(&unregistered, BOOTSTRAP_PRINCIPAL), None, "no registered account");
    assert_eq!(door(&own, board.maker.0), None, "an account holding its home");
    let at_the_document = publish(PublishTarget::Document(addr_of(&[1, 0, 1, 0, 1])));
    assert_eq!(
        mint_home_refusal(&lock.read(), world, &at_the_document, homeless_id),
        None,
        "the document form names no account"
    );

    // The owner mints its home: the same request is the producer's no more.
    let sid = board.febe.open_session(homeless_id);
    exec(
        &board.febe,
        sid,
        serde_json::json!({"op": "create_new_document", "account": homeless.to_string()}),
    );
    let snap = board.engine.kernel().snapshot();
    assert!(snap.world().m3().has_documents(&homeless), "the premise: the home stands");
    assert_eq!(
        mint_home_refusal(&lock.read(), snap.world(), &mint(&homeless), homeless_id),
        None,
        "an account holding its home"
    );
}

/// Checks the registrar's gate on `register_node` (REG-2.1).
///
/// Through the whole admission, on [`TwoAccounts`]' board. Unclaimed, the
/// pre-claim gate answers `claim_first` to every caller, bare and signed.
/// Claimed by the maker, with a keyless account delegated beneath the
/// maker's: the maker's own principal is admitted in a signed session under
/// each key of its set, the anchor and the device key alike, with nothing
/// for the marker slot and a presented `attest` dropped; a bare session
/// answers `signed_session_required` whatever its principal, the maker's
/// own included; and a signed session of any other principal answers
/// `not_registrar`, permanent — the other account's, and the two the
/// maker's own keys open, the bootstrap principal's and the keyless
/// sub-account's, under a key of the claimant's set as under any other. A
/// bare `delegate` from the bootstrap principal beside them stays outside
/// the gate.
#[test]
fn register_node_is_admitted_to_the_registrars_signed_session_alone() {
    use skep_febe::Disposition;

    use crate::auth::CredentialLock;

    let board = TwoAccounts::open();
    let lock = CredentialLock::new();
    let (maker, other) = (board.maker.0, board.other.0);
    let node = Op::RegisterNode { addr: addr_of(&[1, 9]).tumbler().clone() };
    let foreign = Fingerprint::parse_hex(&"ab".repeat(32)).expect("a fingerprint");

    // Unclaimed: the board has no registrar, so no session admits a node.
    {
        let snap = board.engine.kernel().snapshot();
        let world = snap.world();
        assert!(world.identity().claimant().is_none(), "the premise: unclaimed");
        for caller in [maker, other, BOOTSTRAP_PRINCIPAL] {
            for signer in [None, Some(&foreign)] {
                assert_eq!(
                    plain_admission(&lock.read(), world, &node, caller, signer, None),
                    Err(CredentialRefusal::ClaimFirst),
                    "unclaimed: {caller:?}, signed: {}",
                    signer.is_some()
                );
            }
        }
    }

    board.claim();
    let sub_id = PrincipalId(903);
    let sub = exec(
        &board.febe,
        board.maker.1,
        serde_json::json!({"op": "delegate", "new_prefix": "1.0.1.1", "new_id": sub_id.0}),
    );
    let snap = board.engine.kernel().snapshot();
    let world = snap.world();
    let claimant = world.identity().claimant().expect("the premise: claimed").clone();
    assert_eq!(
        world.m3().principal_prefix(maker),
        Some(&claimant),
        "the premise: the maker's account is the claimant"
    );
    assert!(
        world.identity().key_set(&sub).is_empty(),
        "the premise: the account beneath the claimant's holds no key of its own"
    );
    let keys: Vec<(Fingerprint, bool)> =
        world.identity().key_set(&claimant).enrolled().map(|(fp, e)| (*fp, e.anchor)).collect();
    assert_eq!(
        (keys.len(), keys.iter().filter(|(_, anchor)| *anchor).count()),
        (2, 1),
        "the premise: the claimant's set holds an anchor and a device key"
    );
    let admission = |caller: PrincipalId, signer: Option<&Fingerprint>| {
        plain_admission(&lock.read(), world, &node, caller, signer, None)
    };

    // The registrar: the claimant's own principal, under each key of its set.
    for (fp, anchor) in &keys {
        assert_eq!(
            admission(maker, Some(fp)),
            Ok(None),
            "the registrar, signed by its {} key",
            if *anchor { "anchor" } else { "device" }
        );
    }
    // An `attest` presented beside the op is dropped, never verified.
    let presented = Attestation::new(1, vec![0xAB; 8]).expect("a slot value");
    assert_eq!(
        plain_admission(&lock.read(), world, &node, maker, Some(&keys[0].0), Some(presented)),
        Ok(None),
        "the registrar's `register_node` fills no marker slot"
    );

    // A bare session, whatever its principal.
    for caller in [maker, other, sub_id, BOOTSTRAP_PRINCIPAL] {
        assert_eq!(
            admission(caller, None),
            Err(CredentialRefusal::SignedSessionRequired),
            "bare: {caller:?}"
        );
    }

    // A signed session of any principal but the registrar's, under a key of
    // the claimant's set — which opens the bootstrap principal and the
    // keyless sub-account — as under any other.
    let not_registrar = CredentialRefusal::NotRegistrar;
    for caller in [other, sub_id, BOOTSTRAP_PRINCIPAL] {
        for fp in keys.iter().map(|(fp, _)| fp).chain([&foreign]) {
            assert_eq!(
                admission(caller, Some(fp)),
                Err(not_registrar.clone()),
                "signed, not the registrar: {caller:?}"
            );
        }
    }
    assert_eq!(
        (not_registrar.token().as_str(), not_registrar.disposition()),
        ("not_registrar", Disposition::Permanent)
    );

    // `delegate` from the bootstrap principal stays outside the gate.
    let delegate = Op::Delegate {
        new_prefix: addr_of(&[1, 0, 3]).tumbler().clone(),
        new_id: PrincipalId(904),
    };
    assert_eq!(
        plain_admission(&lock.read(), world, &delegate, BOOTSTRAP_PRINCIPAL, None, None),
        Ok(None),
        "a bare `delegate` from the bootstrap principal is admitted"
    );
}

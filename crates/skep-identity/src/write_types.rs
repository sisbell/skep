//! The write path's type-recognition input — PUB-6.30, PUB-6.64.
//!
//! The fold's credential kinds widened by the grants class and PUB-6.64's
//! audit-view classes (PUB-kickoff D3) — the registry's among them: the
//! binding, the takedown record and the policy link with their subtype
//! rows by prefix, and the registration's request rows, answer rows and
//! approval link, each at its own row (REG-1.44, REG-1.46) — and by a file
//! tree's two, its states and its names, and by a judgment and a landing's
//! links, for the one question the write path asks that the fold does not:
//! which refusal a `nullify`'s target class earns. A client's question of the
//! board, whether it keeps a type, is answered off the same input
//! ([`WriteTypes::keeps_in_public`]). It reads the fold's recognition —
//! [`TypeAddrs::kind_of`] and [`single_address`], in `crate::shape` — and
//! changes none of it; nothing here is fold state.

use skep_address::{classify_spans, is_prefix, subtree_of, Address, Span, SpanRel};

use crate::shape::{single_address, CredentialKind, TypeAddrs};

/// PUB-6.64's members, the classes of link a `nullify` is refused at.
///
/// Most are read under the audit view: the publication spec reads such a
/// class's honored state there, so a `nullify` of one clears nothing. The
/// others are read under the active view and stand on a ground of their own,
/// which each says at its arm: a fact of its maker's past act
/// ([`AuditClass::Supersession`], [`AuditClass::Correspondence`]), what
/// a published file tree's later states rest on ([`AuditClass::TreeState`],
/// [`AuditClass::TreeName`]), and what others went by in public
/// ([`AuditClass::Judgment`], [`AuditClass::LandingLink`]).
///
/// The list is the members' list and never the boundary. The next class is
/// one arm here, with its [`AuditClass::requires_published_home`],
/// [`AuditClass::requires_published_new`] and
/// [`AuditClass::requires_snapshot_in_home`] and
/// [`AuditClass::known_by_a_repeated_type`] answers, which the compiler
/// demands, and its entry in this type's own list of classes, which it does
/// not; and an address at [`WriteTypes::new`], one or more, which refuses a
/// builder that gives a class none. The refusal that reads them takes no edit
/// where it reads the class's keys already. A class with a key of its own
/// brings one more answer here and, in the refusal, the read that answers it;
/// and [`AuditClass::kept_wherever_public`] has to read that key too.
/// Which type address each class sits at is the caller's to supply (the
/// commons ledger's numbers, pinned in the engine; M7's own reserved tumbler
/// for the supersession claim) — this crate is parametric over them exactly
/// as it is over the three credential addresses (AUTH-7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditClass {
    /// The succession pair's `successor-of` claim (PUB-7.63).
    SuccessorOf,
    /// The succession pair's delegator endorsement (PUB-7.63).
    ///
    /// It is the member PUB-6.64 lists by that name, recognized by its type,
    /// `endorse`, and so every endorsement: the type and its subtypes by
    /// prefix (L10; `endorse.trust` is one), whoever deposits it and whatever
    /// it endorses, since [`WriteTypes::target_class`] reads the type slot
    /// alone. The name is the role the pair reads the type in, not the breadth
    /// of what the class admits (`skep_engine::types::t_endorse`).
    DelegatorEndorsement,
    /// The consumption marker (PUB-4.12): a nullified marker still consumes.
    ConsumptionMarker,
    /// The journal designation (PUB-4.12).
    ///
    /// A nullified designation still designates.
    JournalDesignation,
    /// The rail record (PUB-5.76), inheriting on PUB-6.30's ground.
    RailRecord,
    /// The steward's classification link (PUB-5.43).
    ///
    /// It is a member only where its home is published (RES-207, PUB-6.64).
    /// [`AuditClass::requires_published_home`] answers `true` for it: this
    /// classifier gives the type half, and the home half is the caller's, off
    /// a read it already has.
    StewardClassification,
    /// The `replaces` link a grant is deposited with (PUB-5.15 (iii), (iv)).
    ///
    /// It is PUB-6.64's member as RES-308 lists it: the grant fold reads a
    /// grant's pair on the audit view, so a retraction of the link clears
    /// nothing the fold reads — and a `nullify` admitted here would leave the
    /// active-view reads naming the grant's `replaces` as the empty state, the
    /// replay the link exists to close. Its home is the grant's own doc 1,
    /// published by the residence pin (PUB-5.17), so its membership waits on
    /// nothing more.
    Replaces,
    /// The registry's binding: the registration record, prefix → account.
    ///
    /// It is REG-1.39's first member (REG-1.44, REG-1.46): the binding walk
    /// reads the audit view at every log position, so a retraction clears
    /// nothing it reads; a later binding at the prefix is the one correction.
    /// Homed in the binding-writing account's own doc 1 by rule, so its
    /// membership waits on no home read.
    Binding,
    /// The registry's takedown record.
    ///
    /// It sits at its kind's address, so the two rows under it — its base
    /// reading and lifted — are members by prefix (REG-1.21, REG-1.42,
    /// REG-1.46): the serving layer reads both on the audit view at their own
    /// log positions, and the lift stays the class's one reversal. Homed in
    /// the operator's own doc 1 by rule.
    TakedownRecord,
    /// The registry's policy link.
    ///
    /// It sits at its kind's address, so the five rows under it — its own
    /// reading, the disavowal, an expulsion's and a succession's ground
    /// record, the org-chosen succession policy — are members by prefix
    /// (REG-1.21, REG-1.40, REG-1.46): the grounded reads take each at its own
    /// key on the audit view, corrected by a positive later record from the
    /// same home and never by a retraction. Homed in a doc 1 by rule. The
    /// endpoint, the registry's other kind, is no member: read on the active
    /// view, its org's own `nullify` effective (REG-1.11).
    PolicyLink,
    /// The supersession claim — `assert_sup`'s and `edit_link`'s `[K_sup]`
    /// link, typed M7's reserved supersedes ghost tumbler.
    ///
    /// It is a member where the claim's `new` — its `to`, one denoted
    /// address — is homed in a PUBLISHED document and its `old`, its `from`,
    /// is the claim's maker's own: a credential whose subject is the maker's
    /// account, wherever it is homed, or any other link in an account seated
    /// by the maker (PUB-6.64; the link-sets wire-lane decision 3 and sweep-4
    /// O6 (b); skep #677). [`AuditClass::requires_published_new`] answers
    /// `true` for it, the endpoint keys in RES-207's shape on the claim's
    /// ends: the type half is this classifier's, and both endpoint reads are
    /// the caller's — the `new` off the target link it already reads, the
    /// `old` off `old`'s own link, classified by [`WriteTypes::target_class`].
    /// The ground: a claim that its maker's public copy supersedes its
    /// maker's own original is a fact of its maker's own past act that no act
    /// legitimately retracts — among them a rotation's trail over the genesis
    /// enrollment that seeded its maker, homed in its registrar's doc 1
    /// (AUTH-5.59 step 2; AUTH-2.127) — and refusing its retraction keeps the
    /// ACTIVE view's claim reads exact, where a claim whose `new` is private,
    /// a correction inside the owner's own notes, and one its maker asserted
    /// over another account's ordinary link or over a credential naming
    /// another account stay ordinary links, retractable by `nullify`, M7's
    /// one correction path for a wrong claim. The address is not a commons
    /// pin but M7's own constant (`1.1.0.1.0.1.0.1.4`), read from M7's
    /// registry by the builder.
    Supersession,
    /// The correspondence record — the publish shot's own record that a
    /// draft run's identity became the member's, typed the commons subtype
    /// `correspondence` under `counterpart` (the link-sets design §5.5, §5.7;
    /// PUB-6.64's member, its boundary sentence owed to the PUB RES).
    ///
    /// The shot mints one per run of draft identity it re-minted, in its own
    /// transaction, homed in the draft, `from` the run's draft-native span
    /// and `to` the member's span it became. The records are read on the
    /// ACTIVE view — the next publication's enumeration and every act that
    /// maps a draft-homed link's end through them — so a retraction would
    /// un-correspond a run the version already holds. The class has ONE
    /// writer and every other door refuses it (M7's
    /// `is_correspondence_class`, the daemon's
    /// `correspondence_not_standalone`), so until that writer lands no link
    /// of the class exists to be retracted; the arm stands so the refusal is
    /// in place the day one does. Homed in the draft, private by rule, so
    /// membership waits on no home read
    /// ([`AuditClass::requires_published_home`] answers `false`) and on no
    /// endpoint read ([`AuditClass::requires_published_new`] answers
    /// `false`). The address is the commons pin `3.102.1`
    /// (`skep_engine::types::t_correspondence`); the parent `3.102` is an
    /// ordinary type, no class address being it.
    Correspondence,
    /// The registry's registration records read on the audit view: a
    /// request in each of its kinds, the answers on its thread, and the
    /// approval link.
    ///
    /// It is REG-1.39's fifth member (REG-1.43, REG-1.46): a request and
    /// every answer are read at their own positions with the attestations,
    /// and the approval link with them, so a retraction of one clears
    /// nothing a reader weighs and a correction is a further answer. One
    /// class at several addresses, each a leaf row's own and never a parent
    /// row's or the kind's (REG-1.22): the request's kinds `3.54.1.1` and
    /// `3.54.1.2`, the answers `3.54.2.1` to `3.54.2.3` and the approval
    /// `3.54.4`. The registration's vouch, `3.54.3`, is no member: read on
    /// the active view, its own `nullify` lands and is its withdrawal
    /// (REG-1.45, REG-4.185) — which is why the class sits at no address
    /// above its rows, where a prefix would take the vouch with it. Each
    /// record is homed in a doc 1 by rule, so membership waits on no home
    /// read.
    Registration,
    /// A file tree's states: its snapshots and their pieces.
    ///
    /// It is a member only where the link's own home is published:
    /// [`AuditClass::requires_published_home`] answers `true`. The class sits
    /// at its family's parent, so a snapshot, a piece and a link typed at the
    /// bare parent are members by prefix (L10). They are read under the
    /// active view, and the ground is what a tree is: every later state names
    /// the one before it, so to retract the current snapshot would roll a
    /// published tree back for every reader and leave each later one resting
    /// on a state no reader finds, and to retract a piece would split a state
    /// a snapshot still names. A state is changed by a later snapshot. In a
    /// private home nothing rests on a snapshot, and its owner may retract
    /// it as any link.
    TreeState,
    /// The names a file tree gives its files: a path, a mode, a symlink.
    ///
    /// It is a member only where the link's own home is published and holds
    /// a snapshot: [`AuditClass::requires_published_home`] and
    /// [`AuditClass::requires_snapshot_in_home`] both answer `true`. The
    /// class sits at the file-metadata family's parent, so every kind beneath
    /// it is a member by prefix (L10). It is read under the active view, and
    /// the ground is [`AuditClass::TreeState`]'s: a state names each of its
    /// names by address, so a name retracted would vanish from a state that
    /// still names it. A home with no snapshot is no file tree, or is one no
    /// state of which stands yet, and its owner may retract its names; so
    /// may a private tree's.
    TreeName,
    /// A judgment: what an account says of a sealed change or of an issue.
    ///
    /// It is a member only where the link's own home is published:
    /// [`AuditClass::requires_published_home`] answers `true`
    /// (CHANGE-SETS-1087, CHANGE-SETS-1088). The class sits at the judgments'
    /// parent, so accepted, declined, asked, a link typed at the bare parent
    /// and any kind numbered later are members by prefix (PUB-2863). It is
    /// read under the active view, and the ground is that others went by it:
    /// a landing may have gone by an accept, which must not be missing
    /// afterwards. A judgment is corrected by a later one that names it. In a
    /// private home it decides nothing, and its writer may retract it.
    Judgment,
    /// A landing's link: one that leads from the record of a landing, of a
    /// change sent back or of a commit that leaves a landed change out.
    ///
    /// It is a member only where the link's own home is published:
    /// [`AuditClass::requires_published_home`] answers `true`
    /// (CHANGE-SETS-1298). The class sits at the one parent of these links
    /// (CODE-ORGANIZATION-1208), so every kind beneath it is a member by
    /// prefix, those numbered later among them. It is read under the active
    /// view, and the ground is that which change landed, was sent back or was
    /// taken back is read off these links: with one gone the fact would still
    /// hold and nothing would say it. No later link corrects one: what a
    /// landing did is taken back by a later act on the project.
    LandingLink,
}

impl AuditClass {
    /// Every class: what [`WriteTypes::new`] holds a builder's audit list to.
    ///
    /// The language enumerates no enum's arms, so it is kept by hand: the
    /// compiler does not hold it to the enum, and the suite holds it only to
    /// the classes its fixture names. It sits beside
    /// [`AuditClass::requires_published_home`],
    /// [`AuditClass::requires_published_new`] and
    /// [`AuditClass::requires_snapshot_in_home`], whose exhaustive matches
    /// are where a new class first fails to compile, so the class joins it in
    /// that edit.
    const ALL: [AuditClass; 17] = [
        AuditClass::SuccessorOf,
        AuditClass::DelegatorEndorsement,
        AuditClass::ConsumptionMarker,
        AuditClass::JournalDesignation,
        AuditClass::RailRecord,
        AuditClass::StewardClassification,
        AuditClass::Replaces,
        AuditClass::Binding,
        AuditClass::TakedownRecord,
        AuditClass::PolicyLink,
        AuditClass::Supersession,
        AuditClass::Correspondence,
        AuditClass::Registration,
        AuditClass::TreeState,
        AuditClass::TreeName,
        AuditClass::Judgment,
        AuditClass::LandingLink,
    ];

    /// Returns whether membership needs the link's own home published.
    ///
    /// Where it answers `true`, a link of this class is a member only where
    /// the link's own home is published (RES-207, PUB-6.64); draft-homed it is
    /// an ordinary link. The class's second key, answered by the class: the
    /// type half is [`WriteTypes::target_class`]'s, and the home half is a
    /// world read this crate cannot take, so the caller takes it — keyed on
    /// this answer, never on a variant it names. Matched exhaustively with no
    /// wildcard, so a new class does not compile until it says whether its
    /// membership waits on the link's home.
    pub fn requires_published_home(self) -> bool {
        match self {
            AuditClass::StewardClassification
            | AuditClass::TreeState
            | AuditClass::TreeName
            | AuditClass::Judgment
            | AuditClass::LandingLink => true,
            AuditClass::SuccessorOf
            | AuditClass::DelegatorEndorsement
            | AuditClass::ConsumptionMarker
            | AuditClass::JournalDesignation
            | AuditClass::RailRecord
            | AuditClass::Replaces
            | AuditClass::Binding
            | AuditClass::TakedownRecord
            | AuditClass::PolicyLink
            | AuditClass::Supersession
            | AuditClass::Correspondence
            | AuditClass::Registration => false,
        }
    }

    /// Returns whether membership needs the home of the link's `to`
    /// published — the claim's `new` — and its `from` the maker's own.
    ///
    /// [`AuditClass::requires_published_home`]'s neighbour, in RES-207's
    /// shape on the link's ends: where it answers `true`, a link of this
    /// class is a member only where the one address its `to` slot denotes is
    /// homed in a published document *and* the one address its `from` slot
    /// denotes — the claim's `old` — is the maker's own: a credential whose
    /// subject, the one address its own `to` denotes, is the account the link
    /// lies in, or any other link in an account seated by the link's maker
    /// (PUB-6.64; skep #677); otherwise it is an ordinary link. The
    /// supersession claim alone answers `true` (the wire-lane decision 3 and
    /// sweep-4 O6 (b)): a claim naming a published copy as `new` over its
    /// maker's own `old` is permanent, one naming a private successor, or
    /// another account's ordinary link or a credential naming another account
    /// as `old`, is correctable by its maker. The type half is
    /// [`WriteTypes::target_class`]'s; the endpoints' denotations, the
    /// publication read, the read of the `old` link itself — its class, then
    /// its subject or its seat — and the maker's seat are the caller's, keyed
    /// on this answer, never on a variant it names. Matched exhaustively with
    /// no wildcard, so a new class does not compile until it says whether its
    /// membership waits on its endpoints.
    pub fn requires_published_new(self) -> bool {
        match self {
            AuditClass::Supersession => true,
            AuditClass::SuccessorOf
            | AuditClass::DelegatorEndorsement
            | AuditClass::ConsumptionMarker
            | AuditClass::JournalDesignation
            | AuditClass::RailRecord
            | AuditClass::StewardClassification
            | AuditClass::Replaces
            | AuditClass::Binding
            | AuditClass::TakedownRecord
            | AuditClass::PolicyLink
            | AuditClass::Correspondence
            | AuditClass::Registration
            | AuditClass::TreeState
            | AuditClass::TreeName
            | AuditClass::Judgment
            | AuditClass::LandingLink => false,
        }
    }

    /// Returns whether membership needs a snapshot in the link's own home.
    ///
    /// Where it answers `true`, a link of this class is a member only where
    /// the document it is homed in holds a file tree's snapshot; in any other
    /// home it is an ordinary link. A tree's names alone answer `true`: the
    /// file-metadata family serves every tree, and the names of a tree that
    /// keeps no snapshot stay its owner's to retract.
    ///
    /// The key stands beside [`AuditClass::requires_published_home`] and is
    /// answered the same way: the type half is [`WriteTypes::target_class`]'s,
    /// and the look for a snapshot is a world read this crate cannot take, so
    /// the caller takes it, keyed on this answer and never on a variant it
    /// names. Matched exhaustively with no wildcard, so a new class does not
    /// compile until it says whether its membership waits on what its home
    /// holds.
    pub fn requires_snapshot_in_home(self) -> bool {
        match self {
            AuditClass::TreeName => true,
            AuditClass::SuccessorOf
            | AuditClass::DelegatorEndorsement
            | AuditClass::ConsumptionMarker
            | AuditClass::JournalDesignation
            | AuditClass::RailRecord
            | AuditClass::StewardClassification
            | AuditClass::Replaces
            | AuditClass::Binding
            | AuditClass::TakedownRecord
            | AuditClass::PolicyLink
            | AuditClass::Supersession
            | AuditClass::Correspondence
            | AuditClass::Registration
            | AuditClass::TreeState
            | AuditClass::Judgment
            | AuditClass::LandingLink => false,
        }
    }

    /// Returns whether a type slot that names one type of this class again and
    /// again is the class's too.
    ///
    /// Such a slot names no other type, and a search by the type finds the
    /// link, so whoever reads a judgment takes it for one. A judgment and a
    /// landing's link answer `true`: were it an ordinary link, its writer could
    /// have others go by it and then take it back (CHANGE-SETS-1088,
    /// CHANGE-SETS-1298). Every other class is known by a slot of one span
    /// alone. Matched exhaustively with no wildcard, so a new class does not
    /// compile until it answers.
    pub fn known_by_a_repeated_type(self) -> bool {
        match self {
            AuditClass::Judgment | AuditClass::LandingLink => true,
            AuditClass::SuccessorOf
            | AuditClass::DelegatorEndorsement
            | AuditClass::ConsumptionMarker
            | AuditClass::JournalDesignation
            | AuditClass::RailRecord
            | AuditClass::StewardClassification
            | AuditClass::Replaces
            | AuditClass::Binding
            | AuditClass::TakedownRecord
            | AuditClass::PolicyLink
            | AuditClass::Supersession
            | AuditClass::Correspondence
            | AuditClass::Registration
            | AuditClass::TreeState
            | AuditClass::TreeName => false,
        }
    }

    /// Returns whether a published home alone makes a link of this class a
    /// member.
    ///
    /// It is so where the class has no key but its home's: one that waits on
    /// the link's ends or on a snapshot beside it is kept in some published
    /// homes and not in others, so nobody can be told ahead of the write that
    /// such a link will be kept.
    pub fn kept_wherever_public(self) -> bool {
        !self.requires_published_new() && !self.requires_snapshot_in_home()
    }
}

/// The class of a `nullify`'s target link.
///
/// It is recognized by its type slot (PUB-kickoff D3) — the "class of target
/// link" wire.md's `nullify` cells are keyed on. `None` from
/// [`WriteTypes::target_class`] is an ordinary link — the R20 edition claim
/// among them (PUB-6.32: read under the active view, so its owner's
/// retraction clears the state its faces read and is admitted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TargetClass {
    /// A credential type, exactly [`TypeAddrs::kind_of`]'s answer (AUTH-2.22).
    ///
    /// Its cell is PUB-6.10's.
    Credential(CredentialKind),
    /// The grants class (PUB-6.30).
    ///
    /// Retraction is never a second revocation path: a share is withdrawn by
    /// revoking it.
    Grant,
    /// A class of PUB-6.64's list, recognized by type.
    ///
    /// The class's keys are the half of membership this pure classifier
    /// leaves to its caller: where [`AuditClass::requires_published_home`],
    /// [`AuditClass::requires_published_new`] or
    /// [`AuditClass::requires_snapshot_in_home`] answers `true`, the link is
    /// a member only if what that key asks holds as well.
    AuditView(AuditClass),
}

/// The write path's type-recognition input (PUB-6.30, PUB-6.64).
///
/// It is a copy of the fold's three credential kinds (PUB-kickoff D3) —
/// [`TypeAddrs`] and its `kind_of`, untouched and the one rule the fold reads
/// — widened beside them by the grants class and PUB-6.64's
/// classes, for the one question the write path asks that the fold does not:
/// which refusal a `nullify`'s target class earns. Constructed once by the
/// daemon from the credential types it already holds and the class addresses
/// the engine pins; nothing here is fold state (AUTH-2.90's I2 rule is
/// `kind_of`'s alone).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteTypes {
    credential: TypeAddrs,
    grant: Address,
    audit: Vec<(AuditClass, Address)>,
}

impl WriteTypes {
    /// Assembles the write path's type-recognition input.
    ///
    /// The credential kinds answer first — a credential type is never also a
    /// class — then the grant, then the audit-view classes in the order
    /// given. It keeps the class addresses themselves:
    /// [`WriteTypes::target_class`] reads a slot's address once and asks each
    /// class a prefix question of it.
    ///
    /// `credential` is kept as an owned copy, so this input agrees with the
    /// fold about what a credential is only when its builder hands in the
    /// `TypeAddrs` the fold reads (`skep-core` clones the engine's
    /// `IDENTITY_TYPES`). That agreement is the builder's to keep: nothing
    /// here can see the fold's.
    ///
    /// # Panics
    ///
    /// Panics where `audit` does not give every [`AuditClass`] an address. A
    /// class may be given several, one pair apiece — the registration's
    /// leaf rows are — and a slot answers [`TargetClass::AuditView`] for a
    /// class only if the class was given one here, so [`TargetClass`]'s "`None` is an ordinary link"
    /// holds only over a complete list: a class left out would answer `None`
    /// for every one of its slots, and the `nullify` PUB-6.64 refuses would be
    /// admitted.
    ///
    /// Panics where the class addresses are not pairwise prefix-free, or one
    /// is a credential type. A class address at or under another's puts one
    /// address under two classes, so the answer would be the declared order's
    /// rather than the class's — and a later class at or under an earlier one
    /// unreachable for every slot. Prefix-free, no address is under two
    /// classes and their order decides nothing; the one order that decides is
    /// the credential kinds answering first.
    ///
    /// The credential half is asked through [`TypeAddrs::kind_of`], on the
    /// unit subtree span of the class address — the very call
    /// [`WriteTypes::target_class`] makes, on the very span form an
    /// address-form slot carries — rather than against the three addresses
    /// [`TypeAddrs`] holds. That is what makes the wiring check and the
    /// runtime rule one question: they cannot drift, whatever `kind_of`'s
    /// frozen rule turns out to compare.
    ///
    /// Both are mis-wirings of the kind [`TypeAddrs::new`] refuses, refused
    /// the same way, completeness first: a panic at construction, since the
    /// addresses are the engine's compiled constants and never a value a
    /// record can carry. `skep-core` calls this lazily, when its write path
    /// first classifies a `nullify` target, so a mis-wired build panics on
    /// that request's path.
    pub fn new(
        credential: TypeAddrs,
        grant: Address,
        audit: impl IntoIterator<Item = (AuditClass, Address)>,
    ) -> WriteTypes {
        let audit: Vec<(AuditClass, Address)> = audit.into_iter().collect();
        for class in AuditClass::ALL {
            assert!(
                audit.iter().any(|(listed, _)| *listed == class),
                "WriteTypes::new: audit-view class {class:?} has no address (PUB-6.64); a \
                 class left out answers every one of its slots as an ordinary link, so the \
                 nullify it refuses would be admitted"
            );
        }
        {
            let class_addrs: Vec<&Address> =
                std::iter::once(&grant).chain(audit.iter().map(|(_, a)| a)).collect();
            for (i, a) in class_addrs.iter().enumerate() {
                assert!(
                    credential.kind_of(&[subtree_of(a.tumbler())]).is_none(),
                    "WriteTypes::new: class address {} is a credential type address \
                     (AUTH-2.20); the credential kinds answer first, so the class would be \
                     unreachable",
                    a.tumbler()
                );
                for b in &class_addrs[i + 1..] {
                    assert!(
                        !is_prefix(a.tumbler(), b.tumbler()) && !is_prefix(b.tumbler(), a.tumbler()),
                        "WriteTypes::new: class addresses {} and {} are prefix-related; an \
                         address under both would answer by declared order rather than by class \
                         (the class addresses must be pairwise prefix-free)",
                        a.tumbler(),
                        b.tumbler()
                    );
                }
            }
        }
        WriteTypes { credential, grant, audit }
    }

    /// Returns the class of the target link a type slot belongs to, if any.
    ///
    /// `Some` iff `ty` is exactly one span recognized as a class, or that span
    /// repeated where the class is known by it so
    /// ([`AuditClass::known_by_a_repeated_type`]) — a credential type by
    /// [`TypeAddrs::kind_of`]'s frozen rule (`Equal` to the type's own
    /// subtree, no subtypes), else the grant or the audit-view
    /// class that the one address the slot names is at or under: the class's
    /// own type, or a subtype of it, the rule L10 states (commons-map.md:
    /// "hierarchy is prefix — one subtree span matches a type and its
    /// subtypes"; `3.42.1` is an `endorse`). That address is
    /// [`single_address`]'s answer — one span `Equal` to the subtree of its
    /// own T4-valid start — so a span across a class's subtree, or one
    /// containing it, names no address and is no member. The classes are
    /// prefix-free, so an address is at or under at most one of them. Any
    /// other arity, a slot of two types among them, and any slot whose address
    /// is under no class, answers `None`: an ordinary link.
    ///
    /// `ty` is a borrowed walk of the slot, as on [`TypeAddrs::kind_of`], and
    /// is walked once: to its second span at most, but for a class known by a
    /// repeated type.
    pub fn target_class<'s>(&self, ty: impl IntoIterator<Item = &'s Span>) -> Option<TargetClass> {
        // The first span's class, then the arity: a slot that names two
        // things is an ordinary link. A second span ends the walk for every
        // class but those known by a repeated type, whose slot is read on to
        // the first span that names another thing.
        let mut spans = ty.into_iter();
        let span = spans.next()?;
        let class = self.class_of_span(span)?;
        let alone = match class {
            TargetClass::AuditView(audit) if audit.known_by_a_repeated_type() => {
                spans.all(|next| classify_spans(span, next) == SpanRel::Equal)
            }
            _ => spans.next().is_none(),
        };
        alone.then_some(class)
    }

    /// Returns the class of the type slot that is `span` alone, if any.
    fn class_of_span(&self, span: &Span) -> Option<TargetClass> {
        if let Some(kind) = self.credential.kind_of([span]) {
            return Some(TargetClass::Credential(kind));
        }
        // The address the slot names, read once: the slot is a class's when
        // that address is at or under the class's own — its type or a subtype
        // (L10) — a question about this address, never a re-reading of the
        // span per class.
        let named = single_address([span])?;
        let at_or_under = |class_addr: &Address| is_prefix(class_addr.tumbler(), named.tumbler());
        if at_or_under(&self.grant) {
            return Some(TargetClass::Grant);
        }
        self.audit
            .iter()
            .find(|(_, class_addr)| at_or_under(class_addr))
            .map(|(class, _)| TargetClass::AuditView(*class))
    }

    /// Returns whether every link typed `ty` alone is kept from retraction
    /// wherever its home is published.
    ///
    /// It is what a client is told that asks the board before it writes
    /// (CHANGE-SETS-1417). The class is [`WriteTypes::target_class`]'s, the
    /// answer the refusal itself goes by, so the two cannot part. A
    /// credential and a grant are kept under refusals of their own. A class
    /// with a key beside its home's ([`AuditClass::kept_wherever_public`]) and
    /// a type of no class answer `false`.
    pub fn keeps_in_public(&self, ty: &Address) -> bool {
        match self.target_class([&subtree_of(ty.tumbler())]) {
            Some(TargetClass::Credential(_) | TargetClass::Grant) => true,
            Some(TargetClass::AuditView(class)) => class.kept_wherever_public(),
            None => false,
        }
    }
}

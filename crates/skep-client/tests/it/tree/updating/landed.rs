//! A change moved past the landing of its own seal (CODE-ORGANIZATION-1397): WHAT LANDED is
//! let go, word by word at its public address, a new file and one taken out among it; WHAT
//! WAS EDITED SINCE is all that the change still holds, and is left out, shown again and
//! handed in like any other edit; WHAT WAS UNDONE SINCE is named; and A LANDING THAT WAS
//! TAKEN BACK takes nothing from the change. SEVERAL LANDINGS are let go of one behind the
//! other, also by a change that stands as it stood before the first; and ONLY A LINK THAT THE
//! LANDING'S SIGNATURE COVERS says that a seal landed (CHANGE-SETS-1395).
//!
//! No command lands such a change yet: its seal is written here from the change's own drafts,
//! in either form of one, and it is landed by the board's one commit. A seal of the first form
//! has no room for a file that came or went, and is silent on it; each text that one of the
//! second gives is held to what the landing put there, a new file's too, and so is what goes.

use skep_client::board::frames::T_PATH;
use skep_client::change::document::What;
use skep_client::change::sealed::{self, says};
use skep_client::change::update::{Became, Brought};
use skep_client::tree::known::sha256;
use skep_client::tree::landed::{BaseHeld, Beneath, FileLanded, FileNow, Landed};
use skep_identity::{entry_body_land, LandedEnd, LandedLink, Landing, LinkHome, MadeDocument, NextVersion};

use super::*;

/// A seal, with what its landing is to put where.
struct Seal {
    version: String,
    /// Each file that it edits and each that it brings in: its path, and the address that
    /// each of its words has in public.
    edited: Vec<(String, Vec<String>)>,
    added: Vec<(String, Vec<String>)>,
    removed: Vec<String>,
}

/// The stretches of addresses that go on one behind the other.
fn runs(words: &[String]) -> Vec<(String, u64)> {
    let mut runs: Vec<(String, u64)> = Vec::new();
    for word in words {
        let (chain, number) = word.rsplit_once('.').unwrap();
        let goes_on = runs.last().is_some_and(|(start, width)| {
            let (own, first) = start.rsplit_once('.').unwrap();
            own == chain && first.parse::<u64>().unwrap() + width == number.parse::<u64>().unwrap()
        });
        if goes_on { runs.last_mut().unwrap().1 += 1 } else { runs.push((word.clone(), 1)) }
    }
    runs
}

impl Bench {
    /// Hands the change in as it stands, behind `prior`: a page with the title, the summary
    /// and each new word, out of the draft that they were typed in. Its statement is of the
    /// first form, and names the files that are edited alone.
    fn seals(&self, prior: Option<&str>) -> Seal {
        self.seals_in(says::Form::First, prior)
    }

    /// The same by a statement of the form `form`.
    fn seals_in(&self, form: says::Form, prior: Option<&str>) -> Seal {
        let sum = |text: &str| sha256(text.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let (kept, rig) = (self.kept(), &self.rig);
        let document = kept.document();
        let found = self.reader().at_address(&document.state).unwrap();
        let staging = document.title.document().unwrap();
        let is_new = |word: &String| word.starts_with(&format!("{staging}.0."));
        // A word that an earlier seal published has its place on that page.
        let of_the_page = prior.map(|prior| format!("{}.0.", skep_client::address::document_of(prior).unwrap()));
        let public = |word: String| self.published.borrow().get(&word).cloned().unwrap_or(word);
        let title: Vec<String> = (document.title.first..document.title.reach()).map(|n| format!("{}.{n}", document.title.chain)).collect();
        // The page: each place with the address of its word in the draft, or on an older page.
        let mut page: Vec<String> = match prior { None => title.clone(), Some(prior) => self.addresses(prior)[1..=title.len()].to_vec() };
        let mut edited = Vec::new();
        let mut files = Vec::new();
        for own in &document.files {
            let file = found.state.names().of(&own.file).unwrap();
            let version = file.version.clone().unwrap();
            let (words, beneath) = (self.addresses(&own.draft).into_iter().map(public).collect::<Vec<_>>(), self.addresses(&version));
            let mut parts: Vec<says::Part> = Vec::new();
            for word in &words {
                let is_quoted = of_the_page.as_ref().is_some_and(|page| word.starts_with(page)) && !beneath.contains(word);
                let (at, kept) = if is_new(word) || is_quoted {
                    page.push(word.clone());
                    (page.len() as u64 + 2, false)
                } else {
                    (beneath.iter().position(|own| own == word).unwrap_or_else(|| panic!("{word} in {}", file.path)) as u64 + 1, true)
                };
                match parts.last_mut() {
                    Some(says::Part::Kept(place)) if kept && place.at + place.width == at => place.width += 1,
                    Some(says::Part::New(place)) if !kept && place.at + place.width == at => place.width += 1,
                    _ => parts.push(if kept { says::Part::Kept(says::Place { at, width: 1 }) } else { says::Part::New(says::Place { at, width: 1 }) }),
                }
            }
            let sums = says::Sha256 { before: sum(&self.text(&version)), after: sum(&self.text(&own.draft)) };
            files.push(says::File::Edited(says::Edited { path: file.path.clone(), file: own.file.clone(), version, executable: false, sha256: form.says_all().then_some(sums), lines: says::Counted { come: 1, go: 1, moved: 0, is_exact: true, moves: Vec::new() }, parts }));
            edited.push((file.path.clone(), words));
        }
        let added: Vec<(String, Vec<String>)> = document.added.iter().map(|added| (added.path.clone(), self.addresses(&added.draft))).collect();
        for ((path, words), own) in added.iter().zip(&document.added) {
            let at = page.len() as u64 + 3;
            page.extend(words.iter().filter(|word| is_new(word)).cloned());
            let parts = vec![says::Part::Imported(says::Place { at, width: words.len() as u64 })];
            files.push(says::File::New(says::New { path: path.clone(), executable: false, sha256: sum(&self.text(&own.draft)), parts }));
        }
        for own in &document.removed {
            let version = found.state.names().of(&own.file).unwrap().version.clone().unwrap();
            files.push(says::File::Gone(says::Gone { path: own.path.clone(), file: own.file.clone(), sha256: sum(&self.text(&version)), version }));
        }
        files.retain(|file| form.says_all() || file.edited().is_some());
        // The summary is one word, which stands behind the statement in the draft.
        let statement = says::Says { form, exclude: Vec::new(), per_byte: Vec::new(), maker: ACCOUNT.to_string(), state: document.state.clone(), read_at: kept.as_of(), title: says::Place { at: 2, width: title.len() as u64 }, summary: says::Place { at: title.len() as u64 + 2, width: 1 }, files, by: "a test".to_string() }.value();
        let count: u64 = rig.metadata(&staging)["own_count"].as_str().unwrap().parse().unwrap();
        rig.plain(&frames::insert_values(&staging, count + 1, &[frames::Content::Atom(&statement), frames::Content::Text("w")], self.head(), None));
        let typed = self.addresses(&staging)[count as usize..].to_vec();
        page.insert(title.len(), typed[1].clone());
        page.insert(0, typed[0].clone());
        let text: Vec<u8> = self.at_words(&page[1..]);
        let values: Vec<&[u8]> = std::iter::once(statement.as_bytes()).chain(text.chunks(1)).collect();
        let ispans: Vec<Value> = runs(&page).iter().map(|(start, width)| frames::shot_ispan(&skep_client::address::document_of(start).unwrap(), start, *width)).collect();
        let edition = prior.map(|prior| skep_client::address::document_of(prior).unwrap());
        let extent = prior.map(|prior| rig.metadata(prior)["placed"].as_str().unwrap().parse::<u64>().unwrap());
        let base = prior.map(addr);
        let shot_base = base.as_ref().zip(extent).map(|(member, extent)| ShotBase { member, extent });
        // Words of an older page stand in a next one by their address.
        let windows: Vec<(Address, u64)> = runs(&page).iter().map(|(start, width)| (addr(start), *width)).collect();
        let mut at = 0;
        let pieces: Vec<ShotSegmentPiece<'_>> = windows.iter().flat_map(|(start, width)| {
            let own = &values[at..at + *width as usize];
            at += *width as usize;
            let is_own = start.to_string().starts_with(&format!("{staging}.0.")) || edition.as_ref().is_some_and(|edition| start.to_string().starts_with(&format!("{edition}.0.")));
            if is_own { own.iter().map(|value| ShotSegmentPiece::Value(value)).collect() } else { vec![ShotSegmentPiece::Window { start, width: std::num::NonZeroU64::new(*width).unwrap() }] }
        }).collect();
        let body = entry_body_publish(pieces, shot_base);
        let new = || values.iter().copied();
        let judged = look(Matter::of_values("a seal", new(), &NO_KEYS)).expect("no secret").over_values(new(), ispans).expect("looked through");
        let members = match (&edition, prior, extent) {
            (Some(edition), Some(prior), Some(extent)) => frames::PublishMembers { doc: Some(edition), base: Some((prior, extent)), draft: Some(&staging), keep_base: true, ..Default::default() },
            _ => frames::PublishMembers { account: Some(ACCOUNT), mint: true, draft: Some(&staging), keep_base: true, ..Default::default() },
        };
        let frame = frames::publication(&frames::PublishFrame { judged: &judged, members, attest: None, id: None });
        let version = address_of(&rig.signed(frame, edition.as_deref().unwrap_or(ACCOUNT), &body));
        let public = self.addresses(&version);
        self.published.borrow_mut().extend(page.iter().cloned().zip(public.iter().cloned()).filter(|(word, _)| is_new(word)));
        let of = |words: Vec<String>| words.into_iter().map(|word| page.iter().position(|own| *own == word).map_or(word, |at| public[at].clone())).collect::<Vec<_>>();
        Seal { version, edited: edited.into_iter().map(|(path, words)| (path, of(words))).collect(), added: added.into_iter().map(|(path, words)| (path, of(words))).collect(), removed: document.removed.iter().map(|removed| removed.path.clone()).collect() }
    }

    /// The word at each of `addresses`.
    fn at_words(&self, addresses: &[String]) -> Vec<u8> {
        runs(addresses).iter().flat_map(|(start, width)| {
            let (chain, first) = start.rsplit_once('.').unwrap();
            self.at_addresses(&[StoredIspan { chain: chain.to_string(), first: first.parse().unwrap(), width: *width }]).into_bytes()
        }).collect()
    }

    /// Lands `seal` by one commit of the board's: the record, the next version of each file
    /// that it edits, each new file with its name, the state without what it takes out, and
    /// the link to the seal. Returns the state.
    fn lands_at_once(&mut self, seal: &Seal) -> String {
        self.lands_saying(seal, |statement| statement)
    }

    /// The statement of the record of the state at `state`, as the board stores it.
    fn statement_at(&self, state: &str) -> String {
        let first = self.rig.link(state).from[0].start.clone();
        let told = read(self.rig.board, Some(&self.rig.token), &frames::retrieve_i(&[(&first, 1)]));
        told["items"][0]["value"]["atom"].as_str().unwrap_or_else(|| panic!("{told}")).to_string()
    }

    /// The same, `restates` giving the statement in the place of the one that its record has.
    fn lands_saying(&mut self, seal: &Seal, restates: impl FnOnce(String) -> String) -> String {
        let tree = self.tree.clone();
        let base = self.last.clone().unwrap();
        let mut reader = self.reader();
        // Of a page that is no seal there is no digest.
        let read = sealed::read(&reader, &seal.version).unwrap().ok().and_then(|read| sealed::look(&mut reader, &read).unwrap().ok()).map_or_else(|| "0".repeat(64), |(_, look)| look.digest);
        let now = |words: &[String]| Some(FileNow { executable: false, sha256: sha256(&self.at_words(words)) });
        let mut files: Vec<FileLanded> = seal.edited.iter().map(|(path, words)| FileLanded { path: path.clone(), now: now(words), beneath: Some(Beneath::Signed) }).collect();
        files.extend(seal.added.iter().map(|(path, words)| FileLanded { path: path.clone(), now: now(words), beneath: Some(Beneath::None) }));
        files.extend(seal.removed.iter().map(|path| FileLanded { path: path.clone(), now: None, beneath: Some(Beneath::Signed) }));
        files.sort_by(|one, other| one.path.cmp(&other.path));
        let record = Landed {
            base: base.clone(),
            base_statement: Some(sha256(self.statement_at(&base).as_bytes())),
            base_held: BaseHeld::Kept,
            read: std::array::from_fn(|k| u8::from_str_radix(&read[2 * k..2 * k + 2], 16).unwrap()),
            read_at: 1,
            files,
            exclude: Vec::new(),
            per_byte: Vec::new(),
            per_file_cap: Some(1 << 20),
            by: "a test".to_string(),
        };
        let says = restates(String::from_utf8(record.bytes()).unwrap());
        let draft = mint(self.rig.board, &self.rig.bare, ACCOUNT, false);
        self.rig.type_in(&draft, Some(&says), "");
        let names = (!seal.added.is_empty()).then(|| {
            let text: String = seal.added.iter().map(|(path, _)| path.as_str()).collect();
            self.rig.record(&json!({statement::TYPE: "words"}), &text)
        });
        self.files.retain(|(path, ..)| !seal.removed.contains(path));
        let ispans = |words: &[String]| runs(words).iter().map(|(start, width)| frames::shot_ispan(&skep_client::address::document_of(start).unwrap(), start, *width)).collect::<Vec<_>>();
        let last = self.last.clone().unwrap();

        let mut parts = vec![json!({"make": "record", "draft": draft, "ispans": [frames::shot_ispan(&draft, &format!("{draft}.0.1.1"), 1)]})];
        let bases: Vec<(String, String, u64)> = seal.edited.iter().map(|(path, _)| {
            let (.., document, version) = self.at(path).clone();
            let extent = self.bytes(&version).len() as u64;
            (document, version, extent)
        }).collect();
        for ((document, version, extent), (_, words)) in bases.iter().zip(&seal.edited) {
            let own = ispans(words);
            parts.push(json!({"make": "version", "doc": document, "base": version, "base_extent": extent.to_string(), "stretches": [{"start": "1", "width": extent.to_string(), "count": own.len().to_string()}], "ispans": own}));
        }
        let first_new = parts.len();
        parts.extend(seal.added.iter().map(|(_, words)| json!({"make": "file", "ispans": ispans(words)})));
        let first_name = parts.len();
        let mut paths: Vec<StoredIspan> = Vec::new();
        for (k, (path, _)) in seal.added.iter().enumerate() {
            let first = paths.last().map_or(2, StoredIspan::reach);
            paths.push(words(names.as_ref().unwrap(), first, path.len() as u64));
            let start = format!("{}.{first}", paths[k].chain);
            parts.push(json!({"make": "link", "home": tree, "from": {"spans": [{"start": start, "width": path.len().to_string()}]}, "to": {"addrs": [{"document": first_new + k}]}, "ty": {"addrs": [T_PATH]}}));
        }
        // What the state names: an address that stands, or a part of this.
        enum Names { Stands(String), Next(usize), New(usize), Name(usize) }
        let mut named: Vec<Names> = self.files.iter().flat_map(|(path, link, _, version)| {
            let next = seal.edited.iter().position(|(own, _)| own == path);
            [next.map_or_else(|| Names::Stands(version.clone()), Names::Next), Names::Stands(link.clone())]
        }).chain(self.more.iter().cloned().map(Names::Stands)).collect();
        named.extend((0..seal.added.len()).flat_map(|k| [Names::New(k), Names::Name(k)]));
        let to: Vec<Value> = named.iter().map(|name| match name {
            Names::Stands(address) => json!(address),
            Names::Next(k) => json!({"part": 1 + k}),
            Names::New(k) => json!({"part": first_new + k}),
            Names::Name(k) => json!({"part": first_name + k}),
        }).collect();
        let of_record = json!({"words": {"part": 0, "spans": [{"ordinal": "1", "width": "1"}]}});
        parts.push(json!({"make": "link", "home": tree, "from": of_record, "to": {"addrs": to}, "ty": {"addrs": [T_SNAPSHOT]}, "replaces": last}));
        parts.push(json!({"make": "link", "home": tree, "from": of_record, "to": {"addrs": [seal.version]}, "ty": {"addrs": [T_SEALED_FOR]}}));

        let home = LinkHome::Standing(addr(&tree));
        let windows = |words: &[String]| runs(words).iter().map(|(start, width)| (addr(start), std::num::NonZeroU64::new(*width).unwrap())).collect::<Vec<_>>();
        let (of_edited, of_added): (Vec<_>, Vec<_>) = (seal.edited.iter().map(|(_, words)| windows(words)).collect(), seal.added.iter().map(|(_, words)| windows(words)).collect());
        fn pieces(of: &[(Address, std::num::NonZeroU64)]) -> impl Iterator<Item = ShotSegmentPiece<'_>> { of.iter().map(|(start, width)| ShotSegmentPiece::Window { start, width: *width }) }
        // A file's own words are signed by their values.
        let values: Vec<Vec<Vec<u8>>> = seal.edited.iter().map(|(_, words)| runs(words).iter().map(|(start, width)| {
            let (chain, first) = start.rsplit_once('.').unwrap();
            self.at_addresses(&[StoredIspan { chain: chain.to_string(), first: first.parse().unwrap(), width: *width }]).into_bytes()
        }).collect()).collect();
        let of_a_file = |k: usize| -> Vec<ShotSegmentPiece<'_>> {
            let is_own = |start: &Address| skep_client::address::document_of(&start.to_string()).as_ref() == Some(&bases[k].0);
            of_edited[k].iter().zip(&values[k]).flat_map(|((start, width), values)| if is_own(start) { values.chunks(1).map(ShotSegmentPiece::Value).collect() } else { vec![ShotSegmentPiece::Window { start, width: *width }] }).collect()
        };
        let bases_at: Vec<(Address, Address)> = bases.iter().map(|(document, version, _)| (addr(document), addr(version))).collect();
        let stands: Vec<Span> = named.iter().map(|name| if let Names::Stands(address) = name { unit_span(&addr(address)) } else { unit_span(&addr(&tree)) }).collect();
        let [snapshot, sealed_for, of_path, of_seal] = [T_SNAPSHOT, T_SEALED_FOR, T_PATH, seal.version.as_str()].map(|address| unit_span(&addr(address)));
        let from_paths: Vec<Span> = paths.iter().map(stored).collect();
        let (tree_at, last_at) = (addr(&tree), addr(&last));
        let own = || vec![LandedEnd::Words { document: 1, ordinal: 1, width: 1 }];
        let link = |ty, from, to, replaces: Option<&Address>| LandedLink { home: home.clone(), ty: vec![LandedEnd::Span(ty)], from, to, replaces: replaces.cloned() };
        let ends = named.iter().zip(&stands).map(|(name, span)| match name {
            Names::Stands(_) => LandedEnd::Span(span),
            Names::Next(k) => LandedEnd::NextVersion(bases_at[*k].0.clone()),
            Names::New(k) => LandedEnd::FirstVersion(2 + *k as u64),
            Names::Name(k) => LandedEnd::Link { home: home.clone(), number: 1 + *k as u64 },
        }).collect();
        let mut links: Vec<LandedLink<'_>> = from_paths.iter().enumerate().map(|(k, from)| link(&of_path, vec![LandedEnd::Span(from)], vec![LandedEnd::Document(2 + k as u64)], None)).collect();
        links.push(link(&snapshot, own(), ends, Some(&last_at)));
        links.push(link(&sealed_for, own(), vec![LandedEnd::Span(&of_seal)], None));
        let landing = Landing {
            tree: &tree_at,
            account: addr(ACCOUNT),
            documents: std::iter::once(MadeDocument { first_version: Some(vec![ShotSegmentPiece::Value(says.as_bytes())]) }).chain(of_added.iter().map(|of| MadeDocument { first_version: Some(pieces(of).collect()) })).collect(),
            versions: bases_at.iter().zip(&bases).enumerate().map(|(k, ((file, base), (.., extent)))| NextVersion { file: file.clone(), base: ShotBase { member: base, extent: *extent }, pieces: of_a_file(k).into_iter().chain([ShotSegmentPiece::Stretch { start: 1, width: *extent }]).collect() }).collect(),
            links,
        };
        let body = entry_body_land(&landing, usize::MAX).expect("the signed body");
        let state = address_of(&self.rig.signed(json!({"op": "land", "tree": tree, "parts": parts}), &tree, &body));
        // As anybody finds it.
        let found = self.reader().at_address(&state).expect("the state");
        self.files = found.state.names().iter().filter_map(|entry| if let Entry::File(file) = entry { Some((file.path.clone(), file.link.clone(), file.document.clone(), file.version.clone().unwrap())) } else { None }).collect();
        self.last = Some(state.clone());
        state
    }

    /// The words of the change's draft of `path` that its account alone can read.
    fn private(&self, path: &str) -> String {
        let draft = self.draft(path);
        let (words, text) = (self.addresses(&draft), self.text(&draft));
        let staging = self.kept().document().title.document().unwrap();
        words.iter().zip(text.chars()).filter(|(word, _)| word.starts_with(&format!("{staging}.0."))).map(|(_, letter)| letter).collect()
    }
}

/// A change that edits, brings in and takes out, as it was sealed and landed.
fn landed() -> (Bench, Seal, String) {
    landed_in(says::Form::First, |_| {})
}

/// The same by a seal of the form `form`, `alters` what of it the landing does.
fn landed_in(form: says::Form, alters: impl FnOnce(&mut Seal)) -> (Bench, Seal, String) {
    let mut bench = Bench::new(&[("a", TEXT), ("gone", "g\n"), ("later", TEXT), ("put/back", "p\n")]);
    bench.edits("a", "two", "2 and a bit");
    bench.brings(&[("new/one", TEXT), ("new/two", "second\n")]);
    bench.takes_out(&["gone", "put/back"]);
    let mut seal = bench.seals_in(form, None);
    alters(&mut seal);
    let state = bench.lands_at_once(&seal);
    (bench, seal, state)
}

/// What landed is let go, a new and a gone file too, also where others have gone on from it:
/// the change holds what was edited since and nothing else, each landed word by its public
/// address; nothing meets itself; the way back leaves it all as it was; and what it still
/// holds is handed in and landed in its turn, after which it does nothing.
#[test]
fn what_has_landed_is_let_go_and_what_was_edited_since_is_all_that_is_left() {
    for form in [says::Form::First, says::Form::Second] {
        lets_go_of_what_landed(form);
    }
}

fn lets_go_of_what_landed(form: says::Form) {
    let (mut bench, seal, landed) = landed_in(form, |_| {});
    bench.edits("a", "five", "5");
    bench.edits("later", "one", "1");
    bench.edits_own("new/one", "three", "3");
    let was = bench.kept().document().clone();
    let document = bench.at("new/one").2.clone();
    bench.comes("another", "x\n");
    bench.writes("new/one", &[Lines(1, 5), New("SIX\n"), Lines(7, 7)]);
    let state = bench.state(statement::ACT_COMMIT, &[]);

    let moved = bench.moves();
    assert!(moved.places.is_empty() && moved.apart.is_empty(), "{moved:?}");
    let [of] = &moved.landed[..] else { panic!("{:?}", moved.landed) };
    assert_eq!((of.state.as_str(), of.seal.as_str(), of.undone.as_slice(), moved.others.came.as_slice()), (landed.as_str(), seal.version.as_str(), &[][..], &["another".to_string()][..]));
    let now = bench.kept();
    assert_eq!((now.document().state.as_str(), now.document().added.len(), now.document().removed.len(), now.document().files.len()), (state.as_str(), 0, 0, 3));
    assert!(now.document().files.iter().any(|file| file.file == document));
    assert!(moved.paths.iter().filter(|path| path.what != What::Edited).all(|path| path.became == Became::Landed) && moved.paths.len() == 4, "{:?}", moved.paths);
    let told = |path: &str| moved.files.iter().find(|file| file.path == path).map(|file| (file.has_landed, file.is_let_go, file.along, file.left_out));
    assert_eq!((told("a"), told("new/one"), told("later")), (Some((true, false, 1, 0)), Some((true, false, 1, 0)), Some((false, false, 0, 0))));
    for (path, text, own) in [("a", "one\n2 and a bit\nthree\nfour\n5\nsix\nseven\n", "5"), ("new/one", "one\ntwo\n3\nfour\nfive\nSIX\nseven\n", "3"), ("later", "1\ntwo\nthree\nfour\nfive\nsix\nseven\n", "1")] {
        assert_eq!((bench.text(&bench.draft(path)).as_str(), bench.private(path).as_str()), (text, own), "{path}");
    }
    bench.takes_back(&was);
    assert_eq!(bench.moves().kept.document().files.len(), 3);

    let second = bench.seals_in(form, Some(&seal.version));
    bench.lands_at_once(&second);
    let moved = bench.moves();
    let now = bench.kept();
    assert!(now.document().files.is_empty() && !now.document().has_paths() && !now.has_left_out() && moved.files.iter().all(|file| file.is_let_go), "{moved:?}");
    let version = bench.at("new/one").3.clone();
    assert_eq!(bench.text(&version), "one\ntwo\n3\nfour\nfive\nSIX\nseven\n");
}

/// An edit that was made since the seal and that another met after the landing is left out as
/// any other, a run alone; it is shown again with its numbers from the draft, and by its
/// addresses once that is written over. One in a landed file that was taken out since is left
/// out whole, over the state that the landing made.
#[test]
fn an_edit_since_the_seal_is_left_out_as_any_other_where_it_met() {
    let (mut bench, _, landed) = landed();
    bench.edits("a", "five", "5");
    bench.edits("a", "2 and a bit", "2 and more");
    bench.edits_own("new/one", "three", "3");
    let draft = bench.draft("a");
    bench.writes("a", &[Lines(1, 4), New("FIVE\n"), Lines(6, 7)]);
    bench.goes("new/one");
    bench.goes("new/two");
    bench.state(statement::ACT_COMMIT, &[]);
    let moved = bench.moves();
    let [place] = &moved.places[..] else { panic!("{:?}", moved.places) };
    assert_eq!((says(&place.before).as_str(), says(&place.change).as_str(), says(&place.project).as_str(), place.place.state.as_str(), place.acts.len()), ("five\n", "5\n", "FIVE\n", landed.as_str(), 1));
    assert_eq!(bench.text(&bench.draft("a")), "one\n2 and more\nthree\nfour\nFIVE\nsix\nseven\n");
    let [gone] = &moved.apart[..] else { panic!("{:?}", moved.apart) };
    assert_eq!((gone.left.path.as_str(), gone.left.state.as_str(), gone.edits.len(), says(&gone.edits[0].now).as_str()), ("new/one", landed.as_str(), 1, "3\n"));
    assert!(moved.paths.iter().any(|path| path.path == "new/two" && path.what == What::Edited && path.became == Became::Landed), "{:?}", moved.paths);
    bench.shows_again(&moved.places);
    assert_eq!(bench.apart(), moved.apart);
    bench.writes_over(&draft);
    bench.shows_again(&moved.places);
}

/// What was undone since the seal is no edit: the project keeps it, and the move names it. A
/// file that the landing altered and that the change then takes out goes, for nobody else
/// edited it.
#[test]
fn what_was_undone_since_the_seal_stays_as_the_project_has_it() {
    let mut bench = Bench::new(&[("a", TEXT), ("b", TEXT), ("gone", "g\n")]);
    bench.edits("a", "two", "2");
    bench.edits("b", "two", "2");
    let before = bench.kept().document().clone();
    bench.brings(&[("new", "n\n")]);
    bench.takes_out(&["gone"]);
    let seal = bench.seals(None);
    bench.lands_at_once(&seal);
    // The file and the removal are out of the change again, and one that was edited is taken out.
    let past = {
        let stood = skep_client::change::back::way_back(&bench.reader(), &bench.kept()).unwrap();
        assert!(stood.is_err());
        let mut at = bench.kept().as_of();
        loop {
            at -= 1;
            let Ok(past) = skep_client::history::past(bench.rig.board, &bench.rig.token, &addr(&bench.change), at) else { continue };
            skep_client::history::restore(bench.rig.board, &bench.rig.token, &past).expect("restored");
            if bench.kept().document() == &before {
                break at;
            }
        }
    };
    assert!(past > 0);
    bench.takes_out(&["b"]);
    let moved = bench.moves();
    let [of] = &moved.landed[..] else { panic!("{:?}", moved.landed) };
    assert_eq!(of.undone, ["gone", "new"]);
    let now = bench.kept();
    assert_eq!((now.document().files.len(), now.document().removed.iter().map(|removed| removed.path.as_str()).collect::<Vec<_>>(), now.document().added.len(), now.has_left_out()), (0, vec!["b"], 0, false));
}

/// A landing that was taken back takes nothing from the change, and one that was put in
/// again does. An undo that gives none of the earlier states is not known, and stops it.
#[test]
fn a_landing_that_was_taken_back_lets_nothing_go() {
    let (mut bench, _, landed) = landed();
    let after = bench.files.clone();
    let was = bench.kept().document().clone();
    let first = bench.reader().at_address(&was.state).unwrap();
    let before: Vec<_> = first.state.names().iter().filter_map(|entry| if let Entry::File(file) = entry { Some((file.path.clone(), file.link.clone(), file.document.clone(), file.version.clone().unwrap())) } else { None }).collect();
    bench.files = before.clone();
    bench.state(statement::ACT_UNDO, &[]);
    bench.comes("another", "x\n");
    bench.state(statement::ACT_COMMIT, &[]);
    let moved = bench.moves();
    let now = bench.kept();
    assert!(moved.landed.is_empty() && moved.places.is_empty() && now.document().added == was.added && now.document().removed == was.removed && now.document().files == was.files, "{moved:?}");
    bench.takes_back(&was);

    bench.files = after;
    bench.state(statement::ACT_FORWARD_WRITE, &[]);
    let moved = bench.moves();
    assert_eq!(moved.landed.iter().map(|of| of.state.as_str()).collect::<Vec<_>>(), [landed.as_str()]);
    assert!(bench.kept().document().files.is_empty() && !bench.kept().document().has_paths());
    bench.takes_back(&was);

    bench.comes("never/there", "x\n");
    let strange = bench.state(statement::ACT_UNDO, &[]);
    assert!(matches!(&bench.stops()[..], [Cause::NotTold { state, .. }] if *state == strange));
}

/// What a landing of this change's page did is not guessed where the page is no seal that
/// this build reads, or the landing put other words into a file than the seal gives.
#[test]
fn a_landing_that_is_not_known_stops_the_move() {
    let mut bench = Bench::new(&[("a", TEXT)]);
    bench.edits("a", "two", "2");
    let mut seal = bench.seals(None);
    let version = bench.at("a").3.clone();
    let other = bench.addresses(&version);
    seal.edited[0].1.extend(other[..4].to_vec());
    let state = bench.lands_at_once(&seal);
    assert!(matches!(&bench.stops()[..], [Cause::NotLaid { path, why, .. }] if path == "a" && why.contains("other words")));
    let _ = state;

    let mut bench = Bench::new(&[("a", TEXT)]);
    bench.edits("a", "two", "2");
    let title = bench.kept().document().title.clone();
    assert!(title.document().is_some());
    let (edition, seal) = bench.rig.file("a seal\n");
    let head = bench.kept().document().values()[0].replace(r#""schema":1"#, r#""schema":2"#).replacen("}}", &format!(r#"}},"edition":"{edition}"}}"#), 1);
    bench.rig.plain(&frames::edit(&bench.change, &[frames::minted_atoms(1, 1, &[head])], bench.head(), None));
    let (_, others) = bench.rig.file("another change's\n");
    let quotes = |bench: &Bench, to: &str| vec![("a".to_string(), bench.addresses(to))];
    let landing = |bench: &Bench, page: &str| Seal { version: page.to_string(), edited: quotes(bench, &others), added: Vec::new(), removed: Vec::new() };
    let of_another = landing(&bench, &others);
    bench.lands_at_once(&of_another);
    assert!(bench.moves().landed.is_empty());
    bench.takes_back_to_the_last();
    let of_this = landing(&bench, &seal);
    let landed = bench.lands_at_once(&of_this);
    bench.lands("a", &[New("6\n"), Lines(1, 1)]);
    assert!(matches!(&bench.stops()[..], [Cause::NotTold { state, why }] if *state == landed && why.contains("it does not read as a seal")), "{:?}", bench.stops());
}

/// A landing that put other words into a new file than the seal gives, that brought one in of
/// which the seal says nothing, or took out a file that the seal leaves, is none that the
/// change is laid over: the move stops, and names the file. A seal of the first form has no
/// room for any of it, so there nothing is asked.
#[test]
fn a_new_and_a_gone_file_are_held_to_what_the_seal_gives_of_them() {
    let others = |seal: &mut Seal| {
        let first = seal.added[0].1[..4].to_vec();
        seal.added[0].1.extend(first);
    };
    let (bench, ..) = landed_in(says::Form::Second, others);
    assert!(matches!(&bench.stops()[..], [Cause::NotLaid { path, why, .. }] if path == "new/one" && why.contains("other words")), "{:?}", bench.stops());
    let (bench, ..) = landed_in(says::Form::First, others);
    bench.moves();

    // The change takes one out since, which the seal did not say, and the landing took it too.
    let mut bench = Bench::new(&[("a", TEXT), ("gone", "g\n")]);
    bench.edits("a", "two", "2");
    let mut seal = bench.seals_in(says::Form::Second, None);
    bench.takes_out(&["gone"]);
    seal.removed.push("gone".to_string());
    bench.lands_at_once(&seal);
    assert!(matches!(&bench.stops()[..], [Cause::NotLaid { path, why, .. }] if path == "gone" && why.contains("took it out, and the seal does not say so")), "{:?}", bench.stops());
}

impl Bench {
    /// Gives the change back what it held at the position `at`, when its document was `was`.
    #[track_caller]
    fn stands_as_at(&self, at: u64, was: &skep_client::change::document::Document) {
        let past = skep_client::history::past(self.rig.board, &self.rig.token, &addr(&self.change), at).expect("it is kept");
        skep_client::history::restore(self.rig.board, &self.rig.token, &past).expect("restored");
        assert_eq!(self.kept().document(), was);
    }

    fn takes_back_to_the_last(&self) {
        let back = way_back(&self.reader(), &self.kept()).unwrap().expect("a way back");
        let past = skep_client::history::past(self.rig.board, &self.rig.token, &addr(&self.change), back.at).expect("it is kept");
        skep_client::history::restore(self.rig.board, &self.rig.token, &past).expect("restored");
    }

    /// Each landing that `moved` let go of, by its seal and its state.
    fn let_go(moved: &Moved) -> Vec<(&str, &str)> {
        moved.landed.iter().map(|of| (of.seal.as_str(), of.state.as_str())).collect()
    }
}

/// A change that stands as it stood before it was moved, edited, handed in and landed once
/// more goes past both landings: nothing of it is left, and the later edits stay in the
/// project. What is edited in it there is all that it then holds, beside those.
#[test]
fn a_change_at_its_first_state_goes_past_both_of_its_landings() {
    let mut bench = Bench::new(&[("a", TEXT), ("b", TEXT), ("c", TEXT)]);
    bench.edits("a", "two", "2");
    let first = bench.seals(None);
    let one = bench.lands_at_once(&first);
    // In no seal yet: it goes along in the draft that it was typed in.
    bench.edits("b", "two", "2");
    let (at, was) = (bench.kept().as_of(), bench.kept().document().clone());
    bench.moves();
    bench.edits("a", "five", "5");
    bench.edits("c", "two", "2");
    let second = bench.seals(Some(&first.version));
    let two = bench.lands_at_once(&second);

    bench.stands_as_at(at, &was);
    let moved = bench.moves();
    assert_eq!(Bench::let_go(&moved), [(first.version.as_str(), one.as_str()), (second.version.as_str(), two.as_str())]);
    assert!(moved.landed.iter().all(|of| of.undone.is_empty()) && moved.places.is_empty() && moved.others.came.is_empty(), "{moved:?}");
    let now = bench.kept();
    assert!(now.document().files.is_empty() && !now.document().has_paths() && !now.has_left_out(), "{moved:?}");
    assert_eq!(moved.files.iter().map(|file| (file.path.as_str(), file.has_landed, file.is_let_go)).collect::<Vec<_>>(), [("a", true, true), ("b", true, true)]);

    // The same with an edit more, and another's beside it.
    bench.stands_as_at(at, &was);
    bench.edits("a", "seven", "7");
    bench.edits("c", "six", "6");
    bench.edits("b", "six", "6");
    bench.writes("a", &[New("ONE\n"), Lines(2, 7)]);
    bench.state(statement::ACT_COMMIT, &[]);
    let moved = bench.moves();
    assert!(moved.places.is_empty() && moved.landed.len() == 2, "{:?}", moved.places);
    for (path, text, own) in [("a", "ONE\n2\nthree\nfour\n5\nsix\n7\n", "7"), ("b", "one\n2\nthree\nfour\nfive\n6\nseven\n", "6"), ("c", "one\n2\nthree\nfour\nfive\n6\nseven\n", "6")] {
        assert_eq!((bench.text(&bench.draft(path)).as_str(), bench.private(path).as_str()), (text, own), "{path}");
    }
    assert_eq!(bench.kept().document().files.len(), 3);
}

/// A file that was in no seal as the change was moved on, and that another altered ahead of
/// that, went into the later seal from a new draft: the older one is let go where the landing
/// has all of it, and where it was edited since nothing of the project's is taken back.
#[test]
fn a_draft_that_the_later_seal_was_not_made_from_takes_nothing_back() {
    let mut bench = Bench::new(&[("a", TEXT), ("b", TEXT)]);
    bench.edits("b", "two", "2");
    let (at, was) = (bench.kept().as_of(), bench.kept().document().clone());
    bench.lands("b", &[Lines(1, 5), New("SIX\n"), Lines(7, 7)]);
    bench.moves();
    bench.edits("b", "four", "4");
    let seal = bench.seals(None);
    let state = bench.lands_at_once(&seal);
    let text = "one\n2\nthree\n4\nfive\nSIX\nseven\n";
    bench.stands_as_at(at, &was);
    let moved = bench.moves();
    assert_eq!(Bench::let_go(&moved), [(seal.version.as_str(), state.as_str())]);
    assert!(bench.kept().document().files.is_empty() && moved.places.is_empty(), "{moved:?}");

    bench.stands_as_at(at, &was);
    bench.edits("b", "one", "1");
    let moved = bench.moves();
    // The edit stands beside one that has landed, so the two are one run, and it is shown.
    let [place] = &moved.places[..] else { panic!("{:?}", moved.places) };
    assert_eq!((bench.text(&bench.draft("b")).as_str(), says(&place.change).as_str(), says(&place.project).as_str()), (text, "1\n2\n", "one\n2\n"));
}

/// A change that was taken back to how it stood before an edit, and in which the same file is
/// then edited anew, takes nothing of that edit back once it has landed: both stand.
#[test]
fn a_file_that_is_edited_anew_takes_back_nothing_that_landed() {
    let mut bench = Bench::new(&[("a", TEXT), ("b", TEXT)]);
    bench.edits("b", "one", "1");
    let (at, was) = (bench.kept().as_of(), bench.kept().document().clone());
    bench.edits("a", "two", "2");
    let seal = bench.seals(None);
    bench.lands_at_once(&seal);
    bench.stands_as_at(at, &was);
    bench.edits("a", "five", "5");
    let moved = bench.moves();
    assert!(moved.places.is_empty() && moved.landed.len() == 1, "{moved:?}");
    assert_eq!((bench.text(&bench.draft("a")).as_str(), bench.private("a").as_str(), bench.kept().document().files.len()), ("one\n2\nthree\nfour\n5\nsix\nseven\n", "5", 1));
}

/// Of two seals that were both made over the state that the change is over the newest tells
/// what was edited since; and one of them that was taken back takes nothing from it.
#[test]
fn of_two_seals_over_one_state_the_newest_that_stands_is_let_go() {
    let mut bench = Bench::new(&[("a", TEXT), ("b", TEXT)]);
    bench.edits("a", "two", "2");
    let first = bench.seals(None);
    let one = bench.lands_at_once(&first);
    let after_one = bench.files.clone();
    bench.edits("a", "five", "5");
    bench.edits("b", "one", "1");
    let second = bench.seals(Some(&first.version));
    let two = bench.lands_at_once(&second);
    bench.edits("a", "seven", "7");
    let was = bench.kept().document().clone();
    let moved = bench.moves();
    assert_eq!(Bench::let_go(&moved), [(first.version.as_str(), one.as_str()), (second.version.as_str(), two.as_str())]);
    assert!(moved.places.is_empty() && bench.kept().document().files.len() == 1, "{moved:?}");
    assert_eq!((bench.text(&bench.draft("a")).as_str(), bench.private("a").as_str()), ("one\n2\nthree\nfour\n5\nsix\n7\n", "7"));
    bench.takes_back(&was);

    bench.files = after_one;
    bench.state(statement::ACT_UNDO, &[]);
    let moved = bench.moves();
    assert_eq!(Bench::let_go(&moved), [(first.version.as_str(), one.as_str())]);
    assert_eq!((bench.private("a").as_str(), bench.private("b").as_str(), moved.places.len()), ("57", "1", 0));
}

/// A link that was written by hand, before the landing's state or after it, says of no seal
/// that it landed: the change keeps all that it has.
#[test]
fn a_link_by_hand_lets_nothing_go() {
    let mut bench = Bench::new(&[("a", TEXT), ("b", TEXT)]);
    bench.edits("a", "two", "2");
    let seal = bench.seals(None);
    let was = bench.kept().document().clone();
    bench.writes("b", &[New("ONE\n"), Lines(2, 7)]);
    // Its record says that it is a landing, by several acts.
    bench.state(statement::ACT_LANDING, &[&seal.version]);
    let moved = bench.moves();
    assert!(moved.landed.is_empty() && bench.kept().document().files == was.files, "{moved:?}");
    bench.takes_back(&was);

    let (_, others) = bench.rig.file("another change's\n");
    let landing = Seal { version: others.clone(), edited: vec![("b".to_string(), bench.addresses(&others))], added: Vec::new(), removed: Vec::new() };
    let state = bench.lands_at_once(&landing);
    let record = skep_client::address::document_of(&bench.rig.link(&state).from[0].start).unwrap();
    bench.rig.names(&bench.tree, &[words(&record, 1, 1)], &[&seal.version], T_SEALED_FOR, None);
    let moved = bench.moves();
    assert!(moved.landed.is_empty() && bench.kept().document().files == was.files, "{moved:?}");
}

/// A landing of this change whose record is of a later form stops the move by its name, and
/// so does one behind which its own is the newer of two. One of another change does not, and
/// where an edit met it, it is said that whose change it was is not known.
#[test]
fn a_landing_with_a_record_of_a_later_form_is_named() {
    let later = |statement: String| statement.replacen(r#""schema":1"#, r#""schema":2"#, 1);
    let mut bench = Bench::new(&[("a", TEXT)]);
    bench.edits("a", "two", "2");
    let seal = bench.seals(None);
    let state = bench.lands_saying(&seal, later);
    assert!(matches!(&bench.stops()[..], [Cause::NotTold { state: at, why }] if *at == state && why.contains("of a later form, 2")), "{:?}", bench.stops());

    // Beneath one of a later form an own landing is told by its own signature.
    let mut bench = Bench::new(&[("a", TEXT), ("b", TEXT)]);
    bench.edits("a", "two", "2");
    let seal = bench.seals(None);
    let own = bench.lands_at_once(&seal);
    bench.edits("b", "two", "2");
    let (_, others) = bench.rig.file("another change's\n");
    let landing = Seal { version: others.clone(), edited: vec![("b".to_string(), bench.addresses(&others))], added: Vec::new(), removed: Vec::new() };
    bench.lands_saying(&landing, later);
    let moved = bench.moves();
    assert_eq!(Bench::let_go(&moved), [(seal.version.as_str(), own.as_str())]);
    let [place] = &moved.places[..] else { panic!("{:?}", moved.places) };
    assert!(matches!(&place.acts[..], [act] if matches!(&act.brought, Some(Err(why)) if why.contains("of a later form, 2"))), "{:?}", place.acts);
    bench.shows_again(&moved.places);
}

/// The project's side is named by the change that brought it in, read from the landing, and
/// by who made that; also where it is shown again.
#[test]
fn the_projects_side_is_named_by_the_change_that_landed() {
    let mut bench = Bench::new(&[("a", TEXT)]);
    bench.edits("a", "two", "2");
    let seal = bench.seals(None);
    let edition = skep_client::address::document_of(&seal.version).unwrap();
    // A second change of the same account's, over the first state.
    let mine = std::mem::take(&mut bench.change);
    let mut reader = bench.reader();
    let found = reader.at_address(bench.last.as_ref().unwrap()).unwrap();
    let begins = plan(bench.rig.board, &bench.rig.token, &mut reader, ACCOUNT, &found, "Another").unwrap();
    bench.change = begin(bench.rig.board, &bench.rig.token, &reader, &begins).unwrap().address;
    bench.edits("a", "two", "TWO");
    bench.lands_at_once(&seal);
    let moved = bench.moves();
    assert!(moved.landed.is_empty() && mine != bench.change);
    let [place] = &moved.places[..] else { panic!("{:?}", moved.places) };
    let [act] = &place.acts[..] else { panic!("{:?}", place.acts) };
    assert_eq!(act.brought, Some(Ok(Brought { seal: seal.version, edition, title: b"Mend the door".to_vec(), maker: ACCOUNT.to_string() })));
    bench.shows_again(&moved.places);
}

/// A file that the change had brought in, let go of and brought in anew after its seal is an
/// edit of the project's once that seal has landed; and the change goes on saying which of its
/// words an import typed (CODE-ORGANIZATION-1409), also once it is edited and moved again. One
/// of which nothing was done since keeps nothing.
#[test]
fn a_file_brought_in_anew_after_its_seal_keeps_what_an_import_typed() {
    let (mut bench, ..) = landed_in(says::Form::Second, |_| {});
    bench.takes_out(&["new/one"]);
    let anew = TEXT.replace("four", "4");
    bench.brings(&[("new/one", anew.as_str())]);
    let typed = bench.kept().document().added.iter().find(|added| added.path == "new/one").unwrap().imported.clone();
    assert_eq!(typed.iter().map(|span| span.width).sum::<u64>(), anew.len() as u64);
    let moved = bench.moves();
    assert!(moved.places.is_empty() && moved.apart.is_empty(), "{moved:?}");
    let file = bench.at("new/one").2.clone();
    let own = |bench: &Bench| bench.kept().document().files.iter().find(|own| own.file == file).cloned().expect("it is edited");
    assert_eq!((own(&bench).imported, bench.text(&bench.draft("new/one"))), (typed.clone(), anew));
    assert_eq!((bench.kept().document().files.len(), bench.kept().document().added.len()), (1, 0));

    bench.edits("new/one", "five", "5");
    assert_eq!(own(&bench).imported, typed);
    bench.writes("new/one", &[Lines(1, 6), New("SEVEN\n")]);
    bench.state(statement::ACT_COMMIT, &[]);
    bench.moves();
    assert_eq!(own(&bench).imported, typed);
}

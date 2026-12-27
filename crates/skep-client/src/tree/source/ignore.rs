//! What the lines of an ignore file leave out, in git's own language.
//!
//! A line of an ignore file is a pattern, and a pattern takes paths: it leaves
//! them out, or, where the line opens with `!`, it takes them back in
//! (TREE-RECORD-1038, TREE-RECORD-1053). [`Patterns`] is one file's lines,
//! read, and [`Ignores`] every file of one name in a folder, each over the
//! folder it stands in. Both answer about bytes and read no disk: what a file
//! holds, and which path is asked, is the caller's to give.
//!
//! **The last line that matches decides**, and of two files the deeper one
//! does. An answer names that line ([`Decision`]), so a person can be told why
//! a file is left out. No question here is about a path's folders: a path
//! beneath a folder that is left out is left out with it, whatever a line says
//! of the path itself, so a caller asks about each folder from the top down
//! and goes no further than one that is left out. [`Rules`] holds the two
//! names an import reads, `.skepignore` over `.gitignore`.
//!
//! **The language is git's, to the byte.** A `*` is any run of bytes without a
//! slash, `?` one byte and no slash, `[…]` one byte of a set, and `**` between
//! slashes any number of folders. A pattern with a slash before its end is a
//! path from the file's own folder; one without is a name at any depth. The
//! forms git reads in a way of its own are read so here too: a set that is
//! never closed matches nothing, a range the wrong way round takes its first
//! letter alone, a `\` in a set stands for the letter after it, spaces at a
//! line's end are dropped and a tab is not. The tests hold every form to git's
//! own answer.
//!
//! **Where it parts from git.** A letter's case counts on every machine, and
//! an accent is the bytes it is written in (TREE-RECORD-1044): git goes by two
//! settings there, which `git init` sets by the machine, so one ignore file
//! would leave out different files on two machines.
//!
//! **No pattern is slow.** A path is matched by the set of places the pattern
//! may stand at after each byte, and never by trying again, so a match costs
//! the pattern's length times the path's at most, whoever wrote the two.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// The set of bytes one `[…]` of a pattern takes, a bit for each.
type Set = [u64; 4];

/// One step of a pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    /// This byte.
    Byte(u8),
    /// Any one byte but a slash.
    Any,
    /// One byte of the set, which never holds a slash.
    OneOf(Box<Set>),
    /// Any run of bytes without a slash.
    Run,
    /// Any run of bytes.
    Through,
    /// Nothing, or what the next two steps take: folders, each with its slash.
    Folders,
    /// No byte: the pattern holds a form that matches nothing.
    Never,
}

/// One line of an ignore file that is a pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    /// Its line in the file, from 1.
    pub line: usize,
    /// The line, as git trims it.
    pub text: Vec<u8>,
    /// Whether it takes paths back in: the line opens with `!`.
    pub takes_back: bool,
    /// Whether it takes folders alone: the line ends in a slash.
    folders_alone: bool,
    /// Whether it is a path from the file's folder, and no name at any depth.
    whole_path: bool,
    /// What it matches.
    steps: Vec<Step>,
}

impl Pattern {
    /// Reads one line, its break taken off; `None` where it is no pattern.
    ///
    /// Empty lines, comments, and `!` and `/` alone are none.
    fn of(line: usize, text: &[u8]) -> Option<Pattern> {
        // Git ends the line at a NUL.
        let text = trimmed(text.split(|b| *b == 0).next().unwrap_or_default());
        if text.first() == Some(&b'#') {
            return None;
        }
        let (takes_back, named) = match text.strip_prefix(b"!") {
            Some(named) => (true, named),
            None => (false, text),
        };
        let (folders_alone, named) = match named.strip_suffix(b"/") {
            Some(named) => (true, named),
            None => (false, named),
        };
        if named.is_empty() {
            return None;
        }
        let whole_path = named.contains(&b'/');
        let steps = steps(named.strip_prefix(b"/").unwrap_or(named));
        Some(Pattern { line, text: text.to_vec(), takes_back, folders_alone, whole_path, steps })
    }

    /// Returns whether the pattern matches `path`, by its own line alone.
    ///
    /// `path` is from the file's own folder. What the line then does, leave
    /// out or take back, is [`Pattern::takes_back`]'s.
    fn takes(&self, path: &[u8], folder: bool) -> bool {
        (folder || !self.folders_alone) && self.places_after(self.subject(path)).is_some_and(|places| places[self.steps.len()])
    }

    /// Returns whether the pattern could match a path beneath `folder`.
    ///
    /// It is asked where nothing beneath the folder is looked at, to say of a
    /// line that it does nothing there. A name with no slash could always be
    /// one.
    fn reaches_beneath(&self, folder: &[u8]) -> bool {
        let goes_on = || self.places_after(&[folder, b"/"].concat()).is_some_and(|places| places[..self.steps.len()].contains(&true));
        !self.steps.contains(&Step::Never) && (!self.whole_path || goes_on())
    }

    /// Returns what of `path` the pattern is held to: all of it, or its name.
    fn subject<'p>(&self, path: &'p [u8]) -> &'p [u8] {
        match path.iter().rposition(|b| *b == b'/') {
            Some(slash) if !self.whole_path => &path[slash + 1..],
            _ => path,
        }
    }

    /// Returns the places the pattern may stand at once `text` is read, by the
    /// number of steps before each; `None` where it stands nowhere sooner.
    fn places_after(&self, text: &[u8]) -> Option<Vec<bool>> {
        let end = self.steps.len();
        let mut now = vec![false; end + 1];
        now[0] = true;
        self.go_on(&mut now);
        for byte in text {
            let mut next = vec![false; end + 1];
            for (at, step) in self.steps.iter().enumerate().filter(|(at, _)| now[*at]) {
                match step {
                    Step::Byte(b) if b == byte => next[at + 1] = true,
                    Step::Any if *byte != b'/' => next[at + 1] = true,
                    Step::OneOf(set) if holds(set, *byte) => next[at + 1] = true,
                    Step::Run if *byte != b'/' => next[at] = true,
                    Step::Through => next[at] = true,
                    _ => {}
                }
            }
            self.go_on(&mut next);
            if !next.contains(&true) {
                return None;
            }
            now = next;
        }
        Some(now)
    }

    /// Adds the places reached from those that stand with no byte read. Each
    /// lies further on, so one pass finds them all.
    fn go_on(&self, places: &mut [bool]) {
        for (at, step) in self.steps.iter().enumerate() {
            if places[at] {
                match step {
                    Step::Run | Step::Through => places[at + 1] = true,
                    Step::Folders => {
                        places[at + 1] = true;
                        places[at + 3] = true;
                    }
                    _ => {}
                }
            }
        }
    }
}

/// Returns `line` without the spaces at its end, but one after a `\`.
fn trimmed(line: &[u8]) -> &[u8] {
    let (mut kept, mut at) = (0, 0);
    while at < line.len() {
        // A backslash and what it stands before are one letter.
        let letter = if line[at] == b'\\' { 2 } else { 1 };
        let space = line[at] == b' ';
        at = line.len().min(at + letter);
        if !space {
            kept = at;
        }
    }
    &line[..kept]
}

/// Reads a pattern into its steps.
fn steps(pattern: &[u8]) -> Vec<Step> {
    let mut steps = Vec::with_capacity(pattern.len());
    let mut at = 0;
    while at < pattern.len() {
        match pattern[at] {
            b'\\' => {
                // One with nothing after it stands for no letter.
                steps.push(pattern.get(at + 1).map_or(Step::Never, |b| Step::Byte(*b)));
                at += 2;
            }
            b'?' => {
                steps.push(Step::Any);
                at += 1;
            }
            b'[' => match set(&pattern[at + 1..]) {
                Some((set, length)) => {
                    steps.push(Step::OneOf(Box::new(set)));
                    at += 1 + length;
                }
                None => {
                    steps.push(Step::Never);
                    return steps;
                }
            },
            b'*' => {
                let stars = pattern[at..].iter().take_while(|b| **b == b'*').count();
                let rest = &pattern[at + stars..];
                let opens = at == 0 || pattern[at - 1] == b'/';
                at += stars;
                if stars == 1 || !opens || !(rest.is_empty() || rest.starts_with(b"/") || rest.starts_with(b"\\/")) {
                    steps.push(Step::Run);
                } else if rest.starts_with(b"/") {
                    steps.extend([Step::Folders, Step::Through, Step::Byte(b'/')]);
                    at += 1;
                } else {
                    steps.push(Step::Through);
                }
            }
            byte => {
                steps.push(Step::Byte(byte));
                at += 1;
            }
        }
    }
    steps
}

/// Reads the set that stands after a `[`: its bytes, and how many bytes of the
/// pattern it takes with its `]`. `None` where it matches nothing: it is never
/// closed, or it names a class there is none of.
fn set(pattern: &[u8]) -> Option<(Set, usize)> {
    let mut set: Set = [0; 4];
    let mut take = |low: u8, high: u8| (low..=high).for_each(|b| set[usize::from(b >> 6)] |= 1 << (b & 63));
    let negated = matches!(pattern.first(), Some(b'!' | b'^'));
    let first = usize::from(negated);
    let mut at = first;
    // The byte a `-` after it would open a range from.
    let mut from = None;
    loop {
        match *pattern.get(at)? {
            // One that stands first is a letter of the set.
            b']' if at > first => break,
            b'\\' => {
                at += 1;
                let byte = *pattern.get(at)?;
                take(byte, byte);
                from = Some(byte);
            }
            b'-' if from.is_some() && pattern.get(at + 1).is_some_and(|b| *b != b']') => {
                at += 1;
                if pattern[at] == b'\\' {
                    at += 1;
                }
                take(from.take()?, *pattern.get(at)?);
            }
            b'[' if pattern.get(at + 1) == Some(&b':') => {
                let named = &pattern[at + 2..];
                let close = named.iter().position(|b| *b == b']')?;
                match named[..close].strip_suffix(b":") {
                    Some(name) => {
                        let holds = class(name)?;
                        (0..=u8::MAX).filter(holds).for_each(|b| take(b, b));
                        at += 2 + close;
                        from = None;
                    }
                    // No class is named so: the bracket is a letter.
                    None => {
                        take(b'[', b'[');
                        from = Some(b'[');
                    }
                }
            }
            byte => {
                take(byte, byte);
                from = Some(byte);
            }
        }
        at += 1;
    }
    if negated {
        set.iter_mut().for_each(|word| *word = !*word);
    }
    set[usize::from(b'/' >> 6)] &= !(1 << (b'/' & 63));
    Some((set, at + 1))
}

/// Returns whether `set` holds `byte`.
fn holds(set: &Set, byte: u8) -> bool {
    set[usize::from(byte >> 6)] & (1 << (byte & 63)) != 0
}

/// Returns the test for the class `name`, a `[:name:]` of a set.
fn class(name: &[u8]) -> Option<fn(&u8) -> bool> {
    Some(match name {
        b"alnum" => u8::is_ascii_alphanumeric,
        b"alpha" => u8::is_ascii_alphabetic,
        b"blank" => |b| matches!(b, b' ' | b'\t'),
        b"cntrl" => u8::is_ascii_control,
        b"digit" => u8::is_ascii_digit,
        b"graph" => u8::is_ascii_graphic,
        b"lower" => u8::is_ascii_lowercase,
        b"print" => |b| matches!(b, b' '..=b'~'),
        b"punct" => u8::is_ascii_punctuation,
        // Git's own four: no form feed and no vertical tab.
        b"space" => |b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'),
        b"upper" => u8::is_ascii_uppercase,
        b"xdigit" => u8::is_ascii_hexdigit,
        _ => return None,
    })
}

/// The patterns of one ignore file, in the order of their lines.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Patterns {
    patterns: Vec<Pattern>,
}

/// Why a pattern given by itself is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatternFault {
    /// It leaves no pattern, as a line of an ignore file: it is empty, a
    /// comment, or `!` or `/` alone. It would leave out nothing, unsaid.
    None {
        /// The pattern, as given.
        given: Vec<u8>,
    },
    /// It holds a line break, so it is more than one line.
    LineBreak {
        /// The pattern, as given.
        given: Vec<u8>,
    },
}

impl fmt::Display for PatternFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PatternFault::None { given } => write!(f, "`{}` is no pattern: as a line of an ignore file it leaves out nothing", given.escape_ascii()),
            PatternFault::LineBreak { given } => write!(f, "`{}` holds a line break, and a pattern is one line", given.escape_ascii()),
        }
    }
}

impl std::error::Error for PatternFault {}

impl Patterns {
    /// Reads the lines of an ignore file.
    ///
    /// A byte-order mark at its start is passed over, and one carriage return
    /// before a line's break or at the file's end is no part of the line.
    pub fn read(file: &[u8]) -> Patterns {
        let file = file.strip_prefix(b"\xef\xbb\xbf").unwrap_or(file);
        let lines = file.split(|b| *b == b'\n').map(|line| line.strip_suffix(b"\r").unwrap_or(line));
        Patterns { patterns: lines.enumerate().filter_map(|(n, line)| Pattern::of(n + 1, line)).collect() }
    }

    /// Reads patterns given one by one, each as one line of an ignore file
    /// (TREE-RECORD-1053).
    ///
    /// # Errors
    ///
    /// The first that holds a line break ([`PatternFault::LineBreak`]), then
    /// the first that leaves no pattern ([`PatternFault::None`]).
    pub fn given(given: &[Vec<u8>]) -> Result<Patterns, PatternFault> {
        if let Some(broken) = given.iter().find(|pattern| pattern.contains(&b'\n')) {
            return Err(PatternFault::LineBreak { given: broken.clone() });
        }
        let read = Patterns::read(&given.join(&b'\n'));
        let left = |n: usize| read.patterns.iter().any(|pattern| pattern.line == n + 1);
        match (0..given.len()).find(|n| !left(*n)) {
            Some(n) => Err(PatternFault::None { given: given[n].clone() }),
            None => Ok(read),
        }
    }

    /// Returns the line that decides about `path`, the last that matches it,
    /// by its own name alone and not by its folders'.
    ///
    /// `path` is from the folder the file stands in, and `folder` says whether
    /// a folder is there.
    pub fn deciding(&self, path: &[u8], folder: bool) -> Option<&Pattern> {
        self.patterns.iter().rev().find(|pattern| pattern.takes(path, folder))
    }

    /// Returns the number of each line that matches `path`, whichever of them
    /// decides.
    pub fn matching<'p>(&'p self, path: &'p [u8], folder: bool) -> impl Iterator<Item = usize> + 'p {
        self.patterns.iter().filter(move |pattern| pattern.takes(path, folder)).map(|pattern| pattern.line)
    }

    /// Returns the lines that take back in, and could match a path beneath
    /// `folder`.
    pub fn taking_back_beneath(&self, folder: &[u8]) -> Vec<&Pattern> {
        self.patterns.iter().filter(|pattern| pattern.takes_back && pattern.reaches_beneath(folder)).collect()
    }

    /// Returns every line, in the order they stand.
    pub fn iter(&self) -> impl Iterator<Item = &Pattern> {
        self.patterns.iter()
    }
}

/// Every ignore file of one name in a folder, each over its own folder.
///
/// The folder may be a part of a repository, and then a file of any folder
/// between the root and it may be among them: it reads the path from its own
/// folder, as git reads one (TREE-RECORD-1041).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ignores {
    /// The folder's path from the root, empty where no file above it is read.
    top: Vec<u8>,
    /// By the folder a file stands in, its path from the root.
    files: BTreeMap<Vec<u8>, Patterns>,
}

/// The line that decided about a path, and where it stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision<'i> {
    /// The folder of the file it is a line of, from the root.
    pub folder: &'i [u8],
    /// The line.
    pub pattern: &'i Pattern,
}

impl Ignores {
    /// Returns the files of a folder that stands at `top` beneath the root.
    pub fn beneath(top: &[u8]) -> Ignores {
        Ignores { top: top.to_vec(), files: BTreeMap::new() }
    }

    /// Adds the ignore file of `folder`, a path from the folder read, which
    /// holds `file`.
    pub fn add(&mut self, folder: &[u8], file: &[u8]) {
        self.files.insert(joined(&self.top, folder), Patterns::read(file));
    }

    /// Adds the ignore file of `folder`, a path from the root to a folder
    /// above the one read, which holds `file`.
    pub fn add_above(&mut self, folder: &[u8], file: &[u8]) {
        self.files.insert(folder.to_vec(), Patterns::read(file));
    }

    /// Returns the line that leaves out the folder read itself, or one above
    /// it, the topmost first.
    pub fn leaving_the_top_out(&self) -> Option<Decision<'_>> {
        let mut above: Vec<&[u8]> = folders_above(&self.top).filter(|folder| !folder.is_empty()).collect();
        above.reverse();
        let asked = above.into_iter().chain((!self.top.is_empty()).then_some(&self.top[..]));
        asked.filter_map(|folder| self.of_the_root(folder, true)).find(|decision| !decision.pattern.takes_back)
    }

    /// Returns the line that decides about `path`, by its own name alone.
    ///
    /// The files asked are those of the folders above it, the deepest first:
    /// the first that has a line matching it decides.
    pub fn deciding(&self, path: &[u8], folder: bool) -> Option<Decision<'_>> {
        self.of_the_root(&joined(&self.top, path), folder)
    }

    /// Returns the line that decides about `path`, a path from the root.
    fn of_the_root(&self, path: &[u8], folder: bool) -> Option<Decision<'_>> {
        folders_above(path).find_map(|above| {
            let (at, patterns) = self.files.get_key_value(above)?;
            let pattern = patterns.deciding(beneath(path, above), folder)?;
            Some(Decision { folder: at, pattern })
        })
    }

    /// Returns every line that takes back in and could match a path beneath
    /// `folder`, were anything beneath it looked at.
    pub fn taking_back_beneath(&self, folder: &[u8]) -> Vec<Decision<'_>> {
        let folder = joined(&self.top, folder);
        let mut found = Vec::new();
        for (at, patterns) in folders_above(&folder).filter_map(|above| self.files.get_key_value(above)) {
            found.extend(patterns.taking_back_beneath(beneath(&folder, at)).into_iter().map(|pattern| Decision { folder: at, pattern }));
        }
        found
    }

    /// Returns every line of the files that stand in the folder read or beneath
    /// it, and none of a file above it.
    pub fn within(&self) -> impl Iterator<Item = Decision<'_>> {
        let within = |folder: &[u8]| self.top.is_empty() || folder.strip_prefix(&self.top[..]).is_some_and(|rest| rest.is_empty() || rest[0] == b'/');
        self.files.iter().filter(move |(folder, _)| within(folder)).flat_map(|(folder, patterns)| patterns.iter().map(move |pattern| Decision { folder, pattern }))
    }

    /// Returns the lines within the folder read that leave out, and that match
    /// none of `paths` and none of the folders above them, each path from the
    /// folder read and given with whether it is a folder (TREE-RECORD-1875).
    pub fn unmet<'p>(&self, paths: impl IntoIterator<Item = (&'p [u8], bool)>) -> Vec<Decision<'_>> {
        let mut unmet: Vec<Decision<'_>> = self.within().filter(|line| !line.pattern.takes_back).collect();
        let mut asked = BTreeSet::new();
        for (path, folder) in paths {
            for (path, folder) in folders_above(path).filter(|above| !above.is_empty()).map(|above| (above, true)).chain([(path, folder)]) {
                if unmet.is_empty() {
                    return unmet;
                }
                if asked.insert((path, folder)) {
                    let whole = joined(&self.top, path);
                    unmet.retain(|line| !(stands_beneath(&whole, line.folder) && line.pattern.takes(beneath(&whole, line.folder), folder)));
                }
            }
        }
        unmet
    }

    /// Returns the path, from the folder read, of the file called `name` that
    /// stands in `folder`, a path from the root: one above the folder read
    /// opens with `../`.
    pub fn file_at(&self, name: Name, folder: &[u8]) -> Vec<u8> {
        let name = name.as_str().as_bytes();
        if self.top == folder {
            return name.to_vec();
        }
        match folder.strip_prefix(&self.top[..]) {
            Some(within) if self.top.is_empty() => joined(within, name),
            Some(within) if within.starts_with(b"/") => joined(&within[1..], name),
            _ => {
                let beneath = beneath(&self.top, folder).split(|b| *b == b'/').count();
                [&b"../".repeat(beneath)[..], name].concat()
            }
        }
    }
}

/// Which of the two ignore files a line stands in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Name {
    /// `.gitignore`, git's own.
    Gitignore,
    /// `.skepignore`, written for an import.
    Skepignore,
}

impl Name {
    /// Returns the file's name.
    pub fn as_str(self) -> &'static str {
        match self {
            Name::Gitignore => ".gitignore",
            Name::Skepignore => ".skepignore",
        }
    }
}

/// The ignore files of a folder, of both names.
///
/// Every `.skepignore` stands over every `.gitignore`, wherever the two are:
/// it is written for the act (TREE-RECORD-1039).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Rules {
    /// The files named `.gitignore`.
    pub gitignore: Ignores,
    /// The files named `.skepignore`.
    pub skepignore: Ignores,
}

impl Rules {
    /// Returns the ignore files of a folder that stands at `top` beneath a
    /// repository's root.
    pub fn beneath(top: &[u8]) -> Rules {
        Rules { gitignore: Ignores::beneath(top), skepignore: Ignores::beneath(top) }
    }

    /// Adds the ignore file called `name` of `folder`, which holds `file`.
    pub fn add(&mut self, name: Name, folder: &[u8], file: &[u8]) {
        match name {
            Name::Gitignore => self.gitignore.add(folder, file),
            Name::Skepignore => self.skepignore.add(folder, file),
        }
    }

    /// Returns the line that decides about `path`, by its own name alone, and
    /// which file it stands in.
    pub fn deciding(&self, path: &[u8], folder: bool) -> Option<(Name, Decision<'_>)> {
        let skeps = self.skepignore.deciding(path, folder).map(|decision| (Name::Skepignore, decision));
        skeps.or_else(|| self.gitignore.deciding(path, folder).map(|decision| (Name::Gitignore, decision)))
    }
}

/// Returns the folders `path` stands in, the deepest first and the top, whose
/// path is empty, last.
pub fn folders_above(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    let slashes = path.iter().enumerate().rev().filter(|(_, b)| **b == b'/').map(|(at, _)| &path[..at]);
    slashes.chain((!path.is_empty()).then_some(&path[..0]))
}

/// Returns the path of `name` in `folder`.
pub fn joined(folder: &[u8], name: &[u8]) -> Vec<u8> {
    if folder.is_empty() {
        name.to_vec()
    } else if name.is_empty() {
        folder.to_vec()
    } else {
        [folder, b"/", name].concat()
    }
}

/// Returns whether `path` stands beneath `folder`.
fn stands_beneath(path: &[u8], folder: &[u8]) -> bool {
    folder.is_empty() || path.strip_prefix(folder).is_some_and(|rest| rest.starts_with(b"/"))
}

/// Returns `path` from `folder`, one of the folders above it.
fn beneath<'p>(path: &'p [u8], folder: &[u8]) -> &'p [u8] {
    if folder.is_empty() {
        path
    } else {
        &path[folder.len() + 1..]
    }
}

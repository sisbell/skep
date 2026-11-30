//! §Request-side V-space values: a V-position, COPY's spec and the V-range.
//!
//! They are the depth-2 V-position ([`VPos`]), COPY's source specification
//! ([`VSpec`]), and the ordinal-level depth-2 V-range stated once from both
//! sides: [`as_ordinal_vspan`] reads one into an [`OrdinalVSpan`] (and
//! [`is_ordinal_vspan`] is its verdict), [`ordinal_vspan`] builds one. All
//! three are public, so the shape has one definition across every crate that
//! reads or builds a V-span.

use num_traits::Zero;
use skep_address::{content_subspace, Address, Nat, Span, Tumbler};

/// A depth-2 V-position `[subspace, ordinal]`.
///
/// Here m = 2 — ASN-0036 S8-depth, ASN-0084 scope; the position is
/// structurally depth-2, so "depth" needs no separate check.
///
/// Ordered as the depth-2 tumbler `[subspace, ordinal]` it denotes (T1):
/// subspace first, then ordinal. The derive compares fields in declaration
/// order, so the declaration order is the ordering — pinned against
/// `Tumbler`'s own order (`a_v_position_orders_as_its_tumbler`), which is
/// what a reordering of the fields would break.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VPos {
    /// The subspace numeral: s_C = 1 (content) or s_L = 2 (link), per ASN-0047.
    pub subspace: Nat,
    /// The 1-based ordinal within the subspace.
    pub ordinal: Nat,
}

impl VPos {
    /// Returns the content position at `ordinal`: `[s_C, ordinal]`.
    ///
    /// It lies in the subspace every edit op writes to. The constructing half
    /// of [`is_content`](VPos::is_content), as `Some` is of `is_some`: the
    /// numeral is M1's (T7), and a caller building a content position names
    /// the subspace by this rather than spelling `content_subspace()` beside
    /// the ordinal. Takes the ordinal by value, since the position keeps it.
    pub fn content(ordinal: Nat) -> VPos {
        VPos {
            subspace: content_subspace(),
            ordinal,
        }
    }

    /// Returns whether this position names the content subspace s_C.
    ///
    /// The numeral is M1's (T7), and naming the classification here is what
    /// keeps the five edit ops that gate on it from each restating the
    /// comparison — the same service the arrangement's own subspace selector
    /// performs on the ispan-list side, where "exactly these two subspaces
    /// exist" is answered by the arrangement rather than by every read that
    /// routes on a numeral.
    ///
    /// The verdict a refusal earns stays with the op that publishes it: this
    /// answers which subspace the position names, not what to do about it.
    pub fn is_content(&self) -> bool {
        self.subspace == content_subspace()
    }
}

/// One source-span for COPY (ASN-0118).
///
/// COPY transcludes `span` of `source`'s own arrangement — the address
/// named, never its reading surface ([`Vstream::copy`](crate::Vstream::copy)).
/// The span must satisfy [`is_ordinal_vspan`] and lie in the content subspace
/// (`NotOrdinalVSpan`/`SourceNotContentSubspace` otherwise — Conflicts #7).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VSpec {
    /// The document whose own arrangement the span is read from.
    pub source: Address,
    /// The V-span of `source` to transclude.
    pub span: Span,
}

/// The three quantities an ordinal-level depth-2 V-span names.
///
/// They are borrowed from the span [`as_ordinal_vspan`] read them out of.
/// Holding them is what lets a caller that has already asked whether a span
/// has this shape go on to use its parts, with no second extraction to
/// justify — and no second definition of where each part sits in the span,
/// which is what a caller reading `start.get(1)` or `width.get(2)` for itself
/// would be keeping.
///
/// Named fields, not a tuple: all three are `&Nat`, so a positional
/// destructuring would put them back within swapping distance of each other.
/// A view into the span, not a value of its own: three borrows and nothing
/// owned, so reading a span costs no allocation and the view cannot outlive
/// what it reads.
///
/// `Copy` because three shared references are, and `Debug`/`Eq` because a
/// value a test asserts about should print what it read rather than a
/// boolean — the same baseline the ispan's `OffsetRange` carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrdinalVSpan<'a> {
    /// The subspace numeral, `start.get(1)`.
    pub subspace: &'a Nat,
    /// The first named ordinal, `start.get(2)`.
    pub ordinal: &'a Nat,
    /// How many consecutive positions the span names, `width.get(2)`.
    pub count: &'a Nat,
}

impl OrdinalVSpan<'_> {
    /// Returns whether this span lies in the content subspace s_C.
    ///
    /// It is the [`VPos::is_content`] question asked of a span's borrowed
    /// numeral, so COPY's two subspace gates — the destination's and the
    /// source span's — read alike rather than one through a predicate and one
    /// raw — and so the content clause every neighbour judging a content
    /// V-span adds to the shape (M7's MAKELINK specs, M8's regions, M10's
    /// successor specs) has one spelling here rather than an index read
    /// apiece.
    pub fn is_content(&self) -> bool {
        *self.subspace == content_subspace()
    }
}

/// Reads `span` as an ordinal-level depth-2 V-range; `None` when it is not one.
///
/// Such a range is a count of positions within one subspace (ASN-0118 action
/// point 2). This is the one definition of that shape in M5, which is why its
/// two verdicts cannot drift apart:
/// [`M5State::resolve`](crate::M5State::resolve) folds a span this refuses to
/// ⟨⟩, and COPY rejects the same span as
/// [`CopyError::NotOrdinalVSpan`](crate::CopyError::NotOrdinalVSpan).
///
/// The condition is stated in full on [`is_ordinal_vspan`], its verdict.
/// Handing back the parts is what lets a caller read the subspace, ordinal
/// and count off a span whose shape is already settled, instead of
/// re-extracting components by index — which is what every neighbour that
/// judges a content V-span otherwise does, the content clause being the one
/// they add: M7's MAKELINK specs, M8's regions and M10's successor specs each
/// ask [`OrdinalVSpan::is_content`] of this reading, and M8 prices its walk
/// off `ordinal + count` rather than off the reach.
/// [`M5State::resolve`](crate::M5State::resolve) and COPY read the parts the
/// same way. Published for that reason;
/// [`is_ordinal_vspan`] is the verdict alone, for a caller that gates a span
/// and hands it on unread.
pub fn as_ordinal_vspan(span: &Span) -> Option<OrdinalVSpan<'_>> {
    let (start, width) = (span.start(), span.width());
    if start.len() != 2 || width.len() != 2 || !width.get(1).is_some_and(|w| w.is_zero()) {
        return None;
    }
    Some(OrdinalVSpan {
        subspace: start.get(1)?,
        ordinal: start.get(2)?,
        count: width.get(2)?,
    })
}

/// Returns whether `span` names an ordinal-level depth-2 V-range.
///
/// Such a range is a count of positions within one subspace (ASN-0118 action
/// point 2). The complete condition is
/// `#start == 2 ∧ #width == 2 ∧ width.get(1) == 0`: a span with `#start ≠ 2`
/// (below or above), a `#width ≠ 2`, or a level-uniform `[m, n]` width with
/// `m > 0` (action-point-1, which makes `width.get(2)` the wrong extraction)
/// each fail it.
///
/// Published so a caller building V-spans from a request can pre-validate and
/// tell "bad request" from "genuinely empty" before it asks. The verdict form
/// of [`as_ordinal_vspan`]'s reading, for a caller that gates a span and hands
/// it on unread; M6's SHOWORIGIN_V precondition asks the reading itself, and
/// M6's wider well-formedness gate deliberately leaves depth compatibility to
/// `resolve`'s defensive fold. A caller that goes on to use the parts asks the
/// reading, so no neighbour extracts a component by index. What
/// [`ordinal_vspan`] builds, this accepts.
pub fn is_ordinal_vspan(span: &Span) -> bool {
    as_ordinal_vspan(span).is_some()
}

/// Returns the span of `count` positions starting at the V-position `at`.
///
/// It is the span [`is_ordinal_vspan`] recognizes — the constructing half of
/// that one shape, so a producer of V-spans and its recognizer cannot come
/// apart.
///
/// The start is a [`VPos`] rather than a loose subspace/ordinal pair because
/// those two are one thing — the position the range opens at — and as two
/// same-typed arguments they could be handed over swapped, which builds a
/// well-formed span naming a subspace that selects nothing and reports as
/// emptiness far downstream.
///
/// `at` and `count` are taken by value, since the span keeps their components
/// — as [`VPos::content`] takes the ordinal it keeps: a caller done with them
/// hands them over, and one that keeps them clones at its own call.
///
/// `None` iff `count == 0`: M1's T12 rejects a zero-width span outright, the
/// empty designation being `SpanSet::empty()` rather than a degenerate span.
/// Every other argument yields a span, `at`'s components being unconstrained
/// naturals here — whether the subspace numeral selects an ispan-list is the
/// arrangement's question, answered where it is asked.
pub fn ordinal_vspan(at: VPos, count: Nat) -> Option<Span> {
    if count.is_zero() {
        return None;
    }
    let VPos { subspace, ordinal } = at;
    let start = Tumbler::new([subspace, ordinal]).expect("a two-component sequence is nonempty");
    let width = Tumbler::new([Nat::zero(), count]).expect("a two-component sequence is nonempty");
    Some(Span::new(start, width).expect("count ≥ 1 at action point 2 ⇒ T12-valid"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{n, t, vp, vspan};

    #[test]
    fn what_the_constructor_builds_the_reader_reads_back() {
        // The two halves of one shape: anything ordinal_vspan yields is an
        // ordinal-level depth-2 V-span, in either subspace — and reading it
        // recovers exactly the three quantities it was built from.
        for (sub, ord, count) in [(1u32, 1u32, 1u32), (1, 7, 4), (2, 1, 9)] {
            let s = ordinal_vspan(vp(sub, ord), n(count)).expect("count ≥ 1");
            assert!(is_ordinal_vspan(&s));
            assert_eq!(s.start(), &t(&[sub, ord]));
            assert_eq!(s.width(), &t(&[0, count]));
            // Compared as the value the reader hands back, not as a tuple
            // rebuilt from its fields: a failure then prints the span that
            // was read, which is the whole of what a diagnostic is for.
            assert_eq!(
                as_ordinal_vspan(&s).expect("what the constructor builds, the reader reads"),
                OrdinalVSpan {
                    subspace: &n(sub),
                    ordinal: &n(ord),
                    count: &n(count),
                }
            );
        }
        // Zero positions is not a span: ⟨⟩ designates nothing, T12 has no
        // zero-width value to hand back.
        assert!(ordinal_vspan(vp(1, 1), n(0)).is_none());
    }

    #[test]
    fn the_constructor_yields_a_span_exactly_when_the_count_is_positive_whatever_the_position() {
        // The law over positions no one chose — zero and the wire's widest
        // natural among them: where M1's T12 refused one, this public
        // function would panic rather than answer.
        let widest = Nat::from(10u32).pow(4096) - n(1);
        let naturals = [n(0), n(1), n(2), n(7), Nat::from(u64::MAX), widest];
        for subspace in &naturals {
            for ordinal in &naturals {
                for count in &naturals {
                    let at = VPos {
                        subspace: subspace.clone(),
                        ordinal: ordinal.clone(),
                    };
                    let built = ordinal_vspan(at, count.clone());
                    assert_eq!(
                        built.is_some(),
                        !count.is_zero(),
                        "[{subspace}, {ordinal}] × {count}"
                    );
                    if let Some(span) = built {
                        assert_eq!(
                            as_ordinal_vspan(&span)
                                .expect("what the constructor builds, the reader reads"),
                            OrdinalVSpan {
                                subspace,
                                ordinal,
                                count
                            },
                            "[{subspace}, {ordinal}] × {count}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_v_position_is_its_subspace_and_ordinal_in_that_order() {
        // Why the constructor takes a VPos and not two naturals: the two
        // components are not interchangeable, and a transposed pair names a
        // different position rather than failing.
        assert_eq!(vp(1, 2), vp(1, 2));
        assert_ne!(vp(1, 2), vp(2, 1));
        assert_ne!(ordinal_vspan(vp(1, 2), n(1)), ordinal_vspan(vp(2, 1), n(1)));
    }

    #[test]
    fn a_v_position_orders_as_its_tumbler() {
        // T1: a V-position orders as the depth-2 tumbler `[subspace, ordinal]`
        // it denotes, so every pair compares as `Tumbler`'s own order says.
        // `(1, 10)` against `(2, 1)` pins subspace-major order — a field
        // reordering would put the larger ordinal first — and `(1, 2)`
        // against `(1, 10)` pins that ordinals compare as numbers.
        let positions = [(1u32, 1u32), (1, 2), (1, 10), (2, 1), (2, 3)];
        for &(sa, oa) in &positions {
            for &(sb, ob) in &positions {
                assert_eq!(
                    vp(sa, oa).cmp(&vp(sb, ob)),
                    t(&[sa, oa]).cmp(&t(&[sb, ob])),
                    "[{sa}, {oa}] against [{sb}, {ob}]"
                );
            }
        }
    }

    #[test]
    fn a_position_says_which_subspace_it_names() {
        // The classification the edit ops gate on, asked of the position that
        // holds the numeral — so a position in the link subspace, or in a
        // numeral naming neither, is not content.
        assert!(vp(1, 2).is_content());
        assert!(!vp(2, 1).is_content());
        assert!(!vp(7, 1).is_content());
        // And the constructing half: a content position built by name is the
        // position its numerals spell, and it classifies as content.
        assert_eq!(VPos::content(n(2)), vp(1, 2));
        assert!(VPos::content(n(2)).is_content());
        // And the span reader answers the same question off its borrowed
        // numeral, which is what makes COPY's two subspace gates one rule.
        let content = vspan(1, 1, 3);
        assert!(as_ordinal_vspan(&content)
            .expect("a well-formed vspan reads")
            .is_content());
        let link = vspan(2, 1, 3);
        assert!(!as_ordinal_vspan(&link)
            .expect("a well-formed vspan reads")
            .is_content());
    }

    #[test]
    fn the_ordinal_vspan_shape_is_exactly_the_three_clauses() {
        // §2/§5: the usable form, and each way of failing it.
        // The link subspace is as usable a shape as the content one.
        assert!(is_ordinal_vspan(&vspan(1, 1, 3)));
        assert!(is_ordinal_vspan(&vspan(2, 4, 1)));
        // #start ≠ 2, below and above.
        let shallow = Span::new(t(&[5]), t(&[1])).expect("T12");
        assert!(!is_ordinal_vspan(&shallow));
        let deep = Span::new(t(&[1, 1, 1]), t(&[0, 0, 1])).expect("T12");
        assert!(!is_ordinal_vspan(&deep));
        // #width ≠ 2 alone, with the other two clauses satisfied. T12 admits
        // this span — action point 2 ≤ #start 2 — and its start is a
        // well-formed V-position with a zero at width position 1, so only
        // `#width == 2` stands between it and being read as five ordinals
        // from [1, 1]. Its reach is [1, 6, 0]: it names something else.
        let deep_width = Span::new(t(&[1, 1]), t(&[0, 5, 0])).expect("T12: action point 2 ≤ #start");
        assert!(!is_ordinal_vspan(&deep_width));
        // A level-uniform [m, n] width with m > 0 is action-point-1.
        let action_point_1 = Span::new(t(&[1, 1]), t(&[1, 0])).expect("T12");
        assert!(!is_ordinal_vspan(&action_point_1));
    }
}

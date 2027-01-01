//! A change of the caller's own that is not handed in, shown to them alone.

use serde_json::{json, Value};
use skep_client::change::{NoTitle, Open};
use skep_client::tree::read::Reader;

use super::super::in_change::paths::counted;
use super::super::in_change::{against, find, Told};
use super::super::reading::{document_text, joined, named, position, prints, Reading, Unread};
use super::super::texting::Under;
use super::theirs;
use crate::args::CommandLine;

/// Shows the change at `change`, which the caller made and has not handed in.
///
/// # Errors
///
/// What [`find`] gives, and what a comparison is refused for.
pub(super) fn shows(c: &CommandLine, reading: &Reading, change: &str) -> Result<(), Unread> {
    let _patiently = reading.board().patiently();
    let under = Under::open(reading)?;
    let made = gives(c, reading, &under, change);
    under.close();
    made
}

fn gives(c: &CommandLine, reading: &Reading, under: &Under<'_>, change: &str) -> Result<(), Unread> {
    let (within, open, come) = under.with(|session| {
        let mut reader = Reader::new(reading.board(), Some(session.token()));
        let within = find(reading, &mut reader, session.account(), change, false)?;
        let open = skep_client::change::open(&reader, session.account(), within.tree()).map_err(|refusal| reading.refused(&reader, refusal))?;
        let come = position(&reader, &within.found, None);
        Ok::<_, Unread>((within, open, come))
    })?;
    let title = open.into_iter().find(|open| open.address == change).map(|Open { title, .. }| title);
    let names = within.found.state.names();
    let mut files: Vec<(String, u64, Told)> = within.paths_told(reading, under, c.switch("--json"), None)?;
    for own in &within.kept.document().files {
        let Some((file, version)) = names.of(&own.file).and_then(|file| Some((file, file.version.as_deref()?))) else {
            return Err(Unread::refused(format!("nothing was shown: the change {change} edits the document {}, and the state {} has no such file.", own.file, within.state())));
        };
        let told = against(reading, under, c.switch("--json"), &named(reading.typed(&file.path).as_bytes()), &own.draft, version)?;
        let count = |of: &str| told.answer["lines"][of].as_str().and_then(|count| count.parse::<u64>().ok()).unwrap_or_default();
        files.push((file.path.clone(), count("added") + count("removed"), told));
    }
    // As a seal's are listed: what has no new line first, then the largest change.
    files.sort_by(|a, b| (a.1 != 0).cmp(&(b.1 != 0)).then_with(|| b.1.cmp(&a.1)).then_with(|| a.0.cmp(&b.0)));

    let mut said = vec![
        format!("The change {change} is yours, and is not handed in. It is private: nobody else is told by this command that it stands."),
        "title:".to_string(),
    ];
    said.extend(match &title {
        Some(Ok(title)) => theirs(title),
        Some(Err(NoTitle::Unknown(fault))) => vec![format!("  (not read: {fault})")],
        Some(Err(NoTitle::NotThere { address })) => vec![format!("  (its document says that it stands at {address}, and no words stand there)")],
        None => vec!["  (its start was cut off before its end, so nothing lists it)".to_string()],
    });
    said.push(format!("project:  {}", within.tree()));
    said.push(format!("over:     the state {}", within.state()));
    let seals = format!("by `{}`, which shows you first what that makes public.", within.line(reading, "seal", "", " -m <summary>"));
    said.push(match &within.later {
        _ if !within.is_whole() => "Whose turn it is: yours. It cannot be handed in while it is not whole. What was met, and what can be done, stands next.".to_string(),
        _ if within.is_not_sealed(reading).is_some() => format!("Whose turn it is: yours. {}", within.is_not_sealed(reading).unwrap_or_default()),
        Some(later) => format!("Whose turn it is: yours. The project has another state by now, {}, and a change that is handed in over this one cannot land. What gets it there is said below. It is then handed in, public for good, {seals}", later.acted.snapshot),
        None => format!("Whose turn it is: yours. It is handed in, public for good, {seals}"),
    });
    said.extend(within.not_whole(reading));
    let shown: Vec<&str> = within.kept.document().files.iter().map(|own| own.file.as_str()).collect();
    said.extend(within.beside(reading, &shown));
    said.push("There is no digest: a judgment is given to a seal, and this has none.".to_string());
    let count = counted(within.kept.document());
    said.push(match files.len() {
        0 => "It edits no file.".to_string(),
        _ if within.kept.document().has_paths() => format!("{}: what has no line to show first, and then the largest change first, by the lines that come and go.", count.replacen("it", "It", 1)),
        n => format!("It edits {n} {}, those with no new line first, and then the largest change first, by the lines that come and go.", if n == 1 { "file" } else { "files" }),
    });

    if c.switch("--json") {
        let title = title.and_then(Result::ok).map(|title| super::super::reading::text_or_hex("title", &title)).unwrap_or(("title".to_string(), Value::Null));
        let files: Vec<Value> = files.into_iter().map(|(path, _, told)| joined(json!({"path": path}), told.answer)).collect();
        let said: Vec<String> = reading.said.iter().chain(under.said.borrow().iter()).chain(&said).cloned().collect();
        let own = joined(Value::Object([title].into_iter().collect()), json!({"outcome": "unsealed", "seal": null, "digest": null, "files": files, "said": said, "ending": "done"}));
        prints(&document_text(&joined(within.facts(reading, come), own)))?;
        return Ok(());
    }
    let mut text = said.join("\n") + "\n";
    for (_, _, Told { first, rows, more, .. }) in &files {
        text += &format!("\n{first}\n");
        more.iter().for_each(|more| text += &format!("  {more}\n"));
        text += rows;
    }
    prints(&text)?;
    Ok(())
}

//! The readers that read many links or many documents, counted: what each
//! sends a board scripted for it, at one item, a hundred, 1,613 and one past
//! a wire list's worth, and what it answers — the answer a board read an
//! item at a time gives.
//!
//! The board is a script: a [`Dialer`] answering each frame by a closure
//! the cell writes, and keeping the name of every frame it serves, so a
//! cell counts the requests a reader makes with no daemon.

use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use skep_client::board::frames;
use skep_client::ceremony::registry_record::endpoint_history;
use skep_client::share::{issued, Grantee};
use skep_client::dial::{DialError, Dialer, Headers, Request, RequestHead, Response, StreamedResponse};
use skep_client::{Board, Origin};

/// The sizes a counted reader is read at: one item, a hundred, a work
/// document's records as measured, and one past a wire list's worth.
const SIZES: [u64; 4] = [1, 100, 1_613, 4_097];

/// A board answering each `/op` frame by `reply`, the frames' names kept.
struct Scripted {
    reply: Box<dyn Fn(&Value) -> Value + Send + Sync>,
    served: Mutex<Vec<String>>,
}

impl Dialer for Scripted {
    fn exchange(&self, _origin: &Origin, req: &Request) -> Result<Response, DialError> {
        assert_eq!(req.path, "/op", "the readers counted here read at the head");
        let frame: Value = serde_json::from_slice(&req.body).expect("a frame");
        self.served.lock().unwrap().push(frame["op"].as_str().unwrap_or("?").to_string());
        Ok(Response { status: 200, headers: Headers::default(), body: (self.reply)(&frame).to_string().into_bytes() })
    }

    fn stream(&self, _: &Origin, _: &RequestHead, _: &mut dyn std::io::Read, _: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
        unreachable!("no read counted here streams")
    }
}

/// A board over `reply`, and the script to count by.
fn scripted(reply: impl Fn(&Value) -> Value + Send + Sync + 'static) -> (Board, Arc<Scripted>) {
    let script = Arc::new(Scripted { reply: Box::new(reply), served: Mutex::new(Vec::new()) });
    (Board::new(Origin::parse("http://127.0.0.1:8642").expect("a canonical origin"), script.clone()), script)
}

/// How many frames named `op` the script served.
fn sent(script: &Scripted, op: &str) -> u64 {
    script.served.lock().unwrap().iter().filter(|served| *served == op).count() as u64
}

/// The lists a reader sends for `n` items: a wire list's worth apiece.
fn lists_for(n: u64) -> u64 {
    n.div_ceil(4_096)
}

/// The addresses a `read_link` frame asks, in its order.
fn asked(frame: &Value, member: &str) -> Vec<String> {
    frame[member].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect()
}

/// A home's endpoint history reads its links' values and its records'
/// atoms a list apiece: a home of `n` deposits, each a link of the endpoint
/// type from its own record atom, is read in the window's pages, one list
/// of the links a wire list's worth and one read of the atoms a wire list's
/// worth, and answers every deposit, in journal order, each naming the one
/// before it.
#[test]
fn a_homes_endpoint_history_reads_its_links_and_its_atoms_a_list_apiece() {
    const HOME: &str = "1.0.2.0.1";
    let ty = skep_registry::t_endpoint().to_string();
    let mut counted = Vec::new();
    for n in SIZES {
        let ty = ty.clone();
        let link = |i: u64| format!("{HOME}.0.2.{i}");
        let ordinal_of_link = |a: &str| a.rsplit('.').next().and_then(|i| i.parse::<u64>().ok()).expect("a link's ordinal");
        let (board, script) = scripted(move |f| match f["op"].as_str().unwrap_or("?") {
            "retrieve_doc_v_span_set" => json!({"as_of": 9, "resp": "span_set", "set": [{"start": "1.1", "width": format!("0.{n}")}]}),
            "find_links_v_history" => {
                let past = f["cur"].as_str().map_or(0, ordinal_of_link);
                let page = f["n"].as_u64().expect("a window's size");
                let last = (past + page).min(n);
                let rows: Vec<Value> = (past + 1..=last).map(|i| json!({"a": link(i), "at": 5, "retracted_at": null})).collect();
                json!({"as_of": 9, "resp": "links", "links": rows, "next": link(last), "exhausted": last == n})
            }
            "read_link" => {
                let entries: Vec<Value> = asked(f, "links")
                    .iter()
                    .map(|a| json!({"at": 5, "link": {"slots": [frames::unit_span(&format!("{HOME}.0.1.{}", ordinal_of_link(a))), [], frames::unit_span(&ty)]}, "retracted_at": null, "time": null, "time_from": null}))
                    .collect();
                json!({"as_of": 9, "resp": "link_value", "links": entries})
            }
            "image" => json!({"as_of": 9, "resp": "ispans", "ispans": [{"i_start": format!("{HOME}.0.1.1"), "width": n.to_string()}]}),
            "retrieve_v" => {
                let items: Vec<Value> = f["specs"]
                    .as_array()
                    .expect("specs")
                    .iter()
                    .map(|spec| {
                        let at: u64 = spec["span"]["start"].as_str().and_then(|s| s.strip_prefix("1.")).and_then(|i| i.parse().ok()).expect("a content position");
                        let replaces = if at == 1 { String::new() } else { format!(r#","replaces":"{}""#, link(at - 1)) };
                        json!({"atom": format!(r#"{{"type":"endpoint","origins":["https://{at}.example"]{replaces}}}"#)})
                    })
                    .collect();
                json!({"as_of": 9, "resp": "delivery", "items": items})
            }
            other => panic!("the history's read sends no {other}"),
        });
        let history = endpoint_history(&board, None, HOME).expect("the history");
        let (links, atoms) = (sent(&script, "read_link"), sent(&script, "retrieve_v"));
        println!("C-MEASURE endpoint_history, {n} deposits: {links} read_link and {atoms} retrieve_v of {} requests", script.served.lock().unwrap().len());
        assert_eq!(history.len() as u64, n, "every deposit is read");
        for (i, record) in history.iter().enumerate() {
            let at = i as u64 + 1;
            assert_eq!((record.link.as_str(), record.origins.as_slice(), record.honored), (link(at).as_str(), &[format!("https://{at}.example")][..], true), "the deposit at {at}");
        }
        counted.push((n, links, atoms));
    }
    // Each figure is said before any is judged.
    for (n, links, atoms) in counted {
        assert_eq!((links, atoms), (lists_for(n), lists_for(n)), "{n} deposits: a list of the links and a read of the atoms, a wire list's worth apiece");
    }
}

/// An account's issued grants are read a list of its doc 1's links: `n`
/// grants homed in the issuer's doc 1, each of a document of its own to one
/// account, are found by one discovery and read by one list a wire list's
/// worth, and every one is answered, in the order issued.
#[test]
fn an_accounts_issued_grants_are_read_a_list_of_its_links() {
    const ISSUER: &str = "1.0.1";
    const GRANTEE: &str = "1.0.7";
    let home = format!("{ISSUER}.0.1");
    let mut counted = Vec::new();
    for n in SIZES {
        let link = { let home = home.clone(); move |i: u64| format!("{home}.0.2.{i}") };
        let ordinal_of_link = |a: &str| a.rsplit('.').next().and_then(|i| i.parse::<u64>().ok()).expect("a link's ordinal");
        let prefix = |i: u64| format!("{ISSUER}.0.{}", 100 + i);
        let (board, script) = scripted({
            let link = link.clone();
            move |f| match f["op"].as_str().unwrap_or("?") {
                "find_links_ftt" if f["q"]["ty"][0]["start"] == frames::T_GRANT => json!({"as_of": 9, "resp": "addrs", "addrs": (1..=n).map(&link).collect::<Vec<_>>()}),
                "find_links_ftt" => json!({"as_of": 9, "resp": "addrs", "addrs": []}),
                "read_link" => {
                    let entries: Vec<Value> = asked(f, "links")
                        .iter()
                        .map(|a| json!({"at": 5, "link": {"slots": [frames::unit_span(&prefix(ordinal_of_link(a))), frames::unit_span(GRANTEE), frames::unit_span(frames::T_GRANT)]}, "retracted_at": null, "time": null, "time_from": null}))
                        .collect();
                    json!({"as_of": 9, "resp": "link_value", "links": entries})
                }
                other => panic!("the ledger's read sends no {other}"),
            }
        });
        let grants = issued(&board, None, ISSUER).expect("the issued grants");
        let lists = sent(&script, "read_link");
        println!("C-MEASURE share's issued grants, {n} grants: {lists} read_link of {} requests", script.served.lock().unwrap().len());
        assert_eq!(grants.len() as u64, n, "every grant is read");
        for (i, (grant, _)) in grants.iter().enumerate() {
            let at = i as u64 + 1;
            assert_eq!((grant.at.to_string(), grant.prefix.to_string(), &grant.grantee), (link(at), prefix(at), &Grantee::Account(skep_client::address::parse_address(GRANTEE).expect("an address"))), "the grant at {at}");
        }
        counted.push((n, lists));
    }
    for (n, lists) in counted {
        assert_eq!(lists, lists_for(n), "{n} grants: one list a wire list's worth");
    }
}

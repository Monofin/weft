//! Security requirements (Core 13): the commissioning window's limits, who
//! may open it again, the privacy of the node's store, and the statement of
//! the best practices Weft follows.

mod support;

use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use support::wire::*;
use support::*;
use weft_dnssd::matter::CommissioningMode;
use weft_im::clusters::access_control as acl;
use weft_im::*;
use weft_node::clusters::administrator_commissioning as ac;
use weft_node::runtime::{FileStore, Store};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Value};

fn list(items: impl IntoIterator<Item = Value>) -> Value {
    Value::Array(items.into_iter().map(Element::anonymous).collect())
}

fn in_commissioning_mode(w: &World) -> bool {
    w.commissionable()
        .is_some_and(|(_, t)| t.mode != CommissioningMode::Off)
}

// Commissioning and its announcement stop when the announcement duration
// (here 15 minutes) ends without commissioning; the window opened at power
// on, by the power cycle, and nothing opens it again by itself.
// req: CORE-13.3-001, CORE-13.3-002, CORE-13.6.2-003
#[test]
fn commissioning_ends_with_its_window() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    assert!(in_commissioning_mode(&w));
    w.advance(Duration::from_secs(899));
    assert!(in_commissioning_mode(&w));
    w.advance(Duration::from_secs(1));
    assert!(!in_commissioning_mode(&w));
    assert!(w.pase(a, PASSCODE).is_none());
    w.advance(Duration::from_secs(24 * 3600));
    assert!(!in_commissioning_mode(&w));
    assert!(w.pase(a, PASSCODE).is_none());
}

// Once commissioned, a window opens only for an Administrator: a node of
// the fabric with Operate privilege is refused, the administrator is not.
// req: CORE-13.3-009
#[test]
fn only_an_administrator_opens_commissioning_again() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let operator = ADMIN + 1;
    let entries = list([
        fields(&[
            (1, u(5)),
            (2, u(2)),
            (3, list([u(ADMIN)])),
            (4, Value::Null),
        ]),
        fields(&[
            (1, u(3)),
            (2, u(2)),
            (3, list([u(operator)])),
            (4, Value::Null),
        ]),
    ]);
    let st = w
        .write(
            a,
            c,
            AttributePath::new(0, acl::ID, acl::attr::ACL),
            entries,
        )
        .unwrap();
    assert!(st.iter().all(|s| *s == Status::SUCCESS));
    let m = w.admin();
    let mut d = drbg();
    w.admins[m].join_fabric(&mut d);
    let mc = w.case(m, NODE).expect("CASE");
    {
        let (who, s) = (m, mc);
        let r = w
            .invoke_timed(
                who,
                s,
                ac::ID,
                ac::cmd::OPEN_BASIC_COMMISSIONING_WINDOW,
                fields(&[(0, u(180))]),
            )
            .unwrap();
        assert_eq!(status(&r).status, Status::UNSUPPORTED_ACCESS);
        let r = w
            .invoke_timed(
                who,
                s,
                ac::ID,
                ac::cmd::OPEN_COMMISSIONING_WINDOW,
                ocw_fields(180, 34_567_890, 1234),
            )
            .unwrap();
        assert_eq!(status(&r).status, Status::UNSUPPORTED_ACCESS);
    }
    assert!(!in_commissioning_mode(&w));
    let r = w
        .invoke_timed(
            a,
            c,
            ac::ID,
            ac::cmd::OPEN_BASIC_COMMISSIONING_WINDOW,
            fields(&[(0, u(180))]),
        )
        .unwrap();
    assert_eq!(status(&r), StatusIB::SUCCESS);
    assert!(in_commissioning_mode(&w));
}

// The store holds the fabrics' operational private keys: only the owner
// may read or write it, even where an older file had a looser mode.
// req: CORE-13.6.1-003
#[test]
fn the_store_is_the_owners_alone() {
    let dir = std::env::temp_dir().join(format!("weft-store-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("node.tlv");
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, b"stale").unwrap();
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut s = FileStore::new(&path);
    s.save(b"record").unwrap();
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o600);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    s.save(b"record 2").unwrap();
    assert_eq!(mode(&path), 0o600);
    assert_eq!(&s.load().unwrap().unwrap()[..], b"record 2");
    std::fs::remove_dir_all(&dir).unwrap();
}

// Weft states, for every best practice of Core 13.6, whether it complies:
// docs/security.md has a row for each, with its answer.
// req: CORE-13.6-001, CORE-13.6-002
#[test]
fn the_best_practices_are_answered() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let matrix = std::fs::read_to_string(root.join("docs/requirements/requirements.csv")).unwrap();
    let statement = std::fs::read_to_string(root.join("docs/security.md")).unwrap();
    let answers: Vec<(&str, &str)> = statement
        .lines()
        .filter_map(|l| {
            let cells: Vec<&str> = l.split('|').map(str::trim).collect();
            (cells.len() > 3 && cells[1].starts_with("CORE-13.6")).then(|| (cells[1], cells[2]))
        })
        .collect();
    let ids: Vec<&str> = matrix
        .lines()
        .filter_map(|l| l.split(',').next())
        .filter(|id| id.starts_with("CORE-13.6"))
        .collect();
    assert_eq!(ids.len(), 40);
    for id in &ids {
        let a = answers.iter().find(|(i, _)| i == id);
        assert!(a.is_some(), "{id} has no answer in docs/security.md");
        let answer = a.unwrap().1;
        assert!(
            ["Complies", "Does not comply", "Not applicable"].contains(&answer),
            "{id}: {answer}"
        );
    }
    for (i, _) in &answers {
        assert!(ids.contains(i), "{i} is not a 13.6 row of the matrix");
    }
}

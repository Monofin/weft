//! The `weft-node` program's command line.

use std::process::Command;

/// Runs `weft-node` with arguments it refuses, and gives what it said.
fn refused(args: &[&str]) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_weft-node"))
        .args(args)
        .output()
        .unwrap();
    assert!(!o.status.success(), "{args:?} was taken");
    String::from_utf8(o.stderr).unwrap()
}

#[test]
fn a_mistyped_option_is_refused() {
    // The directory does not exist: were the option ignored, the message
    // would be about the factory data instead.
    let base = ["--dir", "/nonexistent/weft", "--interface", "lo"];
    let run = |more: &[&str]| {
        let mut a = vec!["run"];
        a.extend(base);
        a.extend(more);
        refused(&a)
    };
    assert!(run(&["--tpc", "off"]).contains("unknown option --tpc"));
    assert!(run(&["--tcp", "off"]).contains("factory.tlv"));
    // An option of the other command is unknown too.
    assert!(run(&["--passcode", "20202021"]).contains("unknown option --passcode"));
    assert!(refused(&["provision", "--vendor", "1"]).contains("unknown option --vendor"));
}

/// Every option the program reads is one it accepts: a missing entry in
/// the lists would make a documented option unusable.
#[test]
fn every_documented_option_is_known() {
    let source = include_str!("../src/bin/weft-node.rs");
    let usage: String = source
        .lines()
        .skip_while(|l| !l.contains("```text"))
        .skip(1)
        .take_while(|l| !l.contains("```"))
        .collect::<Vec<_>>()
        .join(" ");
    let (provision, run) = usage.split_once("weft-node run").unwrap();
    for (command, text) in [("provision", provision), ("run", run)] {
        let options: Vec<&str> = text
            .split(|c: char| !(c.is_ascii_lowercase() || c == '-'))
            .filter(|w| w.starts_with("--"))
            .collect();
        assert!(options.len() > 5, "{command}: {options:?}");
        for o in options {
            // Without a value the option is recognised and then refused.
            let said = refused(&[command, o]);
            assert!(said.contains("needs a value"), "{command} {o}: {said}");
        }
    }
}

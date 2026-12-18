//! Repository tasks for Weft.
//!
//! `cargo xtask trace` links tests to requirements. A test proves a
//! requirement by carrying a marker comment naming its ID from
//! `docs/requirements/requirements.csv`:
//!
//! ```text
//! // req: CORE-A.5.2-001
//! // req: CORE-A.2.4-002, CORE-A.2.4-003
//! ```
//!
//! The task fails when a marker names an ID the matrix does not have, and
//! prints coverage of in-scope requirements per segment. With `--segment S00`
//! it also lists that segment's in-scope requirements that no test names yet.
//!
//! `cargo xtask quote-scan --spec DIR [--words N]` looks for text copied
//! from the specifications before the repository is published: it fails
//! when a tracked file shares a run of N words (default 10) with the
//! plain-text specifications in DIR (`*.txt`), and lists where. Runs
//! that are data (hex test vectors, numbers) rather than prose are not
//! counted.
//!
//! `cargo xtask release-export --spec DIR --out OUT` writes the public
//! tree to OUT: the tracked files, less the private extraction tooling,
//! with the requirement matrix reduced to its identifiers and states (no
//! specification text), pointers to the private notes reworded, and each
//! `NAME.public.md` in place of its `NAME.md`. It
//! then runs the quote scan over OUT and fails
//! if anything quoted remains.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

struct Row {
    id: String,
    segment: String,
    scope: String,
    level: String,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("trace") => trace(&args[1..]),
        Some("quote-scan") => quote_scan(&args[1..]),
        Some("release-export") => release_export(&args[1..]),
        _ => {
            eprintln!(
                "usage: cargo xtask trace [--segment SNN] | quote-scan --spec DIR [--words N] | release-export --spec DIR --out OUT [--words N]"
            );
            ExitCode::FAILURE
        }
    }
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask sits in the repo root")
        .to_path_buf()
}

fn load_matrix(root: &Path) -> Result<Vec<Row>, String> {
    let path = root.join("docs/requirements/requirements.csv");
    let mut rd = csv::Reader::from_path(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let headers = rd.headers().map_err(|e| e.to_string())?.clone();
    let col = |name: &str| {
        headers
            .iter()
            .position(|h| h == name)
            .ok_or_else(|| format!("matrix has no column {name}"))
    };
    let (ci, cs, cc, cl) = (
        col("req_id")?,
        col("segment")?,
        col("scope")?,
        col("level")?,
    );
    let mut rows = Vec::new();
    for rec in rd.records() {
        let rec = rec.map_err(|e| e.to_string())?;
        rows.push(Row {
            id: rec[ci].to_owned(),
            segment: rec[cs].to_owned(),
            scope: rec[cc].to_owned(),
            level: rec[cl].to_owned(),
        });
    }
    Ok(rows)
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "target" || n == ".git") {
                continue;
            }
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// Finds `req:` markers in comments and returns the IDs with their files.
fn markers(root: &Path) -> BTreeMap<String, BTreeSet<String>> {
    let mut files = Vec::new();
    for d in ["crates", "examples", "tests"] {
        rust_files(&root.join(d), &mut files);
    }
    let mut found: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for f in files {
        let Ok(text) = fs::read_to_string(&f) else {
            continue;
        };
        let rel = f.strip_prefix(root).unwrap_or(&f).display().to_string();
        for line in text.lines() {
            let Some(i) = line.find("// req:") else {
                continue;
            };
            for id in line[i + "// req:".len()..].split(|c: char| c == ',' || c.is_whitespace()) {
                if !id.is_empty() {
                    found.entry(id.to_owned()).or_default().insert(rel.clone());
                }
            }
        }
    }
    found
}

/// The requirement IDs that `docs/deviations.md` names in its headings:
/// SHOULDs Weft does not follow, each with its reason.
fn deviations(root: &Path) -> BTreeSet<String> {
    let text = std::fs::read_to_string(root.join("docs/deviations.md")).unwrap_or_default();
    let mut ids = BTreeSet::new();
    for line in text.lines().filter(|l| l.starts_with('#')) {
        for word in line.split(|c: char| c.is_whitespace() || c == '(' || c == ')' || c == ',') {
            if word.contains('-')
                && word
                    .split('-')
                    .next()
                    .is_some_and(|d| ["CORE", "APP", "DEV", "NS"].contains(&d))
            {
                ids.insert(word.to_string());
            }
        }
    }
    ids
}

fn trace(args: &[String]) -> ExitCode {
    let root = root();
    let rows = match load_matrix(&root) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let found = markers(&root);
    let known: BTreeSet<&str> = rows.iter().map(|r| r.id.as_str()).collect();
    let unknown: Vec<_> = found
        .keys()
        .filter(|k| !known.contains(k.as_str()))
        .collect();

    // A deviation may only excuse an in-scope SHOULD.
    let deviated = deviations(&root);
    let mut bad: Vec<String> = Vec::new();
    for d in &deviated {
        match rows.iter().find(|r| &r.id == d) {
            Some(r) if r.level == "SHOULD" && r.scope == "in" => {}
            Some(r) => bad.push(format!("{d} is a {} row with scope {}", r.level, r.scope)),
            None => bad.push(format!("{d} is not in the matrix")),
        }
    }

    let mut per_seg: BTreeMap<&str, (usize, usize, usize)> = BTreeMap::new();
    for r in rows.iter().filter(|r| r.scope == "in") {
        let e = per_seg.entry(&r.segment).or_default();
        e.2 += 1;
        if found.contains_key(&r.id) {
            e.0 += 1;
        } else if deviated.contains(&r.id) {
            e.1 += 1;
        }
    }
    println!(
        "{:<8} {:>8} {:>8} {:>8}",
        "segment", "tested", "deviated", "in-scope"
    );
    for (s, (t, d, n)) in &per_seg {
        println!("{s:<8} {t:>8} {d:>8} {n:>8}");
    }

    // The whole of 1.6.1: every row of the matrix, whatever its scope.
    let total = rows.len();
    let tested = rows
        .iter()
        .filter(|r| r.scope == "in" && found.contains_key(&r.id))
        .count();
    let na = rows.iter().filter(|r| r.scope.starts_with("n/a")).count();
    let later = rows.iter().filter(|r| r.scope.starts_with("later")).count();
    let deferred = rows
        .iter()
        .filter(|r| r.scope.starts_with("deferred"))
        .count();
    let open = total - tested - na - later - deferred;
    println!(
        "\nWhole Matter 1.6.1 matrix: {tested} of {total} requirements tested ({:.1}%); \
         {later} not yet implemented; {deferred} deferred; {open} in scope but untested; \
         {na} not applicable to a node (with reasons)",
        tested as f64 * 100.0 / total as f64
    );

    if let Some(seg) = args
        .iter()
        .position(|a| a == "--segment")
        .and_then(|i| args.get(i + 1))
    {
        println!("\nIn-scope requirements of {seg} that no test names yet:");
        for r in rows.iter().filter(|r| &r.segment == seg && r.scope == "in") {
            if !found.contains_key(&r.id) && !deviated.contains(&r.id) {
                println!("  {} ({})", r.id, r.level);
            }
        }
    }

    for b in &bad {
        eprintln!("docs/deviations.md: {b}");
    }
    if unknown.is_empty() && bad.is_empty() {
        ExitCode::SUCCESS
    } else {
        for u in unknown {
            eprintln!(
                "unknown requirement ID in a req: marker: {u} ({:?})",
                found[u]
            );
        }
        ExitCode::FAILURE
    }
}

/// The lowercase words of a text: runs of letters and digits.
fn words(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect()
}

/// Whether a run of words is prose rather than data: test vectors in hex,
/// numbers and identifiers are facts, not text, so half the words at
/// least must be words of letters beyond the hex digits.
fn prose(ws: &[String]) -> bool {
    let wordy = ws
        .iter()
        .filter(|w| {
            w.chars().all(|c| c.is_alphabetic()) && w.chars().any(|c| !c.is_ascii_hexdigit())
        })
        .count();
    wordy * 2 >= ws.len()
}

fn shingle_hash(ws: &[String]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    ws.hash(&mut h);
    h.finish()
}

struct ScanArgs {
    spec: PathBuf,
    words: usize,
    out: Option<PathBuf>,
}

fn scan_args(args: &[String]) -> Result<ScanArgs, String> {
    let mut spec = None;
    let mut out = None;
    let mut words = 10usize;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--spec" => spec = it.next().map(PathBuf::from),
            "--out" => out = it.next().map(PathBuf::from),
            "--words" => match it.next().and_then(|v| v.parse().ok()) {
                Some(v) if v >= 4 => words = v,
                _ => return Err("--words N, N at least 4".into()),
            },
            o => return Err(format!("unknown argument {o}")),
        }
    }
    let spec = spec.ok_or("--spec DIR: the plain-text specifications")?;
    Ok(ScanArgs { spec, words, out })
}

/// The run hashes of the specifications' words.
fn spec_runs(spec: &Path, n: usize) -> Result<BTreeSet<u64>, String> {
    let mut known = BTreeSet::new();
    let mut sources = 0;
    for e in fs::read_dir(spec)
        .map_err(|e| format!("{}: {e}", spec.display()))?
        .flatten()
    {
        let p = e.path();
        if p.extension().is_some_and(|x| x == "txt")
            && let Ok(t) = fs::read_to_string(&p)
        {
            sources += 1;
            for w in words(&t).windows(n) {
                known.insert(shingle_hash(w));
            }
        }
    }
    if sources == 0 {
        return Err(format!("{}: no .txt specifications", spec.display()));
    }
    Ok(known)
}

fn tracked(root: &Path) -> Result<Vec<String>, String> {
    let o = std::process::Command::new("git")
        .arg("ls-files")
        .current_dir(root)
        .output()
        .map_err(|e| format!("git ls-files: {e}"))?;
    if !o.status.success() {
        return Err("git ls-files failed".into());
    }
    Ok(String::from_utf8_lossy(&o.stdout)
        .lines()
        .map(String::from)
        .collect())
}

/// Lists the files under `base` that quote the specifications; the
/// number of such files.
/// Runs reviewed as names or data rather than quoted prose, per file:
/// `xtask/quote-allow.txt`, lines of `path | words`. A run inside the
/// words given is not counted for that file.
fn allowed(root: &Path) -> Vec<(String, String)> {
    fs::read_to_string(root.join("xtask/quote-allow.txt"))
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('|'))
        .map(|(f, w)| (f.trim().to_string(), words(w).join(" ")))
        .collect()
}

fn scan(base: &Path, files: &[String], known: &BTreeSet<u64>, n: usize) -> usize {
    let allow = allowed(&root());
    let mut total = 0usize;
    for f in files {
        if f == "xtask/quote-allow.txt" {
            continue;
        }
        let Ok(t) = fs::read_to_string(base.join(f)) else {
            continue;
        };
        let mine: Vec<&String> = allow
            .iter()
            .filter(|(p, _)| p == f)
            .map(|(_, w)| w)
            .collect();
        let quoted = |w: &[String]| {
            prose(w) && known.contains(&shingle_hash(w)) && {
                let j = w.join(" ");
                !mine.iter().any(|a| a.contains(&j))
            }
        };
        let mut hits = Vec::new();
        for (i, line) in t.lines().enumerate() {
            if words(line).windows(n).any(quoted) {
                hits.push(i + 1);
            }
        }
        // Runs that cross lines: the file's words as a whole.
        let ws = words(&t);
        let matched: Vec<usize> = ws
            .windows(n)
            .enumerate()
            .filter(|(_, w)| quoted(w))
            .map(|(i, _)| i)
            .collect();
        let spans = matched.len();
        if spans > 0 {
            total += 1;
            let shown: Vec<String> = hits.iter().take(8).map(|l| l.to_string()).collect();
            println!(
                "{f}: {spans} run(s) of {n} words from the specifications; lines {}{}",
                if shown.is_empty() {
                    "-".into()
                } else {
                    shown.join(", ")
                },
                if hits.len() > 8 { ", ..." } else { "" }
            );
            // The first runs, joined where they overlap.
            let mut shown = 0;
            let mut i = 0;
            while i < matched.len() && shown < 3 {
                let start = matched[i];
                let mut end = start + n;
                while i + 1 < matched.len() && matched[i + 1] < end {
                    i += 1;
                    end = matched[i] + n;
                }
                println!("    \"{}\"", ws[start..end].join(" "));
                shown += 1;
                i += 1;
            }
        }
    }
    total
}

fn quote_scan(args: &[String]) -> ExitCode {
    let run = || -> Result<usize, String> {
        let a = scan_args(args)?;
        let known = spec_runs(&a.spec, a.words)?;
        let root = root();
        let files = tracked(&root)?;
        Ok(scan(&root, &files, &known, a.words))
    };
    finish(run())
}

fn finish(r: Result<usize, String>) -> ExitCode {
    match r {
        Ok(0) => {
            println!("no text from the specifications");
            ExitCode::SUCCESS
        }
        Ok(t) => {
            println!("{t} file(s) quote the specifications");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

/// Paths kept private: the tooling that reads the specifications, and
/// the notes that quote them (the errata and divergence record).
const PRIVATE: &[&str] = &["docs/requirements/extract/", "docs/spec-notes.md"];
const MATRIX: &str = "docs/requirements/requirements.csv";
/// The matrix columns that are published: identifiers and states.
const PUBLIC_COLUMNS: &[&str] = &[
    "req_id",
    "doc",
    "section",
    "chapter",
    "level",
    "role",
    "segment",
    "scope",
    "verification",
    "status",
    "verified_by",
];

fn release_export(args: &[String]) -> ExitCode {
    let run = || -> Result<usize, String> {
        let a = scan_args(args)?;
        let out = a
            .out
            .clone()
            .ok_or("--out OUT: where the public tree goes")?;
        if out.exists() {
            return Err(format!("{}: already there", out.display()));
        }
        let known = spec_runs(&a.spec, a.words)?;
        let root = root();
        // A `NAME.public.md` takes the place of `NAME.md`.
        let files: Vec<String> = tracked(&root)?
            .into_iter()
            .filter(|f| !PRIVATE.iter().any(|p| f.starts_with(p)) && !f.ends_with(".public.md"))
            .collect();
        for f in &files {
            let to = out.join(f);
            if let Some(d) = to.parent() {
                fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
            }
            let public = root.join(f.replace(".md", ".public.md"));
            if f.ends_with(".md") && public.exists() {
                fs::copy(&public, &to).map_err(|e| format!("{f}: {e}"))?;
            } else if f == MATRIX {
                public_matrix(&root.join(f), &to)?;
            } else if let Some(t) = unhook(f, &root.join(f)) {
                fs::write(&to, t).map_err(|e| format!("{f}: {e}"))?;
            } else {
                fs::copy(root.join(f), &to).map_err(|e| format!("{f}: {e}"))?;
            }
        }
        println!("{} files written to {}", files.len(), out.display());
        Ok(scan(&out, &files, &known, a.words))
    };
    finish(run())
}

/// The public text of a file that points at the private notes: the
/// README's row for them goes, and elsewhere a pointer names them as the
/// development notes. `None` when the file is copied as it is.
fn unhook(f: &str, path: &Path) -> Option<String> {
    const NOTES: &str = "docs/spec-notes.md";
    if f.starts_with("xtask/") {
        return None;
    }
    let t = fs::read_to_string(path).ok()?;
    if !t.contains(NOTES) {
        return None;
    }
    if f == "README.md" {
        let mut out: String = t
            .lines()
            .filter(|l| !l.contains(NOTES))
            .collect::<Vec<_>>()
            .join("\n");
        out.push('\n');
        return Some(out);
    }
    Some(
        t.replace(&format!("`{NOTES}`"), "the development notes")
            .replace(NOTES, "the development notes"),
    )
}

fn public_matrix(from: &Path, to: &Path) -> Result<(), String> {
    let mut rd = csv::Reader::from_path(from).map_err(|e| format!("{}: {e}", from.display()))?;
    let headers = rd.headers().map_err(|e| e.to_string())?.clone();
    let idx: Vec<usize> = PUBLIC_COLUMNS
        .iter()
        .map(|c| {
            headers
                .iter()
                .position(|h| h == *c)
                .ok_or_else(|| format!("matrix has no column {c}"))
        })
        .collect::<Result<_, _>>()?;
    let mut wr = csv::Writer::from_path(to).map_err(|e| format!("{}: {e}", to.display()))?;
    wr.write_record(PUBLIC_COLUMNS).map_err(|e| e.to_string())?;
    for r in rd.records() {
        let r = r.map_err(|e| e.to_string())?;
        wr.write_record(idx.iter().map(|&i| r.get(i).unwrap_or("")))
            .map_err(|e| e.to_string())?;
    }
    wr.flush().map_err(|e| e.to_string())
}

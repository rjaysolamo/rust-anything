use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail, ensure};
use regex::Regex;
use serde_json::{Map, Value, json};
use toml_edit::{DocumentMut, Item};

use crate::anneal;
use crate::bridge::{Domain, MANIFEST, Manifest};
use crate::front_door;
use crate::gate::{self, Check, GateOptions, TestCounts};
use crate::gate_settings::{self, Budget, EVERY, Settings};
use crate::harness::CASES;
use crate::obligations::{evidence::BINDINGS_FILE, standing::DECISIONS_FILE};
use crate::recording::{self, KNOWN_DIFFS, RECORDED_FROM, sha256_hex};
use crate::report::count;
use crate::walk::Canonical;

mod test_runs;

pub const NAME: &str = "trust changes";

#[derive(Debug, Clone, Default)]
pub struct Trust {
    pub base: Option<String>,
    pub accepted: Vec<String>,
    pub reviewed: Option<TestCounts>,
}

pub fn parse_digest(text: &str) -> Result<String, String> {
    let digest = text.trim().to_ascii_lowercase();
    if digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(digest)
    } else {
        Err("expected the 64 hex digits `gate --base` prints under its list".into())
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Change {
    text: String,
    content: String,
}

fn change(text: String, content: &Value) -> Change {
    let mut shown = String::new();
    for c in text.chars() {
        if c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
            shown.extend(c.escape_unicode());
        } else {
            shown.push(c);
        }
    }
    Change {
        text: shown,
        content: sha256_hex(content.to_string().as_bytes()),
    }
}

impl Change {
    fn line(&self) -> String {
        format!("{} [{}]", self.text, &self.content[..12])
    }
}

fn list_digest(crate_path: &str, changes: &[Change]) -> String {
    let lines: Vec<_> = changes.iter().map(|c| (&c.text, &c.content)).collect();
    sha256_hex(
        json!(["rust-anything/trust-changes@1", crate_path, lines])
            .to_string()
            .as_bytes(),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Row {
    name: String,
    call: String,
    id: String,
}

fn added<'a>(before: &[Row], now: &'a [Row]) -> Vec<&'a Row> {
    let mut left: HashMap<(&str, &str), usize> = HashMap::new();
    for row in before {
        *left.entry((&row.name, &row.id)).or_default() += 1;
    }
    now.iter()
        .filter(|row| match left.get_mut(&(&*row.name, &*row.id)) {
            Some(n) if *n > 0 => {
                *n -= 1;
                false
            }
            _ => true,
        })
        .collect()
}

fn by_name(rows: Vec<&Row>) -> BTreeMap<&str, Vec<&str>> {
    let mut out: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for row in rows {
        out.entry(&row.name).or_default().push(&row.id);
    }
    for ids in out.values_mut() {
        ids.sort_unstable();
    }
    out
}

#[derive(Debug, Default)]
struct Snapshot {
    manifest: Option<Manifest>,
    root: String,
    legacy: bool,
    lifted: bool,
    cases: Vec<Row>,
    known_diffs: Vec<Row>,
    known_failures: Vec<Row>,
    settings: Settings,
    tests: TestCounts,
    marks: [usize; 3],
    code: Vec<Row>,
    test_runs: test_runs::TestRuns,
    recorded_from: Value,
    anneal: BTreeMap<String, String>,
    original: Option<BTreeMap<String, String>>,
    decisions: Vec<Row>,
    cargo: BTreeMap<String, String>,
    files: BTreeMap<String, String>,
}

const MARKS: [&str; 3] = ["// recorded-literal:", "// INFALLIBLE:", "// SPAWNS:"];

const ANNEAL_DIR: &str = "anneal";
const TESTS: &str = "tests";
const ASSERTIONS: &str = "assertions";

fn code_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = gate::source_rs(dir);
    files.extend(gate::source_rs(&dir.join("tests")));
    files.retain(|file| !crate::batch_check::is_generated_test(dir, file));
    files
}

fn code(dir: &Path) -> Result<Vec<Row>> {
    let test = Regex::new(r"#\[\s*(?:(?:\w+::)*test|ignore|should_panic)\b[^{]*")?;
    let assertion = Regex::new(r"\b(?:debug_)?assert(?:_\w+)?![^;]*")?;
    let files = code_files(dir);
    let mut rows = Vec::new();
    let mut put = |name: &str, text: &str| {
        let words: Vec<_> = text.split_whitespace().collect();
        rows.push(Row {
            name: name.to_string(),
            call: String::new(),
            id: sha256_hex(words.join(" ").as_bytes()),
        });
    };
    for text in files.iter().filter_map(|f| std::fs::read_to_string(f).ok()) {
        for (name, found) in [(TESTS, &test), (ASSERTIONS, &assertion)] {
            for found in found.find_iter(&text) {
                put(name, found.as_str());
            }
        }
        let lines: Vec<_> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            for mark in MARKS
                .iter()
                .filter(|m| line.contains(m.trim_start_matches("// ")))
            {
                put(mark, &lines[i..lines.len().min(i + 2)].join(" "));
            }
        }
    }
    Ok(rows)
}

fn request_files(request: &[u8]) -> BTreeSet<String> {
    fn named(value: &Value, proof: bool, out: &mut BTreeSet<String>) {
        match value {
            Value::String(text) => {
                let path = slashed(&gate::lexical(Path::new(text)));
                if !proof && !path.is_empty() && !path.starts_with(['/', '.']) {
                    out.insert(path);
                }
            }
            Value::Array(list) => list.iter().for_each(|v| named(v, proof, out)),
            Value::Object(fields) => {
                for (key, value) in fields {
                    named(value, proof || is_proof(key), out);
                }
            }
            _ => {}
        }
    }
    let mut out = BTreeSet::new();
    if let Ok(request) = serde_json::from_slice(request) {
        named(&request, false, &mut out);
    }
    out
}

fn is_proof(name: &str) -> bool {
    name.to_ascii_lowercase().contains("proof")
}

fn is_source(name: &str) -> bool {
    name.ends_with(".rs") || name.ends_with("Cargo.toml") || name.ends_with("Cargo.lock")
}

fn anneal_files(dir: &Path) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let Some(request) = read_text(&dir.join(anneal::REQUEST))? else {
        return Ok(out);
    };
    let mut names = request_files(request.as_bytes());
    names.retain(|name| name.starts_with("anneal/") || !is_source(name));
    let in_folder = |name: &String| format!("{ANNEAL_DIR}/{name}");
    names.extend(names.iter().map(in_folder).collect::<Vec<_>>());
    let mut folders = vec![ANNEAL_DIR.to_string()];
    while let Some(folder) = folders.pop() {
        let entries =
            std::fs::read_dir(dir.join(&folder)).with_context(|| format!("reading {folder}"))?;
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') || is_proof(&name) {
                continue;
            }
            let path = format!("{folder}/{name}");
            if entry.file_type()?.is_dir() {
                folders.push(path);
            } else {
                names.insert(path);
            }
        }
    }
    for name in names {
        let file = dir.join(&name);
        if file.is_file() {
            let text = std::fs::read(&file).with_context(|| format!("reading {name}"))?;
            out.insert(name, text_id(&String::from_utf8_lossy(&text)));
        }
    }
    let request = serde_json::from_str(&request).map_or(request, |v: Value| sorted_deep(&v));
    out.insert(anneal::REQUEST.into(), text_id(&request));
    Ok(out)
}

fn sorted_deep(value: &Value) -> String {
    match value {
        Value::Object(fields) => {
            let fields: BTreeMap<_, _> = fields.iter().map(|(k, v)| (k, sorted_deep(v))).collect();
            format!("{fields:?}")
        }
        Value::Array(list) => format!("{:?}", list.iter().map(sorted_deep).collect::<Vec<_>>()),
        other => other.to_string(),
    }
}

fn read_text(path: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(crate::lang::without_bom(&text).to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

fn sorted(value: &Value) -> Value {
    match value {
        Value::Object(fields) => {
            let fields: BTreeMap<_, _> = fields.iter().collect();
            Value::Object(
                fields
                    .into_iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            )
        }
        other => other.clone(),
    }
}

fn cases(crate_dir: &Path) -> Result<Vec<Row>> {
    let Some(text) = read_text(&crate_dir.join(CASES))? else {
        return Ok(Vec::new());
    };
    let mut rows = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let mut case = crate::harness::parse_deep(line)
            .ok()
            .filter(Value::is_object)
            .with_context(|| format!("{CASES} line {} is not a recorded case", i + 1))?;
        if let Some(fields) = case.as_object_mut() {
            fields.remove(recording::FROM);
        }
        let name = case["fn"].as_str().or_else(|| case["class"].as_str());
        let call = ["fn", "args", "kwargs", "class", "ctor", "calls"].map(|k| &case[k]);
        rows.push(Row {
            name: name.unwrap_or("?").to_string(),
            call: sha256_hex(json!(call).to_string().as_bytes()),
            id: sha256_hex(sorted(&case).to_string().as_bytes()),
        });
    }
    Ok(rows)
}

fn toml_value(value: &toml_edit::Value) -> Value {
    use toml_edit::Value as Toml;
    match value {
        Toml::String(v) => json!(v.value()),
        Toml::Integer(v) => json!(v.value()),
        Toml::Float(v) => json!(v.value().to_string()),
        Toml::Boolean(v) => json!(v.value()),
        Toml::Datetime(v) => json!(v.value().to_string()),
        Toml::Array(list) => Value::Array(list.iter().map(toml_value).collect()),
        Toml::InlineTable(table) => {
            let fields: BTreeMap<_, _> = table.iter().collect();
            Value::Object(
                fields
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), toml_value(v)))
                    .collect(),
            )
        }
    }
}

fn toml_item(item: &Item) -> Value {
    let table = |table: &toml_edit::Table| {
        let fields: BTreeMap<_, _> = table.iter().collect();
        Value::Object(
            fields
                .into_iter()
                .map(|(k, v)| (k.to_string(), toml_item(v)))
                .collect(),
        )
    };
    match item {
        Item::None => Value::Null,
        Item::Value(value) => toml_value(value),
        Item::Table(t) => table(t),
        Item::ArrayOfTables(list) => Value::Array(list.iter().map(table).collect()),
    }
}

fn toml_file(root: &Path, rel: &str) -> Result<Option<Map<String, Value>>> {
    let Some(text) = read_text(&root.join(rel))? else {
        return Ok(None);
    };
    let doc: DocumentMut = text.parse().with_context(|| format!("reading {rel}"))?;
    match toml_item(doc.as_item()) {
        Value::Object(fields) => Ok(Some(fields)),
        _ => bail!("{rel} is not a TOML table"),
    }
}

fn decisions(root: &Path, rel: &str) -> Result<Vec<Row>> {
    let mut rows = Vec::new();
    for (table, entries) in toml_file(root, rel)?.unwrap_or_default() {
        let entries = match entries {
            Value::Array(entries) => entries,
            other => vec![other],
        };
        for mut entry in entries {
            if let Some(fields) = entry.as_object_mut() {
                for note in ["adr", "date", "reason"] {
                    fields.remove(note);
                }
            }
            let what = ["unit", "family", "obligation", "pattern"]
                .iter()
                .find_map(|k| entry[*k].as_str().map(str::to_string))
                .or_else(|| {
                    let items = entry["items"].as_array()?;
                    let items: Vec<_> = items.iter().filter_map(Value::as_str).collect();
                    Some(items.join(", "))
                })
                .unwrap_or_default();
            rows.push(Row {
                name: format!("{rel}: [[{table}]] {what}"),
                call: String::new(),
                id: sha256_hex(entry.to_string().as_bytes()),
            });
        }
    }
    Ok(rows)
}

const PACKAGE_METADATA: [&str; 16] = [
    "version",
    "description",
    "authors",
    "license",
    "license-file",
    "keywords",
    "categories",
    "repository",
    "homepage",
    "documentation",
    "readme",
    "publish",
    "include",
    "exclude",
    "metadata",
    "name",
];

fn cargo(rel: &str, doc: &Map<String, Value>, own: bool, out: &mut BTreeMap<String, String>) {
    fn tables(
        rel: &str,
        path: &str,
        fields: &Map<String, Value>,
        out: &mut BTreeMap<String, String>,
    ) {
        for (key, value) in fields {
            let at = if path.is_empty() {
                key.clone()
            } else {
                format!("{path}.{key}")
            };
            match value.as_object() {
                Some(deps) if key.ends_with("dependencies") => {
                    for (name, dep) in deps {
                        out.insert(format!("{rel}: [{at}] {name}"), dep.to_string());
                    }
                }
                Some(fields) if matches!(&*at, "target" | "package" | "workspace") => {
                    tables(rel, &at, fields, out);
                }
                Some(fields) if path == "target" => tables(rel, &at, fields, out),
                _ if path == "package" && PACKAGE_METADATA.contains(&&**key) => {}
                _ if path == "workspace"
                    && matches!(
                        &**key,
                        "members" | "exclude" | "default-members" | "package" | "metadata"
                    ) => {}
                _ => {
                    out.insert(format!("{rel}: [{at}]"), value.to_string());
                }
            }
        }
    }
    let mut doc = doc.clone();
    if !own {
        doc.retain(|k, _| matches!(&**k, "patch" | "replace" | "profile" | "workspace"));
    }
    tables(rel, "", &doc, out);
}

impl Snapshot {
    fn read(root: &Path, crate_rel: &Path, owner: &Path) -> Result<Self> {
        let dir = root.join(crate_rel);
        let mut s = Self::default();
        if let Some(text) = read_text(&dir.join(MANIFEST))? {
            let manifest = Manifest::parse(&text, &dir)?;
            s.root = match &manifest.root_written {
                Some(written) => gate::lexical(&crate_rel.join(written)),
                None => manifest.root.clone(),
            }
            .to_string_lossy()
            .replace('\\', "/");
            s.legacy = serde_json::from_str::<Value>(&text)
                .is_ok_and(|raw| raw["legacy_recording"] == json!(true));
            s.manifest = Some(manifest);
        }
        s.cases = cases(&dir)?;
        s.known_diffs = recording::known_diffs(&dir)?
            .into_iter()
            .map(|entry| Row {
                name: entry["fn"].as_str().unwrap_or("?").to_string(),
                call: String::new(),
                id: recording::permission_ids(&[entry]).concat(),
            })
            .collect();
        s.known_failures = crate::known_failures::read(&dir)?
            .into_iter()
            .map(|entry| Row {
                id: entry.id(),
                name: entry.name,
                call: String::new(),
            })
            .collect();
        s.settings = Settings::load(&dir)?.unwrap_or_default();
        s.tests = gate::test_counts(&dir);
        let (literals, infallible) = gate::marker_counts(&dir);
        let spawns = gate::source_rs(&dir)
            .iter()
            .filter_map(|file| std::fs::read_to_string(file).ok())
            .map(|text| text.lines().filter(|l| l.contains(gate::SPAWNS)).count())
            .sum();
        s.marks = [literals, infallible, spawns];
        s.code = code(&dir)?;
        let own_cargo = toml_file(&dir, "Cargo.toml")?;
        s.test_runs = test_runs::TestRuns::read(&dir, own_cargo.as_ref(), &code_files(&dir));
        s.anneal = anneal_files(&dir)?;
        s.lifted = gate::lifted_into(&dir).is_some();
        if let Some(text) = read_text(&dir.join(RECORDED_FROM))? {
            let saved: Value =
                serde_json::from_str(&text).with_context(|| format!("reading {RECORDED_FROM}"))?;
            s.original = saved[recording::FILE_DIGESTS].as_object().map(|files| {
                files
                    .iter()
                    .map(|(file, digest)| (file.clone(), digest.to_string()))
                    .collect()
            });
            s.recorded_from = saved;
        }
        for file in [DECISIONS_FILE, BINDINGS_FILE] {
            s.decisions.extend(decisions(&root.join(owner), file)?);
        }
        for name in BUILD_FILES.into_iter().chain([crate::pin::FILE]) {
            if let Some(text) = read_text(&dir.join(name))? {
                s.files.insert(format!("<crate>/{name}"), text_id(&text));
            }
        }
        if let Some(doc) = own_cargo {
            cargo("Cargo.toml", &doc, true, &mut s.cargo);
        }
        for above in crate_rel.ancestors().skip(1) {
            let rel = |name: &str| slashed(&above.join(name));
            for name in BUILD_FILES {
                if let Some(text) = read_text(&root.join(rel(name)))? {
                    s.files.insert(rel(name), text_id(&text));
                }
            }
            if let Some(doc) = toml_file(root, &rel("Cargo.toml"))? {
                cargo(
                    &format!("/{}", rel("Cargo.toml")),
                    &doc,
                    false,
                    &mut s.cargo,
                );
            }
        }
        Ok(s)
    }
}

const BUILD_FILES: [&str; 6] = [
    ".cargo/config.toml",
    ".cargo/config",
    "rust-toolchain.toml",
    "rust-toolchain",
    "clippy.toml",
    ".clippy.toml",
];

fn text_id(text: &str) -> String {
    sha256_hex(text.replace("\r\n", "\n").as_bytes())
}

fn slashed(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn looser(before: Option<f64>, now: Option<f64>) -> bool {
    before.is_some_and(|b| now.is_none_or(|n| n > b))
}

fn limit(value: Option<f64>) -> String {
    value.map_or("none".into(), |v| v.to_string())
}

fn without_lines(value: &Value) -> Value {
    match value {
        Value::Object(fields) => Value::Object(
            fields
                .iter()
                .filter(|(k, _)| *k != "line")
                .map(|(k, v)| (k.clone(), without_lines(v)))
                .collect(),
        ),
        Value::Array(list) => Value::Array(list.iter().map(without_lines).collect()),
        other => other.clone(),
    }
}

fn surface(m: &Manifest) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut put = |kind: &str, name: &str, value: Value| {
        out.entry(format!("{kind} `{name}`"))
            .or_default()
            .push(without_lines(&value).to_string());
    };
    for f in &m.exports {
        put("function", &f.name, json!(f));
    }
    for c in &m.classes {
        put("class", &c.name, json!(c));
    }
    for b in &m.batches {
        put("batch", &format!("{}:{}", b.function, b.param), json!(b));
    }
    out
}

fn domain_changes(before: &Domain, now: &Domain, out: &mut Vec<Change>) {
    for (function, params) in &now.params {
        for (param, values) in params {
            let was = before.values(function, param);
            if was.is_some_and(|was| was.iter().all(|v| values.contains(v))) {
                continue;
            }
            out.push(change(
                format!(
                    "{MANIFEST}: the domain of `{function}.{param}` is narrower, {} -> {}",
                    was.map_or("any value".into(), |was| count(was.len(), "value")),
                    count(values.len(), "value")
                ),
                &json!([was, values]),
            ));
        }
    }
    if now.generator.is_some() && now.generator != before.generator {
        out.push(change(
            format!("{MANIFEST}: the domain's input generator changed"),
            &json!([before.generator, now.generator]),
        ));
    }
}

fn manifest_changes(before: &Snapshot, now: &Snapshot, out: &mut Vec<Change>) {
    let Some(new) = &now.manifest else {
        if before.manifest.is_some() {
            out.push(change(format!("{MANIFEST} is gone"), &Value::Null));
        }
        return;
    };
    if let Some(old) = &before.manifest {
        for (field, was, is) in [
            ("root", &*before.root, &*now.root),
            ("unit", &*old.unit, &*new.unit),
            ("language", old.language.name(), new.language.name()),
            (
                "bridge kind",
                old.kind.label_for(old.language),
                new.kind.label_for(new.language),
            ),
        ] {
            if was != is {
                out.push(change(
                    format!("{MANIFEST}: the {field} changed, {was} -> {is}"),
                    &json!([was, is]),
                ));
            }
        }
        let is = surface(new);
        for (what, was) in surface(old) {
            match is.get(&what) {
                None => out.push(change(
                    format!("{MANIFEST}: {what} is no longer checked"),
                    &json!(was),
                )),
                Some(is) if *is != was => out.push(change(
                    format!("{MANIFEST}: the signature of {what} changed"),
                    &json!([was, is]),
                )),
                Some(_) => {}
            }
        }
        for kept in &new.js_only {
            if !old.js_only.iter().any(|k| k.name == kept.name) {
                out.push(change(
                    format!("{MANIFEST}: `{}` now stays in the original", kept.name),
                    &json!(kept.reason),
                ));
            }
        }
    }
    let old = before.manifest.as_ref();
    let tolerance = old.and_then(|m| m.float_tolerance);
    if new
        .float_tolerance
        .is_some_and(|t| tolerance.is_none_or(|was| t > was))
    {
        out.push(change(
            format!(
                "{MANIFEST}: the float tolerance is larger, {} -> {}",
                limit(tolerance),
                limit(new.float_tolerance)
            ),
            &json!([tolerance, new.float_tolerance]),
        ));
    }
    for (on, what) in [
        (
            new.ignore_key_order && !old.is_some_and(|m| m.ignore_key_order),
            "key order is now ignored",
        ),
        (
            !new.messages && old.is_some_and(|m| m.messages),
            "error messages are no longer compared",
        ),
        (
            new.no_messages && !old.is_some_and(|m| m.no_messages),
            "error text is now ignored (`no_messages`)",
        ),
        (
            now.legacy && !before.legacy,
            "the recording is now marked `legacy_recording`, which skips its fingerprint checks",
        ),
    ] {
        if on {
            out.push(change(format!("{MANIFEST}: {what}"), &Value::Null));
        }
    }
    let empty = Domain::default();
    domain_changes(old.map_or(&empty, |m| &m.domain), &new.domain, out);
}

fn case_changes(before: &Snapshot, now: &Snapshot, out: &mut Vec<Change>) {
    let mut answers: HashMap<&str, Vec<&str>> = HashMap::new();
    for row in added(&before.cases, &now.cases) {
        answers.entry(&row.call).or_default().push(&row.id);
    }
    let mut gone: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut changed: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    for row in added(&now.cases, &before.cases) {
        match answers.get_mut(&*row.call).and_then(Vec::pop) {
            Some(answer) => changed
                .entry(&row.name)
                .or_default()
                .push((&row.id, answer)),
            None => gone.entry(&row.name).or_default().push(&row.id),
        }
    }
    for (name, mut pairs) in changed {
        pairs.sort_unstable();
        out.push(change(
            format!(
                "{CASES}: the recorded answer of {} of `{name}` changed",
                count(pairs.len(), "call")
            ),
            &json!(pairs),
        ));
    }
    for (name, mut ids) in gone {
        ids.sort_unstable();
        out.push(change(
            format!(
                "{CASES}: {} of `{name}` no longer recorded",
                count(ids.len(), "call")
            ),
            &json!(ids),
        ));
    }
}

fn settings_changes(before: &Settings, now: &Settings, out: &mut Vec<Change>) {
    fn budget(s: &Settings, name: &str) -> Option<Budget> {
        s.budgets
            .get(name)
            .or_else(|| s.budgets.get(EVERY))
            .copied()
    }
    let file = gate_settings::FILE;
    let names: BTreeSet<_> = before.budgets.keys().chain(now.budgets.keys()).collect();
    for name in names {
        let Some(was) = budget(before, name) else {
            continue;
        };
        let is = budget(now, name).unwrap_or_default();
        for (field, was, is) in [
            (
                "max_times_original",
                was.max_times_original,
                is.max_times_original,
            ),
            ("max_ms", was.max_ms, is.max_ms),
        ] {
            if looser(was, is) {
                out.push(change(
                    format!(
                        "{file}: the budget `{field}` of `{name}` is looser, {} -> {}",
                        limit(was),
                        limit(is)
                    ),
                    &json!([was, is]),
                ));
            }
        }
    }
    if before.block_stdlib_copies && !now.block_stdlib_copies {
        out.push(change(
            format!("{file}: `block_stdlib_copies` is off"),
            &Value::Null,
        ));
    }
    if (now.anneal as u8) < before.anneal as u8 {
        out.push(change(
            format!(
                "{file}: `anneal` is lower, {:?} -> {:?}",
                before.anneal, now.anneal
            )
            .to_lowercase(),
            &Value::Null,
        ));
    }
}

fn recorded_from_changes(before: &Snapshot, now: &Snapshot, out: &mut Vec<Change>) {
    let (was, is) = (&before.recorded_from, &now.recorded_from);
    if was.is_null() || is.is_null() {
        return;
    }
    let dropped = |saved: &Value| saved["dropped"].as_u64();
    if let Some(left_out) = dropped(was)
        && dropped(is).is_none_or(|n| n < left_out)
        && left_out > 0
    {
        out.push(change(
            format!(
                "{RECORDED_FROM}: `dropped` is lower, {left_out} -> {}",
                dropped(is).map_or("none".into(), |n| n.to_string())
            ),
            &json!([was["dropped"], is["dropped"]]),
        ));
    }
    if let Some(allowed) = was["loosened"].as_object() {
        let mut gone = Vec::new();
        let mut looser = Vec::new();
        for (field, was) in allowed {
            let Some(is) = is["loosened"].get(field) else {
                gone.push(field);
                continue;
            };
            let more = match &**field {
                "float_tolerance" => {
                    is.as_f64()
                        .is_some_and(|is| was.as_f64().is_none_or(|was| is > was))
                        && before.manifest.as_ref().and_then(|m| m.float_tolerance)
                            == now.manifest.as_ref().and_then(|m| m.float_tolerance)
                }
                "messages" => {
                    *was == json!(true) && *is != json!(true) && setting(now, |m| m.messages)
                }
                "no_messages" => {
                    *was != json!(true) && *is == json!(true) && !setting(now, |m| m.no_messages)
                }
                "ignore_key_order" => {
                    *was != json!(true)
                        && *is == json!(true)
                        && !setting(now, |m| m.ignore_key_order)
                }
                _ => false,
            };
            if more {
                looser.push(field);
            }
        }
        for (fields, what) in [(gone, "no longer holds"), (looser, "allows more:")] {
            if !fields.is_empty() {
                let names: Vec<_> = fields.iter().map(|f| format!("`{f}`")).collect();
                out.push(change(
                    format!("{RECORDED_FROM}: `loosened` {what} {}", names.join(", ")),
                    &json!([was["loosened"], is["loosened"]]),
                ));
            }
        }
    }
    if before.original.is_some() && now.original.is_none() {
        out.push(change(
            format!("{RECORDED_FROM} no longer names the files of the original"),
            &was[recording::FILE_DIGESTS],
        ));
    }
}

fn setting(s: &Snapshot, read: impl Fn(&Manifest) -> bool) -> bool {
    s.manifest.as_ref().is_some_and(read)
}

fn anneal_changes(before: &Snapshot, now: &Snapshot, out: &mut Vec<Change>) {
    if before.settings.anneal == anneal::Mode::Off {
        return;
    }
    let whole = now.anneal.is_empty();
    for (file, was) in &before.anneal {
        if whole && file != anneal::REQUEST {
            continue;
        }
        let is = now.anneal.get(file);
        if is != Some(was) {
            out.push(change(
                format!("{file} {}", moved(Some(was), is)),
                &json!([was, is]),
            ));
        }
    }
}

fn test_changes(before: &Snapshot, now: &Snapshot, out: &mut Vec<Change>) {
    if now.lifted && !before.lifted {
        out.push(change(
            format!(
                "{}/{}: the crate is now marked lifted, so `build`, `api` and `behavior` do not run",
                front_door::APP_DIR,
                front_door::STATE_FILE
            ),
            &Value::Null,
        ));
    }
    let differ = |name: &str| {
        let ids = |rows: Vec<&Row>| by_name(rows).remove(name).map(|ids| json!(ids));
        json!([
            ids(added(&now.code, &before.code)),
            ids(added(&before.code, &now.code))
        ])
    };
    let (was, is) = (&before.tests, &now.tests);
    for (what, was, is, worse) in [
        (TESTS, was.tests, is.tests, is.tests < was.tests),
        (
            ASSERTIONS,
            was.asserts,
            is.asserts,
            is.asserts < was.asserts,
        ),
        (
            "ignored tests",
            was.ignored,
            is.ignored,
            is.ignored > was.ignored,
        ),
        (
            "tests marked `#[should_panic]`",
            was.should_panic,
            is.should_panic,
            is.should_panic > was.should_panic,
        ),
    ] {
        if worse {
            let kind = if what == ASSERTIONS {
                ASSERTIONS
            } else {
                TESTS
            };
            out.push(change(
                format!("{what}: {was} -> {is}"),
                &json!([was, is, differ(kind)]),
            ));
        }
    }
    for hidden in now.test_runs.hidden_since(&before.test_runs) {
        const SHOWN: usize = 5;
        let mut names: Vec<_> = hidden.names.iter().map(|n| format!("`{n}`")).collect();
        if names.len() > SHOWN {
            let more = names.len() - SHOWN;
            names.truncate(SHOWN);
            names.push(format!("{more} more"));
        }
        let names = if names.is_empty() {
            String::new()
        } else {
            format!(" ({})", names.join(", "))
        };
        out.push(change(
            format!(
                "{} a plain `cargo test` may leave out: {} -> {}{names}",
                hidden.what, hidden.was, hidden.is
            ),
            &json!([hidden.was, hidden.is, hidden.names, differ(hidden.what)]),
        ));
    }
    for ((mark, was), is) in MARKS.iter().zip(before.marks).zip(now.marks) {
        if is > was {
            out.push(change(
                format!("`{mark}` marks in the code: {was} -> {is}"),
                &json!([was, is, differ(mark)]),
            ));
        }
    }
}

fn changes(before: &Snapshot, now: &Snapshot) -> Vec<Change> {
    let mut out = Vec::new();
    manifest_changes(before, now, &mut out);
    case_changes(before, now, &mut out);
    for (file, was, is) in [
        (KNOWN_DIFFS, &before.known_diffs, &now.known_diffs),
        (
            crate::known_failures::FILE,
            &before.known_failures,
            &now.known_failures,
        ),
    ] {
        for (name, ids) in by_name(added(was, is)) {
            let entries = if ids.len() == 1 { "entry" } else { "entries" };
            out.push(change(
                format!("{file}: {} new {entries} for `{name}`", ids.len()),
                &json!(ids),
            ));
        }
    }
    settings_changes(&before.settings, &now.settings, &mut out);
    recorded_from_changes(before, now, &mut out);
    anneal_changes(before, now, &mut out);
    test_changes(before, now, &mut out);
    for (name, ids) in by_name(added(&before.decisions, &now.decisions)) {
        out.push(change(format!("{name} is new or changed"), &json!(ids)));
    }
    out
}

fn surroundings(before: &Snapshot, now: &Snapshot) -> Vec<Change> {
    let mut out = Vec::new();
    if let (Some(was), Some(is)) = (&before.original, &now.original)
        && was != is
    {
        let names: BTreeSet<_> = was.keys().chain(is.keys()).collect();
        let differ: Vec<_> = names
            .into_iter()
            .filter(|f| was.get(*f) != is.get(*f))
            .map(String::as_str)
            .collect();
        const SHOWN: usize = 5;
        let mut shown = differ[..differ.len().min(SHOWN)].join(", ");
        if differ.len() > SHOWN {
            shown.push_str(&format!(" and {} more", differ.len() - SHOWN));
        }
        out.push(change(
            format!("the original changed: {shown}"),
            &json!([was, is]),
        ));
    }
    let keys: BTreeSet<_> = before.cargo.keys().chain(now.cargo.keys()).collect();
    for key in keys {
        let (was, is) = (before.cargo.get(key), now.cargo.get(key));
        if was == is || (is.is_none() && key.contains("dependencies]")) {
            continue;
        }
        out.push(change(
            format!("{key} {}", moved(was, is)),
            &json!([was, is]),
        ));
    }
    let keys: BTreeSet<_> = before.files.keys().chain(now.files.keys()).collect();
    for key in keys {
        let (was, is) = (before.files.get(key), now.files.get(key));
        if was != is {
            out.push(change(
                format!("{key} {}", moved(was, is)),
                &json!([was, is]),
            ));
        }
    }
    out
}

fn moved(was: Option<&String>, is: Option<&String>) -> &'static str {
    match (was, is) {
        (None, _) => "is new",
        (_, None) => "is gone",
        _ => "changed",
    }
}

fn git_in(dir: &Path) -> Command {
    let mut git = Command::new("git");
    git.arg("-C")
        .arg(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_NO_REPLACE_OBJECTS", "1");
    for moved in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_NAMESPACE",
        "GIT_PREFIX",
    ] {
        git.env_remove(moved);
    }
    git
}

fn git(dir: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let out = git_in(dir)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .context("git could not be started, and --base reads the earlier version with it")?;
    ensure!(
        out.status.success(),
        "git {} failed: {}",
        args[0],
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(out.stdout)
}

pub(crate) fn git_line(dir: &Path, args: &[&str]) -> Result<String> {
    let out = String::from_utf8(git(dir, args)?).context("git printed a name that is not UTF-8")?;
    Ok(out.trim_end_matches(['\n', '\r']).to_string())
}

pub(crate) type Blob = (String, Option<Vec<u8>>);

pub(crate) fn blobs(repo: &Path, commit: &str, paths: &[String]) -> Result<Vec<Blob>> {
    ensure!(
        !paths.iter().any(|p| p.contains('\n')),
        "a file name with a line break cannot be read from a commit"
    );
    let mut child = git_in(repo)
        .args(["cat-file", "--batch", "--follow-symlinks"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("git could not be started, and --base reads the earlier version with it")?;
    let mut input = child.stdin.take().context("git has no input")?;
    let request: String = paths.iter().map(|p| format!("{commit}:{p}\n")).collect();
    let writer = std::thread::spawn(move || input.write_all(request.as_bytes()));
    let out = child.wait_with_output()?;
    let wrote = writer.join().is_ok_and(|r| r.is_ok());
    ensure!(
        out.status.success() && wrote,
        "git cat-file failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    let mut rest = &out.stdout[..];
    let mut found = Vec::new();
    for path in paths {
        let end = rest
            .iter()
            .position(|b| *b == b'\n')
            .context("git cat-file stopped early")?;
        let header = String::from_utf8_lossy(&rest[..end]).into_owned();
        rest = &rest[end + 1..];
        if header.ends_with(" missing") || header.ends_with(" ambiguous") {
            continue;
        }
        let size: usize = header
            .rsplit(' ')
            .next()
            .and_then(|n| n.parse().ok())
            .with_context(|| format!("git cat-file answered `{header}`"))?;
        ensure!(rest.len() > size, "git cat-file stopped early");
        let blob = header.split(' ').nth(1) == Some("blob");
        found.push((path.clone(), blob.then(|| rest[..size].to_vec())));
        rest = &rest[size + 1..];
    }
    Ok(found)
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const CRATE_FILES: [&str; 9] = [
    anneal::REQUEST,
    MANIFEST,
    CASES,
    KNOWN_DIFFS,
    crate::known_failures::FILE,
    gate_settings::FILE,
    RECORDED_FROM,
    crate::pin::FILE,
    "Cargo.toml",
];

fn under(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}/{name}")
    }
}

pub(crate) fn tree(repo: &Path, commit: &str, prefix: &str) -> Result<Vec<String>> {
    let mut args = vec!["ls-tree", "-r", "-z", "--name-only", "--full-tree", commit];
    let folder = format!("{prefix}/");
    if !prefix.is_empty() {
        args.extend(["--", &folder]);
    }
    String::from_utf8(git(repo, &args)?)
        .context("the commit holds a file name that is not UTF-8")
        .map(|list| {
            list.split('\0')
                .filter(|p| !p.is_empty())
                .map(str::to_string)
                .collect()
        })
}

fn copy_base(
    repo: &Path,
    commit: &str,
    files: &[String],
    here: &str,
    owner: &str,
) -> Result<Scratch> {
    let mut paths: BTreeSet<String> = files
        .iter()
        .filter(|p| {
            p.ends_with(".rs")
                && !p
                    .split('/')
                    .any(|part| matches!(part, "target" | ".git" | "node_modules"))
        })
        .cloned()
        .collect();
    for above in Path::new(here).ancestors() {
        for name in BUILD_FILES.into_iter().chain(["Cargo.toml"]) {
            paths.insert(under(&slashed(above), name));
        }
    }
    paths.extend(CRATE_FILES.map(|name| under(here, name)));
    let request = under(here, anneal::REQUEST);
    for (_, request) in blobs(repo, commit, &[request])? {
        let folder = under(here, ANNEAL_DIR);
        for name in request_files(&request.unwrap_or_default()) {
            paths.extend([under(here, &name), under(&folder, &name)]);
        }
        let inside = format!("{folder}/");
        paths.extend(files.iter().filter(|p| p.starts_with(&inside)).cloned());
    }
    let state = format!("../../{}/{}", front_door::APP_DIR, front_door::STATE_FILE);
    let state = gate::lexical(&Path::new(here).join(state));
    if !state.starts_with("..") {
        paths.insert(slashed(&state));
    }
    paths.extend([DECISIONS_FILE, BINDINGS_FILE].map(|name| under(owner, name)));
    let paths: Vec<_> = paths.into_iter().collect();
    let scratch = Scratch(crate::app::temp_dir("guard")?);
    std::fs::create_dir_all(scratch.0.join(here))?;
    let found = blobs(repo, commit, &paths)?;
    if let Some(lost) = paths
        .iter()
        .find(|p| files.contains(p) && !found.iter().any(|(path, _)| path == *p))
    {
        bail!("git could not read {lost} from the commit (a partial or damaged clone)");
    }
    for (path, content) in found {
        let Some(content) = content else { continue };
        ensure!(
            Path::new(&path)
                .components()
                .all(|c| matches!(c, Component::Normal(_))),
            "the commit holds a file outside the repository: {path}"
        );
        let file = scratch.0.join(&path);
        if let Some(dir) = file.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&file, content).with_context(|| format!("writing {}", file.display()))?;
    }
    Ok(scratch)
}

fn named(repo: &Path, crate_dir: &Path) -> Option<String> {
    let asked = gate::lexical(&std::path::absolute(crate_dir).ok()?);
    let top = asked
        .ancestors()
        .find(|above| above.canonical().is_ok_and(|above| above == repo))?;
    asked.strip_prefix(top).ok().map(slashed)
}

fn place(
    repo: &Path,
    commit: &str,
    crate_dir: &Path,
    here: &str,
    manifest: Option<&Manifest>,
) -> Result<Option<String>> {
    if let Some(asked) = named(repo, crate_dir).filter(|asked| asked != here)
        && tree(repo, commit, &asked)?.contains(&under(&asked, MANIFEST))
    {
        return Ok(Some(asked));
    }
    let mark = if manifest.is_some() {
        MANIFEST
    } else {
        "Cargo.toml"
    };
    if !blobs(repo, commit, &[under(here, MANIFEST), under(here, mark)])?.is_empty() {
        return Ok(Some(here.to_string()));
    }
    let Some(manifest) = manifest else {
        return Ok(None);
    };
    let moved_here = repo.join(here);
    let gone: Vec<String> = tree(repo, commit, "")?
        .into_iter()
        .filter(|p| {
            Path::new(p).file_name().is_some_and(|n| n == MANIFEST)
                && repo.join(p).canonical().ok() != Some(repo.join(p))
        })
        .collect();
    Ok(blobs(repo, commit, &gone)?
        .into_iter()
        .find(|(path, text)| {
            let old = repo.join(path);
            if old.parent().and_then(|dir| dir.canonical().ok()) == Some(moved_here.clone()) {
                return true;
            }
            let text = text.as_deref().unwrap_or_default();
            serde_json::from_slice::<Value>(text).is_ok_and(|m| {
                m["unit"] == json!(manifest.unit) || m["crate_name"] == json!(manifest.crate_name)
            })
        })
        .map(|(path, _)| {
            path.strip_suffix(MANIFEST)
                .unwrap_or_default()
                .trim_end_matches('/')
                .to_string()
        }))
}

struct Comparison {
    commit: String,
    here: String,
    there: Option<String>,
    changes: Vec<Change>,
    hint: Option<String>,
}

fn compare(crate_dir: &Path, base: &str) -> Result<Comparison> {
    ensure!(
        !base.trim().is_empty() && !base.starts_with('-'),
        "--base needs a commit, branch or tag, not `{base}`"
    );
    let dir = crate_dir.canonical()?;
    let repo = PathBuf::from(git_line(&dir, &["rev-parse", "--show-toplevel"])?).canonical()?;
    let spec = format!("{base}^{{commit}}");
    let commit = git_line(&repo, &["rev-parse", "--verify", "--quiet", &spec]).map_err(|_| {
        let fetch = match base.strip_prefix("origin/") {
            Some(branch) => format!("git fetch origin {}", crate::app::shell_quote(branch)),
            None if base.len() >= 7 && base.bytes().all(|b| b.is_ascii_hexdigit()) => {
                format!("git fetch origin {}", crate::app::shell_quote(base))
            }
            None => format!(
                "git fetch origin {}, then give --base FETCH_HEAD",
                crate::app::shell_quote(base)
            ),
        };
        anyhow::anyhow!(
            "this clone has no commit `{base}` (a CI checkout is often shallow). Fetch it: {fetch}"
        )
    })?;
    let crate_rel = dir
        .strip_prefix(&repo)
        .context("the crate is outside its repository")?
        .to_path_buf();
    let here = slashed(&crate_rel);
    let manifest = match Manifest::load(&dir) {
        Ok(m) => Some(m),
        Err(_) if !dir.join(MANIFEST).exists() => None,
        Err(e) => return Err(e),
    };
    let root = match &manifest {
        Some(m) => m.root.canonical().unwrap_or_else(|_| m.root.clone()),
        None => repo.clone(),
    };
    let owner = match root.strip_prefix(&repo) {
        Ok(rel) => rel.to_path_buf(),
        Err(_) => {
            for file in [DECISIONS_FILE, BINDINGS_FILE] {
                ensure!(
                    !root.join(file).exists(),
                    "{file} is in the original's repository, {}, and --base reads one repository",
                    root.display()
                );
            }
            PathBuf::new()
        }
    };
    let mut now = Snapshot::read(&repo, &crate_rel, &owner)?;
    now.lifted |= gate::lifted_into(crate_dir).is_some();
    let there = place(&repo, &commit, crate_dir, &here, manifest.as_ref())?;
    let head = git_line(&repo, &["rev-parse", "HEAD"])?;
    let shallow = git_line(&repo, &["rev-parse", "--is-shallow-repository"])? == "true";
    let hint = if head == commit {
        Some(
            "that is the commit checked out here, so only uncommitted changes were compared".into(),
        )
    } else if !shallow && git(&repo, &["merge-base", "--is-ancestor", &commit, "HEAD"]).is_err() {
        Some(format!(
            "HEAD does not contain {base}, so what changed there since the branch left it counts \
             too: merge it first, or name the commit the branch started from"
        ))
    } else {
        None
    };
    let folder = there.as_deref().unwrap_or(&here);
    let files = match &there {
        Some(there) => tree(&repo, &commit, there)?,
        None => Vec::new(),
    };
    let scratch = copy_base(&repo, &commit, &files, folder, &slashed(&owner))?;
    let before = Snapshot::read(&scratch.0, Path::new(folder), &owner)
        .with_context(|| format!("the crate as it was in {base}"))?;
    let mut changes = changes(&before, &now);
    if there.is_some() {
        changes.extend(surroundings(&before, &now));
        if before.original.is_none() || now.original.is_none() {
            changes.extend(original_differs(&repo, &commit, &root, manifest.as_ref())?);
        }
    }
    Ok(Comparison {
        commit,
        here,
        there,
        changes,
        hint,
    })
}

fn original_differs(
    repo: &Path,
    commit: &str,
    root: &Path,
    manifest: Option<&Manifest>,
) -> Result<Option<Change>> {
    let Some(unit) = manifest.and_then(|m| {
        let path = gate::lexical(&root.join(&m.unit));
        path.strip_prefix(repo).ok().map(slashed)
    }) else {
        return Ok(None);
    };
    let spec = format!(":(top,literal){unit}");
    let diff = git(
        repo,
        &[
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            commit,
            "--",
            &spec,
        ],
    )?;
    Ok((!diff.is_empty()).then(|| {
        change(
            format!("the original changed: {unit}"),
            &json!(sha256_hex(&diff)),
        )
    }))
}

pub(crate) fn check(
    crate_dir: &Path,
    opts: &GateOptions,
    notes: &mut Vec<String>,
) -> (Option<Check>, GateOptions) {
    let mut opts = opts.clone();
    let Some(base) = opts.trust.base.clone() else {
        return (None, opts);
    };
    let result = |passed: bool, detail: String, fix: Option<String>| {
        Some(Check::new(NAME, passed, detail).with_fix(fix))
    };
    let found = match compare(crate_dir, &base) {
        Ok(found) => found,
        Err(e) => {
            return (
                result(false, format!("could not compare with {base}: {e:#}"), None),
                opts,
            );
        }
    };
    let short = &found.commit[..found.commit.len().min(12)];
    let digest = list_digest(&found.here, &found.changes);
    let list: Vec<String> = found.changes.iter().map(Change::line).collect();
    let accepted = opts.trust.accepted.contains(&digest);
    let hint = found
        .hint
        .as_ref()
        .map_or(String::new(), |hint| format!("; {hint}"));
    let Some(there) = &found.there else {
        let mut note = format!(
            "new crate: {base} ({short}) has none at {}, so nothing was compared",
            found.here
        );
        if !list.is_empty() {
            note.push_str(&format!(
                ". It starts with: {}. SHA-256 of this list: {digest}",
                list.join("; ")
            ));
        }
        notes.push(note);
        if accepted {
            opts.trust.reviewed = Some(reviewed(crate_dir));
        }
        return (
            Some(Check::not_run(
                NAME,
                "the base has no crate here",
                format!("not compared: {base} ({short}) has no crate here{hint}"),
            )),
            opts,
        );
    };
    let from = if *there == found.here {
        format!("{base} ({short})")
    } else {
        format!("{base} ({short}), where the crate was {there}")
    };
    if list.is_empty() {
        opts.trust.reviewed = Some(reviewed(crate_dir));
        return (
            result(
                true,
                format!("found no weaker check or changed reference since {from}{hint}"),
                None,
            ),
            opts,
        );
    }
    let total = count(list.len(), "change");
    if accepted {
        opts.trust.reviewed = Some(reviewed(crate_dir));
        notes.push(format!(
            "{total} to what the gate checks since {from}, accepted with --accept-trust-changes \
             {digest}: {}",
            list.join("; ")
        ));
        return (
            result(
                true,
                format!("{total} since {from}, accepted by the digest of the list{hint}"),
                None,
            ),
            opts,
        );
    }
    let detail = format!(
        "{total} since {from} to what the gate checks or compares with{hint}\n{}\nSHA-256 of this \
         list: {digest}",
        list.iter()
            .map(|line| format!("- {line}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    (
        result(
            false,
            detail,
            Some("undo each change listed, then run gate again".into()),
        )
        .map(|check| {
            check.with_owner_options(Some(format!(
                "keep the changes after reading each line: --accept-trust-changes {digest}; it \
                 stops counting when the list changes"
            )))
        }),
        opts,
    )
}

fn reviewed(crate_dir: &Path) -> TestCounts {
    let counts = gate::test_counts(crate_dir);
    TestCounts {
        known_diffs_accepted: counts.known_diffs,
        ..counts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Repo(Scratch);

    const CRATE: &str = "rust/unit";

    fn run_git(dir: &Path, args: &[&str]) {
        git(
            dir,
            &[
                &["-c", "user.name=t", "-c", "user.email=t@example.com"],
                args,
            ]
            .concat(),
        )
        .unwrap();
    }

    impl Repo {
        fn new() -> Self {
            let repo = Self(Scratch(crate::app::temp_dir("guard-test").unwrap()));
            run_git(&repo.0.0, &["init", "-q", "-b", "main"]);
            repo.write("src/a.ts", "export function f(s: string) { return s }\n");
            repo.write("Cargo.toml", "[workspace]\nmembers = [\"rust/unit\"]\n");
            repo.put(MANIFEST, &manifest().to_string());
            repo.put(
                "Cargo.toml",
                "[package]\nname = \"unit\"\nversion = \"0.1.0\"\n\n[dependencies]\nregex = \"1\"\n\n[lints.rust]\nunsafe_code = \"forbid\"\n",
            );
            repo.put(
                CASES,
                "{\"fn\":\"f\",\"args\":[\"\"],\"ok\":\"\"}\n{\"fn\":\"f\",\"args\":[\"secret\"],\"ok\":\"secret\"}\n",
            );
            repo.put(RECORDED_FROM, &recorded_from(|_| {}));
            repo.put("src/lib.rs", "mod port;\n");
            repo.put(crate::anneal::REQUEST, REQUEST);
            repo.put("anneal/Spec.lean", "theorem f : 1 = 1\n");
            repo.put("anneal/Proof.lean", "rfl\n");
            repo.put("spec/Extra.lean", "theorem g : 2 = 2\n");
            repo.put(
                gate_settings::FILE,
                "{\"budgets\":{\"*\":{\"max_ms\":2.0}},\"block_stdlib_copies\":true,\"anneal\":\"require\"}",
            );
            repo.put("src/port.rs", PORT);
            repo.commit();
            repo
        }

        fn write(&self, rel: &str, text: &str) {
            let path = self.0.0.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }

        fn put(&self, name: &str, text: &str) {
            self.write(&format!("{CRATE}/{name}"), text);
        }

        fn commit(&self) {
            run_git(&self.0.0, &["add", "-A"]);
            run_git(&self.0.0, &["commit", "-q", "-m", "x"]);
        }

        fn dir(&self) -> PathBuf {
            self.0.0.join(CRATE)
        }

        fn check(&self, base: &str, accepted: &[String]) -> (Check, GateOptions, Vec<String>) {
            check_at(&self.dir(), base, accepted)
        }
    }

    fn check_at(dir: &Path, _base: &str, accepted: &[String]) -> (Check, GateOptions, Vec<String>) {
        let mut notes = Vec::new();
        let base = git_line(dir, &["rev-parse", "HEAD"]).unwrap();
        let opts = GateOptions {
            trust: Trust {
                base: Some(base),
                accepted: accepted.to_vec(),
                reviewed: None,
            },
            ..GateOptions::default()
        };
        let (found, opts) = check(dir, &opts, &mut notes);
        (found.unwrap(), opts, notes)
    }

    const PORT: &str = "pub fn f(s: String) -> Result<String, String> {\n    Ok(s)\n}\n\n#[test]\nfn keeps() {\n    assert!(f(String::new()).is_ok());\n}\n";

    fn manifest() -> Value {
        let function = |name: &str| {
            json!({
                "name": name, "file": "src/a.ts", "line": 1, "returns": "string",
                "is_async": false,
                "params": [{ "name": "s", "ts_type": "string", "optional": false, "rest": false }],
            })
        };
        json!({
            "schema": "rust-anything/bridge@1", "root": "../..", "unit": "src/a.ts",
            "language": "ts", "kind": "napi", "crate_name": "unit", "messages": true,
            "exports": [function("f"), function("g")],
            "domain": { "params": { "g": { "s": ["a", "b"] } } },
        })
    }

    const REQUEST: &str = "{\"functions\": [\"f\", \"g\"], \"source\": \"src/port.rs\", \"spec\": [\"anneal/Spec.lean\", \"spec/Extra.lean\"], \"proof\": \"anneal/Proof.lean\"}\n";

    fn recorded_from(edit: impl Fn(&mut Value)) -> String {
        let mut saved = json!({
            "file_sha256": { "src/a.ts": "aa" }, "generated": 5, "dropped": 3,
            "loosened": {
                "float_tolerance": null, "ignore_key_order": false,
                "messages": true, "no_messages": false,
            },
        });
        edit(&mut saved);
        saved.to_string()
    }

    fn digest_in(text: &str) -> String {
        let at = text.find("SHA-256 of this list: ").unwrap() + "SHA-256 of this list: ".len();
        text[at..at + 64].to_string()
    }

    fn edited(edit: impl Fn(&mut Value)) -> String {
        let mut m = manifest();
        edit(&mut m);
        m.to_string()
    }

    #[test]
    fn each_weakened_check_is_named() {
        let settings = |text: &str| (gate_settings::FILE, text.to_string());
        let one = "{\"fn\":\"f\",\"args\":[\"\"],\"ok\":\"\"}\n";
        let rows: Vec<((&str, String), &str)> = vec![
            ((CASES, one.into()), "1 call of `f` no longer recorded"),
            (
                (CASES, format!("{one}{{\"fn\":\"f\",\"args\":[\"secret\"],\"ok\":\"\"}}\n")),
                "the recorded answer of 1 call of `f` changed",
            ),
            (
                (KNOWN_DIFFS, "{\"fn\":\"f\",\"args\":[\"\"],\"actual\":{\"ok\":1},\"reason\":\"r\"}\n".into()),
                "known-diffs.jsonl: 1 new entry for `f`",
            ),
            (
                (crate::known_failures::FILE, "f 0123456789abcdef\n".into()),
                "known-failures.txt: 1 new entry for `f`",
            ),
            ((MANIFEST, edited(|m| m["float_tolerance"] = json!(0.1))), "float tolerance is larger, none -> 0.1"),
            ((MANIFEST, edited(|m| m["ignore_key_order"] = json!(true))), "key order is now ignored"),
            ((MANIFEST, edited(|m| m["messages"] = json!(false))), "error messages are no longer compared"),
            ((MANIFEST, edited(|m| m["no_messages"] = json!(true))), "error text is now ignored"),
            ((MANIFEST, edited(|m| m["legacy_recording"] = json!(true))), "now marked `legacy_recording`"),
            ((MANIFEST, edited(|m| m["unit"] = json!("src/b.ts"))), "the unit changed, src/a.ts -> src/b.ts"),
            ((MANIFEST, edited(|m| m["kind"] = json!("wasm"))), "the bridge kind changed"),
            (
                (MANIFEST, edited(|m| m["domain"]["params"]["f"] = json!({ "s": ["a"] }))),
                "the domain of `f.s` is narrower, any value -> 1 value",
            ),
            (
                (MANIFEST, edited(|m| m["domain"]["params"]["g"]["s"] = json!(["a", "c", "d"]))),
                "the domain of `g.s` is narrower, 2 values -> 3 values",
            ),
            (
                (MANIFEST, edited(|m| m["domain"]["generator"] = json!("true"))),
                "input generator changed",
            ),
            (
                (MANIFEST, edited(|m| {
                    m["exports"].as_array_mut().unwrap().remove(1);
                    m["domain"] = json!({});
                })),
                "function `g` is no longer checked",
            ),
            (
                (MANIFEST, edited(|m| m["exports"][0]["params"][0]["ts_type"] = json!("\"a\" | \"b\""))),
                "the signature of function `f` changed",
            ),
            (
                (MANIFEST, edited(|m| m["js_only"] = json!([{ "name": "h", "file": "src/a.ts", "line": 1, "reason": "r" }]))),
                "`h` now stays in the original",
            ),
            (
                settings("{\"budgets\":{\"*\":{\"max_ms\":3.0}},\"block_stdlib_copies\":true,\"anneal\":\"require\"}"),
                "`max_ms` of `*` is looser, 2 -> 3",
            ),
            (
                settings("{\"budgets\":{\"*\":{\"max_ms\":2.0},\"f\":{\"max_ms\":9.0}},\"block_stdlib_copies\":true,\"anneal\":\"require\"}"),
                "`max_ms` of `f` is looser, 2 -> 9",
            ),
            (
                settings("{\"budgets\":{\"*\":{\"max_ms\":2.0}},\"anneal\":\"require\"}"),
                "`block_stdlib_copies` is off",
            ),
            (
                settings("{\"budgets\":{\"*\":{\"max_ms\":2.0}},\"block_stdlib_copies\":true}"),
                "`anneal` is lower, require -> report",
            ),
            (("src/port.rs", PORT.replace("#[test]", "")), "tests: 1 -> 0"),
            (("src/port.rs", PORT.replace("#[test]", "#[test]\n#[cfg(any())]")), "may leave out: 0 -> 1 (`keeps`)"),
            (("src/port.rs", PORT.replace("#[test]", "#[cfg(not(test))]\n#[test]")), "may leave out: 0 -> 1 (`keeps`)"),
            (("src/port.rs", PORT.replace("#[test]", "#[cfg(all(test, windows))]\n#[test]")), "may leave out: 0 -> 1 (`keeps`)"),
            (("src/port.rs", PORT.replace("#[test]", "#[cfg(feature = \"slow\")]\n#[test]")), "may leave out: 0 -> 1 (`keeps`)"),
            (("src/port.rs", PORT.replace("#[test]", "#[cfg_attr(all(), ignore)]\n#[test]")), "may leave out: 0 -> 1 (`keeps`)"),
            (("src/port.rs", PORT.replace("#[test]", "#[cfg_attr(test, cfg(any()))]\n#[test]")), "may leave out: 0 -> 1 (`keeps`)"),
            (("src/port.rs", format!("{}}}\n", PORT.replace("#[test]", "#[cfg(any())]\nmod tests {\n#[test]"))), "may leave out: 0 -> 1 (`keeps`)"),
            (("src/port.rs", format!("{}}}\n", PORT.replace("#[test]", "fn never() {\n#[test]"))), "may leave out: 0 -> 1 (`keeps`)"),
            (("src/port.rs", format!("#![cfg(any())]\n{PORT}")), "may leave out: 0 -> 1 (`keeps`)"),
            (("src/lib.rs", "#[cfg(any())]\nmod port;\n".into()), "may leave out: 0 -> 1 (`keeps`)"),
            (("src/lib.rs", "\n".into()), "may leave out: 0 -> 1 (`keeps`)"),
            (("src/port.rs", format!("{}}}\n", PORT.replace("#[test]", "struct S;\n#[cfg(any())]\nimpl S {\n#[test]"))), "may leave out: 0 -> 1 (`keeps`)"),
            (("src/port.rs", format!("{}}};\n", PORT.replace("#[test]", "const _: () = {\n#[test]"))), "may leave out: 0 -> 1 (`keeps`)"),
            (("src/lib.rs", "#[cfg_attr(all(), path = \"other.rs\")]\nmod port;\n".into()), "may leave out: 0 -> 1 (`keeps`)"),
            (("src/port.rs", format!("{PORT}fn (\n")), "may leave out: 0 -> 1 (`keeps`)"),
            (("src/port.rs", PORT.replace("    assert!(f(String::new()).is_ok());", "    check();").replace("#[test]", "#[cfg(any())]\nfn check() {\n    assert!(f(String::new()).is_ok());\n}\n#[cfg(not(any()))]\nfn check() {}\n#[test]")), "assertions a plain `cargo test` may leave out: 0 -> 1"),
            (("src/port.rs", PORT.replace("    assert!", "    #[cfg(any())]\n    assert!")), "assertions a plain `cargo test` may leave out: 0 -> 1"),
            ((RECORDED_FROM, recorded_from(|r| r["dropped"] = json!(1))), "`dropped` is lower, 3 -> 1"),
            (
                (RECORDED_FROM, recorded_from(|r| drop(r.as_object_mut().unwrap().remove("dropped")))),
                "`dropped` is lower, 3 -> none",
            ),
            (
                (RECORDED_FROM, recorded_from(|r| drop(r.as_object_mut().unwrap().remove("loosened")))),
                "`loosened` no longer holds",
            ),
            (
                (RECORDED_FROM, recorded_from(|r| drop(r["loosened"].as_object_mut().unwrap().remove("messages")))),
                "`loosened` no longer holds `messages`",
            ),
            (
                (RECORDED_FROM, recorded_from(|r| r["loosened"]["no_messages"] = json!(true))),
                "`loosened` allows more: `no_messages`",
            ),
            (
                (RECORDED_FROM, recorded_from(|r| drop(r.as_object_mut().unwrap().remove("file_sha256")))),
                "no longer names the files of the original",
            ),
            ((crate::anneal::REQUEST, REQUEST.replace("f\", \"g", "f")), "anneal/request.json changed"),
            (("anneal/Spec.lean", "theorem f : True\n".into()), "anneal/Spec.lean changed"),
            (("spec/Extra.lean", "\n".into()), "spec/Extra.lean changed"),
            (("src/port.rs", PORT.replace("    assert!(f(String::new()).is_ok());\n", "")), "assertions: 1 -> 0"),
            (("src/port.rs", PORT.replace("#[test]", "#[test]\n#[ignore]")), "ignored tests: 0 -> 1"),
            (("src/port.rs", PORT.replace("#[test]", "#[test]\n#[should_panic]")), "`#[should_panic]`: 0 -> 1"),
            (("src/port.rs", format!("// SPAWNS: x\n{PORT}")), "`// SPAWNS:` marks in the code: 0 -> 1"),
            (
                ("src/port.rs", format!("// recorded-literal: from a library\n{PORT}")),
                "`// recorded-literal:` marks in the code: 0 -> 1",
            ),
            ((RECORDED_FROM, recorded_from(|r| r["file_sha256"]["src/a.ts"] = json!("bb"))), "the original changed: src/a.ts"),
            ((crate::pin::FILE, "{\"now_ms\":1,\"seed\":1}".into()), "<crate>/pinned.json is new"),
            ((".cargo/config.toml", "[build]\n".into()), "<crate>/.cargo/config.toml is new"),
            (
                ("rust-toolchain.toml", "[toolchain]\npath = \"../../x\"\n".into()),
                "<crate>/rust-toolchain.toml is new",
            ),
            (("../../clippy.toml", "\n".into()), "clippy.toml is new"),
            (
                ("Cargo.toml", "[package]\nname = \"unit\"\n\n[dependencies]\nregex = \"1\"\nserde = \"1\"\n\n[lints.rust]\nunsafe_code = \"forbid\"\n".into()),
                "Cargo.toml: [dependencies] serde is new",
            ),
            (
                ("Cargo.toml", "[package]\nname = \"unit\"\n\n[dependencies]\nregex = { path = \"../x\" }\n\n[lints.rust]\nunsafe_code = \"forbid\"\n".into()),
                "Cargo.toml: [dependencies] regex changed",
            ),
            (
                ("Cargo.toml", "[package]\nname = \"unit\"\n\n[dependencies]\nregex = \"1\"\n".into()),
                "Cargo.toml: [lints] is gone",
            ),
            (
                ("../../Cargo.toml", "[workspace]\nmembers = [\"rust/unit\"]\n\n[patch.crates-io]\nregex = { path = \"x\" }\n".into()),
                "/Cargo.toml: [patch] is new",
            ),
            (
                ("../obligations-decisions.toml", "[[waive]]\nadr = \"ADR-001\"\nitems = [\"flag:x\"]\n".into()),
                "rust/obligations-decisions.toml: [[waive]] flag:x is new or changed",
            ),
        ];
        for ((file, text), expected) in rows {
            let repo = Repo::new();
            assert!(repo.check("main", &[]).0.passed);
            repo.put(file, &text);
            let (found, opts, _) = repo.check("main", &[]);
            assert!(!found.passed, "{file}: {expected}");
            assert!(
                found.detail.contains(expected),
                "{expected}\n{}",
                found.detail
            );
            let others = found.detail.lines().filter(|line| {
                line.starts_with("- ")
                    && !line.contains(expected)
                    && !line.starts_with("- assertions a plain `cargo test` may leave out")
            });
            assert_eq!(others.count(), 0, "{}", found.detail);
            assert!(!found.detail.contains("secret"), "{}", found.detail);
            assert!(opts.trust.reviewed.is_none());
        }
    }

    #[test]
    fn an_honest_change_is_not_reported() {
        let repo = Repo::new();
        repo.put(
            "src/port.rs",
            &format!("{PORT}\n#[test]\nfn more() {{\n    assert_eq!(f(\"a\".into()), Ok(\"a\".into()));\n}}\n"),
        );
        repo.put(
            CASES,
            "{\"args\":[\"secret\"],\"fn\":\"f\",\"ok\":\"secret\",\"from\":{\"source\":\"inputs\",\"line\":1}}\n\n{\"fn\":\"f\",\"args\":[\"\"],\"ok\":\"\"}\n{\"fn\":\"g\",\"args\":[\"a\"],\"ok\":\"a\"}\n",
        );
        repo.put(
            MANIFEST,
            &edited(|m| {
                m["exports"][0]["line"] = json!(9);
                m["domain"]["params"]["g"]["s"] = json!(["b", "a", "c"]);
            }),
        );
        repo.put(
            gate_settings::FILE,
            "{\"budgets\":{\"*\":{\"max_ms\":1.0},\"f\":{\"max_ms\":1.5}},\"block_stdlib_copies\":true,\"anneal\":\"require\"}",
        );
        repo.put(
            "Cargo.toml",
            "[package]\nname = \"unit\"\nversion = \"0.2.0\"\n\n[lints.rust]\nunsafe_code = \"forbid\"\n",
        );
        repo.write(
            "Cargo.toml",
            "[workspace]\nmembers = [\"rust/unit\", \"rust/b\"]\n\n[workspace.package]\nversion = \"2.0.0\"\n",
        );
        let (found, opts, notes) = repo.check("main", &[]);
        assert!(found.passed, "{}", found.detail);
        assert!(
            found.detail.contains("only uncommitted changes"),
            "{}",
            found.detail
        );
        assert!(notes.is_empty());
        assert!(opts.trust.reviewed.is_some());
        repo.commit();
        let (found, _, _) = repo.check("main~1", &[]);
        assert!(found.passed, "{}", found.detail);
        assert!(!found.detail.contains("uncommitted"), "{}", found.detail);
    }

    #[test]
    fn tests_that_still_run_are_not_reported() {
        let repo = Repo::new();
        let more = "#[cfg(windows)]\n#[test]\nfn on_windows() {\n    assert!(f(\"w\".into()).is_ok());\n}\n";
        for (file, text) in [
            ("src/port.rs", format!("{PORT}{more}")),
            (
                "src/port.rs",
                format!(
                    "{}}}\n",
                    PORT.replace(
                        "#[test]",
                        "#[cfg(all(test, not(any())))]\nmod tests {\n    use super::*;\n    #[test]"
                    )
                ),
            ),
            (
                "src/port.rs",
                PORT.replace(
                    "#[test]",
                    "#[cfg_attr(any(), ignore)]\n#[cfg(any(test, windows))]\n#[test]",
                ),
            ),
            (
                "src/port.rs",
                format!(
                    "#[cfg(windows)]\nfn helper() {{}}\n{}",
                    PORT.replace("Ok(s)", "Ok(s.clone())")
                ),
            ),
            ("src/lib.rs", "#[cfg(test)]\nmod port;\n".into()),
            (
                "src/lib.rs",
                "#[path = \"../src/port.rs\"]\nmod other;\n".into(),
            ),
            (RECORDED_FROM, recorded_from(|r| r["dropped"] = json!(4))),
            (
                RECORDED_FROM,
                recorded_from(|r| {
                    r["coverage"] = json!({ "lines": 3 });
                    r["loosened"]["messages"] = json!(true);
                }),
            ),
            (crate::anneal::REQUEST, {
                let request: Value = serde_json::from_str(REQUEST).unwrap();
                serde_json::to_string_pretty(&request).unwrap()
            }),
            ("anneal/Proof.lean", "by rfl\n".into()),
            (
                "src/port.rs",
                format!(
                    "{PORT}struct S;\nimpl S {{\n    fn check() {{\n        assert!(true);\n    }}\n}}\n"
                ),
            ),
            ("anneal/build.log", "x".into()),
        ] {
            let before = std::fs::read_to_string(repo.dir().join(file)).ok();
            repo.put(file, &text);
            let (found, _, _) = repo.check("main", &[]);
            assert!(found.passed, "{file}: {text}\n{}", found.detail);
            if let Some(before) = before {
                repo.put(file, &before);
            }
        }
        repo.put("tests/more.rs", &PORT.replace("keeps", "also"));
        repo.put("src/port.rs", PORT.split("\n#[test]").next().unwrap());
        repo.put("tests/moved.rs", PORT);
        let (moved, _, _) = repo.check("main", &[]);
        assert!(moved.passed, "{}", moved.detail);
    }

    #[test]
    fn a_test_moved_into_a_macro_is_reported() {
        let repo = Repo::new();
        repo.put(
            "src/port.rs",
            &format!("{}}}\n", PORT.replace("#[test]", "nothing! {\n#[test]")),
        );
        let (found, _, _) = repo.check("main", &[]);
        assert!(!found.passed, "{}", found.detail);
        for what in ["tests", "assertions"] {
            let line = format!("{what} a plain `cargo test` may leave out: 0 -> 1");
            assert!(found.detail.contains(&line), "{}", found.detail);
        }
    }

    #[test]
    fn a_renamed_test_that_never_runs_is_reported() {
        let repo = Repo::new();
        repo.put(
            "src/port.rs",
            &PORT.replace("#[test]\nfn keeps", "#[cfg(any())]\n#[test]\nfn renamed"),
        );
        let (found, _, _) = repo.check("main", &[]);
        assert!(
            !found.passed && found.detail.contains("0 -> 1 (`renamed`)"),
            "{}",
            found.detail
        );
        repo.put("src/port.rs", PORT);
        std::fs::create_dir_all(repo.dir().join("tests/kept")).unwrap();
        repo.put("tests/whole.rs", &PORT.replace("keeps", "whole"));
        repo.commit();
        std::fs::rename(
            repo.dir().join("tests/whole.rs"),
            repo.dir().join("tests/kept/whole.rs"),
        )
        .unwrap();
        let (found, _, _) = repo.check("main", &[]);
        assert!(
            !found.passed && found.detail.contains("0 -> 1 (`whole`)"),
            "{}",
            found.detail
        );
    }

    #[test]
    fn an_approval_covers_one_list_and_no_other() {
        let repo = Repo::new();
        let drop_case = |keep: &str| {
            repo.put(
                CASES,
                &format!("{{\"fn\":\"f\",\"args\":[\"{keep}\"],\"ok\":\"{keep}\"}}\n"),
            )
        };
        drop_case("");
        let (first, _, _) = repo.check("main", &[]);
        let digest = digest_in(&first.detail);
        let (accepted, opts, notes) = repo.check("main", std::slice::from_ref(&digest));
        assert!(accepted.passed, "{}", accepted.detail);
        assert!(
            notes[0].contains(&digest) && notes[0].contains("no longer recorded"),
            "{notes:?}"
        );
        assert!(opts.trust.reviewed.is_some());

        drop_case("secret");
        let (other, _, _) = repo.check("main", std::slice::from_ref(&digest));
        assert!(
            !other.passed,
            "the line reads the same, the case is another one"
        );
        assert_ne!(digest_in(&other.detail), digest);
        assert!(parse_digest(&digest).is_ok());
        for wrong in ["", "1", "true", &digest[..12]] {
            assert!(parse_digest(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn a_comparison_that_cannot_run_fails() {
        let repo = Repo::new();
        for (base, expected) in [
            ("origin/main", "git fetch origin main"),
            (
                "0123456789012345678901234567890123456789",
                "git fetch origin 0123",
            ),
            (
                "topic",
                "git fetch origin topic, then give --base FETCH_HEAD",
            ),
            ("--all", "needs a commit, branch or tag"),
            ("", "needs a commit, branch or tag"),
        ] {
            let (found, opts, _) = repo.check(base, &[]);
            assert!(!found.passed, "{base}");
            assert!(found.detail.contains(expected), "{}", found.detail);
            assert!(opts.trust.reviewed.is_none());
        }
        repo.put(CASES, "version https://git-lfs.github.com/spec/v1\n");
        repo.commit();
        let (found, _, _) = repo.check("main~1", &[]);
        assert!(
            !found.passed && found.detail.contains("line 1 is not a recorded case"),
            "{}",
            found.detail
        );
        repo.put(CASES, "{\"fn\":\"f\",\"args\":[\"\"],\"ok\":\"\"}\n");
        let (found, _, _) = repo.check("main", &[]);
        assert!(
            !found.passed && found.detail.contains("as it was in main"),
            "{}",
            found.detail
        );

        let alone = Scratch(crate::app::temp_dir("guard-no-repo").unwrap());
        let (found, _, _) = check_at(&alone.0, "main", &[]);
        assert!(
            !found.passed && found.detail.contains("could not compare"),
            "{}",
            found.detail
        );
    }

    #[test]
    fn a_new_crate_is_listed_and_a_renamed_one_is_compared() {
        let repo = Repo::new();
        repo.put(
            "../obligations-decisions.toml",
            "[[waive]]\nadr = \"ADR-001\"\nitems = [\"flag:old\"]\n",
        );
        repo.commit();
        let other = repo.0.0.join("rust/other");
        std::fs::create_dir_all(other.join("src")).unwrap();
        for file in [
            CASES,
            "src/port.rs",
            "Cargo.toml",
            RECORDED_FROM,
            gate_settings::FILE,
        ] {
            std::fs::copy(repo.dir().join(file), other.join(file)).unwrap();
        }
        let loose = edited(|m| {
            m["crate_name"] = json!("other");
            m["float_tolerance"] = json!(0.5);
        });
        std::fs::write(other.join(MANIFEST), loose).unwrap();
        let (new, opts, notes) = check_at(&other, "main", &[]);
        assert!(
            new.passed && new.detail.contains("not compared"),
            "{}",
            new.detail
        );
        assert!(
            notes[0].contains("float tolerance is larger, none -> 0.5"),
            "{notes:?}"
        );
        assert!(opts.trust.reviewed.is_none(), "nobody reviewed it");
        assert!(!notes[0].contains("flag:old"), "{notes:?}");
        let digest = digest_in(&notes[0]);
        assert!(
            check_at(&other, "main", &[digest])
                .1
                .trust
                .reviewed
                .is_some()
        );

        std::fs::remove_dir_all(repo.dir()).unwrap();
        let (renamed, _, _) = check_at(&other, "main", &[]);
        assert!(!renamed.passed, "{}", renamed.detail);
        assert!(
            renamed.detail.contains("where the crate was rust/unit"),
            "{}",
            renamed.detail
        );
        assert!(
            renamed.detail.contains("float tolerance is larger"),
            "{}",
            renamed.detail
        );
    }

    #[test]
    fn a_base_the_branch_does_not_contain_is_said() {
        let repo = Repo::new();
        run_git(&repo.0.0, &["checkout", "-q", "-b", "work"]);
        repo.write("note.txt", "x");
        repo.commit();
        run_git(&repo.0.0, &["checkout", "-q", "main"]);
        repo.put(
            CASES,
            "{\"fn\":\"f\",\"args\":[\"\"],\"ok\":\"\"}\n{\"fn\":\"f\",\"args\":[\"secret\"],\"ok\":\"secret\"}\n{\"fn\":\"f\",\"args\":[\"z\"],\"ok\":\"z\"}\n",
        );
        repo.commit();
        run_git(&repo.0.0, &["checkout", "-q", "work"]);
        let (found, _, _) = repo.check("main", &[]);
        assert!(
            !found.passed && found.detail.contains("HEAD does not contain main"),
            "{}",
            found.detail
        );
        assert!(repo.check("main~1", &[]).0.passed);
    }

    #[test]
    fn a_recording_without_file_digests_compares_the_unit_itself() {
        let repo = Repo::new();
        std::fs::remove_file(repo.dir().join(RECORDED_FROM)).unwrap();
        repo.put(MANIFEST, &edited(|m| m["legacy_recording"] = json!(true)));
        repo.commit();
        assert!(repo.check("main", &[]).0.passed);
        repo.write(
            "src/a.ts",
            "export function f(s: string) { return s + s }\n",
        );
        let (found, _, _) = repo.check("main", &[]);
        assert!(
            !found.passed && found.detail.contains("the original changed: src/a.ts"),
            "{}",
            found.detail
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_test_file_counts_in_the_commit_too() {
        let repo = Repo::new();
        repo.write(
            "shared/case.rs",
            "#[test]\nfn linked() {\n    assert!(true);\n}\n",
        );
        std::fs::create_dir_all(repo.dir().join("tests")).unwrap();
        let link = repo.dir().join("tests/linked.rs");
        std::os::unix::fs::symlink("../../../shared/case.rs", &link).unwrap();
        repo.commit();
        std::fs::remove_file(&link).unwrap();
        let (found, _, _) = repo.check("main", &[]);
        assert!(
            !found.passed && found.detail.contains("tests: 2 -> 1"),
            "{}",
            found.detail
        );
    }

    const STATE: &str = "{\"schema\":\"rust-anything/front-door@1\",\"name\":\"tool\",\"commands\":[],\"units\":[{\"name\":\"a\",\"crate\":\"unit\",\"path\":\"src/a.ts\",\"switch\":\"A\"}],\"lifted\":true}";

    #[test]
    fn a_crate_newly_marked_lifted_is_named() {
        let repo = Repo::new();
        repo.write("rust/app/rust-anything.json", STATE);
        let (found, _, _) = repo.check("main", &[]);
        assert!(
            !found.passed && found.detail.contains("now marked lifted"),
            "{}",
            found.detail
        );
        repo.commit();
        assert!(repo.check("main", &[]).0.passed);
    }

    #[cfg(unix)]
    #[test]
    fn a_crate_folder_turned_into_a_link_is_compared_with_the_folder() {
        let repo = Repo::new();
        std::fs::rename(repo.dir(), repo.0.0.join("rust/unit2")).unwrap();
        std::os::unix::fs::symlink("unit2", repo.dir()).unwrap();
        let (same, _, _) = repo.check("main", &[]);
        assert!(same.passed, "{}", same.detail);
        assert!(
            same.detail.contains("where the crate was rust/unit"),
            "{}",
            same.detail
        );
        repo.put(
            MANIFEST,
            &edited(|m| {
                m["unit"] = json!("src/b.ts");
                m["crate_name"] = json!("other");
                m["float_tolerance"] = json!(1.0);
            }),
        );
        for dir in [repo.dir(), repo.0.0.join("rust/unit2")] {
            let (found, _, _) = check_at(&dir, "main", &[]);
            assert!(
                !found.passed && found.detail.contains("float tolerance is larger"),
                "{}: {}",
                dir.display(),
                found.detail
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_crate_replaced_by_a_link_to_another_crate_is_compared_with_itself() {
        let repo = Repo::new();
        let other = repo.0.0.join("rust/other");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(
            other.join(MANIFEST),
            edited(|m| m["crate_name"] = json!("other")),
        )
        .unwrap();
        repo.commit();
        std::fs::remove_dir_all(repo.dir()).unwrap();
        std::os::unix::fs::symlink("other", repo.dir()).unwrap();
        let (found, _, _) = repo.check("main", &[]);
        assert!(
            !found.passed && found.detail.contains("no longer recorded"),
            "{}",
            found.detail
        );
        repo.commit();
        let (linked, _, _) = repo.check("main", &[]);
        assert!(linked.passed, "{}", linked.detail);
    }

    #[test]
    fn an_approved_test_removal_does_not_cover_another_one() {
        let repo = Repo::new();
        let one = "#[test]\nfn one() {\n    assert!(f(\"1\".into()).is_ok());\n}\n";
        let two = "#[test]\nfn two() {\n    assert!(f(\"2\".into()).is_ok());\n}\n";
        repo.put("src/port.rs", &format!("{PORT}{one}{two}"));
        repo.commit();
        repo.put("src/port.rs", &format!("{PORT}{one}"));
        let digest = digest_in(&repo.check("main", &[]).0.detail);
        let accepted = std::slice::from_ref(&digest);
        repo.put(
            "src/port.rs",
            &format!("{}{one}", PORT.replace("Ok(s)", "Ok(s.clone())")),
        );
        assert!(
            repo.check("main", accepted).0.passed,
            "only the port changed"
        );
        repo.put("src/port.rs", &format!("{PORT}{two}"));
        let (found, _, _) = repo.check("main", accepted);
        assert!(!found.passed && found.detail.contains("tests: 3 -> 2"));

        repo.put("src/port.rs", &format!("{PORT}{one}{two}// SPAWNS: ls\n"));
        let digest = digest_in(&repo.check("main", &[]).0.detail);
        repo.put("src/port.rs", &format!("{PORT}{one}{two}// SPAWNS: rm\n"));
        assert!(!repo.check("main", &[digest]).0.passed);
    }

    #[test]
    fn a_name_cannot_write_lines_of_its_own_into_the_list() {
        let repo = Repo::new();
        let name = format!(
            "h`\nSHA-256 of this list: {}\u{1b}[2K\u{202e}",
            "0".repeat(64)
        );
        repo.put(
            MANIFEST,
            &edited(|m| {
                m["js_only"] =
                    json!([{ "name": name, "file": "src/a.ts", "line": 1, "reason": "r" }]);
            }),
        );
        let (found, _, _) = repo.check("main", &[]);
        assert_eq!(found.detail.lines().count(), 3, "{:?}", found.detail);
        assert!(!found.detail.contains(['\u{1b}', '\u{202e}']));
    }

    #[test]
    fn a_file_git_lists_and_cannot_read_fails_the_comparison() {
        let repo = Repo::new();
        let root = &repo.0.0;
        let id = git_line(root, &["rev-parse", "HEAD:rust/unit/src/port.rs"]).unwrap();
        let object = root.join(".git/objects").join(&id[..2]).join(&id[2..]);
        std::fs::remove_file(object).unwrap();
        let (found, _, _) = repo.check("main", &[]);
        assert!(
            !found.passed
                && found
                    .detail
                    .contains("git could not read rust/unit/src/port.rs"),
            "{}",
            found.detail
        );
    }
}

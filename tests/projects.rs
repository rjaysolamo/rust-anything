//! `projects` lists the projects in a folder without running or changing any of them, and reads
//! back what `worth-it --json` measured.

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};

struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ra-projects-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir.canonicalize().unwrap())
    }

    fn write(&self, path: &str, text: &str) -> &Self {
        let full = self.0.join(path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(full, text).unwrap();
        self
    }

    fn python(&self, name: &str) -> &Self {
        self.write(
            &format!("{name}/pyproject.toml"),
            "[project]\nname = \"x\"\n",
        )
        .write(&format!("{name}/text.py"), LEV)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const LEV: &str = r#"def lev(a: str, b: str) -> int:
    dp = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        prev = dp[0]
        dp[0] = i
        for j, cb in enumerate(b, 1):
            cur = dp[j]
            if ca == cb:
                dp[j] = prev
            else:
                dp[j] = 1 + min(prev, dp[j], dp[j - 1])
            prev = cur
    return dp[-1]


def shout(text: str) -> str:
    out = ""
    for word in text.split(" "):
        out = out + word.upper() + "!"
    return out
"#;

const BENCH: &str = "from text import lev

total = 0
for _ in range(12000):
    total += lev(\"kitten in the hall\", \"sitting in a hat\")
print(total)
";

fn projects(args: &[&str]) -> Value {
    let out = common::cli()
        .arg("projects")
        .args(args)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn names(list: &Value) -> Vec<&str> {
    list["projects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect()
}

fn skipped<'a>(list: &'a Value, path: &Path) -> &'a str {
    list["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["path"] == *path.to_string_lossy())
        .unwrap_or_else(|| panic!("{} is not in {}", path.display(), list["skipped"]))["why"]
        .as_str()
        .unwrap()
}

fn saved(folder: &Folder, project: &str, change: impl FnOnce(&mut Value)) -> PathBuf {
    let root = folder.0.join(project);
    let source = rust_anything::worth_it::source(&root, rust_anything::lang::Lang::Python);
    let mut answer = json!({
        "schema": "rust-anything/worth-it@1",
        "root": root,
        "language": "python",
        "command": ["python3", "bench.py"],
        "at": "2026-12-19T10:00:00Z",
        "commit": null,
        "source": source,
        "total_ms": 900.0,
        "own_code_pct": 80.0,
        "child_pct": 0.0,
        "all_own_code_ceiling": 5.0,
        "candidates": [
            { "name": "lev", "file": "text.py", "line": 1, "share": 50.0, "ceiling": 2.0 }
        ],
    });
    change(&mut answer);
    let path = folder.0.join(format!("{project}.result.json"));
    std::fs::write(&path, answer.to_string()).unwrap();
    path
}

fn with_result(folder: &Folder, project: &str, target: &str, file: &Path) -> Value {
    let root = folder.0.join(project);
    let list = projects(&[
        root.to_str().unwrap(),
        "--target",
        target,
        "--results",
        file.to_str().unwrap(),
    ]);
    assert_eq!(list["skipped"], json!([]), "{list}");
    list["projects"][0].clone()
}

#[test]
fn nested_projects_are_listed_once_and_depth_is_respected() {
    let dir = Folder::new("nested");
    dir.python("shop")
        .python("shop/packages/inner")
        .python("group/api")
        .python("a/b/deep")
        .python("a/b/c/deeper")
        .python("node_modules/dep")
        .python(".hidden/secret")
        .write("git-only/.git/HEAD", "ref: refs/heads/main\n")
        .write("git-only/one.py", LEV)
        .write("loose/notes.txt", "nothing here\n");
    let top = dir.0.to_str().unwrap();
    let list = projects(&[top]);
    assert_eq!(list["schema"], "rust-anything/projects@1");
    assert_eq!(list["target"], 1.3);
    assert_eq!(names(&list), ["api", "deep", "git-only", "shop"], "{list}");
    let shop = &list["projects"][3];
    assert_eq!(shop["class"], "not-measured");
    assert_eq!(shop["measured"], Value::Null);
    assert_eq!(shop["git"], false);
    assert_eq!(list["projects"][2]["git"], true);
    assert_eq!(
        names(&projects(&[top, "--depth", "1"])),
        ["git-only", "shop"]
    );
    assert_eq!(names(&projects(&[top, "--depth", "4"])).len(), 5);
    let twice = projects(&[top, dir.0.join("shop").to_str().unwrap()]);
    assert_eq!(names(&twice).len(), 4);
}

#[test]
fn a_project_that_cannot_be_read_does_not_stop_the_others() {
    let dir = Folder::new("broken");
    dir.python("good")
        .write("bad/package.json", "{ not json")
        .write("bad/index.js", "export const a = (x) => x\n")
        .write("empty/pyproject.toml", "[project]\nname = \"x\"\n")
        .write("file.txt", "x\n");
    let missing = dir.0.join("gone");
    let file = dir.0.join("file.txt");
    let list = projects(&[
        dir.0.to_str().unwrap(),
        missing.to_str().unwrap(),
        file.to_str().unwrap(),
    ]);
    assert_eq!(names(&list), ["good"]);
    assert!(skipped(&list, &dir.0.join("bad")).contains("parsing package.json"));
    assert!(skipped(&list, &dir.0.join("empty")).contains("no source files"));
    assert!(skipped(&list, &missing).contains("no folder"));
    assert!(skipped(&list, &file).contains("takes folders"));
}

#[cfg(unix)]
#[test]
fn a_folder_without_permission_is_skipped_with_the_reason() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = Folder::new("locked");
    dir.python("good").python("locked");
    let locked = dir.0.join("locked");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    let readable = std::fs::read_dir(&locked).is_ok();
    let list = projects(&[dir.0.to_str().unwrap()]);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
    if readable {
        eprintln!("skipped: this user reads a folder without permission");
        return;
    }
    assert_eq!(names(&list), ["good"]);
    assert!(skipped(&list, &locked).contains("could not be read"));
}

#[cfg(unix)]
#[test]
fn links_are_not_followed() {
    let outside = Folder::new("outside");
    outside.python("other");
    let dir = Folder::new("links");
    dir.python("good");
    std::os::unix::fs::symlink(outside.0.join("other"), dir.0.join("out")).unwrap();
    std::os::unix::fs::symlink(dir.0.join("good"), dir.0.join("again")).unwrap();
    std::os::unix::fs::symlink(&dir.0, dir.0.join("loop")).unwrap();
    let list = projects(&[dir.0.to_str().unwrap()]);
    assert_eq!(names(&list), ["good"]);
    assert_eq!(list["skipped"].as_array().unwrap().len(), 1, "{list}");
    assert!(skipped(&list, &dir.0.join("out")).contains("links are not followed"));
}

#[test]
fn commands_leave_out_scripts_that_change_something() {
    let dir = Folder::new("scripts");
    dir.write(
        "web/package.json",
        r#"{ "name": "web", "scripts": {
            "start": "node server.js",
            "test": "node --test",
            "bench": "node bench.mjs",
            "build": "tsc",
            "deploy": "x", "publish": "x", "release": "x", "migrate": "x",
            "test:deploy": "x", "bench:publish": "x", "start:prod": "x", "testRelease": "x",
            "test:e2e": "playwright test && npm publish",
            "test:hooked": "node --test",
            "posttest:hooked": "git push"
        } }"#,
    )
    .write(
        "web/index.js",
        "export function add(a, b) { return a + b }\n",
    )
    .write("web/bench.mjs", "import './index.js'\n")
    .python("py")
    .write("py/bench.py", BENCH)
    .write("py/bench_deploy.py", BENCH);
    let list = projects(&[dir.0.to_str().unwrap()]);
    let of = |name: &str| {
        let project = list["projects"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == name)
            .unwrap();
        project["commands"].clone()
    };
    assert_eq!(
        of("web"),
        json!([
            { "command": ["npm", "run", "bench"], "from": "package.json" },
            { "command": ["node", "bench.mjs"], "from": "bench.mjs" },
            { "command": ["npm", "run", "test"], "from": "package.json" },
            { "command": ["npm", "run", "start"], "from": "package.json" },
        ])
    );
    assert_eq!(
        of("py"),
        json!([{ "command": ["python3", "bench.py"], "from": "bench.py" }])
    );
}

#[test]
fn a_saved_answer_counts_by_the_rule_of_worth_it() {
    let dir = Folder::new("classes");
    dir.python("shop");
    for (ms, class) in [
        (99.0, "not-measured"),
        (100.0, "experimental"),
        (299.0, "experimental"),
        (300.0, "recommended"),
    ] {
        let file = saved(&dir, "shop", |a| a["total_ms"] = json!(ms));
        let row = with_result(&dir, "shop", "1.3", &file);
        assert_eq!(row["class"], class, "{ms}: {row}");
        assert_eq!(row["measured"]["state"], "current", "{row}");
    }
    let file = saved(&dir, "shop", |_| {});
    let at = with_result(&dir, "shop", "2", &file);
    assert_eq!(at["class"], "recommended", "{at}");
    assert!(at["why"].as_str().unwrap().contains("2.00x"), "{at}");
    assert!(
        at["next"]
            .as_str()
            .unwrap()
            .contains("--function lev -- python3 bench.py"),
        "{at}"
    );
    let above = with_result(&dir, "shop", "2.5", &file);
    assert_eq!(above["class"], "experimental", "{above}");
    assert_eq!(above["measured"]["verdict"], "only-a-larger-port");
    let beyond = with_result(&dir, "shop", "6", &file);
    assert_eq!(beyond["class"], "unsuitable", "{beyond}");
}

#[test]
fn an_answer_for_changed_source_does_not_count() {
    let dir = Folder::new("stale");
    dir.python("shop");
    let file = saved(&dir, "shop", |_| {});
    assert_eq!(
        with_result(&dir, "shop", "1.3", &file)["class"],
        "recommended"
    );
    dir.write("shop/text.py", &format!("{LEV}\n\nX = 1\n"));
    let row = with_result(&dir, "shop", "1.3", &file);
    assert_eq!(row["class"], "not-measured", "{row}");
    assert_eq!(row["measured"]["state"], "out-of-date");
    assert_eq!(row["candidates"], json!([]));
    assert!(row["why"].as_str().unwrap().contains("source changed"));
    assert!(row["next"].as_str().unwrap().contains("worth-it"));

    let unknown = saved(&dir, "shop", |a| a["source"] = Value::Null);
    let row = with_result(&dir, "shop", "1.3", &unknown);
    assert_eq!(row["measured"]["state"], "out-of-date");
}

#[test]
fn results_that_cannot_be_used_are_named() {
    let dir = Folder::new("results");
    dir.python("shop").python("other");
    let old = saved(&dir, "shop", |a| {
        a.as_object_mut().unwrap().remove("candidates");
    });
    let elsewhere = saved(&dir, "other", |_| {});
    dir.write("notes.json", "{}");
    let notes = dir.0.join("notes.json");
    let list = projects(&[
        dir.0.join("shop").to_str().unwrap(),
        "--results",
        old.to_str().unwrap(),
        "--results",
        elsewhere.to_str().unwrap(),
        "--results",
        notes.to_str().unwrap(),
    ]);
    assert_eq!(names(&list), ["shop"]);
    assert!(skipped(&list, &old).contains("older rust-anything"));
    assert!(skipped(&list, &elsewhere).contains("not among the projects"));
    assert!(skipped(&list, &notes).contains("not an answer"));
}

#[test]
fn the_best_class_comes_first_then_the_ceiling_then_the_name() {
    let dir = Folder::new("order");
    for name in ["a-none", "b-low", "c-high", "d-no", "e-maybe"] {
        dir.python(name);
    }
    let ceiling = |x: f64| move |a: &mut Value| a["candidates"][0]["ceiling"] = json!(x);
    let files = [
        saved(&dir, "b-low", ceiling(2.0)),
        saved(&dir, "c-high", ceiling(3.0)),
        saved(&dir, "d-no", |a| {
            a["all_own_code_ceiling"] = json!(1.1);
            a["candidates"] = json!([]);
        }),
        saved(&dir, "e-maybe", |a| a["total_ms"] = json!(150.0)),
    ];
    let mut args = vec![dir.0.to_str().unwrap()];
    for f in &files {
        args.extend(["--results", f.to_str().unwrap()]);
    }
    assert_eq!(
        names(&projects(&args)),
        ["c-high", "b-low", "e-maybe", "a-none", "d-no"]
    );
}

#[test]
fn code_that_cannot_be_ported_needs_no_run() {
    let dir = Folder::new("blocked");
    dir.write("ui/package.json", r#"{ "name": "ui" }"#).write(
        "ui/App.tsx",
        "export default function App() { return <p>hi</p> }\n",
    );
    let list = projects(&[dir.0.to_str().unwrap()]);
    let ui = &list["projects"][0];
    assert_eq!(ui["class"], "unsuitable", "{list}");
    assert_eq!(ui["measured"], Value::Null);
}

fn snapshot(dir: &Path, out: &mut BTreeMap<PathBuf, (u64, std::time::SystemTime)>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let meta = entry.metadata().unwrap();
        out.insert(entry.path(), (meta.len(), meta.modified().unwrap()));
        if meta.is_dir() {
            snapshot(&entry.path(), out);
        }
    }
}

#[cfg(unix)]
#[test]
fn projects_writes_nothing_and_runs_no_project_command() {
    use std::os::unix::fs::PermissionsExt as _;
    let tools = Folder::new("tools");
    let ran = tools.0.join("ran");
    for name in [
        "node", "npm", "npx", "pnpm", "yarn", "bun", "python", "python3", "pytest", "ruby",
        "bundle", "make", "java", "mvn", "gradle", "cargo",
    ] {
        tools.write(
            name,
            &format!("#!/bin/sh\necho {name} >> '{}'\n", ran.display()),
        );
        std::fs::set_permissions(tools.0.join(name), std::fs::Permissions::from_mode(0o755))
            .unwrap();
    }
    let dir = Folder::new("quiet");
    dir.write(
        "web/package.json",
        r#"{ "name": "web", "scripts": { "bench": "touch ran", "test": "touch ran", "pretest": "touch ran" } }"#,
    )
    .write("web/index.js", "export function add(a, b) { return a + b }\n")
    .python("py")
    .write("py/bench.py", "open('ran', 'w').write('x')\n")
    .write("rb/Gemfile", "File.write('ran', 'x')\n")
    .write("rb/lib/a.rb", "def add(a, b)\n  a + b\nend\n");
    let git = |args: &[&str]| {
        Command::new("git")
            .arg("-C")
            .arg(dir.0.join("py"))
            .args([
                "-c",
                "maintenance.auto=false",
                "-c",
                "gc.auto=0",
                "-c",
                "user.name=T",
                "-c",
                "user.email=t@example.com",
            ])
            .args(args)
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(git(&["init", "-q"]) && git(&["add", "."]) && git(&["commit", "-qm", "x"]));
    let file = saved(&dir, "py", |_| {});
    let mut before = BTreeMap::new();
    snapshot(&dir.0, &mut before);
    let home = Folder::new("home");
    let path = format!("{}:{}", tools.0.display(), std::env::var("PATH").unwrap());
    for json in [true, false] {
        let mut command = common::cli();
        command
            .arg("projects")
            .arg(&dir.0)
            .arg("--results")
            .arg(&file)
            .env("PATH", &path)
            .env("HOME", &home.0);
        if json {
            command.arg("--json");
        }
        let out = command.output().unwrap();
        assert!(out.status.success(), "{out:?}");
        if json {
            let list: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(names(&list).len(), 3, "{list}");
            let py = list["projects"]
                .as_array()
                .unwrap()
                .iter()
                .find(|p| p["name"] == "py")
                .unwrap();
            assert_eq!(py["commit"].as_str().unwrap().len(), 7, "{py}");
        }
    }
    let mut after = BTreeMap::new();
    snapshot(&dir.0, &mut after);
    assert_eq!(before, after);
    let mut home_files = BTreeMap::new();
    snapshot(&home.0, &mut home_files);
    assert!(home_files.is_empty(), "{home_files:?}");
    assert!(!ran.exists(), "{}", std::fs::read_to_string(&ran).unwrap());
}

#[test]
fn the_text_has_one_line_per_project_and_says_what_a_ceiling_is() {
    let dir = Folder::new("text");
    dir.python("shop").python("api");
    let file = saved(&dir, "shop", |_| {});
    let out = common::cli()
        .arg("projects")
        .arg(&dir.0)
        .arg("--results")
        .arg(&file)
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let rows: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("recommended ") || l.starts_with("not measured "))
        .collect();
    assert_eq!(rows.len(), 2, "{text}");
    assert!(
        rows[0].contains("shop") && rows[0].contains("lev: at most 2.00x"),
        "{text}"
    );
    assert!(text.contains("a real port lands below it"), "{text}");
    assert!(text.contains("No project code was run"), "{text}");
}

#[test]
fn a_real_run_is_saved_read_back_and_dropped_when_the_source_changes() {
    let Some(python) = common::python() else {
        return;
    };
    let dir = Folder::new("real");
    dir.python("shop").write("shop/bench.py", BENCH);
    let root = dir.0.join("shop");
    let out = common::cli()
        .arg("worth-it")
        .arg(&root)
        .args(["--json", "--", python, "bench.py"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let answer: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(answer["root"], *root.to_string_lossy());
    assert_eq!(answer["command"], json!([python, "bench.py"]));
    assert_eq!(answer["language"], "python");
    assert_eq!(answer["commit"], Value::Null);
    assert_eq!(answer["best"]["name"], "lev", "{answer}");
    assert_eq!(answer["best"], answer["candidates"][0]);
    assert_eq!(answer["profile"]["schema"], "rust-anything/profile@1");
    assert_eq!(answer["profile"]["total_ms"], answer["total_ms"]);
    let file = dir.0.join("answer.json");
    std::fs::write(&file, &out.stdout).unwrap();

    let row = with_result(&dir, "shop", "1.3", &file);
    assert_eq!(row["measured"]["state"], "current", "{row}");
    assert_eq!(row["class"], answer["class"], "{row}");
    assert_eq!(row["candidates"], answer["candidates"], "{row}");
    dir.write("shop/extra.py", "def f(x):\n    return x\n");
    let row = with_result(&dir, "shop", "1.3", &file);
    assert_eq!(row["measured"]["state"], "out-of-date", "{row}");
}

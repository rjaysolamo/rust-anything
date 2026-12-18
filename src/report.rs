//! Renders a [`Report`] as a Markdown migration plan for people.

use std::fmt::Write;

use crate::analyze::{Action, Report, Status, UnitReport};

const DETAILED_CANDIDATES: usize = 5;

/// Only none or all of the cases print as `0.0%` or `100.0%`; a share that rounds to either
/// reads `<0.1%` or `>99.9%`.
pub(crate) fn fallback_percent(fallbacks: usize, total: usize) -> String {
    let share = format!("{:.1}", 100.0 * (fallbacks as f64 / total.max(1) as f64));
    if fallbacks > 0 && share == "0.0" {
        "<0.1%".into()
    } else if fallbacks < total && share == "100.0" {
        ">99.9%".into()
    } else {
        format!("{share}%")
    }
}

pub fn markdown(report: &Report, title: &str) -> String {
    let mut out = String::new();
    // Writing to a String cannot fail.
    let _ = render(&mut out, report, title);
    if let Some(w) = &report.whole_app {
        let _ = whole_app(&mut out, w);
    }
    out
}

fn table_cell(text: &str) -> String {
    text.replace("\r\n", " ")
        .replace(['\r', '\n'], " ")
        .replace('|', "\\|")
}

fn whole_app(out: &mut String, w: &crate::whole_app::WholeApp) -> std::fmt::Result {
    writeln!(out, "\n## Whole app\n")?;
    writeln!(out, "Shape: **{}**.\n", w.shape)?;
    writeln!(out, "| Entry point | Kind | Found from |")?;
    writeln!(out, "| --- | --- | --- |")?;
    for e in &w.entry_points {
        let name = e
            .name
            .as_deref()
            .filter(|name| !name.is_empty())
            .map(|name| format!("{}: ", crate::app::code_span(&table_cell(name))))
            .unwrap_or_default();
        let path = crate::app::code_span(&table_cell(&e.path));
        writeln!(
            out,
            "| {name}{path} | {} | {} |",
            e.kind,
            table_cell(&e.evidence)
        )?;
    }
    writeln!(out, "\n### Every dependency\n")?;
    if w.dependencies.is_empty() {
        writeln!(out, "None.")?;
    } else {
        writeln!(
            out,
            "| Dependency | Declared | Used by | Rust | Fit | Note |"
        )?;
        writeln!(out, "| --- | --- | --- | --- | --- | --- |")?;
        for d in &w.dependencies {
            let others: Vec<String> = d
                .names
                .iter()
                .filter(|n| **n != d.name)
                .map(|n| format!("`{}`", table_cell(n)))
                .collect();
            writeln!(
                out,
                "| `{}`{} | {} | {} | {} | {} | {} |",
                table_cell(&d.name),
                if others.is_empty() {
                    String::new()
                } else {
                    format!(" (also {})", others.join(", "))
                },
                if d.declared { "yes" } else { "no" },
                d.used_by,
                table_cell(d.crates.unwrap_or("?")),
                d.fit,
                table_cell(d.note)
            )?;
        }
    }
    writeln!(out, "\n### Pieces, in port order\n")?;
    for p in &w.pieces {
        writeln!(
            out,
            "- wave {}: {}{} ({})",
            p.wave,
            p.units
                .iter()
                .map(|u| format!("`{u}`"))
                .collect::<Vec<_>>()
                .join(", "),
            if p.tangled {
                ", tangled: one piece"
            } else {
                ""
            },
            count(p.loc, "line")
        )?;
    }
    writeln!(out, "\n### Decisions for the user\n")?;
    for d in &w.decisions {
        writeln!(
            out,
            "**{}** ({}): {}\n\n> {}\n",
            d.id, d.topic, d.question, d.recommendation
        )?;
    }
    Ok(())
}

fn render(out: &mut String, r: &Report, title: &str) -> std::fmt::Result {
    let s = &r.summary;
    let names_language = r.no_source_warning().is_none();
    if names_language {
        writeln!(
            out,
            "# Rust migration plan: {title} ({})\n",
            r.language.name()
        )?;
    } else {
        writeln!(out, "# Rust migration plan: {title}\n")?;
    }
    writeln!(
        out,
        "{}, {} ({}), {}, {}, grouped into {}.\n",
        count(s.packages, "package"),
        count(s.source_files, "source file"),
        count(s.loc, "line"),
        count(s.test_files, "test file"),
        count(s.ui_files, "UI file"),
        count(s.units, "unit")
    )?;
    for warning in &r.warnings {
        writeln!(out, "> **Warning:** {warning}\n")?;
    }
    if let Some(line) = scope_line(r) {
        writeln!(out, "> {line}\n")?;
    }
    writeln!(
        out,
        "| Ready | Caution | Blocked | Keep in source language |"
    )?;
    writeln!(out, "| ---: | ---: | ---: | ---: |")?;
    writeln!(
        out,
        "| {} | {} | {} | {} |\n",
        s.ready, s.caution, s.blocked, s.keep
    )?;
    // `analyze` decides keep and blocked before a parse error, and a test file belongs to no
    // unit: saying every unit with a parse error is caution contradicts the table above it
    // (0 caution, 1 keep), so the note says what holds for any unit that has one.
    if s.parse_errors > 0 {
        writeln!(
            out,
            "> {} had parse errors: units that hold one have partial results, and are marked \
             caution unless they were already blocked or kept.\n",
            count(s.parse_errors, "file")
        )?;
    }

    writeln!(out, "## Start here\n")?;
    if r.start_here.is_empty() {
        // The units that export functions `bridge` keeps (#1402): the reason is the first note, and
        // the per-unit details are only rendered for `start_here`, so the reason is said here. One
        // list, from the same filter the sentence counts.
        let kept: Vec<&UnitReport> = r
            .units
            .iter()
            .filter(|u| u.status == Status::Caution && u.exports > 0 && u.bridgeable == 0)
            .collect();
        if r.units
            .iter()
            .any(|u| matches!(u.status, Status::Ready | Status::Caution) && u.bridgeable > 0)
        {
            writeln!(
                out,
                "All candidate units are deferred. Resolve parse errors, export name collisions or blocked runtime boundaries before choosing a first port.\n"
            )?;
        } else if s.blocked > 0 {
            writeln!(
                out,
                "No unit is a safe first port yet. See the blocked units and dependencies below.\n"
            )?;
        } else if s.units == 0 {
            writeln!(out, "No unit to port was found.\n")?;
        } else if s.ready + s.caution == 0 {
            writeln!(
                out,
                "No unit to port first: every unit stays in the source language.\n"
            )?;
        } else if !kept.is_empty() {
            writeln!(
                out,
                "No unit can be bridged as it is: {} that stay in the source language.\n",
                // The count decides the whole phrase, not only the verb: one unit is "this unit
                // exports functions", not "these units export functions".
                if kept.len() == 1 {
                    "this unit exports functions"
                } else {
                    "these units export functions"
                }
            )?;
            for u in &kept {
                match u.notes.first() {
                    Some(note) => writeln!(out, "- `{}`: {note}", u.id)?,
                    None => writeln!(out, "- `{}`", u.id)?,
                }
            }
            writeln!(out)?;
        } else {
            writeln!(
                out,
                "No unit exports anything a bridge can carry yet: the units below expose constants, types or nothing a port could call.\n"
            )?;
        }
    } else {
        writeln!(
            out,
            "Check runtime dependencies and side effects before porting. Priority combines readiness, loops, tests and size. Test counts show direct runtime imports.\n"
        )?;
        writeln!(
            out,
            "| # | Unit | Status | Next step | Lines | Priority | Readiness | Tests | Bridge | Main risks |"
        )?;
        writeln!(
            out,
            "| ---: | --- | --- | --- | ---: | ---: | ---: | ---: | --- | --- |"
        )?;
        for (i, id) in r.start_here.iter().enumerate() {
            let Some(u) = unit(r, id) else { continue };
            let next = r
                .next
                .iter()
                .find(|n| n.about == *id)
                .and_then(|n| n.plan.as_ref());
            let action = match next.map(|p| p.action) {
                Some(Action::Record) => "record",
                Some(Action::Review) => "review",
                Some(Action::Defer) => "defer",
                None => "—",
            };
            writeln!(
                out,
                "| {} | `{}` | {} | {} | {} | {} | {} | {} | {} | {} |",
                i + 1,
                table_cell(&u.id),
                u.status.label(),
                action,
                u.loc,
                u.priority,
                u.readiness,
                u.direct_tests,
                u.bridge.label(),
                top_risks(u, 3)
            )?;
        }
        writeln!(out)?;
        for id in r.start_here.iter().take(DETAILED_CANDIDATES) {
            if let Some(u) = unit(r, id) {
                unit_detail(out, u)?;
            }
        }
    }
    public_api(out, r)?;
    next_steps(out, r)?;

    if !r.units.is_empty() {
        writeln!(out, "## Order by package\n")?;
        writeln!(
            out,
            "The full import wave includes type-only dependencies. Use the runtime plan under Start here for port order.\n"
        )?;
        for p in &r.packages {
            let deps = if p.workspace_deps.is_empty() {
                String::new()
            } else {
                format!(", uses {}", p.workspace_deps.join(", "))
            };
            writeln!(
                out,
                "### {}. {} (`{}`, {}, {}{deps})\n",
                p.order,
                p.name,
                if p.dir.is_empty() { "." } else { &p.dir },
                p.runtime,
                count(p.test_files, "test file")
            )?;
            writeln!(
                out,
                "| Full import wave | Unit | Status | Lines | Readiness | Bridge | Main risks |"
            )?;
            writeln!(out, "| ---: | --- | --- | ---: | ---: | --- | --- |")?;
            let mut units: Vec<&UnitReport> =
                r.units.iter().filter(|u| u.package == p.name).collect();
            units.sort_by(|a, b| {
                a.wave
                    .cmp(&b.wave)
                    .then(b.readiness.cmp(&a.readiness))
                    .then(a.id.cmp(&b.id))
            });
            for u in units {
                writeln!(
                    out,
                    "| {} | `{}` | {} | {} | {} | {} | {} |",
                    u.wave,
                    table_cell(&u.id),
                    status_label(u.status),
                    u.loc,
                    u.readiness,
                    u.bridge.label(),
                    top_risks(u, 2)
                )?;
            }
            writeln!(out)?;
        }
    }

    if !r.dependencies.is_empty() {
        writeln!(out, "## {} dependencies\n", r.language.registry())?;
        writeln!(out, "| Package | Units | Rust | Fit | Note |")?;
        writeln!(out, "| --- | ---: | --- | --- | --- |")?;
        for d in &r.dependencies {
            writeln!(
                out,
                "| `{}` | {} | {} | {} | {} |",
                table_cell(&d.name),
                d.used_by,
                table_cell(d.crates.unwrap_or("?")),
                d.fit,
                table_cell(d.note)
            )?;
        }
        writeln!(out)?;
    }

    let blocked: Vec<&UnitReport> = r
        .units
        .iter()
        .filter(|u| u.status == Status::Blocked)
        .collect();
    if !blocked.is_empty() {
        writeln!(out, "## Blocked\n")?;
        for u in blocked {
            writeln!(
                out,
                "- `{}`: {}",
                u.id,
                u.notes.first().map_or("", String::as_str)
            )?;
        }
        writeln!(out)?;
    }

    let mut seen = std::collections::BTreeSet::new();
    for u in &r.units {
        seen.extend(u.risks.iter().map(|r| r.risk));
    }
    if seen.is_empty() {
        return Ok(());
    }
    writeln!(out, "## Risk guide\n")?;
    for risk in seen {
        writeln!(
            out,
            "- **{}** ({:?}): {}",
            risk.title(),
            risk.severity(),
            risk.guidance_for(r.language)
        )?;
    }
    Ok(())
}

fn listed(items: &[String], max: usize) -> String {
    let mut text = items
        .iter()
        .take(max)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if items.len() > max {
        let _ = write!(text, " and {} more", items.len() - max);
    }
    text
}

fn scope_line(r: &Report) -> Option<String> {
    use crate::analyze::Reason;
    let scope = r.scope.as_ref()?;
    let planned = match scope.mode {
        "published" => "the published code (packages not marked private, from their entry files)",
        "options" => "what `--package` and `--include` chose",
        _ => "everything",
    };
    let mut parts = Vec::new();
    for (reason, label) in [
        (Reason::Unpublished, "unpublished packages"),
        (
            Reason::NotReached,
            "files their package's entries do not import",
        ),
        (Reason::Demo, "demo, docs and example code"),
        (Reason::Tooling, "tool configs"),
        (Reason::OtherPackage, "other packages"),
        (Reason::NotIncluded, "files `--include` does not match"),
        (Reason::Excluded, "files `--exclude` matches"),
    ] {
        let groups: Vec<String> = scope
            .left_out
            .iter()
            .filter(|l| l.reason == reason)
            .map(|l| match (l.what.is_empty(), reason) {
                (_, Reason::Tooling) | (true, _) => format!(
                    "{} ({})",
                    count(l.files, "file"),
                    l.samples
                        .iter()
                        .map(|s| format!("`{s}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                (false, _) => format!("`{}` ({})", l.what, count(l.files, "file")),
            })
            .collect();
        if !groups.is_empty() {
            parts.push(format!("{label}: {}", listed(&groups, 6)));
        }
    }
    if parts.is_empty() && scope.notes.is_empty() {
        return None;
    }
    let mut line = format!("Planned: {planned}.");
    if !parts.is_empty() {
        let _ = write!(line, " Left out: {}.", parts.join("; "));
    }
    for note in &scope.notes {
        let _ = write!(line, " {note}");
    }
    line.push_str(" `--package`, `--include` and `--exclude` choose what is planned.");
    Some(line)
}

fn public_api(out: &mut String, r: &Report) -> std::fmt::Result {
    if r.seam.is_empty() {
        return Ok(());
    }
    writeln!(out, "## Public API\n")?;
    writeln!(
        out,
        "What each package exports from its entry files. Within comparable runtime stages, Start here favors units that expose a bridgeable public API.\n"
    )?;
    let mut packages: Vec<&str> = r.seam.iter().map(|i| i.package.as_str()).collect();
    packages.dedup();
    for package in packages {
        let items: Vec<_> = r.seam.iter().filter(|i| i.package == package).collect();
        let crossing: Vec<String> = items
            .iter()
            .filter(|i| i.bridgeable)
            .map(|i| format!("`{}`", i.name))
            .collect();
        let kept: Vec<String> = items
            .iter()
            .filter(|i| {
                !i.bridgeable && i.reason.as_deref() != Some(crate::bridge::MULTI_DEFAULT_REASON)
            })
            .map(|i| {
                format!(
                    "`{}` ({})",
                    i.name,
                    i.reason.as_deref().unwrap_or("its signature")
                )
            })
            .collect();
        let separate: Vec<_> = items
            .iter()
            .filter(|i| i.reason.as_deref() == Some(crate::bridge::MULTI_DEFAULT_REASON))
            .map(|i| format!("`{}`", i.name))
            .collect();
        let mut line = format!("- `{package}`: {}", count(items.len(), "public export"));
        if !crossing.is_empty() {
            let _ = write!(
                line,
                "; {} can cross the bridge as declared: {}",
                crossing.len(),
                listed(&crossing, 8)
            );
        }
        if !kept.is_empty() {
            let _ = write!(line, "; {} cannot: {}", kept.len(), listed(&kept, 3));
        }
        if !separate.is_empty() {
            let _ = write!(
                line,
                ". Bridge files with competing default exports separately ({})",
                listed(&separate, 3)
            );
        }
        writeln!(out, "{line}.")?;
    }
    writeln!(out)
}

fn next_steps(out: &mut String, r: &Report) -> std::fmt::Result {
    if r.next.is_empty() {
        return Ok(());
    }
    writeln!(out, "## Why these picks, and what is left to decide\n")?;
    for n in &r.next {
        writeln!(out, "- `{}`: {}", n.about, n.why)?;
        for u in &n.undecided {
            writeln!(out, "  - {u}")?;
        }
        if !n.look_at.is_empty() {
            writeln!(
                out,
                "  - Look at {}.",
                n.look_at
                    .iter()
                    .map(|l| format!("`{l}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            )?;
        }
    }
    writeln!(out)
}

pub(crate) fn count(n: usize, word: &str) -> String {
    if n == 1 {
        format!("1 {word}")
    } else {
        format!("{n} {word}s")
    }
}

fn unit_detail(out: &mut String, u: &UnitReport) -> std::fmt::Result {
    writeln!(out, "### `{}`\n", u.id)?;
    writeln!(
        out,
        "{} in {}, full import wave {}, priority {}, readiness {}, bridge **{}**.\n",
        count(u.loc, "line"),
        count(u.files.len(), "file"),
        u.wave,
        u.priority,
        u.readiness,
        u.bridge.label()
    )?;
    for note in &u.notes {
        writeln!(out, "- {note}")?;
    }
    for risk in &u.risks {
        writeln!(
            out,
            "- {} x{}: {}",
            risk.risk.title(),
            risk.count,
            risk.samples
                .iter()
                .map(|s| format!("`{s}`"))
                .collect::<Vec<_>>()
                .join(", ")
        )?;
    }
    writeln!(out)
}

fn unit<'r>(r: &'r Report, id: &str) -> Option<&'r UnitReport> {
    r.units.iter().find(|u| u.id == id)
}

fn top_risks(u: &UnitReport, n: usize) -> String {
    if u.risks.is_empty() {
        return "-".into();
    }
    u.risks
        .iter()
        .take(n)
        .map(|r| format!("{} ({})", r.risk.title(), r.count))
        .collect::<Vec<_>>()
        .join("; ")
}

fn status_label(status: Status) -> &'static str {
    status.label()
}

#[cfg(test)]
mod tests {
    use super::{count, markdown};
    use crate::lang::Lang;
    use crate::risks::Risk;

    #[test]
    fn whole_app_entry_paths_keep_their_markdown_table_columns() {
        use crate::whole_app::{Dependency, EntryPoint, WholeApp};

        let app = WholeApp {
            shape: "cli",
            entry_points: vec![EntryPoint {
                kind: "cli",
                path: "src/tasks|`local.js".into(),
                name: Some("run|`local`".into()),
                evidence: "package name\nscript|command".into(),
            }],
            dependencies: vec![Dependency {
                name: "left|right".into(),
                names: vec!["left|right".into(), "alias|name".into()],
                declared: true,
                used_by: 1,
                crates: Some("x|y"),
                fit: "good",
                note: "a|b\nc",
                tooling: false,
            }],
            pieces: Vec::new(),
            decisions: Vec::new(),
        };
        let mut output = String::new();
        super::whole_app(&mut output, &app).unwrap();
        assert!(
            output.contains(
                r"| `` run\|`local` ``: `` src/tasks\|`local.js `` | cli | package name script\|command |"
            ),
            "{output}"
        );
        assert!(
            output.contains(
                r"| `left\\|right` (also `alias\\|name`) | yes | 1 | x\\|y | good | a\\|b c |"
            ),
            "{output}"
        );
    }

    #[test]
    fn one_is_singular_and_everything_else_plural() {
        assert_eq!(count(1, "line"), "1 line");
        assert_eq!(count(0, "line"), "0 lines");
        assert_eq!(count(2, "line"), "2 lines");
        assert_eq!(count(1, "hot function"), "1 hot function");
        assert_eq!(count(7, "hot function"), "7 hot functions");
    }

    #[test]
    #[cfg(unix)]
    fn a_unit_id_with_a_pipe_keeps_its_markdown_table_columns() {
        let root = crate::app::temp_dir("report-pipe-id").unwrap();
        std::fs::write(
            root.join("a|b.ts"),
            "export function f(x: number): number { return x + 1; }\n",
        )
        .unwrap();
        let report = crate::analyze::analyze_lang(&root, Lang::Ts).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        let plan = markdown(&report, "pipe");
        let row = plan
            .lines()
            .find(|l| l.contains("a\\|b.ts"))
            .unwrap_or_else(|| panic!("no escaped row in {plan}"));
        assert!(row.contains("`a\\|b.ts`"), "{row}");
        assert_eq!(
            row.matches('|').count() - row.matches("\\|").count(),
            11,
            "{row}"
        );
    }

    /// `## Start here` when nothing can be bridged: one kept unit is named in the singular, two in
    /// the plural, as `map`'s "1 of these units has" already is (#1839).
    #[test]
    fn start_here_names_a_single_kept_unit_in_the_singular() {
        // A function that takes a function is the reason `bridge` keeps every export of a unit.
        let each = "export function each(items, fn) {\n  for (const item of items) fn(item);\n}\n";
        let walk = "export function walk(items, fn) {\n  for (const item of items) fn(item);\n}\n";
        let start = |files: &[(&str, &str)]| -> String {
            let root = crate::app::temp_dir("start-here-kept").unwrap();
            for (name, body) in files {
                std::fs::write(root.join(name), body).unwrap();
            }
            let report = crate::analyze::analyze_lang(&root, Lang::Ts).unwrap();
            std::fs::remove_dir_all(root).unwrap();
            let plan = markdown(&report, "kept units");
            let (_, rest) = plan.split_once("## Start here\n").unwrap();
            rest.split("## Order by package")
                .next()
                .unwrap()
                .to_string()
        };
        let one = start(&[("each.js", each)]);
        assert!(
            one.contains("this unit exports functions that stay in the source language"),
            "{one}"
        );
        assert!(!one.contains("these units export"), "{one}");
        let two = start(&[("each.js", each), ("walk.js", walk)]);
        assert!(
            two.contains("these units export functions that stay in the source language"),
            "{two}"
        );
    }

    #[test]
    fn python_risk_guide_describes_slicing_and_exceptions() {
        let root = crate::app::temp_dir("python-risk-guide").unwrap();
        std::fs::write(
            root.join("text.py"),
            "def head(s: str, n: int) -> str:\n    try:\n        return s[:n]\n    except ValueError:\n        raise\n",
        )
        .unwrap();
        let report = crate::analyze::analyze_lang(&root, crate::lang::Lang::Python).unwrap();
        std::fs::remove_dir_all(root).unwrap();

        let plan = markdown(&report, "Python text");
        let (_, guide) = plan.split_once("## Risk guide\n").unwrap();
        assert!(
            guide.contains("- **String offsets and slicing**"),
            "{guide}"
        );
        assert!(guide.contains("- **Exceptions**"), "{guide}");
        assert!(!guide.contains("JS"), "{guide}");
    }

    fn risk_guide(files: &[(&str, &str)], lang: Lang) -> String {
        let root = crate::app::temp_dir("risk-guide").unwrap();
        for (name, body) in files {
            std::fs::write(root.join(name), body).unwrap();
        }
        let report = crate::analyze::analyze_lang(&root, lang).unwrap();
        std::fs::remove_dir_all(root).unwrap();
        let plan = markdown(&report, "text");
        let (_, guide) = plan.split_once("## Risk guide\n").unwrap();
        guide.to_string()
    }

    fn entry<'a>(guide: &'a str, title: &str) -> &'a str {
        guide
            .lines()
            .find(|l| l.starts_with(&format!("- **{title}**")))
            .unwrap_or_else(|| panic!("no {title} in {guide}"))
    }

    const GO_DIV: &str =
        "package app\n\nfunc Div(a, b int) (int, error) {\n\treturn a / b, nil\n}\n";
    const PY_DIV: &str = "def half(a: int, b: int) -> int:\n    return a // b\n";

    #[test]
    fn go_division_guide_says_truncate_and_leaves_out_python_floor_division() {
        let guide = risk_guide(
            &[("go.mod", "module x\n\ngo 1.22\n"), ("a.go", GO_DIV)],
            Lang::Go,
        );
        let division = entry(&guide, "Division and modulo");
        assert!(division.contains("truncate"), "{division}");
        assert!(division.contains("`wrapping_div`"), "{division}");
        assert!(!division.contains("//"), "{division}");
        assert!(!division.contains("floor toward"), "{division}");
        assert!(!division.contains("Python"), "{division}");
    }

    #[test]
    fn python_division_guide_keeps_the_floor_fix() {
        let guide = risk_guide(&[("a.py", PY_DIV)], Lang::Python);
        let division = entry(&guide, "Division and modulo");
        assert!(
            division.contains("Python integer `//` and `%` floor"),
            "{division}"
        );
        assert!(division.contains("(a < 0) != (b < 0)"), "{division}");
        assert!(!division.contains("Ruby"), "{division}");
    }

    #[test]
    fn a_folder_with_go_and_python_gets_the_guide_of_the_language_analyzed() {
        let files = [
            ("go.mod", "module x\n\ngo 1.22\n"),
            ("a.go", GO_DIV),
            ("a.py", PY_DIV),
        ];
        let go = risk_guide(&files, Lang::Go);
        let python = risk_guide(&files, Lang::Python);
        assert!(!entry(&go, "Division and modulo").contains("//"), "{go}");
        assert!(
            entry(&python, "Division and modulo").contains("`//`"),
            "{python}"
        );
    }

    #[test]
    fn csharp_decimal_guide_leaves_out_javascript_number_advice() {
        let guide = risk_guide(
            &[(
                "Money.cs",
                "public static class Money\n{\n    public static decimal Double(decimal d) => d * 2;\n}\n",
            )],
            Lang::Csharp,
        );
        let number = entry(&guide, "Number semantics");
        assert!(number.contains("`decimal`"), "{number}");
        for js in ["parseInt", "toFixed", "Math.round", "js::", "JS numbers"] {
            assert!(!number.contains(js), "{js} in {number}");
        }
    }

    #[test]
    fn number_guide_names_the_language_that_raised_it() {
        let py = risk_guide(
            &[("a.py", "def mask(a: int) -> int:\n    return a & 255\n")],
            Lang::Python,
        );
        let number = entry(&py, "Number semantics");
        assert!(number.contains("Python ints have no width"), "{number}");
        assert!(!number.contains("parseInt"), "{number}");

        let php = risk_guide(
            &[(
                "a.php",
                "<?php\nfunction half($a, $b) { return $a / $b; }\n",
            )],
            Lang::Php,
        );
        let number = entry(&php, "Number semantics");
        assert!(number.contains("`7 / 2` is `3.5`"), "{number}");
        assert!(!number.contains("toFixed"), "{number}");

        let ts = risk_guide(
            &[("a.ts", "export const n = (s: string) => parseInt(s);\n")],
            Lang::Ts,
        );
        assert!(
            entry(&ts, "Number semantics").contains("js::number_to_string"),
            "{ts}"
        );
    }

    #[test]
    fn every_division_language_gets_text_for_its_own_semantics() {
        for lang in [Lang::Python, Lang::Ruby] {
            let text = Risk::DivisionSemantics.guidance_for(lang);
            assert!(text.contains("floor toward negative infinity"), "{text}");
            assert!(text.contains(lang.name()), "{text}");
        }
        for lang in [
            Lang::C,
            Lang::Go,
            Lang::Java,
            Lang::Kotlin,
            Lang::Csharp,
            Lang::Php,
        ] {
            let text = Risk::DivisionSemantics.guidance_for(lang);
            assert!(text.starts_with(lang.name()), "{text}");
            assert!(text.contains("truncate toward zero"), "{text}");
            assert!(
                !text.contains("//") && !text.contains("floor toward"),
                "{text}"
            );
        }
        for lang in [Lang::Go, Lang::Java, Lang::Kotlin, Lang::Csharp] {
            let text = Risk::DivisionSemantics.guidance_for(lang);
            assert!(text.contains("at the source's width"), "{text}");
        }
        let php = Risk::DivisionSemantics.guidance_for(Lang::Php);
        assert!(php.contains("then use `wrapping_rem`"), "{php}");
        let neutral = Risk::DivisionSemantics.guidance_for(Lang::Swift);
        assert_eq!(neutral, Risk::DivisionSemantics.guidance());
    }

    #[test]
    fn only_languages_pin_clock_covers_are_told_to_use_it() {
        for lang in [Lang::Ts, Lang::Python] {
            let text = Risk::ClockAndRandom.guidance_for(lang);
            assert!(text.contains("--pin-clock"), "{lang:?}: {text}");
        }
        for lang in [
            Lang::Go,
            Lang::Ruby,
            Lang::Java,
            Lang::Kotlin,
            Lang::C,
            Lang::Csharp,
            Lang::Php,
            Lang::Powershell,
            Lang::Swift,
        ] {
            let text = Risk::ClockAndRandom.guidance_for(lang);
            for js in ["--pin-clock", "Date.now()", "time.time"] {
                assert!(!text.contains(js), "{lang:?}: {js} in {text}");
            }
            assert!(text.contains("takes nothing"), "{lang:?}: {text}");
            assert!(text.contains("as parameters"), "{lang:?}: {text}");
        }
    }

    #[test]
    fn ordered_collections_guide_names_the_languages_own_remove() {
        let php = risk_guide(
            &[
                (
                    "composer.json",
                    "{\"name\":\"x/tally\",\"require\":{\"php\":\">=8.1\"}}\n",
                ),
                (
                    "tally.php",
                    "<?php\n\nfunction tally(array $words): array {\n    $counts = [];\n    \
                     foreach ($words as $w) {\n        $counts[$w] = ($counts[$w] ?? 0) + 1;\n    \
                     }\n    unset($counts['']);\n    return $counts;\n}\n",
                ),
            ],
            Lang::Php,
        );
        let ruby = risk_guide(
            &[(
                "tally.rb",
                "def tally(words)\n  counts = {}\n  words.each { |w| counts[w] = counts.fetch(w, 0) + 1 }\n  \
                 counts.delete('')\n  counts\nend\n",
            )],
            Lang::Ruby,
        );
        for (guide, remove) in [(&php, "unset"), (&ruby, "Hash#delete")] {
            let ordered = entry(guide, "Insertion-ordered maps and object keys");
            assert!(ordered.contains(remove), "{ordered}");
            assert!(ordered.contains("shift_remove"), "{ordered}");
            for js in ["JS", "V8", "js::sort"] {
                assert!(!ordered.contains(js), "{js} in {ordered}");
            }
        }
        let ps = Risk::OrderedCollections.guidance_for(Lang::Powershell);
        assert!(ps.contains("[ordered]") && ps.contains(".Remove("), "{ps}");
        assert!(!ps.contains("JS") && !ps.contains("V8"), "{ps}");
        assert_eq!(
            Risk::OrderedCollections.guidance_for(Lang::Ts),
            Risk::OrderedCollections.guidance()
        );
    }
}

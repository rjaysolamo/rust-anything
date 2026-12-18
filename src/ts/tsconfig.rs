//! `compilerOptions.paths` from the nearest TypeScript or JavaScript project config.

use std::path::Path;

use serde_json::Value;

/// Alias patterns, with targets as root-relative paths (`*` kept where the pattern had one).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PathAliases {
    pub entries: Vec<(String, Vec<String>)>,
}

impl PathAliases {
    /// Walk up from the root-relative directory, checking TypeScript before JavaScript at each level.
    /// A tsconfig stops the search even with no aliases. A jsconfig stops it when at least one alias
    /// has a target.
    pub fn nearest(root: &Path, dir: &str) -> Self {
        let mut current = dir.trim_end_matches('/').to_string();
        loop {
            for file in ["tsconfig.json", "jsconfig.json"] {
                let candidate = if current.is_empty() {
                    file.to_string()
                } else {
                    format!("{current}/{file}")
                };
                if root.join(&candidate).is_file() {
                    let aliases = load(root, &candidate, 0)
                        .map(|c| c.into_aliases(root))
                        .unwrap_or_default();
                    if file == "tsconfig.json"
                        || aliases
                            .entries
                            .iter()
                            .any(|(_, targets)| !targets.is_empty())
                    {
                        return aliases;
                    }
                }
            }
            if current.is_empty() {
                return Self::default();
            }
            current = current
                .rsplit_once('/')
                .map_or(String::new(), |(parent, _)| parent.to_string());
        }
    }

    /// Root-relative base paths an import specifier may point at, in tsconfig order.
    pub fn candidates(&self, specifier: &str) -> Vec<String> {
        let mut best: Option<(usize, &Vec<String>, String)> = None;
        for (pattern, targets) in &self.entries {
            let matched = match pattern.split_once('*') {
                Some((prefix, suffix)) => specifier
                    .strip_prefix(prefix)
                    .and_then(|rest| rest.strip_suffix(suffix))
                    .map(|star| (prefix.len(), star.to_string())),
                None => (pattern == specifier).then(|| (usize::MAX, String::new())),
            };
            // TS picks the pattern with the longest prefix.
            if let Some((weight, star)) = matched
                && best.as_ref().is_none_or(|(w, _, _)| weight > *w)
            {
                best = Some((weight, targets, star));
            }
        }
        best.map(|(_, targets, star)| targets.iter().map(|t| t.replacen('*', &star, 1)).collect())
            .unwrap_or_default()
    }
}

#[derive(Default)]
struct Config {
    base_url: Option<String>,
    paths: Option<Paths>,
}

struct Paths {
    dir: String,
    entries: Vec<(String, Vec<String>)>,
}

impl Config {
    fn overlay(&mut self, later: Self) {
        self.base_url = later.base_url.or(self.base_url.take());
        self.paths = later.paths.or(self.paths.take());
    }

    fn into_aliases(self, root: &Path) -> PathAliases {
        let Some(Paths { dir, mut entries }) = self.paths else {
            return PathAliases::default();
        };
        let base = self.base_url.unwrap_or(dir);
        for (_, targets) in &mut entries {
            targets.retain_mut(|target| {
                let Some(path) = project_target(root, &base, target) else {
                    return false;
                };
                *target = path;
                true
            });
        }
        PathAliases { entries }
    }
}

fn load(root: &Path, rel: &str, depth: usize) -> Option<Config> {
    let mut visited = std::collections::HashSet::new();
    let mut active = std::collections::HashSet::new();
    load_inner(root, rel, depth, &mut visited, &mut active)
}

fn load_inner(
    root: &Path,
    rel: &str,
    depth: usize,
    visited: &mut std::collections::HashSet<String>,
    active: &mut std::collections::HashSet<String>,
) -> Option<Config> {
    if depth > 8 || visited.len() >= 64 || !active.insert(rel.to_string()) {
        return None;
    }
    visited.insert(rel.to_string());
    let result = (|| {
        let candidate = root.join(rel);
        let root_canon = root.canonicalize().ok()?;
        let cand_canon = candidate.canonicalize().ok()?;
        if !cand_canon.starts_with(&root_canon) {
            return None;
        }
        let text = std::fs::read_to_string(&cand_canon).ok()?;
        let json: Value = json5::from_str(&text).ok()?;
        let dir = rel.rsplit_once('/').map_or("", |(d, _)| d);
        let extends: Vec<&str> = match &json["extends"] {
            Value::String(s) => vec![s.as_str()],
            Value::Array(items) => items.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        let mut config = Config::default();
        for parent in extends {
            let Some(target) = resolve_extends(root, dir, parent) else {
                continue;
            };
            if let Some(parent) = load_inner(root, &target, depth + 1, visited, active) {
                config.overlay(parent);
            }
        }
        let options = &json["compilerOptions"];
        let paths = options["paths"].as_object().map(|paths| {
            let entries = paths
                .iter()
                .map(|(pattern, targets)| {
                    let targets = targets
                        .as_array()
                        .map(|items| {
                            items
                                .iter()
                                .filter_map(Value::as_str)
                                .map(str::to_owned)
                                .collect()
                        })
                        .unwrap_or_default();
                    (pattern.clone(), targets)
                })
                .collect();
            Paths {
                dir: dir.to_string(),
                entries,
            }
        });
        config.overlay(Config {
            base_url: options["baseUrl"]
                .as_str()
                .and_then(|base| join_checked(dir, base)),
            paths,
        });
        Some(config)
    })();
    active.remove(rel);
    result
}

/// Resolve a relative config path or a package config using Node-style `node_modules` lookup.
fn resolve_extends(root: &Path, dir: &str, parent: &str) -> Option<String> {
    if parent.starts_with('.') {
        let target = join_checked(dir, parent)?;
        return resolve_config_file(root, "", &target);
    }

    let mut parts = parent.split('/');
    let first = parts.next()?;
    let package = if first.starts_with('@') {
        format!("{first}/{}", parts.next()?)
    } else {
        first.to_string()
    };
    if package == "@/" || package.is_empty() {
        return None;
    }
    let subpath = parts.collect::<Vec<_>>().join("/");
    if !subpath.is_empty()
        && subpath
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return None;
    }

    let mut current = dir.to_string();
    loop {
        let package_dir = join_checked(&current, &format!("node_modules/{package}"))?;
        if root.join(&package_dir).is_dir() {
            if !subpath.is_empty() {
                if let Some(config) = resolve_config_file(root, &package_dir, &subpath) {
                    return Some(config);
                }
            } else {
                let manifest = root.join(&package_dir).join("package.json");
                if let Ok(text) = std::fs::read_to_string(manifest)
                    && let Ok(json) = json5::from_str::<Value>(&text)
                    && let Some(config) = json["tsconfig"].as_str()
                    && let Some(target) = resolve_config_file(root, &package_dir, config)
                {
                    return Some(target);
                }
                if let Some(config) = resolve_config_file(root, &package_dir, "tsconfig.json") {
                    return Some(config);
                }
            }
        }
        if current.is_empty() {
            return None;
        }
        current = current
            .rsplit_once('/')
            .map_or(String::new(), |(parent, _)| parent.to_string());
    }
}

/// Resolve a config file, adding TypeScript's `.json` extension when needed.
fn resolve_config_file(root: &Path, base: &str, path: &str) -> Option<String> {
    let target = join_checked(base, path)?;
    let candidate = root.join(&target);
    if candidate.is_file() {
        return Some(target);
    }
    if candidate.is_dir() {
        let index = join_checked(&target, "tsconfig.json")?;
        return root.join(&index).is_file().then_some(index);
    }
    if !target.ends_with(".json") && !target.ends_with(".jsonc") {
        let json = format!("{target}.json");
        if root.join(&json).is_file() {
            return Some(json);
        }
        let jsonc = format!("{target}.jsonc");
        if root.join(&jsonc).is_file() {
            return Some(jsonc);
        }
    }
    None
}

/// `dir/rel`, with `.` and `..` collapsed; returns `None` if `..` escapes above root.
fn join_checked(dir: &str, rel: &str) -> Option<String> {
    let mut parts: Vec<&str> = dir.split(['/', '\\']).filter(|p| !p.is_empty()).collect();
    for part in rel.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            _ => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

/// Absolute targets can contain wildcards. Strip the project prefix before
/// normalizing, without probing external files or expanding patterns.
fn project_target(root: &Path, base: &str, target: &str) -> Option<String> {
    let path = Path::new(target);
    if !path.is_absolute() {
        return join_checked(base, target);
    }
    let absolute = std::path::absolute(root).ok()?;
    let rel = path
        .strip_prefix(absolute)
        .ok()
        .or_else(|| path.strip_prefix(root.canonicalize().ok()?).ok())?;
    join_checked("", rel.to_str()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_scoped_package_extends_from_node_modules() {
        let root = crate::app::temp_dir("package-tsconfig").unwrap();
        let package = root.join("node_modules/@tsconfig/node20");
        std::fs::create_dir_all(&package).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{"extends":"@tsconfig/node20/tsconfig.json"}"#,
        )
        .unwrap();
        std::fs::write(
            package.join("tsconfig.json"),
            r#"{"compilerOptions":{"baseUrl":".","paths":{"@/*":["src/*"]}}}"#,
        )
        .unwrap();

        let aliases = PathAliases::nearest(&root, "");
        std::fs::remove_dir_all(root).unwrap();
        assert_eq!(
            aliases.candidates("@/math"),
            ["node_modules/@tsconfig/node20/src/math"]
        );
    }

    #[test]
    fn resolves_package_root_using_package_json_tsconfig_field() {
        let root = crate::app::temp_dir("package-tsconfig-field").unwrap();
        let package = root.join("node_modules/shared-config");
        std::fs::create_dir_all(package.join("configs")).unwrap();
        std::fs::write(root.join("tsconfig.json"), r#"{"extends":"shared-config"}"#).unwrap();
        std::fs::write(
            package.join("package.json"),
            r#"{"name":"shared-config","tsconfig":"configs/base"}"#,
        )
        .unwrap();
        std::fs::write(
            package.join("configs/base.json"),
            r#"{"compilerOptions":{"paths":{"@/*":["src/*"]}}}"#,
        )
        .unwrap();

        let aliases = PathAliases::nearest(&root, "");
        std::fs::remove_dir_all(root).unwrap();
        assert_eq!(
            aliases.candidates("@/math"),
            ["node_modules/shared-config/configs/src/math"]
        );
    }

    #[test]
    fn resolves_package_extends_from_the_nearest_ancestor_node_modules() {
        let root = crate::app::temp_dir("nested-package-tsconfig").unwrap();
        std::fs::create_dir_all(root.join("packages/app/src")).unwrap();
        std::fs::create_dir_all(root.join("node_modules/shared-config")).unwrap();
        std::fs::write(
            root.join("packages/app/tsconfig.json"),
            r#"{"extends":"shared-config"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("node_modules/shared-config/tsconfig.json"),
            r#"{"compilerOptions":{"baseUrl":".","paths":{"@/*":["src/*"]}}}"#,
        )
        .unwrap();

        let aliases = PathAliases::nearest(&root, "packages/app/src");
        std::fs::remove_dir_all(root).unwrap();
        assert_eq!(
            aliases.candidates("@/math"),
            ["node_modules/shared-config/src/math"]
        );
    }

    #[test]
    fn absolute_targets_in_jsonc_parent_stay_inside_project() {
        let root = crate::app::temp_dir("absolute-tsconfig").unwrap();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{"extends":"./parent.jsonc"}"#,
        )
        .unwrap();
        let config = serde_json::json!({"compilerOptions":{"baseUrl":"web","paths":{"@/*":[root.join("src/*"),root.join("../external/*")],"local":["./test"]}}});
        std::fs::write(root.join("parent.jsonc"), format!("// inherited\n{config}")).unwrap();
        let aliases = PathAliases::nearest(&root, "");
        std::fs::remove_dir_all(root).unwrap();
        assert_eq!(aliases.candidates("@/helper"), ["src/helper"]);
        assert_eq!(aliases.candidates("local"), ["web/test"]);
    }

    #[test]
    fn reads_the_nearest_jsconfig_when_tsconfig_is_absent() {
        let root = std::env::temp_dir().join(format!("ra-jsconfig-aliases-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("web/src")).unwrap();
        std::fs::write(
            root.join("web/jsconfig.json"),
            r#"{"compilerOptions": {"paths": {"@/*": ["src/*"]}}}"#,
        )
        .unwrap();
        let js_aliases = PathAliases::nearest(&root, "web/src");

        std::fs::write(
            root.join("web/tsconfig.json"),
            r#"{"compilerOptions": {"paths": {"@/*": ["generated/*"]}}}"#,
        )
        .unwrap();
        let ts_aliases = PathAliases::nearest(&root, "web/src");
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(js_aliases.candidates("@/math"), ["web/src/math"]);
        assert_eq!(ts_aliases.candidates("@/math"), ["web/generated/math"]);
    }

    #[test]
    fn unusable_jsconfig_does_not_hide_an_ancestor_tsconfig() {
        let root =
            std::env::temp_dir().join(format!("ra-jsconfig-ancestor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("web/src")).unwrap();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{"compilerOptions": {"paths": {"@/*": ["shared/*"]}}}"#,
        )
        .unwrap();
        let nested = root.join("web/jsconfig.json");
        std::fs::write(&nested, "{").unwrap();
        let malformed = PathAliases::nearest(&root, "web/src");
        std::fs::write(&nested, r#"{"compilerOptions": {"paths": {"@/*": []}}}"#).unwrap();
        let empty = PathAliases::nearest(&root, "web/src");
        std::fs::write(
            &nested,
            r#"{"compilerOptions": {"paths": {"@/*": ["src/*"]}}}"#,
        )
        .unwrap();
        std::fs::write(root.join("web/tsconfig.json"), "{}").unwrap();
        let authoritative = PathAliases::nearest(&root, "web/src");
        std::fs::remove_dir_all(&root).unwrap();

        assert_eq!(malformed.candidates("@/math"), ["shared/math"]);
        assert_eq!(empty.candidates("@/math"), ["shared/math"]);
        assert!(authoritative.candidates("@/math").is_empty());
    }

    #[test]
    fn matches_like_typescript() {
        let aliases = PathAliases {
            entries: vec![
                ("~/*".into(), vec!["src/*".into()]),
                (
                    "@lib/*".into(),
                    vec!["packages/lib/src/*".into(), "vendor/lib/*".into()],
                ),
                ("@lib/special".into(), vec!["src/special.ts".into()]),
            ],
        };
        assert_eq!(aliases.candidates("~/util/strings"), ["src/util/strings"]);
        assert_eq!(
            aliases.candidates("@lib/a"),
            ["packages/lib/src/a", "vendor/lib/a"]
        );
        assert_eq!(aliases.candidates("@lib/special"), ["src/special.ts"]);
        assert!(aliases.candidates("lodash").is_empty());
    }
}

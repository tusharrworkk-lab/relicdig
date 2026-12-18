// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 TestRelic AI and RelicDig contributors

//! Loads `relicdig.yaml` / `.yml` / `.json` / `.txt` into one typed,
//! validated model, expanding `${ENV}` references.
//!
//! Every format is first parsed into a JSON tree, then goes through the same
//! serde model, so all three load to identical [`Config`] values.

mod de;
pub mod env;
pub mod locate;
pub mod model;
pub mod starter;
pub mod txt;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use serde_json::Value;
use sha2::{Digest, Sha256};

pub use locate::Locator;
pub use model::{
    AiProvider, AiSend, DockerCli, FrontendMode, ProviderKind, RawBackendDocker, RawDocker,
    RawE2eDocker, RawRoleDocker, ReportFormat, RunMode, RunnerKind, Runtime,
};

/// File names searched for, in order.
pub const CONFIG_NAMES: &[&str] = &[
    "relicdig.yaml",
    "relicdig.yml",
    "relicdig.json",
    "relicdig.txt",
];

/// The gateway's private path prefix; backend routes may not use it.
pub const PRIVATE_PREFIX: &str = "/__relicdig";

/// Name of the implicit source used by roles that name none.
pub const IMPLICIT_SOURCE: &str = "local";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Yaml,
    Json,
    Txt,
}

impl Format {
    pub fn from_path(path: &Path) -> Option<Format> {
        match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
            "yaml" | "yml" => Some(Format::Yaml),
            "json" => Some(Format::Json),
            "txt" => Some(Format::Txt),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Format::Yaml => "yaml",
            Format::Json => "json",
            Format::Txt => "txt",
        }
    }
}

/// One thing wrong with the config, with where it is and how to fix it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub path: String,
    pub line: Option<usize>,
    pub message: String,
    pub fix: String,
}

#[derive(thiserror::Error, Debug)]
pub enum ConfigError {
    #[error(
        "no config file found in {} (looked for relicdig.yaml, .yml, .json and .txt)\n  fix: run `relicdig init` to write one, or pass `--config PATH`",
        dir.display()
    )]
    NotFound { dir: PathBuf },
    #[error("{}: unsupported config file type\n  fix: use a .yaml, .yml, .json or .txt file", path.display())]
    UnknownFormat { path: PathBuf },
    #[error("cannot read {}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{}", render_problems(file, problems))]
    Invalid {
        file: PathBuf,
        problems: Vec<Problem>,
    },
}

fn render_problems(file: &Path, problems: &[Problem]) -> String {
    let name = file
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut s = if problems.len() == 1 {
        format!("{name} has 1 problem:")
    } else {
        format!("{name} has {} problems:", problems.len())
    };
    for p in problems {
        let at = match p.line {
            Some(l) => format!("{name}:{l}"),
            None => name.clone(),
        };
        let path = if p.path.is_empty() {
            String::new()
        } else {
            format!("{}: ", p.path)
        };
        s.push_str(&format!(
            "\n  {at}  {path}{}\n      fix: {}",
            p.message, p.fix
        ));
    }
    s
}

impl ConfigError {
    pub fn problems(&self) -> &[Problem] {
        match self {
            ConfigError::Invalid { problems, .. } => problems,
            _ => &[],
        }
    }
}

/// A named codebase.
#[derive(Debug, Clone, PartialEq)]
pub struct Source {
    pub name: String,
    pub spec: SourceSpec,
}

#[derive(Debug, Clone, PartialEq)]
pub enum SourceSpec {
    /// An absolute local folder.
    Local {
        path: PathBuf,
    },
    Git(GitSpec),
}

#[derive(Debug, Clone, PartialEq)]
pub struct GitSpec {
    pub provider: ProviderKind,
    pub host: Option<String>,
    pub repo: String,
    pub git_ref: Option<String>,
    pub path: Option<String>,
    pub submodules: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Proxy {
    pub start: Option<String>,
    pub upstream: Option<String>,
    pub ready: String,
    pub ready_timeout_s: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Frontend {
    pub source: String,
    /// Folder whose code is reported, relative to the source.
    pub root: String,
    pub mode: FrontendMode,
    /// Folder served in serve mode, relative to the source.
    pub serve_dir: String,
    pub index: String,
    pub proxy: Option<Proxy>,
    pub sourcemaps: bool,
    pub keep_devtools_maps: bool,
    pub docker: Option<RawRoleDocker>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Backend {
    pub name: String,
    pub source: String,
    pub root: String,
    pub runtime: Runtime,
    /// Relative to the source.
    pub entry: Option<String>,
    pub start: Option<String>,
    pub port: Option<u16>,
    pub routes: Vec<String>,
    pub env: Vec<(String, String)>,
    pub docker: Option<RawBackendDocker>,
    /// Longest wait for the backend to listen (and its inspector to appear).
    pub ready_timeout_s: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct E2e {
    pub source: String,
    pub root: String,
    pub runner: RunnerKind,
    pub command: String,
    pub install: Option<String>,
    pub project: Option<String>,
    pub base_url_env: String,
    pub docker: Option<RawE2eDocker>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RunSettings {
    pub workers: u32,
    pub mode: RunMode,
    pub settle_ms: u64,
    pub max_settle_ms: u64,
    pub test_timeout_s: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReportSettings {
    /// Output folder, relative to the config folder unless absolute.
    pub out: String,
    pub formats: Vec<ReportFormat>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Thresholds {
    pub frontend_blocks: Option<f64>,
    pub backend_blocks: Option<f64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DockerSettings {
    pub compose: Vec<String>,
    pub cli: DockerCli,
    pub keep: bool,
    pub build: bool,
}

/// The validated, resolved config.
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub file: PathBuf,
    pub dir: PathBuf,
    pub format: Format,
    /// SHA-256 of the file's bytes.
    pub sha256: String,
    pub project: String,
    pub sources: Vec<Source>,
    pub frontend: Option<Frontend>,
    pub backends: Vec<Backend>,
    pub e2e: E2e,
    pub run: RunSettings,
    pub report: ReportSettings,
    pub thresholds: Thresholds,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub docker: Option<DockerSettings>,
    /// The model `relicdig suggest` asks for missing tests.
    pub ai: Option<AiSettings>,
}

/// The resolved `ai` block.
#[derive(Debug, Clone, PartialEq)]
pub struct AiSettings {
    pub provider: AiProvider,
    pub model: String,
    /// Variable holding the key; `None` sends no key (Ollama, local gateways).
    pub api_key_env: Option<String>,
    /// API root, without a trailing `/`.
    pub base_url: String,
    pub send: AiSend,
    pub max_suggestions: u32,
    /// Longest wait for the model to answer (or to send the next part of it).
    pub timeout_s: u64,
}

/// Default `ai.timeout`, in seconds.
pub const AI_DEFAULT_TIMEOUT_S: u64 = 120;

/// One thing wrong with an `ai` block: the key under `ai`, the message and the fix.
pub type AiProblem = (&'static str, String, String);

/// Parse `120`, `120s`, `2m` or `1m30s` into seconds.
pub fn parse_duration_s(text: &str) -> Option<u64> {
    let t = text.trim();
    if let Ok(n) = t.parse::<u64>() {
        return Some(n);
    }
    let mut total = 0u64;
    let mut num = String::new();
    let mut any = false;
    for c in t.chars() {
        if c.is_ascii_digit() {
            num.push(c);
            continue;
        }
        let n: u64 = num.parse().ok()?;
        num.clear();
        total += match c {
            's' => n,
            'm' => n * 60,
            'h' => n * 3600,
            _ => return None,
        };
        any = true;
    }
    (num.is_empty() && any).then_some(total)
}

fn is_env_name(s: &str) -> bool {
    let mut chars = s.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Does `s` look like a pasted API key rather than a variable name?
fn looks_like_key(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    ["sk-", "sk_", "ostk_", "or-", "key-", "bearer "]
        .iter()
        .any(|p| lower.starts_with(p))
        || (s.len() >= 32
            && s.chars().any(|c| c.is_ascii_lowercase())
            && s.chars().any(|c| c.is_ascii_digit()))
}

/// Resolve an `ai` block (or `suggest --provider` flags) into settings,
/// filling each provider's defaults. Never puts a key value in a message.
pub fn resolve_ai(
    provider: AiProvider,
    model: Option<&str>,
    api_key_env: Option<&str>,
    base_url: Option<&str>,
    send: AiSend,
    max_suggestions: u32,
    timeout: Option<&str>,
) -> Result<AiSettings, Vec<AiProblem>> {
    let mut problems: Vec<AiProblem> = Vec::new();
    let p = provider.as_str();
    let model = model
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(String::from)
        .or_else(|| provider.default_model().map(String::from));
    if model.is_none() {
        problems.push((
            "model",
            format!("`model` is required for provider `{p}`"),
            "set `model:` to a model id your provider serves".into(),
        ));
    }
    let base_url = base_url
        .map(|u| u.trim().trim_end_matches('/').to_string())
        .filter(|u| !u.is_empty())
        .or_else(|| provider.default_base_url().map(String::from));
    match &base_url {
        None => problems.push((
            "base_url",
            format!("`base_url` is required for provider `{p}`"),
            "set `base_url:` to the endpoint's OpenAI-compatible root, e.g. http://localhost:4000/v1".into(),
        )),
        Some(u) if !(u.starts_with("https://") || u.starts_with("http://")) => problems.push((
            "base_url",
            "`base_url` must start with https:// or http://".into(),
            "write the full URL, e.g. https://ostra.testrelic.ai/api/v1".into(),
        )),
        Some(_) => {}
    }
    let api_key_env = api_key_env
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .map(String::from)
        .or_else(|| provider.default_key_env().map(String::from));
    if let Some(k) = &api_key_env {
        let var = provider.default_key_env().unwrap_or("LLM_API_KEY");
        if looks_like_key(k) {
            problems.push((
                "api_key_env",
                "`api_key_env` looks like an API key; it must name the environment variable that holds the key".into(),
                format!("remove the key from the file, set `api_key_env: {var}` and export the key in {var}"),
            ));
        } else if !is_env_name(k) {
            problems.push((
                "api_key_env",
                "`api_key_env` must be the name of an environment variable".into(),
                format!("use letters, digits and `_`, e.g. `{var}`"),
            ));
        }
    }
    if !(1..=50).contains(&max_suggestions) {
        problems.push((
            "max_suggestions",
            format!("`max_suggestions` ({max_suggestions}) must be from 1 to 50"),
            "set `max_suggestions: 10`".into(),
        ));
    }
    let timeout_s = match timeout.map(str::trim).filter(|t| !t.is_empty()) {
        None => AI_DEFAULT_TIMEOUT_S,
        Some(t) => match parse_duration_s(t) {
            Some(s) if (1..=3600).contains(&s) => s,
            Some(_) => {
                problems.push((
                    "timeout",
                    format!("`timeout` ({t}) must be from 1 s to 1 h"),
                    "set `timeout: 120s`".into(),
                ));
                AI_DEFAULT_TIMEOUT_S
            }
            None => {
                problems.push((
                    "timeout",
                    format!("`timeout` ({t}) is not a duration"),
                    "write seconds or minutes, e.g. `120s` or `2m`".into(),
                ));
                AI_DEFAULT_TIMEOUT_S
            }
        },
    };
    match (model, base_url) {
        (Some(model), Some(base_url)) if problems.is_empty() => Ok(AiSettings {
            provider,
            model,
            api_key_env,
            base_url,
            send,
            max_suggestions,
            timeout_s,
        }),
        _ => Err(problems),
    }
}

impl Config {
    pub fn source(&self, name: &str) -> Option<&Source> {
        self.sources.iter().find(|s| s.name == name)
    }

    /// The report output folder as an absolute path.
    pub fn out_dir(&self) -> PathBuf {
        let p = Path::new(&self.report.out);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.dir.join(p)
        }
    }

    /// True when every source is a local folder.
    pub fn all_local(&self) -> bool {
        self.sources
            .iter()
            .all(|s| matches!(s.spec, SourceSpec::Local { .. }))
    }
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Find the config file in `dir`.
pub fn find_config(dir: &Path) -> Option<PathBuf> {
    CONFIG_NAMES
        .iter()
        .map(|n| dir.join(n))
        .find(|p| p.is_file())
}

/// Load from an explicit path, or find the config in `cwd`.
pub fn load(
    explicit: Option<&Path>,
    cwd: &Path,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<Config, ConfigError> {
    let file = match explicit {
        Some(p) => {
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                cwd.join(p)
            }
        }
        None => find_config(cwd).ok_or_else(|| ConfigError::NotFound {
            dir: cwd.to_path_buf(),
        })?,
    };
    let bytes = std::fs::read(&file).map_err(|source| ConfigError::Io {
        path: file.clone(),
        source,
    })?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let format = Format::from_path(&file)
        .ok_or_else(|| ConfigError::UnknownFormat { path: file.clone() })?;
    let file = std::path::absolute(&file).unwrap_or(file);
    let dir = file
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| cwd.to_path_buf());
    let sha256 = hex::encode(Sha256::digest(&bytes));
    load_str(&text, format, &file, &dir, sha256, lookup)
}

/// Load config text. `file` and `dir` are used for messages and to resolve local paths.
pub fn load_str(
    text: &str,
    format: Format,
    file: &Path,
    dir: &Path,
    sha256: String,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<Config, ConfigError> {
    let invalid = |mut problems: Vec<Problem>| {
        problems.sort_by_key(|p| p.line.unwrap_or(usize::MAX));
        ConfigError::Invalid {
            file: file.to_path_buf(),
            problems,
        }
    };

    // 1. Parse into a JSON tree plus a locator.
    let (mut tree, loc) = match format {
        Format::Yaml => match serde_saphyr::from_str::<Value>(text) {
            Ok(v) => (v, Locator::yaml(text)),
            Err(e) => return Err(invalid(vec![syntax_problem(&e.to_string())])),
        },
        Format::Json => match serde_json::from_str::<Value>(text) {
            Ok(v) => (v, Locator::json(text)),
            Err(e) => {
                return Err(invalid(vec![Problem {
                    path: String::new(),
                    line: Some(e.line()),
                    message: format!("invalid JSON: {e}"),
                    fix: "correct the JSON syntax".into(),
                }]));
            }
        },
        Format::Txt => match txt::parse(text) {
            Ok(r) => r,
            Err(e) => {
                return Err(invalid(vec![Problem {
                    path: String::new(),
                    line: Some(e.line),
                    message: e.message,
                    fix: "write one `section.key = value` per line".into(),
                }]));
            }
        },
    };
    if tree.is_null() {
        tree = Value::Object(Default::default());
    }
    if !tree.is_object() {
        return Err(invalid(vec![Problem {
            path: String::new(),
            line: Some(1),
            message: "the config must be a map of sections".into(),
            fix: "start from `relicdig init`".into(),
        }]));
    }

    let mut problems = Vec::new();

    // 2. No secrets typed into the file.
    let mut secret_paths = Vec::new();
    env::find_secrets(&tree, "", &mut secret_paths);
    for path in secret_paths {
        problems.push(Problem {
            line: loc.line(&path),
            path,
            message: "this value looks like a token or secret; secrets never go in the config file"
                .into(),
            fix: "put it in an environment variable and write `${MY_TOKEN}` here".into(),
        });
    }

    // 3. Expand `${VAR}`.
    let mut unset = Vec::new();
    env::expand_tree(&mut tree, "", lookup, &mut unset);
    for u in unset {
        problems.push(Problem {
            line: loc.line(&u.path),
            path: u.path,
            message: format!("environment variable `{}` is not set", u.var),
            fix: format!("set {0}, or give a default with `${{{0}:-value}}`", u.var),
        });
    }

    // 4. `backend` may be a single object.
    if let Some(b) = tree.get_mut("backend") {
        if b.is_object() {
            *b = Value::Array(vec![b.take()]);
        }
    }

    // 5. Into the typed model.
    let raw: model::RawConfig = match serde_path_to_error::deserialize(tree) {
        Ok(r) => r,
        Err(e) => {
            problems.push(type_problem(&e, &loc));
            return Err(invalid(problems));
        }
    };

    // 6. Validate and resolve.
    let config = validate(raw, file, dir, &loc, sha256, format, &mut problems);
    if problems.is_empty() {
        Ok(config.expect("validated config"))
    } else {
        Err(invalid(problems))
    }
}

fn syntax_problem(msg: &str) -> Problem {
    let line = regex::Regex::new(r"line (\d+)")
        .ok()
        .and_then(|re| re.captures(msg))
        .and_then(|c| c[1].parse().ok());
    Problem {
        path: String::new(),
        line,
        message: format!("invalid YAML: {}", msg.lines().next().unwrap_or(msg)),
        fix: "correct the YAML syntax (indentation, colons, quotes)".into(),
    }
}

fn type_problem(e: &serde_path_to_error::Error<serde_json::Error>, loc: &Locator) -> Problem {
    use serde_path_to_error::Segment;
    let mut path = String::new();
    for seg in e.path().iter() {
        match seg {
            Segment::Seq { index } => path.push_str(&format!("[{index}]")),
            Segment::Map { key } | Segment::Enum { variant: key } => {
                if !path.is_empty() {
                    path.push('.');
                }
                path.push_str(key);
            }
            Segment::Unknown => {}
        }
    }
    let inner = e.inner().to_string();
    let inner = inner
        .split(" at line ")
        .next()
        .unwrap_or(&inner)
        .to_string();
    if let Some(caps) = regex::Regex::new(r"unknown field `([^`]+)`(?:, expected (.*))?")
        .ok()
        .and_then(|re| re.captures(&inner))
    {
        let field = caps[1].to_string();
        let expected: Vec<String> = caps
            .get(2)
            .map(|m| {
                m.as_str()
                    .split(&[',', ' '][..])
                    .map(|s| s.trim_matches('`').trim())
                    .filter(|s| !s.is_empty() && *s != "one" && *s != "of" && *s != "or")
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        let field_path = if path.is_empty() {
            field.clone()
        } else if path == field || path.ends_with(&format!(".{field}")) {
            path.clone()
        } else {
            format!("{path}.{field}")
        };
        let fix = match closest(&field, &expected) {
            Some(s) => format!("did you mean `{s}`?"),
            None if expected.is_empty() => "remove it".into(),
            None => format!("use one of: {}", expected.join(", ")),
        };
        return Problem {
            line: loc.line(&field_path),
            path: field_path,
            message: format!("unknown field `{field}`"),
            fix,
        };
    }
    if let Some(caps) = regex::Regex::new(r"missing field `([^`]+)`")
        .ok()
        .and_then(|re| re.captures(&inner))
    {
        let field = caps[1].to_string();
        return Problem {
            line: loc.line(&path),
            path: path.clone(),
            message: format!("missing required field `{field}`"),
            fix: format!(
                "add `{field}` to `{}`",
                if path.is_empty() { "the file" } else { &path }
            ),
        };
    }
    Problem {
        line: loc.line(&path),
        fix: "check the value against the field reference in docs/configuration.md".into(),
        path,
        message: inner,
    }
}

/// Closest candidate within edit distance 2.
fn closest(word: &str, candidates: &[String]) -> Option<String> {
    fn dist(a: &str, b: &str) -> usize {
        let a: Vec<char> = a.chars().collect();
        let b: Vec<char> = b.chars().collect();
        let mut prev: Vec<usize> = (0..=b.len()).collect();
        for i in 1..=a.len() {
            let mut cur = vec![i; b.len() + 1];
            for j in 1..=b.len() {
                let cost = usize::from(a[i - 1] != b[j - 1]);
                cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
            }
            prev = cur;
        }
        prev[b.len()]
    }
    candidates
        .iter()
        .map(|c| (dist(word, c), c))
        .filter(|(d, _)| *d <= 2)
        .min_by_key(|(d, _)| *d)
        .map(|(_, c)| c.clone())
}

/// Normalise a route prefix: leading `/`, no trailing `/`.
fn norm_route(r: &str) -> String {
    let r = r.trim();
    let r = r.trim_end_matches('/');
    if r.is_empty() {
        "/".into()
    } else {
        r.to_string()
    }
}

/// Whole-segment prefix match: `path` equals `prefix` or continues with `/`.
pub fn route_matches(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    path == prefix || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
}

#[allow(clippy::too_many_lines)]
fn validate(
    raw: model::RawConfig,
    file: &Path,
    dir: &Path,
    loc: &Locator,
    sha256: String,
    format: Format,
    problems: &mut Vec<Problem>,
) -> Option<Config> {
    let mut push = |path: &str, message: String, fix: String| {
        problems.push(Problem {
            path: path.to_string(),
            line: loc.line(path),
            message,
            fix,
        });
    };

    if let Some(v) = raw.version {
        if v != 1 {
            push(
                "version",
                format!("unsupported config version {v}; this RelicDig reads version 1"),
                "set `version: 1`".into(),
            );
        }
    }

    // Sources.
    let mut sources: Vec<Source> = Vec::new();
    for (name, s) in &raw.sources {
        let path = format!("sources.{name}");
        match (&s.path, &s.git) {
            (Some(p), None) => {
                let abs = normalize(&dir.join(p));
                if !abs.is_dir() {
                    push(
                        &format!("{path}.path"),
                        format!("folder `{}` does not exist", abs.display()),
                        "point `path` at an existing folder, relative to the config file".into(),
                    );
                }
                sources.push(Source {
                    name: name.clone(),
                    spec: SourceSpec::Local { path: abs },
                });
            }
            (None, Some(g)) => {
                let parts = g.repo.split('/').filter(|p| !p.is_empty()).count();
                let want = if g.provider == ProviderKind::Azure {
                    3
                } else {
                    2
                };
                let ok = if g.provider == ProviderKind::Gitlab {
                    parts >= 2
                } else {
                    parts == want
                };
                if !ok {
                    let shape = if g.provider == ProviderKind::Azure {
                        "org/project/repo"
                    } else {
                        "owner/name"
                    };
                    push(
                        &format!("{path}.git.repo"),
                        format!("`{}` is not a {} repo name", g.repo, g.provider.as_str()),
                        format!("write it as `{shape}`"),
                    );
                }
                if g.host.is_some()
                    && matches!(g.provider, ProviderKind::Bitbucket | ProviderKind::Azure)
                {
                    push(
                        &format!("{path}.git.host"),
                        format!("self-hosted {} is not supported in v1", g.provider.as_str()),
                        "remove `host` (Bitbucket Data Center and Azure DevOps Server arrive in v1.x)".into(),
                    );
                }
                sources.push(Source {
                    name: name.clone(),
                    spec: SourceSpec::Git(GitSpec {
                        provider: g.provider,
                        host: g.host.clone(),
                        repo: g.repo.clone(),
                        git_ref: g.git_ref.clone(),
                        path: g.path.clone(),
                        submodules: g.submodules,
                    }),
                });
            }
            (Some(_), Some(_)) => push(
                &path,
                "a source has either `path` or `git`, not both".into(),
                "keep one of them".into(),
            ),
            (None, None) => push(
                &path,
                "a source needs `path` (a local folder) or `git` (a repository)".into(),
                "add `path: ../folder` or `git: { provider: github, repo: owner/name, ref: main }`"
                    .into(),
            ),
        }
    }
    let mut need_implicit = false;
    let mut resolve_source = |role_path: &str,
                              source: &Option<String>,
                              push: &mut dyn FnMut(&str, String, String)|
     -> String {
        match source {
            None => {
                need_implicit = true;
                IMPLICIT_SOURCE.to_string()
            }
            Some(name) => {
                if !raw.sources.contains_key(name) && name != IMPLICIT_SOURCE {
                    let known: Vec<String> = raw.sources.keys().cloned().collect();
                    let fix = match closest(name, &known) {
                        Some(c) => format!("did you mean `{c}`?"),
                        None if known.is_empty() => {
                            "add it under `sources:` or remove `source` to use the config folder"
                                .into()
                        }
                        None => format!("use one of: {}", known.join(", ")),
                    };
                    push(
                        &format!("{role_path}.source"),
                        format!("unknown source `{name}`"),
                        fix,
                    );
                } else if name == IMPLICIT_SOURCE && !raw.sources.contains_key(name) {
                    need_implicit = true;
                }
                name.clone()
            }
        }
    };

    // Frontend.
    let frontend = raw.frontend.as_ref().map(|f| {
        let source = resolve_source("frontend", &f.source, &mut push);
        let serve_dir = f
            .serve
            .as_ref()
            .and_then(|s| s.dir.clone())
            .unwrap_or_else(|| f.root.clone());
        let index = f
            .serve
            .as_ref()
            .and_then(|s| s.index.clone())
            .unwrap_or_else(|| "index.html".into());
        let proxy = f.proxy.as_ref().map(|p| Proxy {
            start: p.start.clone(),
            upstream: p.upstream.clone(),
            ready: p.ready.clone().unwrap_or_else(|| "/".into()),
            ready_timeout_s: p.ready_timeout_s.clamp(1, 1800),
        });
        Frontend {
            source,
            root: f.root.clone(),
            mode: f.mode,
            serve_dir,
            index,
            proxy,
            sourcemaps: f.sourcemaps,
            keep_devtools_maps: f.keep_devtools_maps,
            docker: f.docker.clone(),
        }
    });

    // Backends.
    let mut backends = Vec::new();
    let multi = raw.backend.len() > 1;
    for (i, b) in raw.backend.iter().enumerate() {
        let bp = format!("backend[{i}]");
        let source = resolve_source(&bp, &b.source, &mut push);
        let name = b.name.clone().unwrap_or_else(|| {
            if multi {
                format!("backend{i}")
            } else {
                "backend".into()
            }
        });
        match b.runtime {
            Runtime::Node => {
                if b.docker.is_some() {
                    if b.entry.is_some() || b.start.is_some() {
                        push(
                            &bp,
                            "a backend has either `docker` or `entry`/`start`, never both".into(),
                            "remove `entry`/`start`, or remove `docker`".into(),
                        );
                    }
                } else if b.entry.is_some() == b.start.is_some() {
                    push(
                        &bp,
                        "Node backends need exactly one of `entry` or `start`".into(),
                        "use `entry: path/to/server.js` (started as `node --inspect-brk`), or `start: <command>`".into(),
                    );
                }
            }
            Runtime::Python => {
                if b.entry.is_some() {
                    push(&format!("{bp}.entry"), "`entry` is for Node backends".into(), "start Python backends with `start: <command>`, e.g. `uvicorn app.main:app --port ${PORT} --workers 1`".into());
                }
                if b.docker.is_some() {
                    if b.start.is_some() {
                        push(
                            &bp,
                            "a backend has either `docker` or `start`, never both".into(),
                            "remove `start`, or remove `docker`".into(),
                        );
                    }
                } else if b.start.is_none() {
                    push(&bp, "Python backends need `start`".into(), "add `start: <command>`, e.g. `uvicorn app.main:app --port ${PORT} --workers 1`".into());
                }
            }
            Runtime::Dotnet => {
                if b.start.is_some() {
                    push(
                        &format!("{bp}.start"),
                        "a .NET backend is built and started by RelicDig, so it takes no `start`"
                            .into(),
                        "remove `start` and name the project: `entry: src/Shop.Api/Shop.Api.csproj`"
                            .into(),
                    );
                }
                if b.docker.is_some() {
                    if b.entry.is_some() {
                        push(
                            &bp,
                            "a backend has either `docker` or `entry`, never both".into(),
                            "remove `entry`, or remove `docker`".into(),
                        );
                    }
                } else {
                    match &b.entry {
                        None => push(
                            &bp,
                            ".NET backends need `entry`, the project to build and start".into(),
                            "add `entry: src/Shop.Api/Shop.Api.csproj`".into(),
                        ),
                        Some(e) if !e.to_ascii_lowercase().ends_with(".csproj") => push(
                            &format!("{bp}.entry"),
                            format!("`{e}` is not a C# project file"),
                            "name the app's `.csproj`, e.g. `entry: src/Shop.Api/Shop.Api.csproj`"
                                .into(),
                        ),
                        Some(_) => {}
                    }
                }
            }
            other => push(
                &format!("{bp}.runtime"),
                format!("the `{}` runtime is not supported in v1", other.as_str()),
                "use `node`, `python` or `dotnet`".into(),
            ),
        }
        let routes: Vec<String> = b
            .routes
            .clone()
            .unwrap_or_else(|| vec!["/api".into()])
            .iter()
            .map(|r| norm_route(r))
            .collect();
        for (j, r) in routes.iter().enumerate() {
            let rp = format!("{bp}.routes[{j}]");
            if !r.starts_with('/') {
                push(
                    &rp,
                    format!("route `{r}` must start with `/`"),
                    format!("write `/{r}`"),
                );
            } else if route_matches(PRIVATE_PREFIX, r) || route_matches(r, PRIVATE_PREFIX) {
                push(
                    &rp,
                    format!(
                        "route `{r}` collides with the gateway's private prefix `/__relicdig/`"
                    ),
                    "choose another prefix".into(),
                );
            }
        }
        backends.push(Backend {
            name,
            source,
            root: b.root.clone(),
            runtime: b.runtime,
            entry: b.entry.clone(),
            start: b.start.clone(),
            port: b.port,
            routes,
            env: b.env.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            docker: b.docker.clone(),
            ready_timeout_s: b.ready_timeout_s.clamp(1, 1800),
        });
    }
    // Route overlaps and duplicate names.
    let mut names = BTreeSet::new();
    for (i, b) in backends.iter().enumerate() {
        if !names.insert(b.name.clone()) {
            push(
                &format!("backend[{i}].name"),
                format!("backend name `{}` is used twice", b.name),
                "give each backend a unique `name`".into(),
            );
        }
    }
    let mut seen: Vec<(usize, usize, String)> = Vec::new();
    for (i, b) in backends.iter().enumerate() {
        for (j, r) in b.routes.iter().enumerate() {
            for (pi, pj, pr) in &seen {
                if route_matches(pr, r) || route_matches(r, pr) {
                    let other = &backends[*pi].name;
                    let msg = if *pi == i {
                        format!("route `{r}` overlaps `{pr}` in the same backend")
                    } else {
                        format!("route `{r}` overlaps route `{pr}` of backend `{other}`")
                    };
                    push(
                        &format!("backend[{i}].routes[{j}]"),
                        msg,
                        format!("make the prefixes distinct (see backend[{pi}].routes[{pj}])"),
                    );
                }
            }
            seen.push((i, j, r.clone()));
        }
    }

    // E2E.
    let e2e = match &raw.e2e {
        Some(e) => {
            let source = resolve_source("e2e", &e.source, &mut push);
            match e.runner {
                RunnerKind::Playwright => {}
                RunnerKind::Dotnet => {
                    if e.command.is_some() {
                        push(
                            "e2e.command",
                            "the `dotnet` runner runs `dotnet test` itself, one test at a time"
                                .into(),
                            "remove `command`; name the test project with `project: Shop.E2E.csproj` if the folder has several".into(),
                        );
                    }
                    if let Some(p) = &e.project {
                        if !p.to_ascii_lowercase().ends_with(".csproj") {
                            push(
                                "e2e.project",
                                format!("`{p}` is not a C# project file"),
                                "with `runner: dotnet`, `project` names the test project, e.g. `project: Shop.E2E.csproj`".into(),
                            );
                        }
                    }
                }
                RunnerKind::Cypress | RunnerKind::Webdriverio => push(
                    "e2e.runner",
                    "only the `playwright` and `dotnet` runners are supported in v1".into(),
                    "set `runner: playwright` (Cypress and WebdriverIO arrive later)".into(),
                ),
            }
            let default_command = match e.runner {
                RunnerKind::Dotnet => "dotnet test",
                _ => "npx playwright test",
            };
            Some(E2e {
                source,
                root: e.root.clone(),
                runner: e.runner,
                command: e.command.clone().unwrap_or_else(|| default_command.into()),
                install: e.install.clone(),
                project: e.project.clone(),
                base_url_env: e
                    .base_url_env
                    .clone()
                    .unwrap_or_else(|| "E2E_BASE_URL".into()),
                docker: e.docker.clone(),
            })
        }
        None => {
            push(
                "",
                "the config needs an `e2e` section".into(),
                "add `e2e: { root: tests }`".into(),
            );
            None
        }
    };
    if frontend.is_none() && backends.is_empty() {
        push(
            "",
            "the config needs a `frontend` or a `backend` section".into(),
            "add `frontend: { root: src }` and/or a `backend` entry".into(),
        );
    }

    if need_implicit && !raw.sources.contains_key(IMPLICIT_SOURCE) {
        sources.insert(
            0,
            Source {
                name: IMPLICIT_SOURCE.into(),
                spec: SourceSpec::Local {
                    path: dir.to_path_buf(),
                },
            },
        );
    }

    // Local roots exist.
    let local_dir = |name: &str| -> Option<PathBuf> {
        sources
            .iter()
            .find(|s| s.name == name)
            .and_then(|s| match &s.spec {
                SourceSpec::Local { path } => Some(path.clone()),
                SourceSpec::Git(_) => None,
            })
    };
    let check_dir = |path: &str,
                     source: &str,
                     rel: &str,
                     what: &str,
                     push: &mut dyn FnMut(&str, String, String)| {
        if let Some(base) = local_dir(source) {
            let p = normalize(&base.join(rel));
            if !p.is_dir() {
                push(
                    path,
                    format!("{what} `{}` does not exist", p.display()),
                    format!("point it at an existing folder relative to source `{source}`"),
                );
            }
        }
    };
    if let Some(f) = &frontend {
        check_dir(
            "frontend.root",
            &f.source,
            &f.root,
            "frontend root",
            &mut push,
        );
        match f.mode {
            FrontendMode::Serve if f.docker.is_none() => {
                if let Some(base) = local_dir(&f.source) {
                    let index = normalize(&base.join(&f.serve_dir).join(&f.index));
                    if !index.is_file() {
                        push(
                            "frontend.serve",
                            format!("serve mode needs an index file; `{}` does not exist", index.display()),
                            "set `frontend.serve.dir` / `.index`, or use `mode: proxy` for a dev server".into(),
                        );
                    }
                }
            }
            FrontendMode::Proxy => {
                let has_upstream = f.proxy.as_ref().and_then(|p| p.upstream.as_ref()).is_some();
                if !has_upstream && f.docker.is_none() {
                    push("frontend.proxy", "proxy mode needs `proxy.upstream`".into(), "add `proxy: { upstream: http://127.0.0.1:${PORT}, start: npm run dev -- --port ${PORT} }`".into());
                }
            }
            FrontendMode::Serve => {}
        }
    }
    for (i, b) in backends.iter().enumerate() {
        check_dir(
            &format!("backend[{i}].root"),
            &b.source,
            &b.root,
            "backend root",
            &mut push,
        );
        if let (Some(entry), Some(base)) = (&b.entry, local_dir(&b.source)) {
            let p = normalize(&base.join(entry));
            if !p.is_file() {
                push(
                    &format!("backend[{i}].entry"),
                    format!("entry file `{}` does not exist", p.display()),
                    "the entry path is relative to the backend's source folder".into(),
                );
            }
        }
    }
    if let Some(e) = &e2e {
        check_dir("e2e.root", &e.source, &e.root, "e2e root", &mut push);
    }

    // Run, report, thresholds.
    if raw.run.workers == 0 {
        push(
            "run.workers",
            "`workers` must be at least 1".into(),
            "set `workers: 1`".into(),
        );
    }
    if raw.run.settle_ms > raw.run.max_settle_ms {
        push(
            "run.settle_ms",
            format!(
                "`settle_ms` ({}) is larger than `max_settle_ms` ({})",
                raw.run.settle_ms, raw.run.max_settle_ms
            ),
            "lower `settle_ms` or raise `max_settle_ms`".into(),
        );
    }
    if raw.run.test_timeout_s == 0 {
        push(
            "run.test_timeout_s",
            "`test_timeout_s` must be at least 1".into(),
            "set `test_timeout_s: 120`".into(),
        );
    }
    for (key, v) in [
        ("frontend_blocks", raw.thresholds.frontend_blocks),
        ("backend_blocks", raw.thresholds.backend_blocks),
    ] {
        if let Some(v) = v {
            if !(0.0..=100.0).contains(&v) {
                push(
                    &format!("thresholds.{key}"),
                    format!("threshold {v} is not a percentage"),
                    "use a number from 0 to 100".into(),
                );
            }
        }
    }

    let ai = match &raw.ai {
        None => None,
        Some(a) => match resolve_ai(
            a.provider,
            a.model.as_deref(),
            a.api_key_env.as_deref(),
            a.base_url.as_deref(),
            a.send,
            a.max_suggestions,
            a.timeout.as_deref(),
        ) {
            Ok(s) => Some(s),
            Err(list) => {
                for (key, message, fix) in list {
                    push(&format!("ai.{key}"), message, fix);
                }
                None
            }
        },
    };

    let e2e = e2e?;
    let project = raw.project.clone().unwrap_or_else(|| {
        dir.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "project".into())
    });
    let mut formats = raw
        .report
        .formats
        .clone()
        .unwrap_or_else(|| ReportFormat::ALL.to_vec());
    formats.sort();
    formats.dedup();

    Some(Config {
        file: file.to_path_buf(),
        dir: dir.to_path_buf(),
        format,
        sha256,
        project,
        sources,
        frontend,
        backends,
        e2e,
        run: RunSettings {
            workers: raw.run.workers,
            mode: raw.run.mode,
            settle_ms: raw.run.settle_ms,
            max_settle_ms: raw.run.max_settle_ms,
            test_timeout_s: raw.run.test_timeout_s,
        },
        report: ReportSettings {
            out: raw.report.out.clone().unwrap_or_else(|| ".relicdig".into()),
            formats,
        },
        thresholds: Thresholds {
            frontend_blocks: raw.thresholds.frontend_blocks,
            backend_blocks: raw.thresholds.backend_blocks,
        },
        include: raw.include.clone(),
        exclude: raw.exclude.clone(),
        docker: raw.docker.as_ref().map(|d| DockerSettings {
            compose: d.compose.clone(),
            cli: d.cli,
            keep: d.keep,
            build: d.build,
        }),
        ai,
    })
}

/// Lexically clean `a/./b/../c` without touching the file system.
pub fn normalize(p: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Substitute the runtime placeholders `${PORT}` and `${RD_WORKER}`.
pub fn fill_runtime(s: &str, port: Option<u16>, worker: u32) -> String {
    let mut out = s.replace("${RD_WORKER}", &worker.to_string());
    if let Some(p) = port {
        out = out.replace("${PORT}", &p.to_string());
    }
    out
}

/// Map of `source name -> local folder` for the sources that are local.
pub fn local_source_dirs(cfg: &Config) -> BTreeMap<String, PathBuf> {
    cfg.sources
        .iter()
        .filter_map(|s| match &s.spec {
            SourceSpec::Local { path } => Some((s.name.clone(), path.clone())),
            SourceSpec::Git(_) => None,
        })
        .collect()
}

#[cfg(test)]
mod tests;

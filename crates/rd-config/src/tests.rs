// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 TestRelic AI and RelicDig contributors

use std::path::{Path, PathBuf};

use super::*;

fn project() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for d in ["frontend/src", "backend/src", "tests", "qa"] {
        std::fs::create_dir_all(dir.path().join(d)).unwrap();
    }
    std::fs::write(dir.path().join("frontend/src/index.html"), "<html></html>").unwrap();
    std::fs::write(dir.path().join("backend/src/server.js"), "").unwrap();
    dir
}

fn env(name: &str) -> Option<String> {
    match name {
        "API_DB_URL" => Some("postgres://db/shop".into()),
        _ => None,
    }
}

fn load_text(dir: &Path, name: &str, text: &str) -> Result<Config, ConfigError> {
    let file = dir.join(name);
    std::fs::write(&file, text).unwrap();
    let fmt = Format::from_path(&file).unwrap();
    load_str(text, fmt, &file, dir, "sha".into(), &env)
}

/// Strip the parts that legitimately differ between formats.
fn comparable(mut c: Config) -> Config {
    c.file = PathBuf::new();
    c.format = Format::Yaml;
    c
}

const SHORT_YAML: &str = "version: 1
project: acme-shop
frontend: { root: frontend/src }
backend:  { root: backend/src, runtime: node, entry: backend/src/server.js, routes: [/api] }
e2e:      { root: tests }
";

const SHORT_JSON: &str = r#"{
  "version": 1,
  "project": "acme-shop",
  "frontend": { "root": "frontend/src" },
  "backend": { "root": "backend/src", "runtime": "node", "entry": "backend/src/server.js", "routes": ["/api"] },
  "e2e": { "root": "tests" }
}
"#;

const SHORT_TXT: &str = "# relicdig.txt
version = 1
project = acme-shop
frontend.root = frontend/src
backend.root = backend/src
backend.runtime = node
backend.entry = backend/src/server.js
backend.routes = /api
e2e.root = tests
";

#[test]
fn three_formats_load_to_identical_models() {
    let dir = project();
    let y = load_text(dir.path(), "relicdig.yaml", SHORT_YAML).unwrap();
    let j = load_text(dir.path(), "relicdig.json", SHORT_JSON).unwrap();
    let t = load_text(dir.path(), "relicdig.txt", SHORT_TXT).unwrap();
    assert_eq!(comparable(y.clone()), comparable(j));
    assert_eq!(comparable(y.clone()), comparable(t));
    assert_eq!(y.project, "acme-shop");
    assert_eq!(y.sources.len(), 1);
    assert_eq!(y.sources[0].name, IMPLICIT_SOURCE);
    assert_eq!(y.backends[0].name, "backend");
    assert_eq!(y.backends[0].routes, ["/api"]);
    assert_eq!(y.e2e.command, "npx playwright test");
    assert_eq!(y.e2e.base_url_env, "E2E_BASE_URL");
    assert_eq!(y.run.settle_ms, 300);
    assert_eq!(y.report.formats.len(), 5);
    assert_eq!(y.frontend.as_ref().unwrap().serve_dir, "frontend/src");
}

const FULL_YAML: &str = r#"version: 1
project: acme-shop

sources:
  web:  { git: { provider: github, repo: acme/web, ref: main } }
  api:  { git: { provider: gitlab, host: gitlab.acme.io, repo: platform/api, ref: release/2.4 } }
  e2e:  { path: qa }

frontend:
  source: web
  root: src
  mode: proxy
  proxy:
    start: npm run dev -- --port ${PORT}
    upstream: http://127.0.0.1:${PORT}
    ready: /
  sourcemaps: true

backend:
  - name: api
    source: api
    root: src
    runtime: python
    start: uvicorn app.main:app --port ${PORT} --workers 1
    routes: [/api, /auth]
    env: { DATABASE_URL: "${API_DB_URL}_${RD_WORKER}" }

e2e:
  source: e2e
  root: .
  runner: playwright
  install: npm ci
  command: npx playwright test
  base_url_env: E2E_BASE_URL

run: { workers: 2, mode: spawn, settle_ms: 300, max_settle_ms: 5000, test_timeout_s: 120 }
report: { out: .relicdig, formats: [html, json, lcov] }
thresholds: { frontend_blocks: 60, backend_blocks: 70 }
"#;

const FULL_TXT: &str = "version = 1
project = acme-shop
sources.web.git.provider = github
sources.web.git.repo = acme/web
sources.web.git.ref = main
sources.api.git.provider = gitlab
sources.api.git.host = gitlab.acme.io
sources.api.git.repo = platform/api
sources.api.git.ref = release/2.4
sources.e2e.path = qa
frontend.source = web
frontend.root = src
frontend.mode = proxy
frontend.proxy.start = npm run dev -- --port ${PORT}
frontend.proxy.upstream = http://127.0.0.1:${PORT}
frontend.proxy.ready = /
frontend.sourcemaps = true
backend.0.name = api
backend.0.source = api
backend.0.root = src
backend.0.runtime = python
backend.0.start = uvicorn app.main:app --port ${PORT} --workers 1
backend.0.routes = /api, /auth
backend.0.env.DATABASE_URL = ${API_DB_URL}_${RD_WORKER}
e2e.source = e2e
e2e.root = .
e2e.runner = playwright
e2e.install = npm ci
e2e.command = npx playwright test
e2e.base_url_env = E2E_BASE_URL
run.workers = 2
run.mode = spawn
run.settle_ms = 300
run.max_settle_ms = 5000
run.test_timeout_s = 120
report.out = .relicdig
report.formats = html, json, lcov
thresholds.frontend_blocks = 60
thresholds.backend_blocks = 70
";

#[test]
fn full_form_yaml_and_txt_agree_and_expand_env() {
    let dir = project();
    let y = load_text(dir.path(), "relicdig.yaml", FULL_YAML).unwrap();
    let t = load_text(dir.path(), "relicdig.txt", FULL_TXT).unwrap();
    assert_eq!(comparable(y.clone()), comparable(t));
    let b = &y.backends[0];
    assert_eq!(
        b.env,
        [(
            "DATABASE_URL".to_string(),
            "postgres://db/shop_${RD_WORKER}".to_string()
        )]
    );
    assert_eq!(b.routes, ["/api", "/auth"]);
    assert_eq!(
        y.frontend
            .as_ref()
            .unwrap()
            .proxy
            .as_ref()
            .unwrap()
            .upstream
            .as_deref(),
        Some("http://127.0.0.1:${PORT}")
    );
    assert_eq!(y.run.workers, 2);
    assert_eq!(y.thresholds.backend_blocks, Some(70.0));
    assert!(matches!(y.source("web").unwrap().spec, SourceSpec::Git(_)));
    assert!(!y.all_local());
}

fn problems(dir: &Path, name: &str, text: &str) -> String {
    let err = load_text(dir, name, text).unwrap_err();
    err.to_string()
        .replace(&dir.display().to_string(), "<dir>")
        .replace('\\', "/")
}

#[test]
fn validation_lists_every_error_with_line_and_fix() {
    let dir = project();
    let text = "version: 2
project: x
frontend: { root: nope }
backend:
  - name: api
    root: backend/src
    runtime: node
    entry: backend/src/server.js
    start: node server.js
    routes: [/api, /__relicdig/x]
  - name: api
    root: backend/src
    runtime: python
    routes: [/api/v2]
    env: { TOKEN: ghp_abcdefghijklmnopqrstuvwxyz0123456789, DB: \"${MISSING_DB}\" }
e2e: { root: tests }
run: { settle_ms: 9000 }
";
    insta::assert_snapshot!(problems(dir.path(), "relicdig.yaml", text));
}

#[test]
fn unknown_field_suggests_the_closest_name() {
    let dir = project();
    let text = "version: 1\nfrontend: { rot: frontend/src }\ne2e: { root: tests }\n";
    insta::assert_snapshot!(problems(dir.path(), "relicdig.yaml", text));
}

#[test]
fn unknown_source_and_missing_sections() {
    let dir = project();
    let text =
        "{\n  \"version\": 1,\n  \"frontend\": { \"source\": \"wbe\", \"root\": \"src\" }\n}\n";
    insta::assert_snapshot!(problems(dir.path(), "relicdig.json", text));
}

#[test]
fn txt_syntax_error_names_the_line() {
    let dir = project();
    insta::assert_snapshot!(problems(
        dir.path(),
        "relicdig.txt",
        "version = 1\nfrontend root\n"
    ));
}

#[test]
fn route_matching_uses_whole_segments() {
    // Lesson 1 from the prototype: `/api` must not match `/api.js`.
    assert!(route_matches("/api", "/api"));
    assert!(route_matches("/api", "/api/checkout"));
    assert!(!route_matches("/api", "/api.js"));
    assert!(!route_matches("/api", "/apiary"));
}

#[test]
fn starter_configs_load() {
    let dir = project();
    let spec = starter::StarterSpec {
        project: "acme-shop".into(),
        frontend_root: Some("frontend/src".into()),
        backend_root: Some("backend/src".into()),
        runtime: Runtime::Node,
        entry: Some("backend/src/server.js".into()),
        start: None,
        routes: vec!["/api".into()],
        e2e_root: "tests".into(),
        runner: RunnerKind::Playwright,
    };
    let y = load_text(
        dir.path(),
        "relicdig.yaml",
        &starter::render(&spec, Format::Yaml),
    )
    .unwrap();
    let j = load_text(
        dir.path(),
        "relicdig.json",
        &starter::render(&spec, Format::Json),
    )
    .unwrap();
    let t = load_text(
        dir.path(),
        "relicdig.txt",
        &starter::render(&spec, Format::Txt),
    )
    .unwrap();
    assert_eq!(comparable(y.clone()), comparable(j));
    assert_eq!(comparable(y), comparable(t));

    // A .NET backend with C# tests.
    std::fs::write(dir.path().join("backend/Shop.Api.csproj"), "<Project/>").unwrap();
    let spec = starter::StarterSpec {
        backend_root: Some("backend".into()),
        runtime: Runtime::Dotnet,
        entry: Some("backend/Shop.Api.csproj".into()),
        runner: RunnerKind::Dotnet,
        ..spec
    };
    let mut loaded = Vec::new();
    for (name, fmt) in [
        ("relicdig.yaml", Format::Yaml),
        ("relicdig.json", Format::Json),
        ("relicdig.txt", Format::Txt),
    ] {
        let c = load_text(dir.path(), name, &starter::render(&spec, fmt)).unwrap();
        assert_eq!(c.e2e.runner, RunnerKind::Dotnet);
        assert_eq!(c.backends[0].runtime, Runtime::Dotnet);
        assert_eq!(
            c.backends[0].env,
            vec![(
                "ASPNETCORE_ENVIRONMENT".to_string(),
                "Development".to_string()
            )]
        );
        loaded.push(comparable(c));
    }
    assert_eq!(loaded[0], loaded[1]);
    assert_eq!(loaded[0], loaded[2]);
}

#[test]
fn ostra_is_still_accepted_as_the_testrelic_provider() {
    let dir = project();
    let yaml = format!("{SHORT_YAML}ai:\n  provider: ostra\n");
    let txt = format!("{SHORT_TXT}ai.provider = ostra\n");
    for (name, text) in [("relicdig.yaml", yaml), ("relicdig.txt", txt)] {
        let ai = load_text(dir.path(), name, &text).unwrap().ai.unwrap();
        assert_eq!(ai.provider, AiProvider::Testrelic, "{name}");
        assert_eq!(ai.model, "ostra-pro", "{name}");
    }
    assert_eq!(AiProvider::parse("ostra"), Some(AiProvider::Testrelic));
    assert_eq!(AiProvider::parse("testrelic"), Some(AiProvider::Testrelic));
}

#[test]
fn ai_block_loads_the_same_in_every_format_with_defaults() {
    let dir = project();
    let yaml = format!("{SHORT_YAML}ai:\n  provider: testrelic\n  send: outline\n  timeout: 2m\n");
    let json = SHORT_JSON.trim_end().trim_end_matches('}').to_string()
        + ",\n  \"ai\": { \"provider\": \"testrelic\", \"send\": \"outline\", \"timeout\": \"2m\" }\n}\n";
    let txt = format!("{SHORT_TXT}ai.provider = testrelic\nai.send = outline\nai.timeout = 2m\n");
    let y = load_text(dir.path(), "relicdig.yaml", &yaml).unwrap();
    let j = load_text(dir.path(), "relicdig.json", &json).unwrap();
    let t = load_text(dir.path(), "relicdig.txt", &txt).unwrap();
    assert_eq!(comparable(y.clone()), comparable(j));
    assert_eq!(comparable(y.clone()), comparable(t));
    let ai = y.ai.unwrap();
    assert_eq!(ai.provider, AiProvider::Testrelic);
    assert_eq!(ai.model, "ostra-pro");
    assert_eq!(ai.base_url, "https://ostra.testrelic.ai/api/v1");
    assert_eq!(ai.api_key_env.as_deref(), Some("OSTRA_API_KEY"));
    assert_eq!(ai.send, AiSend::Outline);
    assert_eq!(ai.max_suggestions, 10);
    assert_eq!(ai.timeout_s, 120);

    let claude = load_text(
        dir.path(),
        "relicdig.yaml",
        &format!("{SHORT_YAML}ai: {{ provider: anthropic }}\n"),
    )
    .unwrap()
    .ai
    .unwrap();
    assert_eq!(claude.model, "claude-opus-5-5");
    assert_eq!(claude.base_url, "https://api.anthropic.com");
    assert_eq!(claude.api_key_env.as_deref(), Some("ANTHROPIC_API_KEY"));

    let local = load_text(
        dir.path(),
        "relicdig.yaml",
        &format!(
            "{SHORT_YAML}ai: {{ provider: openai-compatible, base_url: 'http://gw.internal:4000/v1/', model: team-default, api_key_env: LLM_GATEWAY_KEY }}\n"
        ),
    )
    .unwrap()
    .ai
    .unwrap();
    assert_eq!(local.base_url, "http://gw.internal:4000/v1");
    assert_eq!(local.api_key_env.as_deref(), Some("LLM_GATEWAY_KEY"));
    let ollama = load_text(
        dir.path(),
        "relicdig.yaml",
        &format!("{SHORT_YAML}ai: {{ provider: ollama, model: llama }}\n"),
    )
    .unwrap()
    .ai
    .unwrap();
    assert_eq!(ollama.api_key_env, None);
    assert_eq!(ollama.base_url, "http://localhost:11434/v1");
}

#[test]
fn ai_block_errors_name_the_line_and_never_echo_a_key() {
    let dir = project();
    let text = format!(
        "{SHORT_YAML}ai:\n  provider: openai\n  api_key_env: sk-proj-abcdefghijklmnop0123456789\n  max_suggestions: 0\n  timeout: soon\n"
    );
    let msg = problems(dir.path(), "relicdig.yaml", &text);
    assert!(!msg.contains("abcdefghijklmnop"), "the key leaked: {msg}");
    insta::assert_snapshot!(msg);
    let msg = problems(
        dir.path(),
        "relicdig.yaml",
        &format!("{SHORT_YAML}ai: {{ provider: openai-compatible, model: m }}\n"),
    );
    assert!(msg.contains("`base_url` is required"), "{msg}");
    let msg = problems(
        dir.path(),
        "relicdig.yaml",
        &format!("{SHORT_YAML}ai: {{ provider: gemini }}\n"),
    );
    assert!(msg.contains("openai-compatible"), "{msg}");
}

#[test]
fn durations_parse() {
    assert_eq!(parse_duration_s("120"), Some(120));
    assert_eq!(parse_duration_s("120s"), Some(120));
    assert_eq!(parse_duration_s("2m"), Some(120));
    assert_eq!(parse_duration_s("1m30s"), Some(90));
    assert_eq!(parse_duration_s("soon"), None);
    assert_eq!(parse_duration_s("5x"), None);
    assert_eq!(parse_duration_s("m"), None);
}

#[test]
fn dotnet_backend_and_runner_load() {
    let dir = project();
    std::fs::write(dir.path().join("backend/Shop.Api.csproj"), "<Project/>").unwrap();
    let text = "version: 1
backend: { name: api, root: backend, runtime: dotnet, entry: backend/Shop.Api.csproj, routes: [/api] }
e2e: { root: tests, runner: dotnet, project: Shop.E2E.csproj }
";
    let c = load_text(dir.path(), "relicdig.yaml", text).unwrap();
    assert_eq!(c.backends[0].runtime, Runtime::Dotnet);
    assert_eq!(
        c.backends[0].entry.as_deref(),
        Some("backend/Shop.Api.csproj")
    );
    assert_eq!(c.e2e.runner, RunnerKind::Dotnet);
    assert_eq!(c.e2e.command, "dotnet test");
    assert_eq!(c.e2e.project.as_deref(), Some("Shop.E2E.csproj"));
}

#[test]
fn dotnet_errors_name_the_fix() {
    let dir = project();
    let text = "version: 1
backend:
  - name: a
    root: backend
    runtime: dotnet
    start: dotnet run
    routes: [/a]
  - name: b
    root: backend
    runtime: dotnet
    entry: backend/Program.cs
    routes: [/b]
e2e: { root: tests, runner: dotnet, command: dotnet test --no-build, project: tests.sln }
";
    insta::assert_snapshot!(problems(dir.path(), "relicdig.yaml", text));
}

#[test]
fn proxy_readiness_timeout_is_bounded() {
    let dir = project();
    for (requested, expected) in [(0, 1), (25, 25), (1801, 1800)] {
        let yaml = FULL_YAML.replace(
            "ready: /",
            &format!("ready: /\n    ready_timeout_s: {requested}"),
        );
        let cfg = load_text(dir.path(), "relicdig.yaml", &yaml).unwrap();
        assert_eq!(
            cfg.frontend.unwrap().proxy.unwrap().ready_timeout_s,
            expected
        );
    }
}

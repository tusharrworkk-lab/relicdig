// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 TestRelic AI and RelicDig contributors

//! End-to-end runs of the example apps, compared to hand-verified golden files.
//!
//! These need Node, the examples' `npm install` and Playwright browsers, so they
//! only run with `RELICDIG_E2E=1`. `RELICDIG_BLESS=1` rewrites the
//! golden files (review the diff by hand before committing it).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use serde_json::{Value, json};

fn enabled() -> bool {
    std::env::var_os("RELICDIG_E2E").is_some()
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn run(example: &str, extra: &[&str], env: &[(&str, &str)], run_dir: &Path) -> (i32, Value) {
    let mut cmd = Command::cargo_bin("relicdig").unwrap();
    cmd.current_dir(root().join("examples").join(example))
        .env("NO_COLOR", "1")
        .args(["run", "--json", "--run-dir"])
        .arg(run_dir)
        .args(extra);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let output = cmd.output().unwrap();
    let code = output.status.code().unwrap_or(-1);
    let latest = std::fs::read_to_string(run_dir.join("latest"))
        .ok()
        .map(|s| run_dir.join(s.trim()))
        .or_else(|| {
            std::fs::read_link(run_dir.join("latest"))
                .ok()
                .map(|p| run_dir.join(p))
        })
        .unwrap_or_else(|| {
            panic!(
                "no run written; stderr:\n{}",
                String::from_utf8_lossy(&output.stderr)
            )
        });
    let results: Value =
        serde_json::from_slice(&std::fs::read(latest.join("results.json")).unwrap()).unwrap();
    (code, results)
}

/// The parts of results.json that must not change between runs and machines:
/// per test, status, request lines, and per file the block names and lines.
fn normalise(results: &Value) -> Value {
    let mut paths = BTreeMap::new();
    let mut names = BTreeMap::new();
    let mut tiers = BTreeMap::new();
    for f in results["files"].as_array().unwrap() {
        let id = f["id"].as_str().unwrap().to_string();
        paths.insert(id.clone(), f["path"].as_str().unwrap().to_string());
        tiers.insert(id, f["tier"].as_str().unwrap().to_string());
        for b in f["blocks"].as_array().unwrap() {
            names.insert(
                b["id"].as_str().unwrap().to_string(),
                b["name"].as_str().unwrap().to_string(),
            );
        }
    }
    let mut tests: Vec<Value> = results["tests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            let mut fe = 0;
            let mut be = 0;
            let mut files = BTreeMap::new();
            for (fid, c) in t["coverage"].as_object().unwrap() {
                let blocks: Vec<&str> = c["blocks"].as_array().unwrap().iter().map(|b| names[b.as_str().unwrap()].as_str()).collect();
                if tiers[fid] == "frontend" {
                    fe += blocks.len();
                } else {
                    be += blocks.len();
                }
                files.insert(paths[fid].clone(), json!({ "blocks": blocks, "lines_hit": c["lines_hit"], "lines_miss": c["lines_miss"] }));
            }
            let requests: Vec<String> = t["requests"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| format!("{} {} {}", r["method"].as_str().unwrap(), r["path"].as_str().unwrap(), r["status"]))
                .collect();
            json!({
                "title": t["title"], "id": t["id"], "status": t["status"],
                "frontend_blocks": fe, "backend_blocks": be, "requests": requests, "files": files,
            })
        })
        .collect();
    tests.sort_by(|a, b| a["title"].as_str().cmp(&b["title"].as_str()));
    let files: Vec<Value> = results["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| json!({ "id": f["id"], "tier": f["tier"], "path": f["path"], "blocks": f["blocks"].as_array().unwrap().len(), "code_lines": f["code_lines"] }))
        .collect();
    json!({ "files": files, "tests": tests })
}

fn check_golden(name: &str, actual: &Value) {
    let path = root().join("tests/golden").join(format!("{name}.json"));
    let text = serde_json::to_string_pretty(actual).unwrap() + "\n";
    if std::env::var_os("RELICDIG_BLESS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &text).unwrap();
    }
    let want = std::fs::read_to_string(&path)
        .unwrap_or_default()
        .replace("\r\n", "\n");
    assert!(
        want == text,
        "{name} differs from tests/golden/{name}.json; actual:\n{text}"
    );
}

#[test]
fn shop_node_matches_golden() {
    if !enabled() {
        eprintln!("skipped: set RELICDIG_E2E=1");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (code, results) = run("shop-node", &[], &[], tmp.path());
    assert_eq!(code, 1, "one test fails on purpose, so the exit code is 1");
    let n = normalise(&results);
    // The hand-verified per-test table from the build spec.
    let table: Vec<(String, u64, u64, usize)> = n["tests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            (
                t["title"].as_str().unwrap().to_string(),
                t["frontend_blocks"].as_u64().unwrap(),
                t["backend_blocks"].as_u64().unwrap(),
                t["requests"].as_array().unwrap().len(),
            )
        })
        .collect();
    let expect = [
        ("checkout › declined card shows error", 3, 6, 1),
        ("checkout › empty card number blocked", 3, 0, 0),
        ("checkout › guest pays with card", 3, 7, 1),
        ("coupon › apply valid coupon", 4, 4, 1),
        ("coupon › reject expired coupon", 4, 5, 1),
    ];
    let expect: Vec<(String, u64, u64, usize)> = expect
        .iter()
        .map(|(t, f, b, r)| (t.to_string(), *f, *b, *r))
        .collect();
    assert_eq!(table, expect);
    // The receipt runs 50 ms after the response and must belong to "guest pays".
    let guest = n["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["title"] == "checkout › guest pays with card")
        .unwrap();
    let blocks = &guest["files"]["backend/src/checkout.js"]["blocks"];
    assert!(
        blocks.as_array().unwrap().contains(&json!("sendReceipt()")),
        "{blocks}"
    );
    check_golden("shop-node", &n);
}

#[test]
fn shop_node_survives_a_backend_crash() {
    if !enabled() {
        eprintln!("skipped: set RELICDIG_E2E=1");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let marker = tmp.path().join("crash.marker");
    let marker = marker.to_string_lossy().into_owned();
    let (code, results) = run(
        "shop-node",
        &["-c", "relicdig.crash.yaml", "--filter", "coupon"],
        &[("SHOP_CRASH_MARKER", &marker)],
        &tmp.path().join("out"),
    );
    assert_eq!(code, 5, "a collector failure exits 5");
    let tests = results["tests"].as_array().unwrap();
    assert_eq!(tests.len(), 2);
    assert_eq!(tests[0]["status"], "infra_error");
    assert!(
        tests[0]["error"]
            .as_str()
            .unwrap()
            .contains("exited during the test")
    );
    assert_eq!(
        tests[0]["requests"][0]["status"], 0,
        "the request that crashed the backend is kept"
    );
    assert_eq!(
        tests[1]["status"], "passed",
        "the stack restarted and the next test ran"
    );
    assert_eq!(tests[1]["requests"][0]["status"], 400);
}

#[test]
fn shop_node_suggests_the_missing_tests() {
    if !enabled() {
        eprintln!("skipped: set RELICDIG_E2E=1");
        return;
    }
    use rd_suggest::mock::{MockServer, Reply};
    let answer = std::fs::read_to_string(root().join("tests/golden/suggest-answer.json")).unwrap();
    let server = MockServer::start(vec![Reply::openai_stream(&answer)]);
    let tmp = tempfile::tempdir().unwrap();
    let url = format!("{}/v1", server.url);
    let (code, results) = run(
        "shop-node",
        &["-c", "relicdig.suggest.yaml", "--suggest"],
        &[("RD_MOCK_AI_URL", &url)],
        tmp.path(),
    );
    assert_eq!(code, 1, "suggestions never change the exit code");
    let run_dir = tmp
        .path()
        .join("runs")
        .join(results["run"]["id"].as_str().unwrap());
    let tel = &results["run"]["telemetry"];
    assert_eq!(tel["backend_crashes"], 0);
    assert_eq!(results["run"]["runner"]["name"], "playwright");
    assert!(results["run"]["runner"]["version"].is_string());

    let file: Value =
        serde_json::from_slice(&std::fs::read(run_dir.join("suggestions.json")).unwrap()).unwrap();
    assert_eq!(file["status"], "ok");
    let titles: Vec<&str> = file["suggestions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["title"].as_str().unwrap())
        .collect();
    assert_eq!(titles.len(), 7);
    assert_eq!(
        titles[0],
        "Refund an order once, then reject a second refund"
    );
    let gaps: Vec<&str> = file["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["id"].as_str().unwrap())
        .collect();
    assert_eq!(gaps.len(), 9, "every gap of the run is numbered");
    assert_eq!(file["dropped"][0]["gaps"][0], "g12");

    let prompt = std::fs::read_to_string(run_dir.join("suggestions/prompt.md")).unwrap();
    assert!(
        prompt.contains("test('guest pays with card'"),
        "the test files went to the model"
    );
    assert!(
        prompt.contains("Tests: Playwright "),
        "with the runner version"
    );
    let reqs = server.requests();
    assert_eq!(reqs.len(), 1);
    assert!(
        reqs[0]
            .body
            .contains("## g9 · frontend/src/app.js · branch `catch`")
    );
    let data = std::fs::read_to_string(run_dir.join("report/data.js")).unwrap();
    assert!(data.contains(r#""suggest":{"state":"ok""#));
}

/// The C# example also needs the .NET SDK and Playwright for .NET's browsers,
/// so it runs only with `RELICDIG_E2E_DOTNET=1`.
fn dotnet_enabled() -> bool {
    std::env::var_os("RELICDIG_E2E_DOTNET").is_some()
}

#[test]
fn shop_dotnet_matches_golden() {
    if !dotnet_enabled() {
        eprintln!("skipped: set RELICDIG_E2E_DOTNET=1");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (code, results) = run("shop-dotnet", &[], &[], tmp.path());
    assert_eq!(code, 1, "one test fails on purpose, so the exit code is 1");
    assert_eq!(results["run"]["runner"]["name"], "dotnet test");
    let n = normalise(&results);
    let table: Vec<(String, u64, u64, usize)> = n["tests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            (
                t["title"].as_str().unwrap().to_string(),
                t["frontend_blocks"].as_u64().unwrap(),
                t["backend_blocks"].as_u64().unwrap(),
                t["requests"].as_array().unwrap().len(),
            )
        })
        .collect();
    // The same frontend and API as shop-node; the C# backend has its own blocks
    // (one lambda per endpoint, no request router).
    let expect = [
        ("CheckoutTests › declined card shows error", 3, 4, 1),
        ("CheckoutTests › empty card number blocked", 3, 0, 0),
        ("CheckoutTests › guest pays with card", 3, 5, 1),
        ("CouponTests › apply valid coupon", 4, 2, 1),
        ("CouponTests › reject expired coupon", 4, 3, 1),
    ];
    let expect: Vec<(String, u64, u64, usize)> = expect
        .iter()
        .map(|(t, f, b, r)| (t.to_string(), *f, *b, *r))
        .collect();
    assert_eq!(table, expect);
    // The receipt runs 50 ms after the response and must belong to "guest pays".
    let guest = n["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["title"] == "CheckoutTests › guest pays with card")
        .unwrap();
    let blocks = &guest["files"]["backend/Orders.cs"]["blocks"];
    assert!(
        blocks
            .as_array()
            .unwrap()
            .contains(&json!("Orders.SendReceipt(Order)")),
        "{blocks}"
    );
    check_golden("shop-dotnet", &n);
}

#[test]
fn shop_dotnet_survives_a_backend_crash() {
    if !dotnet_enabled() {
        eprintln!("skipped: set RELICDIG_E2E_DOTNET=1");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let marker = tmp.path().join("crash.marker");
    let marker = marker.to_string_lossy().into_owned();
    let (code, results) = run(
        "shop-dotnet",
        &["-c", "relicdig.crash.yaml", "--filter", "CouponTests"],
        &[("SHOP_CRASH_MARKER", &marker)],
        &tmp.path().join("out"),
    );
    assert_eq!(code, 5, "a collector failure exits 5");
    let tests = results["tests"].as_array().unwrap();
    assert_eq!(tests.len(), 2);
    assert_eq!(tests[0]["status"], "infra_error");
    assert!(
        tests[0]["error"]
            .as_str()
            .unwrap()
            .contains("exited during the test"),
        "{}",
        tests[0]["error"]
    );
    // Killed mid-request: the gateway answers 502, or the window closes first (0).
    let status = &tests[0]["requests"][0]["status"];
    assert!(
        *status == 502 || *status == 0,
        "the request that crashed the backend is kept: {status}"
    );
    assert_eq!(
        tests[1]["status"], "passed",
        "the stack restarted and the next test ran"
    );
    assert_eq!(tests[1]["requests"][0]["status"], 400);
}

#[test]
fn shop_vite_matches_golden() {
    if !enabled() {
        eprintln!("skipped: set RELICDIG_E2E=1");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (code, results) = run("shop-vite", &[], &[], tmp.path());
    assert_eq!(code, 1, "one test fails on purpose, so the exit code is 1");
    assert_eq!(
        results["warnings"],
        json!([]),
        "every module maps through Vite's source maps"
    );
    assert_eq!(results["run"]["frontend_mode"], "proxy");
    let n = normalise(&results);
    let table: Vec<(String, u64, u64, usize)> = n["tests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            (
                t["title"].as_str().unwrap().to_string(),
                t["frontend_blocks"].as_u64().unwrap(),
                t["backend_blocks"].as_u64().unwrap(),
                t["requests"].as_array().unwrap().len(),
            )
        })
        .collect();
    // Hand-verified (docs/decisions/0011): the React app's blocks on the
    // .tsx files, and the tsx-run TypeScript backend matching shop-node.
    let expect = [
        ("checkout › declined card shows error", 8, 6, 1),
        ("checkout › empty card number blocked", 5, 0, 0),
        ("checkout › guest pays with card", 8, 7, 1),
        ("coupon › apply valid coupon", 8, 4, 1),
        ("coupon › reject expired coupon", 9, 5, 1),
    ];
    let expect: Vec<(String, u64, u64, usize)> = expect
        .iter()
        .map(|(t, f, b, r)| (t.to_string(), *f, *b, *r))
        .collect();
    assert_eq!(table, expect);
    let guest = n["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["title"] == "checkout › guest pays with card")
        .unwrap();
    let blocks = &guest["files"]["backend/src/checkout.ts"]["blocks"];
    assert!(
        blocks.as_array().unwrap().contains(&json!("sendReceipt()")),
        "{blocks}"
    );
    check_golden("shop-vite", &n);
}

#[test]
fn shop_vite_hot_reloads_through_the_gateway() {
    if !enabled() {
        eprintln!("skipped: set RELICDIG_E2E=1");
        return;
    }
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;
    let tmp = tempfile::tempdir().unwrap();
    let example = root().join("examples/shop-vite");
    let mut serve = std::process::Command::new(assert_cmd::cargo::cargo_bin("relicdig"))
        .current_dir(&example)
        .env("NO_COLOR", "1")
        .args(["serve", "--json", "--run-dir"])
        .arg(tmp.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(serve.stdout.take().unwrap()).lines();
    let mut url = None;
    for line in lines.by_ref() {
        let line = line.unwrap();
        let event: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
        if event["event"] == "stack_ready" {
            url = event["gateway"].as_str().map(str::to_string);
            break;
        }
    }
    let url = url.expect("serve never reported stack_ready");
    let module = example.join("tests/node_modules/@playwright/test");
    let status = std::process::Command::new("node")
        .arg(root().join("tests/proxy/hmr.cjs"))
        .arg(&url)
        .arg(example.join("frontend/src/Heading.tsx"))
        .env("PLAYWRIGHT_MODULE", &module)
        .status()
        .unwrap();
    // Enter ends the session and writes the report.
    serve.stdin.as_mut().unwrap().write_all(b"\n").unwrap();
    let code = serve.wait().unwrap();
    for _ in lines {}
    assert!(status.success(), "the HMR check failed");
    assert!(code.success(), "serve exited with {code}");
    let latest = std::fs::read_to_string(tmp.path().join("latest"))
        .ok()
        .map(|s| tmp.path().join(s.trim()))
        .or_else(|| {
            std::fs::read_link(tmp.path().join("latest"))
                .ok()
                .map(|p| tmp.path().join(p))
        })
        .unwrap();
    let results: Value =
        serde_json::from_slice(&std::fs::read(latest.join("results.json")).unwrap()).unwrap();
    assert_eq!(results["run"]["mode"], "manual");
    let n = normalise(&results);
    let session = &n["tests"][0];
    assert_eq!(session["title"], "manual session");
    let app = &session["files"]["frontend/src/App.tsx"]["blocks"];
    assert!(
        app.as_array().unwrap().contains(&json!("onApply()")),
        "the session recorded the coupon form: {app}"
    );
    assert_eq!(session["backend_blocks"], 4, "{session}");
}

#[test]
fn shop_node_restarts_a_managed_frontend_after_a_crash() {
    if !enabled() {
        eprintln!("skipped: set RELICDIG_E2E=1");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let marker = tmp.path().join("frontend.marker");
    let (code, results) = run(
        "shop-node",
        &["-c", "relicdig.dev-crash.yaml", "--filter", "coupon"],
        &[("SHOP_CRASH_MARKER", &marker.to_string_lossy())],
        &tmp.path().join("out"),
    );
    assert_eq!(code, 5);
    let tests = results["tests"].as_array().unwrap();
    assert_eq!(tests.len(), 2);
    assert_eq!(tests[0]["status"], "infra_error");
    assert!(
        tests[0]["error"]
            .as_str()
            .unwrap()
            .contains("frontend dev server exited")
    );
    assert_eq!(tests[1]["status"], "passed", "{results}");
    assert_eq!(tests[1]["requests"].as_array().unwrap().len(), 1);
}

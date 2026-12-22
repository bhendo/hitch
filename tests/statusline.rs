//! Tests of the example status line, `examples/statusline.sh`.
//!
//! Each test pipes the JSON Claude Code sends a status line into the script,
//! with a cleared environment. `HOME` names a directory that doesn't exist,
//! so `jq` and `git` read nothing from the real one. `PATH` is the test's
//! own, which must hold `bash`, `jq` and `git`.

use std::io::Write;
use std::process::{Command, Stdio};

const SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/examples/statusline.sh");

/// A session in a directory that doesn't exist, so there is no branch, and
/// with no transcript, prompt cache or rate limits, so the line doesn't
/// depend on the clock.
fn session(model_id: &str) -> String {
    format!(
        r#"{{
  "workspace": {{ "current_dir": "/nonexistent/work/repo" }},
  "model": {{ "id": "{model_id}", "display_name": "Opus" }},
  "effort": {{ "level": "high" }},
  "context_window": {{
    "used_percentage": 13,
    "total_input_tokens": 78000,
    "total_output_tokens": 400
  }},
  "cost": {{ "total_cost_usd": 1.234 }}
}}"#
    )
}

/// The script's output for `input`, run with `env` and no color, in a
/// terminal wide enough for every segment.
fn status_line(input: &str, env: &[(&str, &str)]) -> String {
    // Without jq the script still prints a line, just a shorter one.
    let jq = Command::new("jq").arg("--version").output();
    assert!(
        jq.is_ok_and(|output| output.status.success()),
        "the status line tests need jq on PATH"
    );
    let mut child = Command::new("bash")
        .arg(SCRIPT)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", "/nonexistent/home")
        .env("NO_COLOR", "1")
        .env("COLUMNS", "200")
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn a_bedrock_context_is_labelled_with_its_name_and_shows_the_cost() {
    // A model ID that doesn't look like Bedrock's, so only the variable hitch
    // sets says this is Bedrock.
    let line = status_line(
        &session("claude-opus-5-5"),
        &[
            ("HITCH_CONTEXT", "apollo"),
            ("CLAUDE_CODE_USE_BEDROCK", "1"),
        ],
    );
    assert_eq!(
        line,
        "apollo+bedrock │ work/repo │ ✦ Opus high │ ▓░░░░░░ 13% (78.4k) │ $1.23"
    );
}

#[test]
fn bedrock_is_recognised_from_the_model_id_alone() {
    let line = status_line(
        &session("global.anthropic.claude-opus-5-5"),
        &[("HITCH_CONTEXT", "apollo")],
    );
    assert_eq!(
        line,
        "apollo+bedrock │ work/repo │ ✦ Opus high │ ▓░░░░░░ 13% (78.4k) │ $1.23"
    );
}

#[test]
fn a_dev_context_is_labelled_with_its_name_alone() {
    let line = status_line(&session("claude-opus-5-5"), &[("HITCH_CONTEXT", "dev")]);
    assert_eq!(line, "dev │ work/repo │ ✦ Opus high │ ▓░░░░░░ 13% (78.4k)");
}

#[test]
fn outside_hitch_there_is_no_label() {
    let line = status_line(&session("claude-opus-5-5"), &[]);
    assert_eq!(line, "work/repo │ ✦ Opus high │ ▓░░░░░░ 13% (78.4k)");
}

//! Tests of the example status line, `examples/statusline.sh`.
//!
//! Each test pipes the JSON Claude Code sends a status line into the script,
//! with a cleared environment. `HOME` names a directory that doesn't exist,
//! so `jq` and `git` read nothing from the real one. `PATH` is the test's
//! own, which must hold `bash`, `jq` and `git`.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/examples/statusline.sh");

/// A session transcript in a fresh file, removed on drop.
struct Transcript(PathBuf);

impl Transcript {
    /// A transcript holding `lines`, one JSON entry each.
    fn new(lines: &[String]) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "hitch-statusline-test-{}-{}.jsonl",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::write(&path, lines.join("\n") + "\n").unwrap();
        Self(path)
    }
}

impl Drop for Transcript {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// The entry Claude Code adds to the transcript when it next sends a request
/// after the advisor was turned on (`available`) or off, less the fields the
/// script doesn't read.
fn advisor_change(available: bool, model: &str) -> String {
    serde_json::json!({
        "type": "attachment",
        "attachment": { "type": "advisor_tool", "available": available, "model": model }
    })
    .to_string()
}

/// An entry that has nothing to do with the advisor.
fn permission_mode() -> String {
    r#"{"type":"permission-mode","permissionMode":"default","sessionId":"s"}"#.to_string()
}
/// The status line of a session whose transcript holds `lines`.
fn advisor_line(lines: &[String]) -> String {
    let transcript = Transcript::new(lines);
    let mut session: serde_json::Value = serde_json::from_str(&session("claude-opus-5-5")).unwrap();
    session["transcript_path"] = transcript.0.display().to_string().into();
    status_line(&session.to_string(), &[])
}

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

#[test]
fn the_advisor_shows_its_model_while_it_is_on() {
    let line = advisor_line(&[permission_mode(), advisor_change(true, "claude-fable-5-2")]);
    assert_eq!(
        line,
        "work/repo │ ✦ Opus high │ advisor Fable 5.2 │ ▓░░░░░░ 13% (78.4k)"
    );
}

#[test]
fn an_advisor_turned_off_is_not_shown() {
    let line = advisor_line(&[
        advisor_change(true, "claude-fable-5-2"),
        permission_mode(),
        advisor_change(false, "claude-fable-5-2"),
    ]);
    assert_eq!(line, "work/repo │ ✦ Opus high │ ▓░░░░░░ 13% (78.4k)");
}

#[test]
fn the_latest_advisor_change_wins() {
    let line = advisor_line(&[
        advisor_change(true, "claude-opus-5-5"),
        advisor_change(false, "claude-opus-5-5"),
        advisor_change(true, "claude-fable-5-2"),
    ]);
    assert_eq!(
        line,
        "work/repo │ ✦ Opus high │ advisor Fable 5.2 │ ▓░░░░░░ 13% (78.4k)"
    );
}

#[test]
fn without_a_record_the_advisor_is_not_shown() {
    // As on Bedrock, with an advisor weaker than the main model, or with
    // none: Claude Code records nothing.
    let line = advisor_line(&[permission_mode()]);
    assert_eq!(line, "work/repo │ ✦ Opus high │ ▓░░░░░░ 13% (78.4k)");
}

#[test]
fn advisor_model_ids_are_shown_as_names() {
    for (id, shown) in [
        ("claude-opus-5-5", "Opus 5.5"),
        ("claude-sonnet-4-5-20250929", "Sonnet 4.5"),
        ("claude-opus-4-20250514", "Opus 4"),
        // Any other id is shown as it is.
        ("claude-opus-5-5[1m]", "claude-opus-5-5[1m]"),
        ("gateway/advisor-model", "gateway/advisor-model"),
        // Without control characters, such as those that start escapes.
        ("claude-\u{1b}[2Jopus\u{9b}-5-5\n", "claude-[2Jopus-5-5"),
    ] {
        let line = advisor_line(&[advisor_change(true, id)]);
        assert!(
            line.contains(&format!("│ advisor {shown} │")),
            "{id:?}: {line:?}"
        );
    }
}

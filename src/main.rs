//! hitch's entry point: the only place that reads the real process state
//! and replaces hitch with the harness (`exec`). Everything else is in
//! [`hitch::cli`].

use std::io::{self, IsTerminal, Write};
use std::os::unix::process::CommandExt;
use std::process::ExitCode;

use hitch::aws_cli::{AwsCli, Setup};
use hitch::cli::{self, Outcome, Process, System};
use hitch::creds::api::Aws;
use hitch::time::SystemClock;

fn main() -> ExitCode {
    let process = Process {
        args: std::env::args_os().collect(),
        env: std::env::vars_os().collect(),
        current_exe: std::env::current_exe().ok(),
        current_dir: std::env::current_dir().ok(),
    };
    // A command makes at most one runner, which it uses until hitch exits
    // or is replaced by the harness, so it is never freed.
    let aws = |setup: Setup| -> &dyn Aws { Box::leak(Box::new(AwsCli::new(setup))) };
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    // Setup asks questions on a launch only when a person is there to
    // answer them (ADR-019).
    let interactive = io::stdin().is_terminal() && io::stderr().is_terminal();
    let mut stdin = io::stdin().lock();
    let outcome = cli::run(
        process,
        System {
            aws: &aws,
            clock: &SystemClock,
            stdout: &mut stdout,
            stderr: &mut stderr,
            stdin: &mut stdin,
            interactive,
        },
    );
    match outcome {
        Outcome::Exit(code) => ExitCode::from(code),
        Outcome::Exec(plan) => {
            let _ = stdout.flush();
            let _ = stderr.flush();
            // Only returns if the harness couldn't be started. The message
            // names only the program: the command's `Debug` form would show
            // every variable's value.
            let mut command = plan.command();
            let error = command.exec();
            let _ = writeln!(
                stderr,
                "hitch: could not start {:?}: {error}",
                command.get_program()
            );
            ExitCode::from(1)
        }
    }
}

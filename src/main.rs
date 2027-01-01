mod cache;
mod config;
mod control;
mod discovery;
mod error;
#[cfg(unix)]
#[path = "host/unix.rs"]
mod host;
#[cfg(windows)]
#[path = "host/windows.rs"]
mod host;
mod http;
mod http_client;
mod http_url;
#[cfg(unix)]
mod narinfo_signing;
#[cfg(unix)]
mod native_store;
mod operator;
#[cfg(unix)]
mod peer_backoff;
#[cfg(unix)]
mod peer_share;
#[cfg(unix)]
mod peerix_discovery;
#[cfg(unix)]
mod peerix_endpoint;
mod peerix_tracker;
#[cfg(unix)]
mod push;
#[cfg(windows)]
#[path = "push/windows.rs"]
mod push;
mod read_through;
mod retry;
mod server;
mod setup;
#[cfg(unix)]
mod store_mesh;
mod token;
#[cfg(unix)]
mod verified_stream;

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use config::{ServeArgs, ServeConfig};
use error::Error;

#[derive(Parser)]
#[command(name = "narjar", bin_name = "narjar", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Serve(Box<ServeArgs>),
    Init(operator::Init),
    Setup(setup::Setup),
    Key(operator::Key),
    Reconcile(operator::Reconcile),
    Cleanup(operator::Cleanup),
    Verify(operator::Verify),
    Gc(operator::Gc),
    ListOrphans(operator::ListOrphans),
    Delete(operator::Delete),
    Stats(operator::Stats),
    FetchFailures(operator::FetchFailures),
    Doctor(operator::Doctor),
    Discover(discovery::Discover),
    Token(token::Token),
    Push(Box<push::Push>),
}

fn main() -> ExitCode {
    match Cli::try_parse() {
        Ok(cli) => match run(cli) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("narjar: {error}");
                ExitCode::from(error.exit_code())
            }
        },
        Err(error) => {
            let code = error.exit_code();
            let _ = error.print();
            ExitCode::from(code as u8)
        }
    }
}

fn run(cli: Cli) -> Result<(), Error> {
    match cli.command {
        Command::Serve(args) => server::serve(ServeConfig::try_from(*args).map_err(Error::usage)?),
        Command::Init(args) => operator::init(args),
        Command::Setup(args) => setup::run(args),
        Command::Key(args) => operator::key(args),
        Command::Reconcile(args) => operator::reconcile(args),
        Command::Cleanup(args) => operator::cleanup(args),
        Command::Verify(args) => operator::verify(args),
        Command::ListOrphans(args) => operator::list_orphans(args),
        Command::Delete(args) => operator::delete(args),
        Command::Gc(args) => operator::gc(args),
        Command::Stats(args) => operator::stats(args),
        Command::FetchFailures(args) => operator::fetch_failures(args),
        Command::Doctor(args) => operator::doctor(args),
        Command::Discover(args) => discovery::run(args),
        Command::Token(args) => token::run(args),
        Command::Push(args) => push::run(*args),
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::{Cli, Command};

    #[test]
    fn doctor_accepts_read_through_for_local_storage_diagnostics() {
        let result = Cli::try_parse_from([
            "narjar",
            "doctor",
            "--data-dir",
            "/cache",
            "--serve-source",
            "read-through",
        ]);
        assert!(
            result.is_ok(),
            "doctor must accept the source selected by the shared environment variable"
        );
        assert!(
            Cli::try_parse_from([
                "narjar",
                "serve",
                "--data-dir",
                "/cache",
                "--serve-source",
                "read-through",
                "--edge-upstream",
                "https://cache.example"
            ])
            .is_ok()
        );
    }

    #[test]
    fn command_schema_rejects_invalid_input() {
        for args in [
            ["serve", "--unknown"].as_slice(),
            [
                "serve",
                "--data-dir",
                "/cache",
                "--workers",
                "1",
                "--workers",
                "2",
            ]
            .as_slice(),
            ["serve", "--data-dir"].as_slice(),
            [
                "token",
                "revoke",
                "--data-dir",
                "/cache",
                "--scope",
                "write",
            ]
            .as_slice(),
            [
                "token",
                "create",
                "--data-dir",
                "/cache",
                "--scope",
                "invalid",
            ]
            .as_slice(),
            [
                "key",
                "generate",
                "--name",
                "bad/name",
                "--secret-key-file",
                "secret",
                "--public-key-file",
                "public",
            ]
            .as_slice(),
            ["serve", "--data-dir", "/cache", "--workers", "0"].as_slice(),
            [
                "serve",
                "--data-dir",
                "/cache",
                "--listen",
                "not-an-address",
            ]
            .as_slice(),
            ["push", "--to", "file:///tmp/cache", "/run/current-system"].as_slice(),
            ["stats", "--url", "https://user:secret@cache.example"].as_slice(),
            ["stats", "--url", "https://cache.example", "--json"].as_slice(),
        ] {
            assert!(
                Cli::try_parse_from(std::iter::once("narjar").chain(args.iter().copied())).is_err()
            );
        }
    }

    #[test]
    fn gc_command_accepts_policy() {
        let cli = Cli::try_parse_from([
            "narjar",
            "gc",
            "--data-dir",
            "/cache",
            "--max-bytes",
            "1000",
            "--target-bytes",
            "500",
            "--min-age-seconds",
            "60",
            "--dry-run",
            "--json",
        ])
        .expect("gc policy should parse");

        assert!(matches!(cli.command, super::Command::Gc(_)));
    }

    #[test]
    fn serve_rejects_zero_shutdown_grace() {
        let result = Cli::try_parse_from([
            "narjar",
            "serve",
            "--data-dir",
            "/cache",
            "--shutdown-grace-seconds",
            "0",
        ]);
        assert!(result.is_err());
    }

    #[test]
    fn serve_accepts_io_timeout() {
        let cli = Cli::try_parse_from([
            "narjar",
            "serve",
            "--data-dir",
            "/cache",
            "--io-timeout-seconds",
            "7",
        ])
        .expect("serve IO timeout should parse");

        let Command::Serve(_) = cli.command else {
            panic!("expected serve command");
        };
    }

    #[test]
    fn serve_accepts_an_explicit_complete_native_store_source() {
        let cli = Cli::try_parse_from([
            "narjar",
            "serve",
            "--data-dir",
            "/var/lib/narjar",
            "--serve-source",
            "native-store",
            "--native-store-dir",
            "/nix/store",
            "--native-state-dir",
            "/nix/var/nix",
            "--native-roots-dir",
            "/nix/var/nix/gcroots/auto/narjar",
            "--native-min-lease-seconds",
            "3600",
        ])
        .expect("native-store source should have explicit startup configuration");

        assert!(matches!(cli.command, Command::Serve(_)));
    }

    #[test]
    #[cfg(unix)]
    fn invalid_native_configuration_is_a_usage_error_before_storage_access() {
        let cli = Cli::try_parse_from([
            "narjar",
            "serve",
            "--data-dir",
            "/cache",
            "--serve-source",
            "native-store",
        ])
        .expect("the command contains recognized argument values");
        let error = super::run(cli).expect_err("incomplete configuration must fail preparation");
        assert_eq!(error.exit_code(), 2);
        assert!(error.to_string().contains("native-store source requires"));
    }

    #[test]
    fn commands_parse_known_backends_before_validating_platform_support() {
        for command in [
            "init",
            "setup",
            "serve",
            "reconcile",
            "cleanup",
            "verify",
            "doctor",
        ] {
            Cli::try_parse_from([
                "narjar",
                command,
                "--data-dir",
                "/cache",
                "--storage-backend",
                "chunked",
            ])
            .expect("a recognized backend name must parse on every platform");
        }
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn serve_preparation_rejects_chunked_storage_on_macos_before_opening_storage() {
        let cli = Cli::try_parse_from([
            "narjar",
            "serve",
            "--data-dir",
            "/cache",
            "--storage-backend",
            "chunked",
        ])
        .expect("chunked is a recognized backend name");
        let error = super::run(cli).expect_err("unsupported backend cannot start serving");
        assert_eq!(error.exit_code(), 2);
        assert!(error.to_string().contains("not supported on macOS"));
    }

    #[test]
    fn push_command_accepts_parallel_copy_options() {
        let cli = Cli::try_parse_from([
            "narjar",
            "push",
            "--to",
            "https://cache.example",
            "--jobs",
            "4",
            "--netrc-file",
            "/tmp/netrc",
            "--insecure-http",
            "--signing-key-file",
            "/tmp/narjar-secret-key",
            "--trusted-upstream",
            "https://cache.nixos.org",
            "--trusted-upstream-key",
            "https://cache.nixos.org#cache.nixos.org-1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "/run/current-system",
        ])
        .expect("push options should parse");

        assert!(matches!(cli.command, super::Command::Push(_)));
    }
}

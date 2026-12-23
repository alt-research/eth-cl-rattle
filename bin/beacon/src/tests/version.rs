// Every place that names a version names the one of the release.

use crate::api::VERSION;
use crate::commands::run;
use crate::network::call::AGENT;

#[test]
fn all_versions_are_the_same() {
    let version = env!("CARGO_PKG_VERSION");
    assert_eq!(VERSION, format!("eth-cl-rattle/v{version}/x86_64-linux"));
    assert_eq!(AGENT, format!("eth-cl-rattle/{version}"));
}

#[test]
fn the_version_is_a_command_of_its_own() {
    assert_eq!(run(vec!["--version".to_string()]), Ok(true));
    let more = vec!["--version".to_string(), "node".to_string()];
    assert!(run(more).is_err());
}

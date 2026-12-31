// Every place that names a version names the one of the release.

use crate::commands::run;
use crate::network::call::AGENT;

#[test]
fn all_versions_are_the_same() {
    let version = env!("CARGO_PKG_VERSION");
    let (arch, os) = (std::env::consts::ARCH, std::env::consts::OS);
    assert_eq!(
        crate::version(),
        format!("eth-cl-rattle/v{version}/{arch}-{os}")
    );
    assert_eq!(AGENT, format!("eth-cl-rattle/{version}"));
}

#[test]
fn the_version_is_a_command_of_its_own() {
    assert_eq!(run(vec!["--version".to_string()]), Ok(true));
    let more = vec!["--version".to_string(), "node".to_string()];
    assert!(run(more).is_err());
}

// The folders of the consensus layer's vectors:
//
//     PRESET/FORK/RUNNER/HANDLER/SUITE/CASE/

use crate::files;
use crate::noise::Noise;
pub use config::{configure, fixed, member, number, wide_number};
use json::Json;
use transition::check_state;
use types::{BeaconState, Fault, Fork, Spec, Ssz};

pub struct Case {
    pub folder: String,
    pub preset: String,
    pub fork: Fork,
    pub runner: String,
    pub handler: String,
    pub suite: String,
    pub name: String,
    /// What to change in the files, when fuzzing.
    pub noise: Option<Noise>,
}

impl Case {
    /// With noise, nothing turns out as the case says, so the rest of its steps
    /// still have to run after something went wrong.
    pub fn go_on(&self, outcome: Result<(), String>) -> Result<(), String> {
        match self.noise {
            Some(_) => Ok(()),
            None => outcome,
        }
    }

    /// Whether a block is so late that moving a state there takes too long. A
    /// node only gets there after its clock.
    pub fn is_too_late(&self, slot: u64, now: u64) -> bool {
        self.noise.is_some() && slot > now.saturating_add(256)
    }

    /// The network that the case is for.
    pub fn spec(&self) -> Result<Spec, String> {
        let mut spec = if self.preset == "mainnet" {
            Spec::mainnet(self.fork)
        } else {
            Spec::minimal(self.fork)
        };
        if self.has("config.yaml") {
            configure(&mut spec, &self.yaml("config.yaml")?)?;
        }
        Ok(spec)
    }

    pub fn has(&self, file: &str) -> bool {
        files::exists(&format!("{}/{file}", self.folder))
    }

    pub fn yaml(&self, file: &str) -> Result<Json, String> {
        let bytes = files::read(&format!("{}/{file}", self.folder))
            .ok_or_else(|| format!("no file {file}"))?;
        yaml::parse(&bytes).map_err(|error| format!("{file} isn't YAML at {}", error.0))
    }

    /// A compressed file's content.
    pub fn bytes(&self, name: &str) -> Result<Vec<u8>, String> {
        let packed = files::read(&format!("{}/{name}.ssz_snappy", self.folder))
            .ok_or_else(|| format!("no file {name}.ssz_snappy"))?;
        let unpacked = snappy::decompress(&packed, 1 << 30);
        let mut bytes = unpacked.map_err(|error| format!("{name}: {error:?}"))?;
        if let Some(noise) = &self.noise {
            noise.alter(&self.title(), name, &mut bytes);
        }
        Ok(bytes)
    }

    pub fn value<T: Ssz>(&self, s: &Spec, name: &str) -> Result<T, String> {
        T::read(s, &self.bytes(name)?).map_err(|fault: Fault| format!("{name}: {}", fault.name()))
    }

    /// A state to start from. Those that no block could have led to aren't what
    /// the rules are for, but a few cases have them.
    pub fn state(&self, s: &Spec, name: &str) -> Result<BeaconState, String> {
        let state = self.value(s, name)?;
        if self.noise.is_some() {
            check_state(s, &state).map_err(|invalid| invalid.0.to_string())?;
        }
        Ok(state)
    }

    /// The name after `TESTS/`.
    pub fn title(&self) -> String {
        format!(
            "{}/{}/{}/{}/{}/{}",
            self.preset,
            self.fork.name(),
            self.runner,
            self.handler,
            self.suite,
            self.name
        )
    }
}

/// Reads a number from the command line.
pub fn number_of(text: &str) -> Result<u64, String> {
    text.parse().map_err(|_| format!("{text} isn't a number"))
}

/// Finds the cases below a folder that match a filter of the same form, such as
/// `minimal/gloas/operations`. A part can be `*`.
pub fn find(folder: &str, filter: &str) -> Vec<Case> {
    let parts: Vec<&str> = filter.split('/').filter(|part| !part.is_empty()).collect();
    let wanted = |depth: usize, name: &str| match parts.get(depth) {
        Some(part) => *part == "*" || *part == name,
        None => true,
    };
    let mut cases = Vec::new();
    for preset in files::names(folder) {
        if !wanted(0, &preset) || (preset != "minimal" && preset != "mainnet") {
            continue;
        }
        for fork_name in files::names(&format!("{folder}/{preset}")) {
            if !wanted(1, &fork_name) {
                continue;
            }
            let Some(fork) = Fork::from_name(&fork_name) else {
                println!("there are no rules for {preset}/{fork_name}");
                continue;
            };
            let above = format!("{folder}/{preset}/{fork_name}");
            for runner in files::names(&above) {
                if !wanted(2, &runner) {
                    continue;
                }
                for handler in files::names(&format!("{above}/{runner}")) {
                    if !wanted(3, &handler) {
                        continue;
                    }
                    for suite in files::names(&format!("{above}/{runner}/{handler}")) {
                        if !wanted(4, &suite) {
                            continue;
                        }
                        let suite_folder = format!("{above}/{runner}/{handler}/{suite}");
                        for name in files::names(&suite_folder) {
                            if !wanted(5, &name) {
                                continue;
                            }
                            cases.push(Case {
                                folder: format!("{suite_folder}/{name}"),
                                preset: preset.clone(),
                                fork,
                                runner: runner.clone(),
                                handler: handler.clone(),
                                suite: suite.clone(),
                                name,
                                noise: None,
                            });
                        }
                    }
                }
            }
        }
    }
    cases
}

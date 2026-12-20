// What is slow to load and is the same for all cases.

use crate::files;
use kzg::{CellProver, Setup};
use std::env;

const SETUP_FILE: &str = "crates/kzg/trusted_setup_4096.json";

pub struct Resources {
    setup: Option<Setup>,
    prover: Option<CellProver>,
}

impl Resources {
    pub fn new() -> Resources {
        Resources {
            setup: None,
            prover: None,
        }
    }

    /// The trusted setup. The file's place can be given in `KZG_SETUP`.
    pub fn setup(&mut self) -> Result<&Setup, String> {
        if self.setup.is_none() {
            let path = env::var("KZG_SETUP").unwrap_or_else(|_| SETUP_FILE.to_string());
            let bytes = files::read(&path).ok_or_else(|| format!("no file {path}"))?;
            let text = String::from_utf8(bytes).map_err(|_| format!("{path} is no text"))?;
            let setup = Setup::from_json_text(&text, false);
            self.setup = Some(setup.map_err(|error| format!("{path}: {error:?}"))?);
        }
        self.setup.as_ref().ok_or_else(|| "no setup".to_string())
    }

    pub fn prover(&mut self) -> Result<(&Setup, &CellProver), String> {
        self.setup()?;
        let setup = self.setup.as_ref().ok_or("no setup")?;
        let prover = self.prover.get_or_insert_with(|| CellProver::new(setup));
        Ok((setup, prover))
    }
}

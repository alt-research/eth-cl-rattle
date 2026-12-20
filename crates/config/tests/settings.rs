// The built-in settings against the files of the consensus specs:
//
//     SPECS=folder cargo test --release -p config --test settings -- --nocapture
//
// The folder is a checkout of ethereum/consensus-specs.

use config::{configure, read};
use std::fs;
use types::{Fork, Spec};

fn compare(name: &str, ours: Spec) {
    let Ok(specs) = std::env::var("SPECS") else {
        println!("SPECS isn't set, so {name} wasn't compared");
        return;
    };
    let text = fs::read(format!("{specs}/configs/{name}.yaml")).unwrap();
    assert_eq!(read(&text).unwrap(), ours);
    // Numbers that get changed have to come back.
    let mut all = ours.clone();
    let mut count = 0;
    for fork in types::FORKS {
        let path = format!("{specs}/presets/{name}/{}.yaml", fork.name());
        let preset = yaml::parse(&fs::read(path).unwrap()).unwrap();
        configure(&mut all, &preset).unwrap();
        count += preset.members().len();
        for (setting, value) in preset.members() {
            let mut other = ours.clone();
            let is_known = other.set(&setting.to_lowercase(), 987_654_321);
            if !is_known {
                println!("{name}: {setting} isn't used ({})", json::write(value));
            }
        }
    }
    assert_eq!(all, ours);
    println!("{name}: {count} settings of presets are the same");
}

#[test]
fn mainnet() {
    compare("mainnet", Spec::mainnet(Fork::Phase0));
}

#[test]
fn minimal() {
    compare("minimal", Spec::minimal(Fork::Phase0));
}

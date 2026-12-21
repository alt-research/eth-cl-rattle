// Tests of `produce` and `pools` with blocks of others and with other programs. See the
// README beside this folder.

mod connection;
mod network;
mod propose;
mod remake;

const USAGE: &str = "usage: produce_check vectors TESTS [PRESET/FORK...]
       produce_check network CONFIG STATE BLOCKS
       produce_check propose OPTIONS";

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let done = match words.as_slice() {
        ["vectors", tests, ..] => remake::vectors(tests, &arguments[2..]),
        ["network", config, state, folder] => remake::network(config, state, folder),
        ["propose", ..] => propose::run(&arguments[1..]),
        _ => Err(USAGE.to_string()),
    };
    if let Err(reason) = done {
        eprintln!("{reason}");
        std::process::exit(1);
    }
}

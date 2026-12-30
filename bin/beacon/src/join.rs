// `beacon node`: joins the network, and follows the chain that its nodes agree on.
//
// Two threads do the work. One has the connections with other nodes, and one the chain, so
// that the network goes on while the chain waits for the execution client. A few more open
// connections.

use crate::archive::{Archive, Layers};
use crate::beside::Answerers;
use crate::builders::Builders;
use crate::chain::Chain;
use crate::connection::Reach;
use crate::direct::{Courier, Direct};
use crate::files;
use crate::network::mapping::{Mapper, Ports, stop_on_signal};
use crate::network::{self, Clock, Dialer, Queues, Random, Share, custody_name, run_with};
use crate::node::{Node, Origin, Settings, insist, log, open_with};
use crate::prover::Prover;
use crate::queue::{Bell, Queue};
use crate::reception::Reception;
use crate::reviving::Reviver;
use crate::saver::Saver;
use crate::secure::server_config;
use crate::server::Server;
use crate::source::Source;
use crate::splitter::Splitter;
use crate::threads::both;
use beacon_api::{Identity, MetaData};
use database::write_whole;
use enr::Record;
use follow::Genesis;
use json::{Json, to_hex};
use kzg::Setup;
use p2p_address::SecretKey;
use peers::CallLimits;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use types::{Root, Spec};

/// How many connections can be opened at once.
const DIALERS: usize = 8;

pub struct Place<'a> {
    /// The file with the node's secret key.
    pub key: Option<&'a str>,
    /// The file with the setup for KZG proofs.
    pub setup: &'a str,
    pub tcp: u16,
    pub udp: u16,
    /// The UDP port of QUIC, unless it is off.
    pub quic: Option<u16>,
    /// Where to listen, `::` for all addresses of both families, and where others reach
    /// this node, if the user says.
    pub listen: IpAddr,
    pub ip: Option<Ipv4Addr>,
    pub ip6: Option<Ipv6Addr>,
    /// Whether to ask the router to map the ports.
    pub maps_ports: bool,
    pub bootnodes: Vec<Record>,
    pub target: usize,
    /// How many custody groups to keep, if that is more than what every node has to.
    pub groups: u64,
    /// The file with the state of the genesis.
    pub genesis: Option<String>,
    pub shows: Option<Shows>,
    /// The address of a builder, up to Fulu.
    pub builder: Option<String>,
    /// A file of the roots of TLS for an https:// builder, instead of the system's.
    pub builder_roots: Option<String>,
    /// Whether the builders that validator clients name may be in private networks.
    pub private_builders: bool,
    /// The same for an https:// --checkpoint-sync-url.
    pub source_roots: Option<String>,
    /// With --archive, its layers.
    pub archive: Option<Layers>,
    /// How the slasher runs, if it does.
    pub slasher: Option<crate::slashing::Options>,
}

/// Where this node shows itself.
pub struct Shows {
    pub ip: String,
    pub api: Option<u16>,
    pub metrics: Option<u16>,
    /// The files of the API's certificate and key, for TLS.
    pub tls: Option<(String, String)>,
    /// If clients can't call this machine by just any name, those that they can, besides its
    /// addresses and `localhost`.
    pub hosts: Option<Vec<String>>,
    /// The same for the metrics.
    pub metrics_hosts: Option<Vec<String>>,
    /// The network's configuration file.
    pub config: Json,
}

/// 32 bytes in hexadecimal.
fn bytes32(text: &str) -> Option<[u8; 32]> {
    let text = text.trim();
    let digits = text.strip_prefix("0x").unwrap_or(text);
    let bytes = json::hex(&format!("0x{digits}"))?;
    match bytes.first_chunk::<32>() {
        Some(bytes32) if bytes.len() == 32 => Some(*bytes32),
        _ => None,
    }
}

fn read_text(path: &str) -> Option<String> {
    String::from_utf8(files::read(path).ok()?).ok()
}

/// The node's key, which is made if there is none. The folder's own key is also made again if
/// it can't be read, as Lodestar does: then only the node's name changes. One that the user
/// names is the user's.
pub(crate) fn node_key(path: &str, is_own: bool, random: &mut Random) -> Result<[u8; 32], String> {
    if std::path::Path::new(path).exists() {
        let key = read_text(path).and_then(|text| bytes32(&text));
        match key {
            Some(key) => return Ok(key),
            None if is_own => log(&format!("{path} has no key, so the node gets a new one")),
            None => return Err(format!("{path} has no key")),
        }
    }
    let key = random.take()?;
    write_whole(path, format!("{}\n", to_hex(&key)).as_bytes())?;
    Ok(key)
}

/// What a folder's chain starts with: the time of its genesis, the root of the genesis
/// validators, the first slot from which on all is here, and the columns that are kept.
struct Beginning {
    genesis: Genesis,
    earliest: u64,
    columns: Vec<u64>,
}

fn read_beginning(path: &str) -> Option<Beginning> {
    let text = read_text(path)?;
    let mut words = text.split_ascii_whitespace();
    let time = words.next()?.parse().ok()?;
    let validators_root: Root = bytes32(words.next()?)?;
    let earliest = words.next()?.parse().ok()?;
    let mut columns = Vec::new();
    for column in words {
        columns.push(column.parse().ok()?);
    }
    Some(Beginning {
        genesis: Genesis {
            time,
            validators_root,
        },
        earliest,
        columns,
    })
}

fn write_beginning(path: &str, beginning: &Beginning) -> Result<(), String> {
    let genesis = &beginning.genesis;
    let root = to_hex(&genesis.validators_root);
    let mut text = format!("{} {root} {}", genesis.time, beginning.earliest);
    for column in &beginning.columns {
        text += &format!(" {column}");
    }
    text.push('\n');
    // A crash while writing leaves the old file, or the new one, never a part.
    write_whole(path, text.as_bytes())
}

/// The file with the most custody groups that the node has kept for its validators. It
/// keeps as many after a restart, as the specs want.
fn groups_path(folder: &str) -> String {
    format!("{folder}/custody.txt")
}

pub fn save_groups(folder: &str, groups: u64) -> Result<(), String> {
    write_whole(&groups_path(folder), format!("{groups}\n").as_bytes())
}

/// Notes in the folder's beginning that the node keeps other columns from `earliest` on, so
/// that after a restart it still tells the slot from which it has all of them.
pub fn keep_beginning(folder: &str, earliest: u64, columns: &[u64]) -> Result<(), String> {
    let path = format!("{folder}/beginning.txt");
    let Some(old) = read_beginning(&path) else {
        return Err(format!("{path} can't be read"));
    };
    write_beginning(
        &path,
        &Beginning {
            genesis: old.genesis,
            earliest,
            columns: columns.to_vec(),
        },
    )
}

fn saved_groups(folder: &str) -> u64 {
    let text = read_text(&groups_path(folder)).unwrap_or_default();
    text.trim().parse().unwrap_or(0)
}

/// How others know this node, but for its record.
fn identity(
    peer: &str,
    ips: (Option<Ipv4Addr>, Option<Ipv6Addr>),
    ports: (u16, u16, Option<u16>),
    groups: u64,
) -> Identity {
    let (tcp, udp, quic) = ports;
    let mut p2p_addresses = Vec::new();
    let mut discovery_addresses = Vec::new();
    let (ip4, ip6) = ips;
    let mut known = Vec::new();
    if let Some(ip) = ip4 {
        known.push(("ip4", IpAddr::V4(ip)));
    }
    if let Some(ip) = ip6 {
        known.push(("ip6", IpAddr::V6(ip)));
    }
    for (family, ip) in known {
        p2p_addresses.push(format!("/{family}/{ip}/tcp/{tcp}/p2p/{peer}"));
        if let Some(quic) = quic {
            p2p_addresses.push(format!("/{family}/{ip}/udp/{quic}/quic-v1/p2p/{peer}"));
        }
        discovery_addresses.push(format!("/{family}/{ip}/udp/{udp}/p2p/{peer}"));
    }
    Identity {
        peer_id: peer.to_string(),
        enr: String::new(),
        p2p_addresses,
        discovery_addresses,
        // The same as `network` tells other nodes.
        metadata: MetaData {
            sequence_number: 0,
            attestation_subnets: [0; 8],
            sync_subnets: 0,
            custody_group_count: groups,
        },
    }
}

/// Follows the chain until something is wrong with this node.
pub fn join(settings: &Settings, url: Option<&str>, place: Place) -> Result<bool, String> {
    let mapper = if place.maps_ports {
        Some(Mapper::new(Ports {
            tcp: place.tcp,
            udp: place.udp,
            quic: place.quic,
        }))
    } else {
        None
    };
    // Before any other thread starts: then SIGINT and SIGTERM wait to be read, and the
    // router's mappings can be taken away before the end. From then on a thread has to read
    // them, or nothing could stop a node that waits for its first state.
    let signals = match &mapper {
        Some(_) => crate::signals::watch(),
        None => None,
    };
    let ending = mapper.as_ref().map(Mapper::ending);
    let (Some(signals), Some(ending)) = (signals, ending) else {
        return join_with(settings, url, place, mapper);
    };
    // The thread that waits for a signal waits for good, so the program ends here.
    let (_, outcome) = both(
        move || stop_on_signal(signals, ending),
        move || -> Result<bool, String> {
            // As `main` would, which isn't reached.
            let code = match join_with(settings, url, place, mapper) {
                Ok(true) => 0,
                Ok(false) => 1,
                Err(error) => {
                    let _ = std::io::stderr().write_all(format!("{error}\n").as_bytes());
                    1
                }
            };
            std::process::exit(code)
        },
    );
    outcome
}

/// Opens the folder, or starts it from the source's state or from the genesis.
fn begin<'a>(
    settings: &'a Settings<'a>,
    url: Option<&str>,
    place: &Place,
    beginning: &Option<Beginning>,
) -> Result<(Clock, Node<'a>), String> {
    let mut source = match (beginning, url) {
        (None, Some(url)) => Some(Source::new(url, place.source_roots.as_deref())?),
        _ => None,
    };
    let (genesis, origin) = match (beginning, &mut source, &place.genesis) {
        (Some(beginning), _, _) => (
            Genesis {
                time: beginning.genesis.time,
                validators_root: beginning.genesis.validators_root,
            },
            Origin::Folder,
        ),
        (None, Some(source), _) => (insist(|| source.genesis()), Origin::Source(source)),
        (None, None, Some(path)) => {
            let (_, state) = files::read_state(settings.spec, path, 1)?;
            let genesis = Genesis {
                time: state.genesis_time,
                validators_root: state.genesis_validators_root,
            };
            (genesis, Origin::File(path))
        }
        (None, None, None) => {
            return Err(format!(
                "{} is new, so --checkpoint-sync-url or --network is needed",
                settings.folder
            ));
        }
    };
    let clock = Clock {
        spec: settings.spec.clone(),
        genesis_time: genesis.time,
        genesis_validators_root: genesis.validators_root,
    };
    let archive = place.archive.as_ref().map(|layers| layers.states);
    let mut node = open_with(settings, genesis, origin, archive)?;
    // An existing database must still start without the original network file.
    if beginning.is_some()
        && let Some(path) = &place.genesis
        && let Err(reason) = node.restore_genesis(path)
    {
        log(&format!("Couldn't restore the genesis block: {reason}"));
    }
    Ok((clock, node))
}

/// How many custody groups a node keeps that was asked for some, and had others saved for its
/// validators.
pub fn groups_to_keep(s: &Spec, asked: u64, saved: u64) -> u64 {
    asked
        .max(saved)
        .max(s.custody_requirement)
        .min(s.number_of_custody_groups)
}

/// The slot from which on a node has all columns that it keeps now, if it had those of `old`
/// from `earliest` on, and `next` is the first slot that is still to come.
pub fn first_whole_slot(earliest: u64, old: &[u64], kept: &[u64], next: u64) -> u64 {
    if kept.iter().all(|column| old.contains(column)) {
        earliest
    } else {
        next
    }
}

fn join_with(
    settings: &Settings,
    url: Option<&str>,
    place: Place,
    mapper: Option<Mapper>,
) -> Result<bool, String> {
    let text = read_text(place.setup).ok_or_else(|| format!("{} can't be read", place.setup))?;
    let mut random = Random::new()?;
    let beginning_path = format!("{}/beginning.txt", settings.folder);
    let beginning = read_beginning(&beginning_path);
    // The setup has thousands of points to check, which goes on beside the start.
    let (setup, begun) = both(
        move || Setup::from_json_text(&text, true),
        || begin(settings, url, &place, &beginning),
    );
    let setup = setup.map_err(|_| format!("{} isn't a setup for KZG proofs", place.setup))?;
    let (clock, mut node) = begun?;
    let own_key = format!("{}/node.key", settings.folder);
    let secret = node_key(
        place.key.unwrap_or(&own_key),
        place.key.is_none(),
        &mut random,
    )?;
    let peer = SecretKey::new(&secret, &random.take()?)
        .map(|key| key.public().peer_id())
        .ok_or_else(|| "the node's key isn't in the range for keys".to_string())?;
    let name = custody_name(&peer).ok_or_else(|| "the node's key has no name".to_string())?;
    let spec = settings.spec;
    let saved = saved_groups(settings.folder);
    if saved > place.groups.max(spec.custody_requirement) {
        log(&format!(
            "Keeps the columns of {saved} custody groups, as before for its validators"
        ));
    }
    let groups = groups_to_keep(spec, place.groups, saved);
    let columns = Share::new(spec, &name, groups);
    let next = node.newest_slot().saturating_add(1);
    let earliest = match &beginning {
        Some(old) => first_whole_slot(old.earliest, &old.columns, &columns.kept, next),
        // Older blocks come with all of their columns.
        None => 0,
    };
    let genesis = Genesis {
        time: clock.genesis_time,
        validators_root: clock.genesis_validators_root,
    };
    write_beginning(
        &beginning_path,
        &Beginning {
            genesis,
            earliest,
            columns: columns.kept.clone(),
        },
    )?;

    let (events, orders, dialed) = (Queue::new(), Queue::new(), Queue::new());
    // The chain's thread sleeps until news comes from the network, an answer from another
    // thread or a request of a client of the API, which all ring one bell.
    let bell = events.bell();
    let (reception, front) = match place.shows {
        Some(shows) => {
            let tls = match &shows.tls {
                Some((cert, key)) => Some(server_config(cert, key)?),
                None => None,
            };
            let own_bell = Bell::new();
            let mut server = Server::new(&shows.ip, shows.api, shows.metrics, tls, &own_bell)?;
            server.hosts = shows.hosts;
            server.metrics_hosts = shows.metrics_hosts;
            let identity = identity(
                &peer.text(),
                (place.ip, place.ip6),
                (place.tcp, place.udp, place.quic),
                groups,
            );
            let spec = node.settings.spec;
            let (reception, front) =
                Reception::new(server, &own_bell, spec, shows.config, identity);
            front.ring(&bell);
            (Some(reception), Some(front))
        }
        None => (None, None),
    };

    let mut dialers = Vec::new();
    let mut to_dialers = Vec::new();
    for _ in 0..DIALERS {
        let contacts = Queue::new();
        to_dialers.push(contacts.other_end());
        dialers.push(Dialer {
            contacts,
            done: dialed.other_end(),
        });
    }
    let outside = mapper.as_ref().map(|mapper| mapper.outside.other_end());
    let network = network::Settings {
        // A record has to have a higher number than those before it.
        sequence: crate::clock::milliseconds(),
        clock,
        secret,
        tcp: place.tcp,
        udp: place.udp,
        quic: place.quic,
        listen: place.listen,
        ip: place.ip,
        ip6: place.ip6,
        bootnodes: place.bootnodes,
        limits: CallLimits::USUAL,
        target: place.target,
        groups,
        outside,
    };
    let queues = Queues {
        orders: orders.other_end(),
        events: events.other_end(),
        contacts: to_dialers,
        dialed,
    };
    let watcher = node.watcher();
    let (builders, couriers) = match place.builder.as_deref() {
        Some(url) => {
            let Some((builders, fast, slow)) = Builders::new(url, place.builder_roots.as_deref())
            else {
                return Err(format!("{url} isn't the address of a builder"));
            };
            builders
                .check(place.builder_roots.as_deref())
                .map_err(|error| format!("{url}: {error}"))?;
            log(&format!("Asking {} for payloads", builders.relay.host));
            (Some(builders), Some((fast, slow)))
        }
        None => (None, None),
    };
    let setup = Arc::new(setup);
    let (fetcher, fetching) = match node.fetcher(&setup) {
        Some((fetcher, fetching)) => (Some(fetcher), Some(fetching)),
        None => (None, None),
    };
    let (executor, executing) = match node.executor() {
        Some((executor, executing)) => (Some(executor), Some(executing)),
        None => (None, None),
    };
    let (blinder, blinding) = match node.blinder() {
        Some((blinder, blinding)) => (Some(blinder), Some(blinding)),
        None => (None, None),
    };
    let (saver, saving) = Saver::new(node.database.files());
    let (packer, packing) = node.packer();
    let (reviver, reviving) = Reviver::new(spec, node.database.files());
    let (answerers, beside) = Answerers::new(spec);
    let threads = node.settings.threads;
    // The splitter's end is on the network's side, so that the network stops once the chain has.
    let (splitter, splitting) = Splitter::new(Arc::clone(&setup), threads, orders.other_end());
    let (prover, proving) = Prover::new(Arc::clone(&setup), threads);
    let (older_prover, older_proving) = Prover::new(Arc::clone(&setup), threads);
    let (archive, worker) = match place.archive {
        Some(layers) => {
            let (archive, worker) = Archive::new(&mut node, layers);
            (Some(archive), Some(worker))
        }
        None => (None, None),
    };
    let (slasher, slashing) = match place.slasher {
        Some(options) => {
            let slot_ms = spec.slot_duration_ms;
            let (worker, link) = crate::slashing::start(options, genesis.time, slot_ms)?;
            (Some(worker), Some(link))
        }
        None => (None, None),
    };
    let reach = if place.private_builders {
        Reach::Any
    } else {
        Reach::Public
    };
    let (direct, direct_couriers) = Direct::new(reach, place.builder_roots.as_deref());
    if let Some(builders) = &builders {
        builders.ring(&bell);
    }
    if let Some(fetching) = &fetching {
        fetching.finds.ring(&bell);
    }
    if let Some(executing) = &executing {
        executing.done.ring(&bell);
    }
    saving.ring(&bell);
    packing.ring(&bell);
    reviving.ring(&bell);
    beside.ring(&bell);
    if let Some(blinding) = &blinding {
        blinding.ring(&bell);
    }
    splitting.ring(&bell);
    proving.ring(&bell);
    older_proving.ring(&bell);
    if let Some(archive) = &archive {
        archive.ring(&bell);
    }
    if let Some(link) = &slashing {
        link.back.ring(&bell);
    }
    direct.ring(&bell);
    // The chain drops the database when it stops, and the threads that write go on until
    // their queues are empty. Until then, no other program may take the folder.
    let _lock = node.database.lock();
    let mut chain = Chain::new(node, front, setup, columns, earliest, events, orders);
    chain.set_builders(builders, Some(direct));
    chain.set_fetching(fetching);
    chain.set_executing(executing);
    chain.set_saving(Some(saving));
    chain.set_splitting(Some(splitting));
    chain.set_proving(Some(proving));
    chain.set_older_proving(Some(older_proving));
    chain.set_archive(archive);
    chain.set_blinding(blinding);
    chain.set_packing(Some(packing));
    chain.set_reviving(Some(reviving));
    chain.set_beside(Some(beside));
    let writer = chain.take_backfill_writer();
    chain.set_slashing(slashing);
    let (_, outcome) = both(
        move || {
            both(
                move || run_with(dialers, network, queues),
                move || {
                    both(
                        move || {
                            both(
                                move || {
                                    if let Some(watcher) = watcher {
                                        watcher.run();
                                    }
                                },
                                move || {
                                    both(
                                        move || {
                                            if let Some(fetcher) = fetcher {
                                                fetcher.run();
                                            }
                                        },
                                        move || {
                                            both(
                                                move || {
                                                    if let Some(executor) = executor {
                                                        executor.run();
                                                    }
                                                },
                                                move || {
                                                    both(
                                                        move || {
                                                            both(
                                                                move || {
                                                                    both(
                                                                        move || saver.run(),
                                                                        move || {
                                                                            both(
                                                                                move || {
                                                                                    packer.run()
                                                                                },
                                                                                move || {
                                                                                    both(
                                                                                        move || {
                                                                                            reviver.run()
                                                                                        },
                                                                                        move || {
                                                                                            answerers.run()
                                                                                        },
                                                                                    );
                                                                                },
                                                                            );
                                                                        },
                                                                    );
                                                                },
                                                                move || {
                                                                    if let Some(blinder) = blinder {
                                                                        blinder.run();
                                                                    }
                                                                },
                                                            );
                                                        },
                                                        move || {
                                                            if let Some(slasher) = slasher {
                                                                slasher.run();
                                                            }
                                                        },
                                                    )
                                                },
                                            )
                                        },
                                    )
                                },
                            )
                        },
                        move || {
                            both(
                                move || {
                                    both(
                                        move || {
                                            if let Some((fast, slow)) = couriers {
                                                both(move || fast.run(), move || slow.run());
                                            }
                                        },
                                        move || {
                                            if let Some(mapper) = mapper {
                                                mapper.run();
                                            }
                                        },
                                    )
                                },
                                move || {
                                    both(
                                        move || {
                                            if let Some(worker) = worker {
                                                worker.run();
                                            }
                                        },
                                        move || {
                                            both(
                                                move || {
                                                    if let Some(writer) = writer {
                                                        writer.run();
                                                    }
                                                },
                                                move || {
                                                    both(
                                                        move || {
                                                            both(
                                                                move || splitter.run(),
                                                                move || {
                                                                    both(
                                                                        move || prover.run(),
                                                                        move || older_prover.run(),
                                                                    );
                                                                },
                                                            )
                                                        },
                                                        move || {
                                                            both(
                                                                move || {
                                                                    run_couriers(direct_couriers)
                                                                },
                                                                move || {
                                                                    if let Some(reception) =
                                                                        reception
                                                                    {
                                                                        reception.run();
                                                                    }
                                                                },
                                                            )
                                                        },
                                                    )
                                                },
                                            )
                                        },
                                    )
                                },
                            )
                        },
                    )
                },
            )
        },
        move || {
            let outcome = chain.run();
            if let Err(reason) = &outcome {
                log(&format!("Stopping: {reason}"));
            }
            outcome
        },
    );
    outcome
}

/// Runs the couriers of builders that the node asks itself, each on a thread of its own.
fn run_couriers(mut couriers: Vec<Courier>) {
    if let Some(courier) = couriers.pop() {
        both(move || courier.run(), move || run_couriers(couriers));
    }
}

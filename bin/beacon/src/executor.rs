// Hands payloads to the execution client on a thread of its own. From Gloas on, a payload can be
// checked by the execution client as soon as it has passed the checks of the gossip, while its
// columns are still on their way, and the chain's thread goes on with blocks, votes and the
// Beacon API meanwhile. The payloads go one after the other, in the order in which the chain
// hands them over, the oldest first, so that the execution client mostly knows the parent of
// each.

use crate::execution::{Engine, Trouble};
use crate::queue::Queue;
use engine::PayloadStatus;
use types::{ExecutionRequests, NewPayloadRequest, Root, Spec};

/// How long the thread sleeps at most while it has nothing to do, in milliseconds. A job, or
/// the chain's end going away, wakes it sooner.
const REST: u64 = 1000;

/// A payload for the execution client to check.
pub struct Job {
    pub root: Root,
    pub s: Spec,
    pub request: NewPayloadRequest,
}

/// What the execution client said of the payload of a block.
pub struct Done {
    pub root: Root,
    pub answer: Result<Option<PayloadStatus>, Trouble>,
}

/// The chain's side of the thread.
pub struct Executing {
    jobs: Queue<Job>,
    pub done: Queue<Done>,
    /// The blocks whose payloads are with the execution client, in their order, and their
    /// requests, which fork choice keeps once a payload is added.
    pub running: Vec<(Root, ExecutionRequests)>,
}

impl Executing {
    pub fn start(&mut self, root: Root, s: Spec, request: NewPayloadRequest) {
        self.running
            .push((root, request.execution_requests.clone()));
        self.jobs.put(Job { root, s, request });
    }

    /// The requests of a payload that was handed over, once its answer is here.
    pub fn end(&mut self, root: &Root) -> Option<ExecutionRequests> {
        let at = self.running.iter().position(|(other, _)| other == root)?;
        if at >= self.running.len() {
            return None;
        }
        let (_, requests) = self.running.remove(at);
        Some(requests)
    }
}

pub struct Executor {
    engine: Engine,
    jobs: Queue<Job>,
    done: Queue<Done>,
}

impl Executor {
    pub fn new(engine: Engine) -> (Executor, Executing) {
        let executing = Executing {
            jobs: Queue::new(),
            done: Queue::new(),
            running: Vec::new(),
        };
        let executor = Executor {
            engine,
            jobs: executing.jobs.other_end(),
            done: executing.done.other_end(),
        };
        (executor, executing)
    }

    /// Goes on until nobody listens any more.
    pub fn run(mut self) {
        while !self.jobs.is_alone() {
            for job in self.jobs.take() {
                let answer = self.engine.new_payload(&job.s, &job.request);
                self.done.put(Done {
                    root: job.root,
                    answer,
                });
            }
            self.jobs.wait(REST);
        }
    }
}

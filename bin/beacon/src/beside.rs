// Answers questions about states beside the chain. All validators of a large network take
// seconds to write down, and a state megabytes to copy, and the chain can't wait for that.
//
// There are two threads: one for questions that can take long, and one for the others, so that
// a validator client that asks for its own validators doesn't wait for an explorer that asks
// for all. The chain's thread keeps the questions that wait, and hands each thread one at a
// time. So a question whose client is gone is dropped, and at most two answers wait for
// clients, as they can be large.
//
// This learns from Lighthouse, which queues the requests of its API beside the chain, with two
// priorities.

use crate::apart::Question;
use crate::queue::{Bell, Queue};
use crate::threads::both;
use beacon_api::Response;
use types::Spec;

/// How long a thread sleeps at most while it has nothing to do, in milliseconds. A question,
/// or the chain's end going away, wakes it sooner.
const REST: u64 = 1000;

/// So many answers wait for their clients at most before the next question is handed on.
const MOST_MADE: usize = 2;

/// How many bytes the bodies of all questions that wait may have. Each has 8 MiB at most, and
/// names some validators.
const MOST_BODIES: usize = 1 << 28;

/// One of the threads, as the chain sees it.
struct Lane {
    jobs: Queue<(u64, Question)>,
    /// The oldest first.
    waiting: Vec<(u64, Question)>,
    /// What the thread is at.
    busy: Option<u64>,
}

impl Lane {
    fn new() -> Lane {
        Lane {
            jobs: Queue::new(),
            waiting: Vec::new(),
            busy: None,
        }
    }

    fn has(&self, number: u64) -> bool {
        self.busy == Some(number) || self.waiting.iter().any(|(waiting, _)| *waiting == number)
    }

    /// How many bytes the bodies of those that wait have.
    fn bodies(&self) -> usize {
        let mut sum = 0usize;
        for (_, question) in &self.waiting {
            sum = sum.saturating_add(question.request.body.len());
        }
        sum
    }

    fn hand_on(&mut self) {
        if self.busy.is_none() && !self.waiting.is_empty() {
            let (number, question) = self.waiting.remove(0);
            self.busy = Some(number);
            self.jobs.put((number, question));
        }
    }
}

/// The chain's side of the threads.
pub struct Beside {
    short: Lane,
    long: Lane,
    done: Queue<(u64, Response)>,
    /// Answers that their clients haven't taken yet.
    made: Vec<(u64, Response)>,
    /// Those that clients still waited for lately.
    asked: Vec<u64>,
    last: u64,
}

impl Beside {
    /// The answers ring the bell of the chain's thread from now on, which then wakes for them.
    pub fn ring(&self, bell: &Bell) {
        self.done.ring(bell);
    }

    /// Takes a question, and gives the number of its answer. `None` if too much waits already.
    pub fn put(&mut self, question: Question, is_long: bool) -> Option<u64> {
        let bodies = self.short.bodies().saturating_add(self.long.bodies());
        let length = question.request.body.len();
        if length > 0 && bodies.saturating_add(length) > MOST_BODIES {
            return None;
        }
        self.last = self.last.wrapping_add(1);
        let lane = if is_long {
            &mut self.long
        } else {
            &mut self.short
        };
        lane.waiting.push((self.last, question));
        self.asked.push(self.last);
        self.hand_on();
        Some(self.last)
    }

    /// The answer with a number, or `None` while it is being made.
    pub fn answer(&mut self, number: u64) -> Option<Response> {
        if let Some(place) = self.made.iter().position(|(made, _)| *made == number)
            && place < self.made.len()
        {
            let (_, answer) = self.made.swap_remove(place);
            return Some(answer);
        }
        if self.short.has(number) || self.long.has(number) {
            return None;
        }
        // Nobody should ask for it, but then it would wait for nothing.
        Some(Response::busy())
    }

    /// Forgets all questions but these.
    pub fn keep(&mut self, numbers: &[u64]) {
        self.asked = numbers.to_vec();
        for lane in [&mut self.short, &mut self.long] {
            lane.waiting.retain(|(number, _)| numbers.contains(number));
        }
        self.made.retain(|(number, _)| numbers.contains(number));
        self.hand_on();
    }

    /// Takes the answers that were made, and hands on the next questions.
    pub fn run(&mut self) {
        for (number, answer) in self.done.take() {
            for lane in [&mut self.short, &mut self.long] {
                if lane.busy == Some(number) {
                    lane.busy = None;
                }
            }
            if self.asked.contains(&number) {
                self.made.push((number, answer));
            }
        }
        self.hand_on();
    }

    fn hand_on(&mut self) {
        if self.made.len() < MOST_MADE {
            self.short.hand_on();
            self.long.hand_on();
        }
    }
}

/// One of the threads.
struct Answerer {
    spec: Spec,
    jobs: Queue<(u64, Question)>,
    done: Queue<(u64, Response)>,
}

impl Answerer {
    /// Goes on until nobody listens any more.
    fn run(self) {
        while !self.jobs.is_alone() {
            self.work();
            self.jobs.wait(REST);
        }
    }

    /// Does all that is to do now, and gives how many questions that were.
    fn work(&self) -> usize {
        let mut count = 0usize;
        while let Some((number, question)) = self.jobs.take_one() {
            let answer = question.answer(&self.spec, &|| self.jobs.is_alone());
            self.done.put((number, answer));
            count = count.saturating_add(1);
        }
        count
    }
}

/// Both threads.
pub struct Answerers {
    short: Answerer,
    long: Answerer,
}

impl Answerers {
    pub fn new(spec: &Spec) -> (Answerers, Beside) {
        let beside = Beside {
            short: Lane::new(),
            long: Lane::new(),
            done: Queue::new(),
            made: Vec::new(),
            asked: Vec::new(),
            last: 0,
        };
        let answerer = |lane: &Lane| Answerer {
            spec: spec.clone(),
            jobs: lane.jobs.other_end(),
            done: beside.done.other_end(),
        };
        let answerers = Answerers {
            short: answerer(&beside.short),
            long: answerer(&beside.long),
        };
        (answerers, beside)
    }

    /// Goes on until nobody listens any more.
    pub fn run(self) {
        let Answerers { short, long } = self;
        both(move || short.run(), move || long.run());
    }

    /// Does all that is to do now, on this thread.
    #[cfg(test)]
    pub fn work(&self) -> usize {
        self.short.work().saturating_add(self.long.work())
    }

    #[cfg(test)]
    pub fn work_short(&self) -> usize {
        self.short.work()
    }
}

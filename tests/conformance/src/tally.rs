// Counting what passed.

/// How many failures of a group are printed.
const SHOWN: usize = 20;

struct Group {
    name: String,
    passed: usize,
    failed: usize,
    skipped: usize,
}

pub struct Tally {
    groups: Vec<Group>,
}

impl Tally {
    pub fn new() -> Tally {
        Tally { groups: Vec::new() }
    }

    fn group(&mut self, name: &str) -> &mut Group {
        let mut i = 0;
        while i < self.groups.len() && self.groups[i].name != name {
            i += 1;
        }
        if i == self.groups.len() {
            self.groups.push(Group {
                name: name.to_string(),
                passed: 0,
                failed: 0,
                skipped: 0,
            });
        }
        &mut self.groups[i]
    }

    pub fn count(&mut self, group: &str, case: &str, result: Result<(), String>) {
        let group = self.group(group);
        match result {
            Ok(()) => group.passed += 1,
            Err(reason) => {
                group.failed += 1;
                if group.failed <= SHOWN {
                    println!("FAILED {case}: {reason}");
                }
            }
        }
    }

    /// Notes a case that there is no suite for.
    pub fn skip(&mut self, group: &str) {
        self.group(group).skipped += 1;
    }

    pub fn passed(&self) -> usize {
        self.groups.iter().map(|group| group.passed).sum()
    }

    pub fn failed(&self) -> usize {
        self.groups.iter().map(|group| group.failed).sum()
    }

    pub fn skipped(&self) -> usize {
        self.groups.iter().map(|group| group.skipped).sum()
    }

    /// A line for each group, and the sum.
    pub fn print(&self) {
        for group in &self.groups {
            print_line(&group.name, group.passed, group.failed, group.skipped);
        }
        print_line("all", self.passed(), self.failed(), self.skipped());
    }
}

fn print_line(name: &str, passed: usize, failed: usize, skipped: usize) {
    if skipped == 0 {
        println!("{name}: {passed} passed, {failed} failed");
    } else {
        println!("{name}: {passed} passed, {failed} failed, {skipped} not run");
    }
}

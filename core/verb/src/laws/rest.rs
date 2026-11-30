//! The one loop that steps a family's fake world until it is at rest, so that a law observes
//! it whole: every family's class-law test comes to rest here (development-loop-plan.md,
//! "Phase 7", item C).
//!
//! A law observes the world before and after a run. A world in which the kernel still owes
//! a move changes between those two observations on its own, and the law reports that change
//! as the verb's. Whether it owes one is the kernel's to say (`Kernel::restless`, read through
//! `Daemon::restless`, both built with the kernel's `faults` feature for tests only): the
//! records alone cannot tell a waiter whose subject happened from one whose subject has not.

use std::future::Future;

/// How many steps [`come_to_rest`] and [`until`] take before they give up.
const STEPS: usize = 400;

/// A world a law observes through its driver: core's daemon on a manual clock, in every
/// family that has one. The family answers the two calls; the loop is [`come_to_rest`]'s.
pub trait Driven {
    /// What keeps the world from rest, as the kernel names it (`Daemon::restless`): empty
    /// when it is at rest.
    fn restless(&self) -> impl Future<Output = Vec<String>>;

    /// Tells the driver to step, and waits a bounded time for its next commit.
    fn step(&self) -> impl Future<Output = ()>;
}

/// Steps `world` until it is at rest. After the bound it panics, naming what kept it from
/// rest.
pub async fn come_to_rest(world: &impl Driven) {
    let mut left = Vec::new();
    for _ in 0..STEPS {
        left = world.restless().await;
        if left.is_empty() {
            return;
        }
        world.step().await;
    }
    panic!(
        "the world never came to rest in {STEPS} steps: {}",
        left.join("; ")
    );
}

/// Steps `world` until `check` holds: a test's wait for something it names, such as a
/// read's first result. After the bound it panics, saying that `what` never happened.
pub async fn until<F, Fut>(world: &impl Driven, what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    for _ in 0..STEPS {
        if check().await {
            return;
        }
        world.step().await;
    }
    panic!("{what} never happened");
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use super::*;

    fn now<F: Future>(future: F) -> F::Output {
        let mut future = pin!(future);
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("the future was not ready"),
        }
    }

    /// A world that is restless for its first `moves` reads, each step taking one away.
    struct Moves {
        left: RefCell<Vec<String>>,
        steps: Cell<usize>,
    }

    impl Driven for Moves {
        async fn restless(&self) -> Vec<String> {
            self.left.borrow().clone()
        }

        async fn step(&self) {
            self.steps.set(self.steps.get() + 1);
            self.left.borrow_mut().pop();
        }
    }

    fn moves(n: usize) -> Moves {
        Moves {
            left: RefCell::new((0..n).map(|i| format!("move {i}")).collect()),
            steps: Cell::new(0),
        }
    }

    #[test]
    fn a_world_steps_until_the_kernel_names_nothing() {
        let world = moves(3);
        now(come_to_rest(&world));
        assert_eq!(world.steps.get(), 3);
        now(come_to_rest(&world));
        assert_eq!(world.steps.get(), 3, "a world at rest takes no step");
    }

    #[test]
    #[should_panic(expected = "the world never came to rest in 400 steps: move 0; move 1")]
    fn a_world_that_never_rests_names_what_kept_it() {
        let world = Moves {
            left: RefCell::new(vec!["move 0".into(), "move 1".into()]),
            steps: Cell::new(0),
        };
        // A step that moves nothing: the world never comes to rest.
        struct Stuck(Moves);
        impl Driven for Stuck {
            async fn restless(&self) -> Vec<String> {
                self.0.restless().await
            }
            async fn step(&self) {}
        }
        now(come_to_rest(&Stuck(world)));
    }

    #[test]
    fn until_steps_until_its_check_holds() {
        let world = moves(5);
        now(until(&world, "two steps", || async {
            world.steps.get() == 2
        }));
        assert_eq!(world.steps.get(), 2);
    }
}

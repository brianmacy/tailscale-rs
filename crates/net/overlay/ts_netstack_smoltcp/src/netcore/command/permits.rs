//! Limits how many commands wait for a netstack.

// Also without the `std` feature: flume, which carries the commands, needs it as well.
extern crate std;

use alloc::{collections::BTreeMap, sync::Arc, task::Wake};
use core::{
    pin::pin,
    task::{Context, Poll, Waker},
};
use std::{
    sync::{Mutex, MutexGuard},
    thread::{self, Thread},
};

/// A limited number of permits, which go to those who ask in the order in which they did.
#[derive(Clone)]
pub(crate) struct Permits(Arc<Mutex<State>>);

struct State {
    free: usize,
    /// Those who wait, by when they came. Without a waker, one has a permit that it hasn't noticed yet.
    waiting: BTreeMap<u64, Option<Waker>>,
    next: u64,
}

/// A permit, which goes to the next one when it is dropped.
pub(crate) struct Permit(Permits);

impl Permits {
    pub fn new(count: usize) -> Self {
        Self(Arc::new(Mutex::new(State {
            free: count,
            waiting: BTreeMap::new(),
            next: 0,
        })))
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().expect("nothing panics while it is locked")
    }

    /// Waits for a permit. If the future is dropped, the permit that it may have got goes to the next one.
    pub fn acquire(&self) -> impl Future<Output = Permit> + Send + use<> {
        let mut place = Place {
            permits: self.clone(),
            number: None,
        };
        core::future::poll_fn(move |cx| place.poll(cx))
    }

    /// Waits for a permit and blocks the thread meanwhile.
    pub fn acquire_blocking(&self) -> Permit {
        struct Unpark(Thread);

        impl Wake for Unpark {
            fn wake(self: Arc<Self>) {
                self.0.unpark();
            }
        }

        let waker = Arc::new(Unpark(thread::current())).into();
        let mut cx = Context::from_waker(&waker);
        let mut permit = pin!(self.acquire());
        loop {
            if let Poll::Ready(permit) = permit.as_mut().poll(&mut cx) {
                return permit;
            }
            thread::park();
        }
    }

    /// Gives a permit that is no longer used to the next one.
    fn release(&self) {
        let waker = {
            let mut state = self.lock();
            let waker = state.waiting.values_mut().find_map(Option::take);
            if waker.is_none() {
                state.free += 1;
            }
            waker
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.release();
    }
}

/// The place of one who waits.
struct Place {
    permits: Permits,
    number: Option<u64>,
}

impl Place {
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Permit> {
        let mut state = self.permits.lock();
        match self.number {
            Some(number) => {
                let waker = state.waiting.get_mut(&number).expect("it waits");
                if let Some(waker) = waker {
                    waker.clone_from(cx.waker());
                    return Poll::Pending;
                }
                state.waiting.remove(&number);
                self.number = None;
            }
            // While permits are free, nobody waits.
            None if state.free > 0 => state.free -= 1,
            None => {
                let number = state.next;
                state.next += 1;
                state.waiting.insert(number, Some(cx.waker().clone()));
                self.number = Some(number);
                return Poll::Pending;
            }
        }
        drop(state);
        Poll::Ready(Permit(self.permits.clone()))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        if let Some(number) = self.number {
            let place = self.permits.lock().waiting.remove(&number);
            if place.is_some_and(|waker| waker.is_none()) {
                self.permits.release();
            }
        }
    }
}

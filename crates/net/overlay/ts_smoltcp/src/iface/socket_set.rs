use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::fmt;
use managed::ManagedSlice;

use super::socket_meta::Meta;
use crate::socket::{AnySocket, Kind, PollAt, Socket};
use crate::time::Instant;
use crate::wire::IpEndpoint;

/// Opaque struct with space for storing one socket.
///
/// This is public so you can use it to allocate space for storing
/// sockets when creating an Interface.
#[derive(Debug, Default)]
pub struct SocketStorage<'a> {
    inner: Option<Item<'a>>,
}

impl<'a> SocketStorage<'a> {
    pub const EMPTY: Self = Self { inner: None };
}

/// An item of a socket set.
#[derive(Debug)]
pub(crate) struct Item<'a> {
    pub(crate) meta: Meta,
    pub(crate) socket: Socket<'a>,
    /// Whether it is in [`SocketSet::changed`].
    changed: bool,
    /// Its entry in [`SocketSet::times`].
    due: Option<Instant>,
    /// Its entry in [`SocketSet::flows`].
    flow: Option<Flow>,
    /// When it was last asked, if it sleeps.
    #[cfg(debug_assertions)]
    asked: Instant,
}

/// The local and the remote end of a TCP connection.
pub(crate) type Flow = (IpEndpoint, IpEndpoint);

/// A handle, identifying a socket in an Interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SocketHandle(usize);

impl fmt::Display for SocketHandle {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

/// An extensible set of sockets.
///
/// The lifetime `'a` is used when storing a `Socket<'a>`.  If you're using
/// owned buffers for your sockets (passed in as `Vec`s) you can use
/// `SocketSet<'static>`.
///
/// Only sockets that may have something to do are looked at: those that someone got mutable access to, those that got a
/// packet, and those whose time has come. So the others cost nothing, however many there are.
#[derive(Debug)]
pub struct SocketSet<'a> {
    sockets: ManagedSlice<'a, SocketStorage<'a>>,
    /// The sockets that have to be asked for packets, each once.
    changed: Vec<usize>,
    /// When the others have to be asked, if nothing happens to them before. Of a socket that has changed, the time may
    /// be outdated.
    times: BTreeSet<(Instant, usize)>,
    /// The sockets of each kind.
    kinds: [BTreeSet<usize>; Kind::COUNT],
    /// The TCP socket that took the last packet of a connection. It may have another connection since, or none.
    flows: BTreeMap<Flow, usize>,
    /// The interface's configuration that the sockets were last asked with.
    generation: u64,
    /// How much of the TCP buffers' memory was free when all were last asked for it, or the most since.
    #[cfg(feature = "socket-tcp")]
    free_memory: usize,
    /// How many sockets were looked at.
    #[cfg(test)]
    pub(crate) looked_at: core::cell::Cell<usize>,
}

impl<'a> SocketSet<'a> {
    /// Create a socket set using the provided storage.
    pub fn new<SocketsT>(sockets: SocketsT) -> SocketSet<'a>
    where
        SocketsT: Into<ManagedSlice<'a, SocketStorage<'a>>>,
    {
        let sockets = sockets.into();
        let mut set = SocketSet {
            sockets,
            changed: Vec::new(),
            times: BTreeSet::new(),
            kinds: Default::default(),
            flows: BTreeMap::new(),
            generation: 0,
            #[cfg(feature = "socket-tcp")]
            free_memory: usize::MAX,
            #[cfg(test)]
            looked_at: Default::default(),
        };
        // The storage may come with sockets in it.
        for index in 0..set.sockets.len() {
            if let Some(item) = &mut set.sockets[index].inner {
                (item.changed, item.due, item.flow) = (false, None, None);
                set.kinds[item.socket.kind() as usize].insert(index);
                set.mark(index);
            }
        }
        set
    }

    /// Add a socket to the set, and return its handle.
    ///
    /// # Panics
    /// This function panics if the storage is fixed-size (not a `Vec`) and is full.
    pub fn add<T: AnySocket<'a>>(&mut self, socket: T) -> SocketHandle {
        fn put<'a>(index: usize, slot: &mut SocketStorage<'a>, socket: Socket<'a>) -> SocketHandle {
            net_trace!("[{}]: adding", index);
            let handle = SocketHandle(index);
            let mut meta = Meta::default();
            meta.handle = handle;
            *slot = SocketStorage {
                inner: Some(Item {
                    meta,
                    socket,
                    changed: false,
                    due: None,
                    flow: None,
                    #[cfg(debug_assertions)]
                    asked: Instant::ZERO,
                }),
            };
            handle
        }

        let socket = socket.upcast();
        let kind = socket.kind();

        let free = self.sockets.iter().position(|slot| slot.inner.is_none());
        let handle = match (&mut self.sockets, free) {
            (sockets, Some(index)) => put(index, &mut sockets[index], socket),
            (ManagedSlice::Borrowed(_), None) => panic!("adding a socket to a full SocketSet"),
            #[cfg(feature = "alloc")]
            (ManagedSlice::Owned(sockets), None) => {
                sockets.push(SocketStorage { inner: None });
                let index = sockets.len() - 1;
                put(index, &mut sockets[index], socket)
            }
        };
        self.kinds[kind as usize].insert(handle.0);
        self.mark(handle.0);
        handle
    }

    /// Get a socket from the set by its handle, as mutable.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set
    /// or the socket has the wrong type.
    pub fn get<T: AnySocket<'a>>(&self, handle: SocketHandle) -> &T {
        match self.sockets[handle.0].inner.as_ref() {
            Some(item) => {
                T::downcast(&item.socket).expect("handle refers to a socket of a wrong type")
            }
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Get a mutable socket from the set by its handle, as mutable.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set
    /// or the socket has the wrong type.
    pub fn get_mut<T: AnySocket<'a>>(&mut self, handle: SocketHandle) -> &mut T {
        self.mark(handle.0);
        match self.sockets[handle.0].inner.as_mut() {
            Some(item) => T::downcast_mut(&mut item.socket)
                .expect("handle refers to a socket of a wrong type"),
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Remove a socket from the set, without changing its state.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set.
    pub fn remove(&mut self, handle: SocketHandle) -> Socket<'a> {
        net_trace!("[{}]: removing", handle.0);
        match self.sockets[handle.0].inner.take() {
            Some(item) => {
                if item.changed {
                    self.changed.retain(|index| *index != handle.0);
                }
                if let Some(due) = item.due {
                    self.times.remove(&(due, handle.0));
                }
                if let Some(flow) = item.flow {
                    self.flows.remove(&flow);
                }
                self.kinds[item.socket.kind() as usize].remove(&handle.0);
                item.socket
            }
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Get an iterator to the inner sockets.
    pub fn iter(&self) -> impl Iterator<Item = (SocketHandle, &Socket<'a>)> {
        self.items().map(|i| (i.meta.handle, &i.socket))
    }

    /// Get a mutable iterator to the inner sockets.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (SocketHandle, &mut Socket<'a>)> {
        self.mark_all();
        self.sockets
            .iter_mut()
            .filter_map(|x| x.inner.as_mut())
            .map(|i| (i.meta.handle, &mut i.socket))
    }

    /// Iterate every socket in this set.
    pub(crate) fn items(&self) -> impl Iterator<Item = &Item<'a>> + '_ {
        self.sockets.iter().filter_map(|x| x.inner.as_ref())
    }

    /// Has the socket asked for packets, as something may have changed about it.
    fn mark(&mut self, index: usize) {
        if let Some(item) = &mut self.sockets[index].inner
            && !item.changed
        {
            item.changed = true;
            self.changed.push(index);
        }
    }

    fn mark_all(&mut self) {
        for index in 0..self.sockets.len() {
            self.mark(index);
        }
    }

    /// Has all TCP sockets give back their empty buffers in the next [`Interface::poll_egress`](super::Interface), if
    /// `memory` has become scarcer. To be called before each, as sockets without anything to do don't notice.
    #[cfg(feature = "socket-tcp")]
    pub fn on_memory_use(&mut self, memory: &crate::socket::tcp::BufferMemory) {
        let free = memory.free();
        if memory.is_scarcer(self.free_memory) {
            self.free_memory = free;
            self.mark_all();
        } else if free > self.free_memory || self.free_memory == usize::MAX {
            self.free_memory = free;
        }
    }

    fn count_look(&self) {
        #[cfg(test)]
        self.looked_at.set(self.looked_at.get() + 1);
    }

    /// The first socket of a kind, from `from` on, that `accepts` a packet, and its index. It counts as changed.
    pub(crate) fn find_from(
        &mut self,
        kind: Kind,
        from: usize,
        mut accepts: impl FnMut(&Socket<'a>) -> bool,
    ) -> Option<(usize, &mut Socket<'a>)> {
        let index = self.kinds[kind as usize].range(from..).copied().find(|index| {
            self.count_look();
            let item = self.sockets[*index].inner.as_ref();
            item.is_some_and(|item| accepts(&item.socket))
        })?;
        self.mark(index);
        let item = self.sockets[index].inner.as_mut()?;
        Some((index, &mut item.socket))
    }

    /// The socket that took the last packet of a connection, if it `accepts` this one too. It counts as changed.
    pub(crate) fn find_flow(
        &mut self,
        flow: &Flow,
        accepts: impl FnOnce(&Socket<'a>) -> bool,
    ) -> Option<(usize, &mut Socket<'a>)> {
        let index = *self.flows.get(flow)?;
        self.count_look();
        if !accepts(&self.sockets[index].inner.as_ref()?.socket) {
            return None;
        }
        self.mark(index);
        let item = self.sockets[index].inner.as_mut()?;
        Some((index, &mut item.socket))
    }

    /// Remembers which socket has a connection.
    pub(crate) fn remember_flow(&mut self, flow: Flow, index: usize) {
        let Some(item) = &mut self.sockets[index].inner else {
            return;
        };
        if let Some(old) = item.flow.replace(flow) {
            self.flows.remove(&old);
        }
        if let Some(other) = self.flows.insert(flow, index)
            && other != index
            && let Some(other) = &mut self.sockets[other].inner
        {
            other.flow = None;
        }
    }

    /// The sockets to ask for packets now, in the order of the set. Those that have to be asked again go back with
    /// [`Self::settle`]; [`Self::sleep`] has to be called for the others.
    pub(crate) fn take_changed(&mut self, now: Instant, generation: u64) -> Vec<usize> {
        if self.generation != generation {
            self.generation = generation;
            self.mark_all();
        }
        while let Some(&(due, index)) = self.times.first()
            && due <= now
        {
            self.times.pop_first();
            if let Some(item) = &mut self.sockets[index].inner {
                item.due = None;
            }
            self.mark(index);
        }
        let mut changed = core::mem::take(&mut self.changed);
        changed.sort_unstable();
        changed
    }

    /// Takes back those of [`Self::take_changed`] that have to be asked again.
    pub(crate) fn settle(&mut self, changed: Vec<usize>) {
        debug_assert!(self.changed.is_empty());
        self.changed = changed;
    }

    /// A socket to ask for packets.
    pub(crate) fn item_mut(&mut self, index: usize) -> Option<&mut Item<'a>> {
        self.count_look();
        self.sockets[index].inner.as_mut()
    }

    /// Leaves the socket alone until `at`, or until something changes about it. It was asked at `_now`.
    pub(crate) fn sleep(&mut self, index: usize, _now: Instant, at: Option<Instant>) {
        let Some(item) = &mut self.sockets[index].inner else {
            return;
        };
        item.changed = false;
        #[cfg(debug_assertions)]
        {
            item.asked = _now;
        }
        if item.due != at {
            if let Some(old) = item.due {
                self.times.remove(&(old, index));
            }
            if let Some(at) = at {
                self.times.insert((at, index));
            }
            item.due = at;
        }
    }

    /// When a socket has to be asked for packets, if `poll_at` tells it for one.
    pub(crate) fn poll_at(
        &self,
        generation: u64,
        mut poll_at: impl FnMut(&Item<'a>) -> PollAt,
    ) -> PollAt {
        let mut ask = |item: &Item<'a>| {
            self.count_look();
            poll_at(item)
        };
        if self.generation != generation {
            return self.items().map(ask).min().unwrap_or(PollAt::Ingress);
        }
        let changed = self.changed.iter();
        let changed = changed.filter_map(|index| self.sockets[*index].inner.as_ref());
        let sleeping = |index: usize| {
            let item = self.sockets[index].inner.as_ref();
            item.is_some_and(|item| !item.changed)
        };
        let time = self.times.iter().find(|(_, index)| sleeping(*index));
        changed
            .map(&mut ask)
            .chain(time.map(|(at, _)| PollAt::Time(*at)))
            .min()
            .unwrap_or(PollAt::Ingress)
    }

    /// Asks every socket that is left alone, and panics if one has something to do before its time: nobody would ask it.
    ///
    /// `poll_at` gets the time to ask for. For one with a time of its own that is when it was last asked, so that only
    /// a change tells. It may well send something earlier if someone asks, as the pace of TCP lets it wait until a
    /// burst is worth it, but it doesn't have to.
    #[cfg(debug_assertions)]
    pub(crate) fn check_sleeping(
        &self,
        now: Instant,
        mut poll_at: impl FnMut(&Item<'a>, Instant) -> PollAt,
    ) {
        for item in self.items().filter(|item| !item.changed) {
            let due = item.due.map_or(PollAt::Ingress, PollAt::Time);
            let real = poll_at(item, item.due.map_or(now, |_| item.asked));
            assert!(
                real >= due,
                "socket {} has to be polled at {real:?}, but would be at {due:?}",
                item.meta.handle
            );
        }
    }
}

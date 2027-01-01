//! How many connections an SSH server has at once.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use super::Client;

/// The most connections at once. Each has buffers, a task and a session. Far more than people or scripts open.
const MAX_CONNECTIONS: usize = 512;

/// The most connections of one client at once, so that one can't take all the places. A subnet router's count together,
/// as it hides the addresses behind it by default.
const MAX_CONNECTIONS_PER_CLIENT: usize = 64;

/// The connections that are open, by whose they are.
#[derive(Debug, Clone, Default)]
pub struct Connections(Arc<Mutex<Counts>>);

#[derive(Debug, Default)]
struct Counts {
    open: HashMap<Client, usize>,
    /// How many were refused.
    refused: u64,
}

/// The place of one connection, free again once this is dropped.
#[derive(Debug)]
pub struct Place {
    connections: Connections,
    client: Client,
}

impl Connections {
    /// A place for one more connection of `client`, unless there are too many.
    pub fn take(&self, client: Client) -> Option<Place> {
        let mut counts = self.counts();
        let all: usize = counts.open.values().sum();
        let of_client = counts.open.get(&client).copied().unwrap_or_default();
        if all >= MAX_CONNECTIONS || of_client >= MAX_CONNECTIONS_PER_CLIENT {
            counts.refused += 1;
            // Not each of them: a client that keeps trying would fill the log.
            if counts.refused.is_power_of_two() {
                let refused = counts.refused;
                tracing::warn!(?client, all, of_client, refused, "too many ssh connections");
            }
            return None;
        }
        counts.open.insert(client.clone(), of_client + 1);
        drop(counts);
        Some(Place {
            connections: self.clone(),
            client,
        })
    }

    fn counts(&self) -> MutexGuard<'_, Counts> {
        // Nothing that holds the lock leaves the counts half changed.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut counts = self.connections.counts();
        if let Some(open) = counts.open.get_mut(&self.client) {
            *open -= 1;
            if *open == 0 {
                counts.open.remove(&self.client);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(i: usize) -> Client {
        Client::Peer(i.to_string())
    }

    /// One client can't take every place, and there are only so many (brianmacy/tailscale-rs#82).
    #[test]
    fn connections_are_limited_by_client_and_in_all() {
        let connections = Connections::default();
        let mut places = Vec::new();
        for i in 0..MAX_CONNECTIONS / MAX_CONNECTIONS_PER_CLIENT {
            let of_one = (0..=MAX_CONNECTIONS_PER_CLIENT).filter_map(|_| connections.take(peer(i)));
            places.push(of_one.collect::<Vec<_>>());
            assert_eq!(places[i].len(), MAX_CONNECTIONS_PER_CLIENT);
        }
        assert!(connections.take(peer(1000)).is_none());

        // One that ends makes room for another.
        places[0].pop();
        let another = connections.take(peer(1000));
        assert!(another.is_some());
        drop((places, another));
        assert!(connections.counts().open.is_empty());
    }
}

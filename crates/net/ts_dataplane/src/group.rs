//! Grouping a batch of packets by a key, at a cost per batch rather than per packet.

use std::{collections::HashMap, hash::Hash};

use itertools::Itertools;

/// Groups `items` by `key`, dropping those it gives no key, in their order within each group.
///
/// A batch usually has one key throughout: then it costs one vector of the right size, not one that grows
/// a packet at a time.
pub(crate) fn group_by<K: Eq + Hash + Copy, V>(
    items: impl IntoIterator<Item = V>,
    mut key: impl FnMut(&V) -> Option<K>,
) -> HashMap<K, Vec<V>> {
    let items = items.into_iter();
    let mut keyed = Vec::with_capacity(items.size_hint().1.unwrap_or(0));
    keyed.extend(items.filter_map(|item| Some((key(&item)?, item))));
    match keyed.first() {
        None => HashMap::new(),
        Some(&(first, _)) if keyed.iter().all(|(k, _)| *k == first) => {
            HashMap::from([(first, keyed.into_iter().map(|(_, item)| item).collect())])
        }
        Some(_) => keyed.into_iter().into_group_map(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_keep_their_order_and_unkeyed_items_go() {
        let groups = group_by(0..10, |&i| (i != 5).then_some(i % 3));
        assert_eq!(groups[&0], [0, 3, 6, 9]);
        assert_eq!(groups[&1], [1, 4, 7]);
        assert_eq!(groups[&2], [2, 8]);
        assert_eq!(
            group_by(0..4, |_| Some(1)),
            HashMap::from([(1, vec![0, 1, 2, 3])])
        );
        assert!(group_by(0..4, |_| None::<u8>).is_empty());
    }
}

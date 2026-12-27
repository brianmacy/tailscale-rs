//! What control says is wrong with this node, such as why it sent no addresses (brianmacy/tailscale-rs#59), to show
//! to the user. As Go's `controlclient.mapSession` keeps `Health` and `DisplayMessages` and turns them into the
//! netmap's `DisplayMessages`.

use alloc::{collections::BTreeMap, string::String, vec::Vec};

use ts_control_serde::MapResponse;
pub use ts_control_serde::{DisplayMessage, DisplayMessageAction};

/// The title that Go gives a problem that control reports in `Health`.
const HEALTH_TITLE: &str = "Coordination server reports an issue";

/// What one map response changes of the [`ControlMessages`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlMessagesUpdate {
    health: Option<Vec<String>>,
    display_messages: Option<BTreeMap<String, Option<DisplayMessage>>>,
}

impl ControlMessagesUpdate {
    /// What `resp` changes, or `None` if nothing.
    pub fn from_map_response(resp: &MapResponse) -> Option<Self> {
        let display_messages = resp.display_messages.clone().filter(|map| !map.is_empty());
        if resp.health.is_none() && display_messages.is_none() {
            return None;
        }
        Some(Self {
            health: resp.health.clone(),
            display_messages,
        })
    }
}

/// What control says is wrong with this node, over one map session. It starts out with nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ControlMessages {
    health: Vec<String>,
    display_messages: BTreeMap<String, DisplayMessage>,
}

impl ControlMessages {
    /// Takes in what a map response changes: `Health` replaces the last list; `DisplayMessages` is a patch, which
    /// the key `*` with no message first clears.
    pub fn apply(&mut self, update: &ControlMessagesUpdate) {
        if let Some(health) = &update.health {
            self.health = health.clone();
        }
        let Some(patch) = &update.display_messages else {
            return;
        };
        if patch.get("*").is_some_and(Option::is_none) {
            self.display_messages.clear();
        }
        for (id, message) in patch {
            if id == "*" {
                continue;
            }
            match message {
                Some(message) => {
                    self.display_messages.insert(id.clone(), message.clone());
                }
                None => {
                    self.display_messages.remove(id);
                }
            }
        }
    }

    /// The messages to show, by ID: control's display messages, or else one for each problem in `Health`, as Go
    /// makes them. Go's ID for those is `health-` and a hash of the text; here it's the text, as the ID never
    /// leaves this node.
    pub fn messages(&self) -> BTreeMap<String, DisplayMessage> {
        if !self.display_messages.is_empty() {
            return self.display_messages.clone();
        }
        self.health
            .iter()
            .map(|problem| {
                let message = DisplayMessage {
                    title: HEALTH_TITLE.into(),
                    text: alloc::format!(
                        "The coordination server is reporting a health issue: {problem}"
                    ),
                    severity: "medium".into(),
                    impacts_connectivity: false,
                    primary_action: None,
                };
                (alloc::format!("health-{problem}"), message)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn update(json: &str) -> Option<ControlMessagesUpdate> {
        ControlMessagesUpdate::from_map_response(&serde_json::from_str(json).unwrap())
    }

    #[test]
    fn health_becomes_messages_until_control_clears_it() {
        let mut messages = ControlMessages::default();
        assert_eq!(update("{}"), None);
        messages.apply(&update(r#"{"Health": ["node OS changed"]}"#).unwrap());
        let shown = messages.messages();
        let shown = shown.values().collect::<Vec<_>>();
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0].title, HEALTH_TITLE);
        assert!(shown[0].text.ends_with("node OS changed"));
        assert_eq!(shown[0].severity, "medium");

        // A response without it changes nothing; an empty list clears it.
        assert_eq!(update(r#"{"Health": null}"#), None);
        messages.apply(&update(r#"{"Health": []}"#).unwrap());
        assert!(messages.messages().is_empty());
    }

    #[test]
    fn display_messages_are_patched_and_win_over_health() {
        let mut messages = ControlMessages::default();
        messages.apply(&update(r#"{"Health": ["old"]}"#).unwrap());
        let msg = |text: &str| format!(r#"{{"Title": "t", "Text": "{text}", "Severity": "high"}}"#);
        let json = format!(
            r#"{{"DisplayMessages": {{"a": {}, "b": {}}}}}"#,
            msg("A"),
            msg("B")
        );
        messages.apply(&update(&json).unwrap());
        let ids = |m: &ControlMessages| m.messages().into_keys().collect::<Vec<_>>();
        assert_eq!(ids(&messages), ["a", "b"]);

        messages.apply(&update(r#"{"DisplayMessages": {"a": null}}"#).unwrap());
        assert_eq!(ids(&messages), ["b"]);
        assert_eq!(update(r#"{"DisplayMessages": {}}"#), None);

        let json = format!(r#"{{"DisplayMessages": {{"*": null, "c": {}}}}}"#, msg("C"));
        messages.apply(&update(&json).unwrap());
        assert_eq!(ids(&messages), ["c"]);

        // Without display messages, Health shows again.
        messages.apply(&update(r#"{"DisplayMessages": {"*": null}}"#).unwrap());
        assert_eq!(ids(&messages), ["health-old"]);
    }
}

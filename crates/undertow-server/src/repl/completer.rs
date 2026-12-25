use std::borrow::Cow;
use std::sync::{Arc, Mutex};

use rustyline::completion::{Completer, FilenameCompleter, Pair};
use rustyline::highlight::Highlighter;
use rustyline::hint::Hinter;
use rustyline::history::DefaultHistory;
use rustyline::validate::Validator;
use rustyline::{Context, Editor, Helper};

use super::tokenizer::{
    ATTACHED_MAIN_COMMANDS, ATTACHED_NODE_COMMANDS, MAIN_COMMANDS, NODE_COMMANDS,
};

pub struct ReplHelper {
    selected_node_id: Arc<Mutex<Option<usize>>>,
    node_ids_provider: Arc<dyn Fn() -> Vec<usize> + Send + Sync>,
    file_completer: FilenameCompleter,
    attached_mode: bool,
}

impl ReplHelper {
    pub fn new<F>(selected: Arc<Mutex<Option<usize>>>, provider: F) -> Self
    where
        F: Fn() -> Vec<usize> + Send + Sync + 'static,
    {
        Self {
            selected_node_id: selected,
            node_ids_provider: Arc::new(provider),
            file_completer: FilenameCompleter::new(),
            attached_mode: false,
        }
    }

    pub fn with_attached_mode(mut self, attached: bool) -> Self {
        self.attached_mode = attached;
        self
    }
}

impl Completer for ReplHelper {
    type Candidate = Pair;

    fn complete(
        &self,
        line: &str,
        pos: usize,
        ctx: &Context<'_>,
    ) -> rustyline::Result<(usize, Vec<Pair>)> {
        let mut pos = pos.min(line.len());
        while !line.is_char_boundary(pos) {
            pos -= 1;
        }
        let prefix = &line[..pos];
        let start = prefix
            .char_indices()
            .rev()
            .find(|(_, ch)| ch.is_whitespace())
            .map(|(i, ch)| i + ch.len_utf8())
            .unwrap_or(0);
        let word = &prefix[start..];
        let before = prefix[..start].trim();

        let candidates: Vec<String> = if before.is_empty() {
            let in_node = self.selected_node_id.lock().unwrap().is_some();
            let cmds = match (self.attached_mode, in_node) {
                (false, false) => MAIN_COMMANDS,
                (false, true) => NODE_COMMANDS,
                (true, false) => ATTACHED_MAIN_COMMANDS,
                (true, true) => ATTACHED_NODE_COMMANDS,
            };
            let mut v: Vec<String> = cmds
                .iter()
                .filter(|c| c.starts_with(word))
                .map(|s| (*s).to_string())
                .collect();
            v.sort();
            v
        } else {
            let cmd = before.split_whitespace().next().unwrap_or("");
            match cmd {
                "use" if before.split_whitespace().count() == 1 => {
                    let mut ids: Vec<String> = (self.node_ids_provider)()
                        .into_iter()
                        .map(|id| id.to_string())
                        .filter(|s| s.starts_with(word))
                        .collect();
                    ids.sort();
                    ids
                }
                "upload" | "download" => {
                    return self.file_completer.complete(line, pos, ctx);
                }
                _ => Vec::new(),
            }
        };

        Ok((
            start,
            candidates
                .into_iter()
                .map(|s| Pair {
                    display: s.clone(),
                    replacement: s,
                })
                .collect(),
        ))
    }
}

impl Hinter for ReplHelper {
    type Hint = String;

    fn hint(&self, _line: &str, _pos: usize, _ctx: &Context<'_>) -> Option<String> {
        None
    }
}

impl Highlighter for ReplHelper {
    fn highlight_prompt<'b, 's: 'b, 'p: 'b>(
        &'s self,
        prompt: &'p str,
        default: bool,
    ) -> Cow<'b, str> {
        let _ = (self, default);
        Cow::Borrowed(prompt)
    }
}

impl Validator for ReplHelper {}

impl Helper for ReplHelper {}

pub type ReplEditor = Editor<ReplHelper, DefaultHistory>;

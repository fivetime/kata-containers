// Copyright 2027 Kata Containers fork contributors
//
// SPDX-License-Identifier: Apache-2.0

//! The text of an error as the container engine gets it.
//!
//! The engine passes the text on to whoever asked: the user of `kubectl exec`
//! reads it. It is the error and its causes. The stack traces, the shim's own
//! and the one the agent sends along, are for the log only.

const TRACE: &str = "Stack backtrace:";

/// The error and its causes as `{:?}` prints them, without the stack traces.
pub(crate) fn error_text(err: &anyhow::Error) -> String {
    without_stack_traces(&format!("{err:?}"))
}

fn without_stack_traces(text: &str) -> String {
    // The shim's own trace ends the text.
    let own = format!("\n\n{TRACE}\n");
    let text = text.find(&own).map_or(text, |at| &text[..at]);

    // The agent's trace ends its message, which is printed as a string
    // literal: up to the quote that closes it.
    let quoted = format!("\\n\\n{TRACE}");
    let mut kept = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(&quoted) {
        kept.push_str(&rest[..at]);
        rest = &rest[at..];
        rest = &rest[closing_quote(rest).unwrap_or(rest.len())..];
    }
    kept.push_str(rest);
    kept
}

/// Where the string literal that `literal` is the rest of ends.
fn closing_quote(literal: &str) -> Option<usize> {
    let mut escaped = false;
    literal.char_indices().find_map(|(at, c)| {
        let closes = c == '"' && !escaped;
        escaped = c == '\\' && !escaped;
        closes.then_some(at)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shims_stack_trace_is_left_out() {
        let text = "failed to handle message exec process\n\nCaused by:\n    \
                    no such process\n\nStack backtrace:\n   0: anyhow::error\n   1: main";
        assert_eq!(
            without_stack_traces(text),
            "failed to handle message exec process\n\nCaused by:\n    no such process"
        );
    }

    #[test]
    fn the_agents_stack_trace_is_left_out() {
        let text = r#"exec process

Caused by:
    rpc status: Status { code: INTERNAL, message: "the file nosuchcmd was not found: no such file or directory\n\nStack backtrace:\n   0: <T as \"x\">::f\n   1: main", details: [] }

Stack backtrace:
   0: anyhow::error"#;
        assert_eq!(
            without_stack_traces(text),
            r#"exec process

Caused by:
    rpc status: Status { code: INTERNAL, message: "the file nosuchcmd was not found: no such file or directory", details: [] }"#
        );
    }

    #[test]
    fn a_text_without_stack_trace_is_kept() {
        let text = "exec: \"/bin/x\": permission denied\n\nCaused by:\n    EACCES";
        assert_eq!(without_stack_traces(text), text);
    }

    #[test]
    fn the_stack_trace_of_an_error_is_left_out() {
        let err = anyhow::anyhow!("no such process").context("exec process");
        assert_eq!(
            error_text(&err),
            "exec process\n\nCaused by:\n    no such process"
        );
    }
}

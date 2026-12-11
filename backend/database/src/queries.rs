pub mod cron_runs;
pub mod key_checks;
pub mod login;
pub mod outbox;
pub mod samples;

pub(crate) const fn is_words(text: &str, size_max: usize) -> bool {
    database_runtime::is_words(text, size_max)
}

fn cut(text: &str, size_max: usize) -> String {
    const NO_MESSAGE: &str = "an error with no message";
    assert!(size_max >= NO_MESSAGE.len(), "{size_max}: no room for what an empty error says");
    let text = text.replace('\0', "\u{FFFD}");
    let cut = text.len().min(size_max);
    let mut end = cut;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    assert!(cut - end < 4);
    let text = if end == 0 { NO_MESSAGE } else { &text[..end] };
    assert!(text.len() <= size_max);
    assert!(!text.contains('\0'));
    text.to_owned()
}

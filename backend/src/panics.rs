pub(crate) fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        return (*text).to_owned();
    }
    if let Some(text) = payload.downcast_ref::<String>() {
        return text.clone();
    }
    "a value that isn't text".to_owned()
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_panic_s_text_is_what_it_was_given() {
        assert_eq!(crate::panics::panic_text(&"a literal"), "a literal");
        assert_eq!(crate::panics::panic_text(&"formatted".to_owned()), "formatted");
        assert_eq!(crate::panics::panic_text(&7_u8), "a value that isn't text");
    }
}

#[cfg(test)]
fn fuzz_directory() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

#[cfg(test)]
fn names_in(directory: &std::path::Path) -> std::collections::BTreeSet<String> {
    std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect()
}

#[cfg(test)]
fn targets() -> std::collections::BTreeSet<String> {
    fuzz::TARGETS.iter().map(|(name, _)| (*name).to_owned()).collect()
}

#[test]
fn each_input_of_each_corpus_runs_through_its_target_without_a_panic() {
    for (name, run) in fuzz::TARGETS {
        let corpus = fuzz_directory().join("corpus").join(name);
        let inputs = names_in(&corpus);
        assert!(!inputs.is_empty(), "{}: a target's corpus holds an input", corpus.display());
        for input in inputs {
            let path = corpus.join(&input);
            assert!(path.is_file(), "{}: a corpus holds files only", path.display());
            let bytes =
                std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            let ran = std::panic::catch_unwind(|| run(&bytes));
            assert!(ran.is_ok(), "{}: the input panicked {name}", path.display());
        }
    }
}

#[test]
fn each_target_has_a_corpus_and_a_libfuzzer_binary_and_nothing_else_does() {
    let names = targets();
    assert_eq!(names.len(), fuzz::TARGETS.len(), "each target name in TARGETS is distinct");
    assert!(!names.contains("all"), "all is reserved by dev fuzz");

    let corpora = names_in(&fuzz_directory().join("corpus"));
    assert_eq!(corpora, names);

    let binaries: std::collections::BTreeSet<String> =
        names_in(&fuzz_directory().join("fuzz_targets"))
            .into_iter()
            .map(|file| {
                file.strip_suffix(".rs")
                    .unwrap_or_else(|| panic!("{file}: a target is Rust"))
                    .to_owned()
            })
            .collect();
    assert_eq!(binaries, names);

    for name in &names {
        let path = fuzz_directory().join("fuzz_targets").join(format!("{name}.rs"));
        let body = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let expected = format!(
            "#![no_main]\n\nlibfuzzer_sys::fuzz_target!(|data: &[u8]| fuzz::{name}::run(data));\n"
        );
        assert_eq!(body, expected, "{}: binary calls its own target", path.display());
    }

    let manifest = std::fs::read_to_string(fuzz_directory().join("Cargo.toml"))
        .unwrap_or_else(|error| panic!("fuzz/Cargo.toml: {error}"));
    let listed: std::collections::BTreeSet<String> = manifest
        .split("[[bin]]")
        .skip(1)
        .map(|section| {
            let name = section
                .lines()
                .find_map(|line| line.strip_prefix("name = \""))
                .and_then(|name| name.strip_suffix('"'))
                .unwrap_or_else(|| panic!("a [[bin]] without a name:{section}"));
            let path = format!("path = \"fuzz_targets/{name}.rs\"");
            assert!(section.lines().any(|line| line == path), "{name}: {path}");
            for setting in [
                "test = false",
                "doc = false",
                "bench = false",
                "required-features = [\"libfuzzer\"]",
            ] {
                assert!(section.lines().any(|line| line == setting), "{name}: missing {setting}");
            }
            name.to_owned()
        })
        .collect();
    assert_eq!(listed, names);
}

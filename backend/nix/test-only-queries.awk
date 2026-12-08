BEGIN {
    id = last
    probed = 0
    item_line = "^pub (const |async )*(fn|struct|enum|union|type|trait|const|static) " \
        "([A-Za-z_][A-Za-z0-9_]*)"
}

function close_open() {
    if (open_item != "") {
        printf "%s\t%d\t%s\n", open_item, probed, open_rest >> items
        open_item = ""
    }
    if (open_impl != "") {
        printf "%s\t%d\n", open_impl, probed >> impls
        open_impl = ""
    }
}

$0 ~ /^[A-Za-z#\/]/ && $0 !~ /^where([^A-Za-z0-9_]|$)/ {
    close_open()
}

{
    if (match($0, item_line, item)) {
        id++
        print "#[deprecated = \"test-only-queries " id "\"]"
        print "#[expect(unstable_features, reason = \"test-only-queries " id "\")]"
        probed += 2
        open_item = id "\t" file "\t" (probed + 1)
        open_rest = FNR "\t" item[2] " " item[3]
    } else if ($0 ~ /^pub / && $0 !~ /^pub (mod|use) /) {
        printf "%s:%d: test-only-queries knows no item of this kind: %s\n", file, FNR, $0 \
            > "/dev/stderr"
        unknown = 1
    } else if ($0 ~ /^(unsafe )?impl[ <]/) {
        print "#[cfg(all())]"
        probed++
        impl_start = probed + 1
        in_header = 1
    }
    print
    probed++
    if (in_header && $0 ~ /[{}]$/) {
        open_impl = file "\t" impl_start "\t" probed
        in_header = 0
    }
}

END {
    close_open()
    exit unknown
}

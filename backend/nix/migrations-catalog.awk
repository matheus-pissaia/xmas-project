BEGIN {
  FS = "\t"
  asserted = 0
  finding_count = 0
  assert(migration != "", "migration name is set")
  assert(attested == 0 || attested == 1, "attested is 0 or 1")
  assert(ARGC == 3, "expected before and after catalog snapshots")
}

{
  if (ARGIND == 1) {
    load_row(before_rel, before_att, before_typ, before_enm, before_prc, before_trg, before_idx,
      before_con)
  } else {
    assert(ARGIND == 2, "only two catalog snapshots are read")
    load_row(after_rel, after_att, after_typ, after_enm, after_prc, after_trg, after_idx,
      after_con)
  }
}

END {
  if (asserted) {
    exit 2
  }
  compare_relations()
  compare_attributes()
  compare_types()
  compare_enums()
  compare_functions()
  compare_triggers()
  compare_indexes()
  compare_constraints()
  if (attested == 1) {
    if (finding_count == 0) {
      printf "%s: listed in .config/migrations-last-release.toml, but Postgres catalog shows" \
        " no change the last release can't run on: remove it\n", migration > "/dev/stderr"
      exit 1
    }
    exit 0
  }
  if (finding_count > 0) {
    for (index_ = 1; index_ <= finding_count; index_++) {
      printf "%s: %s\n", migration, findings[index_] > "/dev/stderr"
    }
    printf "%s: if the last release runs on what this leaves, list it in" \
      " .config/migrations-last-release.toml\n", migration > "/dev/stderr"
    exit 1
  }
  exit 0
}

function assert(condition, message) {
  if (!condition) {
    printf "migrations-catalog.awk: %s: assertion failed: %s\n", migration, message > "/dev/stderr"
    asserted = 1
    exit 2
  }
}

function record(message) {
  assert(message != "", "a catalog finding has a message")
  finding_count++
  findings[finding_count] = message
}

function load_row(rel, att, typ, enm, prc, trg, idx, con,    kind, key) {
  kind = $1
  if (kind == "rel") {
    assert(NF == 5, "a rel row has 5 fields")
    rel[$2] = $3 "\t" $4 "\t" $5
  } else if (kind == "att") {
    assert(NF == 14, "an att row has 14 fields")
    key = $2 SUBSEP $3
    att[key] = $4 "\t" $5 "\t" $6 "\t" $7 "\t" $8 "\t" $9 "\t" $10 "\t" $11 "\t" $12 "\t" $13 \
      "\t" $14
  } else if (kind == "typ") {
    assert(NF == 6, "a typ row has 6 fields")
    typ[$2] = $3 "\t" $4 "\t" $5 "\t" $6
  } else if (kind == "enm") {
    assert(NF == 6, "an enm row has 6 fields")
    enm[$2] = $3 "\t" $4 "\t" $5 "\t" $6
  } else if (kind == "prc") {
    assert(NF == 7, "a prc row has 7 fields")
    prc[$2] = $3 "\t" $4 "\t" $5 "\t" $6 "\t" $7
  } else if (kind == "trg") {
    assert(NF == 8, "a trg row has 8 fields")
    trg[$2] = $3 "\t" $4 "\t" $5 "\t" $6 "\t" $7 "\t" $8
  } else if (kind == "idx") {
    assert(NF == 7, "an idx row has 7 fields")
    idx[$2] = $3 "\t" $4 "\t" $5 "\t" $6 "\t" $7
  } else if (kind == "con") {
    assert(NF == 8, "a con row has 8 fields")
    con[$2] = $3 "\t" $4 "\t" $5 "\t" $6 "\t" $7 "\t" $8
  } else {
    assert(0, "unknown catalog row kind " kind)
  }
}

function compare_relations(    oid, b, a) {
  for (oid in before_rel) {
    assert(split(before_rel[oid], b, "\t") == 3, "before rel has 3 fields")
    if (!(oid in after_rel)) {
      record("dropped relation " b[1] "." b[2])
      continue
    }
    assert(split(after_rel[oid], a, "\t") == 3, "after rel has 3 fields")
    if (b[1] != a[1] || b[2] != a[2]) {
      record("renamed or moved relation " b[1] "." b[2] " to " a[1] "." a[2])
    }
  }
}

function compare_attributes(    key, parts, relid, b, a) {
  for (key in before_att) {
    assert(split(key, parts, SUBSEP) == 2, "att key has relid and attnum")
    relid = parts[1]
    if (!(relid in after_rel)) {
      continue
    }
    assert(split(before_att[key], b, "\t") == 11, "before att has 11 fields")
    if (!(key in after_att)) {
      record("dropped column " b[1] "." b[2] "." b[4])
      continue
    }
    assert(split(after_att[key], a, "\t") == 11, "after att has 11 fields")
    if (b[4] != a[4]) {
      record("renamed column " b[1] "." b[2] "." b[4] " to " a[4])
    }
    if (b[5] != a[5] || b[6] != a[6] || b[7] != a[7]) {
      record("changed type of " b[1] "." b[2] "." b[4])
    }
    if (b[8] == "f" && a[8] == "t") {
      record("set NOT NULL on " b[1] "." b[2] "." b[4])
    }
    if (b[9] != a[9]) {
      record("changed identity on " b[1] "." b[2] "." b[4])
    }
    if (b[10] != a[10]) {
      record("changed generated expression on " b[1] "." b[2] "." b[4])
    }
  }
  for (key in after_att) {
    if (key in before_att) {
      continue
    }
    assert(split(key, parts, SUBSEP) == 2, "att key has relid and attnum")
    relid = parts[1]
    if (!(relid in before_rel)) {
      continue
    }
    assert(split(after_att[key], a, "\t") == 11, "after att has 11 fields")
    if (a[3] == "c") {
      record("added attribute " a[1] "." a[2] "." a[4])
    } else if (a[3] ~ /^(r|p|f)$/ && a[9] == "" && a[10] == "" && (a[8] == "t" || a[11] == "t")) {
      record("added NOT NULL column " a[1] "." a[2] "." a[4])
    }
  }
}

function compare_types(    oid, b, a) {
  for (oid in before_typ) {
    assert(split(before_typ[oid], b, "\t") == 4, "before typ has 4 fields")
    if (!(oid in after_typ)) {
      record("dropped type " b[1] "." b[2])
      continue
    }
    assert(split(after_typ[oid], a, "\t") == 4, "after typ has 4 fields")
    if (b[1] != a[1] || b[2] != a[2]) {
      record("renamed or moved type " b[1] "." b[2] " to " a[1] "." a[2])
    }
    if (b[4] == "f" && a[4] == "t") {
      record("set NOT NULL on domain " b[1] "." b[2])
    }
  }
}

function compare_enums(    oid, b, a) {
  for (oid in before_enm) {
    assert(split(before_enm[oid], b, "\t") == 4, "before enm has 4 fields")
    if (!(b[1] in after_typ)) {
      continue
    }
    if (!(oid in after_enm)) {
      record("dropped enum value " b[2] "." b[3] "." b[4])
      continue
    }
    assert(split(after_enm[oid], a, "\t") == 4, "after enm has 4 fields")
    if (b[4] != a[4]) {
      record("renamed enum value " b[2] "." b[3] "." b[4] " to " a[4])
    }
  }
}

function compare_functions(    oid, b, a) {
  for (oid in before_prc) {
    assert(split(before_prc[oid], b, "\t") == 5, "before prc has 5 fields")
    if (!(oid in after_prc)) {
      record("dropped function " b[1] "." b[2] "(" b[3] ")")
      continue
    }
    assert(split(after_prc[oid], a, "\t") == 5, "after prc has 5 fields")
    if (b[1] != a[1] || b[2] != a[2] || b[3] != a[3] || b[4] != a[4] || b[5] != a[5]) {
      record("changed function " b[1] "." b[2] "(" b[3] ")")
    }
  }
}

function compare_triggers(    oid, b, a) {
  for (oid in before_trg) {
    assert(split(before_trg[oid], b, "\t") == 6, "before trg has 6 fields")
    if (!(b[1] in after_rel)) {
      continue
    }
    if (!(oid in after_trg)) {
      record("dropped trigger " b[4] " on " b[2] "." b[3])
      continue
    }
    assert(split(after_trg[oid], a, "\t") == 6, "after trg has 6 fields")
    if (b[4] != a[4]) {
      record("renamed trigger " b[4] " on " b[2] "." b[3] " to " a[4])
    } else if (b[5] != a[5] || b[6] != a[6]) {
      record("changed trigger " b[4] " on " b[2] "." b[3])
    }
  }
  for (oid in after_trg) {
    if (oid in before_trg) {
      continue
    }
    assert(split(after_trg[oid], a, "\t") == 6, "after trg has 6 fields")
    if (!(a[1] in before_rel)) {
      continue
    }
    record("added trigger " a[4] " on " a[2] "." a[3])
  }
}

function compare_indexes(    oid, b, a) {
  for (oid in before_idx) {
    assert(split(before_idx[oid], b, "\t") == 5, "before idx has 5 fields")
    if (!(b[1] in after_rel)) {
      continue
    }
    if (!(oid in after_idx)) {
      record("dropped index " b[2] "." b[4] " on " b[3])
      continue
    }
    assert(split(after_idx[oid], a, "\t") == 5, "after idx has 5 fields")
    if (b[4] != a[4]) {
      record("renamed index " b[2] "." b[4] " on " b[3] " to " a[4])
    }
  }
  for (oid in after_idx) {
    if (oid in before_idx) {
      continue
    }
    assert(split(after_idx[oid], a, "\t") == 5, "after idx has 5 fields")
    if (!(a[1] in before_rel)) {
      continue
    }
    if (a[5] == "t") {
      record("added unique index " a[2] "." a[4] " on " a[3])
    }
  }
}

function compare_constraints(    oid, b, a) {
  for (oid in before_con) {
    assert(split(before_con[oid], b, "\t") == 6, "before con has 6 fields")
    if ((b[1] == "rel" && !(b[2] in after_rel)) || (b[1] == "typ" && !(b[2] in after_typ))) {
      continue
    }
    if (!(oid in after_con)) {
      continue
    }
    assert(split(after_con[oid], a, "\t") == 6, "after con has 6 fields")
    if (b[5] != a[5]) {
      record("renamed constraint " b[5] " on " b[3] "." b[4] " to " a[5])
    }
  }
  for (oid in after_con) {
    if (oid in before_con) {
      continue
    }
    assert(split(after_con[oid], a, "\t") == 6, "after con has 6 fields")
    if (a[6] == "n") {
      continue
    }
    if ((a[1] == "rel" && (a[2] in before_rel)) || (a[1] == "typ" && (a[2] in before_typ))) {
      record("added constraint " a[5] " on " a[3] "." a[4])
    }
  }
}

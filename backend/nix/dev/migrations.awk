@load "filefuncs"

BEGIN {
  RS = "^$"
  quote = "\047"
  space = "[[:space:]]+"
  word = "[[:alpha:]_][[:alnum:]_$]*"
  quoted = "\"([^\"]|\"\")*\""
  part = "(" quoted "|" word ")"
  dot = "[[:space:]]*\\.[[:space:]]*"
  name = part "(" dot part ")?"
  attested_path = attested
  unmarked_hint = "; if the last release runs on what this leaves, list it in " \
    (attested_path != "" ? attested_path : ".config/migrations-last-release.toml")
  failed = 0
  asserted = 0
  if (attested_path != "") {
    read_attested(attested_path, attested_lines)
  }
  if (ARGC == 1) {
    exit
  }
}

BEGINFILE {
  file_seen = 0
}

{
  file_seen = 1
  check_file($0)
}

ENDFILE {
  if (!file_seen) {
    check_file("")
  }
}

END {
  if (asserted) {
    exit 2
  }
  if (attested_path != "") {
    check_attested_seen(attested_path, attested_lines, seen_migrations)
  }
  exit failed
}

function check_file(text,    sql, scan_sql, up, meta, migration) {
  assert(FILENAME != "", "an input file has a name")
  IGNORECASE = 0
  sql = blank(text)
  assert(length(sql) == length(text), "blanked sql keeps the file length")
  scan_sql = blank_identifiers(sql)
  assert(length(scan_sql) == length(text), "blanked identifiers keep the file length")
  up = FILENAME ~ /(^|\/)up\.sql$/
  read_metadata(FILENAME, meta)
  if (!(meta["path"] in metadata_checked)) {
    metadata_checked[meta["path"]] = 1
    check_metadata(meta)
  }

  IGNORECASE = 1
  find(scan_sql, "\\<(small|big)?serial[248]?\\>",
    "SERIAL is a default: use INT GENERATED ALWAYS AS IDENTITY")
  find(without(scan_sql, "\\<drop" space "default\\>"), "\\<default\\>",
    "DEFAULT decides for the code, which writes each value; an identity is GENERATED ALWAYS")
  find(scan_sql, "\\<if" space "(not" space ")?exists\\>",
    "IF EXISTS hides a schema that isn't the one the migration was written for")
  find(scan_sql, "\\<comment" space "on\\>",
    "COMMENT ON is a comment: say it in a name, a type or a check")
  if (meta["state"] != "valid") {
    find(without(scan_sql, "\\<refresh" space "materialized" space "view" space "concurrently\\>"),
      "\\<concurrently\\>",
      "CONCURRENTLY can't run in a transaction: set run_in_transaction = false in metadata.toml")
  }
  if (up) {
    migration = migration_name(FILENAME)
    seen_migrations[migration] = 1
    last_release(sql, scan_sql, migration)
  }
}

function assert(condition, message) {
  if (!condition) {
    printf "migrations.awk: %s: assertion failed: %s\n", FILENAME, message > "/dev/stderr"
    asserted = 1
    exit 2
  }
}

function report(text, at, message) {
  assert(at >= 1, "a report is at " at ", before the text")
  assert(at <= length(text), "a report is at " at ", past the text")
  printf "%s:%d: %s\n", FILENAME, line(text, at), message
  failed = 1
}

function line(text, at,    before) {
  before = substr(text, 1, at - 1)
  return gsub(/\n/, "", before) + 1
}

function find(text, pattern, message,    offset, rest) {
  offset = 0
  rest = text
  while (match(rest, pattern)) {
    assert(RLENGTH > 0, "the pattern " pattern " matches no empty text")
    report(text, offset + RSTART, message)
    offset += RSTART + RLENGTH - 1
    rest = substr(rest, RSTART + RLENGTH)
  }
}

function without(text, pattern,    out, rest) {
  out = ""
  rest = text
  while (match(rest, pattern)) {
    assert(RLENGTH > 0, "the pattern " pattern " matches no empty text")
    out = out substr(rest, 1, RSTART - 1) spaces(substr(rest, RSTART, RLENGTH))
    rest = substr(rest, RSTART + RLENGTH)
  }
  out = out rest
  assert(length(out) == length(text), "the text without " pattern " is as long as the text")
  return out
}

function migration_name(file,    directory) {
  assert(file != "", "a migration file path is not empty")
  directory = file
  if (!sub(/\/[^\/]*$/, "", directory)) {
    return "."
  }
  if (directory == "") {
    return "/"
  }
  sub(/^.*\//, "", directory)
  assert(directory != "", "a migration directory name is not empty")
  return directory
}

function read_attested(path, attested_lines,    info, contents, status, lines, count, number,
    line_, state, previous, need_comma, has_comma, entry) {
  assert(path != "", "an attested manifest path is not empty")
  assert(IGNORECASE == 0, "the attested manifest is matched by case")
  delete attested_lines
  if (stat(path, info, 1) < 0) {
    complain(path, 1, "cannot stat " path ": " ERRNO)
    return
  }
  if (info["type"] != "file") {
    complain(path, 1, path " is a " info["type"] ", not a file")
    return
  }
  contents = ""
  status = getline contents < path
  if (status < 0) {
    complain(path, 1, "cannot read " path ": " ERRNO)
    return
  }
  assert(close(path) == 0, "closing " path " succeeds")
  count = status > 0 ? split(contents, lines, "\n") : 0
  if (count > 0 && lines[count] == "") {
    count--
  }
  state = "before"
  previous = ""
  need_comma = 0
  for (number = 1; number <= count; number++) {
    line_ = lines[number]
    if (line_ ~ /^[[:space:]]*$/) {
      continue
    }
    if (state == "before") {
      if (line_ ~ /^[[:space:]]*migrations[[:space:]]*=[[:space:]]*\[[[:space:]]*\][[:space:]]*$/) {
        state = "after"
        continue
      }
      if (line_ ~ /^[[:space:]]*migrations[[:space:]]*=[[:space:]]*\[[[:space:]]*$/) {
        state = "in_array"
        continue
      }
      complain(path, number, "expected migrations = [")
      return
    }
    if (state == "in_array") {
      if (line_ ~ /^[[:space:]]*\][[:space:]]*$/) {
        state = "after"
        continue
      }
      if (line_ ~ /^[[:space:]]*"[A-Za-z0-9._-]+"[[:space:]]*,?[[:space:]]*$/) {
        if (need_comma) {
          complain(path, number, "missing comma after " previous)
        }
        has_comma = line_ ~ /,[[:space:]]*$/
        entry = line_
        assert(sub(/^[[:space:]]*"/, "", entry) == 1, "an attested line starts with a quote")
        assert(sub(/"[[:space:]]*,?[[:space:]]*$/, "", entry) == 1,
          "an attested line ends with a quote")
        assert(entry != "", "an attested migration name is not empty")
        if (entry in attested_lines) {
          complain(path, number, "duplicate migration " entry)
        } else {
          if (previous != "" && entry < previous) {
            complain(path, number, "migrations are out of order: " entry " follows " previous)
          }
          attested_lines[entry] = number
          previous = entry
        }
        need_comma = !has_comma
        continue
      }
      complain(path, number, "expected a quoted migration name or ]")
      continue
    }
    complain(path, number, path " holds only migrations = [...]")
  }
  if (state == "before") {
    complain(path, 1, path " does not set migrations = [...]")
  } else if (state == "in_array") {
    complain(path, count >= 1 ? count : 1, "unclosed migrations = [")
  }
}

function check_attested_seen(path, attested_lines, seen_migrations,    migration) {
  assert(path != "", "an attested manifest path is not empty")
  for (migration in attested_lines) {
    if (!(migration in seen_migrations)) {
      complain(path, attested_lines[migration],
        migration " names no migration up.sql: remove it")
    }
  }
}

function read_metadata(file, meta,    directory, path, info, linfo, contents, status, lines, count,
    number, line_, stated) {
  assert(file != "", "a migration file path is not empty")
  assert(IGNORECASE == 0, "metadata.toml is matched by case")
  delete meta
  directory = file
  if (!sub(/\/[^\/]*$/, "", directory)) {
    directory = "."
  }
  path = directory "/metadata.toml"
  meta["path"] = path
  meta["error_count"] = 0
  if (stat(path, info, 1) < 0) {
    if (ERRNO == "No such file or directory") {
      if (stat(path, linfo) == 0) {
        metadata_record_error(meta, 1, "metadata.toml is a broken " linfo["type"] ", not a file")
        meta["state"] = "invalid"
        return
      }
      meta["state"] = "absent"
      return
    }
    metadata_record_error(meta, 1, "cannot stat metadata.toml: " ERRNO)
    meta["state"] = "invalid"
    return
  }
  if (info["type"] != "file") {
    metadata_record_error(meta, 1, "metadata.toml is a " info["type"] ", not a file")
    meta["state"] = "invalid"
    return
  }
  contents = ""
  status = getline contents < path
  if (status < 0) {
    metadata_record_error(meta, 1, "cannot read metadata.toml: " ERRNO)
    meta["state"] = "invalid"
    return
  }
  assert(close(path) == 0, "closing " path " succeeds")
  stated = 0
  count = status > 0 ? split(contents, lines, "\n") : 0
  if (count > 0 && lines[count] == "") {
    count--
  }
  for (number = 1; number <= count; number++) {
    line_ = lines[number]
    if (line_ ~ /^[[:space:]]*$/) {
      continue
    }
    if (line_ ~ setting("run_in_transaction", "false")) {
      if (stated) {
        metadata_record_error(meta, number, "run_in_transaction is set twice, and diesel then" \
          " reads none of metadata.toml")
      } else {
        stated = 1
      }
      continue
    }
    if (line_ ~ setting("run_in_transaction", "true")) {
      metadata_record_error(meta, number, "run_in_transaction = true is diesel's default without" \
        " metadata.toml: remove metadata.toml")
      continue
    }
    metadata_record_error(meta, number, "metadata.toml holds only run_in_transaction = false," \
      " and diesel reads no other line")
  }
  if (!stated && meta["error_count"] == 0) {
    metadata_record_error(meta, 1, "metadata.toml does not set run_in_transaction = false: set" \
      " it or remove metadata.toml")
  }
  if (meta["error_count"] > 0) {
    meta["state"] = "invalid"
  } else {
    assert(stated == 1, "a valid metadata.toml states run_in_transaction = false")
    meta["state"] = "valid"
  }
}

function metadata_record_error(meta, number, message,    count) {
  assert(number >= 1, "a metadata error is at line " number)
  assert(message != "", "a metadata error has a message")
  count = meta["error_count"] + 1
  meta["error_count"] = count
  meta["error_line", count] = number
  meta["error_message", count] = message
}

function check_metadata(meta,    index_, count) {
  assert("path" in meta, "metadata has a path")
  assert(meta["path"] != "", "metadata path is not empty")
  assert(meta["state"] ~ /^(absent|valid|invalid)$/, "metadata has a known state")
  assert(meta["error_count"] >= 0, "metadata error count is not negative")
  assert((meta["state"] == "invalid") == (meta["error_count"] > 0),
    "invalid metadata has recorded errors")
  count = meta["error_count"]
  for (index_ = 1; index_ <= count; index_++) {
    complain(meta["path"], meta["error_line", index_], meta["error_message", index_])
  }
}

function setting(key, value) {
  assert(key != "", "a metadata key is not empty")
  assert(value != "", "a metadata value pattern is not empty")
  return "^[[:space:]]*" key "[[:space:]]*=[[:space:]]*" value "[[:space:]]*$"
}

function complain(path, number, message) {
  assert(path != "", "a complaint names a file")
  assert(number >= 1, "a complaint about " path " is at line " number)
  assert(message != "", "a complaint has a message")
  printf "%s:%d: %s\n", path, number, message
  failed = 1
}

function last_release(sql, scan_sql, migration,    count, positions, messages, created, length_,
    start, end_, raw_statement, scan_statement, keyword_start, index_) {
  assert(IGNORECASE == 1, "SQL keywords are matched without case")
  assert(length(sql) == length(scan_sql), "sql and scan_sql have the same length")
  assert(migration != "", "a migration name is not empty")
  count = 0
  length_ = length(sql)
  start = 1
  while (start <= length_) {
    end_ = statement_end(sql, start)
    assert(end_ >= start, "a statement ends at or past its start")
    raw_statement = substr(sql, start, end_ - start)
    scan_statement = substr(scan_sql, start, end_ - start)
    if (match(scan_statement, "^[[:space:]]*do\\>")) {
      keyword_start = index(tolower(scan_statement), "do")
      assert(keyword_start >= 1, "a matched DO statement contains do")
      report(scan_sql, start + keyword_start - 1,
        "DO in up.sql hides DDL from dev lint: write plain SQL")
    } else {
      count = breaks(raw_statement, scan_statement, start, created, positions, messages, count)
    }
    start = end_ + 1
  }
  for (index_ = 1; index_ <= count; index_++) {
    assert(positions[index_] >= 1, "a finding position is positive")
    assert(positions[index_] <= length_, "a finding position is within the sql")
    assert(messages[index_] != "", "a finding has a message")
  }
  if (migration in attested_lines) {
    return
  }
  for (index_ = 1; index_ <= count; index_++) {
    report(sql, positions[index_], messages[index_] unmarked_hint)
  }
}

function statement_end(sql, start,    length_, at, next_at, char) {
  length_ = length(sql)
  assert(start >= 1, "a statement scan starts at a positive offset")
  assert(start <= length_ + 1, "a statement scan starts within the sql")
  at = start
  while (at <= length_) {
    char = substr(sql, at, 1)
    if (char == "\"") {
      next_at = identifier_end(sql, at)
      assert(next_at > at, "a quoted identifier advances")
      at = next_at
      continue
    }
    if (char == ";") {
      return at
    }
    at++
  }
  assert(at == length_ + 1, "a statement scan ends right past the sql")
  return at
}

function breaks(raw_statement, scan_statement, origin, created, positions, messages, count,
    head_length, target, tail, kind, keyword_start, body, body_origin, idx_name, trg_name,
    trg_head, on_pos) {
  assert(IGNORECASE == 1, "SQL keywords are matched without case")
  assert(length(raw_statement) == length(scan_statement),
    "raw and scan statements have the same length")
  assert(origin >= 1, "a statement origin is positive")
  assert(count >= 0, "a finding count is not negative")
  if (match(scan_statement, "^[[:space:]]*create" space "(((global|local)" space ")?((temporary" \
      "|temp|unlogged)" space ")?table|domain|type|materialized" space "view|((temporary|temp)" \
      space ")?view|((temporary|temp|unlogged)" space ")?sequence|function|procedure)\\>" \
      "[[:space:]]*" name)) {
    head_length = RLENGTH
    kind = create_kind(substr(scan_statement, 1, head_length))
    created[kind, breaks_name(raw_statement, head_length)] = 1
    return count
  }
  if (match(scan_statement, "^[[:space:]]*create" space "(or" space "replace" space ")?" \
      "(constraint" space ")?trigger\\>[[:space:]]*" part)) {
    trg_head = RLENGTH
    trg_name = normalize_identifier(trailing_part(substr(raw_statement, 1, trg_head)))
    tail = substr(scan_statement, trg_head + 1)
    if (match(tail, "\\<on\\>[[:space:]]*" name)) {
      head_length = trg_head + RSTART + RLENGTH - 1
      target = breaks_name(raw_statement, head_length)
      if (("table", target) in created || ("view", target) in created) {
        created["trigger", target SUBSEP trg_name] = 1
        return count
      }
      keyword_start = index(tolower(scan_statement), "trigger")
      assert(keyword_start >= 1, "a matched CREATE TRIGGER statement contains trigger")
      return breaks_record(origin + keyword_start - 1,
        "a trigger on an existing table can fail the last release's writes",
        positions, messages, count)
    }
    return count
  }
  if (match(scan_statement, "^[[:space:]]*create" space "(unique" space ")?index\\>[[:space:]]*" \
      "(concurrently\\>[[:space:]]*)?(" part "[[:space:]]*)?\\<on\\>[[:space:]]*" \
      "(only\\>[[:space:]]*)?" name)) {
    head_length = RLENGTH
    target = breaks_name(raw_statement, head_length)
    idx_name = index_created_name(raw_statement, scan_statement, head_length, target)
    if (idx_name != "") {
      created["index", idx_name] = 1
    }
    if (substr(scan_statement, 1, head_length) ~ "^[[:space:]]*create" space "unique\\>") {
      if (("table", target) in created || ("materialized view", target) in created) {
        return count
      }
      keyword_start = index(tolower(scan_statement), "unique")
      assert(keyword_start >= 1, "a matched CREATE UNIQUE INDEX statement contains unique")
      return breaks_record(origin + keyword_start - 1,
        "a unique index can fail the last release's writes", positions, messages, count)
    }
    return count
  }
  if (match(scan_statement, "^[[:space:]]*drop" space "(table|materialized" space "view|view" \
      "|type|domain|sequence|index)\\>[[:space:]]*" name)) {
    head_length = RLENGTH
    tail = substr(scan_statement, head_length + 1)
    kind = drop_kind(substr(scan_statement, 1, head_length))
    target = breaks_name(raw_statement, head_length)
    if (((kind, target) in created) && tail ~ /^[[:space:]]*((cascade|restrict)[[:space:]]*)?$/) {
      delete created[kind, target]
      return count
    }
  }
  if (match(scan_statement, "^[[:space:]]*drop" space "(function|procedure)\\>[[:space:]]*" \
      name)) {
    head_length = RLENGTH
    tail = substr(scan_statement, head_length + 1)
    kind = drop_kind(substr(scan_statement, 1, head_length))
    target = breaks_name(raw_statement, head_length)
    if (((kind, target) in created) && single_routine_drop_tail(tail)) {
      delete created[kind, target]
      return count
    }
  }
  if (match(scan_statement, "^[[:space:]]*drop" space "trigger\\>[[:space:]]*" part "[[:space:]]*" \
      "\\<on\\>[[:space:]]*" name)) {
    head_length = RLENGTH
    tail = substr(scan_statement, head_length + 1)
    target = breaks_name(raw_statement, head_length)
    if (match(substr(scan_statement, 1, head_length), "^[[:space:]]*drop" space "trigger\\>" \
        "[[:space:]]*" part)) {
      trg_name = normalize_identifier(trailing_part(substr(raw_statement, 1, RLENGTH)))
      on_pos = target SUBSEP trg_name
      if (((("table", target) in created) || (("trigger", on_pos) in created)) && \
          tail ~ /^[[:space:]]*((cascade|restrict)[[:space:]]*)?$/) {
        delete created["trigger", on_pos]
        return count
      }
    }
  }
  if (match(scan_statement, "^[[:space:]]*drop" space "(table|view|materialized" space "view" \
      "|type|domain|function|procedure|trigger|index|sequence)\\>")) {
    keyword_start = index(tolower(scan_statement), "drop")
    assert(keyword_start >= 1, "a matched DROP statement contains drop")
    return breaks_record(origin + keyword_start - 1, "DROP takes away what the last release may" \
      " still read or write", positions, messages, count)
  }
  kind = ""
  if (match(scan_statement, "^[[:space:]]*alter" space "(table|domain|type)\\>[[:space:]]*" \
      "(only\\>[[:space:]]*)?" name)) {
    head_length = RLENGTH
    kind = tolower(substr(scan_statement, 1, head_length))
    assert(sub("^[[:space:]]*alter" space, "", kind) == 1,
      "a matched ALTER statement starts with alter")
    assert(sub("[^[:alpha:]].*$", "", kind) == 1, "an ALTER kind ends at a non-letter")
    assert(kind ~ /^(table|domain|type)$/, "an ALTER kind is table, domain or type")
    target = breaks_name(raw_statement, head_length)
    if ((kind, target) in created) {
      return count
    }
  }
  if (kind == "") {
    if (scan_statement !~ "^[[:space:]]*alter\\>") {
      return count
    }
    count = collect(scan_statement, origin, "\\<rename\\>",
      "RENAME takes away a name the last release may still use", positions, messages, count)
    return collect(scan_statement, origin, "\\<set" space "schema\\>",
      "SET SCHEMA moves a name out of the schema the last release reads",
      positions, messages, count)
  }
  body = substr(scan_statement, head_length + 1)
  body_origin = origin + head_length
  return breaks_alter_body(body, body_origin, kind, positions, messages, count)
}

function create_kind(head,    text) {
  assert(head != "", "a CREATE head is not empty")
  text = tolower(head)
  if (text ~ "^[[:space:]]*create" space "(((global|local)" space ")?((temporary|temp|unlogged)" \
      space ")?)?table\\>") {
    return "table"
  }
  if (text ~ "^[[:space:]]*create" space "materialized" space "view\\>") {
    return "materialized view"
  }
  if (text ~ "^[[:space:]]*create" space "((temporary|temp)" space ")?view\\>") {
    return "view"
  }
  if (text ~ "^[[:space:]]*create" space "((temporary|temp|unlogged)" space ")?sequence\\>") {
    return "sequence"
  }
  if (text ~ "^[[:space:]]*create" space "domain\\>") {
    return "domain"
  }
  if (text ~ "^[[:space:]]*create" space "type\\>") {
    return "type"
  }
  if (text ~ "^[[:space:]]*create" space "function\\>") {
    return "function"
  }
  assert(text ~ "^[[:space:]]*create" space "procedure\\>", "known CREATE kind")
  return "procedure"
}

function drop_kind(head,    text) {
  assert(head != "", "a DROP head is not empty")
  text = tolower(head)
  if (text ~ "^[[:space:]]*drop" space "materialized" space "view\\>") {
    return "materialized view"
  }
  assert(sub("^[[:space:]]*drop" space, "", text) == 1, "a DROP head starts with drop")
  assert(sub("[^[:alpha:]].*$", "", text) == 1, "a DROP kind ends at a non-letter")
  assert(text ~ /^(table|view|type|domain|sequence|index|function|procedure)$/, "known DROP kind")
  return text
}

function single_routine_drop_tail(tail,    rest) {
  rest = blank_parens(tail)
  return rest ~ /^[[:space:]]*(\([[:space:]]*\)[[:space:]]*)?((cascade|restrict)[[:space:]]*)?$/
}

function trailing_part(prefix) {
  assert(prefix != "", "a prefix is not empty")
  assert(match(prefix, part "$") > 0, "a matched prefix ends in an identifier part")
  assert(RLENGTH > 0, "a matched identifier part is not empty")
  return substr(prefix, RSTART)
}

function index_created_name(raw_statement, scan_statement, head_length, table_target,    prefix,
    schema, dot_at, idx_raw) {
  prefix = substr(scan_statement, 1, head_length)
  if (!match(prefix, "^[[:space:]]*create" space "(unique" space ")?index\\>[[:space:]]*" \
      "(concurrently\\>[[:space:]]*)?" part "[[:space:]]*\\<on\\>")) {
    return ""
  }
  assert(match(substr(prefix, 1, RLENGTH), "^[[:space:]]*create" space "(unique" space ")?" \
      "index\\>[[:space:]]*(concurrently\\>[[:space:]]*)?" part) > 0,
    "a named CREATE INDEX head holds its index name")
  idx_raw = trailing_part(substr(raw_statement, 1, RLENGTH))
  dot_at = name_dot_position(table_target)
  assert(dot_at >= 2, "a normalized table target has a schema prefix")
  schema = substr(table_target, 1, dot_at - 1)
  return schema "." normalize_identifier(idx_raw)
}

function breaks_alter_body(body, body_origin, kind, positions, messages, count,    length_, at,
    stop, clause, clause_origin) {
  assert(kind ~ /^(table|domain|type)$/, "an ALTER kind is table, domain or type")
  assert(body_origin >= 1, "an ALTER body origin is positive")
  assert(count >= 0, "a finding count is not negative")
  if (match(body, "^[[:space:]]*rename\\>")) {
    return breaks_record(body_origin + index(tolower(body), "rename") - 1,
      "RENAME takes away a name the last release may still use", positions, messages, count)
  }
  if (match(body, "^[[:space:]]*set" space "schema\\>")) {
    return breaks_record(body_origin + index(tolower(body), "set") - 1,
      "SET SCHEMA moves a name out of the schema the last release reads",
      positions, messages, count)
  }
  length_ = length(body)
  at = 1
  while (at <= length_) {
    stop = clause_end(body, at)
    assert(stop >= at, "a clause ends at or past its start")
    clause = substr(body, at, stop - at)
    clause_origin = body_origin + at - 1
    count = breaks_alter_clause(clause, clause_origin, kind, positions, messages, count)
    at = stop + 1
  }
  return count
}

function breaks_alter_clause(clause, origin, kind, positions, messages, count,    lead, rest,
    rest_origin, what, sub_start, flat) {
  assert(kind ~ /^(table|domain|type)$/, "an ALTER kind is table, domain or type")
  assert(origin >= 1, "a clause origin is positive")
  assert(count >= 0, "a finding count is not negative")
  if (clause ~ /^[[:space:]]*$/) {
    return count
  }
  if (match(clause, "^[[:space:]]*set" space "not" space "null\\>")) {
    return breaks_record(origin + index(tolower(clause), "set") - 1,
      "SET NOT NULL fails the last release's writes that leave the column null",
      positions, messages, count)
  }
  if (match(clause, "^[[:space:]]*drop\\>[[:space:]]*" part)) {
    what = tolower(substr(clause, 1, RLENGTH))
    assert(sub("^[[:space:]]*drop[[:space:]]*", "", what) == 1, "a DROP clause starts with drop")
    if (what ~ /^(constraint|default|not)$/) {
      return count
    }
    return breaks_record(origin + index(tolower(clause), "drop") - 1,
      "DROP takes away what the last release may still read or write",
      positions, messages, count)
  }
  if (match(clause, "^[[:space:]]*add\\>[[:space:]]*" part)) {
    lead = RLENGTH
    what = tolower(substr(clause, 1, lead))
    assert(sub("^[[:space:]]*add[[:space:]]*", "", what) == 1, "an ADD clause starts with add")
    rest = substr(clause, lead + 1)
    if (what ~ /^(constraint|check|unique|primary|foreign)$/ || \
        (what == "exclude" && rest ~ "^[[:space:]]*(using\\>|\\()")) {
      return breaks_record(origin + index(tolower(clause), "add") - 1,
        "a constraint can fail the last release's writes", positions, messages, count)
    }
    if (kind == "table") {
      flat = blank_parens(clause)
      if (flat ~ "\\<generated" space "(always|by" space "default)" space "as\\>") {
        return collect(flat, origin,
          "\\<(primary" space "key|check|nulls" space "not" space "distinct)\\>",
          "a column the last release leaves out can't hold NOT NULL, a check or NULLS NOT DISTINCT",
          positions, messages, count)
      }
      return collect(flat, origin,
        "\\<(not" space "null|primary" space "key|check|nulls" space "not" space "distinct)\\>",
        "a column the last release leaves out can't hold NOT NULL, a check or NULLS NOT DISTINCT",
        positions, messages, count)
    }
    if (kind == "type" && what == "attribute") {
      return breaks_record(origin + index(tolower(clause), "add") - 1,
        "ADD ATTRIBUTE changes a composite type under the last release's reads and writes",
        positions, messages, count)
    }
    return count
  }
  if (kind == "table" && match(clause, "^[[:space:]]*alter\\>[[:space:]]*" part)) {
    lead = RLENGTH
    what = tolower(substr(clause, 1, lead))
    assert(sub("^[[:space:]]*alter[[:space:]]*", "", what) == 1,
      "an ALTER clause starts with alter")
    if (what == "column") {
      if (!match(substr(clause, lead + 1), "^[[:space:]]*" part)) {
        return count
      }
      lead += RLENGTH
    }
    rest = substr(clause, lead + 1)
    rest_origin = origin + lead
    return breaks_alter_column(rest, rest_origin, positions, messages, count)
  }
  if (kind == "type" && match(clause, "^[[:space:]]*alter" space "attribute\\>[[:space:]]*" part \
      "[[:space:]]*(set" space "data" space ")?\\<type\\>")) {
    sub_start = index(tolower(clause), "alter")
    assert(sub_start >= 1, "a matched ALTER ATTRIBUTE clause contains alter")
    return breaks_record(origin + sub_start - 1,
      "ALTER ATTRIBUTE ... TYPE changes a type under the last release's reads and writes",
      positions, messages, count)
  }
  return count
}

function breaks_alter_column(rest, origin, positions, messages, count,    what, at_pos) {
  assert(origin >= 1, "a column action origin is positive")
  assert(count >= 0, "a finding count is not negative")
  if (match(rest, "^[[:space:]]*set" space "not" space "null\\>")) {
    return breaks_record(origin + index(tolower(rest), "set") - 1,
      "SET NOT NULL fails the last release's writes that leave the column null",
      positions, messages, count)
  }
  if (match(rest, "^[[:space:]]*set" space "generated" space "always\\>")) {
    return breaks_record(origin + index(tolower(rest), "set") - 1,
      "GENERATED ALWAYS rejects writes from the last release that supply the column",
      positions, messages, count)
  }
  if (match(rest, "^[[:space:]]*add" space "generated" space "always\\>")) {
    return breaks_record(origin + index(tolower(rest), "add") - 1,
      "GENERATED ALWAYS rejects writes from the last release that supply the column",
      positions, messages, count)
  }
  if (match(rest, "^[[:space:]]*(set" space "data" space ")?type\\>")) {
    at_pos = match(rest, "[^[:space:]]")
    assert(at_pos >= 1, "a matched TYPE action has a non-space start")
    return breaks_record(origin + at_pos - 1,
      "ALTER COLUMN ... TYPE changes a column under the last release's reads and writes",
      positions, messages, count)
  }
  if (match(rest, "^[[:space:]]*drop\\>[[:space:]]*" part)) {
    what = tolower(substr(rest, 1, RLENGTH))
    assert(sub("^[[:space:]]*drop[[:space:]]*", "", what) == 1, "a DROP action starts with drop")
    if (what ~ /^(default|not)$/) {
      return count
    }
    return breaks_record(origin + index(tolower(rest), "drop") - 1,
      "DROP takes away what the last release may still read or write",
      positions, messages, count)
  }
  return count
}

function blank_parens(text,    out, at, length_, depth, char, next_at, span) {
  out = ""
  at = 1
  length_ = length(text)
  depth = 0
  while (at <= length_) {
    char = substr(text, at, 1)
    if (char == "\"") {
      next_at = identifier_end(text, at)
      assert(next_at > at, "a quoted identifier advances")
      span = substr(text, at, next_at - at)
      out = out (depth > 0 ? spaces(span) : span)
      at = next_at
      continue
    }
    if (char == "(") {
      depth++
      out = out (depth == 1 ? "(" : " ")
    } else if (char == ")") {
      if (depth > 0) {
        out = out (depth == 1 ? ")" : " ")
        depth--
      } else {
        out = out ")"
      }
    } else {
      out = out (depth > 0 ? spaces(char) : char)
    }
    assert(depth >= 0, "parenthesis depth is never negative")
    at++
  }
  assert(length(out) == length_, "blanked parens keep the text length")
  return out
}

function breaks_name(statement, head_length,    prefix, raw, dot_at, schema, object) {
  assert(head_length >= 1, "a statement head length is positive")
  assert(head_length <= length(statement), "a statement head fits in the statement")
  prefix = substr(statement, 1, head_length)
  assert(match(prefix, name "$") > 0, "a matched statement head ends in a name")
  assert(RLENGTH > 0, "a matched name is not empty")
  raw = substr(prefix, RSTART)
  dot_at = name_dot_position(raw)
  if (dot_at == 0) {
    return "\"public\"." normalize_identifier(raw)
  }
  schema = substr(raw, 1, dot_at - 1)
  object = substr(raw, dot_at + 1)
  sub(/[[:space:]]+$/, "", schema)
  sub(/^[[:space:]]+/, "", object)
  return normalize_identifier(schema) "." normalize_identifier(object)
}

function name_dot_position(raw,    end_, dot_offset) {
  assert(raw != "", "a raw name is not empty")
  if (substr(raw, 1, 1) == "\"") {
    end_ = identifier_end(raw, 1)
    assert(end_ > 1, "a quoted identifier ends past its opening quote")
    if (end_ > length(raw)) {
      return 0
    }
    dot_offset = index(substr(raw, end_), ".")
    assert(dot_offset >= 1, "a qualified quoted name has a dot after its schema")
    return end_ + dot_offset - 1
  }
  return index(raw, ".")
}

function normalize_identifier(identifier) {
  assert(identifier != "", "an identifier is not empty")
  if (substr(identifier, 1, 1) == "\"") {
    assert(length(identifier) >= 2, "a quoted identifier has opening and closing quotes")
    assert(substr(identifier, length(identifier), 1) == "\"",
      "a quoted identifier ends with a quote")
    return identifier
  }
  return "\"" tolower(identifier) "\""
}

function breaks_record(position, message, positions, messages, count) {
  assert(position >= 1, "a recorded finding position is positive")
  assert(message != "", "a recorded finding has a message")
  assert(count >= 0, "a finding count is not negative")
  count++
  positions[count] = position
  messages[count] = message
  return count
}

function collect(statement, origin, pattern, message, positions, messages, count,    offset,
    rest) {
  assert(origin >= 1, "a statement origin is positive")
  assert(count >= 0, "a finding count is not negative")
  offset = 0
  rest = statement
  while (match(rest, pattern)) {
    assert(RLENGTH > 0, "the pattern " pattern " matches no empty text")
    count = breaks_record(origin + offset + RSTART - 1, message, positions, messages, count)
    offset += RSTART + RLENGTH - 1
    rest = substr(rest, RSTART + RLENGTH)
  }
  return count
}

function clause_end(text, start,    length_, at, next_at, depth, char) {
  length_ = length(text)
  assert(start >= 1, "a clause scan starts at a positive offset")
  assert(start <= length_ + 1, "a clause scan starts within the text")
  at = start
  depth = 0
  while (at <= length_) {
    char = substr(text, at, 1)
    if (char == "\"") {
      next_at = identifier_end(text, at)
      assert(next_at > at, "a quoted identifier advances")
      at = next_at
      continue
    }
    if (char == "(") {
      depth++
    } else if (char == ")") {
      if (depth == 0) {
        return at
      }
      depth--
    } else if (char == "," && depth == 0) {
      return at
    }
    assert(depth >= 0, "parenthesis depth is never negative")
    at++
  }
  assert(at == length_ + 1, "a clause scan ends right past the text")
  return at
}

function spaces(text) {
  gsub(/[^\n]/, " ", text)
  return text
}

function blank(text,    out, at, length_, char, next_, tag, end_, kept, span) {
  assert(IGNORECASE == 0, "a dollar quote's tag is matched by case")
  out = ""
  at = 1
  length_ = length(text)
  while (at <= length_) {
    char = substr(text, at, 1)
    next_ = substr(text, at + 1, 1)
    tag = char == "$" ? dollar_tag(text, at) : ""
    kept = 0
    if (char == "-" && next_ == "-") {
      end_ = line_comment_end(text, at)
    } else if (char == "/" && next_ == "*") {
      end_ = block_comment_end(text, at)
    } else if (char == quote) {
      end_ = literal_end(text, at)
    } else if (tag != "") {
      end_ = dollar_body_end(text, at, tag)
    } else if (char == "\"") {
      end_ = identifier_end(text, at)
      kept = 1
    } else {
      end_ = at + 1
      kept = 1
    }
    assert(end_ > at, "a span ends past where it starts")
    span = substr(text, at, end_ - at)
    out = out (kept ? span : spaces(span))
    at = end_
  }
  assert(length(out) == length_, "the text blanked is as long as the text")
  return out
}

function blank_identifiers(sql,    out, at, length_, quote_offset, quote_at, end_, inner) {
  out = ""
  at = 1
  length_ = length(sql)
  while (at <= length_) {
    quote_offset = index(substr(sql, at), "\"")
    if (quote_offset == 0) {
      out = out substr(sql, at)
      break
    }
    quote_at = at + quote_offset - 1
    out = out substr(sql, at, quote_at - at)
    end_ = identifier_end(sql, quote_at)
    assert(end_ > quote_at, "a quoted identifier advances")
    if (end_ - quote_at >= 2 && substr(sql, end_ - 1, 1) == "\"") {
      inner = substr(sql, quote_at + 1, end_ - quote_at - 2)
      out = out "\"" spaces(inner) "\""
    } else {
      out = out "\"" spaces(substr(sql, quote_at + 1, end_ - quote_at - 1))
    }
    at = end_
  }
  assert(length(out) == length_, "blanked identifiers keep the sql length")
  return out
}

function line_comment_end(text, at,    newline) {
  assert(substr(text, at, 2) == "--", "a line comment starts at " at)
  newline = index(substr(text, at), "\n")
  if (newline == 0) {
    return length(text) + 1
  }
  return at + newline - 1
}

function block_comment_end(text, at,    length_, depth, end_) {
  assert(substr(text, at, 2) == "/*", "a block comment starts at " at)
  length_ = length(text)
  depth = 1
  end_ = at + 2
  while (end_ <= length_ && depth > 0) {
    if (substr(text, end_, 2) == "/*") {
      depth++
      end_ += 2
    } else if (substr(text, end_, 2) == "*/") {
      depth--
      end_ += 2
    } else {
      end_++
    }
  }
  return end_
}

function literal_end(text, at,    length_, escapes, end_) {
  assert(substr(text, at, 1) == quote, "a string literal starts at " at)
  length_ = length(text)
  escapes = at > 1 && substr(text, at - 1, 1) ~ /[eE]/ && \
    (at == 2 || substr(text, at - 2, 1) !~ /[[:alnum:]_$]/)
  end_ = at + 1
  while (end_ <= length_) {
    if (escapes && substr(text, end_, 1) == "\\") {
      end_ += 2
    } else if (substr(text, end_, 2) == quote quote) {
      end_ += 2
    } else if (substr(text, end_, 1) == quote) {
      return end_ + 1
    } else {
      end_++
    }
  }
  return end_
}

function identifier_end(text, at,    length_, end_) {
  assert(substr(text, at, 1) == "\"", "a quoted identifier starts at " at)
  length_ = length(text)
  end_ = at + 1
  while (end_ <= length_) {
    if (substr(text, end_, 2) == "\"\"") {
      end_ += 2
    } else if (substr(text, end_, 1) == "\"") {
      return end_ + 1
    } else {
      end_++
    }
  }
  return end_
}

function dollar_tag(text, at) {
  assert(substr(text, at, 1) == "$", "a dollar sign is at " at)
  if (at > 1 && substr(text, at - 1, 1) ~ /[[:alnum:]_$]/) {
    return ""
  }
  if (!match(substr(text, at), /^\$([[:alpha:]_][[:alnum:]_]*)?\$/)) {
    return ""
  }
  return substr(text, at, RLENGTH)
}

function dollar_body_end(text, at, tag,    body) {
  assert(substr(text, at, length(tag)) == tag, "the tag " tag " opens at " at)
  body = index(substr(text, at + length(tag)), tag)
  if (body == 0) {
    return length(text) + 1
  }
  return at + length(tag) + body - 1 + length(tag)
}

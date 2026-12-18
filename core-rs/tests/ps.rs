// `ps`, and the one row an operator is looking for.
//
// The reply is the host's own process list with the implant's row tagged
// `  (self)`. That tag is the whole value of the command over running `ps` by
// hand: an operator looking at a list of two hundred processes needs to see
// which one is theirs, and the controller REPL colours the tagged row gold.
//
// THE PID COLUMN IS NOT AT A FIXED POSITION, and the lab is where that bites.
// GNU/procps prints `USER PID …` and BusyBox prints `PID USER …` — and
// `scripts/full-live-demo.sh`'s containers are busybox. A port that assumed the
// GNU layout would tag the wrong row on exactly the hosts this project tests
// on, or tag none and look like a command that does nothing.
//
// The fixtures below are the Go side's own, from `pkg/command/ps_test.go`, so
// the two implementations are checked against the same layouts rather than each
// against its own idea of one.

use core_rs::commands::{self, Reply};
use core_rs::corecfg::Config;

fn no_config() -> Config {
    Config {
        profile: String::new(),
        caps: String::new(),
        build_id: String::new(),
        canary_tokens_b64: String::new(),
        module_table_b64: String::new(),
        module_source: String::new(),
        deployment_salt: String::new(),
        public_key_b64: String::new(),
        argv0: String::new(),
        identify_agent: String::new(),
        variant_index: 0,
        variant_checksum: String::new(),
    }
}

#[test]
fn ps_lists_the_hosts_processes_and_tags_this_one() {
    let out = match commands::dispatch(&no_config(), "local", "ps", "") {
        Reply::Ok(s) => s,
        other => panic!("ps did not answer: {other:?}"),
    };

    assert!(
        out.lines().count() > 2,
        "ps returned {} line(s); a real process list has a header and many rows:\n{out}",
        out.lines().count()
    );

    let pid = std::process::id().to_string();
    let tagged: Vec<&str> = out.lines().filter(|l| l.ends_with("  (self)")).collect();
    assert_eq!(
        tagged.len(),
        1,
        "exactly one row must be tagged (self); {} were:\n{}",
        tagged.len(),
        tagged.join("\n")
    );
    assert!(
        tagged[0].split_whitespace().any(|f| f == pid),
        "the tagged row does not carry this process's pid {pid}: {:?}",
        tagged[0]
    );
}

#[test]
fn the_tag_is_plain_ascii_with_no_escape_sequences() {
    // The controller REPL colours the row itself, and the web UI and the audit
    // log keep the uncoloured marker. A tag carrying ANSI would paint the audit
    // log and defeat the controller's own colouring — and
    // controller/colorize.go already has a bug report about escapes leaking
    // into a grep.
    let out = match commands::dispatch(&no_config(), "local", "ps", "") {
        Reply::Ok(s) => s,
        other => panic!("ps: {other:?}"),
    };
    let row = out
        .lines()
        .find(|l| l.ends_with("  (self)"))
        .expect("a tagged row");
    assert!(
        !row.contains('\u{1b}'),
        "the tagged row carries an escape sequence: {row:?}"
    );
    assert!(
        row.is_ascii() || row.chars().all(|c| !c.is_control()),
        "the tag must be plain: {row:?}"
    );
}

// ---------------------------------------------------------------------------
// The layout logic, against Go's own fixtures.
// ---------------------------------------------------------------------------

#[test]
fn the_pid_column_is_found_from_the_header_in_both_known_layouts() {
    // pkg/command/ps_test.go's TestFindPIDColumn, same inputs.
    assert_eq!(
        commands::find_pid_column(&["USER       PID %CPU %MEM COMMAND", "root 1 0.0 0.1 init"]),
        Some(1),
        "GNU/procps prints USER first, so PID is field 1"
    );
    assert_eq!(
        commands::find_pid_column(&["PID   USER     TIME  COMMAND", "    1 root 0:01 rascal"]),
        Some(0),
        "BusyBox prints PID first — and the lab's containers are busybox"
    );
    assert_eq!(
        commands::find_pid_column(&["root 1 0.0 init"]),
        None,
        "a first line with no PID token is not a header, and guessing one would tag a row by \
         accident"
    );
    assert_eq!(
        commands::find_pid_column(&["", "   ", "pid user", "1 root"]),
        Some(0),
        "blank lines are skipped and the match is case-insensitive, as Go's EqualFold is"
    );
}

#[test]
fn a_row_matches_only_in_the_pid_column_when_the_column_is_known() {
    // pkg/command/ps_test.go's TestLineIsPID, same inputs. The negative case is
    // the point: a number that happens to appear elsewhere in the row — a
    // memory figure, a time, another process's parent — must not tag it.
    assert!(
        commands::line_is_pid("user      4242  1.2  0.5 ./rascal", "4242", Some(1)),
        "the GNU layout's second field is the pid"
    );
    assert!(
        !commands::line_is_pid("user      1  1.2  0.5 4242", "4242", Some(1)),
        "4242 appears in the COMMAND field here; tagging this row would point the operator at \
         somebody else's process"
    );
    assert!(
        commands::line_is_pid("    1 root      0:01 rascal --relay", "1", Some(0)),
        "the BusyBox layout's first field is the pid"
    );
}

#[test]
fn with_no_header_either_known_layout_is_accepted() {
    // Go's fallback when it never saw a header: accept field 0 or field 1,
    // because those are the two layouts that exist in practice. It is a
    // deliberate loosening and it only applies when the header is missing.
    assert!(commands::line_is_pid("4242 root 0:01 rascal", "4242", None));
    assert!(commands::line_is_pid("root 4242 0:01 rascal", "4242", None));
    assert!(
        !commands::line_is_pid("root 1 4242 rascal", "4242", None),
        "the third field is not a pid in either layout"
    );
}

#[test]
fn only_the_first_matching_row_is_tagged() {
    // Go breaks out of the loop after the first match. Two rows with the same
    // pid cannot happen on a healthy host, but a `ps` whose output was captured
    // twice, or a container sharing a pid namespace, would produce one — and
    // two gold rows would tell the operator they have two implants.
    let out = commands::mark_self_process(
        "USER PID COMMAND\nuser 4242 ./rascal\nuser 4242 ./rascal\n",
        4242,
        false,
    );
    assert_eq!(
        out.lines().filter(|l| l.ends_with("  (self)")).count(),
        1,
        "two rows were tagged:\n{out}"
    );
}

#[test]
fn a_list_without_this_process_is_returned_unchanged() {
    // The honest outcome when the implant's own row is not there: a pid
    // namespace that hides it, or a `ps` that failed half-way. Inventing a row
    // would be worse than an untagged list — the operator would be told their
    // implant is a process that is not theirs.
    let input = "USER PID COMMAND\nroot 1 init\n";
    assert_eq!(
        commands::mark_self_process(input, 4242, false),
        input,
        "a list without our pid must come back byte for byte"
    );
}

#[test]
fn trailing_spaces_are_trimmed_before_the_tag_is_appended() {
    // So the tag sits directly after the row's content, however the host's `ps`
    // padded its last column. Go does the same, and without it the tag would
    // float away from the row on some hosts and line up on others.
    let out =
        commands::mark_self_process("USER PID COMMAND\nuser 4242 ./rascal     \n", 4242, false);
    assert!(
        out.contains("user 4242 ./rascal  (self)"),
        "the tag was appended after the padding:\n{out}"
    );
}

#[test]
fn on_windows_a_bare_token_match_is_used_because_image_names_carry_spaces() {
    // `tasklist` prints "System Idle Process" as an image name, so splitting
    // into columns is unreliable there. Go matches the pid as a whole token
    // anywhere in the row instead, and accepts the risk: the memory columns
    // carry a comma or a "K" suffix and a session id is far smaller than a real
    // pid, so a false match is not realistic.
    //
    // Checked here with the windows flag set explicitly, because this core has
    // never run on Windows (the attended run is the parent plan's Task 15) and
    // a rule nothing exercises is a rule nobody has read.
    assert!(
        commands::line_is_pid_windows("System Idle Process              0 Services", "0"),
        "the pid is a whole token in the row"
    );
    assert!(
        commands::line_is_pid_windows("rascal.exe                    4242 Console", "4242"),
        "an ordinary row"
    );
    assert!(
        !commands::line_is_pid_windows(
            "rascal.exe                    4242 Console   12,345 K",
            "345"
        ),
        "345 is part of the memory figure 12,345, not a token of its own"
    );
}

#[test]
fn the_whole_marking_works_on_a_busybox_listing_too() {
    // FOUND BY MUTATION: hard-coding the pid column to 1 left the suite green,
    // because the only end-to-end test ran on this host, whose `ps aux` prints
    // USER first. The lab's containers are busybox and print PID first — so the
    // layout that matters most for Task 19's gate was checked only through
    // find_pid_column, never through the function an operator's reply comes
    // from.
    let busybox = "PID   USER     TIME  COMMAND\n\
                       1 root      0:01 /sbin/init\n\
                     412 root      0:00 /usr/bin/rascal --relay\n\
                  1337 nobody    0:12 sleep 9000\n";
    let out = commands::mark_self_process(busybox, 412, false);
    let tagged: Vec<&str> = out.lines().filter(|l| l.ends_with("  (self)")).collect();
    assert_eq!(tagged.len(), 1, "exactly one row:\n{out}");
    assert!(
        tagged[0].contains("/usr/bin/rascal"),
        "the wrong row was tagged on a busybox listing — which is the layout the lab runs:\n{out}"
    );

    // And the GNU layout, through the same function, so neither can regress
    // into the other.
    let procps = "USER       PID %CPU %MEM COMMAND\n\
                  root         1  0.0  0.1 /sbin/init\n\
                  root       412  0.3  0.4 /usr/bin/rascal --relay\n";
    let out = commands::mark_self_process(procps, 412, false);
    let tagged: Vec<&str> = out.lines().filter(|l| l.ends_with("  (self)")).collect();
    assert_eq!(tagged.len(), 1, "exactly one row:\n{out}");
    assert!(
        tagged[0].contains("/usr/bin/rascal"),
        "the wrong row was tagged on a GNU/procps listing:\n{out}"
    );
}

#[test]
fn a_pid_that_appears_as_a_memory_figure_does_not_tag_a_row() {
    // The reason the column is honoured rather than searched: on a busy host
    // some other row's RSS, VSZ or elapsed time will eventually equal our pid,
    // and tagging that row would point the operator at a process that is not
    // theirs — silently, and only on some hosts.
    let listing = "USER       PID %CPU %MEM    VSZ   RSS COMMAND\n\
                   root         1  0.0  0.1   4242  4242 /sbin/init\n\
                   root      4242  0.3  0.4  40000 12000 /usr/bin/rascal\n";
    let out = commands::mark_self_process(listing, 4242, false);
    let tagged: Vec<&str> = out.lines().filter(|l| l.ends_with("  (self)")).collect();
    assert_eq!(tagged.len(), 1);
    assert!(
        tagged[0].contains("/usr/bin/rascal"),
        "the init row, whose VSZ and RSS are both 4242, was tagged:\n{out}"
    );
}

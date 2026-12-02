//! Following a log file while another program appends to it (like `tail -F`).
//!
//! Suricata's log gets rotated (renamed and recreated) by logrotate. When the
//! file is replaced or truncated, the tailer starts again at the beginning of
//! the new file.

use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// A line longer than this is not a valid EVE event; it is skipped.
const MAX_LINE_BYTES: usize = 1024 * 1024;
/// Maximum combined payload held by returned records and the retained partial.
const MAX_BATCH_BYTES: usize = 4 * 1024 * 1024;
/// Maximum file bytes consumed in one call, including delimiters and records
/// discarded as oversized, so a corrupt backlog cannot monopolize this thread.
const MAX_READ_BYTES_PER_CALL: usize = 4 * 1024 * 1024;
/// Maximum records returned per call, even when records are very short.
const MAX_LINES_PER_READ: usize = 10_000;
/// Fixed read buffer size; do not use `read_line`, which grows to the newline.
const READ_BUFFER_BYTES: usize = 8 * 1024;

pub struct EveTailer {
    path: PathBuf,
    reader: Option<BufReader<File>>,
    /// Identity of the open file, to notice when it is replaced.
    file_id: Option<FileIdentity>,
    /// File length at the last poll; a decrease means the file was truncated.
    observed_len: u64,
    position: u64,
    /// The start of a line whose end has not been written yet.
    partial: Vec<u8>,
    /// We have seen too many bytes for the current record. Ignore everything
    /// through its newline, including across calls, so its suffix is not parsed.
    discarding_oversized: bool,
    start_at_end: bool,
    /// Records skipped because they were too long or not valid UTF-8.
    skipped_records: u64,
}

impl EveTailer {
    /// `start_at_end`: skip what is already in the file (live mode), or read
    /// it all (replaying an old log).
    pub fn new(path: &Path, start_at_end: bool) -> EveTailer {
        EveTailer {
            path: path.to_path_buf(),
            reader: None,
            file_id: None,
            observed_len: 0,
            position: 0,
            partial: Vec::new(),
            discarding_oversized: false,
            start_at_end,
            skipped_records: 0,
        }
    }

    /// Records skipped since the start (too long, or not valid UTF-8).
    pub fn skipped_records(&self) -> u64 {
        self.skipped_records
    }

    /// Returns the complete lines appended since the last call.
    pub fn read_new_lines(&mut self) -> io::Result<Vec<String>> {
        let metadata = fs::metadata(&self.path)?;
        let current_file_id = if self.reader.is_some() {
            current_path_file_id(&self.path, &metadata)?
        } else {
            None
        };
        let read_ahead_end = self.reader.as_ref().map_or(0, |reader| {
            self.position.saturating_add(reader.buffer().len() as u64)
        });
        let identity_changed = current_file_id.is_some() && current_file_id != self.file_id;
        let truncated = self.reader.is_some()
            && (metadata.len() < self.position
                || metadata.len() < read_ahead_end
                || metadata.len() < self.observed_len);
        let replaced = identity_changed || truncated;
        if self.reader.is_none() || replaced {
            // The first open honours `start_at_end`; a replaced file is read from its start.
            let skip_existing = self.reader.is_none() && self.start_at_end;
            self.open(skip_existing)?;
        } else {
            self.observed_len = metadata.len();
        }
        let Some(reader) = self.reader.as_mut() else {
            return Ok(Vec::new());
        };

        let mut lines = Vec::new();
        let mut batch_bytes = 0;
        let mut read_bytes = 0;
        while lines.len() < MAX_LINES_PER_READ && read_bytes < MAX_READ_BYTES_PER_CALL {
            let available = reader.fill_buf()?;
            if available.is_empty() {
                break;
            }

            let take = available.len().min(MAX_READ_BYTES_PER_CALL - read_bytes);
            let chunk = &available[..take];
            let newline = chunk.iter().position(|byte| *byte == b'\n');

            if self.discarding_oversized {
                let consumed = newline.map_or(take, |index| index + 1);
                reader.consume(consumed);
                self.position = self.position.saturating_add(consumed as u64);
                read_bytes += consumed;
                if newline.is_some() {
                    self.discarding_oversized = false;
                }
                continue;
            }

            if let Some(index) = newline {
                let payload_len = index;
                let mut record_len = self.partial.len() + payload_len;
                let last_byte = if payload_len == 0 {
                    self.partial.last()
                } else {
                    chunk.get(payload_len - 1)
                };
                if last_byte == Some(&b'\r') {
                    record_len -= 1;
                }
                if record_len > MAX_LINE_BYTES {
                    let consumed = index + 1;
                    reader.consume(consumed);
                    self.position = self.position.saturating_add(consumed as u64);
                    read_bytes += consumed;
                    self.partial.clear();
                    self.skipped_records += 1;
                    continue;
                }
                if batch_bytes + record_len > MAX_BATCH_BYTES {
                    // Leave the complete record in the reader for the next call.
                    break;
                }

                self.partial.extend_from_slice(&chunk[..index]);
                while self.partial.last() == Some(&b'\r') {
                    self.partial.pop();
                }
                let bytes = std::mem::take(&mut self.partial);
                let consumed = index + 1;
                reader.consume(consumed);
                self.position = self.position.saturating_add(consumed as u64);
                read_bytes += consumed;
                // One damaged line (for example cut in the middle of a UTF-8
                // character by a crash) is skipped on its own. Returning an
                // error here would also drop every good line read before it.
                let Ok(line) = String::from_utf8(bytes) else {
                    self.skipped_records += 1;
                    continue;
                };
                batch_bytes += line.len();
                lines.push(line);
            } else {
                if self.partial.len() + take > MAX_LINE_BYTES {
                    // Do not retain any part of an oversized record.
                    self.partial.clear();
                    self.discarding_oversized = true;
                    self.skipped_records += 1;
                    reader.consume(take);
                    self.position = self.position.saturating_add(take as u64);
                    read_bytes += take;
                    continue;
                }
                if batch_bytes + self.partial.len() + take > MAX_BATCH_BYTES {
                    // Return completed records now; the next call gets a fresh
                    // batch budget and can continue this bounded partial record.
                    break;
                }
                // A valid but incomplete record is held only up to the limit.
                self.partial.extend_from_slice(chunk);
                reader.consume(take);
                self.position = self.position.saturating_add(take as u64);
                read_bytes += take;
            }
        }
        Ok(lines)
    }

    fn open(&mut self, skip_existing: bool) -> io::Result<()> {
        let mut file = File::open(&self.path)?;
        let metadata = file.metadata()?;
        let file_id = opened_file_id(&file, &metadata)?;
        self.position = if skip_existing {
            file.seek(SeekFrom::End(0))?
        } else {
            0
        };
        self.file_id = file_id;
        self.observed_len = metadata.len();
        // As before, replacement/truncation drops any incomplete old-file
        // record rather than combining it with bytes from the new file.
        self.partial.clear();
        self.discarding_oversized = false;
        self.reader = Some(BufReader::with_capacity(READ_BUFFER_BYTES, file));
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileIdentity {
    volume: u64,
    index: u128,
}

#[cfg(unix)]
fn file_identity(metadata: &fs::Metadata) -> Option<FileIdentity> {
    use std::os::unix::fs::MetadataExt;
    Some(FileIdentity {
        volume: metadata.dev(),
        index: u128::from(metadata.ino()),
    })
}

#[cfg(windows)]
fn file_identity_from_handle(file: &File) -> io::Result<FileIdentity> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    let mut info = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
    // GetFileInformationByHandle writes the complete structure on success; the
    // handle comes from a live std::fs::File owned by this function's caller.
    let succeeded = unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) };
    if succeeded == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the Win32 call succeeded and initialized BY_HANDLE_FILE_INFORMATION.
    let info = unsafe { info.assume_init() };
    Ok(FileIdentity {
        volume: u64::from(info.dwVolumeSerialNumber),
        index: (u128::from(info.nFileIndexHigh) << 32) | u128::from(info.nFileIndexLow),
    })
}

#[cfg(not(any(unix, windows)))]
fn file_identity(_metadata: &fs::Metadata) -> Option<FileIdentity> {
    None
}

#[cfg(unix)]
fn opened_file_id(_file: &File, metadata: &fs::Metadata) -> io::Result<Option<FileIdentity>> {
    Ok(file_identity(metadata))
}

#[cfg(windows)]
fn opened_file_id(file: &File, _metadata: &fs::Metadata) -> io::Result<Option<FileIdentity>> {
    file_identity_from_handle(file).map(Some)
}

#[cfg(not(any(unix, windows)))]
fn opened_file_id(_file: &File, metadata: &fs::Metadata) -> io::Result<Option<FileIdentity>> {
    Ok(file_identity(metadata))
}

#[cfg(unix)]
fn current_path_file_id(_path: &Path, metadata: &fs::Metadata) -> io::Result<Option<FileIdentity>> {
    Ok(file_identity(metadata))
}

#[cfg(windows)]
fn current_path_file_id(path: &Path, _metadata: &fs::Metadata) -> io::Result<Option<FileIdentity>> {
    file_identity_from_handle(&File::open(path)?).map(Some)
}

#[cfg(not(any(unix, windows)))]
fn current_path_file_id(_path: &Path, metadata: &fs::Metadata) -> io::Result<Option<FileIdentity>> {
    Ok(file_identity(metadata))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn append(path: &Path, text: &str) {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        file.write_all(text.as_bytes()).unwrap();
    }

    #[test]
    fn returns_only_complete_new_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eve.json");
        append(&path, "old line\n");
        let mut tailer = EveTailer::new(&path, true);
        assert!(
            tailer.read_new_lines().unwrap().is_empty(),
            "existing content is skipped"
        );

        append(&path, "first\nsec");
        assert_eq!(tailer.read_new_lines().unwrap(), vec!["first"]);
        append(&path, "ond\n");
        assert_eq!(tailer.read_new_lines().unwrap(), vec!["second"]);
    }

    #[test]
    fn returns_a_complete_json_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eve.json");
        append(&path, "{\"event_type\":\"alert\"}\n");
        let mut tailer = EveTailer::new(&path, false);
        assert_eq!(
            tailer.read_new_lines().unwrap(),
            vec!["{\"event_type\":\"alert\"}"]
        );
        assert!(tailer.partial.is_empty());
    }

    #[test]
    fn preserves_a_valid_partial_until_its_newline_arrives() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eve.json");
        append(&path, "{\"event_type\":");
        let mut tailer = EveTailer::new(&path, false);
        assert!(tailer.read_new_lines().unwrap().is_empty());
        assert_eq!(tailer.partial, b"{\"event_type\":");
        append(&path, "\"alert\"}\n");
        assert_eq!(
            tailer.read_new_lines().unwrap(),
            vec!["{\"event_type\":\"alert\"}"]
        );
        assert!(tailer.partial.is_empty());
    }

    #[test]
    fn bounds_a_newline_free_oversized_record_and_discards_its_late_suffix() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eve.json");
        append(&path, &"x".repeat(MAX_LINE_BYTES + 100));
        let mut tailer = EveTailer::new(&path, false);
        assert!(tailer.read_new_lines().unwrap().is_empty());
        assert!(tailer.partial.is_empty());
        assert!(tailer.discarding_oversized);
        assert!(tailer.position <= MAX_READ_BYTES_PER_CALL as u64);

        append(&path, "discarded suffix\nvalid\n");
        assert_eq!(tailer.read_new_lines().unwrap(), vec!["valid"]);
        assert!(!tailer.discarding_oversized);
    }

    #[test]
    fn returns_an_oversized_complete_record_followed_by_a_valid_record_only_as_valid() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eve.json");
        append(
            &path,
            &format!("{}\nvalid\n", "x".repeat(MAX_LINE_BYTES + 1)),
        );
        let mut tailer = EveTailer::new(&path, false);
        assert_eq!(tailer.read_new_lines().unwrap(), vec!["valid"]);
        assert!(tailer.partial.is_empty());
    }

    #[test]
    fn caps_returned_bytes_and_leaves_backlog_for_later_calls() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eve.json");
        let padding = "x".repeat(200_000);
        let expected: Vec<String> = (0..30)
            .map(|sequence| format!("{{\"seq\":{sequence:08},\"v\":\"{padding}\"}}"))
            .collect();
        let mut input = String::new();
        for record in &expected {
            input.push_str(record);
            input.push('\n');
        }
        append(&path, &input);
        let mut tailer = EveTailer::new(&path, false);

        let first = tailer.read_new_lines().unwrap();
        assert!(first.len() < 30);
        assert!(first.iter().map(String::len).sum::<usize>() <= MAX_BATCH_BYTES);
        assert!(tailer.position < input.len() as u64);
        let remaining = tailer.read_new_lines().unwrap();
        assert_eq!(first.len() + remaining.len(), 30);
        assert_eq!(
            first.into_iter().chain(remaining).collect::<Vec<_>>(),
            expected
        );
    }

    #[test]
    fn caps_record_count_and_returns_remaining_records_next_call() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eve.json");
        let input = "x\n".repeat(MAX_LINES_PER_READ + 7);
        append(&path, &input);
        let mut tailer = EveTailer::new(&path, false);
        let first = tailer.read_new_lines().unwrap();
        assert_eq!(first.len(), MAX_LINES_PER_READ);
        assert_eq!(tailer.position, (MAX_LINES_PER_READ * 2) as u64);
        assert_eq!(tailer.read_new_lines().unwrap(), vec!["x"; 7]);
    }

    #[test]
    fn starts_over_when_the_file_is_rotated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eve.json");
        append(&path, "a\nb\n");
        let mut tailer = EveTailer::new(&path, false);
        assert_eq!(tailer.read_new_lines().unwrap(), vec!["a", "b"]);

        fs::rename(&path, dir.path().join("eve.json.1")).unwrap();
        append(&path, "c\n");
        assert_eq!(tailer.read_new_lines().unwrap(), vec!["c"]);
    }

    fn replace_file(path: &Path, text: &str) {
        let old = path.with_extension("old");
        fs::rename(path, old).unwrap();
        fs::write(path, text).unwrap();
    }

    fn exercise_replacement_with_buffered_bytes(new_line_count: usize) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eve.json");
        let old_text = "old\n".repeat(MAX_LINES_PER_READ + 2_000);
        let mut tailer = EveTailer::new(&path, false);
        append(&path, &old_text);
        let first = tailer.read_new_lines().unwrap();
        assert_eq!(first.len(), MAX_LINES_PER_READ);
        assert!(first.iter().all(|line| line == "old"));
        assert!(!tailer.reader.as_ref().unwrap().buffer().is_empty());

        let replacement = "new\n".repeat(new_line_count);
        assert!(replacement.len() >= tailer.position as usize);
        replace_file(&path, &replacement);
        let next = tailer.read_new_lines().unwrap();
        assert_eq!(next.len(), MAX_LINES_PER_READ);
        assert!(next.iter().all(|line| line == "new"));
    }

    #[test]
    fn detects_replacement_by_identity_when_new_file_is_larger() {
        exercise_replacement_with_buffered_bytes(MAX_LINES_PER_READ + 3_000);
    }

    #[test]
    fn detects_replacement_by_identity_when_new_file_is_equal_sized() {
        exercise_replacement_with_buffered_bytes(MAX_LINES_PER_READ + 2_000);
    }

    #[test]
    fn replacement_drops_unread_bytes_from_the_old_bufreader() {
        exercise_replacement_with_buffered_bytes(MAX_LINES_PER_READ + 2_000);
    }

    #[test]
    fn replacement_clears_a_partial_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eve.json");
        append(&path, "old partial");
        let mut tailer = EveTailer::new(&path, false);
        assert!(tailer.read_new_lines().unwrap().is_empty());
        assert_eq!(tailer.partial, b"old partial");

        fs::rename(&path, dir.path().join("eve.json.1")).unwrap();
        append(&path, "new\n");
        assert_eq!(tailer.read_new_lines().unwrap(), vec!["new"]);
        assert!(tailer.partial.is_empty());
    }

    #[test]
    fn replacement_clears_oversized_discard_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eve.json");
        append(&path, &"x".repeat(MAX_LINE_BYTES + 10));
        let mut tailer = EveTailer::new(&path, false);
        assert!(tailer.read_new_lines().unwrap().is_empty());
        assert!(tailer.discarding_oversized);

        fs::rename(&path, dir.path().join("eve.json.1")).unwrap();
        append(&path, "new\n");
        assert_eq!(tailer.read_new_lines().unwrap(), vec!["new"]);
        assert!(!tailer.discarding_oversized);
    }

    #[test]
    fn truncation_resets_partial_record_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eve.json");
        append(&path, "old partial");
        let mut tailer = EveTailer::new(&path, false);
        assert!(tailer.read_new_lines().unwrap().is_empty());
        assert_eq!(tailer.partial, b"old partial");

        fs::write(&path, "n\n").unwrap();
        assert_eq!(tailer.read_new_lines().unwrap(), vec!["n"]);
        assert!(tailer.partial.is_empty());
    }

    #[test]
    fn truncation_and_immediate_rewrite_below_read_ahead_do_not_return_stale_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eve.json");
        append(&path, &"old\n".repeat(MAX_LINES_PER_READ + 10_000));
        let mut tailer = EveTailer::new(&path, false);
        assert_eq!(tailer.read_new_lines().unwrap().len(), MAX_LINES_PER_READ);

        let read_ahead_end =
            tailer.position + tailer.reader.as_ref().unwrap().buffer().len() as u64;
        assert!(read_ahead_end > tailer.position);
        let rewritten_target = (tailer.position + read_ahead_end) / 2;
        let rewritten_lines = rewritten_target as usize / 4;
        let rewritten = "new\n".repeat(rewritten_lines);
        assert!(rewritten.len() as u64 > tailer.position);
        assert!((rewritten.len() as u64) < read_ahead_end);
        fs::write(&path, &rewritten).unwrap();

        let next = tailer.read_new_lines().unwrap();
        assert!(next.iter().all(|line| line == "new"));
        assert_eq!(next.len(), MAX_LINES_PER_READ);
        assert!(tailer.partial.is_empty());
        assert!(!tailer.discarding_oversized);
    }

    #[test]
    fn completed_records_and_retained_partial_share_the_four_mib_budget() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eve.json");
        let mut tailer = EveTailer::new(&path, false);
        append(&path, &"a".repeat(MAX_LINE_BYTES));
        assert!(tailer.read_new_lines().unwrap().is_empty());
        assert_eq!(tailer.partial.len(), MAX_LINE_BYTES);

        let mut appended = String::from("\n");
        let full_record = "b".repeat(MAX_LINE_BYTES);
        for _ in 0..3 {
            appended.push_str(&full_record);
            appended.push('\n');
        }
        appended.push_str(&"c".repeat(MAX_LINE_BYTES));
        append(&path, &appended);

        let completed = tailer.read_new_lines().unwrap();
        let combined = completed.iter().map(String::len).sum::<usize>() + tailer.partial.len();
        assert_eq!(completed.len(), 4);
        assert!(combined <= MAX_BATCH_BYTES);
        assert!(
            tailer.partial.is_empty(),
            "the batch budget leaves the last record unread"
        );

        let rest = tailer.read_new_lines().unwrap();
        assert!(rest.is_empty());
        assert_eq!(tailer.partial.len(), MAX_LINE_BYTES);
        append(&path, "\nvalid\n");
        let finished = tailer.read_new_lines().unwrap();
        assert_eq!(finished.len(), 2);
        assert_eq!(finished[1], "valid");
        assert!(finished.iter().map(String::len).sum::<usize>() <= MAX_BATCH_BYTES);
    }

    #[test]
    fn a_missing_file_is_an_error_that_can_be_retried() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eve.json");
        let mut tailer = EveTailer::new(&path, true);
        assert!(tailer.read_new_lines().is_err());
        append(&path, "x\n");
        assert!(tailer.read_new_lines().unwrap().is_empty());
        append(&path, "y\n");
        assert_eq!(tailer.read_new_lines().unwrap(), vec!["y"]);
    }

    #[test]
    fn a_line_that_is_not_utf8_is_skipped_without_losing_its_neighbours() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eve.json");
        let mut file = fs::File::create(&path).unwrap();
        file.write_all(b"{\"a\":1}\n{\"bad\":\"\xff\xfe\"}\n{\"b\":2}\n")
            .unwrap();
        drop(file);
        let mut tailer = EveTailer::new(&path, false);
        assert_eq!(
            tailer.read_new_lines().unwrap(),
            vec!["{\"a\":1}", "{\"b\":2}"]
        );
        assert_eq!(tailer.skipped_records(), 1);
    }

    #[test]
    fn oversized_records_are_counted_as_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eve.json");
        append(&path, &format!("{}\nok\n", "x".repeat(MAX_LINE_BYTES + 1)));
        let mut tailer = EveTailer::new(&path, false);
        let mut lines = Vec::new();
        for _ in 0..3 {
            lines.extend(tailer.read_new_lines().unwrap());
        }
        assert_eq!(lines, vec!["ok"]);
        assert_eq!(tailer.skipped_records(), 1);
    }
}
